//! Changing UCI settings without locking the owner out. `docs/safety.md` explains how.
pub mod plan;
mod session;
#[cfg(test)]
mod shell_tests;

use crate::error::Result;
use crate::router::Router;
use serde::Serialize;
use std::sync::{Mutex, PoisonError, mpsc};
use std::time::{Duration, Instant};

/// One change. Order matters: later ones see the effect of earlier ones.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum UciOp {
    /// Sets an option of an existing section.
    Set {
        config: String,
        section: String,
        option: String,
        value: UciValue,
    },
    /// Removes an option, or the whole section when `option` is `None`.
    Delete {
        config: String,
        section: String,
        option: Option<String>,
    },
    /// Creates a section. With a `name` it is a named one; it must not exist yet.
    Add {
        config: String,
        kind: String,
        name: Option<String>,
        options: Vec<(String, UciValue)>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum UciValue {
    One(String),
    List(Vec<String>),
}

impl UciValue {
    /// The values that are stored: UCI drops empty ones.
    pub fn values(&self) -> Vec<String> {
        let all = match self {
            UciValue::One(v) => std::slice::from_ref(v),
            UciValue::List(v) => v,
        };
        all.iter().filter(|v| !v.is_empty()).cloned().collect()
    }
}

impl UciOp {
    pub fn config(&self) -> &str {
        match self {
            UciOp::Set { config, .. }
            | UciOp::Delete { config, .. }
            | UciOp::Add { config, .. } => config,
        }
    }
    pub fn set(config: &str, section: &str, option: &str, value: impl Into<UciValue>) -> Self {
        UciOp::Set {
            config: config.into(),
            section: section.into(),
            option: option.into(),
            value: value.into(),
        }
    }
    pub fn unset(config: &str, section: &str, option: &str) -> Self {
        UciOp::Delete {
            config: config.into(),
            section: section.into(),
            option: Some(option.into()),
        }
    }
    pub fn remove(config: &str, section: &str) -> Self {
        UciOp::Delete {
            config: config.into(),
            section: section.into(),
            option: None,
        }
    }
    pub fn add(
        config: &str,
        kind: &str,
        name: Option<&str>,
        options: Vec<(&str, UciValue)>,
    ) -> Self {
        UciOp::Add {
            config: config.into(),
            kind: kind.into(),
            name: name.map(Into::into),
            options: options.into_iter().map(|(k, v)| (k.into(), v)).collect(),
        }
    }
}

impl From<Vec<String>> for UciValue {
    fn from(v: Vec<String>) -> Self {
        UciValue::List(v)
    }
}

impl From<&str> for UciValue {
    fn from(s: &str) -> Self {
        UciValue::One(s.to_string())
    }
}

impl From<String> for UciValue {
    fn from(s: String) -> Self {
        UciValue::One(s)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChangeSet {
    /// One line for the user, e.g. `Block SSH from the internet`.
    pub title: String,
    pub ops: Vec<UciOp>,
    /// Seconds the router waits for the confirmation before it restores the old settings.
    pub rollback_secs: u64,
}

impl ChangeSet {
    pub fn new(title: impl Into<String>, ops: Vec<UciOp>) -> Self {
        ChangeSet {
            title: title.into(),
            ops,
            rollback_secs: 90,
        }
    }
    /// Whether this can cut somebody off the router: addresses, routes, firewall rules, Wi-Fi,
    /// DHCP, or the servers that let people in. Only a few configurations cannot.
    pub fn can_cut_access(&self) -> bool {
        self.ops.iter().any(|o| !HARMLESS.contains(&o.config()))
    }
}

/// Configurations whose changes never cut access to the router.
const HARMLESS: [&str; 2] = ["system", "luci"];

/// Who decides that the owner can still reach the router with the new settings.
#[derive(Default)]
pub struct Witness {
    /// openwrtctl runs on the router itself, where a new "connection" always works and proves
    /// nothing. The same holds for a connection that comes from the router itself
    /// (`ssh 127.0.0.1` there), which `apply` finds out by itself.
    pub here: bool,
    /// Confirms a change that can cut access when a new connection proves nothing, after trying
    /// a new connection of their own. `None`: nobody can be asked, so such changes are refused.
    pub person: Option<Box<dyn Person>>,
}

/// What confirmed a change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Confirmed {
    /// A completely new connection from this computer.
    NewConnection,
    /// A person who tried a new connection.
    Person,
    /// openwrtctl on the router itself, for a change that cannot cut access.
    Harmless,
}

impl Confirmed {
    /// For `Applied, ... and read back.`
    pub fn text(self) -> &'static str {
        match self {
            Confirmed::NewConnection => "confirmed over a new connection",
            Confirmed::Person => "confirmed by you after a new connection worked",
            Confirmed::Harmless => {
                "confirmed on the router itself, as this change cannot cut access to it"
            }
        }
    }
}

/// Somebody who can tell whether the router can still be reached.
pub trait Person: Send + Sync {
    /// Asks `question` and waits at most `secs` seconds. Only a "yes" in time counts.
    fn confirms(&self, question: &str, secs: u64) -> bool;
}

/// The person at this terminal.
pub struct Terminal;

/// An answer that comes sooner after the question was typed before anybody could read it.
const TOO_SOON: Duration = Duration::from_millis(1500);

/// What arrives from the terminal.
enum Typed {
    Line(String, Instant),
    /// The end of the input, or an error such as after a hangup: nobody will answer.
    End,
}

/// Reads lines in a thread of their own. It stays blocked when nobody answers; the program ends
/// soon after.
fn typed(
    mut read_line: impl FnMut(&mut String) -> std::io::Result<usize> + Send + 'static,
) -> mpsc::Receiver<Typed> {
    let (send, receive) = mpsc::channel();
    std::thread::spawn(move || {
        loop {
            let mut line = String::new();
            let typed = match read_line(&mut line) {
                Ok(0) | Err(_) => Typed::End,
                Ok(_) => Typed::Line(line, Instant::now()),
            };
            let end = matches!(typed, Typed::End);
            if send.send(typed).is_err() || end {
                return;
            }
        }
    });
    receive
}

/// Whether "yes" arrives within `secs` of `asked`. Lines typed ahead are skipped.
fn yes_within(typed: &mpsc::Receiver<Typed>, asked: Instant, secs: u64) -> bool {
    let end = asked + Duration::from_secs(secs);
    loop {
        let left = end.saturating_duration_since(Instant::now());
        match typed.recv_timeout(left) {
            Ok(Typed::Line(_, at)) if at < asked + TOO_SOON => {
                eprintln!("(ignored an answer that was typed before the question)");
            }
            Ok(Typed::Line(line, _)) => return line.trim().eq_ignore_ascii_case("yes"),
            Ok(Typed::End) | Err(_) => return false,
        }
    }
}

impl Person for Terminal {
    fn confirms(&self, question: &str, secs: u64) -> bool {
        use std::io::Write;
        // Input typed ahead must not answer a question nobody has read yet.
        #[cfg(unix)]
        let _ = rustix::termios::tcflush(std::io::stdin(), rustix::termios::QueueSelector::IFlush);
        eprint!("{question} [yes/N] ");
        let _ = std::io::stderr().flush();
        let asked = Instant::now();
        let yes = yes_within(&typed(|l| std::io::stdin().read_line(l)), asked, secs);
        if !yes {
            eprintln!();
        }
        yes
    }
}

/// Abstracted so that commands can be tested without a router.
pub trait Applier: Send + Sync {
    /// Applies all changes or none. The router itself restores the old settings unless a *new*
    /// connection, or a person where that proves nothing, confirms the new ones in time
    /// (`Error::RolledBack`). The caller has already asked the user.
    fn apply(&self, router: &dyn Router, change: &ChangeSet) -> Result<()>;
    /// What confirmed the last change that `apply` made, when it knows.
    fn confirmed(&self) -> Option<Confirmed> {
        None
    }
}

pub struct SafeApplier {
    witness: Witness,
    last: Mutex<Option<Confirmed>>,
}

impl SafeApplier {
    pub fn new(witness: Witness) -> Self {
        SafeApplier {
            witness,
            last: Mutex::default(),
        }
    }
}

impl Applier for SafeApplier {
    fn apply(&self, router: &dyn Router, change: &ChangeSet) -> Result<()> {
        let how = session::run(router, change, &session::SystemClock::new(), &self.witness)?;
        *self.last.lock().unwrap_or_else(PoisonError::into_inner) = how;
        Ok(())
    }
    fn confirmed(&self) -> Option<Confirmed> {
        *self.last.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(items: Vec<std::io::Result<&'static str>>) -> mpsc::Receiver<Typed> {
        let mut items = items.into_iter();
        typed(move |line| match items.next() {
            Some(Ok(text)) => {
                line.push_str(text);
                Ok(text.len())
            }
            Some(Err(e)) => Err(e),
            None => Ok(0),
        })
    }

    #[test]
    fn an_answer_typed_ahead_does_not_count() {
        let asked = Instant::now();
        assert!(!yes_within(&lines(vec![Ok("yes\n")]), asked, 3));
        std::thread::sleep(TOO_SOON);
        assert!(yes_within(&lines(vec![Ok("YES\n")]), asked, 3));
        assert!(!yes_within(&lines(vec![Ok("y\n")]), asked, 3));
    }

    #[test]
    fn a_hangup_is_no_at_once() {
        let asked = Instant::now();
        let hangup = std::io::Error::other("input/output error");
        assert!(!yes_within(&lines(vec![Err(hangup)]), asked, 60));
        assert!(!yes_within(&lines(vec![]), asked, 60));
        assert!(asked.elapsed() < Duration::from_secs(10));
    }
}
