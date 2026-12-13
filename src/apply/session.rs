//! Our side of a change: hand it to the router, prove with a new connection that it is still
//! reachable, confirm, and read everything back.
use super::plan::{self, Configs};
use super::{ChangeSet, Confirmed, Person, UciOp, Witness};
use crate::error::{Error, Result};
use crate::outcome::safe;
use crate::router::{Call, Exec, ExecOutput, Router};
use serde_json::Value;
use std::time::{Duration, Instant};

const AGENT: &str = include_str!("agent.sh");
/// Unpacks stdin. Dropbear accepts commands of at most 9000 bytes, so the agent cannot be an
/// argument.
const BOOTSTRAP: &str = include_str!("bootstrap.sh");
const ASK: &str =
    r#"a=/var/run/openwrtctl/agent.sh; [ -f "$a" ] || { echo none; exit 0; }; exec sh "$a" "$@""#;

/// Seconds after the end of the waiting time in which the router reloads the old settings.
const RESTORE: u64 = 100;
/// The longest the agent may take to start a change or to cancel one: waiting for the lock (10),
/// restoring an abandoned change (watchdog 17, `undo` 70 and 20 for each configuration), and
/// preparing the new one (20).
const AGENT_SECS: u64 = 300;
const RESTARTED: &str = "the router restarted before the new settings were confirmed";
/// Waiting time when a person confirms: enough to open a new connection and try it.
const PERSON_SECS: u64 = 180;
/// Time the confirmation needs to reach the router before it gives up waiting.
const MARGIN: u64 = 10;

pub trait Clock {
    fn seconds(&self) -> u64;
    fn sleep(&self, secs: u64);
}

pub struct SystemClock(Instant);

impl SystemClock {
    pub fn new() -> Self {
        SystemClock(Instant::now())
    }
}

impl Clock for SystemClock {
    fn seconds(&self) -> u64 {
        self.0.elapsed().as_secs()
    }
    fn sleep(&self, secs: u64) {
        std::thread::sleep(Duration::from_secs(secs));
    }
}

#[derive(Debug, Clone, PartialEq)]
enum Status {
    /// The router knows nothing about this change: it restarted, or the change is long over.
    Unknown,
    Prepared,
    Working,
    /// Active, reloaded and waiting for the confirmation.
    Ready,
    Committed,
    RolledBack(String),
}

impl Status {
    fn parse(output: &ExecOutput) -> Result<Self> {
        let text = output.text();
        let mut words = text.trim().splitn(3, ' ');
        let state = words.next().unwrap_or_default();
        let why = words.nth(1).unwrap_or_default();
        Ok(match state {
            "none" => Status::Unknown,
            "prepared" => Status::Prepared,
            "mounting" | "active" | "committing" | "rolling_back" => Status::Working,
            "ready" => Status::Ready,
            "committed" => Status::Committed,
            "rolled_back" => Status::RolledBack(safe(why)),
            other => {
                return Err(Error::failed(format!(
                    "unexpected answer {:?} (status {})",
                    safe(other),
                    output.exit
                )));
            }
        })
    }
}

struct Session<'a> {
    router: &'a dyn Router,
    clock: &'a dyn Clock,
    id: String,
    before: Configs,
    after: Configs,
    /// When the router has given up waiting at the earliest.
    end: u64,
    /// Decides instead of a new connection, which proves nothing on the router itself.
    person: Option<&'a dyn Person>,
    /// Why a new connection proves nothing, when it does not.
    blind: &'static str,
}

const HERE: &str = "openwrtctl runs on the router itself";
const LOOPBACK: &str = "this connection comes from the router itself";

/// Whether this connection comes from the router itself, such as `ssh 127.0.0.1` there: then a
/// new connection proves nothing either.
fn from_itself(router: &dyn Router) -> Result<bool> {
    let Some(client) = router.session()?.client_address.map(|c| c.to_canonical()) else {
        return Ok(false);
    };
    if client.is_loopback() {
        return Ok(true);
    }
    let dump = router.call(&Call::read("network.interface", "dump"))?;
    let address = |a: &Value| a["address"].as_str()?.parse::<std::net::IpAddr>().ok();
    let interfaces = dump["interface"].as_array().into_iter().flatten();
    let own = interfaces.flat_map(|i| {
        let listed = ["ipv4-address", "ipv6-address"].into_iter();
        let mut found: Vec<_> = listed
            .flat_map(|k| i[k].as_array().into_iter().flatten().filter_map(address))
            .collect();
        let delegated = i["ipv6-prefix-assignment"].as_array().into_iter().flatten();
        found.extend(delegated.filter_map(|p| address(&p["local-address"])));
        found
    });
    Ok(own.map(|a| a.to_canonical()).any(|a| a == client))
}

/// `None`: there was nothing to change.
pub fn run(
    router: &dyn Router,
    change: &ChangeSet,
    clock: &dyn Clock,
    witness: &Witness,
) -> Result<Option<Confirmed>> {
    let before = plan::load(router, &change.ops)?;
    let plan = plan::plan(&before, &change.ops)?;
    if plan::difference(&plan.after, &before).is_none() {
        return Ok(None);
    }
    let blind = match witness.here {
        true => Some(HERE),
        false if change.can_cut_access() && from_itself(router)? => Some(LOOPBACK),
        false => None,
    };
    let (person, how) = match blind {
        Some(why) if change.can_cut_access() => match &witness.person {
            Some(p) => (Some(p.as_ref()), Confirmed::Person),
            None => return Err(nobody_to_ask(change, why)),
        },
        Some(_) => (None, Confirmed::Harmless),
        None => (None, Confirmed::NewConnection),
    };
    let mut secs = change.rollback_secs.clamp(40, 900);
    if person.is_some() {
        secs = secs.max(PERSON_SECS);
    }
    let mut random = [0u8; 8];
    getrandom::fill(&mut random).map_err(|e| Error::failed(format!("no random numbers: {e}")))?;
    let id: String = random.iter().map(|b| format!("{b:02x}")).collect();
    let begin = begin(&id, secs, &before, &plan.batch);
    eprintln!(
        "Applying; the router restores the old settings unless a new connection confirms within {secs} seconds."
    );
    let sent = router.exec(&begin);
    // The router starts waiting only after `begin` has ended, which can take minutes when it
    // first restores an abandoned change.
    let session = Session {
        router,
        clock,
        id,
        before,
        after: plan.after,
        end: clock.seconds() + secs,
        person,
        blind: blind.unwrap_or(HERE),
    };
    let done = match sent {
        Ok(o) if o.exit == 0 => session.settle(),
        // The agent's refusals, all before it changes anything.
        Ok(o) if (10..=17).contains(&o.exit) => Err(Error::failed(format!(
            "nothing was changed: {}",
            match String::from_utf8_lossy(&o.stderr).trim() {
                "" => format!("the router answered with status {}", o.exit),
                why => why.to_string(),
            }
        ))),
        // The transports report a broken connection as an error, so this is the shell's own
        // status: it was killed, or it could not run the agent. Whether the watchdog was started
        // before that is unknown.
        Ok(o) => session.give_up(
            format!(
                "the router stopped the start of the change (status {})",
                o.exit
            ),
            false,
        ),
        Err(e) if never_ran(&e) => Err(e),
        Err(e) => session.give_up(
            format!("the connection broke while the change was sent: {e}"),
            false,
        ),
    };
    done.map(|()| Some(how))
}

/// Without a terminal, a change that can cut access would be confirmed by nobody.
fn nobody_to_ask(change: &ChangeSet, why: &str) -> Error {
    let mut configs: Vec<&str> = change.ops.iter().map(|o| o.config()).collect();
    configs.sort_unstable();
    configs.dedup();
    Error::need(
        format!(
            "nothing was changed: {why}, so no new connection can show that you can still reach \
             it after a change of {}, and without a terminal nobody can confirm it. Run it in a \
             terminal without --no-input and confirm from a new connection when asked, or run it \
             from another computer",
            configs.join(", ")
        ),
        &["confirmation"],
    )
}

fn begin(id: &str, secs: u64, configs: &Configs, batch: &str) -> Exec {
    let mut argv = vec!["sh", "-c", BOOTSTRAP, "sh", id];
    let secs = secs.to_string();
    argv.push(&secs);
    argv.extend(configs.keys().map(String::as_str));
    Exec::write(argv)
        .stdin(format!("{AGENT}#OPS\n{batch}#END\n"))
        .timeout(AGENT_SECS)
}

/// Errors after which the program cannot have been started.
fn never_ran(e: &Error) -> bool {
    matches!(
        e,
        Error::Ubus {
            code: 2 | 3 | 4 | 6,
            ..
        } | Error::NotSent(_)
            | Error::ReadOnly(_)
            | Error::SignIn(_)
            | Error::IdentityChanged { .. }
            | Error::Usage(_)
            | Error::NeedInput { .. }
    )
}

impl Session<'_> {
    fn ask(&self, command: &str) -> Result<Status> {
        let argv = ["sh", "-c", ASK, "sh", command, &self.id];
        let exec = match command {
            "status" => Exec::read(argv),
            // Without a watchdog, cancelling restores the old settings itself.
            "cancel" => Exec::write(argv).timeout(AGENT_SECS),
            _ => Exec::write(argv),
        };
        Status::parse(&self.router.exec(&exec)?)
    }

    /// The state as a completely new connection sees it.
    fn status(&self) -> Result<Status> {
        self.router.reconnect()?;
        self.ask("status")
    }

    /// Waits until the services run with the new settings, then confirms over a connection that was
    /// made after that. An earlier one could still work thanks to the old settings.
    fn settle(&self) -> Result<()> {
        let mut was_ready = false;
        let mut trouble = "the router did not finish reloading its services".to_string();
        self.clock.sleep(3);
        while self.clock.seconds() < self.end {
            match self.status() {
                Ok(Status::Unknown) => return self.compare(RESTARTED.into()),
                Ok(Status::RolledBack(why)) => return self.undone(why),
                Ok(Status::Committed) => return self.verify(),
                Ok(Status::Ready) if was_ready => match self.reads_back(&self.after) {
                    Ok(None) => return self.vouched(),
                    Ok(Some(place)) => {
                        let why =
                            format!("the router does not have the requested value in {place}");
                        return self.give_up(why, false);
                    }
                    Err(e) => trouble = format!("the new settings could not be read: {e}"),
                },
                Ok(Status::Ready) => {
                    was_ready = true;
                    continue;
                }
                Ok(Status::Prepared | Status::Working) => {}
                // Trying again would count as guessing the password, or would trust a stranger.
                Err(e @ (Error::SignIn(_) | Error::IdentityChanged { .. })) => {
                    return self.give_up(format!("with the new settings {e}"), true);
                }
                Err(e) => trouble = format!("the router could not be reached: {e}"),
            }
            self.clock.sleep(2);
        }
        self.give_up(trouble, true)
    }

    /// Confirms when nobody has to be asked, or when the person says that a new connection works.
    fn vouched(&self) -> Result<()> {
        let Some(person) = self.person else {
            return self.confirm();
        };
        let left = self
            .end
            .saturating_sub(self.clock.seconds())
            .saturating_sub(MARGIN);
        if left < MARGIN {
            let why = "there was no time left to ask whether the router can still be reached";
            return self.give_up(why.into(), false);
        }
        let blind = self.blind;
        let question = format!(
            "The new settings are active. {blind}, so openwrtctl cannot tell whether you can still reach it. Open a NEW connection to the router now: a new SSH \
             session, or LuCI in a new browser tab. This session does not count, because a \
             connection that is already open can keep working. Does the new one work? Type yes \
             within {left} seconds to keep the new settings; anything else, or no answer, brings \
             back the old ones."
        );
        if person.confirms(&question, left) {
            return self.confirm();
        }
        self.give_up(
            "nobody confirmed that the router can still be reached with the new settings".into(),
            false,
        )
    }

    fn confirm(&self) -> Result<()> {
        let mut last = self.ask("confirm");
        let end = self.clock.seconds() + 60;
        loop {
            match last {
                Ok(Status::Committed) => return self.verify(),
                Ok(Status::RolledBack(why)) => return self.undone(why),
                Ok(Status::Unknown) => return self.compare(RESTARTED.into()),
                _ if self.clock.seconds() >= end => break,
                _ => {}
            }
            self.clock.sleep(2);
            last = match self.status() {
                Ok(Status::Ready) => self.ask("confirm"),
                other => other,
            };
        }
        Err(Error::Unreachable(format!(
            "the confirmation was sent, but the router did not answer. Either the new or the old settings are active, never a mixture that nobody checked; see with {}",
            self.how_to_check()
        )))
    }

    /// Waits for the router to restore the old settings and says so only when it has.
    fn give_up(&self, why: String, wait: bool) -> Result<()> {
        if wait {
            let left = self.end.saturating_sub(self.clock.seconds());
            self.clock.sleep(left + 5);
        } else {
            let _ = self.ask("cancel");
        }
        let mut last = String::new();
        while self.clock.seconds() < self.end + RESTORE {
            let late = self.clock.seconds() >= self.end + 20;
            match self.status() {
                Ok(Status::RolledBack(_)) => return self.undone(why),
                Ok(Status::Unknown) => {
                    return self.compare(format!("{why}; the router has the old settings"));
                }
                Ok(Status::Committed) => return self.verify(),
                Ok(Status::Prepared) if self.clock.seconds() >= self.end => {
                    return Err(Error::failed(
                        "nothing was changed: the router never started the change",
                    ));
                }
                // Procd gives up restarting a watchdog that crashed 10 times in an hour. The
                // agent then restores when it is asked to cancel.
                Ok(s @ (Status::Working | Status::Ready)) if late => {
                    last = format!("last seen: {s:?}");
                    if let Ok(Status::RolledBack(_)) = self.ask("cancel") {
                        return self.undone(why);
                    }
                }
                Ok(s) => last = format!("last seen: {s:?}"),
                Err(e) => last = e.to_string(),
            }
            self.clock.sleep(5);
        }
        Err(Error::Unreachable(format!(
            "{why}. The router restores the old settings by itself, but this could not be checked ({last}). Restarting the router also brings them back. Check with {}",
            self.how_to_check()
        )))
    }

    fn undone(&self, why: String) -> Result<()> {
        let _ = self.ask("finish");
        Err(Error::RolledBack(why))
    }

    fn how_to_check(&self) -> String {
        let shows: Vec<String> = self
            .after
            .keys()
            .map(|c| format!("`openwrtctl uci show {c}`"))
            .collect();
        shows.join(", ")
    }

    fn reads_back(&self, wanted: &Configs) -> Result<Option<String>> {
        let ops: Vec<UciOp> = wanted.keys().map(|c| UciOp::remove(c, "")).collect();
        Ok(plan::difference(wanted, &plan::load(self.router, &ops)?))
    }

    fn verify(&self) -> Result<()> {
        let result = self.reads_back(&self.after);
        let _ = self.ask("finish");
        match result {
            Ok(None) => Ok(()),
            Ok(Some(place)) => Err(Error::failed(format!(
                "the change was saved, but {place} already reads differently; somebody else may have changed it. See {}",
                self.how_to_check()
            ))),
            Err(e) => Err(Error::failed(format!(
                "the router reported that the change was saved, but it could not be read back: {e}. See {}",
                self.how_to_check()
            ))),
        }
    }

    /// The router forgot about the change, so only the settings themselves can tell.
    /// For a router that does not know the change (any more). `old`: why it has the old settings.
    fn compare(&self, old: String) -> Result<()> {
        let unknown = |e: Error| {
            Error::failed(format!(
                "the router forgot about the change, probably because it restarted, and its settings could not be read: {e}. See {}",
                self.how_to_check()
            ))
        };
        if self.reads_back(&self.after).map_err(unknown)?.is_none() {
            return Ok(());
        }
        Err(match self.reads_back(&self.before).map_err(unknown)? {
            None => Error::RolledBack(old),
            Some(place) => Error::failed(format!(
                "the router restarted during the change and has neither the old nor the new settings ({place}); see {}",
                self.how_to_check()
            )),
        })
    }
}

#[cfg(test)]
#[path = "session_tests.rs"]
mod tests;
