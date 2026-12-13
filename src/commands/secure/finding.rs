//! What the audit reports, and which items there are.
use crate::config::Security;
use crate::error::{Error, Result};
use crate::outcome::safe;
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Fail,
    Warn,
    /// Could not be checked. Never the same as `Pass`.
    Skip,
    /// For the owner to judge: there is no right answer.
    Info,
    Pass,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub id: &'static str,
    /// The rule, network or program this is about, as the router names it. Empty: the item itself.
    pub subject: String,
    pub status: Status,
    /// What was found. Names in it are already quoted and escaped.
    pub found: String,
    /// What to do. Empty when there is nothing to do.
    pub todo: String,
    /// Listed in `security.accepted`: shown, but it does not count.
    pub accepted: bool,
}

impl Finding {
    /// Identifies the finding from one run to the next.
    pub fn key(&self) -> String {
        match self.subject.as_str() {
            "" => self.id.to_string(),
            s => format!("{}:{s}", self.id),
        }
    }
    /// Whether the finding needs the owner: a failure, a warning or an item that could not be
    /// checked, unless it was accepted.
    pub fn counts(&self) -> bool {
        matches!(self.status, Status::Fail | Status::Warn | Status::Skip) && !self.accepted
    }
}

/// A name from the router inside a sentence. It can neither break the line nor end the quotes.
pub fn quote(name: &str) -> String {
    format!("\"{}\"", safe(name).replace('"', "\\\""))
}

/// Every item with its group. `--only` and `--skip` take both.
pub const ITEMS: &[(&str, &str)] = &[
    ("release-support", "release"),
    ("release-update", "release"),
    ("firewall-running", "firewall"),
    ("firewall-custom", "firewall"),
    ("wan-input", "firewall"),
    ("wan-forward", "firewall"),
    ("wan-lan", "firewall"),
    ("wan-ssh", "firewall"),
    ("wan-web", "firewall"),
    ("wan-dns", "firewall"),
    ("wan-port", "firewall"),
    ("port-forward", "firewall"),
    ("guest-network", "firewall"),
    ("root-password", "sign-in"),
    ("accounts", "sign-in"),
    ("ssh-password", "sign-in"),
    ("ssh-keys", "sign-in"),
    ("web-https", "sign-in"),
    ("sign-in-failures", "sign-in"),
    ("sign-in-unexpected", "sign-in"),
    ("wifi-encryption", "wifi"),
    ("wifi-mfp", "wifi"),
    ("wifi-wps", "wifi"),
    ("wifi-key", "wifi"),
    ("upnp", "services"),
    ("dns-rebind", "services"),
    ("risky-services", "services"),
    ("startup", "services"),
    ("cron", "services"),
];

pub fn group(id: &str) -> &'static str {
    ITEMS.iter().find(|(i, _)| *i == id).map_or("", |(_, g)| g)
}

/// Which items were asked for.
#[derive(Debug, Clone, Default)]
pub struct Selection {
    only: Vec<String>,
    skip: Vec<String>,
}

impl Selection {
    /// An unknown name is an error: `--only tpyo` must not end in "nothing found".
    pub fn new(only: &[String], skip: &[String]) -> Result<Self> {
        for name in only.iter().chain(skip) {
            if !ITEMS.iter().any(|(id, group)| name == id || name == group) {
                let mut known: Vec<&str> =
                    vec!["release", "firewall", "sign-in", "wifi", "services"];
                known.extend(ITEMS.iter().map(|(id, _)| *id));
                return Err(Error::Usage(format!(
                    "there is no audit item {name:?}; known are {}",
                    known.join(", ")
                )));
            }
        }
        let selection = Selection {
            only: only.to_vec(),
            skip: skip.to_vec(),
        };
        if !ITEMS.iter().any(|(id, _)| selection.has(id)) {
            return Err(Error::Usage("--only and --skip leave no item".into()));
        }
        Ok(selection)
    }
    pub fn has(&self, id: &str) -> bool {
        let named = |list: &[String]| list.iter().any(|n| n == id || n == group(id));
        (self.only.is_empty() || named(&self.only)) && !named(&self.skip)
    }
}

/// Whether the owner declared this finding intended: by item (`upnp`), by item and subject
/// (`port-forward:Web server`) or, for rules and forwards, by name alone.
pub fn accepted(security: &Security, id: &str, subject: &str) -> bool {
    let named_rule = matches!(
        id,
        "wan-ssh" | "wan-web" | "wan-dns" | "wan-port" | "port-forward"
    );
    security.accepted.iter().any(|entry| {
        entry == id
            || !subject.is_empty()
                && (entry.strip_prefix(id).and_then(|r| r.strip_prefix(':')) == Some(subject)
                    || named_rule && entry == subject)
    })
}

pub fn render(findings: &[Finding]) -> String {
    let mut sorted: Vec<&Finding> = findings.iter().collect();
    sorted.sort_by_key(|f| (f.accepted, f.status));
    let mut out = String::new();
    for f in sorted {
        let status = match (f.accepted, f.status) {
            (true, _) => "accepted",
            (_, Status::Pass) => "pass",
            (_, Status::Info) => "info",
            (_, Status::Warn) => "WARN",
            (_, Status::Fail) => "FAIL",
            (_, Status::Skip) => "skip",
        };
        let subject = match f.subject.as_str() {
            "" => String::new(),
            s => format!(" {}", quote(s)),
        };
        out += &format!("{status:<9} {}{subject}: {}\n", f.id, safe(&f.found));
        if !f.todo.is_empty() && !f.accepted && f.status != Status::Pass {
            out += &format!("{:<9} -> {}\n", "", safe(&f.todo));
        }
    }
    let count = |s| {
        findings
            .iter()
            .filter(|f| !f.accepted && f.status == s)
            .count()
    };
    out += &format!(
        "\n{} failed, {} warnings, {} not checked, {} to review, {} passed, {} accepted\n",
        count(Status::Fail),
        count(Status::Warn),
        count(Status::Skip),
        count(Status::Info),
        count(Status::Pass),
        findings.iter().filter(|f| f.accepted).count()
    );
    match count(Status::Skip) {
        0 => {}
        1 => out += "The audit is incomplete: 1 item was not checked.\n",
        n => out += &format!("The audit is incomplete: {n} items were not checked.\n"),
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(l: &[&str]) -> Vec<String> {
        l.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn a_selection_takes_items_and_groups() {
        let s = Selection::new(&names(&["firewall"]), &names(&["wan-dns"])).unwrap();
        assert!(s.has("wan-ssh") && !s.has("wan-dns") && !s.has("upnp"));
        assert!(Selection::new(&[], &[]).unwrap().has("upnp"));
        for bad in [["wan-shh"], ["Firewall"], [""]] {
            assert_eq!(
                Selection::new(&names(&bad), &[]).unwrap_err().exit_code(),
                2
            );
            assert!(Selection::new(&[], &names(&bad)).is_err());
        }
        assert!(Selection::new(&names(&["wifi"]), &names(&["wifi"])).is_err());
    }

    #[test]
    fn accepting_is_exact() {
        let s = |l: &[&str]| Security {
            accepted: names(l),
            ..Default::default()
        };
        assert!(accepted(&s(&["upnp"]), "upnp", ""));
        assert!(accepted(&s(&["Web"]), "port-forward", "Web"));
        assert!(accepted(&s(&["port-forward:Web"]), "port-forward", "Web"));
        assert!(!accepted(&s(&["Web"]), "port-forward", "Web 2"));
        assert!(!accepted(&s(&["port-forward:Web"]), "wan-ssh", "Web"));
        // The name of a Wi-Fi network or a program is not the name of a rule.
        assert!(!accepted(&s(&["Cafe"]), "wifi-encryption", "Cafe"));
        assert!(accepted(
            &s(&["wifi-encryption:Cafe"]),
            "wifi-encryption",
            "Cafe"
        ));
        assert!(!accepted(&s(&[""]), "upnp", ""));
    }

    #[test]
    fn a_name_cannot_forge_a_finding() {
        let name = "x\" ok\nFAIL      root-password: none\u{1b}[2J";
        let text = render(&[Finding {
            id: "wifi-encryption",
            subject: name.into(),
            status: Status::Pass,
            found: format!("{} uses WPA2", quote(name)),
            todo: String::new(),
            accepted: false,
        }]);
        assert_eq!(
            text.lines().filter(|l| l.starts_with("FAIL")).count(),
            0,
            "{text}"
        );
        assert!(
            !text.contains('\u{1b}') && text.contains("x\\\" ok\\nFAIL"),
            "{text}"
        );
    }
}
