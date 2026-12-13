//! The audit items. Every `pass` goes through [`Report::pass`], which refuses it when the settings
//! it is based on are not the ones in use.
mod firewall;
mod guest;
mod release;
mod services;
mod signin;
mod wifi;

pub use firewall::services;
pub use release::fetch as fetch_releases;
pub use signin::{dropbear, takes_password, uhttpd};
pub use wifi::{
    Security as WifiSecurity, networks as wifi_networks, security as wifi_security, wps,
};

use super::facts::{Facts, Part};
use super::finding::{Finding, Selection, Status, accepted, quote};
use super::running::Ruleset;
use super::zones::Zones;
use crate::config::Security;
use crate::error::Result;
use crate::firmware::releases::Releases;
use std::net::IpAddr;

/// What is known about the rules the router really uses.
pub enum Running {
    Same,
    Different(String),
    Unknown(String),
}

pub struct Report<'a> {
    pub facts: &'a Facts,
    pub zones: &'a Result<Zones, String>,
    pub running: Running,
    pub client: Option<IpAddr>,
    security: &'a Security,
    selection: &'a Selection,
    findings: Vec<Finding>,
}

/// Runs the chosen checks. `releases` is only called when a release item is chosen.
pub fn run(
    facts: &Facts,
    zones: &Result<Zones, String>,
    security: &Security,
    selection: &Selection,
    releases: &dyn Fn() -> Result<Releases>,
) -> Vec<Finding> {
    let running = match (&facts.ruleset, zones) {
        (Part::Known(text), Ok(z)) => {
            let rules = Ruleset::parse(text);
            let outside = rules.outside();
            match rules.verify(z, facts) {
                Err(_) if !rules.has_fw4() && facts.fw3 != Part::Known(false) => {
                    Running::Unknown(match &facts.fw3 {
                        Part::Known(_) => {
                            "fw3 (iptables) firewall: running rules cannot be compared".into()
                        }
                        other => format!("which firewall the router has: {}", other.reason()),
                    })
                }
                Err(why) => Running::Different(why),
                Ok(()) if outside.is_empty() => Running::Same,
                Ok(()) => Running::Unknown(format!(
                    "rules outside firewall4 send connections elsewhere, in {}",
                    outside
                        .iter()
                        .map(|c| quote(c))
                        .collect::<Vec<_>>()
                        .join(", ")
                )),
            }
        }
        (Part::Known(_), Err(why)) => Running::Unknown(why.clone()),
        (other, _) => Running::Unknown(other.reason()),
    };
    let mut r = Report {
        facts,
        zones,
        running,
        client: facts.session.known().and_then(|s| s.client_address),
        security,
        selection,
        findings: vec![],
    };
    release::check(&mut r, releases);
    firewall::check(&mut r);
    guest::check(&mut r);
    signin::check(&mut r);
    wifi::check(&mut r);
    services::check(&mut r);
    r.findings
}

impl Report<'_> {
    pub fn add(
        &mut self,
        id: &'static str,
        subject: &str,
        status: Status,
        found: impl Into<String>,
        todo: impl Into<String>,
    ) {
        if self.selection.has(id) {
            self.findings.push(Finding {
                id,
                subject: subject.to_string(),
                status,
                found: found.into(),
                todo: todo.into(),
                accepted: accepted(self.security, id, subject),
            });
        }
    }
    pub fn skip(&mut self, id: &'static str, reason: impl AsRef<str>) {
        let found = format!("not checked: {}", reason.as_ref());
        self.add(id, "", Status::Skip, found, "");
    }
    /// Reports that nothing is wrong, judging by these configurations.
    pub fn pass(&mut self, id: &'static str, configs: &[&str], found: &str) {
        match self.doubt(configs) {
            Some(why) => self.skip(id, format!("the settings look right ({found}), but {why}")),
            None => self.add(id, "", Status::Pass, found, ""),
        }
    }
    /// Why the settings may not be what the router does.
    fn doubt(&self, configs: &[&str]) -> Option<String> {
        match &self.facts.staged {
            Part::Known(staged) => {
                if let Some(c) = configs.iter().find(|c| staged.contains(**c)) {
                    return Some(format!("{c} has changes that are not saved yet"));
                }
            }
            other if !configs.is_empty() => {
                return Some(format!(
                    "unsaved changes cannot be ruled out: {}",
                    other.reason()
                ));
            }
            _ => {}
        }
        if !configs.contains(&"firewall") {
            return None;
        }
        if let Part::Unreadable(why) = &self.facts.service_rules {
            return Some(format!("rules that services add cannot be read: {why}"));
        }
        match &self.running {
            Running::Same => None,
            Running::Different(why) => Some(format!("the firewall runs with other rules: {why}")),
            Running::Unknown(why) => Some(format!("the running rules cannot be judged: {why}")),
        }
    }
    /// Whether the item already has a finding.
    pub fn has(&self, id: &str) -> bool {
        self.findings.iter().any(|f| f.id == id)
    }
}
