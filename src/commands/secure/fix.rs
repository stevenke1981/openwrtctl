//! `audit fix`: plans changes that have one right answer and refuses those that could cut off the
//! owner. The applier undoes a change set when the router cannot be reached any more; the refusals
//! here are for what that check cannot see.
mod connection;
mod firewall;

use super::audit::{audit, exit};
use super::checks::{self, WifiSecurity};
use super::facts::{Facts, Part};
use super::finding::{Finding, Selection, accepted, quote, render};

use super::rules::Place;
use super::zones::{Path, Zones};
use crate::apply::{ChangeSet, UciOp};
use crate::config::Transport;
use crate::context::Ctx;
use crate::error::{Error, Result};
use crate::firmware::releases::Releases;
use crate::model::uci::{self, Section};
use crate::outcome::{Outcome, safe};
use crate::router::{Exec, Router};
use serde::Serialize;
use serde_json::json;
use std::net::IpAddr;

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Change {
    pub item: &'static str,
    pub subject: String,
    pub config: &'static str,
    #[serde(skip)]
    place: Place,
    pub option: &'static str,
    pub old: Option<String>,
    /// `None` removes the option.
    pub new: Option<String>,
}

impl Change {
    fn line(&self) -> String {
        let show = |v: &Option<String>| v.as_ref().map_or("(not set)".into(), |v| safe(v));
        let subject = match self.subject.as_str() {
            "" => String::new(),
            s => format!(" {}", quote(s)),
        };
        format!(
            "  {}{subject}: {}.{}.{}: {} -> {}\n",
            self.item,
            self.config,
            safe(&self.place.section),
            self.option,
            show(&self.old),
            show(&self.new)
        )
    }
    fn op(&self) -> UciOp {
        let config = self.config.to_string();
        let section = self.place.section.clone();
        match &self.new {
            Some(v) => UciOp::Set {
                config,
                section,
                option: self.option.to_string(),
                value: v.clone().into(),
            },
            None => UciOp::Delete {
                config,
                section,
                option: Some(self.option.to_string()),
            },
        }
    }
    /// The value now. Looked up by position, since names of anonymous sections follow the content.
    fn current(&self, sections: &[Section]) -> Result<Option<String>> {
        let mut same = sections.iter().filter(|s| s.kind == self.place.kind);
        let section = same
            .nth(self.place.index)
            .ok_or_else(|| Error::failed(format!("a section of {} disappeared", self.config)))?;
        Ok(section.get(self.option).map(str::to_string))
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Refusal {
    pub item: &'static str,
    pub subject: String,
    pub reason: String,
}

struct Plan<'a> {
    ctx: &'a Ctx,
    facts: &'a Facts,
    items: &'a Selection,
    changes: Vec<Change>,
    refused: Vec<Refusal>,
    notes: Vec<String>,
}

impl Plan<'_> {
    fn wanted(&self, item: &str, subject: &str) -> bool {
        self.items.has(item) && !accepted(&self.ctx.config.security, item, subject)
    }
    fn refuse(&mut self, item: &'static str, subject: &str, reason: impl Into<String>) {
        if self.wanted(item, subject) {
            self.refused.push(Refusal {
                item,
                subject: subject.to_string(),
                reason: reason.into(),
            });
        }
    }
    fn set(
        &mut self,
        item: &'static str,
        subject: &str,
        config: &'static str,
        section: &Section,
        option: &'static str,
        new: Option<&str>,
    ) {
        let mut same = self.facts.sections(config, &section.kind).into_iter();
        let Some(index) = same.position(|s| s.name == section.name) else {
            return;
        };
        if self.wanted(item, subject) {
            self.changes.push(Change {
                item,
                subject: subject.to_string(),
                config,
                place: Place {
                    section: section.name.clone(),
                    kind: section.kind.clone(),
                    index,
                },
                option,
                old: section.get(option).map(str::to_string),
                new: new.map(str::to_string),
            });
        }
    }
    /// Turns the changes of one configuration into refusals.
    fn withdraw(&mut self, config: &str, reason: &str) {
        let (drop, keep) = self.changes.drain(..).partition(|c| c.config == config);
        self.changes = keep;
        let drop: Vec<Change> = drop;
        for c in drop {
            let known = |r: &Refusal| r.item == c.item && r.subject == c.subject;
            if !self.refused.iter().any(known) {
                self.refuse(c.item, &c.subject, reason);
            }
        }
    }
    fn has(&self, config: &str) -> bool {
        self.changes.iter().any(|c| c.config == config)
    }
}

/// Titles in the order in which the change sets are applied: SSH last.
const SETS: &[(&str, &str)] = &[
    ("firewall", "Close what the internet can reach"),
    ("dhcp", "Reject DNS answers with local addresses"),
    ("upnpd", "Let devices open ports for themselves only"),
    ("uhttpd", "Send http visitors of the web interface to https"),
    ("wireless", "Use strong Wi-Fi encryption without WPS"),
    ("dropbear", "Accept only keys over SSH"),
];

fn plan<'a>(
    ctx: &'a Ctx,
    facts: &'a Facts,
    zones: &Result<Zones, String>,
    items: &'a Selection,
) -> Result<Plan<'a>> {
    let mut p = Plan {
        ctx,
        facts,
        items,
        changes: vec![],
        refused: vec![],
        notes: vec![],
    };
    let client = facts.session.known().and_then(|s| s.client_address);
    if let Ok(zones) = zones {
        firewall::plan(&mut p, zones, client);
        if p.has("firewall") {
            let risk = match zones.path(client) {
                Path::Risky(why) => Some(why),
                Path::Local { interface, .. } => {
                    let mut all = zones.interfaces.iter();
                    let device = all.find(|i| i.name == interface).map_or("", |i| &i.device);
                    connection::bridged_vpn(&p, device)?
                }
            };
            if let Some(why) = risk {
                p.withdraw(
                    "firewall",
                    &format!("{why}; do this from the local network"),
                );
            }
        }
    }
    web(&mut p);
    for s in facts.sections("dhcp", "dnsmasq") {
        if s.flag("rebind_protection") != Some(false) {
            continue;
        }
        let host = facts.session.known().map_or("", |s| s.host.as_str());
        let local = [".lan", ".local", ".home.arpa"]
            .iter()
            .any(|d| host.ends_with(d));
        if host.contains('.') && host.parse::<IpAddr>().is_err() && !local {
            let why = format!(
                "{} may stop resolving; connect by address first",
                quote(host)
            );
            p.refuse("dns-rebind", "", why);
        } else {
            p.set("dns-rebind", "", "dhcp", s, "rebind_protection", Some("1"));
        }
    }
    for s in facts.sections("upnpd", "upnpd") {
        if s.flag("enabled") != Some(false) && s.flag("secure_mode") == Some(false) {
            p.set("upnp", "", "upnpd", s, "secure_mode", Some("1"));
        }
    }
    wifi(&mut p, client)?;
    ssh(&mut p)?;
    for (config, _) in SETS {
        let why = match &facts.staged {
            Part::Known(staged) if !staged.contains(*config) => continue,
            Part::Known(_) => format!("{config} has unsaved changes by someone else"),
            other => format!("unsaved changes cannot be ruled out: {}", other.reason()),
        };
        p.withdraw(config, &why);
    }
    Ok(p)
}

fn web(p: &mut Plan) {
    for (s, plain, tls, redirect) in checks::uhttpd(p.facts) {
        if !plain || !tls || redirect {
            continue;
        }
        let http = &p.ctx.config.http;
        let ports: Vec<u16> = s
            .list("listen_https")
            .iter()
            .filter_map(|l| l.rsplit(':').next()?.parse().ok())
            .collect();
        let sockets = p.facts.sockets.known().into_iter().flatten();
        let works = sockets
            .filter(|k| !k.udp && k.program == "uhttpd")
            .any(|k| ports.contains(&k.port));
        if p.ctx.config.router.transport == Transport::Http
            && !http.url.is_empty()
            && !http.url.to_lowercase().starts_with("https://")
        {
            let why = "this very connection uses http; change `http.url` to https first";
            p.refuse("web-https", &s.name, why);
        } else if !works {
            let why = "https does not answer on this router yet; install the package luci-ssl";
            p.refuse("web-https", &s.name, why);
        } else {
            p.set(
                "web-https",
                &s.name,
                "uhttpd",
                s,
                "redirect_https",
                Some("1"),
            );
        }
    }
}

fn wifi(p: &mut Plan, client: Option<IpAddr>) -> Result<()> {
    let Some(all) = p.facts.config("wireless").known() else {
        return Ok(());
    };
    let mut strong = None;
    for s in checks::wifi_networks(all) {
        let ssid = s.get("ssid").unwrap_or(&s.name).to_string();
        if checks::wps(s) {
            for option in ["wps_pushbutton", "wps_label"] {
                if s.flag(option) == Some(true) {
                    p.set("wifi-wps", &ssid, "wireless", s, option, Some("0"));
                }
            }
            if s.get("wps_config").is_some() {
                p.set("wifi-wps", &ssid, "wireless", s, "wps_config", None);
            }
        }
        let kind = checks::wifi_security(s);
        if !matches!(
            kind,
            WifiSecurity::Open | WifiSecurity::Wep | WifiSecurity::Old
        ) {
            continue;
        }
        let key = s.get("key").unwrap_or_default();
        let hex = key.len() == 64 && key.bytes().all(|b| b.is_ascii_hexdigit());
        let usable = kind != WifiSecurity::Wep && (hex || (8..=63).contains(&key.len()));
        let encryption = s.get("encryption").unwrap_or_default().to_lowercase();
        let accounts = encryption.starts_with("wpa") && !encryption.contains("psk");
        // A key left over from before is unknown to the devices on an open network, and the
        // network may be open on purpose.
        let unused = kind == WifiSecurity::Open;
        if unused || !usable || accounts || !matches!(s.get("mode"), None | Some("ap")) {
            let why = "it needs a new password, which only you can choose";
            p.refuse("wifi-encryption", &ssid, why);
            continue;
        }
        if !p.wanted("wifi-encryption", &ssid) {
            continue;
        }
        // WPA3 needs a hostapd that was built with it, and a passphrase.
        let target = match strong {
            Some(t) => t,
            None => {
                let sae = p.ctx.router.exec(&Exec::read(["hostapd", "-vsae"]));
                let t = if sae.is_ok_and(|o| o.exit == 0) {
                    "sae-mixed"
                } else {
                    "psk2"
                };
                *strong.insert(t)
            }
        };
        let target = if hex || s.flag("ieee80211r") == Some(true) {
            "psk2"
        } else {
            target
        };
        p.set(
            "wifi-encryption",
            &ssid,
            "wireless",
            s,
            "encryption",
            Some(target),
        );
    }
    if p.has("wireless")
        && let Err(why) = connection::wired(p, all, client)?
    {
        p.withdraw("wireless", &why);
    }
    Ok(())
}

fn ssh(p: &mut Plan) -> Result<()> {
    const ID: &str = "ssh-password";
    let open: Vec<&Section> = checks::dropbear(p.facts)
        .into_iter()
        .filter(|s| checks::takes_password(s).0)
        .collect();
    if open.is_empty() || !p.wanted(ID, "") {
        return Ok(());
    }
    match connection::signed_in_with_key(p)? {
        Err(why) => p.refuse(ID, "", why),
        Ok(()) => {
            for s in open {
                for option in ["PasswordAuth", "RootPasswordAuth"] {
                    if s.flag(option) != Some(false) {
                        p.set(ID, "", "dropbear", s, option, Some("0"));
                    }
                }
            }
        }
    }
    Ok(())
}

pub fn run(
    ctx: &Ctx,
    items: &Selection,
    dry_run: bool,
    releases: &dyn Fn() -> Result<Releases>,
) -> Result<Outcome> {
    let router = ctx.router.as_ref();
    let before = audit(ctx, router, items, releases)?;
    let p = plan(ctx, &before.facts, &before.zones, items)?;
    let mut text = String::new();
    if p.changes.is_empty() {
        text += "Nothing to change automatically.\n";
    } else {
        text += "Changes:\n";
        p.changes.iter().for_each(|c| text += &c.line());
    }
    if !p.notes.is_empty() {
        text += "Note:\n";
        p.notes.iter().for_each(|n| text += &format!("  {n}\n"));
    }
    if !p.refused.is_empty() {
        text += "Left alone:\n";
        for r in &p.refused {
            let subject = if r.subject.is_empty() {
                String::new()
            } else {
                format!(" {}", quote(&r.subject))
            };
            text += &format!("  {}{subject}: {}\n", r.item, r.reason);
        }
    }
    let result = |applied: bool, findings: &[Finding], text: String| {
        let data = json!({
            "dry_run": dry_run,
            "applied": applied,
            "changes": p.changes,
            "refused": p.refused,
            "notes": p.notes,
            "findings": findings,
        });
        let text = format!("{text}\n{}", render(findings));
        Outcome::new(data, text).with_exit(exit(findings))
    };
    if dry_run || p.changes.is_empty() {
        return Ok(result(false, &before.findings, text));
    }
    let count = p.changes.len();
    ctx.confirm(&format!("{text}Apply {count} changes?"))?;
    apply(ctx, router, &p.changes)?;
    let after = audit(ctx, router, items, releases)?;
    Ok(result(true, &after.findings, text))
}

fn apply(ctx: &Ctx, router: &dyn Router, changes: &[Change]) -> Result<()> {
    let mut done: Vec<&str> = vec![];
    for (config, title) in SETS {
        let set: Vec<&Change> = changes.iter().filter(|c| c.config == *config).collect();
        if set.is_empty() {
            continue;
        }
        one(ctx, router, config, title, &set).map_err(|e| {
            let already = match done.is_empty() {
                true => "nothing was changed before".to_string(),
                false => format!("already done: {}", done.join("; ")),
            };
            match e {
                Error::RolledBack(m) => Error::RolledBack(format!("{title}: {m} ({already})")),
                Error::Failed(m) => Error::Failed(format!("{title}: {m} ({already})")),
                e if done.is_empty() => e,
                e => Error::Failed(format!("{title}: {e} ({already})")),
            }
        })?;
        done.push(title);
    }
    Ok(())
}

fn one(ctx: &Ctx, router: &dyn Router, config: &str, title: &str, set: &[&Change]) -> Result<()> {
    // The question may have been open for a while.
    let now = uci::load(router, config)?;
    for c in set {
        if c.current(&now)? != c.old {
            return Err(Error::failed(format!(
                "{config} was changed in the meantime; run the audit again"
            )));
        }
    }
    let ops = set.iter().map(|c| c.op()).collect();
    ctx.applier.apply(router, &ChangeSet::new(title, ops))?;
    let now = uci::load(router, config)?;
    for c in set {
        if c.current(&now)? != c.new {
            return Err(Error::failed(format!(
                "{config}: {} does not have the new value; check the router",
                c.option
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "fix_tests.rs"]
mod tests;
