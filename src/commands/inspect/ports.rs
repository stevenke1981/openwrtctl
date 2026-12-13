//! `ports`: what listens, and who can reach it according to the firewall. "Closed" is only said
//! for what the configuration shows to be closed; everything else is open, restricted or unknown.
use super::ports_fw::{Reach, Verdict, custom_parts, reach};
use super::ports_sock::{Socket, listening};
use super::util::{unreadable, why};
use crate::commands::secure::facts::{Facts, Part};
use crate::commands::secure::running::Ruleset;
use crate::commands::secure::zones::Zones;
use crate::context::Ctx;
use crate::error::Result;
use crate::model::network::{
    Firewall, Iface, Zone, load_interfaces, public_addresses, wan_interfaces, wan_zones,
};
use crate::outcome::{Outcome, safe, table};
use crate::router::{Exec, Router};
use serde::Serialize;
use serde_json::json;
use std::fmt::Write;
use std::net::IpAddr;

#[derive(Debug, clap::Args)]
pub struct Args {}

#[derive(Debug, Clone, Serialize)]
pub struct Entry {
    pub proto: String,
    pub address: Option<String>,
    pub port: u16,
    pub program: String,
    pub pid: Option<u32>,
    /// `loopback`, `all` or `address`.
    pub bind: &'static str,
    /// `router_only`, `internet`, `internet_restricted`, `internet_unknown`, `lan` or `blocked`.
    pub scope: &'static str,
    pub internet: Verdict,
    pub internet_reason: String,
    pub ipv4: Option<Reach>,
    pub ipv6: Option<Reach>,
    /// Zones other than the WAN ones that can reach it.
    pub zones: Vec<String>,
    /// Listed in `security.accepted`.
    pub accepted: bool,
    pub notes: Vec<String>,
}

/// What is known about the firewall around the zone rules.
struct Env<'a> {
    ifaces: &'a [Iface],
    fw: &'a Firewall,
    wan: Vec<&'a Zone>,
    own: Vec<IpAddr>,
    /// Things outside the analysed configuration that can change an answer.
    custom: Vec<String>,
}

fn exposure(
    sock: &Socket,
    env: &Env,
) -> (Verdict, String, Option<Reach>, Option<Reach>, Vec<String>) {
    if sock.loopback() {
        return (
            Verdict::Closed,
            "bound to the loopback address".into(),
            None,
            None,
            vec![],
        );
    }
    if env.wan.is_empty() {
        let r = "no WAN zone could be identified";
        return (Verdict::Unknown, r.into(), None, None, vec![]);
    }
    let mut notes = vec![];
    let mut downgrade_private = false;
    if let Some(a) = sock.address {
        let a = a.to_canonical();
        let iface = env.ifaces.iter().find(|i| i.addresses().any(|x| x == a));
        let by_scope = env
            .ifaces
            .iter()
            .find(|i| !sock.scope.is_empty() && i.device == sock.scope);
        match iface.or(by_scope) {
            None => {
                let r = format!("bound to {a}, which is not an address of a known interface");
                return (Verdict::Unknown, r, None, None, vec![]);
            }
            Some(i) => {
                let in_wan = env
                    .fw
                    .zone_of(i)
                    .iter()
                    .any(|z| env.wan.iter().any(|w| w.name == z.name));
                if !in_wan {
                    downgrade_private = true;
                    notes.push(format!(
                        "bound to {a} on {}: only packets addressed to it can arrive",
                        safe(&i.name)
                    ));
                }
            }
        }
    }
    let (v4, v6) = sock.families();
    let eval = |ipv6: bool| -> Reach {
        let mut worst: Option<Reach> = None;
        for z in &env.wan {
            let mut custom = env.custom.clone();
            custom.extend(custom_parts(env.fw, z));
            let r = reach(env.fw, z, ipv6, &sock.proto, sock.port, &env.own, &custom);
            if worst.as_ref().is_none_or(|w| r.verdict > w.verdict) {
                worst = Some(r);
            }
        }
        worst.unwrap_or_else(|| Reach {
            verdict: Verdict::Unknown,
            reason: "no WAN zone".into(),
        })
    };
    let (r4, r6) = (v4.then(|| eval(false)), v6.then(|| eval(true)));
    let both: Vec<&Reach> = r4.iter().chain(&r6).collect();
    let worst = both
        .iter()
        .max_by_key(|r| r.verdict)
        .map(|r| (r.verdict, r.reason.clone()));
    let (mut verdict, mut reason) =
        worst.unwrap_or((Verdict::Unknown, "no IP version applies".into()));
    if downgrade_private && verdict == Verdict::Open {
        verdict = Verdict::Restricted;
        reason = format!(
            "{reason}, but the socket is bound to a private address of an internal network"
        );
    }
    (verdict, reason, r4, r6, notes)
}

fn zones_reaching(sock: &Socket, env: &Env) -> Vec<String> {
    if sock.loopback() {
        return vec![];
    }
    let addr = sock.address.map(|a| a.to_canonical());
    let (v4, v6) = sock.families();
    env.fw
        .zones
        .iter()
        .filter(|z| !env.wan.iter().any(|w| w.name == z.name))
        .filter(|z| {
            addr.is_none_or(|a| {
                env.ifaces
                    .iter()
                    .any(|i| i.addresses().any(|x| x == a) && z.contains(i))
            })
        })
        .filter(|z| {
            let own = &env.own;
            [(v4, false), (v6, true)].iter().any(|(on, ipv6)| {
                *on && reach(env.fw, z, *ipv6, &sock.proto, sock.port, own, &[]).verdict
                    >= Verdict::Restricted
            })
        })
        .map(|z| z.name.clone())
        .collect()
}

fn is_accepted(accepted: &[String], s: &Socket) -> bool {
    let (tcp_udp, port) = (&s.proto, s.port);
    accepted.iter().any(|a| {
        let a = a.trim().to_lowercase();
        a == format!("{tcp_udp}/{port}")
            || a == format!("{port}/{tcp_udp}")
            || a == port.to_string()
            || (!s.program.is_empty() && a == s.program.to_lowercase())
    })
}

/// `Ok(files)` or the reason they could not be checked.
fn nft_snippets(router: &dyn Router) -> std::result::Result<Vec<String>, String> {
    let argv = [
        "find",
        "/usr/share/nftables.d",
        "/etc/nftables.d",
        "-name",
        "*.nft",
        "-type",
        "f",
    ];
    match router.exec(&Exec::read(argv)) {
        Ok(o) if o.exit == 0 || o.exit == 1 => Ok(o
            .text()
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect()),
        Ok(o) => Err(format!("find exited with status {}", o.exit)),
        Err(e) => Err(e.to_string()),
    }
}

/// Base chains of tables other than `inet fw4` that see traffic for the router (or change where it
/// goes): Docker, iptables-nft, banIP and the like.
pub fn foreign_hooks(ruleset: &str) -> Vec<String> {
    let mut found = vec![];
    let mut table = String::new();
    for line in ruleset.lines().map(str::trim) {
        if let Some(t) = line
            .strip_prefix("table ")
            .and_then(|t| t.strip_suffix(" {"))
        {
            table = t.to_string();
        } else if table != "inet fw4"
            && !table.is_empty()
            && line.starts_with("type ")
            && let Some(hook) = line
                .split_once(" hook ")
                .and_then(|(_, r)| r.split_whitespace().next())
            && matches!(hook, "input" | "prerouting" | "ingress")
        {
            found.push(format!("nftables table {table} (hook {hook})"));
        }
    }
    found
}

/// Why the saved settings may not be what the router does, or `None` when they are.
fn doubt(facts: &Facts) -> Option<String> {
    match &facts.staged {
        Part::Known(staged) => {
            if let Some(c) = ["firewall", "network"]
                .iter()
                .find(|c| staged.contains(**c))
            {
                return Some(format!("{c} has changes that are not saved yet"));
            }
        }
        other => {
            return Some(format!(
                "unsaved changes cannot be ruled out: {}",
                other.reason()
            ));
        }
    }
    if let Part::Unreadable(why) = &facts.service_rules {
        return Some(format!("rules that services add cannot be read: {why}"));
    }
    let zones = match Zones::new(facts) {
        Ok(z) => z,
        Err(why) => {
            return Some(format!(
                "the settings cannot be compared with the running rules: {why}"
            ));
        }
    };
    match &facts.ruleset {
        Part::Known(text) => Ruleset::parse(text)
            .verify(&zones, facts)
            .err()
            .map(|why| format!("the firewall runs with other rules: {why}")),
        other => Some(format!(
            "the running rules cannot be read: {}",
            other.reason()
        )),
    }
}

pub fn run(ctx: &Ctx, _args: &Args) -> Result<Outcome> {
    let r = &*ctx.router;
    let (sockets, listing_notes) = listening(r)?;
    let ifaces = load_interfaces(r);
    let facts = Facts::load(r)?;
    let mut fw = Firewall::load(r);
    if let (Ok(f), Part::Known(installed)) = (&mut fw, &facts.service_rules) {
        // Rules that services and interfaces add by themselves.
        f.sections.extend(
            installed
                .iter()
                .filter(|s| matches!(s.kind.as_str(), "rule" | "redirect"))
                .cloned(),
        );
    }

    let caveats = listing_notes;
    let mut custom = vec![];
    match nft_snippets(r) {
        Ok(files) => custom.extend(files.into_iter().map(|f| format!("nftables file {f}"))),
        Err(e) => custom.push(format!("nftables snippets that could not be checked ({e})")),
    }
    match r.exec(&Exec::read(["nft", "list", "ruleset"])) {
        Ok(o) if o.exit == 0 => custom.extend(foreign_hooks(&o.text())),
        _ => custom.push("other nftables tables could not be checked".into()),
    }
    if let Part::Known(text) = &facts.ruleset {
        custom.extend(
            Ruleset::parse(text)
                .custom()
                .into_iter()
                .map(|c| format!("custom rules in chain {c}")),
        );
    }
    let doubt = doubt(&facts);

    let empty_fw = Firewall::default();
    let ifaces_list: &[Iface] = ifaces.as_deref().unwrap_or_default();
    let fw_ref = fw.as_ref().unwrap_or(&empty_fw);
    let wan = wan_zones(ifaces_list, &fw_ref.zones);
    let own: Vec<IpAddr> = ifaces_list.iter().flat_map(Iface::addresses).collect();
    let env = Env {
        ifaces: ifaces_list,
        fw: fw_ref,
        wan,
        own,
        custom: custom.clone(),
    };

    let unknown_why = match (&ifaces, &fw) {
        _ if doubt.is_some() => doubt,
        (_, Err(e)) if e.is_missing() => Some("there is no firewall configuration on this router, so nothing is known to filter traffic".to_string()),
        (_, Err(e)) => Some(format!("the firewall configuration {}", why(e))),
        (Err(e), _) => Some(format!("the interfaces {}", why(e))),
        _ => None,
    };

    let mut entries: Vec<Entry> = sockets
        .iter()
        .map(|s| {
            let (internet, reason, ipv4, ipv6, notes) = match &unknown_why {
                Some(w) if !s.loopback() => (Verdict::Unknown, w.clone(), None, None, vec![]),
                _ => exposure(s, &env),
            };
            let zones = if unknown_why.is_some() {
                vec![]
            } else {
                zones_reaching(s, &env)
            };
            let scope = if s.loopback() {
                "router_only"
            } else {
                match internet {
                    Verdict::Open => "internet",
                    Verdict::Restricted => "internet_restricted",
                    Verdict::Unknown => "internet_unknown",
                    Verdict::Closed if zones.is_empty() => "blocked",
                    Verdict::Closed => "lan",
                }
            };
            Entry {
                proto: s.proto.clone(),
                address: s.address.map(|a| a.to_string()),
                port: s.port,
                program: s.program.clone(),
                pid: s.pid,
                bind: if s.loopback() {
                    "loopback"
                } else if s.address.is_some() {
                    "address"
                } else {
                    "all"
                },
                scope,
                internet,
                internet_reason: reason,
                ipv4,
                ipv6,
                zones,
                accepted: is_accepted(&ctx.config.security.accepted, s),
                notes,
            }
        })
        .collect();
    entries.sort_by(|a, b| {
        b.internet
            .cmp(&a.internet)
            .then(a.port.cmp(&b.port))
            .then(a.proto.cmp(&b.proto))
    });

    let wan_ifaces = wan_interfaces(ifaces_list, &fw_ref.zones);
    let public = public_addresses(&wan_ifaces);
    let has4 = public.iter().any(IpAddr::is_ipv4);
    let has6 = public.iter().any(IpAddr::is_ipv6);
    let needs =
        |e: &&Entry| e.internet >= Verdict::Unknown && e.scope != "router_only" && !e.accepted;
    let attention = entries.iter().filter(needs).count();
    let count = |v: Verdict| {
        entries
            .iter()
            .filter(|e| e.internet == v && e.scope != "router_only")
            .count()
    };

    let mut t = format!(
        "{} listening socket(s): {} reachable from the internet, {} from some senders, {} unknown, {} not reachable from it.\n",
        entries.len(),
        count(Verdict::Open),
        count(Verdict::Restricted),
        count(Verdict::Unknown),
        entries
            .iter()
            .filter(|e| e.internet == Verdict::Closed || e.scope == "router_only")
            .count()
    );
    let mut rows = vec![
        ["PORT", "LISTENING ON", "PROGRAM", "REACHABLE FROM"]
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
    ];
    for e in &entries {
        let mut from = match e.scope {
            "router_only" => "this router only".to_string(),
            "internet" => "INTERNET".to_string(),
            "internet_restricted" => "internet (some senders)".to_string(),
            "internet_unknown" => "internet UNKNOWN".to_string(),
            "blocked" => "nowhere (blocked by the firewall)".to_string(),
            _ => "not the internet".to_string(),
        };
        if !e.zones.is_empty() {
            from += &format!(", LAN: {}", e.zones.join(", "));
        }
        if e.accepted {
            from += " [accepted]";
        }
        rows.push(vec![
            format!("{}/{}", e.proto, e.port),
            e.address.clone().unwrap_or_else(|| "all addresses".into()),
            if e.program.is_empty() {
                "unknown".into()
            } else {
                e.program.clone()
            },
            from,
        ]);
    }
    t += &table(&rows);
    for e in entries
        .iter()
        .filter(|e| e.internet >= Verdict::Unknown && e.scope != "router_only")
    {
        let _ = writeln!(t, "  {}/{}: {}", e.proto, e.port, safe(&e.internet_reason));
        for n in &e.notes {
            let _ = writeln!(t, "    note: {n}");
        }
        let family_note = |reach: &Option<Reach>, label: &str| {
            reach
                .as_ref()
                .filter(|r| r.verdict >= Verdict::Restricted)
                .map(|r| format!("    {label}: {}\n", safe(&r.reason)))
        };
        if e.ipv4
            .as_ref()
            .zip(e.ipv6.as_ref())
            .is_some_and(|(a, b)| a.verdict != b.verdict)
        {
            t += &family_note(&e.ipv4, "IPv4").unwrap_or_default();
            t += &family_note(&e.ipv6, "IPv6").unwrap_or_default();
        }
    }
    if !wan_ifaces.is_empty() {
        if !has4
            && entries.iter().any(|e| {
                e.ipv4
                    .as_ref()
                    .is_some_and(|r| r.verdict >= Verdict::Restricted)
            })
        {
            t += "The WAN has no public IPv4 address: IPv4 exposure above applies to the upstream network, not necessarily the whole internet.\n";
        }
        if !has6 {
            t += "The WAN has no public IPv6 address.\n";
        }
    }
    for c in &caveats {
        let _ = writeln!(t, "Note: {c}.");
    }
    if !custom.is_empty() {
        let _ = writeln!(
            t,
            "Note: {}; a port shown as not reachable may still be open, so those show as unknown.",
            custom.join(", ")
        );
    }
    if attention > 0 {
        let _ = writeln!(
            t,
            "{attention} socket(s) need a look. Intended ones can be listed in security.accepted."
        );
    }

    let data = json!({
        "sockets": entries,
        "wan_zones": env.wan.iter().map(|z| z.name.clone()).collect::<Vec<_>>(),
        "wan_public": {"ipv4": has4, "ipv6": has6},
        "firewall": match &fw { Ok(_) => json!("read"), Err(e) => unreadable(e) },
        "custom": custom,
        "notes": caveats,
    });
    Ok(Outcome::new(data, t).with_exit(u8::from(attention > 0)))
}

#[cfg(test)]
#[path = "ports_tests.rs"]
mod tests;
