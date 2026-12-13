//! Whether the firewall lets traffic from a zone reach a socket on the router itself. The rule is
//! simple: say `Open` or `Closed` only for what is fully understood. Anything else (ipsets, raw
//! nftables, negations, unknown options) is `Unknown`, and a rule that only matches some senders
//! is `Restricted`.
use crate::config::{is_public, parse_network};
use crate::model::network::{Firewall, Zone};
use crate::model::uci::Section;
use serde::Serialize;
use std::net::IpAddr;

/// Ordered by how much attention it needs: the maximum of several verdicts is the worst one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Closed,
    Unknown,
    /// Some senders can reach it, e.g. only certain source addresses.
    Restricted,
    Open,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Reach {
    pub verdict: Verdict,
    pub reason: String,
}

impl Reach {
    fn new(verdict: Verdict, reason: impl Into<String>) -> Self {
        Reach {
            verdict,
            reason: reason.into(),
        }
    }
}

enum Hit {
    Skip,
    Match { restricted: bool },
    Unknown(String),
}

/// Options this module does not model. A rule that otherwise matches and has one of them is
/// `Unknown`.
const OPAQUE: [&str; 9] = [
    "ipset",
    "mark",
    "set_mark",
    "set_xmark",
    "extra",
    "helper",
    "device",
    "dscp",
    "direction",
];
const TIMED: [&str; 7] = [
    "weekdays",
    "monthdays",
    "start_time",
    "stop_time",
    "start_date",
    "stop_date",
    "utc_time",
];

fn name_of(s: &Section) -> String {
    s.get("name").map_or_else(|| s.name.clone(), str::to_string)
}

fn family_ok(s: &Section, ipv6: bool) -> bool {
    match s.get("family").map(str::to_lowercase).as_deref() {
        Some("ipv4" | "inet" | "4") => !ipv6,
        Some("ipv6" | "inet6" | "6") => ipv6,
        _ => true,
    }
}

/// `Some(true)` when the rule applies to `proto`, `None` when it cannot be told.
fn proto_ok(s: &Section, proto: &str) -> Option<bool> {
    let words = s.list("proto");
    if words.is_empty() {
        return Some(true);
    }
    let mut hit = false;
    for w in words {
        match w.to_lowercase().as_str() {
            "tcp" | "6" => hit |= proto == "tcp",
            "udp" | "17" => hit |= proto == "udp",
            "tcpudp" | "all" | "any" | "*" => hit = true,
            w if w.starts_with('!') => return None,
            _ => {}
        }
    }
    Some(hit)
}

/// Whether `port` is in a list such as `22 80 1000-2000`. `None` for what cannot be read.
fn port_in(words: &[&str], port: u16) -> Option<bool> {
    let mut hit = false;
    for w in words {
        if w.starts_with('!') {
            return None;
        }
        let range = w.split_once(['-', ':']);
        let (lo, hi) = match range {
            Some((a, b)) => (a.parse::<u16>().ok()?, b.parse::<u16>().ok()?),
            None => {
                let p = w.parse::<u16>().ok()?;
                (p, p)
            }
        };
        hit |= (lo..=hi).contains(&port);
    }
    Some(hit)
}

/// Sources a rule is limited to. `Skip` when none of them can be on the internet.
fn sources(s: &Section, ipv6: bool) -> Result<bool, Hit> {
    let words = s.list("src_ip");
    if words.is_empty() {
        return Ok(false);
    }
    let mut any = false;
    let mut possible = false;
    for w in words {
        if w.starts_with('!') {
            return Err(Hit::Unknown(format!(
                "rule {} excludes source addresses",
                name_of(s)
            )));
        }
        let Ok(net) = parse_network(w) else {
            return Err(Hit::Unknown(format!(
                "rule {} limits sources by {w:?}, which is not an address",
                name_of(s)
            )));
        };
        if net.addr().is_ipv6() != ipv6 {
            continue;
        }
        any = true;
        possible |= is_public(net.addr()) || is_public(net.broadcast());
    }
    if !any || !possible {
        return Err(Hit::Skip);
    }
    Ok(true)
}

fn restricted_by_others(s: &Section, redirect: bool) -> bool {
    let keys: &[&str] = if redirect {
        &["src_mac", "src_port", "src_dip"]
    } else {
        &["src_mac", "src_port", "dest_ip", "src_dip"]
    };
    keys.iter().any(|k| s.get(k).is_some_and(|v| !v.is_empty()))
        || TIMED.iter().any(|k| s.get(k).is_some())
}

fn opaque(s: &Section) -> Option<&'static str> {
    OPAQUE
        .iter()
        .copied()
        .find(|k| s.get(k).is_some_and(|v| !v.is_empty()))
}

fn input_rule(s: &Section, zone: &Zone, ipv6: bool, proto: &str, port: u16) -> Hit {
    if s.flag("enabled") == Some(false) {
        return Hit::Skip;
    }
    if !s.list("src").iter().any(|z| *z == zone.name || *z == "*") {
        return Hit::Skip;
    }
    if s.get("dest").is_some_and(|d| !d.is_empty()) || !family_ok(s, ipv6) {
        return Hit::Skip;
    }
    match proto_ok(s, proto) {
        Some(false) => return Hit::Skip,
        None => {
            return Hit::Unknown(format!(
                "rule {} has a protocol list that is not understood",
                name_of(s)
            ));
        }
        Some(true) => {}
    }
    let ports = s.list("dest_port");
    if !ports.is_empty() {
        match port_in(&ports, port) {
            Some(false) => return Hit::Skip,
            Some(true) => {}
            None => {
                return Hit::Unknown(format!(
                    "rule {} has a port list that is not understood",
                    name_of(s)
                ));
            }
        }
    }
    let by_source = match sources(s, ipv6) {
        Ok(r) => r,
        Err(h) => return h,
    };
    if let Some(o) = opaque(s) {
        return Hit::Unknown(format!(
            "rule {} uses {o}, which is not analysed",
            name_of(s)
        ));
    }
    Hit::Match {
        restricted: by_source || restricted_by_others(s, false),
    }
}

/// A port forward from `zone` to a port of the router itself.
fn local_redirect(
    s: &Section,
    zone: &Zone,
    ipv6: bool,
    proto: &str,
    port: u16,
    own: &[IpAddr],
) -> Hit {
    if s.flag("enabled") == Some(false)
        || !s
            .get("target")
            .unwrap_or("DNAT")
            .eq_ignore_ascii_case("DNAT")
    {
        return Hit::Skip;
    }
    if !s.list("src").iter().any(|z| *z == zone.name || *z == "*") {
        return Hit::Skip;
    }
    let dest_ip = s.get("dest_ip").unwrap_or_default();
    let to_router = if dest_ip.is_empty() {
        s.get("dest").is_none_or(str::is_empty)
    } else {
        dest_ip.parse::<IpAddr>().is_ok_and(|a| own.contains(&a))
    };
    if !to_router || !family_ok(s, ipv6) {
        return Hit::Skip;
    }
    match proto_ok(s, proto) {
        Some(false) => return Hit::Skip,
        None => {
            return Hit::Unknown(format!(
                "port forward {} has a protocol list that is not understood",
                name_of(s)
            ));
        }
        Some(true) => {}
    }
    let local = s.list("dest_port");
    let local = if local.is_empty() {
        s.list("src_dport")
    } else {
        local
    };
    if local.is_empty() {
        return Hit::Skip;
    }
    match port_in(&local, port) {
        Some(false) => return Hit::Skip,
        Some(true) => {}
        None => {
            return Hit::Unknown(format!(
                "port forward {} has a port list that is not understood",
                name_of(s)
            ));
        }
    }
    let by_source = match sources(s, ipv6) {
        Ok(r) => r,
        Err(h) => return h,
    };
    if let Some(o) = opaque(s) {
        return Hit::Unknown(format!(
            "port forward {} uses {o}, which is not analysed",
            name_of(s)
        ));
    }
    Hit::Match {
        restricted: by_source || restricted_by_others(s, true),
    }
}

/// Reasons why the configuration alone does not say everything: enabled `include` sections,
/// extra rules on a zone.
pub fn custom_parts(fw: &Firewall, zone: &Zone) -> Vec<String> {
    let mut out = vec![];
    for s in &fw.sections {
        if s.kind == "include" && s.flag("enabled") != Some(false) {
            out.push(format!(
                "custom include {}",
                s.get("path").unwrap_or(&s.name)
            ));
        }
        if s.kind == "zone" && s.get("name") == Some(zone.name.as_str()) {
            for k in ["extra", "extra_src", "extra_dest"] {
                if s.get(k).is_some_and(|v| !v.is_empty()) {
                    out.push(format!("raw rules in zone {} ({k})", zone.name));
                }
            }
        }
    }
    out
}

/// What traffic from `zone` finds at `proto/port` on the router. `custom` lists things outside
/// the analysed configuration (nft snippets and the like): they can turn `Closed` into `Unknown`.
pub fn reach(
    fw: &Firewall,
    zone: &Zone,
    ipv6: bool,
    proto: &str,
    port: u16,
    own: &[IpAddr],
    custom: &[String],
) -> Reach {
    let mut limited: Option<String> = None;
    let mut result: Option<Reach> = None;
    // firewall4 ruleset.uc: chain `input` holds the rules with `src '*'` and runs before it jumps
    // to `input_<zone>`, whatever their order in the file.
    let any_src = |s: &&Section| s.list("src").contains(&"*");
    let rules = || fw.sections.iter().filter(|s| s.kind == "rule");
    let ordered = rules()
        .filter(any_src)
        .chain(rules().filter(|s| !any_src(s)));
    for s in ordered {
        let target = s.get("target").unwrap_or("DROP").to_uppercase();
        let terminal = matches!(target.as_str(), "ACCEPT" | "DROP" | "REJECT");
        let hit = input_rule(s, zone, ipv6, proto, port);
        if terminal && !matches!(hit, Hit::Skip) && name_of(s).starts_with("ubus:") {
            // Added by a service: where it sits among the others is not known.
            let why = format!(
                "a rule installed by a service ({}) applies to it",
                name_of(s)
            );
            result = Some(Reach::new(Verdict::Unknown, why));
            break;
        }
        match hit {
            Hit::Skip => {}
            Hit::Unknown(why) if terminal => {
                result = Some(Reach::new(Verdict::Unknown, why));
                break;
            }
            Hit::Unknown(_) => {}
            Hit::Match { restricted } => match target.as_str() {
                "ACCEPT" if restricted => {
                    limited.get_or_insert_with(|| {
                        format!("rule {} accepts it from some senders", name_of(s))
                    });
                }
                "ACCEPT" => {
                    result = Some(Reach::new(
                        Verdict::Open,
                        format!("rule {} accepts it", name_of(s)),
                    ));
                    break;
                }
                "DROP" | "REJECT" if !restricted => {
                    result = Some(Reach::new(
                        Verdict::Closed,
                        format!("rule {} blocks it", name_of(s)),
                    ));
                    break;
                }
                _ => {}
            },
        }
    }
    let by_rule = result.is_some();
    let mut result = result.unwrap_or_else(|| {
        let policy = fw.input_policy(zone);
        match policy {
            "ACCEPT" => Reach::new(
                Verdict::Open,
                format!("zone {} accepts input by default", zone.name),
            ),
            "REJECT" | "DROP" => Reach::new(
                Verdict::Closed,
                format!("zone {} input policy is {policy}", zone.name),
            ),
            _ => Reach::new(
                Verdict::Unknown,
                format!("zone {} has no input policy", zone.name),
            ),
        }
    });
    if let Some(why) = limited
        && result.verdict < Verdict::Restricted
    {
        result = Reach::new(Verdict::Restricted, why);
    }
    // firewall4 ruleset.uc: after the zone's own input rules and before its policy comes
    // `ct status dnat accept`, so a port forward to the router is let in unless a rule before it
    // said otherwise.
    for s in fw.sections.iter().filter(|s| s.kind == "redirect") {
        let (verdict, text) = match local_redirect(s, zone, ipv6, proto, port, own) {
            Hit::Skip => continue,
            Hit::Unknown(why) => (Verdict::Unknown, why),
            Hit::Match { restricted } => (
                if restricted {
                    Verdict::Restricted
                } else {
                    Verdict::Open
                },
                format!(
                    "port forward {} from {} to this port is accepted by firewall4",
                    name_of(s),
                    zone.name
                ),
            ),
        };
        if !by_rule && verdict > result.verdict {
            result = Reach::new(verdict, text);
        }
    }
    if result.verdict == Verdict::Closed && !custom.is_empty() {
        result = Reach::new(
            Verdict::Unknown,
            format!(
                "{}, but {} may change that",
                result.reason,
                custom.join(", ")
            ),
        );
    }
    result
}

#[cfg(test)]
#[path = "ports_fw_tests.rs"]
mod tests;
