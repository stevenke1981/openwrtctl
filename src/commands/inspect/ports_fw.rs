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
    match s.get("src") {
        Some(z) if z == zone.name || z == "*" => {}
        _ => return Hit::Skip,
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
    match s.get("src") {
        Some(z) if z == zone.name || z == "*" => {}
        _ => return Hit::Skip,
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
    for s in fw.sections.iter().filter(|s| s.kind == "rule") {
        let target = s.get("target").unwrap_or("DROP").to_uppercase();
        let terminal = matches!(target.as_str(), "ACCEPT" | "DROP" | "REJECT");
        match input_rule(s, zone, ipv6, proto, port) {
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
    if let Some(why) = limited {
        if result.verdict < Verdict::Restricted {
            result = Reach::new(Verdict::Restricted, why);
        }
    }
    for s in fw.sections.iter().filter(|s| s.kind == "redirect") {
        let hit = local_redirect(s, zone, ipv6, proto, port, own);
        let (verdict, text) = match hit {
            Hit::Skip => continue,
            Hit::Unknown(why) => (Verdict::Unknown, why),
            Hit::Match { restricted } => (
                if restricted {
                    Verdict::Restricted
                } else {
                    Verdict::Unknown
                },
                format!(
                    "port forward {} sends traffic from {} to this port, and whether the zone's input rules also let it in was not determined",
                    name_of(s),
                    zone.name
                ),
            ),
        };
        if verdict > result.verdict || result.verdict == Verdict::Closed {
            result = Reach::new(verdict.max(Verdict::Unknown), text);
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
mod tests {
    use super::*;
    use crate::testing::FakeRouter;
    use serde_json::{Value, json};

    fn fw(sections: &[(&str, &str, Value)], input: &str) -> Firewall {
        let mut all = vec![
            ("cfg0", "defaults", json!({"input": input})),
            (
                "cfg1",
                "zone",
                json!({"name": "wan", "network": ["wan"], "input": "REJECT"}),
            ),
        ];
        all.extend(sections.iter().map(|(n, k, v)| (*n, *k, v.clone())));
        let r = FakeRouter::new().uci("firewall", &all);
        Firewall::load(&r).unwrap()
    }

    fn at(f: &Firewall, ipv6: bool, proto: &str, port: u16) -> Reach {
        let wan = f.zone("wan").unwrap();
        reach(
            f,
            wan,
            ipv6,
            proto,
            port,
            &["192.0.2.1".parse().unwrap()],
            &[],
        )
    }

    #[test]
    fn rejected_by_zone_policy() {
        let f = fw(&[], "REJECT");
        assert_eq!(at(&f, false, "tcp", 22).verdict, Verdict::Closed);
        assert_eq!(at(&f, true, "tcp", 22).verdict, Verdict::Closed);
    }

    #[test]
    fn a_rule_opens_one_port_and_one_family() {
        let f = fw(
            &[(
                "cfg2",
                "rule",
                json!({"name": "Allow-SSH", "src": "wan", "proto": "tcp", "dest_port": "22", "family": "ipv4", "target": "ACCEPT"}),
            )],
            "REJECT",
        );
        assert_eq!(at(&f, false, "tcp", 22).verdict, Verdict::Open);
        assert_eq!(
            at(&f, true, "tcp", 22).verdict,
            Verdict::Closed,
            "IPv6 counts separately"
        );
        assert_eq!(at(&f, false, "udp", 22).verdict, Verdict::Closed);
        assert_eq!(at(&f, false, "tcp", 23).verdict, Verdict::Closed);
        assert!(at(&f, false, "tcp", 22).reason.contains("Allow-SSH"));
    }

    #[test]
    fn rule_defaults_and_ranges() {
        let f = fw(
            &[(
                "cfg2",
                "rule",
                json!({"name": "r", "src": "wan", "dest_port": "8000-8100 22", "target": "ACCEPT"}),
            )],
            "REJECT",
        );
        for proto in ["tcp", "udp"] {
            assert_eq!(at(&f, true, proto, 8050).verdict, Verdict::Open);
            assert_eq!(at(&f, false, proto, 22).verdict, Verdict::Open);
        }
        let f = fw(
            &[(
                "cfg2",
                "rule",
                json!({"src": "wan", "proto": "tcp", "dest_port": "80", "enabled": "0", "target": "ACCEPT"}),
            )],
            "REJECT",
        );
        assert_eq!(
            at(&f, false, "tcp", 80).verdict,
            Verdict::Closed,
            "disabled"
        );
        let f = fw(
            &[(
                "cfg2",
                "rule",
                json!({"src": "wan", "dest": "lan", "proto": "tcp", "dest_port": "80", "target": "ACCEPT"}),
            )],
            "REJECT",
        );
        assert_eq!(
            at(&f, false, "tcp", 80).verdict,
            Verdict::Closed,
            "a forwarding rule is not an input rule"
        );
    }

    #[test]
    fn first_matching_rule_wins() {
        let f = fw(
            &[
                (
                    "cfg2",
                    "rule",
                    json!({"name": "block", "src": "wan", "proto": "tcp", "dest_port": "80", "target": "DROP"}),
                ),
                (
                    "cfg3",
                    "rule",
                    json!({"name": "allow", "src": "wan", "proto": "tcp", "dest_port": "80", "target": "ACCEPT"}),
                ),
            ],
            "REJECT",
        );
        assert_eq!(at(&f, false, "tcp", 80).verdict, Verdict::Closed);
        let f = fw(&[], "ACCEPT");
        let mut f2 = f.clone();
        f2.zones[0].input = String::new();
        assert_eq!(
            at(&f2, false, "tcp", 80).verdict,
            Verdict::Open,
            "the default policy applies"
        );
    }

    #[test]
    fn source_limits() {
        let local = fw(
            &[(
                "cfg2",
                "rule",
                json!({"src": "wan", "proto": "udp", "dest_port": "546", "src_ip": "fe80::/10", "family": "ipv6", "target": "ACCEPT"}),
            )],
            "REJECT",
        );
        assert_eq!(
            at(&local, true, "udp", 546).verdict,
            Verdict::Closed,
            "link-local senders are not the internet"
        );
        let some = fw(
            &[(
                "cfg2",
                "rule",
                json!({"name": "office", "src": "wan", "proto": "tcp", "dest_port": "22", "src_ip": "198.51.100.0/24", "target": "ACCEPT"}),
            )],
            "REJECT",
        );
        assert_eq!(at(&some, false, "tcp", 22).verdict, Verdict::Restricted);
        let all = fw(
            &[(
                "cfg2",
                "rule",
                json!({"src": "wan", "proto": "tcp", "dest_port": "22", "src_ip": "0.0.0.0/0", "target": "ACCEPT"}),
            )],
            "REJECT",
        );
        assert_eq!(at(&all, false, "tcp", 22).verdict, Verdict::Restricted);
        let neg = fw(
            &[(
                "cfg2",
                "rule",
                json!({"src": "wan", "proto": "tcp", "dest_port": "22", "src_ip": "!192.0.2.0/24", "target": "ACCEPT"}),
            )],
            "REJECT",
        );
        assert_eq!(at(&neg, false, "tcp", 22).verdict, Verdict::Unknown);
    }

    #[test]
    fn what_is_not_understood_is_unknown_not_closed() {
        let f = fw(
            &[(
                "cfg2",
                "rule",
                json!({"name": "set", "src": "wan", "proto": "tcp", "dest_port": "22", "ipset": "friends src", "target": "ACCEPT"}),
            )],
            "REJECT",
        );
        let r = at(&f, false, "tcp", 22);
        assert_eq!(r.verdict, Verdict::Unknown, "{r:?}");
        assert_eq!(
            at(&f, false, "tcp", 23).verdict,
            Verdict::Closed,
            "an unrelated port is unaffected"
        );
        let wan = f.zone("wan").unwrap();
        let r = reach(
            &fw(&[], "REJECT"),
            wan,
            false,
            "tcp",
            22,
            &[],
            &["custom include /etc/fw.nft".to_string()],
        );
        assert_eq!(r.verdict, Verdict::Unknown);
        let none = Firewall::default();
        let z = Zone {
            name: "wan".into(),
            ..Default::default()
        };
        assert_eq!(
            reach(&none, &z, false, "tcp", 22, &[], &[]).verdict,
            Verdict::Unknown,
            "no policy at all"
        );
    }

    #[test]
    fn port_forward_to_the_router_is_never_reported_closed() {
        let f = fw(
            &[(
                "cfg2",
                "redirect",
                json!({"name": "ssh-alt", "src": "wan", "src_dport": "2222", "dest_port": "22", "proto": "tcp"}),
            )],
            "REJECT",
        );
        let r = at(&f, false, "tcp", 22);
        assert_eq!(r.verdict, Verdict::Unknown, "{r:?}");
        assert!(r.reason.contains("ssh-alt"));
        let to_lan = fw(
            &[(
                "cfg2",
                "redirect",
                json!({"src": "wan", "dest": "lan", "dest_ip": "192.0.2.50", "src_dport": "2222", "dest_port": "22", "proto": "tcp"}),
            )],
            "REJECT",
        );
        assert_eq!(
            at(&to_lan, false, "tcp", 22).verdict,
            Verdict::Closed,
            "forwarded to another host"
        );
        let to_self = fw(
            &[(
                "cfg2",
                "redirect",
                json!({"src": "wan", "dest_ip": "192.0.2.1", "src_dport": "8080", "proto": "tcp"}),
            )],
            "REJECT",
        );
        assert_eq!(at(&to_self, false, "tcp", 8080).verdict, Verdict::Unknown);
    }
}
