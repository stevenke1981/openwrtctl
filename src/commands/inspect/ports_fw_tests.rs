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
fn a_port_forward_to_the_router_is_let_in_by_ct_status_dnat() {
    let f = fw(
        &[(
            "cfg2",
            "redirect",
            json!({"name": "ssh-alt", "src": "wan", "src_dport": "2222", "dest_port": "22", "proto": "tcp"}),
        )],
        "REJECT",
    );
    let r = at(&f, false, "tcp", 22);
    assert_eq!(r.verdict, Verdict::Open, "{r:?}");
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
    assert_eq!(at(&to_self, false, "tcp", 8080).verdict, Verdict::Open);
    // a rule in front of `ct status dnat accept` still wins
    let blocked = fw(
        &[
            (
                "cfg2",
                "rule",
                json!({"name": "no-ssh", "src": "wan", "proto": "tcp", "dest_port": "22", "target": "REJECT"}),
            ),
            (
                "cfg3",
                "redirect",
                json!({"src": "wan", "src_dport": "2222", "dest_port": "22", "proto": "tcp"}),
            ),
        ],
        "REJECT",
    );
    assert_eq!(at(&blocked, false, "tcp", 22).verdict, Verdict::Closed);
}

#[test]
fn a_rule_for_several_zones_applies_to_each() {
    let f = fw(
        &[(
            "cfg2",
            "rule",
            json!({"name": "multi", "src": "guest wan", "proto": "tcp", "dest_port": "443", "target": "ACCEPT"}),
        )],
        "REJECT",
    );
    assert_eq!(at(&f, false, "tcp", 443).verdict, Verdict::Open);
}

#[test]
fn rules_for_every_zone_run_before_the_zone_rules() {
    // firewall4 puts `src '*'` rules in chain `input`, ahead of `input_wan`
    let f = fw(
        &[
            (
                "cfg2",
                "rule",
                json!({"name": "wan-no-ssh", "src": "wan", "proto": "tcp", "dest_port": "22", "target": "REJECT"}),
            ),
            (
                "cfg3",
                "rule",
                json!({"name": "any-ssh", "src": "*", "proto": "tcp", "dest_port": "22", "target": "ACCEPT"}),
            ),
        ],
        "REJECT",
    );
    let r = at(&f, false, "tcp", 22);
    assert_eq!(r.verdict, Verdict::Open, "{r:?}");
    assert!(r.reason.contains("any-ssh"));
}

#[test]
fn a_rule_a_service_installed_is_never_ignored() {
    let f = fw(
        &[(
            "cfg2",
            "rule",
            json!({"name": "ubus:svc rule 0", "src": "wan", "proto": "tcp", "dest_port": "8443", "target": "ACCEPT"}),
        )],
        "REJECT",
    );
    assert_eq!(at(&f, false, "tcp", 8443).verdict, Verdict::Unknown);
    assert_eq!(at(&f, false, "tcp", 22).verdict, Verdict::Closed);
}
