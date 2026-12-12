use super::*;
use crate::commands::secure::fixtures::{interfaces, zones_default};
use crate::commands::secure::zones::Interface;
use crate::model::uci;
use serde_json::{Value, json};

fn setup(extra: &[(&str, Value)]) -> (Zones, Vec<Section>) {
    let mut values = serde_json::Map::new();
    let defaults = zones_default()
        .into_iter()
        .map(|(n, k, v)| (n.to_string(), k, v));
    let extra = extra.iter().enumerate();
    let extra = extra.map(|(i, (k, v))| (format!("extra{i}"), *k, v.clone()));
    for (i, (name, kind, mut s)) in defaults.chain(extra).enumerate() {
        s[".type"] = json!(kind);
        s[".index"] = json!(i);
        s[".anonymous"] = json!(name.starts_with("cfg"));
        values.insert(name, s);
    }
    let sections = uci::parse(&json!({ "values": values }));
    let all = interfaces();
    let interfaces = all
        .as_array()
        .unwrap()
        .iter()
        .map(Interface::parse)
        .collect();
    (Zones::from(&sections, &[], interfaces), sections)
}

/// Openings besides the two of the default settings.
fn opened(kind: &str, options: Value) -> Vec<Opening> {
    let (z, s) = setup(&[(kind, options)]);
    openings(&z, &s, &[]).split_off(2)
}

fn exposed(kind: &str, options: Value) -> Vec<Exposure> {
    let (z, s) = setup(&[(kind, options)]);
    let mut all = exposures(&z, &s, &[]);
    all.retain(|e| !e.name.starts_with("Allow-I"));
    all
}

#[test]
fn rules_that_open_ssh() {
    for options in [
        json!({"src": "wan", "dest_port": "22", "target": "ACCEPT"}),
        json!({"src": "wan", "dest_port": "22", "proto": "tcp", "target": "accept"}),
        json!({"src": "wan", "dest_port": "20-25", "proto": ["udp", "tcp"], "target": "ACCEPT"}),
        json!({"src": "wan", "dest_port": "80 22", "proto": "6", "target": "ACCEPT"}),
        json!({"src": "wan", "dest_port": "20:30", "proto": "tcpudp", "target": "ACC"}),
        json!({"src": "*", "dest_port": "22", "target": "ACCEPT"}),
        json!({"src": "wan", "target": "ACCEPT"}),
        json!({"src": "wan", "proto": "all", "target": "ACCEPT"}),
        // firewall4 ignores the port here, so everything is open.
        json!({"src": "wan", "proto": "all", "dest_port": "8080", "target": "ACCEPT"}),
        json!({"src": "wan", "proto": "!icmp", "target": "ACCEPT"}),
        json!({"src": "wan", "dest_port": "!23", "target": "ACCEPT"}),
        json!({"src": "wan", "dest_port": "ssh", "target": "ACCEPT"}),
        json!({"src": "wan", "family": "ipv6", "dest_port": "22", "target": "ACCEPT"}),
        json!({"src": "wan", "dest_port": "22", "target": "ACCEPT", "enabled": "maybe"}),
        json!({"src": "*", "device": "eth1", "dest_port": "22", "target": "ACCEPT"}),
        json!({"src": "*", "device": "unknown0", "dest_port": "22", "target": "ACCEPT"}),
    ] {
        let o = opened("rule", options.clone());
        assert!(o.len() == 1 && o[0].traffic.has_tcp(22), "{options}");
        assert!(!o[0].limited, "{options}");
    }
}

#[test]
fn rules_that_do_not() {
    for options in [
        json!({"src": "wan", "dest_port": "22", "target": "ACCEPT", "enabled": "0"}),
        json!({"src": "wan", "dest_port": "22", "target": "DROP"}),
        json!({"src": "wan", "dest_port": "22"}),
        json!({"src": "lan", "dest_port": "22", "target": "ACCEPT"}),
        json!({"dest": "wan", "dest_port": "22", "target": "ACCEPT"}),
        json!({"src": "wan", "dest": "lan", "dest_port": "22", "target": "ACCEPT"}),
        json!({"src": "*", "device": "br-lan", "dest_port": "22", "target": "ACCEPT"}),
    ] {
        assert!(opened("rule", options.clone()).is_empty(), "{options}");
    }
    let o = opened(
        "rule",
        json!({"src": "wan", "dest_port": "51820", "proto": "udp", "target": "ACCEPT"}),
    );
    assert!(!o[0].traffic.has_tcp(51820) && o[0].traffic.has_udp(51820));
}

#[test]
fn source_addresses_limit_a_rule_only_when_they_are_narrow() {
    let limited = |src: Value| {
        opened(
            "rule",
            json!({"src": "wan", "src_ip": src, "dest_port": "22", "target": "ACCEPT"}),
        )[0]
        .limited
    };
    for narrow in [
        json!("198.51.100.7"),
        json!(["198.51.100.0/24", "2001:db8::/32"]),
    ] {
        assert!(limited(narrow.clone()), "{narrow}");
    }
    for wide in [
        json!("0.0.0.0/0"),
        json!("::/0"),
        json!("2000::/3"),
        json!("!198.51.100.7"),
        json!(["198.51.100.7", "0.0.0.0/1"]),
        json!("198.51.100.0/255.255.255.0"),
        json!([]),
    ] {
        assert!(!limited(wide.clone()), "{wide}");
    }
}

#[test]
fn forwards_to_the_router_itself() {
    for options in [
        json!({"src": "wan", "src_dport": "2222", "dest_port": "22"}),
        json!({"src": "wan", "src_dport": "2222", "dest_ip": "192.0.2.1", "dest_port": "22"}),
        json!({"src": "wan", "src_dport": "22", "dest_ip": "203.0.113.9", "target": "DNAT"}),
        json!({"src": "wan", "src_dport": "22", "dest_ip": "127.0.0.1", "target": "nonsense"}),
        json!({"src": "wan", "dest": "lan", "dest_ip": "192.0.2.1"}),
    ] {
        let o = opened("redirect", options.clone());
        assert!(o.len() == 1 && o[0].traffic.has_tcp(22), "{options}");
        assert!(exposed("redirect", options).is_empty());
    }
    for options in [
        json!({"src": "lan", "src_dport": "53", "dest_port": "53"}),
        json!({"src": "wan", "src_dport": "22", "dest_port": "22", "enabled": "0"}),
        json!({"src": "wan", "dest": "wan", "src_dip": "192.0.2.1", "target": "SNAT"}),
    ] {
        assert!(opened("redirect", options.clone()).is_empty(), "{options}");
    }
}

#[test]
fn forwards_to_hosts() {
    let e = exposed(
        "redirect",
        json!({"name": "Web", "src": "wan", "src_dport": "8443",
        "dest": "lan", "dest_ip": "192.0.2.50", "dest_port": "443", "proto": "tcp"}),
    );
    assert_eq!(
        (e[0].name.as_str(), e[0].traffic.to_string()),
        ("Web", "TCP 8443".into())
    );
    assert_eq!(e[0].target, "192.0.2.50 port 443 in zone lan");
    // Every port, and over IPv6 without address translation.
    let e = exposed(
        "redirect",
        json!({"src": "wan", "dest_ip": "192.0.2.50", "proto": "all"}),
    );
    assert!(e[0].inner.whole() && e[0].name == "extra0");
    let e = exposed(
        "rule",
        json!({"src": "wan", "dest": "*", "family": "ipv6", "target": "ACCEPT"}),
    );
    assert!(e[0].inner.whole() && e[0].family == Some(6));
    assert!(
        exposed(
            "rule",
            json!({"src": "wan", "dest": "wan", "target": "ACCEPT"})
        )
        .is_empty()
    );
}

#[test]
fn forwardings_from_the_internet() {
    let ways = |options: Value| {
        let (z, s) = setup(&[("forwarding", options)]);
        ways_in(&z, &s, &[])
    };
    assert_eq!(ways(json!({"src": "wan", "dest": "lan"})), ["lan"]);
    assert_eq!(
        ways(json!({"src": "*", "dest": "*", "family": "ipv6"})),
        ["*"]
    );
    assert!(ways(json!({"src": "*", "dest": "wan"})).is_empty());
    assert!(ways(json!({"src": "wan", "dest": "lan", "enabled": "0"})).is_empty());
}

#[test]
fn rules_of_services_count() {
    let (z, s) = setup(&[]);
    let installed = uci::parse(
        &json!({"values": {"x": {".type": "rule", "name": "ubus:x rule 0",
        "src": "wan", "dest_port": "22", "target": "ACCEPT"}}}),
    );
    let o = openings(&z, &s, &installed).pop().unwrap();
    assert!(o.traffic.has_tcp(22) && o.place.is_none());
}

#[test]
fn places_count_sections_that_are_off() {
    let (z, s) = setup(&[
        ("rule", json!({"src": "wan", "enabled": "0"})),
        (
            "rule",
            json!({"src": "wan", "dest_port": "22", "target": "ACCEPT"}),
        ),
    ]);
    let o = openings(&z, &s, &[]).pop().unwrap();
    assert_eq!(o.place.unwrap().index, 5);
}
