use super::*;
use crate::commands::inspect::logs::LogEntry;
use crate::model::network::parse_interfaces;
use serde_json::json;

fn lim() -> Limits {
    Limits {
        min_free_percent: 10.0,
        max_celsius: 90.0,
    }
}

#[test]
fn memory_levels() {
    let mut i = SysInfo {
        mem_total: 1000 << 20,
        mem_available: 500 << 20,
        ..Default::default()
    };
    assert_eq!(memory(&i, &lim()).level, Level::Ok);
    i.mem_available = 80 << 20;
    assert_eq!(memory(&i, &lim()).level, Level::Warning);
    i.mem_available = 20 << 20;
    assert_eq!(memory(&i, &lim()).level, Level::Critical);
    assert_eq!(memory(&SysInfo::default(), &lim()).level, Level::Unknown);
}

#[test]
fn load_needs_the_core_count_or_says_so() {
    let i = SysInfo {
        load: [3.0, 3.0, 3.0],
        ..Default::default()
    };
    assert_eq!(load(&i, Some(4)).level, Level::Ok);
    assert_eq!(load(&i, Some(1)).level, Level::Warning);
    assert_eq!(load(&i, None).level, Level::Unknown);
    assert_eq!(count_cpus("0-3"), Some(4));
    assert_eq!(count_cpus("0,2-3"), Some(3));
    assert_eq!(count_cpus("junk"), None);
}

#[test]
fn temperature_without_sensors_is_not_a_pass() {
    assert_eq!(temperature(&[], 0, &lim()).level, Level::Info);
    assert_eq!(temperature(&[], 2, &lim()).level, Level::Unknown);
    assert_eq!(
        temperature(&[("z".into(), 85.0)], 0, &lim()).level,
        Level::Warning
    );
    assert_eq!(
        temperature(&[("z".into(), 95.0)], 0, &lim()).level,
        Level::Critical
    );
}

#[test]
fn slow_links_and_errors() {
    let d = json!({
        "eth0": {"speed": "100F", "carrier": true, "link-supported": ["10baseT-F", "100baseT-F", "1000baseT-F"],
                 "statistics": {"rx_packets": 1000, "tx_packets": 1000, "rx_errors": 50, "tx_errors": 0}},
        "lan1": {"speed": "1000F", "carrier": true, "link-supported": ["1000baseT-F"],
                 "statistics": {"rx_packets": 1000, "tx_packets": 1000}},
        "lan2": {"speed": "100F", "carrier": true, "link-supported": ["1000baseT-F"]}});
    let c = links(&d, &["eth0".to_string()]);
    assert!(
        c.iter()
            .any(|c| c.level == Level::Warning && c.detail.contains("eth0"))
    );
    assert!(
        c.iter()
            .any(|c| c.level == Level::Info && c.detail.contains("lan2"))
    );
    assert_eq!(errors(&d).level, Level::Warning);
    assert_eq!(errors(&json!({})).level, Level::Unknown);
}

#[test]
fn oom_is_critical() {
    let e = |msg: &str, severity| LogEntry {
        msg: msg.into(),
        kernel: true,
        severity,
        ..Default::default()
    };
    let c = log(&[
        e("Out of memory: Killed process 5 (x)", 3),
        e("ath10k: bad", 3),
    ]);
    assert_eq!(c[0].level, Level::Critical);
    assert_eq!(c[1].level, Level::Warning);
    assert!(!c[1].detail.contains("Out of memory"));
    assert_eq!(log(&[])[0].level, Level::Unknown);
}

#[test]
fn unknown_port_capabilities_are_not_a_pass() {
    let d = json!({"lan1": {"speed": "100F", "carrier": true}});
    assert_eq!(links(&d, &[])[0].level, Level::Info);
    let ok =
        json!({"lan1": {"speed": "1000F", "carrier": true, "link-supported": ["1000baseT-F"]}});
    assert_eq!(links(&ok, &[])[0].level, Level::Ok);
}

fn dump(wan6_up: bool, wan6_auto: bool) -> Vec<Iface> {
    parse_interfaces(&json!({"interface": [
        {"interface": "wan", "up": true, "proto": "dhcp", "l3_device": "eth1",
         "route": [{"target": "0.0.0.0", "mask": 0, "nexthop": "198.51.100.1"}]},
        {"interface": "wan6", "up": wan6_up, "autostart": wan6_auto, "proto": "dhcpv6", "l3_device": "eth1"}]}))
}

#[test]
fn wan6_down_on_an_ipv4_only_line_is_not_a_problem() {
    let zones = vec![Zone {
        name: "wan".into(),
        networks: vec!["wan".into(), "wan6".into()],
        ..Default::default()
    }];
    let c = wan(&dump(false, true), &zones);
    assert_eq!(c.level, Level::Ok, "{c:?}");
    assert!(c.detail.contains("wan6 is down by design"), "{}", c.detail);
    let all_off = parse_interfaces(&json!({"interface": [
        {"interface": "wan", "up": false, "autostart": false, "proto": "dhcp", "l3_device": "eth1"}]}));
    assert_eq!(wan(&all_off, &zones).level, Level::Warning, "nothing is up");
    // IPv4 side down is a real fault
    let v4_down = parse_interfaces(&json!({"interface": [
        {"interface": "wan", "up": false, "proto": "dhcp", "l3_device": "eth1"},
        {"interface": "wan6", "up": false, "proto": "dhcpv6", "l3_device": "eth1"}]}));
    assert_eq!(wan(&v4_down, &zones).level, Level::Critical);
}
