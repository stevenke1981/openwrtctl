use super::*;
use crate::testing::FakeRouter;
use serde_json::json;

#[test]
fn duid_carries_a_mac_only_for_ethernet_types() {
    assert_eq!(
        mac_from_duid("00030001aabbccddeeff").as_deref(),
        Some("aa:bb:cc:dd:ee:ff")
    );
    assert_eq!(
        mac_from_duid("00010001 2c3d4e5f 001122334455").as_deref(),
        Some("00:11:22:33:44:55")
    );
    assert_eq!(mac_from_duid("0002000000090102"), None);
}

#[test]
fn neighbour_states() {
    let n = parse_neighbours(
        "192.0.2.5 dev br-lan lladdr 02:11:22:33:44:55 REACHABLE\n\
         192.0.2.6 dev br-lan lladdr 00:11:22:33:44:56 STALE\n\
         192.0.2.7 dev br-lan  FAILED\n\
         fe80::1 dev br-lan lladdr 00:11:22:33:44:57 router STALE\n",
    );
    assert_eq!(n.len(), 3);
    assert_eq!(n[0].evidence, Evidence::Reachable);
    assert_eq!(n[1].evidence, Evidence::Stale);
}

#[test]
fn lease_file_has_ipv4_and_ipv6_lines() {
    let l = parse_lease_file(
        "duid 00:01\n1000 aa:bb:cc:dd:ee:01 192.0.2.10 phone 01:aa\n0 aa:bb:cc:dd:ee:02 192.0.2.11 * *\n",
        Some(400),
    );
    assert_eq!(l[0].remaining, Some(600));
    assert_eq!(l[0].name, "phone");
    assert!(l[1].infinite && l[1].name.is_empty());
    assert_eq!(
        parse_lease_file("1000 aa:bb:cc:dd:ee:01 192.0.2.10 p x", None)[0].remaining,
        None
    );
}

#[test]
fn a_lease_is_not_proof_of_presence_and_a_neighbour_without_lease_is_a_client() {
    let r = FakeRouter::new()
        .on(
            "luci-rpc",
            "getDHCPLeases",
            json!({"dhcp_leases": [
                {"macaddr": "AA:BB:CC:DD:EE:01", "ipaddr": "192.0.2.10", "hostname": "tv", "expires": 3000},
                {"macaddr": "aa:bb:cc:dd:ee:02", "ipaddr": "192.0.2.11", "hostname": "*", "expires": 100}]}),
        )
        .uci(
            "dhcp",
            &[("cfg01", "host", json!({"mac": "aa:bb:cc:dd:ee:01", "ip": "192.0.2.10"}))],
        )
        .prints(
            &["ip", "neigh"],
            "192.0.2.10 dev br-lan lladdr aa:bb:cc:dd:ee:01 STALE\n\
             192.0.2.99 dev br-lan lladdr 06:11:22:33:44:55 REACHABLE\n\
             203.0.113.1 dev eth1 lladdr 00:00:5e:00:53:01 REACHABLE\n",
        )
        .on(
            "iwinfo",
            "assoclist",
            json!({"results": [{"mac": "AA:BB:CC:DD:EE:02", "signal": -60,
                                "rx": {"rate": 72000}, "tx": {"rate": 144000}}]}),
        );
    let env = Env {
        wan_devices: vec!["eth1".into()],
        wifi: vec![("phy0-ap0".into(), "lan".into())],
    };
    let c = collect(&r, &env);
    let by = |m: &str| c.clients.iter().find(|c| c.mac == m).unwrap();
    let tv = by("aa:bb:cc:dd:ee:01");
    assert!(!tv.online && tv.has_lease && tv.fixed_lease);
    assert_eq!(tv.evidence, Evidence::Stale);
    assert_eq!(tv.name, "tv");
    let phone = by("aa:bb:cc:dd:ee:02");
    assert!(phone.online && phone.wifi && phone.signal == Some(-60));
    assert_eq!(phone.rx_rate, Some(72000));
    let ghost = by("06:11:22:33:44:55");
    assert!(ghost.online && !ghost.has_lease && ghost.randomised_mac);
    assert!(
        c.clients.iter().all(|c| c.mac != "00:00:5e:00:53:01"),
        "provider gateway"
    );
    assert!(r.writes().is_empty());
}

#[test]
fn unreadable_sources_are_reported() {
    let c = collect(&FakeRouter::new(), &Env::default());
    assert!(c.clients.is_empty());
    assert!(
        c.sources
            .iter()
            .any(|s| s.name == "neighbour table" && s.status == "unreadable")
    );
    assert!(
        c.sources
            .iter()
            .any(|s| s.name == "dhcp leases" && s.status != "ok")
    );
}

#[test]
fn luci_rpc_real_shape_and_infinite_leases() {
    // rpcd-mod-luci luci.c: `expires: false` is a lease without end
    let l = parse_luci_leases(&json!({
        "dhcp_leases": [
            {"expires": 3000, "interface": "lan", "device": "br-lan", "hostname": "tv",
             "macaddr": "aa:bb:cc:dd:ee:01", "ipaddr": "192.0.2.10"},
            {"expires": false, "macaddr": "aa:bb:cc:dd:ee:02", "ipaddr": "192.0.2.11"}],
        "dhcp6_leases": [
            {"expires": 100, "duid": "00030001aabbccddee03", "iaid": "1", "ip6addr": "2001:db8::5",
             "ip6addrs": ["2001:db8::5/128"], "hostname": "pc"}]
    }));
    assert_eq!(l[0].remaining, Some(3000));
    assert_eq!(l[0].interface, "lan");
    assert!(l[1].infinite && l[1].remaining.is_none());
    assert_eq!(l[2].ip, "2001:db8::5");
    assert_eq!(l[2].mac.as_deref(), Some("aa:bb:cc:dd:ee:03"));
}

#[test]
fn odhcpd_leases_in_both_release_shapes() {
    // 25.12: `interface` keyed by the logical name; 24.10: `device` keyed by the device name
    let v6 = |top: &str, key: &str| {
        json!({ top: { key: {"device": "br-lan", "leases": [{
            "duid": "00030001aabbccddee04", "iaid": 1, "hostname": "nas", "accept-reconf": false,
            "assigned": 5, "flags": ["bound"],
            "ipv6-addr": [{"address": "2001:db8::4", "preferred-lifetime": 3000, "valid-lifetime": -1}],
            "valid": 3600}]}}})
    };
    for (top, key) in [("interface", "lan"), ("device", "br-lan")] {
        let l = parse_ipv6_leases(&v6(top, key));
        assert_eq!(l.len(), 1, "{top}");
        assert!(l[0].infinite, "valid-lifetime -1 is without end");
        assert_eq!(l[0].interface, key);
        assert_eq!(l[0].mac.as_deref(), Some("aa:bb:cc:dd:ee:04"));
    }
    let v4 = parse_ipv4_leases(&json!({"device": {"br-lan": {"leases": [
        {"mac": "AABBCCDDEE05", "hostname": "", "address": "192.0.2.50", "valid": 120, "flags": ["bound"]}]}}}));
    assert_eq!(v4[0].mac.as_deref(), Some("aa:bb:cc:dd:ee:05"));
    assert_eq!(v4[0].remaining, Some(120));
}

#[test]
fn iwinfo_and_hostapd_real_shapes() {
    // rpcd iwinfo.c: upper case MAC, signed signal, rates in kbit/s
    let s = parse_assoclist(
        &json!({"results": [{"mac": "AA:BB:CC:DD:EE:01", "signal": -57, "signal_avg": -58, "noise": -95,
            "inactive": 120, "connected_time": 10, "rx_packets": 1, "tx_packets": 2,
            "rx": {"ht": false, "vht": false, "he": true, "eht": false, "mhz": 80, "rate": 1201000, "mcs": 11, "nss": 2},
            "tx": {"ht": false, "vht": false, "he": true, "eht": false, "mhz": 80, "rate": 960700}}]}),
        "phy0-ap0",
    );
    assert_eq!(
        (s[0].signal, s[0].rx_rate, s[0].tx_rate),
        (Some(-57), Some(1_201_000), Some(960_700))
    );
    // hostapd ubus.c: `clients` keyed by lower case MAC
    let h = parse_hostapd(
        &json!({"freq": 5180, "clients": {"aa:bb:cc:dd:ee:02": {"auth": true, "assoc": true,
            "authorized": true, "aid": 1, "signal": -61}, "aa:bb:cc:dd:ee:03": {"auth": true, "assoc": false}}}),
        "phy0-ap0",
    );
    assert_eq!(h.len(), 1);
    assert_eq!(h[0].signal, Some(-61));
}
