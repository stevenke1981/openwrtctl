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
