use super::*;
use crate::commands::secure::fixtures::{interfaces, zones_default};
use crate::model::uci;
use serde_json::json;

fn parse(interfaces: &Value) -> Vec<Interface> {
    let all = interfaces.as_array().unwrap();
    all.iter().map(Interface::parse).collect()
}

fn sections(of: &[(&str, &str, Value)]) -> Vec<Section> {
    let mut values = serde_json::Map::new();
    for (i, (name, kind, options)) in of.iter().enumerate() {
        let mut s = options.clone();
        s[".type"] = json!(kind);
        s[".index"] = json!(i);
        values.insert(name.to_string(), s);
    }
    uci::parse(&json!({ "values": values }))
}

fn zones(of: &[(&str, &str, Value)], interfaces: &Value) -> Zones {
    Zones::from(&sections(of), &[], parse(interfaces))
}

fn wan_names(z: &Zones) -> Vec<&str> {
    z.wan().iter().map(|z| z.name.as_str()).collect()
}

fn path(z: &Zones, ip: &str) -> Path {
    z.path(Some(ip.parse().unwrap()))
}

fn local(zone: &str) -> Path {
    Path::Local {
        interface: zone.into(),
        zone: zone.into(),
    }
}

#[test]
fn default_settings() {
    let z = zones(&zones_default(), &interfaces());
    assert_eq!(wan_names(&z), ["wan"]);
    assert!(z.unzoned_uplinks().is_empty());
    assert_eq!(z.local_networks(z.wan()[0]), Vec::<String>::new());
    assert_eq!(path(&z, "192.0.2.100"), local("lan"));
    assert_eq!(path(&z, "2001:db8:1::77"), local("lan"));
    assert_eq!(path(&z, "::ffff:192.0.2.100"), local("lan"));
}

#[test]
fn the_client_is_only_local_when_that_is_certain() {
    let z = zones(&zones_default(), &interfaces());
    for ip in [
        "198.51.100.7",
        "2001:db8:9::1",
        "127.0.0.1",
        "::1",
        "fe80::1",
        "192.0.2.1",
        "203.0.113.9",
    ] {
        assert!(matches!(path(&z, ip), Path::Risky(_)), "{ip}");
    }
    assert!(matches!(z.path(None), Path::Risky(_)));

    // Through a VPN that ends on the router: closing the WAN zone would close its port.
    let mut i = interfaces();
    i.as_array_mut()
        .unwrap()
        .push(json!({"interface": "vpn", "proto": "wireguard",
        "l3_device": "vpn", "ipv4-address": [{"address": "10.9.0.1", "mask": 24}]}));
    let mut s = zones_default();
    s[1].2["network"] = json!(["lan", "vpn"]);
    let z = zones(&s, &i);
    assert!(matches!(path(&z, "10.9.0.2"), Path::Risky(_)));
    assert_eq!(path(&z, "192.0.2.100"), local("lan"));

    // The same network on the LAN and on the internet side.
    let mut i = interfaces();
    i[2]["ipv4-address"] = json!([{"address": "192.0.2.5", "mask": 24}]);
    assert!(matches!(
        path(&zones(&zones_default(), &i), "192.0.2.100"),
        Path::Risky(_)
    ));

    // LAN and WAN in one zone.
    let mut s = zones_default();
    s[1].2["network"] = json!(["lan", "wan"]);
    assert!(matches!(
        path(&zones(&s, &interfaces()), "192.0.2.100"),
        Path::Risky(_)
    ));

    // An interface in no zone, and one in two.
    let mut s = zones_default();
    s[1].2["network"] = json!([]);
    assert!(matches!(
        path(&zones(&s, &interfaces()), "192.0.2.100"),
        Path::Risky(_)
    ));
    let mut s = zones_default();
    s.push((
        "cfg20",
        "zone",
        json!({"name": "x", "device": "br-+", "input": "DROP"}),
    ));
    assert!(matches!(
        path(&zones(&s, &interfaces()), "192.0.2.100"),
        Path::Risky(_)
    ));
}

#[test]
fn a_route_over_the_lan_is_local_and_the_longest_one_wins() {
    let mut i = interfaces();
    i[1]["route"] = json!([{"target": "198.51.100.0", "mask": 24}]);
    i[2]["route"] = json!([{"target": "0.0.0.0", "mask": 0},
                           {"target": "198.51.100.128", "mask": 25}]);
    let z = zones(&zones_default(), &i);
    assert_eq!(path(&z, "198.51.100.7"), local("lan"));
    assert!(matches!(path(&z, "198.51.100.200"), Path::Risky(_)));
}

#[test]
fn the_internet_side_is_found_without_its_usual_name() {
    // By default route.
    let mut i = interfaces();
    i[2]["interface"] = json!("isp");
    i[2]["proto"] = json!("dhcp");
    i.as_array_mut().unwrap().remove(3);
    let mut s = zones_default();
    s[2].2 = json!({"name": "outside", "network": "isp", "input": "ACCEPT"});
    assert_eq!(wan_names(&zones(&s, &i)), ["outside"]);
    // IPv6 only.
    i[2]["route"] = json!([{"target": "::", "mask": 0}]);
    assert_eq!(wan_names(&zones(&s, &i)), ["outside"]);
    // By device, with a wildcard, and by exception.
    for (option, value) in [
        ("device", "pppoe-wan"),
        ("device", "pppoe-+"),
        ("device", "!br-lan"),
        ("network", "!lan"),
        ("subnet", "0.0.0.0/0"),
    ] {
        s[2].2 = json!({"name": "outside", "input": "ACCEPT", option: value});
        assert_eq!(wan_names(&zones(&s, &i)), ["outside"], "{option} {value}");
    }
    // By protocol or name while the connection is down.
    let down = json!([{"interface": "isp", "proto": "pppoe"}]);
    s[2].2 = json!({"name": "outside", "network": "isp"});
    assert_eq!(wan_names(&zones(&s, &down)), ["outside"]);
    s[2].2 = json!({"name": "outside", "network": ["wan_b"]});
    assert_eq!(wan_names(&zones(&s, &json!([]))), ["outside"]);
    // A protocol handler can choose the zone.
    i[2]["data"] = json!({"zone": "outside"});
    s[2].2 = json!({"name": "outside"});
    assert_eq!(wan_names(&zones(&s, &i)), ["outside"]);
}

#[test]
fn an_uplink_without_a_zone_gets_the_defaults() {
    let uplinks = |s: &[(&str, &str, Value)]| -> Vec<(String, Vec<u8>)> {
        let z = zones(s, &interfaces());
        let found = z.unzoned_uplinks();
        found
            .into_iter()
            .map(|(i, f)| (i.name.clone(), f))
            .collect()
    };
    let wan = |options: Value| {
        let mut s = zones_default();
        s[2].2 = options;
        s
    };
    let both = vec![
        ("wan".to_string(), vec![4, 6]),
        ("wan6".to_string(), vec![4, 6]),
    ];
    let v6 = vec![("wan".to_string(), vec![6]), ("wan6".to_string(), vec![6])];
    let networks = json!(["wan", "wan6"]);
    // Sections that firewall4 ignores.
    for options in [
        json!({"name": "wan", "network": networks, "enabled": "0"}),
        json!({"network": networks}),
        json!({"name": "lan", "network": networks}),
        json!({"name": "wan", "network": networks, "input": "BLOCK"}),
    ] {
        assert_eq!(uplinks(&wan(options.clone())), both, "{options}");
    }
    assert_eq!(
        uplinks(&wan(
            json!({"name": "wan", "network": networks, "family": "ipv4"})
        )),
        v6
    );
    let one = wan(json!({"name": "wan", "network": ["wan"]}));
    assert_eq!(uplinks(&one), [("wan6".to_string(), vec![4, 6])]);
    assert!(uplinks(&zones_default()).is_empty());
}

#[test]
fn policies_as_firewall4_reads_them() {
    for (value, expected) in [
        ("ACCEPT", Some(Policy::Accept)),
        ("accept", Some(Policy::Accept)),
        ("a", Some(Policy::Accept)),
        ("Drop", Some(Policy::Drop)),
        ("REJ", Some(Policy::Reject)),
        ("", None),
        ("ACCEPTED", None),
        ("deny", None),
    ] {
        assert_eq!(Policy::parse(value), expected, "{value}");
    }
    // Without a policy of its own the zone has the default one, and without that it drops.
    let mut s = zones_default();
    s[0].2["input"] = json!("ACCEPT");
    s[2].2 = json!({"name": "wan", "network": "wan"});
    assert_eq!(zones(&s, &interfaces()).wan()[0].input, Policy::Accept);
    s[0].2 = json!({});
    assert_eq!(zones(&s, &interfaces()).wan()[0].input, Policy::Drop);
}

#[test]
fn an_access_point_behind_another_router() {
    let ap = |address: &str, proto: &str| {
        json!([{"interface": "lan", "proto": proto, "device": "br-lan", "l3_device": "br-lan",
            "ipv4-address": [{"address": address, "mask": 24}],
            "route": [{"target": "0.0.0.0", "mask": 0}]}])
    };
    let client = |ip: &str| Some(ip.parse().unwrap());
    let mut s = zones_default();
    let check = |s: &[(&str, &str, Value)], i: &Value, c| {
        let z = zones(s, i);
        assert_eq!(wan_names(&z)[0], "lan");
        z.zone_behind_router(z.wan()[0], c)
    };
    let private = ap("10.0.0.2", "static");
    assert!(check(&s, &private, client("10.0.0.50")));
    // Not proven: no client, client elsewhere, public address, dial-up, masquerading.
    assert!(!check(&s, &private, None));
    assert!(!check(&s, &private, client("10.0.1.50")));
    assert!(!check(
        &s,
        &ap("203.0.113.2", "static"),
        client("203.0.113.50")
    ));
    assert!(!check(&s, &ap("10.0.0.2", "pppoe"), client("10.0.0.50")));
    s[1].2["masq"] = json!("1");
    assert!(!check(&s, &private, client("10.0.0.50")));
    // Changes there are still refused.
    let z = zones(&zones_default(), &private);
    assert!(matches!(path(&z, "10.0.0.50"), Path::Risky(_)));
}

#[test]
fn local_networks_of_the_wan_zone() {
    let mut s = zones_default();
    s[2].2["network"] = json!(["wan", "wan6", "iot", "lan"]);
    let z = zones(&s, &interfaces());
    let wan = z.wan().into_iter().find(|z| z.name == "wan").unwrap();
    assert_eq!(z.local_networks(wan), ["iot", "lan"]);
}

#[test]
fn addresses_of_the_router_and_of_its_networks() {
    let z = zones(&zones_default(), &interfaces());
    let ip = |s: &str| s.parse().unwrap();
    assert!(z.own_address(ip("192.0.2.1")) && z.own_address(ip("2001:db8:1::1")));
    assert!(!z.own_address(ip("192.0.2.2")));
    assert!(z.local(ip("2001:db8:1::9")) && !z.local(ip("203.0.113.9")));
}
