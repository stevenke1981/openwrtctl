//! Which networks the router has and through which of them this computer is connected.
use crate::config::is_public;
use crate::context::Ctx;
use crate::error::Result;
use crate::model::uci::Section;
use crate::model::{list, text};
use crate::router::{Call, SessionInfo};
use ipnet::{IpNet, Ipv4Net};
use serde::Serialize;
use serde_json::Value;
use std::net::{IpAddr, Ipv4Addr};

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Interface {
    pub name: String,
    pub up: bool,
    pub proto: String,
    pub device: String,
    /// The router's own addresses with their networks.
    #[serde(serialize_with = "as_text")]
    pub addresses: Vec<IpNet>,
    pub gateways: Vec<String>,
    pub dns: Vec<String>,
    pub uptime: Option<u64>,
    /// What `netifd` complains about, e.g. `NO_DEVICE`.
    pub errors: Vec<String>,
}

fn as_text<S: serde::Serializer>(all: &[IpNet], s: S) -> Result<S::Ok, S::Error> {
    s.collect_seq(all.iter().map(IpNet::to_string))
}

impl Interface {
    pub fn holds(&self, ip: IpAddr) -> bool {
        self.addresses
            .iter()
            .any(|n| n.contains(&ip.to_canonical()))
    }
    pub fn owns(&self, ip: IpAddr) -> bool {
        self.addresses.iter().any(|n| n.addr() == ip.to_canonical())
    }
}

/// The running interfaces.
pub fn live(ctx: &Ctx) -> Result<Vec<Interface>> {
    let v = ctx.router.call(&Call::read("network.interface", "dump"))?;
    Ok(list(&v, "interface").iter().map(interface).collect())
}

fn interface(v: &Value) -> Interface {
    let net = |v: &Value| -> Option<IpNet> {
        let ip: IpAddr = v["address"].as_str()?.parse().ok()?;
        IpNet::new(ip, u8::try_from(v["mask"].as_u64()?).ok()?).ok()
    };
    let mut addresses: Vec<IpNet> = ["ipv4-address", "ipv6-address"]
        .iter()
        .flat_map(|k| list(v, k))
        .filter_map(net)
        .collect();
    let delegated = list(v, "ipv6-prefix-assignment");
    addresses.extend(delegated.iter().filter_map(|p| net(&p["local-address"])));
    let default = |r: &&Value| r["mask"].as_u64() == Some(0);
    let words = |k: &str| {
        list(v, k)
            .iter()
            .filter_map(|s| s.as_str().map(Into::into))
            .collect()
    };
    Interface {
        name: text(v, "interface"),
        up: v["up"] == true,
        proto: text(v, "proto"),
        device: match text(v, "l3_device") {
            d if d.is_empty() => text(v, "device"),
            d => d,
        },
        addresses,
        gateways: list(v, "route")
            .iter()
            .filter(default)
            .map(|r| text(r, "nexthop"))
            .collect(),
        dns: words("dns-server"),
        uptime: v["uptime"].as_u64(),
        errors: list(v, "errors").iter().map(|e| text(e, "code")).collect(),
    }
}

/// The IPv4 networks an interface section asks for.
pub fn configured(section: &Section) -> Vec<Ipv4Net> {
    let mask = section
        .get("netmask")
        .and_then(|m| m.parse::<Ipv4Addr>().ok());
    section
        .list("ipaddr")
        .iter()
        .filter_map(|a| match a.parse::<Ipv4Net>() {
            Ok(n) => Some(n),
            Err(_) => Ipv4Net::with_netmask(a.parse().ok()?, mask?).ok(),
        })
        .collect()
}

/// Through which interface this connection comes.
#[derive(Debug, Clone, PartialEq)]
pub enum Carrier<'a> {
    Through(&'a Interface),
    /// Why it cannot be told. Guessing could cut the connection.
    Unknown(String),
}

/// Only an address in one of the router's networks, or a public one through the default route,
/// tells the interface. A link-local address can be on any of them, and a private address outside
/// of them comes through another router, which can be on any of them too.
pub fn carrier<'a>(session: &SessionInfo, all: &'a [Interface]) -> Carrier<'a> {
    let unknown = |why: &str| Carrier::Unknown(why.to_string());
    let Some(client) = session.client_address.map(|c| c.to_canonical()) else {
        return unknown("the router does not say from which address this computer connects");
    };
    let up = || all.iter().filter(|i| i.up);
    if client.is_loopback() || all.iter().any(|i| i.owns(client)) {
        return unknown("this connection comes through a tunnel or proxy on the router");
    }
    let link_local = match client {
        IpAddr::V4(a) => a.is_link_local(),
        IpAddr::V6(a) => a.is_unicast_link_local(),
    };
    if link_local {
        return unknown("a link-local address does not tell the interface");
    }
    let longest = |i: &&Interface| {
        let nets = i.addresses.iter().filter(|n| n.contains(&client));
        nets.map(IpNet::prefix_len).max()
    };
    if let Some(i) = up().filter(|i| longest(i).is_some()).max_by_key(longest) {
        return Carrier::Through(i);
    }
    if !is_public(client) {
        return unknown(&format!(
            "{client} is in no network of the router, so it comes through another router"
        ));
    }
    let family = |g: &String| {
        g.parse::<IpAddr>()
            .is_ok_and(|g| g.is_ipv4() == client.is_ipv4())
    };
    match up().find(|i| i.gateways.iter().any(family)) {
        Some(i) => Carrier::Through(i),
        None => unknown("the router has no default route for this address"),
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::testing::FakeRouter;
    use serde_json::json;

    /// `lan` is 192.0.2.1/24, where the test computer 192.0.2.100 is; `wan` is 198.51.100.7/24.
    pub fn dump() -> Value {
        json!({"interface": [
            {"interface": "lan", "up": true, "proto": "static", "l3_device": "br-lan",
             "ipv4-address": [{"address": "192.0.2.1", "mask": 24}], "uptime": 100, "route": [],
             "ipv6-prefix-assignment": [{"address": "fd00::", "mask": 60,
                "local-address": {"address": "fd00::1", "mask": 60}}]},
            {"interface": "wan", "up": true, "proto": "dhcp", "l3_device": "eth1",
             "ipv4-address": [{"address": "198.51.100.7", "mask": 24}],
             "dns-server": ["198.51.100.1"],
             "route": [{"target": "0.0.0.0", "mask": 0, "nexthop": "198.51.100.1"}]},
            {"interface": "wan6", "up": false, "proto": "dhcpv6", "errors": [{"code": "NO_DEVICE"}]},
        ]})
    }

    #[test]
    fn the_connection_is_found_by_the_address_of_this_computer() {
        let r = FakeRouter::new().on("network.interface", "dump", dump());
        let all = live(&r.ctx()).unwrap();
        let session = |client: Option<&str>, host: &str| SessionInfo {
            transport: "ssh".into(),
            host: host.into(),
            user: "root".into(),
            client_address: client.map(|c| c.parse().unwrap()),
        };
        let found = |client, host| match carrier(&session(client, host), &all) {
            Carrier::Through(i) => Some(i.name.clone()),
            Carrier::Unknown(_) => None,
        };
        assert_eq!(found(Some("192.0.2.100"), "gw").as_deref(), Some("lan"));
        assert_eq!(
            found(Some("::ffff:192.0.2.100"), "gw").as_deref(),
            Some("lan")
        );
        assert_eq!(found(Some("fd00::5"), "gw").as_deref(), Some("lan"));
        assert_eq!(found(Some("203.0.113.5"), "gw").as_deref(), Some("wan"));
        // Not to be guessed: link-local, behind another router, the router itself, a public IPv6
        // address without an IPv6 default route, or no address at all.
        for client in [
            "fe80::1",
            "169.254.3.4",
            "10.9.8.7",
            "192.0.2.1",
            "2001:db8::5",
        ] {
            assert_eq!(found(Some(client), "192.0.2.1"), None, "{client}");
        }
        assert_eq!(found(None, "192.0.2.1"), None);
        assert_eq!(all[2].errors, ["NO_DEVICE"]);
    }

    #[test]
    fn both_notations_of_an_address_are_read() {
        let s = |o: Value| {
            let v = json!({"values": {"lan": o}});
            configured(&crate::model::uci::parse(&v)[0])
        };
        let net: Vec<Ipv4Net> = vec!["192.0.2.1/24".parse().unwrap()];
        assert_eq!(
            s(json!({"ipaddr": "192.0.2.1", "netmask": "255.255.255.0"})),
            net
        );
        assert_eq!(s(json!({"ipaddr": ["192.0.2.1/24"]})), net);
        assert!(s(json!({"ipaddr": "192.0.2.1"})).is_empty());
    }
}
