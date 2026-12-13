//! Interfaces as netifd reports them, firewall zones, and which of them face the internet.
use super::{list, number, text};
use crate::config::is_public;
use crate::error::Result;
use crate::model::uci::{self, Section};
use crate::router::{Call, Router};
use serde::Serialize;
use serde_json::Value;
use std::net::IpAddr;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Addr {
    pub address: String,
    pub mask: u8,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Route {
    pub target: String,
    pub mask: u8,
    pub nexthop: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Iface {
    pub name: String,
    pub up: bool,
    pub pending: bool,
    pub autostart: bool,
    pub proto: String,
    pub uptime: Option<u64>,
    /// The device the addresses are on (`l3_device`, else `device`).
    pub device: String,
    /// The device below it (`eth1` below `pppoe-wan`).
    pub base_device: String,
    pub ipv4: Vec<Addr>,
    pub ipv6: Vec<Addr>,
    pub prefixes: Vec<Addr>,
    pub routes: Vec<Route>,
    pub dns: Vec<String>,
}

impl Iface {
    pub fn has_default_route(&self) -> bool {
        self.routes.iter().any(Route::is_default)
    }
    pub fn gateway(&self, ipv6: bool) -> Option<&str> {
        self.routes
            .iter()
            .find(|r| r.is_default() && r.target.contains(':') == ipv6)
            .map(|r| r.nexthop.as_str())
            .filter(|n| !n.is_empty() && *n != "0.0.0.0" && *n != "::")
    }
    pub fn addresses(&self) -> impl Iterator<Item = IpAddr> + '_ {
        self.ipv4
            .iter()
            .chain(&self.ipv6)
            .filter_map(|a| a.address.parse().ok())
    }
}

impl Route {
    pub fn is_default(&self) -> bool {
        self.mask == 0 && matches!(self.target.as_str(), "0.0.0.0" | "::")
    }
}

pub fn load_interfaces(router: &dyn Router) -> Result<Vec<Iface>> {
    Ok(parse_interfaces(
        &router.call(&Call::read("network.interface", "dump"))?,
    ))
}

pub fn parse_interfaces(dump: &Value) -> Vec<Iface> {
    let addrs = |v: &Value, key: &str| -> Vec<Addr> {
        list(v, key)
            .iter()
            .map(|a| Addr {
                address: text(a, "address"),
                mask: number(a, "mask").unwrap_or(0).min(255) as u8,
            })
            .filter(|a| !a.address.is_empty())
            .collect()
    };
    list(dump, "interface")
        .iter()
        .filter(|v| !text(v, "interface").is_empty())
        .map(|v| {
            let l3 = text(v, "l3_device");
            Iface {
                name: text(v, "interface"),
                up: v["up"] == true,
                pending: v["pending"] == true,
                autostart: v["autostart"] != false,
                proto: text(v, "proto"),
                uptime: number(v, "uptime"),
                base_device: text(v, "device"),
                device: if l3.is_empty() { text(v, "device") } else { l3 },
                ipv4: addrs(v, "ipv4-address"),
                ipv6: addrs(v, "ipv6-address"),
                prefixes: addrs(v, "ipv6-prefix"),
                routes: list(v, "route")
                    .iter()
                    .map(|r| Route {
                        target: text(r, "target"),
                        mask: number(r, "mask").unwrap_or(255).min(255) as u8,
                        nexthop: text(r, "nexthop"),
                    })
                    .collect(),
                dns: list(v, "dns-server")
                    .iter()
                    .filter_map(|d| d.as_str().map(str::to_string))
                    .collect(),
            }
        })
        .collect()
}

pub fn interface<'a>(ifaces: &'a [Iface], name: &str) -> Option<&'a Iface> {
    ifaces.iter().find(|i| i.name == name)
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Zone {
    pub name: String,
    /// Logical interface names.
    pub networks: Vec<String>,
    pub devices: Vec<String>,
    pub subnets: Vec<String>,
    /// Upper case, e.g. `REJECT`; empty when the zone does not say (the defaults apply).
    pub input: String,
    pub masq: bool,
}

impl Zone {
    pub fn contains(&self, iface: &Iface) -> bool {
        self.networks.contains(&iface.name)
            || (!iface.device.is_empty() && self.devices.contains(&iface.device))
    }
}

/// `config zone` and `config defaults` of the firewall, plus every section for the analysis of
/// rules.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Firewall {
    pub zones: Vec<Zone>,
    /// The `input` policy of `config defaults`; empty when it is not set.
    pub default_input: String,
    pub sections: Vec<Section>,
}

impl Firewall {
    pub fn load(router: &dyn Router) -> Result<Self> {
        Ok(Self::from_sections(uci::load(router, "firewall")?))
    }
    pub fn from_sections(sections: Vec<Section>) -> Self {
        let words = |s: &Section, k: &str| s.list(k).into_iter().map(str::to_string).collect();
        let zones = sections
            .iter()
            .filter(|s| s.kind == "zone")
            .map(|s| Zone {
                name: s.get("name").unwrap_or_default().to_string(),
                networks: words(s, "network"),
                devices: words(s, "device"),
                subnets: words(s, "subnet"),
                input: s.get("input").unwrap_or_default().to_uppercase(),
                masq: s.flag("masq") == Some(true),
            })
            .collect();
        let default_input = sections
            .iter()
            .find(|s| s.kind == "defaults")
            .and_then(|s| s.get("input"))
            .unwrap_or_default()
            .to_uppercase();
        Firewall {
            zones,
            default_input,
            sections,
        }
    }
    pub fn zone(&self, name: &str) -> Option<&Zone> {
        self.zones.iter().find(|z| z.name == name)
    }
    /// The `input` policy that applies to a zone.
    pub fn input_policy<'a>(&'a self, zone: &'a Zone) -> &'a str {
        if zone.input.is_empty() {
            &self.default_input
        } else {
            &zone.input
        }
    }
    pub fn zone_of<'a>(&'a self, iface: &Iface) -> Vec<&'a Zone> {
        self.zones.iter().filter(|z| z.contains(iface)).collect()
    }
}

/// The zones that face the internet: those with an interface that has a default route, and the
/// zone called `wan` as well. A VPN that takes over the default route must not hide the real WAN
/// zone from an analysis that is about what the internet can reach.
pub fn wan_zones<'a>(ifaces: &[Iface], zones: &'a [Zone]) -> Vec<&'a Zone> {
    zones
        .iter()
        .filter(|z| {
            z.name == "wan"
                || ifaces
                    .iter()
                    .any(|i| i.has_default_route() && z.contains(i))
        })
        .collect()
}

/// The interfaces that connect to the internet: in a WAN zone or holding a default route. Without
/// firewall information (`zones` empty) interfaces named like `wan*` count.
pub fn wan_interfaces<'a>(ifaces: &'a [Iface], zones: &[Zone]) -> Vec<&'a Iface> {
    let wan = wan_zones(ifaces, zones);
    ifaces
        .iter()
        .filter(|i| {
            i.name != "loopback"
                && (i.has_default_route()
                    || wan.iter().any(|z| z.contains(i))
                    || (zones.is_empty() && i.name.starts_with("wan")))
        })
        .collect()
}

/// Why a WAN interface that is down is no fault: it is not meant to start at boot, or it is the
/// IPv6 side (`wan6`) of a line that works over another WAN interface, as on IPv4-only lines.
pub fn down_by_design(i: &Iface, wan: &[&Iface]) -> Option<&'static str> {
    if i.up || i.pending {
        return None;
    }
    if !i.autostart {
        return Some("it is not started at boot (auto is off)");
    }
    let ipv6_only = matches!(i.proto.as_str(), "dhcpv6" | "6in4" | "6to4" | "6rd");
    let carried = wan
        .iter()
        .any(|o| o.name != i.name && o.up && o.has_default_route());
    (ipv6_only && carried)
        .then_some("the line has no IPv6 and the other WAN interface carries traffic")
}

/// Addresses the router holds on `wan` that hosts on the internet could reach directly.
pub fn public_addresses(wan: &[&Iface]) -> Vec<IpAddr> {
    wan.iter()
        .flat_map(|i| i.addresses())
        .filter(|a| is_public(*a))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn dump() -> Value {
        json!({"interface": [
            {"interface": "lan", "up": true, "proto": "static", "l3_device": "br-lan",
             "ipv4-address": [{"address": "192.0.2.1", "mask": 24}], "route": []},
            {"interface": "wan", "up": true, "proto": "dhcp", "l3_device": "eth1", "uptime": 5,
             "ipv4-address": [{"address": "203.0.113.7", "mask": 24}],
             "route": [{"target": "0.0.0.0", "mask": 0, "nexthop": "203.0.113.1"}]},
            {"interface": "loopback", "up": true, "l3_device": "lo"}
        ]})
    }

    #[test]
    fn wan_is_found_by_default_route_and_by_name() {
        let ifaces = parse_interfaces(&dump());
        let zones = vec![
            Zone {
                name: "lan".into(),
                networks: vec!["lan".into()],
                ..Default::default()
            },
            Zone {
                name: "uplink".into(),
                networks: vec!["wan".into()],
                ..Default::default()
            },
            Zone {
                name: "wan".into(),
                networks: vec![],
                ..Default::default()
            },
        ];
        let w = wan_zones(&ifaces, &zones);
        let names: Vec<&str> = w.iter().map(|z| z.name.as_str()).collect();
        assert_eq!(names, ["uplink", "wan"]);
        let wi = wan_interfaces(&ifaces, &zones);
        assert_eq!(wi.len(), 1);
        assert_eq!(wi[0].gateway(false), Some("203.0.113.1"));
        assert_eq!(
            public_addresses(&wi),
            ["203.0.113.7".parse::<IpAddr>().unwrap()]
        );
    }

    #[test]
    fn a_down_wan_is_still_found_through_the_zone_named_wan() {
        let mut d = dump();
        d["interface"][1]["up"] = json!(false);
        d["interface"][1]["route"] = json!([]);
        let ifaces = parse_interfaces(&d);
        let zones = vec![Zone {
            name: "wan".into(),
            networks: vec!["wan".into()],
            ..Default::default()
        }];
        let wi = wan_interfaces(&ifaces, &zones);
        assert_eq!(wi.len(), 1);
        assert!(!wi[0].up);
    }

    #[test]
    fn private_wan_address_is_not_public() {
        let mut d = dump();
        d["interface"][1]["ipv4-address"][0]["address"] = json!("100.64.1.2");
        let ifaces = parse_interfaces(&d);
        assert!(public_addresses(&wan_interfaces(&ifaces, &[])).is_empty());
    }

    #[test]
    fn a_vpn_with_the_default_route_does_not_hide_the_wan_zone() {
        let mut d = dump();
        d["interface"][1]["route"] = json!([]);
        d["interface"]
            .as_array_mut()
            .unwrap()
            .push(json!({"interface": "vpn", "up": true, "l3_device": "wg0",
            "route": [{"target": "0.0.0.0", "mask": 0, "nexthop": "10.0.0.1"}]}));
        let ifaces = parse_interfaces(&d);
        let zone = |name: &str, net: &str| Zone {
            name: name.into(),
            networks: vec![net.into()],
            ..Default::default()
        };
        let zones = vec![
            zone("lan", "lan"),
            zone("wan", "wan"),
            zone("tunnel", "vpn"),
        ];
        let names: Vec<&str> = wan_zones(&ifaces, &zones)
            .iter()
            .map(|z| z.name.as_str())
            .collect();
        assert_eq!(names, ["wan", "tunnel"]);
    }
}
