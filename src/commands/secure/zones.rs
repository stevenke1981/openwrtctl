//! Which zone an interface belongs to, which zones face the internet, and through which one this
//! computer comes in. Follows firewall4 (`fw4.uc`): the first zone that matches the device and the
//! address family decides; without one the `defaults` section does.
use super::facts::{Facts, Part};
use crate::config::is_public;
use crate::model::uci::Section;
use crate::model::{list, number, text};
use ipnet::IpNet;
use serde_json::Value;
use std::collections::BTreeSet;
use std::net::IpAddr;

#[derive(Debug, Clone, PartialEq)]
pub struct Interface {
    pub name: String,
    pub proto: String,
    /// Layer 3 device; empty while the interface is down.
    pub device: String,
    /// Zone set by the protocol handler.
    zone: String,
    /// The router's own addresses with the size of their network.
    pub addresses: Vec<IpNet>,
    routes: Vec<IpNet>,
    pub default_route: bool,
}

impl Interface {
    pub fn parse(v: &Value) -> Self {
        let net = |v: &Value, key: &str| -> Option<IpNet> {
            let ip: IpAddr = text(v, key).parse().ok()?;
            IpNet::new(ip, u8::try_from(number(v, "mask")?).ok()?).ok()
        };
        let mut addresses: Vec<IpNet> = ["ipv4-address", "ipv6-address"]
            .iter()
            .flat_map(|k| list(v, k))
            .filter_map(|a| net(a, "address"))
            .collect();
        let delegated = list(v, "ipv6-prefix-assignment").iter();
        addresses.extend(delegated.filter_map(|a| net(&a["local-address"], "address")));
        let routes: Vec<IpNet> = list(v, "route")
            .iter()
            .filter_map(|r| net(r, "target"))
            .collect();
        let device = [text(v, "l3_device"), text(v, "device")];
        Interface {
            name: text(v, "interface"),
            proto: text(v, "proto"),
            device: device
                .into_iter()
                .find(|d| !d.is_empty())
                .unwrap_or_default(),
            zone: text(&v["data"], "zone"),
            addresses,
            default_route: routes.iter().any(|r| r.prefix_len() == 0),
            routes: routes.into_iter().filter(|r| r.prefix_len() > 0).collect(),
        }
    }
    /// By the usual names and by protocols that only a provider's side uses. This also works while
    /// the interface is down.
    fn named_wan(&self) -> bool {
        const UPLINKS: &[&str] = &[
            "pppoe",
            "pppoa",
            "pptp",
            "l2tp",
            "3g",
            "qmi",
            "mbim",
            "ncm",
            "wwan",
            "modemmanager",
            "directip",
            "dslite",
            "map",
            "6in4",
            "6to4",
            "6rd",
            "464xlat",
        ];
        wan_name(&self.name) || UPLINKS.contains(&self.proto.as_str())
    }
    fn faces_internet(&self) -> bool {
        self.name != "loopback" && (self.default_route || self.named_wan())
    }
    /// A protocol or device that carries another connection inside.
    fn tunnel(&self) -> bool {
        !matches!(self.proto.as_str(), "static" | "dhcp" | "dhcpv6") || tunnel_device(&self.device)
    }
}

pub fn tunnel_device(name: &str) -> bool {
    const DEVICES: &[&str] = &[
        "tun",
        "tap",
        "wg",
        "ppp",
        "tailscale",
        "zt",
        "gre",
        "vti",
        "ipsec",
        "xfrm",
        "sit",
        "l2tp",
        "pptp",
        "he-",
        "vx",
    ];
    DEVICES.iter().any(|d| name.starts_with(d))
}

fn wan_name(name: &str) -> bool {
    let n = name.to_lowercase();
    n.starts_with("wan") || n.starts_with("wwan")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Policy {
    Accept,
    Reject,
    Drop,
}

impl Policy {
    /// firewall4 accepts every beginning of the word in any case.
    pub fn parse(value: &str) -> Option<Self> {
        let v = value.to_lowercase();
        let all = [
            ("accept", Policy::Accept),
            ("reject", Policy::Reject),
            ("drop", Policy::Drop),
        ];
        let mut hit = all.into_iter().filter(|(name, _)| name.starts_with(&v));
        hit.next().filter(|_| !v.is_empty()).map(|(_, p)| p)
    }
    pub fn name(self) -> &'static str {
        match self {
            Policy::Accept => "accept",
            Policy::Reject => "reject",
            Policy::Drop => "drop",
        }
    }
}

/// `None`: both families. A value firewall4 does not know makes it skip the section.
pub fn family(s: &Section) -> Option<u8> {
    match s.get("family").unwrap_or("any") {
        "any" | "all" | "*" => None,
        "inet" => Some(4),
        f if f.contains('4') => Some(4),
        f if f.contains('6') => Some(6),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Zone {
    pub name: String,
    /// UCI section; `None` for a zone that a service installs.
    pub section: Option<String>,
    pub input: Policy,
    pub forward: Policy,
    family: Option<u8>,
    networks: Vec<String>,
    devices: Vec<String>,
    subnets: Vec<String>,
    masq: bool,
}

impl Zone {
    /// Whether the settings name this network for the zone.
    pub fn by_network(&self, network: &str) -> bool {
        self.networks.iter().any(|n| n == network)
    }
    /// Whether packets that come in on `i` can match this zone.
    fn covers(&self, i: &Interface, all: &[Interface]) -> bool {
        let (not, plain): (Vec<&String>, Vec<&String>) =
            self.networks.iter().partition(|n| n.starts_with('!'));
        let device_of = |name: &str| {
            let found = all.iter().find(|x| x.name == name);
            found.map(|x| x.device.as_str()).filter(|d| !d.is_empty())
        };
        if plain.iter().any(|n| **n == i.name)
            || (!i.zone.is_empty() && i.zone == self.name)
            || (!i.device.is_empty() && plain.iter().any(|n| device_of(n) == Some(&i.device)))
        {
            return true;
        }
        let matches = |pattern: &str| match pattern.strip_suffix('+') {
            Some(start) => i.device.starts_with(start),
            None => i.device == pattern,
        };
        let (not_devices, devices): (Vec<&String>, Vec<&String>) =
            self.devices.iter().partition(|d| d.starts_with('!'));
        if !i.device.is_empty() && devices.iter().any(|d| matches(d)) {
            return true;
        }
        let strip = |v: &str| v.trim_start_matches('!').trim().to_string();
        if plain.is_empty() && devices.is_empty() {
            if !not.is_empty() || !not_devices.is_empty() {
                // Only exceptions: everything else matches.
                return !not.iter().any(|n| {
                    let n = strip(n);
                    n == i.name || device_of(&n) == Some(&i.device)
                }) && !not_devices.iter().any(|d| matches(&strip(d)));
            }
            // Only source addresses: the internet is in it when one entry covers everything.
            return self
                .subnets
                .iter()
                .any(|s| s.starts_with('!') || s.ends_with("/0"));
        }
        false
    }
}

/// How this computer reaches the router.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Path {
    /// Through this local interface and zone.
    Local { interface: String, zone: String },
    /// Changing what the internet can reach could cut this connection, or that cannot be ruled out.
    Risky(String),
}

pub struct Zones {
    pub zones: Vec<Zone>,
    pub interfaces: Vec<Interface>,
    pub default_input: Policy,
    pub default_forward: Policy,
    pub defaults_section: Option<String>,
}

impl Zones {
    pub fn new(facts: &Facts) -> Result<Zones, String> {
        let sections = match facts.config("firewall") {
            Part::Known(s) => s,
            Part::Missing => &vec![],
            Part::Unreadable(r) => return Err(r.clone()),
        };
        let Some(interfaces) = facts.interfaces.known() else {
            return Err(facts.interfaces.reason());
        };
        let installed = facts.service_rules.known().map_or(&[][..], Vec::as_slice);
        let mut zones = Self::from(sections, installed, interfaces.clone());
        if *facts.config("firewall") == Part::Missing {
            // Nothing filters.
            (zones.default_input, zones.default_forward) = (Policy::Accept, Policy::Accept);
        }
        Ok(zones)
    }

    pub fn from(sections: &[Section], installed: &[Section], interfaces: Vec<Interface>) -> Zones {
        let defaults = sections.iter().find(|s| s.kind == "defaults");
        let default = |option| {
            let value = defaults.and_then(|d| d.get(option));
            value.and_then(Policy::parse).unwrap_or(Policy::Drop)
        };
        let (default_input, default_forward) = (default("input"), default("forward"));
        let mut zones: Vec<Zone> = vec![];
        let from_services = installed.iter().map(|s| (s, false));
        for (s, saved) in from_services.chain(sections.iter().map(|s| (s, true))) {
            let name = s.get("name").unwrap_or_default().to_string();
            let policy = |option, default| match s.get(option) {
                Some(v) => Policy::parse(v),
                None => Some(default),
            };
            // firewall4 ignores a zone that is off, has no name, repeats one or has a bad policy.
            // Its interfaces then get the defaults.
            let (Some(input), Some(forward)) = (
                policy("input", default_input),
                policy("forward", default_forward),
            ) else {
                continue;
            };
            if s.kind != "zone"
                || name.is_empty()
                || s.flag("enabled") == Some(false)
                || zones.iter().any(|z| z.name == name)
            {
                continue;
            }
            let words = |o: &str| s.list(o).iter().map(|w| w.to_string()).collect();
            zones.push(Zone {
                name,
                section: saved.then(|| s.name.clone()),
                input,
                forward,
                family: family(s),
                networks: words("network"),
                devices: words("device"),
                subnets: words("subnet"),
                masq: s.flag("masq") == Some(true),
            });
        }
        Zones {
            zones,
            interfaces,
            default_input,
            default_forward,
            defaults_section: defaults.map(|d| d.name.clone()),
        }
    }

    /// Every zone that can decide about packets from `i`. Usually one.
    pub fn of(&self, i: &Interface) -> Vec<&Zone> {
        let covers = |z: &&Zone| z.covers(i, &self.interfaces);
        self.zones.iter().filter(covers).collect()
    }

    /// Address families of `i` that no zone takes care of.
    fn unzoned(&self, i: &Interface) -> Vec<u8> {
        let zones = self.of(i);
        // A zone with source addresses only takes the packets that come from them.
        let takes = |z: &&&Zone, f: u8| z.family.is_none_or(|zf| zf == f) && z.subnets.is_empty();
        let open = |f: &u8| !zones.iter().any(|z| takes(&z, *f));
        [4, 6].into_iter().filter(open).collect()
    }

    /// Local networks whose packets fall through to the defaults.
    pub fn unzoned_locals(&self) -> Vec<&Interface> {
        let local = |i: &&Interface| i.name != "loopback" && !i.faces_internet();
        let devices = self.interfaces.iter().filter(|i| !i.device.is_empty());
        devices
            .filter(local)
            .filter(|i| !self.unzoned(i).is_empty())
            .collect()
    }

    /// The zones the internet can come in through.
    pub fn wan(&self) -> Vec<&Zone> {
        self.zones
            .iter()
            .filter(|z| {
                wan_name(&z.name)
                    || z.networks.iter().any(|n| wan_name(n))
                    || self.uplinks().any(|i| z.covers(i, &self.interfaces))
            })
            .collect()
    }

    pub fn is_wan(&self, zone: &str) -> bool {
        self.wan().iter().any(|z| z.name == zone)
    }

    pub fn uplinks(&self) -> impl Iterator<Item = &Interface> + Clone {
        self.interfaces.iter().filter(|i| i.faces_internet())
    }

    /// Uplinks whose packets fall through to the defaults, with the families.
    pub fn unzoned_uplinks(&self) -> Vec<(&Interface, Vec<u8>)> {
        self.uplinks()
            .map(|i| (i, self.unzoned(i)))
            .filter(|(i, f)| !f.is_empty() && !i.device.is_empty())
            .collect()
    }

    /// An access point behind another router: its default route leaves through the local network,
    /// where this computer is too.
    pub fn behind_router(&self, i: &Interface, client: Option<IpAddr>) -> bool {
        let wan = |z: &&Zone| z.masq || wan_name(&z.name) || z.networks.iter().any(|n| wan_name(n));
        let mut v4 = i.addresses.iter().filter(|a| a.addr().is_ipv4());
        !i.named_wan()
            && !i.tunnel()
            && !self.of(i).iter().any(wan)
            && v4.all(|a| !is_public(a.addr()))
            && client.is_some_and(|c| i.addresses.iter().any(|a| a.contains(&c.to_canonical())))
    }

    /// The same for all uplinks of a zone.
    pub fn zone_behind_router(&self, zone: &Zone, client: Option<IpAddr>) -> bool {
        let mut uplinks = self.uplinks().filter(|i| zone.covers(i, &self.interfaces));
        let known = uplinks.clone().next().is_some();
        known && uplinks.all(|i| self.behind_router(i, client))
    }

    /// Networks of a zone that are not uplinks.
    pub fn local_networks(&self, zone: &Zone) -> Vec<String> {
        let members = self.interfaces.iter().filter(|i| {
            i.name != "loopback" && !i.faces_internet() && zone.covers(i, &self.interfaces)
        });
        let mut names: BTreeSet<String> = members.map(|i| i.name.clone()).collect();
        for n in &zone.networks {
            let known = self.interfaces.iter().any(|i| i.name == *n);
            if !n.starts_with('!') && !known && !wan_name(n) {
                names.insert(n.clone());
            }
        }
        names.into_iter().collect()
    }

    /// The most specific network or route decides, as in the router's routing table.
    pub fn path(&self, client: Option<IpAddr>) -> Path {
        let risky = |why: &str| Path::Risky(why.to_string());
        let Some(ip) = client.map(|c| c.to_canonical()) else {
            return risky("the router does not say from which address this computer connects");
        };
        let link_local = matches!(ip, IpAddr::V6(a) if a.is_unicast_link_local());
        let own = self.interfaces.iter().flat_map(|i| &i.addresses);
        if ip.is_loopback() || own.clone().any(|a| a.addr() == ip) {
            return risky("this connection comes in through a tunnel or proxy on the router");
        }
        if link_local {
            return risky("a link-local address does not tell the interface");
        }
        let best = |i: &Interface| {
            let nets = i.addresses.iter().chain(&i.routes);
            nets.filter(|n| n.contains(&ip))
                .map(IpNet::prefix_len)
                .max()
        };
        let Some(longest) = self.interfaces.iter().filter_map(best).max() else {
            return risky("this computer reaches the router through the internet side");
        };
        let mut found: Option<(String, String)> = None;
        for i in self.interfaces.iter().filter(|i| best(i) == Some(longest)) {
            if i.faces_internet() || self.of(i).iter().any(|z| self.is_wan(&z.name)) {
                return risky("this computer reaches the router through the internet side");
            }
            if i.tunnel() {
                return risky(
                    "this connection comes in through a VPN, which may need an open port",
                );
            }
            let [zone] = self.of(i)[..] else {
                return risky("the interface of this connection is not in exactly one zone");
            };
            match &found {
                Some((_, z)) if *z != zone.name => {
                    return risky("the network of this computer is in several zones");
                }
                _ => found = Some((i.name.clone(), zone.name.clone())),
            }
        }
        match found {
            Some((interface, zone)) => Path::Local { interface, zone },
            None => risky("the interface of this connection is not known"),
        }
    }

    /// Whether an address is in a network behind the router.
    pub fn local(&self, ip: IpAddr) -> bool {
        let behind = self.interfaces.iter().filter(|i| !i.faces_internet());
        let mut networks = behind.flat_map(|i| &i.addresses);
        networks.any(|n| n.contains(&ip.to_canonical()))
    }

    /// Whether one of the router's own addresses is meant.
    pub fn own_address(&self, ip: IpAddr) -> bool {
        let mut all = self.interfaces.iter().flat_map(|i| &i.addresses);
        ip.is_loopback() || all.any(|a| a.addr() == ip.to_canonical())
    }
}

#[cfg(test)]
#[path = "zones_tests.rs"]
mod tests;
