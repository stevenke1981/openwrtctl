//! What the firewall rules let in from the internet: to the router itself and to other hosts.
//! Whatever is not understood counts as open.
use super::zones::{Policy, Zones, family};
use crate::model::uci::Section;
use ipnet::IpNet;
use std::net::IpAddr;

const ALL: (u16, u16) = (0, 65535);

/// Protocols and destination ports.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Traffic {
    pub tcp: Vec<(u16, u16)>,
    pub udp: Vec<(u16, u16)>,
    /// Protocols without ports, e.g. `icmp`.
    pub other: Vec<String>,
    pub everything: bool,
}

impl Traffic {
    pub fn everything() -> Self {
        Traffic {
            tcp: vec![ALL],
            udp: vec![ALL],
            other: vec![],
            everything: true,
        }
    }
    /// `ports`: the option that has them. firewall4 only looks at ports for TCP and UDP: a rule
    /// for `all` protocols with a port opens every port.
    fn parse(s: &Section, ports: &str) -> Self {
        let protocols: Vec<String> = s.list("proto").iter().map(|p| p.to_lowercase()).collect();
        let any = |p: &String| p.contains('!') || matches!(p.as_str(), "all" | "any" | "*" | "0");
        if protocols.iter().any(any) {
            return Self::everything();
        }
        let range = |p: &str| -> Option<(u16, u16)> {
            let (a, b) = p.split_once(['-', ':']).unwrap_or((p, p));
            Some((a.parse().ok()?, b.parse().ok()?))
        };
        let ports = s.list(ports);
        let ports = match ports.iter().map(|p| range(p)).collect::<Option<Vec<_>>>() {
            Some(p) if !p.is_empty() => p,
            _ => vec![ALL],
        };
        let mut t = Traffic::default();
        let default = vec!["tcpudp".to_string()];
        for p in if protocols.is_empty() {
            &default
        } else {
            &protocols
        } {
            match p.as_str() {
                "tcp" | "6" => t.tcp = ports.clone(),
                "udp" | "17" => t.udp = ports.clone(),
                "tcpudp" => (t.tcp, t.udp) = (ports.clone(), ports.clone()),
                "1" | "58" | "icmpv6" | "ipv6-icmp" => t.other.push("icmp".into()),
                "2" => t.other.push("igmp".into()),
                other => t.other.push(other.into()),
            }
        }
        t
    }
    pub fn has_tcp(&self, port: u16) -> bool {
        self.tcp.iter().any(|(a, b)| (*a..=*b).contains(&port))
    }
    pub fn has_udp(&self, port: u16) -> bool {
        self.udp.iter().any(|(a, b)| (*a..=*b).contains(&port))
    }
    /// Every port of one protocol.
    pub fn whole(&self) -> bool {
        self.everything || self.tcp.contains(&ALL) || self.udp.contains(&ALL)
    }
    /// Whether nothing else than these single ports is let in.
    pub fn only(&self, tcp: &[u16], udp: &[u16]) -> bool {
        let within = |ranges: &[(u16, u16)], ports: &[u16]| {
            ranges.iter().all(|(a, b)| a == b && ports.contains(a))
        };
        !self.everything
            && self.other.is_empty()
            && within(&self.tcp, tcp)
            && within(&self.udp, udp)
    }
}

impl std::fmt::Display for Traffic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.everything {
            return f.write_str("all ports and protocols");
        }
        let mut parts = vec![];
        for (name, ranges) in [("TCP", &self.tcp), ("UDP", &self.udp)] {
            if ranges.is_empty() {
                continue;
            }
            let ports: Vec<String> = ranges
                .iter()
                .map(|r| match r {
                    &ALL => "all ports".into(),
                    (a, b) if a == b => a.to_string(),
                    (a, b) => format!("{a}-{b}"),
                })
                .collect();
            parts.push(format!("{name} {}", ports.join(", ")));
        }
        parts.extend(self.other.iter().map(|o| o.to_uppercase()));
        f.write_str(&parts.join(", "))
    }
}

/// Where a section is. The name of an anonymous one changes with its content, its place does not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    pub section: String,
    pub kind: String,
    /// Among the sections of this type.
    pub index: usize,
}

/// A way from the internet to the router itself.
#[derive(Debug, Clone, PartialEq)]
pub struct Opening {
    pub name: String,
    /// `None` when a service installed the rule.
    pub place: Option<Place>,
    pub traffic: Traffic,
    /// Only for some source addresses.
    pub limited: bool,
    /// The rule is for every zone, the local ones too.
    pub any_zone: bool,
    pub family: Option<u8>,
}

/// A way from the internet to a host behind the router.
#[derive(Debug, Clone, PartialEq)]
pub struct Exposure {
    pub name: String,
    /// Ports as the internet sees them.
    pub traffic: Traffic,
    /// Ports on the target.
    pub inner: Traffic,
    pub target: String,
    pub limited: bool,
    pub family: Option<u8>,
}

fn limited(s: &Section) -> bool {
    let narrow = |entry: &&str| {
        let net = entry.parse::<IpNet>();
        let net = net.or_else(|_| entry.parse::<IpAddr>().map(IpNet::from));
        net.is_ok_and(|n| n.prefix_len() >= if n.addr().is_ipv4() { 8 } else { 16 })
    };
    let sources = s.list("src_ip");
    !sources.is_empty() && sources.iter().all(narrow)
}

/// Sections of one type that are switched on, with their place and a name to show.
fn active<'a>(
    sections: &'a [Section],
    installed: &'a [Section],
    kind: &'static str,
) -> impl Iterator<Item = (&'a Section, Option<Place>, String)> {
    let saved = sections.iter().filter(move |s| s.kind == kind);
    let saved = saved.enumerate().map(move |(index, s)| {
        let place = Place {
            section: s.name.clone(),
            kind: kind.to_string(),
            index,
        };
        let fallback = match s.anonymous {
            true => format!("@{kind}[{index}]"),
            false => s.name.clone(),
        };
        (s, Some(place), fallback)
    });
    let others = installed.iter().filter(move |s| s.kind == kind);
    saved
        .chain(others.map(|s| (s, None, "unnamed".to_string())))
        .filter(|(s, _, _)| s.flag("enabled") != Some(false))
        .map(|(s, place, fallback)| {
            let name = s.get("name").map(str::trim).filter(|n| !n.is_empty());
            (s, place, name.map_or(fallback, str::to_string))
        })
}

fn accepts(s: &Section) -> bool {
    s.get("target").and_then(Policy::parse) == Some(Policy::Accept)
}

/// Whether the source of a rule includes the internet; `Some(true)` when it is every zone.
fn from_wan(s: &Section, zones: &Zones) -> Option<bool> {
    match s.get("src")? {
        "*" => match (s.get("device"), s.get("direction")) {
            // Bound to a device that is no uplink.
            (Some(d), None | Some("in")) if !zones.uplinks().any(|i| i.device == d) => zones
                .interfaces
                .iter()
                .all(|i| i.device != d)
                .then_some(true),
            _ => Some(true),
        },
        zone => zones.is_wan(zone).then_some(false),
    }
}

fn is_dnat(s: &Section) -> bool {
    // Everything but SNAT ends up as DNAT in firewall4.
    let target = s.get("target").unwrap_or("dnat").to_lowercase();
    target.is_empty() || !"snat".starts_with(&target)
}

/// Port forwards without a target, or with the router's own address, end at the router.
fn ends_here(s: &Section, zones: &Zones) -> bool {
    match s.get("dest_ip").map(str::trim).filter(|d| !d.is_empty()) {
        None => true,
        Some(ip) => {
            let address = ip.split('/').next().unwrap_or_default();
            address.parse().is_ok_and(|ip| zones.own_address(ip))
        }
    }
}

fn inner(s: &Section) -> Traffic {
    let port = if s.get("dest_port").is_some() {
        "dest_port"
    } else {
        "src_dport"
    };
    Traffic::parse(s, port)
}

pub fn openings(zones: &Zones, sections: &[Section], installed: &[Section]) -> Vec<Opening> {
    let rules = active(sections, installed, "rule").filter_map(|(s, place, name)| {
        let any_zone = from_wan(s, zones)?;
        (accepts(s) && s.get("dest").is_none()).then(|| Opening {
            name,
            place,
            traffic: Traffic::parse(s, "dest_port"),
            limited: limited(s),
            any_zone,
            family: family(s),
        })
    });
    let forwards = active(sections, installed, "redirect").filter_map(|(s, place, name)| {
        let any_zone = from_wan(s, zones)?;
        (is_dnat(s) && ends_here(s, zones)).then(|| Opening {
            name,
            place,
            traffic: inner(s),
            limited: limited(s),
            any_zone,
            family: family(s),
        })
    });
    rules.chain(forwards).collect()
}

pub fn exposures(zones: &Zones, sections: &[Section], installed: &[Section]) -> Vec<Exposure> {
    let place = |s: &Section| {
        let host = s.get("dest_ip").unwrap_or("every host");
        let port = s.get("dest_port").or(s.get("src_dport"));
        match (port, s.get("dest")) {
            (Some(p), Some(z)) => format!("{host} port {p} in zone {z}"),
            (Some(p), None) => format!("{host} port {p}"),
            (None, Some(z)) => format!("{host} in zone {z}"),
            (None, None) => host.to_string(),
        }
    };
    let rules = active(sections, installed, "rule").filter_map(|(s, _, name)| {
        from_wan(s, zones)?;
        let dest = s.get("dest")?;
        // From the internet to the internet is no way in.
        (accepts(s) && !zones.is_wan(dest)).then(|| Exposure {
            name,
            traffic: Traffic::parse(s, "dest_port"),
            inner: Traffic::parse(s, "dest_port"),
            target: place(s),
            limited: limited(s),
            family: family(s),
        })
    });
    let forwards = active(sections, installed, "redirect").filter_map(|(s, _, name)| {
        from_wan(s, zones)?;
        (is_dnat(s) && !ends_here(s, zones)).then(|| Exposure {
            name,
            traffic: Traffic::parse(s, "src_dport"),
            inner: inner(s),
            target: place(s),
            limited: limited(s),
            family: family(s),
        })
    });
    rules.chain(forwards).collect()
}

/// `forwarding` sections that let the internet into another zone, as that zone's name.
pub fn ways_in(zones: &Zones, sections: &[Section], installed: &[Section]) -> Vec<String> {
    active(sections, installed, "forwarding")
        .filter_map(|(s, _, _)| {
            let dest = s.get("dest")?;
            from_wan(s, zones)?;
            (dest == "*" || !zones.is_wan(dest)).then(|| dest.to_string())
        })
        .collect()
}

/// Zones that `from` may open connections to.
pub fn reachable_from(from: &str, sections: &[Section], installed: &[Section]) -> Vec<String> {
    let source = |s: &Section| matches!(s.get("src"), Some(z) if z == from || z == "*");
    let forwardings = active(sections, installed, "forwarding").map(|(s, ..)| s);
    let rules = active(sections, installed, "rule").map(|(s, ..)| s);
    forwardings
        .chain(rules.filter(|s| accepts(s)))
        .filter(|s| source(s))
        .filter_map(|s| Some(s.get("dest")?.to_string()))
        .collect()
}

/// Zones that `from` may open any connection to, for both address families and at any time.
pub fn fully_open_from(from: &str, sections: &[Section], installed: &[Section]) -> Vec<String> {
    const LIMITS: &[&str] = &[
        "src_ip",
        "dest_ip",
        "src_mac",
        "src_port",
        "ipset",
        "mark",
        "extra",
        "helper",
        "start_time",
        "stop_time",
        "start_date",
        "stop_date",
        "weekdays",
        "monthdays",
        "device",
    ];
    let both = |s: &Section| family(s).is_none();
    let forwardings = active(sections, installed, "forwarding").map(|(s, ..)| s);
    let rules = active(sections, installed, "rule").map(|(s, ..)| s);
    let rules = rules.filter(|s| {
        let t = Traffic::parse(s, "dest_port");
        accepts(s)
            && t.tcp.contains(&ALL)
            && t.udp.contains(&ALL)
            && LIMITS.iter().all(|l| s.get(l).is_none())
    });
    forwardings
        .filter(|s| s.get("src") == Some(from) || s.get("src") == Some("*"))
        .chain(rules.filter(|s| s.get("src") == Some(from) || s.get("src") == Some("*")))
        .filter(|s| both(s))
        .filter_map(|s| Some(s.get("dest")?.to_string()))
        .collect()
}

#[cfg(test)]
#[path = "rules_tests.rs"]
mod tests;
