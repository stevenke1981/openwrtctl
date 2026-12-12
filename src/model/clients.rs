//! Devices on the network, merged from DHCP leases, the neighbour table, Wi-Fi associations and
//! the fixed leases in the configuration. A lease is not proof that a device is online and a
//! device without a lease is still a client, so every client says how it was seen.
use super::{list, number, text};
use crate::error::{Error, Result};
use crate::model::uci;
use crate::router::{Call, Exec, Router};
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;

/// How we know that a client is there, strongest first. Only `Wifi` and `Reachable` count as online.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Evidence {
    /// Associated with an access point of this router right now.
    Wifi,
    /// The neighbour table says it answered recently (REACHABLE, DELAY or PROBE).
    Reachable,
    /// Known to the neighbour table, but not heard from lately: may be online, may be gone.
    Stale,
    /// Only a DHCP lease: proves nothing about now.
    LeaseOnly,
}

impl Evidence {
    pub fn online(self) -> bool {
        matches!(self, Evidence::Wifi | Evidence::Reachable)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Client {
    /// Lower case; empty when only an IPv6 lease with an unrelated DUID is known.
    pub mac: String,
    /// Locally administered address, as phones use for privacy: it can change.
    pub randomised_mac: bool,
    pub ipv4: Vec<String>,
    pub ipv6: Vec<String>,
    pub name: String,
    pub interface: String,
    /// dBm
    pub signal: Option<i64>,
    /// kbit/s
    pub rx_rate: Option<u64>,
    pub tx_rate: Option<u64>,
    pub wifi: bool,
    pub has_lease: bool,
    /// Seconds left; `None` when unknown or infinite.
    pub lease_remaining: Option<u64>,
    pub lease_infinite: bool,
    pub fixed_lease: bool,
    pub online: bool,
    pub evidence: Evidence,
}

impl Client {
    fn new(mac: &str) -> Self {
        Client {
            mac: mac.to_string(),
            randomised_mac: is_randomised(mac),
            ipv4: vec![],
            ipv6: vec![],
            name: String::new(),
            interface: String::new(),
            signal: None,
            rx_rate: None,
            tx_rate: None,
            wifi: false,
            has_lease: false,
            lease_remaining: None,
            lease_infinite: false,
            fixed_lease: false,
            online: false,
            evidence: Evidence::LeaseOnly,
        }
    }
    fn see(&mut self, e: Evidence) {
        self.evidence = self.evidence.min(e);
        self.online = self.evidence.online();
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Source {
    pub name: String,
    /// `ok`, `missing` (not installed) or `unreadable`.
    pub status: String,
    pub detail: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Clients {
    pub clients: Vec<Client>,
    pub sources: Vec<Source>,
}

pub fn normalize_mac(s: &str) -> Option<String> {
    let t = s.trim().to_lowercase().replace('-', ":");
    let parts: Vec<&str> = t.split(':').collect();
    let ok = parts.len() == 6
        && parts
            .iter()
            .all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()));
    (ok && t != "00:00:00:00:00:00").then_some(t)
}

pub fn is_randomised(mac: &str) -> bool {
    u8::from_str_radix(mac.get(..2).unwrap_or("00"), 16).is_ok_and(|b| b & 2 != 0)
}

/// The link-layer address inside a DUID of type 1 (LLT) or 3 (LL) over Ethernet.
pub fn mac_from_duid(duid: &str) -> Option<String> {
    let hex: String = duid.chars().filter(char::is_ascii_hexdigit).collect();
    let bytes: Vec<u8> = (0..hex.len() / 2)
        .filter_map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok())
        .collect();
    let mac = match bytes.as_slice() {
        [0, 1, 0, 1, _, _, _, _, m @ ..] if m.len() == 6 => m,
        [0, 3, 0, 1, m @ ..] if m.len() == 6 => m,
        _ => return None,
    };
    let text: Vec<String> = mac.iter().map(|b| format!("{b:02x}")).collect();
    normalize_mac(&text.join(":"))
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Lease {
    pub mac: Option<String>,
    pub ip: String,
    pub name: String,
    pub remaining: Option<u64>,
    pub infinite: bool,
    pub interface: String,
}

fn clean_name(n: &str) -> String {
    match n.trim() {
        "*" | "-" => String::new(),
        n => n.to_string(),
    }
}

/// `/tmp/dhcp.leases`: `EXPIRY MAC IP NAME CLIENTID` for IPv4, `EXPIRY IAID IPV6 NAME DUID` for
/// IPv6. `now` is the router's clock; without it the remaining time is unknown.
pub fn parse_lease_file(content: &str, now: Option<u64>) -> Vec<Lease> {
    content
        .lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() < 3 || f[0] == "duid" {
                return None;
            }
            let expiry: u64 = f[0].parse().ok()?;
            let (mac, ip) = match normalize_mac(f[1]) {
                Some(m) => (Some(m), f[2].to_string()),
                None => (f.get(4).and_then(|d| mac_from_duid(d)), f[2].to_string()),
            };
            Some(Lease {
                mac,
                ip,
                name: clean_name(f.get(3).copied().unwrap_or("")),
                infinite: expiry == 0,
                remaining: (expiry != 0)
                    .then(|| now.map(|n| expiry.saturating_sub(n)))
                    .flatten(),
                interface: String::new(),
            })
        })
        .collect()
}

/// `luci-rpc getDHCPLeases`: `expires` is the time left.
pub fn parse_luci_leases(v: &Value) -> Vec<Lease> {
    let mut out = vec![];
    for l in list(v, "dhcp_leases") {
        out.push(Lease {
            mac: normalize_mac(&text(l, "macaddr")),
            ip: text(l, "ipaddr"),
            name: clean_name(&text(l, "hostname")),
            remaining: number(l, "expires"),
            infinite: false,
            interface: String::new(),
        });
    }
    for l in list(v, "dhcp6_leases") {
        let mac = normalize_mac(&text(l, "macaddr")).or_else(|| mac_from_duid(&text(l, "duid")));
        let mut ips: Vec<String> = list(l, "ip6addrs")
            .iter()
            .filter_map(|a| {
                a.as_str()
                    .map(|s| s.split('/').next().unwrap_or(s).to_string())
            })
            .collect();
        if ips.is_empty() {
            ips.push(text(l, "ip6addr"));
        }
        for ip in ips.into_iter().filter(|i| !i.is_empty()) {
            out.push(Lease {
                mac: mac.clone(),
                ip,
                name: clean_name(&text(l, "hostname")),
                remaining: number(l, "expires"),
                ..Default::default()
            });
        }
    }
    out.retain(|l| !l.ip.is_empty());
    out
}

/// odhcpd's `dhcp ipv6leases`.
pub fn parse_ipv6_leases(v: &Value) -> Vec<Lease> {
    let mut out = vec![];
    let Some(devices) = v["device"].as_object() else {
        return out;
    };
    for (dev, d) in devices {
        for l in list(d, "leases") {
            let mac = mac_from_duid(&text(l, "duid"));
            let name = clean_name(&text(l, "hostname"));
            for a in list(l, "ipv6-addr") {
                let (ip, valid) = match a {
                    Value::String(s) => (s.clone(), None),
                    _ => (text(a, "address"), number(a, "valid-lifetime")),
                };
                if ip.is_empty() {
                    continue;
                }
                out.push(Lease {
                    mac: mac.clone(),
                    ip,
                    name: name.clone(),
                    infinite: valid == Some(u32::MAX as u64),
                    remaining: valid.filter(|v| *v != u32::MAX as u64),
                    interface: dev.clone(),
                });
            }
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq)]
pub struct Neighbour {
    pub ip: String,
    pub mac: String,
    pub device: String,
    pub evidence: Evidence,
}

/// `ip neigh show`. Entries without a link-layer address (FAILED, INCOMPLETE) are not devices.
pub fn parse_neighbours(output: &str) -> Vec<Neighbour> {
    output
        .lines()
        .filter_map(|line| {
            let t: Vec<&str> = line.split_whitespace().collect();
            let ip = *t.first()?;
            let after = |key: &str| t.iter().position(|x| *x == key).and_then(|i| t.get(i + 1));
            let mac = normalize_mac(after("lladdr")?)?;
            let evidence = match *t.last()? {
                "REACHABLE" | "DELAY" | "PROBE" => Evidence::Reachable,
                "STALE" | "PERMANENT" | "NOARP" => Evidence::Stale,
                _ => return None,
            };
            Some(Neighbour {
                ip: ip.to_string(),
                mac,
                device: after("dev")?.to_string(),
                evidence,
            })
        })
        .collect()
}

/// `/proc/net/arp`: no state is available, so everything is `Stale`.
pub fn parse_arp(content: &str) -> Vec<Neighbour> {
    content
        .lines()
        .skip(1)
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            (f.len() >= 6 && f[2] == "0x2").then_some(())?;
            Some(Neighbour {
                ip: f[0].to_string(),
                mac: normalize_mac(f[3])?,
                device: f[5].to_string(),
                evidence: Evidence::Stale,
            })
        })
        .collect()
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Station {
    pub mac: String,
    pub signal: Option<i64>,
    pub rx_rate: Option<u64>,
    pub tx_rate: Option<u64>,
    pub ifname: String,
}

/// `iwinfo assoclist`: rates are kbit/s.
pub fn parse_assoclist(v: &Value, ifname: &str) -> Vec<Station> {
    list(v, "results")
        .iter()
        .filter_map(|s| {
            Some(Station {
                mac: normalize_mac(&text(s, "mac"))?,
                signal: s["signal"].as_i64(),
                rx_rate: number(&s["rx"], "rate"),
                tx_rate: number(&s["tx"], "rate"),
                ifname: ifname.to_string(),
            })
        })
        .collect()
}

/// `hostapd.IFNAME get_clients`: the fallback when `iwinfo` is not available.
pub fn parse_hostapd(v: &Value, ifname: &str) -> Vec<Station> {
    let Some(map) = v["clients"].as_object() else {
        return vec![];
    };
    map.iter()
        .filter(|(_, c)| c["assoc"] != false)
        .filter_map(|(mac, c)| {
            Some(Station {
                mac: normalize_mac(mac)?,
                signal: c["signal"].as_i64(),
                ifname: ifname.to_string(),
                ..Default::default()
            })
        })
        .collect()
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Fixed {
    pub macs: Vec<String>,
    pub ip: String,
    pub name: String,
}

pub fn fixed_leases(sections: &[uci::Section]) -> Vec<Fixed> {
    sections
        .iter()
        .filter(|s| s.kind == "host")
        .map(|s| Fixed {
            macs: s
                .list("mac")
                .into_iter()
                .filter_map(normalize_mac)
                .collect(),
            ip: s
                .get("ip")
                .or_else(|| s.get("hostid"))
                .unwrap_or_default()
                .to_string(),
            name: s.get("name").unwrap_or_default().to_string(),
        })
        .filter(|f| !f.macs.is_empty())
        .collect()
}

/// What `collect` needs to know about the router's own interfaces.
#[derive(Debug, Clone, Default)]
pub struct Env {
    /// Devices that face the internet: their neighbours (the provider's gateway) are no clients.
    pub wan_devices: Vec<String>,
    /// Device names of Wi-Fi networks with the logical interface they are on.
    pub wifi: Vec<(String, String)>,
}

fn status(name: &str, r: Result<()>) -> Source {
    let (status, detail) = match r {
        Ok(()) => ("ok", String::new()),
        Err(e) if e.is_missing() => ("missing", e.to_string()),
        Err(e) => ("unreadable", e.to_string()),
    };
    Source {
        name: name.into(),
        status: status.into(),
        detail,
    }
}

fn link_local(ip: &str) -> bool {
    ip.parse::<std::net::Ipv6Addr>()
        .is_ok_and(|a| a.is_unicast_link_local())
}

fn exec_text(router: &dyn Router, argv: &[&str]) -> Result<String> {
    let out = router.exec(&Exec::read(argv.iter().copied()))?;
    Ok(out.ok(argv[0])?.text())
}

const LEASE_SCRIPT: &str = r#"date +%s; cat -- "$1""#;

pub fn collect(router: &dyn Router, env: &Env) -> Clients {
    let mut map: BTreeMap<String, Client> = BTreeMap::new();
    let mut sources = vec![];
    let mut v6_without_mac: Vec<Lease> = vec![];
    let mut ip_to_mac: BTreeMap<String, String> = BTreeMap::new();

    let dhcp = uci::load(router, "dhcp");
    let leasefile = dhcp
        .as_ref()
        .ok()
        .and_then(|s| s.iter().find(|s| s.kind == "dnsmasq"))
        .and_then(|s| s.get("leasefile"))
        .filter(|p| p.starts_with('/'))
        .unwrap_or("/tmp/dhcp.leases")
        .to_string();

    // IPv4 (and dnsmasq IPv6) leases
    let mut leases: Vec<Lease> = vec![];
    let r = router
        .call(&Call::read("luci-rpc", "getDHCPLeases"))
        .map(|v| leases = parse_luci_leases(&v))
        .or_else(|first| {
            let out = router.exec(&Exec::read(["sh", "-c", LEASE_SCRIPT, "sh", &leasefile]))?;
            let out = out
                .ok("reading the lease file")
                .map_err(|e| if first.is_missing() { e } else { first })?;
            let text = out.text();
            let (now, rest) = text.split_once('\n').unwrap_or(("", ""));
            leases = parse_lease_file(rest, now.trim().parse().ok());
            Ok(())
        });
    sources.push(status("dhcp leases", r));
    let r = router
        .call(&Call::read("dhcp", "ipv6leases"))
        .map(|v| leases.extend(parse_ipv6_leases(&v)));
    sources.push(status("dhcp ipv6 leases", r));

    // neighbours
    let neighbours = exec_text(router, &["ip", "neigh", "show"])
        .map(|t| parse_neighbours(&t))
        .or_else(|first| {
            exec_text(router, &["cat", "/proc/net/arp"])
                .map(|t| parse_arp(&t))
                .map_err(|_| first)
        });
    let neighbours = match neighbours {
        Ok(n) => {
            sources.push(status("neighbour table", Ok(())));
            n
        }
        Err(e) => {
            sources.push(status("neighbour table", Err(e)));
            vec![]
        }
    };

    // Wi-Fi
    let mut stations: Vec<Station> = vec![];
    let mut wifi_result: Result<()> = Ok(());
    if env.wifi.is_empty() {
        sources.push(status("wifi associations", Ok(())));
    } else {
        for (ifname, _) in &env.wifi {
            let iw = router.call(&Call::read("iwinfo", "assoclist").arg("device", ifname.as_str()));
            match iw {
                Ok(v) => stations.extend(parse_assoclist(&v, ifname)),
                Err(e) => {
                    match router.call(&Call::read(format!("hostapd.{ifname}"), "get_clients")) {
                        Ok(v) => stations.extend(parse_hostapd(&v, ifname)),
                        Err(_) => wifi_result = Err(e),
                    }
                }
            }
        }
        sources.push(status("wifi associations", wifi_result));
    }

    let fixed = dhcp.as_ref().map(|s| fixed_leases(s)).unwrap_or_default();
    if let Err(e) = &dhcp {
        sources.push(status("fixed leases", Err(Error::failed(e.to_string()))));
    } else {
        sources.push(status("fixed leases", Ok(())));
    }

    for n in &neighbours {
        if env.wan_devices.contains(&n.device) || link_local(&n.ip) || n.device == "lo" {
            continue;
        }
        let c = map
            .entry(n.mac.clone())
            .or_insert_with(|| Client::new(&n.mac));
        add_ip(c, &n.ip);
        ip_to_mac.insert(n.ip.clone(), n.mac.clone());
        if c.interface.is_empty() {
            c.interface = n.device.clone();
        }
        c.see(n.evidence);
    }
    for l in leases {
        let mac = l.mac.clone().or_else(|| ip_to_mac.get(&l.ip).cloned());
        let Some(mac) = mac else {
            v6_without_mac.push(l);
            continue;
        };
        let c = map.entry(mac.clone()).or_insert_with(|| Client::new(&mac));
        add_ip(c, &l.ip);
        if c.name.is_empty() {
            c.name = l.name.clone();
        }
        if c.interface.is_empty() {
            c.interface = l.interface.clone();
        }
        c.has_lease = true;
        c.lease_infinite |= l.infinite;
        c.lease_remaining = c.lease_remaining.max(l.remaining);
    }
    for l in v6_without_mac {
        let mut c = Client::new("");
        add_ip(&mut c, &l.ip);
        c.name = l.name;
        c.interface = l.interface;
        c.has_lease = true;
        c.lease_remaining = l.remaining;
        map.insert(format!("ip:{}", l.ip), c);
    }
    for s in &stations {
        let c = map
            .entry(s.mac.clone())
            .or_insert_with(|| Client::new(&s.mac));
        c.wifi = true;
        c.signal = s.signal;
        c.rx_rate = s.rx_rate;
        c.tx_rate = s.tx_rate;
        if let Some((_, net)) = env.wifi.iter().find(|(i, _)| *i == s.ifname) {
            if !net.is_empty() {
                c.interface = net.clone();
            }
        }
        c.see(Evidence::Wifi);
    }
    for f in &fixed {
        for mac in &f.macs {
            if let Some(c) = map.get_mut(mac) {
                c.fixed_lease |= !f.ip.is_empty();
                if c.name.is_empty() {
                    c.name = f.name.clone();
                }
            }
        }
    }
    Clients {
        clients: map.into_values().collect(),
        sources,
    }
}

fn add_ip(c: &mut Client, ip: &str) {
    let list = if ip.contains(':') {
        &mut c.ipv6
    } else {
        &mut c.ipv4
    };
    if !ip.is_empty() && !list.iter().any(|x| x == ip) {
        list.push(ip.to_string());
    }
}

#[cfg(test)]
#[path = "clients_tests.rs"]
mod tests;
