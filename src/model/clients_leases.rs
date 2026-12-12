//! Parsers for the places leases come from. Shapes were checked against the sources of
//! services: odhcpd `ubus.c`, rpcd-mod-luci `luci.c` and dnsmasq's lease file.
use super::{mac_from_duid, normalize_mac};
use crate::model::{list, text};
use serde_json::Value;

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

/// `(seconds left, infinite)` of a lease time as the router's services report it: luci-rpc sends
/// `expires: false` for a lease without end, odhcpd sends `-1` (a u32 that JSON shows as signed).
fn lifetime(v: &Value) -> (Option<u64>, bool) {
    match v {
        Value::Bool(false) => (None, true),
        Value::Number(n) => match n.as_i64() {
            Some(n) if n < 0 => (None, true),
            Some(n) if n as u64 == u64::from(u32::MAX) => (None, true),
            Some(n) => (Some(n as u64), false),
            None => (None, false),
        },
        _ => (None, false),
    }
}

/// `luci-rpc getDHCPLeases` (rpcd-mod-luci `luci.c`): `expires` is the time left, `false` for no
/// end. It also lists odhcpd's leases.
pub fn parse_luci_leases(v: &Value) -> Vec<Lease> {
    let mut out = vec![];
    let interface = |l: &Value| match text(l, "interface") {
        i if i.is_empty() => text(l, "device"),
        i => i,
    };
    for l in list(v, "dhcp_leases") {
        let (remaining, infinite) = lifetime(&l["expires"]);
        out.push(Lease {
            mac: normalize_mac(&text(l, "macaddr")),
            ip: text(l, "ipaddr"),
            name: clean_name(&text(l, "hostname")),
            remaining,
            infinite,
            interface: interface(l),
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
        let (remaining, infinite) = lifetime(&l["expires"]);
        for ip in ips.into_iter().filter(|i| !i.is_empty()) {
            out.push(Lease {
                mac: mac.clone(),
                ip,
                name: clean_name(&text(l, "hostname")),
                remaining,
                infinite,
                interface: interface(l),
            });
        }
    }
    out.retain(|l| !l.ip.is_empty());
    out
}

/// The per-interface table of odhcpd's lease calls: `interface` keyed by the logical name (25.12)
/// or `device` keyed by the device name (24.10).
fn odhcpd_interfaces(v: &Value) -> impl Iterator<Item = (&String, &Value)> {
    ["interface", "device"]
        .into_iter()
        .filter_map(|k| v[k].as_object())
        .flatten()
}

/// odhcpd's `dhcp ipv6leases`: `valid-lifetime` is seconds, `-1` for no end.
pub fn parse_ipv6_leases(v: &Value) -> Vec<Lease> {
    let mut out = vec![];
    for (dev, d) in odhcpd_interfaces(v) {
        for l in list(d, "leases") {
            let mac = mac_from_duid(&text(l, "duid"));
            let name = clean_name(&text(l, "hostname"));
            for a in list(l, "ipv6-addr") {
                let (ip, (remaining, infinite)) = match a {
                    Value::String(s) => (s.clone(), lifetime(&l["valid"])),
                    _ => (text(a, "address"), lifetime(&a["valid-lifetime"])),
                };
                if ip.is_empty() {
                    continue;
                }
                out.push(Lease {
                    mac: mac.clone(),
                    ip,
                    name: name.clone(),
                    infinite,
                    remaining,
                    interface: dev.clone(),
                });
            }
        }
    }
    out
}

/// odhcpd's `dhcp ipv4leases`: `mac` has no separators, `valid` is seconds, `-1` for no end.
pub fn parse_ipv4_leases(v: &Value) -> Vec<Lease> {
    let mut out = vec![];
    for (dev, d) in odhcpd_interfaces(v) {
        for l in list(d, "leases") {
            let (remaining, infinite) = lifetime(&l["valid"]);
            out.push(Lease {
                mac: normalize_mac(&text(l, "mac")),
                ip: text(l, "address"),
                name: clean_name(&text(l, "hostname")),
                remaining,
                infinite,
                interface: dev.clone(),
            });
        }
    }
    out.retain(|l| !l.ip.is_empty());
    out
}
