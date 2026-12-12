//! Listening sockets from `netstat`, `ss` or `/proc/net`.
use crate::error::{Error, Result};
use crate::router::{Exec, Router};
use serde::Serialize;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Socket {
    /// `tcp` or `udp`.
    pub proto: String,
    /// What it is bound to; `None` is every address (`0.0.0.0`, `::`, `*`).
    pub address: Option<IpAddr>,
    /// `tcp6` and `udp6` sockets accept IPv4 too unless the program says otherwise.
    pub ipv6_socket: bool,
    /// Interface of a scoped address such as `fe80::1%br-lan`.
    pub scope: String,
    pub port: u16,
    pub program: String,
    pub pid: Option<u32>,
}

impl Socket {
    pub fn loopback(&self) -> bool {
        self.address.is_some_and(|a| a.to_canonical().is_loopback())
    }
    /// Which IP versions can reach it: a wildcard IPv6 socket takes IPv4 too.
    pub fn families(&self) -> (bool, bool) {
        match self.address.map(|a| a.to_canonical()) {
            Some(IpAddr::V4(_)) => (true, false),
            Some(IpAddr::V6(_)) => (false, true),
            None => (true, self.ipv6_socket),
        }
    }
}

/// Address (`None` for a wildcard), scope, port and whether the address is written as IPv6.
fn split_endpoint(text: &str) -> Option<(Option<IpAddr>, String, u16, bool)> {
    let (host, port) = text.rsplit_once(':')?;
    let port: u16 = port.parse().ok()?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let (host, scope) = host.split_once('%').unwrap_or((host, ""));
    if host == "*" || host.is_empty() {
        return Some((None, scope.to_string(), port, false));
    }
    let ip: IpAddr = host.parse().ok()?;
    let wildcard = ip.is_unspecified();
    let address = if wildcard { None } else { Some(ip) };
    Some((address, scope.to_string(), port, ip.is_ipv6()))
}

fn base_proto(p: &str) -> Option<(&'static str, bool)> {
    match p {
        "tcp" => Some(("tcp", false)),
        "tcp6" => Some(("tcp", true)),
        "udp" => Some(("udp", false)),
        "udp6" => Some(("udp", true)),
        _ => None,
    }
}

/// `1234/dropbear`, `-` or `users:(("dropbear",pid=1234,fd=4))`.
fn program_of(token: &str) -> (String, Option<u32>) {
    if let Some(rest) = token.strip_prefix("users:((\"") {
        let name = rest.split('"').next().unwrap_or_default().to_string();
        let pid = rest.split("pid=").nth(1).and_then(|p| {
            p.chars()
                .take_while(char::is_ascii_digit)
                .collect::<String>()
                .parse()
                .ok()
        });
        return (name, pid);
    }
    match token.split_once('/') {
        Some((pid, name)) if pid.parse::<u32>().is_ok() => (name.to_string(), pid.parse().ok()),
        _ => (String::new(), None),
    }
}

/// BusyBox `netstat -tulnp`.
pub fn parse_netstat(output: &str) -> Vec<Socket> {
    output
        .lines()
        .filter_map(|line| {
            let t: Vec<&str> = line.split_whitespace().collect();
            let (proto, v6) = base_proto(t.first()?)?;
            let (address, scope, port, literal6) = split_endpoint(t.get(3)?)?;
            if proto == "tcp" && !t.contains(&"LISTEN") {
                return None;
            }
            let (program, pid) = t.last().map(|l| program_of(l)).unwrap_or_default();
            Some(Socket {
                proto: proto.into(),
                address,
                ipv6_socket: v6 || literal6,
                scope,
                port,
                program,
                pid,
            })
        })
        .collect()
}

/// `ss -H -tulnp`.
pub fn parse_ss(output: &str) -> Vec<Socket> {
    output
        .lines()
        .filter_map(|line| {
            let t: Vec<&str> = line.split_whitespace().collect();
            let proto = match *t.first()? {
                "tcp" => "tcp",
                "udp" => "udp",
                _ => return None,
            };
            let (address, scope, port, literal6) = split_endpoint(t.get(4)?)?;
            let (program, pid) = t.get(6).map(|l| program_of(l)).unwrap_or_default();
            let v6 = t[4].starts_with('[') || literal6;
            Some(Socket {
                proto: proto.into(),
                address,
                ipv6_socket: v6,
                scope,
                port,
                program,
                pid,
            })
        })
        .collect()
}

fn hex_ip(h: &str) -> Option<IpAddr> {
    let words: Vec<u32> = (0..h.len() / 8)
        .map(|i| u32::from_str_radix(&h[8 * i..8 * i + 8], 16).map(u32::swap_bytes))
        .collect::<std::result::Result<_, _>>()
        .ok()?;
    match words.as_slice() {
        [a] => Some(IpAddr::V4(Ipv4Addr::from(*a))),
        [a, b, c, d] => {
            let bits = (u128::from(*a) << 96)
                | (u128::from(*b) << 64)
                | (u128::from(*c) << 32)
                | u128::from(*d);
            Some(IpAddr::V6(Ipv6Addr::from(bits)))
        }
        _ => None,
    }
}

/// Output of the fixed script: `== tcp` headings followed by the `/proc/net` tables. No program
/// names are available this way.
pub fn parse_proc(output: &str) -> Vec<Socket> {
    let mut out = vec![];
    let mut table = "";
    for line in output.lines() {
        if let Some(name) = line.strip_prefix("== ") {
            table = name.trim();
            continue;
        }
        let Some((proto, v6)) = base_proto(table) else {
            continue;
        };
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 4 || f[0] == "sl" {
            continue;
        }
        let listening = if proto == "tcp" {
            f[3] == "0A"
        } else {
            f[2].trim_end_matches(':') == "00000000:0000"
                || f[2].chars().all(|c| c == '0' || c == ':')
        };
        let Some((host, port)) = f[1].split_once(':') else {
            continue;
        };
        let (Some(ip), Ok(port)) = (hex_ip(host), u16::from_str_radix(port, 16)) else {
            continue;
        };
        if !listening {
            continue;
        }
        out.push(Socket {
            proto: proto.into(),
            address: (!ip.is_unspecified()).then_some(ip),
            ipv6_socket: v6,
            scope: String::new(),
            port,
            program: String::new(),
            pid: None,
        });
    }
    out
}

const PROC_SCRIPT: &str =
    r#"for f in tcp tcp6 udp udp6; do echo "== $f"; cat /proc/net/$f 2>/dev/null; done"#;

/// Tries `netstat`, `ss`, then `/proc/net`. Returns the sockets and what could not be learned.
pub fn listening(router: &dyn Router) -> Result<(Vec<Socket>, Vec<String>)> {
    let mut last = Error::failed("no program that lists sockets could be run");
    type Lister = (&'static [&'static str], fn(&str) -> Vec<Socket>);
    let tries: [Lister; 2] = [
        (&["netstat", "-tulnp"], parse_netstat),
        (&["ss", "-H", "-tulnp"], parse_ss),
    ];
    for (argv, parse) in tries {
        match router.exec(&Exec::read(argv.iter().copied())) {
            Ok(o) if o.exit == 0 => {
                let sockets = parse(&o.text());
                if !sockets.is_empty() {
                    let mut notes = vec![];
                    if sockets.iter().all(|s| s.program.is_empty()) {
                        notes.push(
                            "the program behind each socket could not be determined".to_string(),
                        );
                    }
                    return Ok((sockets, notes));
                }
            }
            Ok(o) => last = Error::failed(format!("{} failed with status {}", argv[0], o.exit)),
            Err(e) => last = e,
        }
    }
    let o = router
        .exec(&Exec::read(["sh", "-c", PROC_SCRIPT, "sh"]))
        .map_err(|_| last)?;
    let sockets = parse_proc(&o.text());
    if sockets.is_empty() {
        return Err(Error::failed(
            "could not read the list of listening sockets",
        ));
    }
    Ok((
        sockets,
        vec!["only /proc/net was available: no program names".to_string()],
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn busybox_netstat() {
        let s = parse_netstat(
            "Active Internet connections (only servers)\n\
Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name\n\
tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN      1234/dropbear\n\
tcp        0      0 127.0.0.1:9000          0.0.0.0:*               LISTEN      55/ubusd\n\
tcp        0      0 :::80                   :::*                    LISTEN      1500/uhttpd\n\
tcp        0      0 ::1:5300                :::*                    LISTEN      7/x\n\
tcp        0      0 192.0.2.1:8080          192.0.2.9:4444          ESTABLISHED 7/x\n\
udp        0      0 0.0.0.0:68              0.0.0.0:*                           1100/udhcpc\n\
udp        0      0 fe80::1:547             :::*                                900/odhcpd\n",
        );
        assert_eq!(s.len(), 6);
        assert_eq!(s[0].program, "dropbear");
        assert!(s[1].loopback());
        assert_eq!((s[2].address, s[2].families()), (None, (true, true)));
        assert!(s[3].loopback() && s[3].families() == (false, true));
        assert_eq!(s[4].proto, "udp");
        assert_eq!(s[5].address, Some("fe80::1".parse().unwrap()));
    }

    #[test]
    fn ss_and_proc() {
        let s = parse_ss(
            "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"dropbear\",pid=1234,fd=4))\n\
udp UNCONN 0 0 [fe80::1%br-lan]:547 [::]:* users:((\"odhcpd\",pid=9,fd=3))\n\
tcp LISTEN 0 9 [::]:443 [::]:*\n",
        );
        assert_eq!(s[0].pid, Some(1234));
        assert_eq!(s[1].scope, "br-lan");
        assert_eq!(s[2].families(), (true, true));
        let p = parse_proc(
            "== tcp\n  sl  local_address rem_address   st\n   0: 0100007F:1F90 00000000:0000 0A 0:0\n   1: 0101A8C0:0016 00000000:0000 01 0:0\n== tcp6\n   0: 00000000000000000000000000000000:0050 00000000000000000000000000000000:0000 0A 0:0\n== udp\n   0: 00000000:0044 00000000:0000 07 0:0\n",
        );
        assert_eq!(p.len(), 3);
        assert_eq!(p[0].address, Some("127.0.0.1".parse().unwrap()));
        assert_eq!(p[0].port, 8080);
        assert_eq!(p[1].port, 80);
        assert_eq!(p[1].families(), (true, true));
        assert_eq!(p[2].proto, "udp");
    }
}
