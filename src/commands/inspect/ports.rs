//! `ports`: what listens, and who can reach it according to the firewall. "Closed" is only said
//! for what the configuration shows to be closed; everything else is open, restricted or unknown.
use super::ports_fw::{Reach, Verdict, custom_parts, reach};
use super::ports_sock::{Socket, listening};
use super::util::{unreadable, why};
use crate::context::Ctx;
use crate::error::Result;
use crate::model::network::{
    Firewall, Iface, Zone, load_interfaces, public_addresses, wan_interfaces, wan_zones,
};
use crate::outcome::{Outcome, safe, table};
use crate::router::{Exec, Router};
use serde::Serialize;
use serde_json::json;
use std::fmt::Write;
use std::net::IpAddr;

#[derive(Debug, clap::Args)]
pub struct Args {}

#[derive(Debug, Clone, Serialize)]
pub struct Entry {
    pub proto: String,
    pub address: Option<String>,
    pub port: u16,
    pub program: String,
    pub pid: Option<u32>,
    /// `loopback`, `all` or `address`.
    pub bind: &'static str,
    /// `router_only`, `internet`, `internet_restricted`, `internet_unknown`, `lan` or `blocked`.
    pub scope: &'static str,
    pub internet: Verdict,
    pub internet_reason: String,
    pub ipv4: Option<Reach>,
    pub ipv6: Option<Reach>,
    /// Zones other than the WAN ones that can reach it.
    pub zones: Vec<String>,
    /// Listed in `security.accepted`.
    pub accepted: bool,
    pub notes: Vec<String>,
}

/// What is known about the firewall around the zone rules.
struct Env<'a> {
    ifaces: &'a [Iface],
    fw: &'a Firewall,
    wan: Vec<&'a Zone>,
    own: Vec<IpAddr>,
    /// Things outside the analysed configuration that can change an answer.
    custom: Vec<String>,
    /// `fw4` is not loaded, so the configured rules are not what is enforced.
    inactive: bool,
}

fn exposure(
    sock: &Socket,
    env: &Env,
) -> (Verdict, String, Option<Reach>, Option<Reach>, Vec<String>) {
    if sock.loopback() {
        return (
            Verdict::Closed,
            "bound to the loopback address".into(),
            None,
            None,
            vec![],
        );
    }
    if env.inactive {
        let r = "the fw4 firewall table is not loaded, so the configured rules are not enforced";
        return (Verdict::Unknown, r.into(), None, None, vec![]);
    }
    if env.wan.is_empty() {
        let r = "no WAN zone could be identified";
        return (Verdict::Unknown, r.into(), None, None, vec![]);
    }
    let mut notes = vec![];
    let mut downgrade_private = false;
    if let Some(a) = sock.address {
        let a = a.to_canonical();
        let iface = env.ifaces.iter().find(|i| i.addresses().any(|x| x == a));
        let by_scope = env
            .ifaces
            .iter()
            .find(|i| !sock.scope.is_empty() && i.device == sock.scope);
        match iface.or(by_scope) {
            None => {
                let r = format!("bound to {a}, which is not an address of a known interface");
                return (Verdict::Unknown, r, None, None, vec![]);
            }
            Some(i) => {
                let in_wan = env
                    .fw
                    .zone_of(i)
                    .iter()
                    .any(|z| env.wan.iter().any(|w| w.name == z.name));
                if !in_wan {
                    downgrade_private = true;
                    notes.push(format!(
                        "bound to {a} on {}: only packets addressed to it can arrive",
                        safe(&i.name)
                    ));
                }
            }
        }
    }
    let (v4, v6) = sock.families();
    let eval = |ipv6: bool| -> Reach {
        let mut worst: Option<Reach> = None;
        for z in &env.wan {
            let mut custom = env.custom.clone();
            custom.extend(custom_parts(env.fw, z));
            let r = reach(env.fw, z, ipv6, &sock.proto, sock.port, &env.own, &custom);
            if worst.as_ref().is_none_or(|w| r.verdict > w.verdict) {
                worst = Some(r);
            }
        }
        worst.unwrap_or_else(|| Reach {
            verdict: Verdict::Unknown,
            reason: "no WAN zone".into(),
        })
    };
    let (r4, r6) = (v4.then(|| eval(false)), v6.then(|| eval(true)));
    let both: Vec<&Reach> = r4.iter().chain(&r6).collect();
    let worst = both
        .iter()
        .max_by_key(|r| r.verdict)
        .map(|r| (r.verdict, r.reason.clone()));
    let (mut verdict, mut reason) =
        worst.unwrap_or((Verdict::Unknown, "no IP version applies".into()));
    if downgrade_private && verdict == Verdict::Open {
        verdict = Verdict::Restricted;
        reason = format!(
            "{reason}, but the socket is bound to a private address of an internal network"
        );
    }
    (verdict, reason, r4, r6, notes)
}

fn zones_reaching(sock: &Socket, env: &Env) -> Vec<String> {
    if sock.loopback() {
        return vec![];
    }
    let addr = sock.address.map(|a| a.to_canonical());
    let (v4, v6) = sock.families();
    env.fw
        .zones
        .iter()
        .filter(|z| !env.wan.iter().any(|w| w.name == z.name))
        .filter(|z| {
            addr.is_none_or(|a| {
                env.ifaces
                    .iter()
                    .any(|i| i.addresses().any(|x| x == a) && z.contains(i))
            })
        })
        .filter(|z| {
            let own = &env.own;
            [(v4, false), (v6, true)].iter().any(|(on, ipv6)| {
                *on && reach(env.fw, z, *ipv6, &sock.proto, sock.port, own, &[]).verdict
                    >= Verdict::Restricted
            })
        })
        .map(|z| z.name.clone())
        .collect()
}

fn is_accepted(accepted: &[String], s: &Socket) -> bool {
    let (tcp_udp, port) = (&s.proto, s.port);
    accepted.iter().any(|a| {
        let a = a.trim().to_lowercase();
        a == format!("{tcp_udp}/{port}")
            || a == format!("{port}/{tcp_udp}")
            || a == port.to_string()
            || (!s.program.is_empty() && a == s.program.to_lowercase())
    })
}

/// `Ok(files)` or the reason they could not be checked.
fn nft_snippets(router: &dyn Router) -> std::result::Result<Vec<String>, String> {
    let argv = [
        "find",
        "/usr/share/nftables.d",
        "/etc/nftables.d",
        "-name",
        "*.nft",
        "-type",
        "f",
    ];
    match router.exec(&Exec::read(argv)) {
        Ok(o) if o.exit == 0 || o.exit == 1 => Ok(o
            .text()
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect()),
        Ok(o) => Err(format!("find exited with status {}", o.exit)),
        Err(e) => Err(e.to_string()),
    }
}

/// `Some(false)` when nft works and has no `fw4` table; `None` when it cannot be asked.
fn fw4_loaded(router: &dyn Router) -> Option<bool> {
    let o = router.exec(&Exec::read(["nft", "list", "tables"])).ok()?;
    (o.exit == 0).then(|| o.text().contains("fw4"))
}

pub fn run(ctx: &Ctx, _args: &Args) -> Result<Outcome> {
    let r = &*ctx.router;
    let (sockets, listing_notes) = listening(r)?;
    let ifaces = load_interfaces(r);
    let fw = Firewall::load(r);

    let caveats = listing_notes;
    let mut custom = vec![];
    match nft_snippets(r) {
        Ok(files) => custom.extend(files.into_iter().map(|f| format!("nftables file {f}"))),
        Err(e) => custom.push(format!("nftables snippets that could not be checked ({e})")),
    }
    let loaded = fw4_loaded(r);
    let inactive = loaded == Some(false);
    if loaded.is_none() {
        // no nft: an older firewall, or a router that cannot be asked. Either way the
        // configuration is not proof of what is enforced.
        custom.push("the loaded firewall could not be checked (nft is not available)".into());
    }

    let empty_fw = Firewall::default();
    let ifaces_list: &[Iface] = ifaces.as_deref().unwrap_or_default();
    let fw_ref = fw.as_ref().unwrap_or(&empty_fw);
    let wan = wan_zones(ifaces_list, &fw_ref.zones);
    let own: Vec<IpAddr> = ifaces_list.iter().flat_map(Iface::addresses).collect();
    let env = Env {
        ifaces: ifaces_list,
        fw: fw_ref,
        wan,
        own,
        custom: custom.clone(),
        inactive,
    };

    let unknown_why = match (&ifaces, &fw) {
        (_, Err(e)) if e.is_missing() => Some("there is no firewall configuration on this router, so nothing is known to filter traffic".to_string()),
        (_, Err(e)) => Some(format!("the firewall configuration {}", why(e))),
        (Err(e), _) => Some(format!("the interfaces {}", why(e))),
        _ => None,
    };

    let mut entries: Vec<Entry> = sockets
        .iter()
        .map(|s| {
            let (internet, reason, ipv4, ipv6, notes) = match &unknown_why {
                Some(w) if !s.loopback() => (Verdict::Unknown, w.clone(), None, None, vec![]),
                _ => exposure(s, &env),
            };
            let zones = if unknown_why.is_some() {
                vec![]
            } else {
                zones_reaching(s, &env)
            };
            let scope = if s.loopback() {
                "router_only"
            } else {
                match internet {
                    Verdict::Open => "internet",
                    Verdict::Restricted => "internet_restricted",
                    Verdict::Unknown => "internet_unknown",
                    Verdict::Closed if zones.is_empty() => "blocked",
                    Verdict::Closed => "lan",
                }
            };
            Entry {
                proto: s.proto.clone(),
                address: s.address.map(|a| a.to_string()),
                port: s.port,
                program: s.program.clone(),
                pid: s.pid,
                bind: if s.loopback() {
                    "loopback"
                } else if s.address.is_some() {
                    "address"
                } else {
                    "all"
                },
                scope,
                internet,
                internet_reason: reason,
                ipv4,
                ipv6,
                zones,
                accepted: is_accepted(&ctx.config.security.accepted, s),
                notes,
            }
        })
        .collect();
    entries.sort_by(|a, b| {
        b.internet
            .cmp(&a.internet)
            .then(a.port.cmp(&b.port))
            .then(a.proto.cmp(&b.proto))
    });

    let wan_ifaces = wan_interfaces(ifaces_list, &fw_ref.zones);
    let public = public_addresses(&wan_ifaces);
    let has4 = public.iter().any(IpAddr::is_ipv4);
    let has6 = public.iter().any(IpAddr::is_ipv6);
    let needs =
        |e: &&Entry| e.internet >= Verdict::Unknown && e.scope != "router_only" && !e.accepted;
    let attention = entries.iter().filter(needs).count();
    let count = |v: Verdict| {
        entries
            .iter()
            .filter(|e| e.internet == v && e.scope != "router_only")
            .count()
    };

    let mut t = format!(
        "{} listening socket(s): {} reachable from the internet, {} from some senders, {} unknown, {} not reachable from it.\n",
        entries.len(),
        count(Verdict::Open),
        count(Verdict::Restricted),
        count(Verdict::Unknown),
        entries
            .iter()
            .filter(|e| e.internet == Verdict::Closed || e.scope == "router_only")
            .count()
    );
    let mut rows = vec![
        ["PORT", "LISTENING ON", "PROGRAM", "REACHABLE FROM"]
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
    ];
    for e in &entries {
        let mut from = match e.scope {
            "router_only" => "this router only".to_string(),
            "internet" => "INTERNET".to_string(),
            "internet_restricted" => "internet (some senders)".to_string(),
            "internet_unknown" => "internet UNKNOWN".to_string(),
            "blocked" => "nowhere (blocked by the firewall)".to_string(),
            _ => "not the internet".to_string(),
        };
        if !e.zones.is_empty() {
            from += &format!(", LAN: {}", e.zones.join(", "));
        }
        if e.accepted {
            from += " [accepted]";
        }
        rows.push(vec![
            format!("{}/{}", e.proto, e.port),
            e.address.clone().unwrap_or_else(|| "all addresses".into()),
            if e.program.is_empty() {
                "unknown".into()
            } else {
                e.program.clone()
            },
            from,
        ]);
    }
    t += &table(&rows);
    for e in entries
        .iter()
        .filter(|e| e.internet >= Verdict::Unknown && e.scope != "router_only")
    {
        let _ = writeln!(t, "  {}/{}: {}", e.proto, e.port, safe(&e.internet_reason));
        for n in &e.notes {
            let _ = writeln!(t, "    note: {n}");
        }
        let family_note = |reach: &Option<Reach>, label: &str| {
            reach
                .as_ref()
                .filter(|r| r.verdict >= Verdict::Restricted)
                .map(|r| format!("    {label}: {}\n", safe(&r.reason)))
        };
        if e.ipv4
            .as_ref()
            .zip(e.ipv6.as_ref())
            .is_some_and(|(a, b)| a.verdict != b.verdict)
        {
            t += &family_note(&e.ipv4, "IPv4").unwrap_or_default();
            t += &family_note(&e.ipv6, "IPv6").unwrap_or_default();
        }
    }
    if !wan_ifaces.is_empty() {
        if !has4
            && entries.iter().any(|e| {
                e.ipv4
                    .as_ref()
                    .is_some_and(|r| r.verdict >= Verdict::Restricted)
            })
        {
            t += "The WAN has no public IPv4 address: IPv4 exposure above applies to the upstream network, not necessarily the whole internet.\n";
        }
        if !has6 {
            t += "The WAN has no public IPv6 address.\n";
        }
    }
    for c in &caveats {
        let _ = writeln!(t, "Note: {c}.");
    }
    if !custom.is_empty() {
        let _ = writeln!(
            t,
            "Note: {}; a port shown as not reachable may still be open, so those show as unknown.",
            custom.join(", ")
        );
    }
    if attention > 0 {
        let _ = writeln!(
            t,
            "{attention} socket(s) need a look. Intended ones can be listed in security.accepted."
        );
    }

    let data = json!({
        "sockets": entries,
        "wan_zones": env.wan.iter().map(|z| z.name.clone()).collect::<Vec<_>>(),
        "wan_public": {"ipv4": has4, "ipv6": has6},
        "firewall": match &fw { Ok(_) => json!("read"), Err(e) => unreadable(e) },
        "custom": custom,
        "notes": caveats,
    });
    Ok(Outcome::new(data, t).with_exit(u8::from(attention > 0)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::Error;
    use crate::testing::FakeRouter;
    use serde_json::{Value, json};

    const NETSTAT: &str = "Active Internet connections (only servers)\n\
Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name\n\
tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN      1234/dropbear\n\
tcp        0      0 :::80                   :::*                    LISTEN      1500/uhttpd\n\
tcp        0      0 127.0.0.1:9000          0.0.0.0:*               LISTEN      55/ubusd\n\
tcp        0      0 192.0.2.1:53            0.0.0.0:*               LISTEN      60/dnsmasq\n\
udp        0      0 0.0.0.0:68              0.0.0.0:*                           1100/udhcpc\n";

    fn router(fw: &[(&str, &str, Value)]) -> FakeRouter {
        let mut all = vec![
            ("cfg0", "defaults", json!({"input": "REJECT"})),
            (
                "cfg1",
                "zone",
                json!({"name": "lan", "network": ["lan"], "input": "ACCEPT"}),
            ),
            (
                "cfg2",
                "zone",
                json!({"name": "wan", "network": ["wan"], "input": "REJECT"}),
            ),
        ];
        all.extend(fw.iter().map(|(n, k, v)| (*n, *k, v.clone())));
        FakeRouter::new()
            .prints(&["netstat"], NETSTAT)
            .prints(&["find"], "")
            .prints(&["nft"], "table inet fw4\n")
            .uci("firewall", &all)
            .on("network.interface", "dump", json!({"interface": [
                {"interface": "lan", "up": true, "l3_device": "br-lan", "ipv4-address": [{"address": "192.0.2.1", "mask": 24}]},
                {"interface": "wan", "up": true, "l3_device": "eth1", "ipv4-address": [{"address": "198.51.100.7", "mask": 24}],
                 "route": [{"target": "0.0.0.0", "mask": 0, "nexthop": "198.51.100.1"}]}]}))
    }

    fn find<'a>(o: &'a Outcome, proto: &str, port: u64) -> &'a Value {
        o.data["sockets"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["proto"] == proto && s["port"] == port)
            .unwrap()
    }

    #[test]
    fn default_firewall_closes_everything_except_what_a_rule_opens() {
        let r = router(&[(
            "cfg3",
            "rule",
            json!({"name": "Allow-SSH", "src": "wan", "proto": "tcp", "dest_port": "22", "target": "ACCEPT"}),
        )]);
        let o = run(&r.ctx(), &Args {}).unwrap();
        assert_eq!(find(&o, "tcp", 22)["scope"], "internet");
        assert_eq!(find(&o, "tcp", 22)["program"], "dropbear");
        assert_eq!(find(&o, "tcp", 80)["scope"], "lan");
        assert_eq!(find(&o, "tcp", 9000)["scope"], "router_only");
        assert_eq!(find(&o, "tcp", 53)["internet"], "closed");
        assert_eq!(find(&o, "tcp", 53)["bind"], "address");
        assert_eq!(o.exit, 1);
        assert_eq!(
            o.data["sockets"][0]["port"], 22,
            "the exposed one is listed first"
        );
        assert!(o.text.contains("INTERNET"), "{}", o.text);
        assert!(r.writes().is_empty());
    }

    #[test]
    fn nothing_exposed_means_exit_zero_and_ipv6_is_checked_too() {
        let r = router(&[]);
        let o = run(&r.ctx(), &Args {}).unwrap();
        assert_eq!(o.exit, 0, "{}", o.text);
        assert_eq!(find(&o, "tcp", 80)["ipv6"]["verdict"], "closed");
        let r = router(&[(
            "cfg3",
            "rule",
            json!({"name": "v6web", "src": "wan", "proto": "tcp", "dest_port": "80", "family": "ipv6", "target": "ACCEPT"}),
        )]);
        let o = run(&r.ctx(), &Args {}).unwrap();
        assert_eq!(
            find(&o, "tcp", 80)["scope"],
            "internet",
            "the wildcard IPv6 socket is reachable over IPv6"
        );
        assert_eq!(find(&o, "tcp", 80)["ipv4"]["verdict"], "closed");
    }

    #[test]
    fn an_accepted_port_is_listed_but_does_not_need_attention() {
        let r = router(&[(
            "cfg3",
            "rule",
            json!({"src": "wan", "proto": "tcp", "dest_port": "22", "target": "ACCEPT"}),
        )]);
        let mut ctx = r.ctx();
        ctx.config.security.accepted = vec!["tcp/22".into()];
        let o = run(&ctx, &Args {}).unwrap();
        assert_eq!(o.exit, 0);
        assert_eq!(find(&o, "tcp", 22)["accepted"], true);
        assert!(o.text.contains("[accepted]"));
    }

    #[test]
    fn what_cannot_be_read_is_unknown_never_closed() {
        let broken = FakeRouter::new()
            .prints(&["netstat"], NETSTAT)
            .prints(&["find"], "")
            .prints(&["nft"], "table inet fw4\n");
        let o = run(&broken.ctx(), &Args {}).unwrap();
        assert_eq!(find(&o, "tcp", 22)["internet"], "unknown");
        assert_eq!(find(&o, "tcp", 9000)["scope"], "router_only");
        assert_eq!(o.exit, 1);
        // custom nft files, or no way to look for them, turn closed into unknown
        let r = router(&[]).prints(&["find"], "/usr/share/nftables.d/ruleset-post/x.nft\n");
        let o = run(&r.ctx(), &Args {}).unwrap();
        assert_eq!(find(&o, "tcp", 22)["internet"], "unknown");
        assert!(
            find(&o, "tcp", 22)["internet_reason"]
                .as_str()
                .unwrap()
                .contains("x.nft")
        );
        let r = router(&[])
            .handle_exec(|e| (e.argv[0] == "find").then(|| Err(Error::failed("no exec"))));
        let o = run(&r.ctx(), &Args {}).unwrap();
        assert_eq!(find(&o, "tcp", 22)["internet"], "unknown");
        // rules that are not loaded are not protection
        let r = router(&[]).prints(&["nft"], "");
        let o = run(&r.ctx(), &Args {}).unwrap();
        assert_eq!(find(&o, "tcp", 22)["internet"], "unknown");
        assert!(
            find(&o, "tcp", 22)["internet_reason"]
                .as_str()
                .unwrap()
                .contains("not loaded")
        );
    }

    #[test]
    fn a_socket_on_a_lan_address_is_not_called_open_to_the_internet() {
        let r = router(&[(
            "cfg3",
            "rule",
            json!({"src": "wan", "proto": "tcp", "dest_port": "53", "target": "ACCEPT"}),
        )]);
        let o = run(&r.ctx(), &Args {}).unwrap();
        assert_eq!(find(&o, "tcp", 53)["internet"], "restricted");
    }

    #[test]
    fn without_nft_closed_becomes_unknown() {
        let r = router(&[]).handle_exec(|e| {
            (e.argv[0] == "nft").then(|| {
                Ok(crate::router::ExecOutput {
                    exit: 127,
                    ..Default::default()
                })
            })
        });
        let o = run(&r.ctx(), &Args {}).unwrap();
        assert_eq!(find(&o, "tcp", 22)["internet"], "unknown");
        assert!(
            find(&o, "tcp", 22)["internet_reason"]
                .as_str()
                .unwrap()
                .contains("nft is not available")
        );
        assert_eq!(find(&o, "tcp", 9000)["scope"], "router_only");
        assert_eq!(o.exit, 1);
    }

    #[test]
    fn listing_failure_is_an_error() {
        let e = run(&FakeRouter::new().ctx(), &Args {}).unwrap_err();
        assert_eq!(e.exit_code(), 1);
    }
}
