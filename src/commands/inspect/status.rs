//! `status`: what the router is and whether it is connected.
use super::util::{bytes, clients_env, clock, duration, part, sysinfo, unreadable, why};
use crate::context::Ctx;
use crate::error::Result;
use crate::model::clients;
use crate::model::network::{
    Firewall, Iface, down_by_design, load_interfaces, public_addresses, wan_interfaces, wan_zones,
};
use crate::model::release::Board;
use crate::model::wireless;
use crate::outcome::{Outcome, safe};
use serde_json::json;
use std::fmt::Write;

#[derive(Debug, clap::Args)]
pub struct Args {}

pub fn run(ctx: &Ctx, _args: &Args) -> Result<Outcome> {
    let r = &*ctx.router;
    let board = Board::load(r);
    let info = sysinfo(r);
    let ifaces = load_interfaces(r);
    let fw = Firewall::load(r);
    let radios = wireless::load(r);
    let zones = fw.as_ref().map(|f| f.zones.clone()).unwrap_or_default();
    let list: &[Iface] = ifaces.as_deref().unwrap_or_default();
    let wan = wan_interfaces(list, &zones);
    let wan_names: Vec<&str> = wan.iter().map(|i| i.name.as_str()).collect();
    let lan: Vec<&Iface> = list
        .iter()
        .filter(|i| i.name != "loopback" && !wan_names.contains(&i.name.as_str()))
        .collect();
    let radio_list = radios.as_deref().unwrap_or_default();
    let found = clients::collect(r, &clients_env(list, &zones, radio_list));
    let online = found.clients.iter().filter(|c| c.online).count();

    let mut t = String::new();
    match &board {
        Ok(b) => {
            let _ = writeln!(t, "Model:    {}", safe(&b.model));
            let _ = writeln!(t, "Host:     {}", safe(&b.hostname));
            let _ = writeln!(
                t,
                "Version:  {} {} ({}), kernel {}",
                safe(&b.distribution),
                safe(&b.version),
                safe(&b.target),
                safe(&b.kernel)
            );
        }
        Err(e) => {
            let _ = writeln!(t, "Model and version: {}", why(e));
        }
    }
    match &info {
        Ok(i) => {
            let _ = writeln!(t, "Uptime:   {}", duration(i.uptime));
            let _ = writeln!(t, "Time:     {} (router clock)", clock(i.localtime));
            let _ = writeln!(
                t,
                "Memory:   {} of {} free",
                bytes(i.mem_available),
                bytes(i.mem_total)
            );
        }
        Err(e) => {
            let _ = writeln!(t, "Uptime, time, memory: {}", why(e));
        }
    }
    let mut exit = 0;
    match &ifaces {
        Err(e) => {
            let _ = writeln!(t, "Internet: interfaces {}", why(e));
            exit = 1;
        }
        Ok(_) if wan.is_empty() => {
            let _ = writeln!(
                t,
                "Internet: no WAN interface found (access point or bridge?)"
            );
        }
        Ok(_) => {
            for i in &wan {
                let note = down_by_design(i, &wan).map(|why| format!(" (not a fault: {why})"));
                let _ = writeln!(
                    t,
                    "WAN {}{}",
                    describe_wan(i),
                    note.as_deref().unwrap_or("")
                );
                exit |= u8::from(!i.up && note.is_none());
            }
            let public = public_addresses(&wan);
            let _ = writeln!(
                t,
                "          {} (reachability of the internet itself was not tested)",
                if public.is_empty() {
                    "no public address on the WAN: behind another router or carrier NAT?"
                } else {
                    "the WAN holds a public address"
                }
            );
        }
    }
    if let Err(e) = &fw
        && !e.is_missing()
    {
        let _ = writeln!(
            t,
            "          firewall zones {}: WAN found by name or route only",
            why(e)
        );
    }
    for i in &lan {
        let _ = writeln!(t, "LAN {}", describe_iface(i));
    }
    match &radios {
        Ok(rs) if rs.is_empty() => {
            let _ = writeln!(t, "Radios:   none");
        }
        Ok(rs) => {
            for r in rs {
                let state = if r.disabled {
                    "disabled"
                } else if r.up {
                    "up"
                } else {
                    "down"
                };
                let nets: Vec<String> = r
                    .networks
                    .iter()
                    .map(|n| format!("{} ({})", safe(&n.ssid), safe(&n.mode)))
                    .collect();
                let _ = writeln!(
                    t,
                    "Radio {}: {state}, {} ch {}  {}",
                    safe(&r.name),
                    safe(&r.band),
                    safe(&r.channel),
                    nets.join(", ")
                );
                exit |= u8::from(!r.up && !r.disabled);
            }
        }
        Err(e) if e.is_missing() => {
            let _ = writeln!(t, "Radios:   none (no wireless service)");
        }
        Err(e) => {
            let _ = writeln!(t, "Radios:   {}", why(e));
        }
    }
    let unread: Vec<&str> = found
        .sources
        .iter()
        .filter(|s| s.status == "unreadable")
        .map(|s| s.name.as_str())
        .collect();
    let _ = writeln!(
        t,
        "Clients:  {online} online, {} known{}",
        found.clients.len(),
        if unread.is_empty() {
            String::new()
        } else {
            format!(
                " (count may be incomplete: cannot read {})",
                unread.join(", ")
            )
        }
    );

    let data = json!({
        "board": part(&board),
        "system": part(&info),
        "wan": match &ifaces { Ok(_) => json!(wan), Err(e) => unreadable(e) },
        "wan_zones": wan_zones(list, &zones).iter().map(|z| z.name.clone()).collect::<Vec<_>>(),
        "wan_public_addresses": public_addresses(&wan).iter().map(ToString::to_string).collect::<Vec<_>>(),
        "lan": lan,
        "radios": part(&radios),
        "clients": {"online": online, "known": found.clients.len(), "sources": found.sources},
        "internet_tested": false,
    });
    Ok(Outcome::new(data, t).with_exit(exit))
}

fn describe_iface(i: &Iface) -> String {
    let addrs: Vec<String> = i
        .ipv4
        .iter()
        .chain(&i.ipv6)
        .map(|a| format!("{}/{}", a.address, a.mask))
        .collect();
    format!(
        "{} ({}) {}",
        safe(&i.name),
        safe(&i.proto),
        if addrs.is_empty() {
            "no address".to_string()
        } else {
            addrs.join(", ")
        }
    )
}

fn describe_wan(i: &Iface) -> String {
    let state = if i.up {
        format!("up {}", i.uptime.map(duration).unwrap_or_default())
    } else if i.pending {
        "DOWN (starting)".into()
    } else if !i.autostart {
        "DOWN (not started at boot)".into()
    } else {
        "DOWN".into()
    };
    let mut s = format!("{}: {state}, {}", describe_iface(i), "");
    if let Some(g) = i.gateway(false) {
        let _ = write!(s, "gateway {g} ");
    }
    if let Some(g) = i.gateway(true) {
        let _ = write!(s, "gateway6 {g} ");
    }
    if !i.dns.is_empty() {
        let _ = write!(s, "dns {}", i.dns.join(", "));
    }
    s.trim_end().trim_end_matches(',').to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::FakeRouter;

    pub fn router() -> FakeRouter {
        FakeRouter::new()
            .on("system", "board", json!({"hostname": "gw", "model": "Example AP", "kernel": "6.6.1",
                "release": {"distribution": "OpenWrt", "version": "24.10.2", "target": "mediatek/filogic"}}))
            .on("system", "info", json!({"uptime": 90061, "localtime": 86400, "load": [0, 0, 0],
                "memory": {"total": 268435456, "free": 100663296}}))
            .on("network.interface", "dump", json!({"interface": [
                {"interface": "lan", "up": true, "proto": "static", "l3_device": "br-lan",
                 "ipv4-address": [{"address": "192.0.2.1", "mask": 24}]},
                {"interface": "wan", "up": true, "proto": "dhcp", "l3_device": "eth1", "uptime": 3600,
                 "ipv4-address": [{"address": "198.51.100.7", "mask": 24}],
                 "route": [{"target": "0.0.0.0", "mask": 0, "nexthop": "198.51.100.1"}]}]}))
            .on("network.wireless", "status", json!({"radio0": {"up": true,
                "config": {"band": "5g", "channel": "36", "key": "secretsecret"},
                "interfaces": [{"ifname": "phy0-ap0", "config": {"ssid": "Home\u{1b}[2J", "mode": "ap", "key": "secretsecret", "network": ["lan"]}}]}}))
            .uci("firewall", &[("cfg1", "zone", json!({"name": "wan", "network": ["wan"]}))])
    }

    #[test]
    fn a_working_router_is_described_without_secrets_or_escape_codes() {
        let r = router();
        let o = run(&r.ctx(), &Args {}).unwrap();
        assert_eq!(o.exit, 0, "{}", o.text);
        assert!(o.text.contains("OpenWrt 24.10.2"), "{}", o.text);
        assert!(o.text.contains("198.51.100.7/24"), "{}", o.text);
        assert!(o.text.contains("public address"), "{}", o.text);
        assert!(o.text.contains("not tested"), "{}", o.text);
        assert!(!o.text.contains('\u{1b}'));
        assert!(!o.data.to_string().contains("secretsecret"));
        assert!(!o.text.contains("secretsecret"));
        assert!(r.writes().is_empty());
    }

    #[test]
    fn a_missing_part_is_shown_as_unreadable_and_a_down_wan_needs_attention() {
        let r = FakeRouter::new().on(
            "network.interface",
            "dump",
            json!({"interface": [
            {"interface": "wan", "up": false, "proto": "pppoe", "route": []}]}),
        );
        let o = run(&r.ctx(), &Args {}).unwrap();
        assert_eq!(o.exit, 1);
        assert!(o.text.contains("DOWN"), "{}", o.text);
        assert!(
            o.text.contains("Model and version: not available"),
            "{}",
            o.text
        );
        assert_eq!(o.data["board"]["status"], "missing");
    }

    #[test]
    fn a_wan6_that_is_down_by_design_does_not_need_attention() {
        let r = router()
            .on(
                "network.interface",
                "dump",
                json!({"interface": [
            {"interface": "wan", "up": true, "proto": "dhcp", "l3_device": "eth1",
             "ipv4-address": [{"address": "198.51.100.7", "mask": 24}],
             "route": [{"target": "0.0.0.0", "mask": 0, "nexthop": "198.51.100.1"}]},
            {"interface": "wan6", "up": false, "proto": "dhcpv6", "l3_device": "eth1"}]}),
            )
            .uci(
                "firewall",
                &[(
                    "cfg1",
                    "zone",
                    json!({"name": "wan", "network": ["wan", "wan6"]}),
                )],
            );
        let o = run(&r.ctx(), &Args {}).unwrap();
        assert_eq!(o.exit, 0, "{}", o.text);
        assert!(o.text.contains("not a fault"), "{}", o.text);
    }
}
