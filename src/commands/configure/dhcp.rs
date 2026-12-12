use super::change::{self, DryRun};
use super::{lan, valid};
use crate::apply::{ChangeSet, UciOp, UciValue};
use crate::context::Ctx;
use crate::error::{Error, Result};
use crate::model::uci::{self, Section};
use crate::model::{list, text};
use crate::outcome::{Outcome, table};
use crate::router::{Call, Exec};
use ipnet::IpNet;
use serde_json::json;
use std::net::{IpAddr, Ipv4Addr};

#[derive(Debug, clap::Args)]
pub struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, clap::Subcommand)]
enum Command {
    /// Show address pools, fixed leases and local names
    Show,
    /// Fixed leases: a device always gets the same address
    #[command(subcommand)]
    Host(Host),
    /// Local DNS names
    #[command(subcommand)]
    Dns(Dns),
}

#[derive(Debug, clap::Subcommand)]
enum Host {
    /// Give a device a fixed address
    Add {
        name: String,
        mac: String,
        ip: String,
        #[command(flatten)]
        dry: DryRun,
    },
    /// Remove a fixed lease by name, hardware address or address
    Remove {
        name: String,
        #[command(flatten)]
        dry: DryRun,
    },
}

#[derive(Debug, clap::Subcommand)]
enum Dns {
    /// Add a name that the router answers itself
    Add {
        name: String,
        ip: String,
        #[command(flatten)]
        dry: DryRun,
    },
    /// Remove a name
    Remove {
        name: String,
        #[command(flatten)]
        dry: DryRun,
    },
}

pub fn run(ctx: &Ctx, args: &Args) -> Result<Outcome> {
    match &args.command {
        Command::Show => show(ctx),
        Command::Host(Host::Add { name, mac, ip, dry }) => add_host(ctx, name, mac, ip, *dry),
        Command::Host(Host::Remove { name, dry }) => {
            let mac = valid::mac(name).ok();
            let all = uci::load(&ctx.router, "dhcp")?;
            let same = of(&all, "host").filter(|s| {
                s.get("name") == Some(name)
                    || s.list("ip").contains(&name.as_str())
                    || mac.as_ref().is_some_and(|m| has_mac(s, m))
            });
            remove(ctx, "fixed lease", name, same.collect(), *dry)
        }
        Command::Dns(Dns::Add { name, ip, dry }) => add_name(ctx, name, ip, *dry),
        Command::Dns(Dns::Remove { name, dry }) => {
            let all = uci::load(&ctx.router, "dhcp")?;
            let same = of(&all, "domain").filter(|s| same_name(s, name));
            remove(ctx, "local name", name, same.collect(), *dry)
        }
    }
}

fn of<'a>(all: &'a [Section], kind: &'a str) -> impl Iterator<Item = &'a Section> {
    all.iter().filter(move |s| s.kind == kind)
}

fn has_mac(s: &Section, mac: &str) -> bool {
    s.list("mac").iter().any(|m| m.eq_ignore_ascii_case(mac))
}

fn same_name(s: &Section, name: &str) -> bool {
    s.get("name").is_some_and(|n| n.eq_ignore_ascii_case(name))
}

fn remove(ctx: &Ctx, what: &str, name: &str, same: Vec<&Section>, dry: DryRun) -> Result<Outcome> {
    match same[..] {
        [s] => {
            let ops = vec![UciOp::remove("dhcp", &s.name)];
            let title = format!("Remove the {what} {name:?}");
            change::run(ctx, dry, ChangeSet::new(title, ops), &[])
        }
        [] => Err(Error::failed(format!("there is no {what} {name:?}"))),
        _ => Err(Error::failed(format!(
            "{} entries match {name:?}; remove one with `uci delete`: {}",
            same.len(),
            same.iter()
                .map(|s| format!("dhcp.{}", s.name))
                .collect::<Vec<_>>()
                .join(", ")
        ))),
    }
}

/// The device that has a lease for `ip` now, as (hardware address, name).
fn lease(ctx: &Ctx, ip: Ipv4Addr) -> Result<Option<(String, String)>> {
    let ip = ip.to_string();
    match ctx.router.call(&Call::read("luci-rpc", "getDHCPLeases")) {
        Ok(v) => {
            let l = list(&v, "dhcp_leases")
                .iter()
                .find(|l| text(l, "ipaddr") == ip);
            return Ok(l.map(|l| (text(l, "macaddr"), text(l, "hostname"))));
        }
        Err(Error::Ubus { .. }) => {}
        Err(e) => return Err(e),
    }
    let out = ctx
        .router
        .exec(&Exec::read(["cat", "/tmp/dhcp.leases"]))?
        .ok("reading the leases")?;
    let found = out.text().lines().find_map(|l| {
        // expiry, hardware address, address, name, client id
        let w: Vec<&str> = l.split_whitespace().collect();
        (w.len() >= 4 && w[2] == ip).then(|| (w[1].to_string(), w[3].to_string()))
    });
    Ok(found)
}

fn add_host(ctx: &Ctx, name: &str, mac: &str, ip: &str, dry: DryRun) -> Result<Outcome> {
    let name = valid::host_name(name, false)?;
    let mac = valid::mac(mac)?;
    let ip = valid::ipv4(ip)?;
    let all = uci::load(&ctx.router, "dhcp")?;
    let ip_text = ip.to_string();
    let taken = of(&all, "host").find_map(|s| {
        let why = if same_name(s, &name) {
            "name"
        } else if has_mac(s, &mac) {
            "hardware address"
        } else if s.list("ip").contains(&ip_text.as_str()) {
            "address"
        } else {
            return None;
        };
        Some((s, why))
    });
    if let Some((s, why)) = taken {
        return Err(Error::failed(format!(
            "the fixed lease {} has the same {why}",
            change::label("dhcp", s)
        )));
    }
    let interfaces = lan::live(ctx)?;
    if let Some(i) = interfaces.iter().find(|i| i.owns(ip.into())) {
        return Err(Error::failed(format!(
            "{ip} is the router itself ({})",
            i.name
        )));
    }
    let served = |i: &&lan::Interface| {
        of(&all, "dhcp").any(|p| {
            p.get("interface") == Some(&i.name)
                && p.flag("ignore") != Some(true)
                && p.get("dhcpv4") != Some("disabled")
        })
    };
    let interface = interfaces
        .iter()
        .filter(|i| i.name != "loopback")
        .find(|i| i.holds(ip.into()))
        .filter(served)
        .ok_or_else(|| {
            Error::failed(format!(
                "{ip} is in no network in which the router gives out addresses"
            ))
        })?;
    let edge = interface.addresses.iter().any(|n| match n {
        IpNet::V4(n) => n.prefix_len() < 31 && (n.network() == ip || n.broadcast() == ip),
        IpNet::V6(_) => false,
    });
    if edge {
        return Err(Error::failed(format!(
            "{ip} is the first or last address of the network and cannot be used by a device"
        )));
    }
    let mut warnings = vec![];
    match lease(ctx, ip) {
        Ok(Some((other, who))) if !other.eq_ignore_ascii_case(&mac) => {
            return Err(Error::failed(format!(
                "{ip} is in use by another device: {other} {who}"
            )));
        }
        Ok(_) => {}
        Err(e) => warnings.push(format!(
            "could not check whether another device uses {ip} now: {e}"
        )),
    }
    warnings.push("a connected device gets the address when it connects again".into());
    let options = vec![
        ("name", name.clone().into()),
        ("mac", mac.into()),
        ("ip", UciValue::One(ip_text)),
    ];
    let ops = vec![UciOp::add("dhcp", "host", None, options)];
    let title = format!("Give {name} a fixed address");
    change::run(ctx, dry, ChangeSet::new(title, ops), &warnings)
}

fn add_name(ctx: &Ctx, name: &str, ip: &str, dry: DryRun) -> Result<Outcome> {
    let name = valid::host_name(name, true)?;
    let ip = valid::ip(ip)?;
    let all = uci::load(&ctx.router, "dhcp")?;
    let same_family = |s: &Section| {
        s.get("ip")
            .and_then(|i| i.parse::<IpAddr>().ok())
            .is_none_or(|i| i.is_ipv4() == ip.is_ipv4())
    };
    let known = all.iter().find(|s| {
        (s.kind == "domain" || s.kind == "host") && same_name(s, &name) && same_family(s)
    });
    if let Some(s) = known {
        return Err(Error::failed(format!(
            "{name} already leads to {} ({})",
            s.get("ip").unwrap_or("another address"),
            change::label("dhcp", s)
        )));
    }
    let options = vec![("name", name.clone().into()), ("ip", ip.to_string().into())];
    let ops = vec![UciOp::add("dhcp", "domain", None, options)];
    let title = format!("Add the local name {name}");
    change::run(ctx, dry, ChangeSet::new(title, ops), &[])
}

fn show(ctx: &Ctx) -> Result<Outcome> {
    let all = uci::load(&ctx.router, "dhcp")?;
    let cell = |s: &Section, o: &str, default: &str| match s.list(o) {
        v if v.is_empty() => default.to_string(),
        v => v.join(" "),
    };
    let head = |names: &[&str]| vec![names.iter().map(|n| n.to_string()).collect::<Vec<_>>()];
    let mut pools = head(&["NETWORK", "STATE", "FIRST", "COUNT", "LEASE TIME"]);
    for s in of(&all, "dhcp") {
        let off = s.flag("ignore") == Some(true) || s.get("dhcpv4") == Some("disabled");
        pools.push(vec![
            cell(s, "interface", &s.name),
            if off { "off" } else { "on" }.into(),
            cell(s, "start", "100"),
            cell(s, "limit", "150"),
            cell(s, "leasetime", "12h"),
        ]);
    }
    let mut hosts = head(&["FIXED LEASE", "HARDWARE ADDRESS", "ADDRESS"]);
    for s in of(&all, "host") {
        hosts.push(vec![
            cell(s, "name", "-"),
            cell(s, "mac", "-"),
            cell(s, "ip", "-"),
        ]);
    }
    let mut names = head(&["LOCAL NAME", "ADDRESS"]);
    for s in of(&all, "domain") {
        names.push(vec![cell(s, "name", "-"), cell(s, "ip", "-")]);
    }
    let part = |rows: &[Vec<String>], none: &str| match rows.len() {
        1 => format!("{none}\n"),
        _ => table(rows),
    };
    let text = format!(
        "{}\n{}\n{}",
        part(&pools, "No address pools."),
        part(&hosts, "No fixed leases."),
        part(&names, "No local names.")
    );
    let sections = |kind| of(&all, kind).collect::<Vec<_>>();
    let data = json!({
        "pools": sections("dhcp"),
        "hosts": sections("host"),
        "names": sections("domain"),
    });
    Ok(Outcome::new(data, text))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::FakeRouter;
    use clap::Parser;

    #[derive(Parser)]
    struct Cli {
        #[command(flatten)]
        args: Args,
    }

    fn router() -> FakeRouter {
        FakeRouter::new()
            .on("network.interface", "dump", lan::tests::dump())
            .uci(
                "dhcp",
                &[
                    ("lan", "dhcp", json!({"interface": "lan", "start": "100"})),
                    ("wan", "dhcp", json!({"interface": "wan", "ignore": "1"})),
                    (
                        "cfg03",
                        "host",
                        json!({"name": "nas", "mac": ["02:00:5e:10:00:01"], "ip": "192.0.2.10"}),
                    ),
                    (
                        "cfg04",
                        "domain",
                        json!({"name": "git.lan", "ip": "192.0.2.10"}),
                    ),
                ],
            )
            .prints(
                &["cat", "/tmp/dhcp.leases"],
                "1 02:00:5e:10:00:07 192.0.2.50 phone *\n1 02:00:5e:10:00:08 192.0.2.51 * *\n",
            )
    }

    fn go(r: &FakeRouter, line: &str) -> Result<Outcome> {
        let mut ctx = r.ctx();
        ctx.yes = true;
        let words = std::iter::once("dhcp").chain(line.split_whitespace());
        run(&ctx, &Cli::parse_from(words).args)
    }

    #[test]
    fn a_fixed_lease_is_added_for_a_free_address() {
        let r = router();
        go(&r, "host add tv 02-00-5e-10-00-07 192.0.2.50").unwrap();
        let options = vec![
            ("name", "tv".into()),
            ("mac", "02:00:5E:10:00:07".into()),
            ("ip", "192.0.2.50".into()),
        ];
        assert_eq!(
            r.applied()[0].ops,
            [UciOp::add("dhcp", "host", None, options)]
        );
    }

    #[test]
    fn addresses_that_cannot_work_are_refused() {
        let r = router();
        for (bad, why) in [
            ("tv 02:00:5e:10:00:09 192.0.2.10", "same address"),
            ("tv 02:00:5E:10:00:01 192.0.2.20", "same hardware"),
            ("NAS 02:00:5e:10:00:09 192.0.2.20", "same name"),
            ("tv 02:00:5e:10:00:09 192.0.2.1", "router itself"),
            ("tv 02:00:5e:10:00:09 192.0.2.255", "first or last"),
            ("tv 02:00:5e:10:00:09 203.0.113.5", "no network"),
            ("tv 02:00:5e:10:00:09 198.51.100.9", "no network"),
            ("tv 02:00:5e:10:00:09 192.0.2.50", "phone"),
            ("tv 02:00:5e:10:00 192.0.2.60", "hardware address"),
            ("t_v 02:00:5e:10:00:09 192.0.2.60", "host name"),
        ] {
            let e = go(&r, &format!("host add {bad}")).unwrap_err().to_string();
            assert!(e.contains(why), "{bad}: {e}");
        }
        assert!(r.applied().is_empty());
    }

    #[test]
    fn unreadable_leases_are_a_warning() {
        let r = router()
            .fails("luci-rpc", "getDHCPLeases", 6)
            .handle_exec(|_| Some(Err(Error::failed("not allowed"))));
        let o = go(&r, "host add tv 02:00:5e:10:00:09 192.0.2.60").unwrap();
        assert!(o.text.contains("could not check"), "{}", o.text);
    }

    #[test]
    fn names_are_added_once() {
        let r = router();
        go(&r, "dns add wiki.lan 192.0.2.10").unwrap();
        go(&r, "dns add git.lan fd00::10").unwrap();
        for bad in [
            "GIT.lan 192.0.2.11",
            "nas 192.0.2.11",
            "a_b 192.0.2.11",
            "x nowhere",
        ] {
            assert!(go(&r, &format!("dns add {bad}")).is_err(), "{bad}");
        }
        assert_eq!(r.applied().len(), 2);
    }

    #[test]
    fn leases_are_found_by_name_and_addresses() {
        let r = router();
        for name in ["nas", "02:00:5E:10:00:01", "192.0.2.10"] {
            go(&r, &format!("host remove {name}")).unwrap();
        }
        go(&r, "dns remove git.lan").unwrap();
        assert!(
            r.applied()[..3]
                .iter()
                .all(|c| c.ops == [UciOp::remove("dhcp", "cfg03")])
        );
        assert!(go(&r, "host remove git.lan").is_err());
        assert!(go(&r, "show").unwrap().text.contains("nas"));
    }
}
