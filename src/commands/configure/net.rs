use super::change::{self, DryRun};
use super::{lan, valid};
use crate::apply::{ChangeSet, UciOp, UciValue};
use crate::context::Ctx;
use crate::error::{Error, Result};
use crate::model::uci::{self, Section};
use crate::outcome::{Outcome, safe, table};
use crate::router::Call;
use ipnet::{IpNet, Ipv4Net};
use serde_json::json;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

#[derive(Debug, clap::Args)]
pub struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, clap::Subcommand)]
enum Command {
    /// Show interfaces, addresses, gateways and DNS servers
    Show,
    /// Change how an interface gets its address
    Set(Set),
    /// Start an interface again
    Up {
        interface: String,
        #[command(flatten)]
        switch: Switch,
    },
    /// Stop an interface until it is started again or the router restarts
    Down {
        interface: String,
        #[command(flatten)]
        switch: Switch,
    },
}

#[derive(Debug, clap::Args)]
#[command(group(clap::ArgGroup::new("what").required(true).multiple(true)))]
struct Set {
    /// Interface, e.g. `wan`
    interface: String,
    #[arg(long, value_enum, group = "what")]
    proto: Option<Proto>,
    /// Address with its network, e.g. 192.0.2.1/24
    #[arg(long, value_name = "CIDR", group = "what")]
    address: Option<String>,
    #[arg(long, value_name = "IP", group = "what")]
    gateway: Option<String>,
    /// DNS server; repeat it for several. They replace the current ones
    #[arg(long, value_name = "IP", group = "what")]
    dns: Vec<String>,
    /// User name for PPPoE; the password is asked for
    #[arg(long, group = "what")]
    username: Option<String>,
    /// Read the PPPoE password from stdin
    #[arg(long)]
    password_stdin: bool,
    #[command(flatten)]
    dry: DryRun,
}

#[derive(Debug, Clone, Copy, clap::Args)]
struct Switch {
    /// Go ahead although it cannot be told whether this connection goes through the interface
    #[arg(long)]
    force: bool,
    #[command(flatten)]
    dry: DryRun,
}

#[derive(Debug, Clone, Copy, PartialEq, clap::ValueEnum)]
enum Proto {
    Dhcp,
    Static,
    Pppoe,
}

impl Proto {
    fn name(self) -> &'static str {
        match self {
            Proto::Dhcp => "dhcp",
            Proto::Static => "static",
            Proto::Pppoe => "pppoe",
        }
    }
}

pub fn run(ctx: &Ctx, args: &Args) -> Result<Outcome> {
    match &args.command {
        Command::Show => show(ctx),
        Command::Set(a) => set(ctx, a),
        Command::Up {
            interface,
            switch: s,
        } => switch(ctx, interface, true, *s),
        Command::Down {
            interface,
            switch: s,
        } => switch(ctx, interface, false, *s),
    }
}

fn show(ctx: &Ctx) -> Result<Outcome> {
    let all = lan::live(ctx)?;
    let head = [
        "INTERFACE",
        "STATE",
        "TYPE",
        "DEVICE",
        "ADDRESSES",
        "GATEWAY",
        "DNS",
    ];
    let mut rows = vec![head.map(String::from).to_vec()];
    for i in &all {
        let state = match (i.up, i.errors.is_empty()) {
            (true, _) => "up".to_string(),
            (false, true) => "down".to_string(),
            (false, false) => format!("down: {}", i.errors.join(" ")),
        };
        let addresses: Vec<String> = i.addresses.iter().map(IpNet::to_string).collect();
        rows.push(vec![
            i.name.clone(),
            state,
            i.proto.clone(),
            i.device.clone(),
            addresses.join(" "),
            i.gateways.join(" "),
            i.dns.join(" "),
        ]);
    }
    Ok(Outcome::new(json!({"interfaces": all}), table(&rows)))
}

/// The old and the new IPv4 networks of the interface that is changed. `new` is `None` when the
/// address comes from somewhere else.
struct Move {
    old: Vec<Ipv4Net>,
    new: Option<Vec<Ipv4Net>>,
}

fn set(ctx: &Ctx, a: &Set) -> Result<Outcome> {
    let network = uci::load(&ctx.router, "network")?;
    let usual = |s: &&Section| s.kind == "interface" && s.name != "loopback";
    let section = network.iter().filter(usual).find(|s| s.name == a.interface);
    let section = section.ok_or_else(|| {
        let names: Vec<&str> = network
            .iter()
            .filter(usual)
            .map(|s| s.name.as_str())
            .collect();
        Error::failed(format!(
            "there is no interface {:?}; the interfaces are {}",
            a.interface,
            names.join(", ")
        ))
    })?;
    let old = section.get("proto").unwrap_or("none");
    let proto = a.proto.map_or(old, |p| p.name());
    let switches = proto != old;
    let only = |given: bool, what: &str, with: &str| match given && proto != with {
        true => Err(Error::Usage(format!(
            "{what} is for --proto {with}, not for {proto}"
        ))),
        false => Ok(()),
    };
    only(a.address.is_some(), "--address", "static")?;
    only(a.gateway.is_some(), "--gateway", "static")?;
    only(
        a.username.is_some() || a.password_stdin,
        "a user name or password",
        "pppoe",
    )?;

    let mut edit = Edit {
        section,
        ops: vec![],
    };
    let mut warnings = vec![];
    edit.set("proto", proto);
    let moved = match proto {
        "static" => static_address(&network, section, a, &mut edit, &mut warnings)?,
        _ => {
            if switches {
                for o in ["ipaddr", "netmask", "gateway", "broadcast"] {
                    edit.unset(o);
                }
            }
            switches.then(|| Move {
                old: lan::configured(section),
                new: None,
            })
        }
    };
    if let Some(m) = &moved {
        reachable(ctx, &a.interface, m, &mut warnings)?;
        leases(ctx, &a.interface, m, &mut warnings);
    }
    if !a.dns.is_empty() {
        let servers = a.dns.iter().map(|d| valid::ip(d).map(|i| i.to_string()));
        edit.set("dns", servers.collect::<Result<Vec<String>>>()?);
        if proto != "static" {
            // Otherwise the servers of the provider stay in use next to these.
            edit.set("peerdns", "0");
        }
    }
    if proto == "pppoe" && (switches || a.username.is_some() || a.password_stdin) {
        let user = a
            .username
            .as_deref()
            .or(section.get("username"))
            .ok_or_else(|| {
                Error::need(
                    "PPPoE needs the user name of the provider: --username",
                    &["username"],
                )
            })?;
        edit.set("username", user);
        edit.set(
            "password",
            change::read_secret(ctx, "PPPoE password", a.password_stdin)?,
        );
    } else if switches {
        edit.unset("username");
        edit.unset("password");
    }
    let title = format!("Change the interface {}", a.interface);
    change::run(ctx, a.dry, ChangeSet::new(title, edit.ops), &warnings)
}

struct Edit<'a> {
    section: &'a Section,
    ops: Vec<UciOp>,
}

impl Edit<'_> {
    fn set(&mut self, option: &str, value: impl Into<UciValue>) {
        let value = value.into();
        if self.section.options.get(option) != Some(&value.values()) {
            self.ops
                .push(UciOp::set("network", &self.section.name, option, value));
        }
    }
    fn unset(&mut self, option: &str) {
        if self.section.options.contains_key(option) {
            self.ops
                .push(UciOp::unset("network", &self.section.name, option));
        }
    }
}

fn static_address(
    network: &[Section],
    section: &Section,
    a: &Set,
    edit: &mut Edit,
    warnings: &mut Vec<String>,
) -> Result<Option<Move>> {
    let old = lan::configured(section);
    let mut moved = None;
    let mut nets: Vec<IpNet> = old.iter().copied().map(IpNet::V4).collect();
    let six = section
        .list("ip6addr")
        .into_iter()
        .filter_map(|n| n.parse::<IpNet>().ok());
    nets.extend(six);
    let given = a.address.as_ref().map(|text| {
        text.parse::<IpNet>().map_err(|_| {
            Error::Usage(format!(
                "{text:?} is not an address with its network, such as 192.0.2.1/24"
            ))
        })
    });
    match given.transpose()? {
        None if nets.is_empty() => {
            return Err(Error::Usage(
                "a fixed address is needed: --address 192.0.2.1/24".into(),
            ));
        }
        None => {}
        Some(IpNet::V4(n)) => {
            usable(n)?;
            for s in network.iter().filter(|s| s.name != section.name) {
                let other = lan::configured(s);
                let clash = |o: &&Ipv4Net| o.contains(&n.network()) || n.contains(&o.network());
                if let Some(o) = other.iter().find(clash) {
                    return Err(Error::failed(format!(
                        "{n} overlaps with {o} of the interface {}",
                        s.name
                    )));
                }
            }
            if section.get("ipaddr").is_some_and(|i| i.contains('/')) {
                edit.set("ipaddr", vec![n.to_string()]);
                edit.unset("netmask");
            } else {
                edit.set("ipaddr", n.addr().to_string());
                edit.set("netmask", n.netmask().to_string());
            }
            nets.retain(|n| n.addr().is_ipv6());
            nets.push(n.into());
            if old != [n] {
                moved = Some(Move {
                    old,
                    new: Some(vec![n]),
                });
            }
        }
        Some(IpNet::V6(n)) => {
            if n.addr().is_loopback() || n.addr().is_multicast() || n.addr().is_unspecified() {
                return Err(Error::Usage(format!(
                    "{n} cannot be the address of a router"
                )));
            }
            edit.set("ip6addr", vec![n.to_string()]);
            nets.retain(|n| n.addr().is_ipv4());
            nets.push(n.into());
        }
    }
    let gateway = match &a.gateway {
        Some(g) => Some(valid::ip(g)?),
        None => section.get("gateway").and_then(|g| g.parse().ok()),
    };
    if let Some(g) = gateway {
        let fits = nets.iter().any(|n| n.contains(&g) && n.addr() != g);
        match (fits, &a.gateway) {
            (false, Some(_)) => {
                return Err(Error::Usage(format!(
                    "the gateway {g} is not another address in the network of this interface"
                )));
            }
            (false, None) => warnings.push(format!(
                "the gateway {g} is not in the new network; change it with --gateway"
            )),
            (true, Some(_)) => {
                let option = if g.is_ipv4() { "gateway" } else { "ip6gw" };
                edit.set(option, g.to_string());
            }
            (true, None) => {}
        }
    }
    Ok(moved)
}

fn usable(n: Ipv4Net) -> Result<()> {
    let ip: Ipv4Addr = n.addr();
    let edge = n.prefix_len() < 31 && (ip == n.network() || ip == n.broadcast());
    let special = ip.is_loopback() || ip.is_multicast() || ip.is_unspecified() || ip.is_broadcast();
    if edge || special || n.prefix_len() < 8 {
        return Err(Error::Usage(format!(
            "{n} cannot be the address of a router"
        )));
    }
    Ok(())
}

/// Refuses a change that can only end in the automatic rollback, because the address this
/// connection uses goes away.
fn reachable(ctx: &Ctx, name: &str, m: &Move, warnings: &mut Vec<String>) -> Result<()> {
    let session = ctx.router.session()?;
    let all = lan::live(ctx)?;
    let new = m.new.as_deref().unwrap_or_default();
    let host: Option<IpAddr> = session.host.parse().ok();
    // Without the address it connects to, no connection reaches the router, whichever way it came.
    let this = all.iter().find(|i| i.name == name);
    let host_goes = match host {
        Some(IpAddr::V4(h)) => {
            this.is_some_and(|i| i.owns(h.into())) && !new.iter().any(|n| n.addr() == h)
        }
        _ => false,
    };
    let ours = match lan::carrier(&session, &all) {
        lan::Carrier::Through(c) => Some(c).filter(|c| c.name == name),
        lan::Carrier::Unknown(why) => {
            warnings.push(format!(
                "it cannot be told which interface this connection uses ({why}); if it is {name}, the router restores the old settings by itself"
            ));
            None
        }
    };
    let we_lose_it = match (ours, session.client_address.map(|c| c.to_canonical())) {
        (Some(c), Some(IpAddr::V4(ip))) => {
            c.holds(ip.into()) && m.new.is_some() && !new.iter().any(|n| n.contains(&ip))
        }
        _ => false,
    };
    if host_goes || we_lose_it {
        let add = new
            .first()
            .map_or("NEW_ADDRESS/24".into(), Ipv4Net::to_string);
        return Err(Error::failed(format!(
            "this connection uses {} on {name}, and the change takes that away. It could not be confirmed, and the router would go back to the old settings. Connect over another interface, or move in steps: add the new address with `openwrtctl uci add-list network.{name}.ipaddr={add}`, get an address in the new network, set `router.host` to the new address, then remove the old one with `openwrtctl uci del-list`",
            safe(&session.host)
        )));
    }
    if ours.is_some() && (m.new.is_none() || host.is_none()) {
        warnings.push(format!(
            "this connection uses {name}; if {} does not lead to the new address, the router restores the old settings",
            session.host
        ));
    }
    Ok(())
}

fn leases(ctx: &Ctx, name: &str, m: &Move, warnings: &mut Vec<String>) {
    let (Some([net, ..]), Ok(dhcp)) = (m.new.as_deref(), uci::load(&ctx.router, "dhcp")) else {
        return;
    };
    let outside = dhcp
        .iter()
        .filter(|s| s.kind == "host")
        .filter_map(|s| s.get("ip")?.parse::<Ipv4Addr>().ok())
        .filter(|ip| m.old.iter().any(|o| o.contains(ip)) && !net.contains(ip))
        .count();
    if outside > 0 {
        warnings.push(format!(
            "{outside} fixed leases are outside of the new network; see `dhcp show`"
        ));
    }
    let pool = dhcp
        .iter()
        .find(|s| s.kind == "dhcp" && s.get("interface") == Some(name));
    if let Some(p) = pool.filter(|p| p.flag("ignore") != Some(true)) {
        let number =
            |o: &str, default: u64| p.get(o).and_then(|v| v.parse().ok()).unwrap_or(default);
        let last = number("start", 100).saturating_add(number("limit", 150));
        if last > 1u64 << (32 - u32::from(net.prefix_len())) {
            warnings.push(format!(
                "the address pool of {name} is larger than the new network"
            ));
        }
    }
}

/// These calls are not settings, so nothing undoes them: what would cut the connection is refused.
fn switch(ctx: &Ctx, name: &str, up: bool, s: Switch) -> Result<Outcome> {
    let dry = s.dry;
    let all = lan::live(ctx)?;
    let now = all.iter().find(|i| i.name == name);
    let now = now.ok_or_else(|| Error::failed(format!("there is no interface {name:?}")))?;
    let verb = if up { "up" } else { "down" };
    let data = |changed: bool, up: bool| json!({"interface": name, "action": verb, "changed": changed, "dry_run": dry.dry_run, "up": up});
    if up && now.up {
        return Ok(Outcome::new(
            data(false, true),
            format!("{name} is up already.\n"),
        ));
    }
    let mut question = match up {
        true => format!("Start the interface {name}?"),
        false => format!("Stop the interface {name} until it is started again?"),
    };
    if now.up {
        let session = ctx.router.session()?;
        let host = session.host.parse::<IpAddr>().ok();
        let cut = || {
            Error::failed(format!(
                "this connection goes through {name}; nothing could start it again after it stops. Connect over another interface"
            ))
        };
        if host.is_some_and(|h| now.owns(h)) {
            return Err(cut());
        }
        match lan::carrier(&session, &all) {
            // A tunnel runs on top of the interface with the default route.
            lan::Carrier::Through(c)
                if c.name == name
                    || (!now.gateways.is_empty()
                        && !matches!(c.proto.as_str(), "static" | "dhcp")) =>
            {
                return Err(cut());
            }
            lan::Carrier::Through(_) => {}
            lan::Carrier::Unknown(why) if !s.force => {
                return Err(Error::failed(format!(
                    "it cannot be told whether this connection goes through {name}: {why}. If it does, only a restart of the router brings it back. Add --force if it does not"
                )));
            }
            lan::Carrier::Unknown(_) => {
                question = format!(
                    "It is unknown whether this connection goes through {name}. If it does, only a restart of the router brings it back. {question}"
                );
            }
        }
    }
    if dry.dry_run {
        let text = format!("{question}\nDry run: nothing was changed.\n");
        return Ok(Outcome::new(data(false, now.up), text));
    }
    ctx.confirm(&question)?;
    ctx.router
        .call(&Call::write("network.interface", verb).arg("interface", name))?;
    for attempt in 0..30 {
        if attempt > 0 {
            std::thread::sleep(Duration::from_secs(1));
        }
        if lan::live(ctx)?.iter().any(|i| i.name == name && i.up) == up {
            return Ok(Outcome::new(data(true, up), format!("{name} is {verb}.\n")));
        }
    }
    let text = format!("{name} is still not {verb} after 30 seconds.\n");
    Ok(Outcome::new(data(true, !up), text).with_exit(1))
}

#[cfg(test)]
#[path = "net_tests.rs"]
mod tests;
