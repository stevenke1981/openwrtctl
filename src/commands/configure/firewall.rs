use super::change::{self, DryRun};
use super::{lan, valid};
use crate::apply::{ChangeSet, UciOp, UciValue};
use crate::config::{is_public, parse_network};
use crate::context::Ctx;
use crate::error::{Error, Result};
use crate::model::uci::{self, Section};
use crate::outcome::Outcome;
use ipnet::IpNet;
use std::net::IpAddr;

#[derive(Debug, clap::Args)]
pub struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, clap::Subcommand)]
enum Command {
    /// Show zones, port forwards and rules
    Show,
    /// Port forwards from the internet
    #[command(subcommand)]
    Forward(Forward),
    /// Rules that allow or refuse connections
    #[command(subcommand)]
    Rule(Rule),
}

#[derive(Debug, clap::Subcommand)]
enum Forward {
    /// Forward a port to a device
    Add(AddForward),
    /// Remove a port forward
    Remove {
        name: String,
        #[command(flatten)]
        dry: DryRun,
    },
}

#[derive(Debug, clap::Args)]
struct AddForward {
    #[arg(long)]
    name: String,
    #[arg(long, value_enum)]
    proto: Proto,
    /// Port on the internet side, or a range such as 8000-8010
    #[arg(long)]
    port: String,
    /// Device and port; without it the router itself answers
    #[arg(long, value_name = "IP[:PORT]")]
    to: Option<String>,
    /// Only for these senders; without it everybody on the internet can connect
    #[arg(long, value_name = "CIDR")]
    from: Option<String>,
    #[command(flatten)]
    dry: DryRun,
}

#[derive(Debug, clap::Subcommand)]
enum Rule {
    /// Add a rule after the existing ones
    Add(AddRule),
    /// Remove a rule
    Remove {
        name: String,
        #[command(flatten)]
        dry: DryRun,
    },
    /// Switch a rule on
    Enable {
        name: String,
        #[command(flatten)]
        dry: DryRun,
    },
    /// Switch a rule off and keep it
    Disable {
        name: String,
        #[command(flatten)]
        dry: DryRun,
    },
}

#[derive(Debug, clap::Args)]
struct AddRule {
    #[arg(long)]
    name: String,
    #[arg(long, value_enum)]
    target: Target,
    /// Zone the connection comes from
    #[arg(long, default_value = "wan", value_name = "ZONE")]
    src: String,
    /// Zone it goes to; without it the rule is about the router itself
    #[arg(long, value_name = "ZONE")]
    dest: Option<String>,
    #[arg(long, value_enum, default_value = "tcpudp")]
    proto: Proto,
    /// Port, or a range such as 8000-8010
    #[arg(long)]
    port: Option<String>,
    /// Address or network of the sender
    #[arg(long, value_name = "CIDR")]
    from: Option<String>,
    /// Address or network of the receiver
    #[arg(long, value_name = "CIDR")]
    to: Option<String>,
    #[command(flatten)]
    dry: DryRun,
}

#[derive(Debug, Clone, Copy, PartialEq, clap::ValueEnum)]
enum Proto {
    Tcp,
    Udp,
    Tcpudp,
    Icmp,
    All,
}

impl Proto {
    fn words(self) -> Vec<String> {
        let words: &[&str] = match self {
            Proto::Tcp => &["tcp"],
            Proto::Udp => &["udp"],
            Proto::Tcpudp => &["tcp", "udp"],
            Proto::Icmp => &["icmp"],
            Proto::All => &["all"],
        };
        words.iter().map(|w| w.to_string()).collect()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, clap::ValueEnum)]
enum Target {
    Accept,
    Reject,
    Drop,
}

pub fn run(ctx: &Ctx, args: &Args) -> Result<Outcome> {
    match &args.command {
        Command::Show => super::firewall_show::show(ctx),
        Command::Forward(Forward::Add(a)) => add_forward(ctx, a),
        Command::Forward(Forward::Remove { name, dry }) => {
            let s = one(&uci::load(&ctx.router, "firewall")?, "redirect", name)?;
            let ops = vec![UciOp::remove("firewall", &s.name)];
            let title = format!("Remove the port forward {name:?}");
            change::run(ctx, *dry, ChangeSet::new(title, ops), &[])
        }
        Command::Rule(Rule::Add(a)) => add_rule(ctx, a),
        Command::Rule(Rule::Remove { name, dry }) => edit_rule(ctx, name, *dry, None),
        Command::Rule(Rule::Enable { name, dry }) => edit_rule(ctx, name, *dry, Some(true)),
        Command::Rule(Rule::Disable { name, dry }) => edit_rule(ctx, name, *dry, Some(false)),
    }
}

/// The section with this name or UCI id. Two of the same name are not told apart by guessing.
fn one(all: &[Section], kind: &str, name: &str) -> Result<Section> {
    let what = if kind == "rule" {
        "rule"
    } else {
        "port forward"
    };
    let same: Vec<&Section> = all
        .iter()
        .filter(|s| s.kind == kind && (s.get("name") == Some(name) || s.name == name))
        .collect();
    match same[..] {
        [s] => Ok(s.clone()),
        [] => Err(Error::failed(format!("there is no {what} {name:?}"))),
        _ => {
            let ids: Vec<&str> = same.iter().map(|s| s.name.as_str()).collect();
            Err(Error::failed(format!(
                "{} {what}s are called {name:?}; use one of {} instead",
                same.len(),
                ids.join(", ")
            )))
        }
    }
}

fn unused_name(all: &[Section], kind: &str, name: &str) -> Result<String> {
    let name = valid::title(name)?;
    match all
        .iter()
        .any(|s| s.kind == kind && s.get("name") == Some(&name))
    {
        true => Err(Error::failed(format!("{name:?} exists already"))),
        false => Ok(name),
    }
}

/// `None` for the enabled state: remove the rule.
fn edit_rule(ctx: &Ctx, name: &str, dry: DryRun, enabled: Option<bool>) -> Result<Outcome> {
    let s = one(&uci::load(&ctx.router, "firewall")?, "rule", name)?;
    let (verb, op) = match enabled {
        None => ("Remove", UciOp::remove("firewall", &s.name)),
        Some(true) => ("Enable", UciOp::unset("firewall", &s.name, "enabled")),
        Some(false) => ("Disable", UciOp::set("firewall", &s.name, "enabled", "0")),
    };
    let mut warnings = vec![];
    let accepts = s.get("target") == Some("ACCEPT");
    if enabled == Some(true) && accepts && s.get("src") == Some("wan") && s.get("src_ip").is_none()
    {
        warnings.push("this rule lets connections from the whole internet in".to_string());
    }
    let title = format!("{verb} the firewall rule {name:?}");
    change::run(ctx, dry, ChangeSet::new(title, vec![op]), &warnings)
}

fn zones(all: &[Section]) -> impl Iterator<Item = &Section> {
    all.iter().filter(|s| s.kind == "zone")
}

/// The zone on the internet side.
pub fn wan_zone(all: &[Section]) -> Result<&str> {
    zones(all)
        .find(|z| z.get("name") == Some("wan"))
        .or_else(|| zones(all).find(|z| z.list("network").contains(&"wan")))
        .or_else(|| zones(all).find(|z| z.flag("masq") == Some(true)))
        .and_then(|z| z.get("name"))
        .ok_or_else(|| Error::failed("the firewall has no zone for the internet (wan)"))
}

fn sender(from: Option<&str>) -> Result<Option<IpNet>> {
    let net = from.map(parse_network).transpose()?.map(|n| n.trunc());
    Ok(net.filter(|n| n.prefix_len() > 0))
}

fn network_text(n: &IpNet) -> String {
    match n.prefix_len() == n.max_prefix_len() {
        true => n.addr().to_string(),
        false => n.to_string(),
    }
}

fn port_text((a, b): (u16, u16)) -> String {
    if a == b {
        a.to_string()
    } else {
        format!("{a}-{b}")
    }
}

/// `192.0.2.5`, `192.0.2.5:443`.
fn target(text: &str) -> Result<(IpAddr, Option<(u16, u16)>)> {
    if let Ok(ip) = text.parse() {
        return Ok((ip, None));
    }
    let (ip, port) = text.rsplit_once(':').ok_or_else(|| {
        Error::Usage(format!(
            "{text:?} is not an address such as 192.0.2.5 or 192.0.2.5:443"
        ))
    })?;
    Ok((valid::ipv4(ip)?.into(), Some(valid::ports(port)?)))
}

fn add_forward(ctx: &Ctx, a: &AddForward) -> Result<Outcome> {
    let all = uci::load(&ctx.router, "firewall")?;
    let name = unused_name(&all, "redirect", &a.name)?;
    if matches!(a.proto, Proto::Icmp | Proto::All) {
        return Err(Error::Usage(
            "a port forward is for tcp, udp or tcpudp".into(),
        ));
    }
    let port = valid::ports(&a.port)?;
    let from = sender(a.from.as_deref())?;
    if from.is_some_and(|n| n.addr().is_ipv6()) {
        return Err(Error::Usage(
            "IPv6 needs no port forward: use `firewall rule add --dest lan --to ADDRESS`".into(),
        ));
    }
    let wan = wan_zone(&all)?;
    if let Some(other) = overlap(&all, wan, &a.proto.words(), port, from) {
        return Err(Error::failed(format!(
            "the port forward {} already uses {} for the same senders; remove it first",
            change::label("firewall", other),
            port_text(port)
        )));
    }
    let mut warnings = vec![];
    let mut options: Vec<(&str, UciValue)> = vec![
        ("name", name.clone().into()),
        ("target", "DNAT".into()),
        ("src", wan.into()),
        ("family", "ipv4".into()),
        ("proto", a.proto.words().into()),
        ("src_dport", port_text(port).into()),
    ];
    if let Some(n) = &from {
        options.push(("src_ip", network_text(n).into()));
    }
    let receiver = match &a.to {
        None => "the router itself".to_string(),
        Some(to) => {
            let (ip, to_port) = target(to)?;
            if !ip.is_ipv4() {
                return Err(Error::Usage("a port forward needs an IPv4 address".into()));
            }
            let zone = zone_of(ctx, &all, ip)?;
            if zone == wan {
                return Err(Error::failed(format!("{ip} is not in a local network")));
            }
            options.push(("dest", zone.into()));
            options.push(("dest_ip", ip.to_string().into()));
            if let Some(p) = to_port {
                if p.0 != p.1 || port.0 != port.1 {
                    return Err(Error::Usage(
                        "a range keeps its port numbers; leave out the port after the address"
                            .into(),
                    ));
                }
                options.push(("dest_port", port_text(p).into()));
            }
            if let Some(w) = not_fixed(ctx, ip) {
                warnings.push(w);
            }
            to.clone()
        }
    };
    if from.is_none() {
        warnings.insert(
            0,
            format!(
                "EVERYBODY ON THE INTERNET can then connect to {receiver} (port {}). Limit it with --from, or use a VPN",
                port_text(port)
            ),
        );
    } else if from.is_some_and(|n| !is_public(n.addr())) {
        warnings.push(
            "--from is a private network, whose packets do not arrive from the internet".into(),
        );
    }
    let own = all.iter().any(|s| {
        s.kind == "rule"
            && s.get("src") == Some(wan)
            && s.get("dest").is_none()
            && s.get("target") == Some("ACCEPT")
            && s.flag("enabled") != Some(false)
            && same_service(s, "dest_port", &a.proto.words(), port)
    });
    if own && a.to.is_some() {
        warnings.push(format!(
            "a rule already opens port {} on the router itself; its own service stops being reachable from outside",
            port_text(port)
        ));
    }
    let ops = vec![UciOp::add("firewall", "redirect", None, options)];
    let title = format!("Forward port {} to {receiver}", port_text(port));
    change::run(ctx, a.dry, ChangeSet::new(title, ops), &warnings)
}

/// Whether protocol and ports of a section have something in common with these. What cannot be
/// understood (negations, service names) counts as overlapping.
fn same_service(s: &Section, option: &str, proto: &[String], port: (u16, u16)) -> bool {
    let theirs = s.list("proto");
    let any = |p: &str| {
        matches!(
            p.to_ascii_lowercase().as_str(),
            "all" | "any" | "*" | "tcpudp"
        )
    };
    let same_proto = theirs.is_empty()
        || theirs.iter().any(|t| {
            any(t)
                || proto
                    .iter()
                    .any(|p| p == "all" || p.eq_ignore_ascii_case(t))
        })
        || theirs
            .iter()
            .any(|t| matches!(*t, "6") && proto.iter().any(|p| p == "tcp"))
        || theirs
            .iter()
            .any(|t| matches!(*t, "17") && proto.iter().any(|p| p == "udp"));
    let ports = s.list(option);
    let same_port = ports.is_empty()
        || ports.iter().any(|p| match valid::ports(p) {
            Ok((a, b)) => a <= port.1 && port.0 <= b,
            Err(_) => true,
        });
    same_proto && same_port
}

fn overlap<'a>(
    all: &'a [Section],
    wan: &str,
    proto: &[String],
    port: (u16, u16),
    from: Option<IpNet>,
) -> Option<&'a Section> {
    all.iter().find(|s| {
        let dnat = s
            .get("target")
            .is_none_or(|t| t.eq_ignore_ascii_case("DNAT"));
        let senders = s.list("src_ip");
        let same_sender = senders.is_empty()
            || senders.iter().any(|t| match (parse_network(t), from) {
                (Ok(theirs), Some(ours)) => theirs.contains(&ours) || ours.contains(&theirs),
                _ => true,
            });
        s.kind == "redirect"
            && dnat
            && s.flag("enabled") != Some(false)
            && s.get("src").is_none_or(|z| z == wan)
            && same_service(s, "src_dport", proto, port)
            && same_sender
    })
}

/// The firewall zone of the local network that contains `ip`.
fn zone_of(ctx: &Ctx, firewall: &[Section], ip: IpAddr) -> Result<String> {
    let all = lan::live(ctx)?;
    if all.iter().any(|i| i.owns(ip)) {
        return Err(Error::Usage(format!(
            "{ip} is the router itself; leave out --to for its own services"
        )));
    }
    let network = all
        .iter()
        .filter(|i| i.name != "loopback")
        .find(|i| i.holds(ip))
        .ok_or_else(|| Error::failed(format!("{ip} is in no network of the router")))?;
    let zone = zones(firewall).find(|z| z.list("network").contains(&network.name.as_str()));
    zone.and_then(|z| z.get("name"))
        .map(str::to_string)
        .ok_or_else(|| {
            Error::failed(format!(
                "the network {} is in no firewall zone",
                network.name
            ))
        })
}

fn not_fixed(ctx: &Ctx, ip: IpAddr) -> Option<String> {
    let hosts = uci::load(&ctx.router, "dhcp").ok()?;
    let fixed = hosts
        .iter()
        .any(|s| s.kind == "host" && s.list("ip").contains(&ip.to_string().as_str()));
    (!fixed).then(|| {
        format!("{ip} has no fixed lease, so another device can get this address and the forward; see `dhcp host add`")
    })
}

fn add_rule(ctx: &Ctx, a: &AddRule) -> Result<Outcome> {
    let all = uci::load(&ctx.router, "firewall")?;
    let name = unused_name(&all, "rule", &a.name)?;
    for z in [Some(&a.src), a.dest.as_ref()].into_iter().flatten() {
        if z != "*" && !zones(&all).any(|s| s.get("name") == Some(z)) {
            let known: Vec<&str> = zones(&all).filter_map(|z| z.get("name")).collect();
            return Err(Error::failed(format!(
                "there is no zone {z:?}; the zones are {}",
                known.join(", ")
            )));
        }
    }
    let port = a.port.as_deref().map(valid::ports).transpose()?;
    if port.is_some() && matches!(a.proto, Proto::Icmp | Proto::All) {
        return Err(Error::Usage(
            "a port needs --proto tcp, udp or tcpudp".into(),
        ));
    }
    let (from, to) = (sender(a.from.as_deref())?, sender(a.to.as_deref())?);
    let mut options: Vec<(&str, UciValue)> = vec![("src", a.src.clone().into())];
    if let Some(d) = &a.dest {
        options.push(("dest", d.clone().into()));
    }
    options.push(("proto", a.proto.words().into()));
    if let Some(p) = port {
        options.push(("dest_port", port_text(p).into()));
    }
    for (option, net) in [("src_ip", &from), ("dest_ip", &to)] {
        if let Some(n) = net {
            options.push((option, network_text(n).into()));
        }
    }
    let families: Vec<bool> = [from, to]
        .iter()
        .flatten()
        .map(|n| n.addr().is_ipv6())
        .collect();
    match families[..] {
        [a, b] if a != b => {
            return Err(Error::Usage("--from and --to mix IPv4 and IPv6".into()));
        }
        [v6, ..] => options.push(("family", if v6 { "ipv6" } else { "ipv4" }.into())),
        [] => {}
    }
    let target = format!("{:?}", a.target).to_uppercase();
    options.push(("target", target.clone().into()));
    let same = all.iter().find(|s| {
        let count = s
            .options
            .keys()
            .filter(|k| !matches!(k.as_str(), "name" | "enabled"))
            .count();
        s.kind == "rule"
            && count == options.len()
            && options
                .iter()
                .all(|(k, v)| s.options.get(*k) == Some(&v.values()))
    });
    if let Some(s) = same {
        return Err(Error::failed(format!(
            "{} does the same already",
            change::label("firewall", s)
        )));
    }
    options.insert(0, ("name", name.clone().into()));
    let mut warnings = vec![];
    if a.target == Target::Accept && from.is_none() && [wan_zone(&all)?, "*"].contains(&&*a.src) {
        let what = match (&a.dest, &to) {
            (_, Some(n)) => network_text(n),
            (Some(zone), None) => format!("every device in the zone {zone}"),
            (None, None) => "the router itself".into(),
        };
        let ports = port.map_or("all ports".into(), |p| format!("port {}", port_text(p)));
        warnings.push(format!(
            "EVERYBODY ON THE INTERNET can then connect to {what} ({ports}). Limit it with --from"
        ));
    }
    let ops = vec![UciOp::add("firewall", "rule", None, options)];
    let title = format!("Add the firewall rule {name:?} ({target})");
    change::run(ctx, a.dry, ChangeSet::new(title, ops), &warnings)
}

#[cfg(test)]
#[path = "firewall_tests.rs"]
mod tests;
