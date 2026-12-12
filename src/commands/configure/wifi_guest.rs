//! A guest network: its own bridge, addresses and firewall zone.
use super::change::{self, DryRun};
use super::wifi::{Encryption, ROLLBACK, own_connection};
use super::{firewall, lan, radio};
use crate::apply::{ChangeSet, UciOp};
use crate::config::is_public;
use crate::context::Ctx;
use crate::error::{Error, Result};
use crate::model::uci::{self, Section};
use crate::outcome::Outcome;
use ipnet::{IpNet, Ipv4Net};

#[derive(Debug, clap::Args)]
pub struct Guest {
    /// Name of the guest network
    #[arg(long)]
    ssid: String,
    /// Read the key from stdin; otherwise it is asked for
    #[arg(long)]
    key_stdin: bool,
    #[arg(long, value_enum, default_value = "sae-mixed")]
    encryption: Encryption,
    /// Radio to use, e.g. `radio0`; repeat it for several. Default: all that are switched on
    #[arg(long)]
    radio: Vec<String>,
    /// Network of the guests. Default: a free one in 192.168.0.0/16
    #[arg(long, value_name = "CIDR")]
    subnet: Option<String>,
    #[command(flatten)]
    dry: DryRun,
}

const NAME: &str = "guest";
const BRIDGE: &str = "br-guest";

pub fn run(ctx: &Ctx, a: &Guest) -> Result<Outcome> {
    create(ctx, a, || {
        change::read_secret(ctx, "Wi-Fi key", a.key_stdin)
    })
}

fn create(ctx: &Ctx, a: &Guest, key: impl FnOnce() -> Result<String>) -> Result<Outcome> {
    radio::check_ssid(&a.ssid)?;
    let load = |c: &str| uci::load(&ctx.router, c);
    let (wireless, network, dhcp, zones) = (
        load("wireless")?,
        load("network")?,
        load("dhcp")?,
        load("firewall")?,
    );
    unused(&wireless, &network, &dhcp, &zones)?;
    let wan = firewall::wan_zone(&zones)?.to_string();
    let radios = radios(&wireless, &a.radio)?;
    radios.iter().try_for_each(|r| a.encryption.fits(r))?;
    let live = lan::live(ctx)?;
    let net = subnet(a.subnet.as_deref(), &network, &live)?;
    let key = key()?;
    radio::check_key(&key)?;

    let words = |w: &[&str]| w.iter().map(|w| w.to_string()).collect::<Vec<_>>();
    let mut ops = vec![
        UciOp::add(
            "network",
            "device",
            Some("guest_dev"),
            vec![
                ("type", "bridge".into()),
                ("name", BRIDGE.into()),
                ("bridge_empty", "1".into()),
            ],
        ),
        UciOp::add(
            "network",
            "interface",
            Some(NAME),
            vec![
                ("proto", "static".into()),
                ("device", BRIDGE.into()),
                ("ipaddr", net.addr().to_string().into()),
                ("netmask", net.netmask().to_string().into()),
            ],
        ),
        UciOp::add(
            "dhcp",
            "dhcp",
            Some(NAME),
            vec![
                ("interface", NAME.into()),
                ("start", "10".into()),
                ("limit", "200".into()),
                ("leasetime", "2h".into()),
            ],
        ),
        // REJECT for input and forwarding is what keeps guests away from the router and the LAN.
        UciOp::add(
            "firewall",
            "zone",
            Some(NAME),
            vec![
                ("name", NAME.into()),
                ("network", words(&[NAME]).into()),
                ("input", "REJECT".into()),
                ("output", "ACCEPT".into()),
                ("forward", "REJECT".into()),
            ],
        ),
        UciOp::add(
            "firewall",
            "forwarding",
            Some("guest_wan"),
            vec![("src", NAME.into()), ("dest", wan.clone().into())],
        ),
        UciOp::add(
            "firewall",
            "rule",
            Some("guest_dns"),
            vec![
                ("name", "Allow-DNS-Guest".into()),
                ("src", NAME.into()),
                ("proto", words(&["tcp", "udp"]).into()),
                ("dest_port", "53".into()),
                ("target", "ACCEPT".into()),
            ],
        ),
        UciOp::add(
            "firewall",
            "rule",
            Some("guest_dhcp"),
            vec![
                ("name", "Allow-DHCP-Guest".into()),
                ("src", NAME.into()),
                ("proto", "udp".into()),
                ("dest_port", "67".into()),
                ("family", "ipv4".into()),
                ("target", "ACCEPT".into()),
            ],
        ),
    ];
    for r in &radios {
        ops.push(UciOp::add(
            "wireless",
            "wifi-iface",
            Some(&format!("guest_{}", r.name)),
            vec![
                ("device", r.name.clone().into()),
                ("mode", "ap".into()),
                ("network", NAME.into()),
                ("ssid", a.ssid.clone().into()),
                ("encryption", a.encryption.name().into()),
                ("key", key.clone().into()),
                ("isolate", "1".into()),
            ],
        ));
    }

    let mut warnings = vec![];
    // Behind another router the "internet" starts with that router's own network.
    let upstream = live.iter().filter(|i| i.up && !i.gateways.is_empty());
    for n in upstream
        .flat_map(|i| &i.addresses)
        .filter(|n| n.addr().is_ipv4())
    {
        if !is_public(n.addr()) {
            warnings.push(format!(
                "the internet side of this router is the private network {}; guests can reach the devices in it",
                n.trunc()
            ));
        }
    }
    warnings.extend(own_connection(ctx, |r| {
        radios.iter().any(|x| x.name == r.radio)
    }));
    let mut change = ChangeSet::new(format!("Create the guest network {}", a.ssid), ops);
    change.rollback_secs = ROLLBACK;
    change::run(ctx, a.dry, change, &warnings)
}

fn unused(
    wireless: &[Section],
    network: &[Section],
    dhcp: &[Section],
    zones: &[Section],
) -> Result<()> {
    let clash = |config: &str, all: &[Section]| {
        let found = all.iter().find(|s| {
            s.name == NAME
                || s.name.starts_with("guest_")
                || s.get("name").is_some_and(|n| n == NAME || n == BRIDGE)
                || (config == "wireless" && s.list("network").contains(&NAME))
        });
        found.map(|s| change::label(config, s))
    };
    let found = clash("network", network)
        .or_else(|| clash("wireless", wireless))
        .or_else(|| clash("dhcp", dhcp))
        .or_else(|| clash("firewall", zones));
    match found {
        Some(s) => Err(Error::failed(format!(
            "there is a guest network already ({s}); change it with `wifi set`"
        ))),
        None => Ok(()),
    }
}

fn radios<'a>(wireless: &'a [Section], wanted: &[String]) -> Result<Vec<&'a Section>> {
    let all: Vec<&Section> = wireless
        .iter()
        .filter(|s| s.kind == "wifi-device")
        .collect();
    let names: Vec<&str> = all.iter().map(|r| r.name.as_str()).collect();
    if let Some(w) = wanted.iter().find(|w| !names.contains(&w.as_str())) {
        return Err(Error::failed(format!(
            "there is no radio {w:?}; there are {}",
            names.join(", ")
        )));
    }
    // 6 GHz needs another encryption, so it has to be asked for.
    let usable = |r: &&Section| match wanted.is_empty() {
        true => r.flag("disabled") != Some(true) && r.get("band") != Some("6g"),
        false => wanted.contains(&r.name),
    };
    let found: Vec<&Section> = all.into_iter().filter(usable).collect();
    if found.is_empty() {
        return Err(Error::failed("no radio is switched on; see `wifi show`"));
    }
    if let Some(off) = found.iter().find(|r| r.flag("disabled") == Some(true)) {
        return Err(Error::failed(format!(
            "the radio {} is switched off",
            off.name
        )));
    }
    Ok(found)
}

fn subnet(wanted: Option<&str>, network: &[Section], live: &[lan::Interface]) -> Result<Ipv4Net> {
    let mut used: Vec<Ipv4Net> = network.iter().flat_map(lan::configured).collect();
    used.extend(
        live.iter()
            .flat_map(|i| &i.addresses)
            .filter_map(|n| match n {
                IpNet::V4(n) => Some(*n),
                IpNet::V6(_) => None,
            }),
    );
    let clash = |n: &Ipv4Net| {
        used.iter()
            .find(|u| u.contains(&n.network()) || n.contains(&u.network()))
            .copied()
    };
    let Some(text) = wanted else {
        return (3..=254)
            .filter_map(|i| Ipv4Net::new([192, 168, i, 1].into(), 24).ok())
            .find(|n| clash(n).is_none())
            .ok_or_else(|| Error::failed("no free network was found; choose one with --subnet"));
    };
    let net: Ipv4Net = text
        .parse()
        .map_err(|_| Error::Usage(format!("{text:?} is not a network such as 192.0.2.0/24")))?;
    if !(16..=24).contains(&net.prefix_len()) || is_public(net.addr().into()) {
        return Err(Error::Usage(format!(
            "{net} does not fit: a private network from /16 to /24 is needed"
        )));
    }
    if let Some(u) = clash(&net) {
        return Err(Error::failed(format!(
            "{net} overlaps with {u}, which is in use"
        )));
    }
    let first = u32::from(net.network()) + 1;
    Ipv4Net::new(first.into(), net.prefix_len()).map_err(|e| Error::failed(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::configure::wifi::tests::router;
    use serde_json::json;

    #[test]
    fn guests_reach_only_the_internet_and_dns_and_dhcp() {
        let r = router()
            .uci(
                "network",
                &[("lan", "interface", json!({"ipaddr": "192.168.3.1/24"}))],
            )
            .uci("dhcp", &[("lan", "dhcp", json!({"interface": "lan"}))])
            .uci(
                "firewall",
                &[
                    ("cfg1", "zone", json!({"name": "lan", "network": "lan"})),
                    ("cfg2", "zone", json!({"name": "wan", "network": "wan"})),
                ],
            );
        let mut ctx = r.ctx();
        ctx.yes = true;
        let args = Guest {
            ssid: "visitors".into(),
            key_stdin: false,
            encryption: Encryption::SaeMixed,
            radio: vec![],
            subnet: None,
            dry: DryRun { dry_run: false },
        };
        let o = create(&ctx, &args, || Ok("guest-secret".into())).unwrap();
        assert!(!format!("{}{}", o.text, o.data).contains("guest-secret"));
        assert!(o.text.contains("THIS COMPUTER IS CONNECTED"), "{}", o.text);
        let ops = &r.applied()[0].ops;
        let before = crate::apply::plan::load(&r, ops).unwrap();
        let after = crate::apply::plan::plan(&before, ops).unwrap().after;
        let new = |config: &str, kind: &str| -> Vec<Section> {
            let all = after[config].iter().filter(|s| s.kind == kind);
            all.filter(|s| s.name.starts_with("guest"))
                .cloned()
                .collect()
        };
        let zone = &new("firewall", "zone")[0];
        assert_eq!(
            (zone.get("input"), zone.get("forward")),
            (Some("REJECT"), Some("REJECT"))
        );
        let paths = new("firewall", "forwarding");
        assert!(paths.len() == 1 && paths[0].get("dest") == Some("wan"));
        let rules = new("firewall", "rule");
        let ports: Vec<_> = rules
            .iter()
            .map(|r| (r.get("dest_port"), r.get("src")))
            .collect();
        assert_eq!(
            ports,
            [(Some("53"), Some("guest")), (Some("67"), Some("guest"))]
        );
        let networks = new("wireless", "wifi-iface");
        assert_eq!(networks.len(), 2);
        for n in &networks {
            assert_eq!(
                (n.get("network"), n.get("isolate")),
                (Some("guest"), Some("1"))
            );
        }
        assert_eq!(
            new("network", "interface")[0].get("ipaddr"),
            Some("192.168.4.1")
        );
        assert!(create(&ctx, &args, || Ok("short".into())).is_err());
    }

    #[test]
    fn a_free_network_is_chosen() {
        let net = |ip: &str| Section {
            options: [("ipaddr".to_string(), vec![ip.to_string()])].into(),
            ..Default::default()
        };
        let used = [net("192.168.3.1/24"), net("192.168.4.1/23")];
        assert_eq!(
            subnet(None, &used, &[]).unwrap().to_string(),
            "192.168.6.1/24"
        );
        let ours = subnet(Some("10.9.0.0/20"), &used, &[]).unwrap();
        assert_eq!(ours.to_string(), "10.9.0.1/20");
        for bad in [
            "192.168.4.0/24",
            "192.168.0.0/16",
            "203.0.113.0/24",
            "10.0.0.0/30",
            "x",
        ] {
            assert!(subnet(Some(bad), &used, &[]).is_err(), "{bad}");
        }
    }

    #[test]
    fn an_existing_guest_network_and_bad_radios_are_refused() {
        let ctx = router().ctx();
        let all = uci::load(&ctx.router, "wireless").unwrap();
        assert!(unused(&all, &[], &[], &[]).is_ok());
        let v = json!({"values": {"x": {".name": "guest", ".type": "interface"}}});
        assert!(unused(&all, &uci::parse(&v), &[], &[]).is_err());
        let names = |w: &[&str]| {
            let w: Vec<String> = w.iter().map(|w| w.to_string()).collect();
            radios(&all, &w).map(|r| r.iter().map(|r| r.name.clone()).collect::<Vec<_>>())
        };
        assert_eq!(names(&[]).unwrap(), ["radio0", "radio1"]);
        assert!(names(&["radio2"]).is_err() && names(&["radio9"]).is_err());
    }
}
