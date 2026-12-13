//! What the internet can reach.
use super::{Report, Running};
use crate::commands::secure::facts::{Facts, Part};
use crate::commands::secure::finding::{Status, quote};
use crate::commands::secure::rules::{self, Exposure, Opening, Traffic};
use crate::commands::secure::running::Ruleset;
use crate::commands::secure::zones::{Policy, Zones};
use crate::model::uci::Section;

const ITEMS: &[&str] = &[
    "wan-input",
    "wan-forward",
    "wan-lan",
    "wan-ssh",
    "wan-web",
    "wan-dns",
    "wan-port",
    "port-forward",
];

/// Services that must not face the internet: they have no encryption or a long history of holes.
const RISKY: &[(u16, &str)] = &[
    (21, "FTP"),
    (23, "Telnet"),
    (69, "TFTP"),
    (111, "RPC"),
    (135, "Windows RPC"),
    (137, "SMB"),
    (138, "SMB"),
    (139, "SMB"),
    (161, "SNMP"),
    (445, "SMB"),
    (873, "rsync"),
    (1900, "UPnP"),
    (2049, "NFS"),
    (2375, "Docker"),
    (3306, "MySQL"),
    (3389, "Remote Desktop"),
    (5000, "UPnP"),
    (5351, "NAT-PMP"),
    (5432, "PostgreSQL"),
    (5900, "VNC"),
    (6379, "Redis"),
    (9091, "Transmission"),
    (9100, "printer"),
    (27017, "MongoDB"),
];

/// A listening program that the internet must not reach, with the ports it uses here.
pub struct Service {
    pub id: &'static str,
    label: &'static str,
    pub tcp: Vec<u16>,
    pub udp: Vec<u16>,
    /// Why the list of ports may be incomplete.
    unsure: Option<String>,
}

impl Service {
    pub fn hit(&self, t: &Traffic) -> bool {
        self.tcp.iter().any(|p| t.has_tcp(*p)) || self.udp.iter().any(|p| t.has_udp(*p))
    }
}

/// SSH, the web interface with ubus, and DNS.
pub fn services(facts: &Facts) -> Vec<Service> {
    let ports = |standard: &[u16], config: &str, options: &[&str], programs: &[&str]| {
        let mut all = standard.to_vec();
        let sections = facts.config(config).known().into_iter().flatten();
        for s in sections {
            for value in options.iter().flat_map(|o| s.list(o)) {
                let port = value.rsplit(':').next().unwrap_or(value);
                all.extend(port.parse::<u16>());
            }
        }
        let sockets = facts.sockets.known().into_iter().flatten();
        all.extend(
            sockets
                .filter(|s| !s.udp && programs.contains(&s.program.as_str()))
                .map(|s| s.port),
        );
        all.sort_unstable();
        all.dedup();
        let unsure = match facts.config(config) {
            Part::Unreadable(why) => Some(why.clone()),
            _ => None,
        };
        (all, unsure)
    };
    let (ssh, ssh_unsure) = ports(&[22], "dropbear", &["Port"], &["dropbear", "sshd"]);
    let (web, web_unsure) = ports(
        &[80, 443],
        "uhttpd",
        &["listen_http", "listen_https"],
        &["uhttpd", "nginx", "lighttpd", "httpd", "caddy", "haproxy"],
    );
    let service = |id, label, tcp, udp, unsure| Service {
        id,
        label,
        tcp,
        udp,
        unsure,
    };
    vec![
        service("wan-ssh", "SSH", ssh, vec![], ssh_unsure),
        service("wan-web", "the web interface", web, vec![], web_unsure),
        service("wan-dns", "the DNS server", vec![53], vec![53], None),
    ]
}

fn versions(family: Option<u8>) -> &'static str {
    match family {
        Some(4) => " (IPv4)",
        Some(6) => " (IPv6)",
        _ => "",
    }
}

pub fn check(r: &mut Report) {
    let zones = match r.zones {
        Ok(z) => z,
        Err(why) => {
            for id in ITEMS.iter().chain(&["firewall-running", "firewall-custom"]) {
                r.skip(id, why);
            }
            return;
        }
    };
    running(r);
    if zones.wan().is_empty() && zones.uplinks().next().is_none() {
        for id in ITEMS {
            r.skip(
                id,
                "no zone or interface looks like the internet connection",
            );
        }
        return;
    }
    let sections = r
        .facts
        .config("firewall")
        .known()
        .map_or(&[][..], Vec::as_slice);
    let installed = r.facts.service_rules.known().map_or(&[][..], Vec::as_slice);
    let open = policies(r, zones);
    let openings = rules::openings(zones, sections, installed);
    reachable_services(r, &open, &openings);
    other_ports(r, &open, &openings);
    way_to_lan(r, zones, sections, installed);
    forwards(r, &rules::exposures(zones, sections, installed));
}

fn running(r: &mut Report) {
    if *r.facts.config("firewall") == Part::Missing {
        r.skip("firewall-running", "the firewall is not installed");
        r.skip("firewall-custom", "the firewall is not installed");
        return;
    }
    match &r.running {
        Running::Same => r.add(
            "firewall-running",
            "",
            Status::Pass,
            "the running rules match the settings",
            "",
        ),
        Running::Different(why) => {
            let found = format!("the running rules differ from the settings: {why}");
            let todo = "Run `service firewall restart` on the router and look at its messages.";
            r.add("firewall-running", "", Status::Fail, found, todo);
        }
        Running::Unknown(why) => {
            let why = why.clone();
            r.skip("firewall-running", why);
        }
    }
    let ruleset = match &r.facts.ruleset {
        Part::Known(text) => {
            let rules = Ruleset::parse(text);
            let outside = rules.outside().into_iter();
            rules
                .custom()
                .into_iter()
                .chain(outside)
                .collect::<Vec<_>>()
        }
        other => {
            r.skip("firewall-custom", other.reason());
            return;
        }
    };
    let mut custom: Vec<String> = ruleset
        .iter()
        .map(|c| match c.starts_with("table ") {
            true => quote(c),
            false => format!("chain {}", quote(c)),
        })
        .collect();
    for s in r.facts.sections("firewall", "include") {
        let path = s.get("path").unwrap_or_default();
        let nft = s.get("type") == Some("nftables");
        let used =
            s.flag("enabled") != Some(false) && (nft || s.flag("fw4_compatible") != Some(false));
        // firewall4 ignores this old default.
        let old = path == "/etc/firewall.user" && s.flag("fw4_compatible") != Some(true);
        if used && !old && !path.contains("miniupnpd") {
            custom.push(format!("file {}", quote(path)));
        }
    }
    if custom.is_empty() {
        r.pass(
            "firewall-custom",
            &["firewall"],
            "no own rules besides the settings",
        );
    } else {
        let found = format!(
            "own rules that this audit cannot judge: {}",
            custom.join(", ")
        );
        let todo = "Check yourself that they open nothing to the internet.";
        r.add("firewall-custom", "", Status::Skip, found, todo);
    }
}

/// Zones and interfaces where everything from the internet is let in.
fn policies(r: &mut Report, zones: &Zones) -> Vec<(String, Status)> {
    const BEHIND: &str = "Fine for an access point whose upstream router has a firewall; \
        this audit cannot check that one.";
    let mut open = vec![];
    let status = |behind| if behind { Status::Warn } else { Status::Fail };
    for z in zones.wan() {
        let behind = zones.zone_behind_router(z, r.client);
        let name = quote(&z.name);
        if z.input == Policy::Accept {
            let found = format!(
                "zone {name} faces the internet and accepts every connection to the router{}",
                listening(r.facts)
            );
            let todo = if behind {
                BEHIND
            } else {
                "Set `input` of the zone to REJECT."
            };
            r.add("wan-input", &z.name, status(behind), found, todo);
            open.push((format!("zone {name} accepts all input"), status(behind)));
        }
        if z.forward == Policy::Accept {
            let found = format!("zone {name} faces the internet and has `forward` set to ACCEPT");
            let todo = if behind {
                BEHIND
            } else {
                "Set `forward` of the zone to REJECT."
            };
            r.add("wan-forward", &z.name, status(behind), found, todo);
        }
    }
    if zones.default_input == Policy::Accept {
        for (i, families) in zones.unzoned_uplinks() {
            let behind = zones.behind_router(i, r.client);
            let name = quote(&i.name);
            let versions: Vec<String> = families.iter().map(|f| format!("IPv{f}")).collect();
            let found = format!(
                "no zone filters {} on interface {name}, and the default accepts every connection \
                 to the router{}",
                versions.join(" and "),
                listening(r.facts)
            );
            let todo = if behind {
                BEHIND
            } else {
                "Put the interface into the wan zone and set the default `input` to REJECT."
            };
            r.add("wan-input", &i.name, status(behind), found, todo);
            open.push((
                format!("interface {name} has no firewall zone"),
                status(behind),
            ));
        }
    }
    for (id, what) in [
        (
            "wan-input",
            "the internet side rejects new connections to the router",
        ),
        (
            "wan-forward",
            "the internet side does not forward by default",
        ),
    ] {
        if !r.has(id) {
            r.pass(id, &["firewall"], what);
        }
    }
    open
}

fn listening(facts: &Facts) -> String {
    let Some(sockets) = facts.sockets.known() else {
        return String::new();
    };
    let mut names: Vec<String> = sockets
        .iter()
        .filter(|s| !s.loopback())
        .map(|s| {
            let program = if s.program.is_empty() {
                "?"
            } else {
                &s.program
            };
            format!("{} {}", quote(program), s.port)
        })
        .collect();
    names.sort();
    names.dedup();
    format!("; listening: {}", names.join(", "))
}

fn reachable_services(r: &mut Report, open: &[(String, Status)], openings: &[Opening]) {
    for service in services(r.facts) {
        let label = service.label;
        for (why, status) in open {
            let found = format!("{label} is reachable from the internet: {why}");
            r.add(service.id, "", *status, found, "See wan-input.");
        }
        for o in openings.iter().filter(|o| service.hit(&o.traffic)) {
            let (status, whom) = match o.limited {
                true => (Status::Warn, "some addresses on the internet"),
                false => (Status::Fail, "the internet"),
            };
            let found = format!(
                "{label} is reachable from {whom}: rule {} lets in {}{}",
                quote(&o.name),
                o.traffic,
                versions(o.family)
            );
            let todo =
                "Disable the rule; use a VPN such as WireGuard to reach the router from outside.";
            r.add(service.id, &o.name, status, found, todo);
        }
        if r.has(service.id) {
            continue;
        }
        let found = format!("no setting lets the internet reach {label}");
        match &service.unsure {
            Some(why) => r.skip(service.id, format!("its ports cannot be read: {why}")),
            None => r.pass(service.id, &["firewall"], &found),
        }
    }
}

fn risky(t: &Traffic) -> Vec<&'static str> {
    let hits = RISKY.iter().filter(|(p, _)| t.has_tcp(*p) || t.has_udp(*p));
    let mut names: Vec<&str> = hits.map(|(_, n)| *n).collect();
    names.dedup();
    names
}

/// Replies to the router's own requests and control messages that every connection needs.
fn harmless(t: &Traffic) -> bool {
    let control = t
        .other
        .iter()
        .all(|o| matches!(o.as_str(), "icmp" | "igmp"));
    let ports = Traffic {
        other: vec![],
        ..t.clone()
    };
    control && (ports.only(&[], &[68]) || ports.only(&[], &[546]))
}

fn vpn(facts: &Facts, t: &Traffic) -> bool {
    let interfaces = facts.sections("network", "interface");
    let wireguard = interfaces
        .iter()
        .filter(|s| s.get("proto") == Some("wireguard"));
    let mut ports: Vec<u16> = wireguard
        .filter_map(|s| s.get("listen_port")?.parse().ok())
        .collect();
    ports.extend([500, 4500]);
    let tunnel = |o: &String| matches!(o.as_str(), "esp" | "ah" | "50" | "51");
    let plain = Traffic {
        other: vec![],
        ..t.clone()
    };
    t.other.iter().all(tunnel) && plain.only(&[], &ports)
}

fn other_ports(r: &mut Report, open: &[(String, Status)], openings: &[Opening]) {
    for (why, status) in open {
        let found = format!("every port is reachable from the internet: {why}");
        r.add("wan-port", "", *status, found, "See wan-input.");
    }
    let known = services(r.facts);
    for o in openings {
        // Ports of SSH, the web interface and DNS have their own findings.
        let tcp: Vec<u16> = known.iter().flat_map(|s| s.tcp.clone()).collect();
        if harmless(&o.traffic) || o.traffic.only(&tcp, &[53]) {
            continue;
        }
        let name = quote(&o.name);
        let lets = format!("rule {name} lets in {}{}", o.traffic, versions(o.family));
        if vpn(r.facts, &o.traffic) {
            r.add(
                "wan-port",
                &o.name,
                Status::Info,
                format!("{lets}, for a VPN"),
                "",
            );
            continue;
        }
        let risky = risky(&o.traffic);
        let bad = o.traffic.whole() || !risky.is_empty();
        let status = if bad && !o.limited {
            Status::Fail
        } else {
            Status::Warn
        };
        let mut found = lets;
        if !risky.is_empty() && !o.traffic.whole() {
            found += &format!(" ({})", risky.join(", "));
        }
        if let Some(sockets) = r.facts.sockets.known() {
            let mut programs: Vec<String> = sockets
                .iter()
                .filter(|s| !s.loopback())
                .filter(|s| {
                    if s.udp {
                        o.traffic.has_udp(s.port)
                    } else {
                        o.traffic.has_tcp(s.port)
                    }
                })
                .map(|s| quote(&s.program))
                .collect();
            programs.sort();
            programs.dedup();
            found += &match programs.is_empty() {
                true => "; nothing listens there now".to_string(),
                false => format!("; {} listens there", programs.join(", ")),
            };
        }
        let todo =
            "Disable the rule if you do not need it, or list its name in `security.accepted`.";
        r.add("wan-port", &o.name, status, found, todo);
    }
    if !r.has("wan-port") {
        let found = "besides the items above, only ping, DHCP and similar are let in";
        r.pass("wan-port", &["firewall"], found);
    }
}

fn way_to_lan(r: &mut Report, zones: &Zones, sections: &[Section], installed: &[Section]) {
    for dest in rules::ways_in(zones, sections, installed) {
        let found = format!(
            "a `forwarding` lets the internet open connections to zone {}",
            quote(&dest)
        );
        let todo = "Remove the forwarding; forward single ports where you need them.";
        r.add("wan-lan", &dest, Status::Fail, found, todo);
    }
    if zones.default_forward == Policy::Accept {
        let wan = zones.wan();
        let behind = !zones.uplinks().any(|i| !zones.behind_router(i, r.client));
        let status = if behind && !wan.iter().any(|z| !zones.zone_behind_router(z, r.client)) {
            Status::Warn
        } else {
            Status::Fail
        };
        let found = "the default `forward` is ACCEPT: the internet side can open connections to \
            local networks, over IPv6 directly";
        let todo = "Set `forward` in the `defaults` section to REJECT.";
        r.add("wan-lan", "", status, found, todo);
    }
    if !r.has("wan-lan") {
        let found = "the internet side cannot open connections to other zones by itself";
        r.pass("wan-lan", &["firewall"], found);
    }
}

fn forwards(r: &mut Report, exposures: &[Exposure]) {
    for e in exposures {
        // IPsec between hosts and ICMP, as in OpenWrt's default rules.
        let control = |o: &String| matches!(o.as_str(), "icmp" | "esp" | "ah" | "50" | "51");
        let ports = Traffic {
            other: vec![],
            ..e.inner.clone()
        };
        if e.inner.other.iter().all(control) && ports.only(&[], &[500]) {
            continue;
        }
        let risky = risky(&e.inner);
        let status = match (e.inner.whole() || !risky.is_empty(), e.limited) {
            (true, false) => Status::Fail,
            (true, true) | (false, false) => Status::Warn,
            (false, true) => Status::Info,
        };
        let mut found = format!(
            "{} from {} goes to {}{}",
            e.traffic,
            if e.limited {
                "some addresses"
            } else {
                "anywhere on the internet"
            },
            quote(&e.target),
            versions(e.family)
        );
        if !risky.is_empty() && !e.inner.whole() {
            found += &format!(" ({})", risky.join(", "));
        }
        let todo = "Remove it if you do not need it, or list its name in `security.accepted`.";
        r.add("port-forward", &e.name, status, found, todo);
    }
    if !r.has("port-forward") {
        r.pass(
            "port-forward",
            &["firewall"],
            "no port is forwarded to a host",
        );
    }
}

/// Whether the internet can reach the SSH server; `None` when that cannot be told.
pub fn ssh_from_wan(r: &Report) -> Option<bool> {
    let zones = r.zones.as_ref().ok()?;
    if zones.wan().is_empty() && zones.uplinks().next().is_none() {
        return None;
    }
    let sections = r
        .facts
        .config("firewall")
        .known()
        .map_or(&[][..], Vec::as_slice);
    let installed = r.facts.service_rules.known().map_or(&[][..], Vec::as_slice);
    let mut wan = zones.wan().into_iter();
    let policy = wan.any(|z| z.input == Policy::Accept && !zones.zone_behind_router(z, r.client));
    let mut unzoned = zones.unzoned_uplinks().into_iter();
    let default = zones.default_input == Policy::Accept
        && unzoned.any(|(i, _)| !zones.behind_router(i, r.client));
    let services = services(r.facts);
    let ssh = services.iter().find(|s| s.id == "wan-ssh")?;
    let openings = rules::openings(zones, sections, installed);
    if policy || default || openings.iter().any(|o| ssh.hit(&o.traffic)) {
        return Some(true);
    }
    matches!(r.running, Running::Same).then_some(false)
}
