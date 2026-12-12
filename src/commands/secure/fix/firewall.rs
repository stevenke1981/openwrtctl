//! Firewall changes: close the internet side, nothing else.
use super::Plan;
use crate::commands::secure::checks;

use crate::commands::secure::finding::{accepted, quote};
use crate::commands::secure::rules;
use crate::commands::secure::zones::{Path, Policy, Zones};
use crate::outcome::safe;
use std::net::IpAddr;

pub fn plan(p: &mut Plan, zones: &Zones, client: Option<IpAddr>) {
    let Some(sections) = p.facts.config("firewall").known() else {
        return;
    };
    let mut closes = false;
    for z in zones.wan() {
        for (item, option, policy) in [
            ("wan-input", "input", z.input),
            ("wan-forward", "forward", z.forward),
        ] {
            if policy != Policy::Accept {
                continue;
            }
            let section = z.section.as_ref();
            let Some(s) = section.and_then(|n| sections.iter().find(|s| s.name == *n)) else {
                p.refuse(
                    item,
                    &z.name,
                    "a service installs this zone; change that service",
                );
                continue;
            };
            let local = zones.local_networks(z);
            if !local.is_empty() {
                let names: Vec<String> = local.iter().map(|n| quote(n)).collect();
                let why = format!(
                    "the zone also has local networks ({}); move them to their own zone first",
                    names.join(", ")
                );
                p.refuse(item, &z.name, why);
                continue;
            }
            closes |= option == "input" && p.wanted(item, &z.name);
            p.set(item, &z.name, "firewall", s, option, Some("REJECT"));
        }
    }
    if zones.default_input == Policy::Accept {
        for (i, _) in zones.unzoned_uplinks() {
            let why = "the interface is in no zone; put it into the wan zone yourself";
            p.refuse("wan-input", &i.name, why);
        }
    }
    let installed = p.facts.service_rules.known().map_or(&[][..], Vec::as_slice);
    if zones.default_forward == Policy::Accept {
        let defaults = zones.defaults_section.as_ref();
        let defaults = defaults.and_then(|n| sections.iter().find(|s| s.name == *n));
        let keeps_internet = match zones.path(client) {
            Path::Local { zone, .. } => rules::reachable_from(&zone, sections, installed)
                .iter()
                .any(|d| d == "*" || zones.is_wan(d)),
            // Refused for that reason anyway.
            Path::Risky(_) => true,
        };
        match defaults {
            Some(s) if keeps_internet => {
                p.set("wan-lan", "", "firewall", s, "forward", Some("REJECT"));
            }
            _ => {
                let why = "your network would lose its internet connection: add a `forwarding` to \
                    the wan zone first";
                p.refuse("wan-lan", "", why);
            }
        }
    }
    let services = checks::services(p.facts);
    let tcp: Vec<u16> = services.iter().flat_map(|s| s.tcp.clone()).collect();
    for o in rules::openings(zones, sections, installed) {
        let mut hits: Vec<&'static str> = services
            .iter()
            .filter(|s| s.hit(&o.traffic))
            .map(|s| s.id)
            .collect();
        let security = &p.ctx.config.security;
        if hits.is_empty() || hits.iter().any(|id| accepted(security, id, &o.name)) {
            continue;
        }
        hits.retain(|id| p.items.has(id));
        let Some(item) = hits.first().copied() else {
            continue;
        };
        let section = o.place.as_ref();
        let section = section.and_then(|at| {
            let mut same = sections.iter().filter(|s| s.kind == at.kind);
            same.nth(at.index)
        });
        let why = match section {
            None => "a service installs this rule; change that service",
            Some(_) if o.any_zone => {
                "the rule is for every zone, so your own access may need it; limit it to one zone"
            }
            Some(_) if o.limited => "it is only open for some addresses; decide yourself",
            Some(_) if !o.traffic.whole() && !o.traffic.only(&tcp, &[53]) => {
                "the rule opens other ports too; remove the ports of SSH, web and DNS from it"
            }
            Some(s) => {
                closes |= o.traffic.whole();
                p.set(item, &o.name, "firewall", s, "enabled", Some("0"));
                continue;
            }
        };
        p.refuse(item, &o.name, why);
    }
    if closes {
        for s in p.facts.sections("network", "interface") {
            if let (Some("wireguard"), Some(port)) = (s.get("proto"), s.get("listen_port")) {
                p.notes.push(format!(
                    "WireGuard {} listens on UDP {}: if devices connect to it from outside, it \
                     needs a rule of its own",
                    quote(&s.name),
                    safe(port)
                ));
            }
        }
    }
}
