//! Whether guests are kept away from the local network.
use super::Report;
use crate::commands::secure::facts::Part;
use crate::commands::secure::finding::{Status, quote};
use crate::commands::secure::rules;
use crate::commands::secure::zones::{Interface, Policy};
use std::collections::BTreeSet;

const ID: &str = "guest-network";

fn guest(name: &str) -> bool {
    name.to_lowercase().contains("guest")
}

pub fn check(r: &mut Report) {
    let zones = match r.zones {
        Ok(z) => z,
        Err(why) => return r.skip(ID, why),
    };
    if let Part::Unreadable(why) = r.facts.config("wireless") {
        return r.skip(ID, why);
    }
    // Networks by their own name or by the name of the Wi-Fi network that leads there.
    let mut networks: BTreeSet<String> = BTreeSet::new();
    let interfaces = zones.interfaces.iter().map(|i| &i.name);
    networks.extend(interfaces.filter(|n| guest(n)).cloned());
    for w in r.facts.sections("wireless", "wifi-iface") {
        if w.flag("disabled") == Some(true) {
            continue;
        }
        if guest(w.get("ssid").unwrap_or_default()) || guest(&w.name) {
            networks.extend(w.list("network").iter().map(|n| n.to_string()));
        }
    }
    for z in zones.zones.iter().filter(|z| guest(&z.name)) {
        networks.extend(zones.local_networks(z));
    }
    if networks.is_empty() {
        let found = "no network has \"guest\" in its name, so none was checked";
        return r.add(ID, "", Status::Info, found, "");
    }
    let sections = r
        .facts
        .config("firewall")
        .known()
        .map_or(&[][..], Vec::as_slice);
    let installed = r.facts.service_rules.known().map_or(&[][..], Vec::as_slice);
    let todo = "Give guests their own network and zone that may only forward to the wan zone.";
    for name in &networks {
        let shown = quote(name);
        let Some(i) = zones.interfaces.iter().find(|i| i.name == *name) else {
            let found = format!("network {shown} does not exist, so its zone is not known");
            r.add(ID, name, Status::Skip, found, "");
            continue;
        };
        for why in paths(zones, i, &networks, sections, installed) {
            let found = format!("guests in network {shown} can reach {why}");
            r.add(ID, name, Status::Fail, found, todo);
        }
        let own = zones.of(i);
        let open = match own[..] {
            [] => zones.default_input == Policy::Accept,
            _ => own.iter().any(|z| z.input == Policy::Accept),
        };
        if open {
            let found = format!(
                "guests in network {shown} can reach every service on the router, sign-in included"
            );
            let todo = "Set `input` of their zone to REJECT and allow only DHCP and DNS.";
            r.add(ID, name, Status::Warn, found, todo);
        }
    }
    if !r.has(ID) {
        let found = "guests can reach neither other local networks nor the router's services";
        r.pass(ID, &["firewall", "wireless"], found);
    }
}

fn paths(
    zones: &crate::commands::secure::zones::Zones,
    i: &Interface,
    guests: &BTreeSet<String>,
    sections: &[crate::model::uci::Section],
    installed: &[crate::model::uci::Section],
) -> Vec<String> {
    let mut found = vec![];
    if !guest(&i.name) {
        found.push(format!(
            "network {}, which is not only for guests",
            quote(&i.name)
        ));
    }
    if zones.default_forward == Policy::Accept {
        found.push("every network, because the default `forward` is ACCEPT".into());
    }
    for z in zones.of(i) {
        let others = zones.local_networks(z);
        let others = others.iter().filter(|n| !guests.contains(*n));
        found.extend(others.map(|n| format!("network {}: same firewall zone", quote(n))));
        for dest in rules::reachable_from(&z.name, sections, installed) {
            if dest == "*" {
                found.push("every zone".into());
            } else if dest != z.name && !zones.is_wan(&dest) && !guest(&dest) {
                found.push(format!("zone {}", quote(&dest)));
            }
        }
    }
    found
}
