//! `clients`: devices on the network and how we know they are there.
use super::util::{clients_env, duration};
use crate::context::Ctx;
use crate::error::Result;
use crate::model::clients::{self, Client, Evidence};
use crate::model::network::{Firewall, load_interfaces};
use crate::model::wireless;
use crate::outcome::{Outcome, safe, table};
use serde_json::json;

#[derive(Debug, clap::Args)]
pub struct Args {
    /// Only devices that are online now (Wi-Fi associated or recently answering)
    #[arg(long)]
    pub online: bool,
}

fn seen(c: &Client) -> &'static str {
    match c.evidence {
        Evidence::Wifi => "online (wifi)",
        Evidence::Reachable => "online (answered)",
        Evidence::Stale => "idle? (stale neighbour)",
        Evidence::LeaseOnly => "unknown (lease only)",
    }
}

fn row(c: &Client) -> Vec<String> {
    let signal = match (c.signal, c.rx_rate, c.tx_rate) {
        (None, None, None) => String::new(),
        (s, rx, tx) => {
            let mbit = |r: Option<u64>| r.map_or("?".to_string(), |r| (r / 1000).to_string());
            format!(
                "{} dBm {}/{} Mbit/s",
                s.map_or("?".to_string(), |s| s.to_string()),
                mbit(rx),
                mbit(tx)
            )
        }
    };
    let lease = if !c.has_lease {
        "-".to_string()
    } else if c.lease_infinite {
        "infinite".to_string()
    } else {
        c.lease_remaining.map_or("?".to_string(), duration)
    };
    let mut notes = vec![];
    if c.fixed_lease {
        notes.push("fixed");
    }
    if c.randomised_mac {
        notes.push("random MAC");
    }
    vec![
        c.name.clone(),
        c.mac.clone(),
        c.ipv4.join(","),
        c.ipv6.join(","),
        c.interface.clone(),
        signal,
        lease,
        seen(c).to_string(),
        notes.join(", "),
    ]
}

pub fn run(ctx: &Ctx, args: &Args) -> Result<Outcome> {
    let r = &*ctx.router;
    let ifaces = load_interfaces(r).unwrap_or_default();
    let zones = Firewall::load(r).map(|f| f.zones).unwrap_or_default();
    let radios = wireless::load(r).unwrap_or_default();
    let mut found = clients::collect(r, &clients_env(&ifaces, &zones, &radios));
    let known = found.clients.len();
    if args.online {
        found.clients.retain(|c| c.online);
    }
    found.clients.sort_by(|a, b| {
        (!a.online, a.name.to_lowercase(), &a.ipv4, &a.mac).cmp(&(
            !b.online,
            b.name.to_lowercase(),
            &b.ipv4,
            &b.mac,
        ))
    });

    let mut t = String::new();
    if !found.clients.is_empty() {
        let mut rows = vec![
            [
                "NAME", "MAC", "IPV4", "IPV6", "NETWORK", "WIFI", "LEASE", "SEEN", "NOTES",
            ]
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        ];
        rows.extend(found.clients.iter().map(row));
        t += &table(&rows);
    }
    t += &format!(
        "{} of {known} known device(s) shown. Online means associated to this router's Wi-Fi or in the neighbour table as recently answering; \
a lease alone proves nothing and an idle wired device can look idle.\n",
        found.clients.len()
    );
    let unread: Vec<String> = found
        .sources
        .iter()
        .filter(|s| s.status == "unreadable")
        .map(|s| format!("{} ({})", s.name, safe(&s.detail)))
        .collect();
    for s in &found.sources {
        if s.status == "missing" {
            t += &format!("Not available on this router: {}.\n", s.name);
        }
    }
    if !unread.is_empty() {
        t += &format!(
            "Could not read: {}. The list may be incomplete.\n",
            unread.join("; ")
        );
    }
    let ok = |name: &str| {
        found
            .sources
            .iter()
            .any(|s| s.name == name && s.status == "ok")
    };
    let incomplete = !unread.is_empty() || !(ok("dhcp leases") || ok("neighbour table"));
    let data = json!({ "clients": found.clients, "known": known, "sources": found.sources });
    Ok(Outcome::new(data, t).with_exit(u8::from(incomplete)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::FakeRouter;

    fn router() -> FakeRouter {
        FakeRouter::new()
            .on("luci-rpc", "getDHCPLeases", json!({"dhcp_leases": [
                {"macaddr": "aa:bb:cc:dd:ee:01", "ipaddr": "192.0.2.10", "hostname": "tv\u{1b}[2J", "expires": 3000}]}))
            .prints(&["ip", "neigh"], "192.0.2.10 dev br-lan lladdr aa:bb:cc:dd:ee:01 STALE\n192.0.2.20 dev br-lan lladdr 0a:00:00:00:00:02 REACHABLE\n")
    }

    #[test]
    fn online_filter_and_method_are_stated() {
        let o = run(&router().ctx(), &Args { online: true }).unwrap();
        assert_eq!(o.data["clients"].as_array().unwrap().len(), 1);
        assert_eq!(o.data["known"], 2);
        assert!(o.text.contains("random MAC"), "{}", o.text);
        assert!(
            o.text.contains("a lease alone proves nothing"),
            "{}",
            o.text
        );
        let all = run(&router().ctx(), &Args { online: false }).unwrap();
        assert!(all.text.contains("idle? (stale neighbour)"));
        assert!(!all.text.contains('\u{1b}'));
        assert_eq!(
            all.data["clients"][1]["name"], "tv\u{1b}[2J",
            "JSON keeps the raw value"
        );
    }

    #[test]
    fn nothing_readable_is_a_failure_not_an_empty_network() {
        let o = run(&FakeRouter::new().ctx(), &Args { online: false }).unwrap();
        assert_eq!(o.exit, 1);
        assert!(o.text.contains("Could not read"), "{}", o.text);
    }
}
