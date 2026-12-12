//! The overview of the firewall.
use crate::context::Ctx;
use crate::error::Result;
use crate::model::uci::{self, Section};
use crate::outcome::{Outcome, table};
use serde_json::json;

pub fn show(ctx: &Ctx) -> Result<Outcome> {
    let all = uci::load(&ctx.router, "firewall")?;
    let cell = |s: &Section, o: &str, default: &str| match s.list(o) {
        v if v.is_empty() => default.to_string(),
        v => v.join(" "),
    };
    let head = |names: &[&str]| vec![names.iter().map(|n| n.to_string()).collect::<Vec<_>>()];
    let state = |s: &Section| match s.flag("enabled") {
        Some(false) => "off".to_string(),
        _ => "on".to_string(),
    };
    let mut z = head(&[
        "ZONE",
        "NETWORKS",
        "TO ROUTER",
        "BETWEEN",
        "OUT",
        "MAY REACH",
    ]);
    let mut f = head(&["PORT FORWARD", "STATE", "PROTO", "PORT", "FROM", "TO"]);
    let mut r = head(&["RULE", "STATE", "TARGET", "PROTO", "PORT", "FROM", "TO"]);
    let defaults = all.iter().find(|s| s.kind == "defaults");
    for s in &all {
        let name = s.get("name").unwrap_or(&s.name).to_string();
        let policy = |o: &str| {
            let d = defaults.and_then(|d| d.get(o)).unwrap_or("REJECT");
            s.get(o).unwrap_or(d).to_string()
        };
        match s.kind.as_str() {
            "zone" => {
                let reach: Vec<&str> = all
                    .iter()
                    .filter(|t| t.kind == "forwarding" && t.get("src") == Some(&name))
                    .filter(|t| t.flag("enabled") != Some(false))
                    .filter_map(|t| t.get("dest"))
                    .collect();
                z.push(vec![
                    name.clone(),
                    cell(s, "network", "-"),
                    policy("input"),
                    policy("forward"),
                    policy("output"),
                    reach.join(" "),
                ]);
            }
            "redirect" => {
                let port = s
                    .get("dest_port")
                    .map(|p| format!(":{p}"))
                    .unwrap_or_default();
                f.push(vec![
                    name,
                    state(s),
                    cell(s, "proto", "tcp udp"),
                    cell(s, "src_dport", "all"),
                    format!("{} {}", cell(s, "src", "?"), cell(s, "src_ip", "everybody")),
                    cell(s, "dest_ip", "router") + &port,
                ]);
            }
            "rule" => r.push(vec![
                name,
                state(s),
                cell(s, "target", "DROP"),
                cell(s, "proto", "tcp udp"),
                cell(s, "dest_port", "all"),
                format!("{} {}", cell(s, "src", "router"), cell(s, "src_ip", "")),
                format!("{} {}", cell(s, "dest", "router"), cell(s, "dest_ip", "")),
            ]),
            _ => {}
        }
    }
    let of = |kind: &str| -> Vec<&Section> { all.iter().filter(|s| s.kind == kind).collect() };
    let data = json!({
        "defaults": defaults,
        "zones": of("zone"),
        "forwardings": of("forwarding"),
        "redirects": of("redirect"),
        "rules": of("rule"),
    });
    let forwards = match f.len() {
        1 => "No port forwards.\n".into(),
        _ => table(&f),
    };
    let text = format!("{}\n{forwards}\n{}", table(&z), table(&r));
    Ok(Outcome::new(data, text))
}
