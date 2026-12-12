use super::change::{self, DryRun};
use super::{timezone, valid};
use crate::apply::{ChangeSet, UciOp, UciValue};
use crate::context::Ctx;
use crate::error::{Error, Result};
use crate::model::uci;
use crate::outcome::{Outcome, safe, table};
use serde_json::json;

#[derive(Debug, clap::Args)]
pub struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, clap::Subcommand)]
enum Command {
    /// Show host name, time zone and time servers
    Show,
    /// Change host name, time zone or time servers
    Set(Set),
}

#[derive(Debug, clap::Args)]
#[command(group(clap::ArgGroup::new("what").required(true).multiple(true)))]
struct Set {
    /// New host name of the router
    #[arg(long, group = "what")]
    hostname: Option<String>,
    /// Time zone by name, e.g. Europe/Berlin
    #[arg(long, value_name = "ZONE", group = "what")]
    timezone: Option<String>,
    /// Time server; repeat it for several. They replace the current ones
    #[arg(long, value_name = "SERVER", group = "what")]
    ntp: Vec<String>,
    #[command(flatten)]
    dry: DryRun,
}

pub fn run(ctx: &Ctx, args: &Args) -> Result<Outcome> {
    match &args.command {
        Command::Show => show(ctx),
        Command::Set(s) => set(ctx, s),
    }
}

fn show(ctx: &Ctx) -> Result<Outcome> {
    let sections = uci::load(&ctx.router, "system")?;
    let system = sections.iter().find(|s| s.kind == "system");
    let get = |o: &str| {
        system
            .and_then(|s| s.get(o))
            .unwrap_or_default()
            .to_string()
    };
    let ntp = sections.iter().find(|s| s.kind == "timeserver");
    let servers = ntp.map(|s| s.list("server")).unwrap_or_default();
    let client = ntp.is_some_and(|s| s.flag("enabled") != Some(false)) && !servers.is_empty();
    let data = json!({
        "hostname": get("hostname"),
        "timezone": {"name": get("zonename"), "rule": get("timezone")},
        "ntp": {"enabled": client, "servers": servers},
    });
    let row = |a: &str, b: String| vec![a.to_string(), b];
    let zone = match (get("zonename").as_str(), get("timezone").as_str()) {
        ("", "") => "UTC (not set)".to_string(),
        ("", rule) => rule.to_string(),
        (name, rule) => format!("{name} ({rule})"),
    };
    let time = match client {
        true => servers.join(", "),
        false => "none; the clock of the router can be wrong".into(),
    };
    let rows = [
        row("Host name", get("hostname")),
        row("Time zone", zone),
        row("Time servers", time),
    ];
    Ok(Outcome::new(data, table(&rows)))
}

fn set(ctx: &Ctx, args: &Set) -> Result<Outcome> {
    let sections = uci::load(&ctx.router, "system")?;
    let mut ops = vec![];
    let mut warnings = vec![];
    if args.hostname.is_some() || args.timezone.is_some() {
        let system = sections
            .iter()
            .find(|s| s.kind == "system")
            .ok_or_else(|| Error::failed("the configuration `system` has no section `system`"))?;
        if let Some(name) = &args.hostname {
            let name = valid::host_name(name, false)?;
            ops.push(UciOp::set("system", &system.name, "hostname", name));
        }
        if let Some(zone) = &args.timezone {
            let zone = timezone::find(zone)?;
            ops.push(UciOp::set("system", &system.name, "zonename", zone.name));
            ops.push(UciOp::set("system", &system.name, "timezone", zone.rule));
            warnings.push("running services use the old time zone until they restart".to_string());
        }
    }
    if !args.ntp.is_empty() {
        for s in &args.ntp {
            if s.parse::<std::net::IpAddr>().is_err() {
                valid::host_name(s, true)?;
            }
        }
        let servers = UciValue::List(args.ntp.clone());
        match sections.iter().find(|s| s.kind == "timeserver") {
            Some(s) => {
                ops.push(UciOp::set("system", &s.name, "server", servers));
                if s.flag("enabled") == Some(false) {
                    ops.push(UciOp::set("system", &s.name, "enabled", "1"));
                }
            }
            None => {
                let options = vec![("enabled", "1".into()), ("server", servers)];
                ops.push(UciOp::add("system", "timeserver", Some("ntp"), options));
            }
        }
    }
    let title = match &args.hostname {
        Some(n) => format!("Change system settings ({})", safe(n)),
        None => "Change system settings".into(),
    };
    change::run(ctx, args.dry, ChangeSet::new(title, ops), &warnings)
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
        FakeRouter::new().uci(
            "system",
            &[
                (
                    "cfg01e48a",
                    "system",
                    json!({"hostname": "OpenWrt", "timezone": "UTC"}),
                ),
                (
                    "ntp",
                    "timeserver",
                    json!({"enabled": "0", "server": ["0.example.org"]}),
                ),
            ],
        )
    }

    fn go(r: &FakeRouter, line: &[&str]) -> Result<Outcome> {
        let mut ctx = r.ctx();
        ctx.yes = true;
        let cli = Cli::try_parse_from([&["system"], line].concat());
        run(&ctx, &cli.map_err(|e| Error::Usage(e.to_string()))?.args)
    }

    #[test]
    fn name_and_rule_of_the_zone_are_set_together() {
        let r = router();
        go(
            &r,
            &["set", "--timezone", "europe/berlin", "--hostname", "gw"],
        )
        .unwrap();
        assert_eq!(
            r.applied()[0].ops,
            [
                UciOp::set("system", "cfg01e48a", "hostname", "gw"),
                UciOp::set("system", "cfg01e48a", "zonename", "Europe/Berlin"),
                UciOp::set(
                    "system",
                    "cfg01e48a",
                    "timezone",
                    "CET-1CEST,M3.5.0,M10.5.0/3"
                ),
            ]
        );
    }

    #[test]
    fn time_servers_replace_the_old_ones_and_are_switched_on() {
        let r = router();
        go(
            &r,
            &["set", "--ntp", "192.0.2.1", "--ntp", "ntp.example.net"],
        )
        .unwrap();
        let servers = vec!["192.0.2.1".to_string(), "ntp.example.net".into()];
        assert_eq!(
            r.applied()[0].ops,
            [
                UciOp::set("system", "ntp", "server", servers),
                UciOp::set("system", "ntp", "enabled", "1"),
            ]
        );
        assert!(
            go(&r, &["show"])
                .unwrap()
                .text
                .contains("clock of the router can be wrong")
        );
    }

    #[test]
    fn bad_values_change_nothing() {
        let r = router();
        for bad in [
            &["set"][..],
            &["set", "--hostname", "a b"],
            &["set", "--timezone", "Nowhere"],
            &["set", "--ntp", "a;reboot"],
        ] {
            assert_eq!(go(&r, bad).unwrap_err().exit_code(), 2, "{bad:?}");
        }
        assert!(r.applied().is_empty());
    }
}
