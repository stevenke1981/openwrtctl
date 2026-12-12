use super::Env;
use super::wait::Clock;
use crate::config::Transport;
use crate::context::Ctx;
use crate::error::{Error, Result};
use crate::outcome::{Outcome, table};
use crate::router::{Call, Exec};
use serde::Serialize;
use serde_json::json;
use std::time::Duration;

#[derive(Debug, clap::Args)]
pub struct Args {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, clap::Args)]
pub struct Target {
    pub name: String,
    /// Also when this can cut the connection to the router
    #[arg(long)]
    pub force: bool,
    /// Only show what would be done
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Debug, clap::Subcommand)]
pub enum Command {
    /// All services and whether they run and start at boot
    List,
    Start(Target),
    Stop(Target),
    Restart(Target),
    /// Read the settings again without a restart
    Reload(Target),
    /// Start at boot
    Enable(Target),
    /// Do not start at boot
    Disable(Target),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Service {
    pub name: String,
    /// Starts at boot.
    pub enabled: bool,
    /// `None`: the service does not say.
    pub running: Option<bool>,
}

pub fn run(ctx: &Ctx, args: &Args) -> Result<Outcome> {
    run_with(ctx, args, &Env::real()?)
}

fn run_with(ctx: &Ctx, args: &Args, env: &Env) -> Result<Outcome> {
    let clock = env.clock.as_ref();
    match &args.command {
        Command::List => {
            let (services, _) = list(ctx)?;
            let head = ["SERVICE", "AT BOOT", "RUNNING"];
            let mut rows = vec![head.map(str::to_string).to_vec()];
            let word = |b: bool| if b { "yes" } else { "no" }.to_string();
            rows.extend(services.iter().map(|s| {
                let running = s.running.map_or("-".into(), word);
                vec![s.name.clone(), word(s.enabled), running]
            }));
            Ok(Outcome::new(json!({ "services": services }), table(&rows)))
        }
        Command::Start(t) => act(ctx, clock, t, "start"),
        Command::Stop(t) => act(ctx, clock, t, "stop"),
        Command::Restart(t) => act(ctx, clock, t, "restart"),
        Command::Reload(t) => act(ctx, clock, t, "reload"),
        Command::Enable(t) => act(ctx, clock, t, "enable"),
        Command::Disable(t) => act(ctx, clock, t, "disable"),
    }
}

/// One line per service: name, then 1 or 0 for starting at boot. Scripts that do not know the
/// question `running` would print their usage or worse, so it is not asked.
const LIST: &str = r#"for s in /etc/init.d/*; do [ -x "$s" ] || continue; e=0; "$s" enabled >/dev/null 2>&1 && e=1; echo "${s##*/} $e"; done"#;

/// All services, and whether rpcd can control them.
fn list(ctx: &Ctx) -> Result<(Vec<Service>, bool)> {
    let call = Call::read("rc", "list").timeout(60);
    match ctx.router.call(&call) {
        Ok(v) if v.as_object().is_some_and(|o| !o.is_empty()) => {
            let service = |(name, s): (&String, &serde_json::Value)| Service {
                name: name.clone(),
                enabled: s["enabled"] == true,
                running: s["running"].as_bool(),
            };
            let services = v.as_object().into_iter().flatten().map(service).collect();
            return Ok((services, true));
        }
        Ok(_) | Err(Error::Ubus { .. }) => {}
        Err(e) => return Err(e),
    }
    let exec = Exec::read(["sh", "-c", LIST]).timeout(60);
    let out = ctx.router.exec(&exec)?.ok("listing /etc/init.d")?.text();
    let line = |l: &str| {
        let (name, enabled) = l.rsplit_once(' ')?;
        Some(Service {
            name: name.to_string(),
            enabled: enabled == "1",
            running: None,
        })
    };
    let services: Vec<Service> = out.lines().filter_map(line).collect();
    if services.is_empty() {
        return Err(Error::failed("the router lists no services"));
    }
    Ok((services, false))
}

/// Whether stopping this service can cut the connection, now or after the next start.
fn critical(name: &str, transport: Transport) -> bool {
    // `boot` prepares the system for everything else.
    ["network", "dropbear", "firewall", "boot"].contains(&name)
        || match transport {
            Transport::Ssh => name == "sshd",
            Transport::Http => ["uhttpd", "rpcd", "nginx"].contains(&name),
        }
}

/// Services that do their work and end. They never run, also when everything is fine.
const ONE_SHOT: [&str; 14] = [
    "boot",
    "bootcount",
    "done",
    "firewall",
    "fstab",
    "gpio_switch",
    "led",
    "network",
    "packet_steering",
    "sysctl",
    "sysfixtime",
    "system",
    "umount",
    "urandom_seed",
];

fn act(ctx: &Ctx, clock: &dyn Clock, target: &Target, action: &str) -> Result<Outcome> {
    let name = target.name.as_str();
    let (services, rpcd) = list(ctx)?;
    let before = services
        .into_iter()
        .find(|s| s.name == name)
        .ok_or_else(|| {
            Error::Usage(format!(
                "there is no service {name:?}; see 'openwrtctl service list'"
            ))
        })?;
    let critical = critical(name, ctx.config.router.transport);
    if critical && matches!(action, "stop" | "disable") && !target.force {
        return Err(Error::failed(format!(
            "{action} {name} can lock you out of the router; --force does it anyway"
        )));
    }
    if target.dry_run {
        return Ok(Outcome::new(
            json!({"dry_run": true, "action": action, "before": before}),
            format!("Would {action} {name}.\n"),
        ));
    }
    let warning = if critical && !matches!(action, "start" | "enable") {
        " This can cut the connection to the router."
    } else {
        ""
    };
    ctx.confirm(&format!("Service {name}: {action}?{warning}"))?;

    match send(ctx, name, action, rpcd) {
        // Restarting the network or the server we talk to.
        Err(Error::Unreachable(_)) if critical => {
            clock.sleep(Duration::from_secs(5));
            ctx.router.reconnect()?;
        }
        other => other?,
    }

    let wanted = |s: &Service| match action {
        "enable" => s.enabled,
        "disable" => !s.enabled,
        "stop" => s.running != Some(true),
        "reload" => s.running == before.running,
        _ => s.running != Some(false),
    };
    let mut after = None;
    // procd starts and stops programs in the background.
    for _ in 0..5 {
        after = list(ctx)?.0.into_iter().find(|s| s.name == name);
        if after.as_ref().is_some_and(wanted) {
            break;
        }
        clock.sleep(Duration::from_secs(1));
    }
    let after = after.ok_or_else(|| Error::failed(format!("{name} disappeared from the list")))?;
    let state = match after.running {
        Some(true) => "it is running",
        Some(false) => "it is not running",
        None => "it does not say whether it is running",
    };
    let boot = if after.enabled {
        "starts"
    } else {
        "does not start"
    };
    let mut text = format!("{action} {name}: {state} and {boot} at boot.\n");
    let one_shot = matches!(action, "start" | "restart") && ONE_SHOT.contains(&name);
    let ok = one_shot || wanted(&after);
    if !ok {
        text += &format!(
            "This is not what {action} should lead to. The service may be switched off in its settings or have failed: openwrtctl logs\n"
        );
    }
    let data = json!({"action": action, "before": before, "after": after, "ok": ok});
    Ok(Outcome::new(data, text).with_exit(u8::from(!ok)))
}

/// `name` is one of the listed services.
fn send(ctx: &Ctx, name: &str, action: &str, rpcd: bool) -> Result<()> {
    if rpcd {
        let call = Call::write("rc", "init")
            .arg("name", name)
            .arg("action", action);
        ctx.router.call(&call.timeout(60))?;
    } else {
        let script = format!("/etc/init.d/{name}");
        let exec = Exec::write([script.as_str(), action]).timeout(60);
        ctx.router.exec(&exec)?.ok(&format!("{script} {action}"))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::testenv::env;
    use super::*;
    use crate::download::FakeFetch;
    use crate::testing::{FakeRouter, Sent};

    /// `works`: whether the actions have an effect.
    fn router(works: bool) -> FakeRouter {
        let mut s = json!({
            "dnsmasq": {"start": 19, "enabled": true, "running": true},
            "dropbear": {"enabled": true, "running": true},
            "uhttpd": {"enabled": true, "running": true},
            "firewall": {"enabled": true, "running": false},
        });
        FakeRouter::new().handle(move |c| match c.label().as_str() {
            "rc list" => Some(Ok(s.clone())),
            "rc init" => {
                let name = c.params["name"].as_str().unwrap();
                let (key, value) = match c.params["action"].as_str().unwrap() {
                    "enable" => ("enabled", true),
                    "disable" => ("enabled", false),
                    "stop" => ("running", false),
                    _ => ("running", name != "firewall"),
                };
                if works {
                    s[name][key] = json!(value);
                }
                Some(Ok(json!(null)))
            }
            _ => None,
        })
    }
    fn go(r: &FakeRouter, yes: bool, transport: Transport, command: Command) -> Result<Outcome> {
        let mut ctx = r.ctx();
        ctx.yes = yes;
        ctx.config.router.transport = transport;
        let env = env(&FakeFetch::default(), "x".as_ref());
        run_with(&ctx, &Args { command }, &env)
    }
    fn on(name: &str, force: bool, dry_run: bool) -> Target {
        Target {
            name: name.into(),
            force,
            dry_run,
        }
    }

    #[test]
    fn nothing_is_sent_without_confirmation() {
        let r = router(true);
        let stop = |dry| Command::Stop(on("dnsmasq", false, dry));
        let e = go(&r, false, Transport::Ssh, stop(false)).unwrap_err();
        assert_eq!(e.exit_code(), 3);
        go(&r, true, Transport::Ssh, stop(true)).unwrap();
        assert!(r.writes().is_empty());
        let o = go(&r, true, Transport::Ssh, stop(false)).unwrap();
        assert_eq!(o.exit, 0);
        assert_eq!(r.writes().len(), 1);
    }

    #[test]
    fn what_keeps_us_connected_needs_force() {
        for (name, transport) in [
            ("dropbear", Transport::Ssh),
            ("firewall", Transport::Ssh),
            ("dropbear", Transport::Http),
            ("uhttpd", Transport::Http),
        ] {
            let r = router(true);
            for force in [false, true] {
                for c in [
                    Command::Stop(on(name, force, false)),
                    Command::Disable(on(name, force, false)),
                ] {
                    assert_eq!(go(&r, true, transport, c).is_ok(), force, "{name}");
                }
                assert_eq!(r.writes().len(), if force { 2 } else { 0 });
            }
        }
        let uhttpd = Command::Stop(on("uhttpd", false, false));
        go(&router(true), true, Transport::Ssh, uhttpd).unwrap();
    }

    #[test]
    fn unknown_names_are_never_run() {
        let r = router(true);
        for name in ["nothing", "../../bin/x", "", "dnsmasq; reboot"] {
            let c = Command::Start(on(name, true, false));
            assert_eq!(go(&r, true, Transport::Ssh, c).unwrap_err().exit_code(), 2);
        }
        assert!(r.writes().is_empty());
    }

    #[test]
    fn the_result_is_read_back() {
        let exit = |works, command| {
            go(&router(works), true, Transport::Ssh, command)
                .unwrap()
                .exit
        };
        assert_eq!(exit(false, Command::Stop(on("dnsmasq", false, false))), 1);
        assert_eq!(
            exit(false, Command::Disable(on("dnsmasq", false, false))),
            1
        );
        // The firewall loads its rules and ends.
        assert_eq!(
            exit(true, Command::Restart(on("firewall", false, false))),
            0
        );
    }

    #[test]
    fn works_without_rpcd() {
        let r = FakeRouter::new()
            .prints(&["sh", "-c"], "dnsmasq 1\ncron 0\n")
            .prints(&["/etc/init.d/cron"], "");
        let o = go(&r, false, Transport::Ssh, Command::List).unwrap();
        let cron = json!({"name": "cron", "enabled": false, "running": null});
        assert_eq!(o.data["services"][1], cron);
        let start = Command::Start(on("cron", false, false));
        let o = go(&r, true, Transport::Ssh, start).unwrap();
        assert!(o.text.contains("does not say"), "{}", o.text);
        let writes = r.writes();
        assert!(matches!(&writes[..], [Sent::Exec(e)] if e.argv == ["/etc/init.d/cron", "start"]));
    }
}
