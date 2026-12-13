use super::Env;
use super::wait::{Clock, lost};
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

/// One line per service: name, then 1 or 0 for starting at boot. No script is run: one that is
/// not written for rc.common can take any argument for `start`. A service starts at boot when
/// /etc/rc.d has its link `S` + priority + name, which is also what `enabled` looks at.
const LIST: &str = r#"for s in /etc/init.d/*; do
	[ -f "$s" ] && [ -x "$s" ] || continue
	n=${s##*/}
	e=0
	for l in /etc/rc.d/S[0-9][0-9]"$n" /etc/rc.d/S[0-9][0-9][0-9]"$n"; do
		[ -L "$l" ] || [ -e "$l" ] && e=1
	done
	echo "$n $e"
done"#;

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

/// Why stopping this service can cut connections to the router or through it, now or after the
/// next start.
fn critical(name: &str, transport: Transport) -> Option<&'static str> {
    let why = match name {
        "network" => "it brings up every interface",
        "dropbear" if transport == Transport::Local => {
            "it is the SSH server, which probably carries the session that runs openwrtctl"
        }
        "dropbear" => "it is the SSH server",
        "firewall" => "it sets up the rules and the address translation for the internet",
        // `boot` prepares the system for everything else.
        "boot" => "it prepares the system at the start",
        "wpad" | "hostapd" => "it runs the Wi-Fi networks",
        "dnsmasq" => "it gives the devices their addresses (DHCP) and names (DNS)",
        "odhcpd" => "it gives the devices their IPv6 addresses and routes",
        "sshd" if transport == Transport::Ssh => "it is the SSH server of this connection",
        "sshd" if transport == Transport::Local => {
            "it can be the SSH server of the session that runs openwrtctl"
        }
        "uhttpd" | "rpcd" | "nginx" if transport == Transport::Http => "it carries this connection",
        _ => return None,
    };
    Some(why)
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
    if let Some(why) = critical
        && matches!(action, "stop" | "disable")
        && !target.force
    {
        return Err(Error::failed(format!(
            "{action} {name} can cut connections to the router or through it, now or after the next start: {why}. --force does it anyway"
        )));
    }
    if target.dry_run {
        return Ok(Outcome::new(
            json!({"dry_run": true, "action": action, "before": before}),
            format!("Would {action} {name}.\n"),
        ));
    }
    let local = ctx.config.router.transport == Transport::Local;
    let warning = match (
        critical.is_some() && !matches!(action, "start" | "enable"),
        local,
    ) {
        (false, _) => "",
        (true, false) => " This can cut the connection to the router.",
        // openwrtctl is a child of that session: it ends with it, and the action may stop halfway.
        (true, true) => {
            " This can end your own session on the router, and openwrtctl with it; use screen or \
             tmux, or another way in, to see the result."
        }
    };
    ctx.confirm(&format!("Service {name}: {action}?{warning}"))?;

    match send(ctx, name, action, rpcd) {
        Ok(result) => result?,
        // Restarting the network or the server we talk to breaks the connection or lets it
        // run into its time limit. Whether it worked is read below.
        Err(e) if critical.is_some() && lost(&e) => back(ctx, clock)?,
        Err(e) => return Err(e),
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

/// `name` is one of the listed services. The outer error is the connection's, the inner one the
/// router's answer.
fn send(ctx: &Ctx, name: &str, action: &str, rpcd: bool) -> Result<Result<()>> {
    if rpcd {
        let call = Call::write("rc", "init")
            .arg("name", name)
            .arg("action", action);
        return match ctx.router.call(&call.timeout(60)) {
            Ok(_) => Ok(Ok(())),
            Err(e) if lost(&e) => Err(e),
            Err(e) => Ok(Err(e)),
        };
    }
    let script = format!("/etc/init.d/{name}");
    let exec = Exec::write([script.as_str(), action]).timeout(60);
    let out = ctx.router.exec(&exec)?;
    Ok(out.ok(&format!("{script} {action}")).map(|_| ()))
}

/// Waits until a new connection works again.
fn back(ctx: &Ctx, clock: &dyn Clock) -> Result<()> {
    let mut last = None;
    for _ in 0..12 {
        clock.sleep(Duration::from_secs(5));
        match ctx.router.reconnect() {
            Ok(()) => return Ok(()),
            Err(e @ (Error::IdentityChanged { .. } | Error::SignIn(_))) => return Err(e),
            Err(e) => last = Some(e),
        }
    }
    Err(Error::Unreachable(format!(
        "the router did not answer again within a minute: {}",
        last.map(|e| e.to_string()).unwrap_or_default()
    )))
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
            "cron": {"start": 50, "enabled": true, "running": true},
            "dnsmasq": {"start": 19, "enabled": true, "running": true},
            "odhcpd": {"enabled": true, "running": true},
            "wpad": {"enabled": true, "running": true},
            "network": {"enabled": true, "running": false},
            "dropbear": {"enabled": true, "running": true},
            "uhttpd": {"enabled": true, "running": true},
            "firewall": {"enabled": true, "running": false},
        });
        FakeRouter::new().handle(move |c| match c.label().as_str() {
            "rc list" => Some(Ok(s.clone())),
            "rc init" => {
                let name = c.params["name"].as_str().unwrap();
                if name == "network" && c.params["action"] == "restart" {
                    // The connection hangs while the interfaces go down and come back.
                    return Some(Err(Error::failed("ubus did not finish within 60 seconds")));
                }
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
        let stop = |dry| Command::Stop(on("cron", false, dry));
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
    fn on_the_router_stopping_the_ssh_server_needs_force_and_says_why() {
        let r = router(true);
        let e = go(
            &r,
            true,
            Transport::Local,
            Command::Stop(on("dropbear", false, false)),
        );
        let e = e.unwrap_err().to_string();
        assert!(
            e.contains("session that runs openwrtctl") && e.contains("--force"),
            "{e}"
        );
        assert!(r.writes().is_empty());
        // Restarting is allowed, but the question says what can happen.
        let e = go(
            &r,
            false,
            Transport::Local,
            Command::Restart(on("dropbear", false, false)),
        );
        let e = e.unwrap_err().to_string();
        assert!(e.contains("end your own session"), "{e}");
        go(
            &r,
            true,
            Transport::Local,
            Command::Stop(on("uhttpd", false, false)),
        )
        .unwrap();
    }

    #[test]
    fn what_devices_need_to_connect_needs_force_too() {
        for name in ["wpad", "dnsmasq", "odhcpd", "network"] {
            let r = router(true);
            for c in [
                Command::Stop(on(name, false, false)),
                Command::Disable(on(name, false, true)),
            ] {
                let e = go(&r, true, Transport::Ssh, c).unwrap_err().to_string();
                assert!(e.contains("--force") && e.contains(name), "{e}");
            }
            assert!(r.writes().is_empty(), "{name}");
            let c = Command::Stop(on(name, true, false));
            go(&r, true, Transport::Ssh, c).unwrap();
        }
    }

    #[test]
    fn a_network_restart_that_cuts_the_connection_is_checked_not_failed() {
        let r = router(true);
        let o = go(
            &r,
            true,
            Transport::Ssh,
            Command::Restart(on("network", false, false)),
        );
        let o = o.unwrap();
        assert_eq!(o.exit, 0, "{}", o.text);
        // Another service that times out has really failed.
        let r = router(true).handle(|c| {
            (c.label() == "rc init").then(|| Err(Error::failed("ubus did not finish in time")))
        });
        let restart = Command::Restart(on("cron", false, false));
        assert!(go(&r, true, Transport::Ssh, restart).is_err());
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
        assert_eq!(exit(false, Command::Stop(on("cron", false, false))), 1);
        assert_eq!(exit(false, Command::Disable(on("cron", false, false))), 1);
        // The firewall loads its rules and ends.
        assert_eq!(
            exit(true, Command::Restart(on("firewall", false, false))),
            0
        );
    }

    #[test]
    fn the_list_without_rpcd_runs_no_script() {
        use super::super::testenv::{executable, shell, unix};
        let Some(sh) = shell() else { return };
        let d = tempfile::tempdir().unwrap();
        let root = unix(d.path());
        for folder in ["etc/init.d", "etc/rc.d"] {
            std::fs::create_dir_all(d.path().join(folder)).unwrap();
        }
        for name in ["cron", "dnsmasq", "odd", "x"] {
            let script = d.path().join("etc/init.d").join(name);
            executable(&script, "echo ran > \"$ROOT/ran\"\n");
        }
        for link in ["S50cron", "S19dnsmasq", "K10odd", "S10xodd", "S100x"] {
            std::fs::write(d.path().join("etc/rc.d").join(link), "").unwrap();
        }
        let list = LIST.replace("/etc/", &format!("{root}/etc/"));
        let out = std::process::Command::new(sh)
            .args(["-c", &list])
            .env("ROOT", &root)
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert_eq!(text, "cron 1\ndnsmasq 1\nodd 0\nx 1\n", "{out:?}");
        assert!(!d.path().join("ran").exists(), "a script was run");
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
