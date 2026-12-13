use super::config;
use crate::config::Transport;
use crate::context::Ctx;
use crate::error::{Error, Result};
use crate::model::release::Board;
use crate::outcome::{Outcome, safe, table};
use crate::router::http::{address, url};
use crate::router::ssh_target::{Destination, ssh_program};
use crate::router::{Call, Exec, Router, process, tls};
use serde::Serialize;
use serde_json::json;
use std::time::Duration;

/// Exit status 1 when a check failed. Warnings do not change it.
#[derive(Debug, clap::Args)]
pub struct Args {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
enum Status {
    Pass,
    Warn,
    Fail,
    Skip,
}

#[derive(Debug, Serialize)]
struct Check {
    name: &'static str,
    status: Status,
    detail: String,
    /// What to do about it.
    #[serde(skip_serializing_if = "Option::is_none")]
    next: Option<String>,
}

#[derive(Default)]
struct Report(Vec<Check>);

impl Report {
    fn add(&mut self, name: &'static str, status: Status, detail: impl Into<String>, next: &str) {
        self.0.push(Check {
            name,
            status,
            detail: detail.into(),
            next: (!next.is_empty()).then(|| next.to_string()),
        });
    }
    fn pass(&mut self, name: &'static str, detail: impl Into<String>) {
        self.add(name, Status::Pass, detail, "");
    }
    fn fail(&mut self, name: &'static str, e: &Error, next: &str) {
        self.add(name, Status::Fail, e.to_string(), next);
    }
    fn skip(&mut self, names: &[&'static str], why: &str) {
        for name in names {
            self.add(name, Status::Skip, why, "");
        }
    }
}

const AFTER_SIGN_IN: &[&str] = &[
    "openwrt", "settings", "changes", "programs", "objects", "clock",
];
/// Objects that some commands need, and the package they come with.
const OBJECTS: &[(&str, &str, &str)] = &[
    ("rc", "rpcd", "services"),
    ("log", "logd", "the system log"),
    ("iwinfo", "rpcd-mod-iwinfo", "Wi-Fi signal of clients"),
    ("luci-rpc", "rpcd-mod-luci", "names of clients"),
];
const MAX_CLOCK_DIFFERENCE: u64 = 120;

pub fn run(ctx: &Ctx, _args: &Args) -> Result<Outcome> {
    let mut report = Report::default();
    if local(ctx, &mut report)? {
        remote(
            ctx.router.as_ref(),
            ctx.config.router.transport,
            &mut report,
        );
    } else {
        report.skip(&["identity", "sign_in"], "the router cannot be reached");
        report.skip(AFTER_SIGN_IN, "not signed in");
    }
    Ok(outcome(&report))
}

fn outcome(report: &Report) -> Outcome {
    let mut rows = vec![];
    for c in &report.0 {
        let status = match c.status {
            Status::Pass => "pass",
            Status::Warn => "WARN",
            Status::Fail => "FAIL",
            Status::Skip => "skip",
        };
        rows.push(vec![status.into(), c.name.into(), c.detail.clone()]);
        if let Some(next) = &c.next {
            rows.push(vec![String::new(), String::new(), format!("-> {next}")]);
        }
    }
    let failed = report.0.iter().any(|c| c.status == Status::Fail);
    Outcome::new(json!({"ok": !failed, "checks": report.0}), table(&rows)).with_exit(failed.into())
}

/// What can be checked without signing in. `false`: there is no point in going on.
fn local(ctx: &Ctx, report: &mut Report) -> Result<bool> {
    let c = &ctx.config;
    let file = config::file(c)?;
    let connect_timeout = Duration::from_secs(c.router.connect_timeout_secs.max(1));
    if c.router.host.is_empty() && (c.router.transport == Transport::Ssh || c.http.url.is_empty()) {
        report.add(
            "configuration",
            Status::Fail,
            format!("no router in {}", file.display()),
            "openwrtctl setup HOST",
        );
        report.skip(&["ssh_program", "address"], "no router is configured");
        return Ok(false);
    }
    let (host, port) = match c.router.transport {
        Transport::Http => match url(c) {
            Ok(u) => {
                report.pass("configuration", file.display().to_string());
                report.skip(&["ssh_program"], "not used with http");
                address(&u)
            }
            Err(e) => {
                report.fail("configuration", &e, "openwrtctl setup HOST --http");
                report.skip(
                    &["ssh_program", "address"],
                    "the configuration is not valid",
                );
                return Ok(false);
            }
        },
        Transport::Ssh => {
            let d = Destination::new(c, ssh_program());
            if let Err(e) = d.check() {
                report.fail("configuration", &e, "openwrtctl setup HOST");
                report.skip(
                    &["ssh_program", "address"],
                    "the configuration is not valid",
                );
                return Ok(false);
            }
            report.pass("configuration", file.display().to_string());
            let mut version = process::quiet(&d.program);
            version.arg("-V");
            match process::run(&mut version, vec![], Duration::from_secs(10), None) {
                Ok(out) => {
                    let text = String::from_utf8_lossy(&out.stderr).trim().to_string();
                    report.pass("ssh_program", format!("{}: {text}", d.program.display()));
                }
                Err(e) => {
                    report.fail(
                        "ssh_program",
                        &d.cannot_start(&e),
                        "install the OpenSSH client",
                    );
                    report.skip(&["address"], "needs the ssh program");
                    return Ok(false);
                }
            }
            match d.resolve() {
                Ok(r) if r.proxied => {
                    report.skip(&["address"], "reached through another host");
                    return Ok(true);
                }
                Ok(r) => (r.host_name, r.port),
                Err(e) => {
                    report.fail("address", &e, "correct your SSH configuration");
                    return Ok(false);
                }
            }
        }
    };
    match tls::connect(&host, port, connect_timeout) {
        Ok(_) => {
            report.pass("address", format!("{host} port {port} answers"));
            Ok(true)
        }
        Err(e) => {
            let next = "check the address, the cable or Wi-Fi, and that the service is enabled";
            report.fail("address", &e, next);
            Ok(false)
        }
    }
}

/// The only sign-in is the first call; when it fails, nothing else is sent.
fn remote(router: &dyn Router, transport: Transport, report: &mut Report) {
    let board = Board::load(router);
    let signed_in = |report: &mut Report| {
        report.pass("identity", "the known host key or certificate");
        report.pass("sign_in", "accepted");
    };
    match &board {
        Ok(b) => {
            signed_in(report);
            version(b, report);
        }
        Err(e @ Error::Ubus { .. }) => {
            signed_in(report);
            report.fail("openwrt", e, "allow `system board` for this user");
        }
        Err(e) => {
            match e {
                Error::IdentityChanged { .. } => {
                    report.fail("identity", e, "openwrtctl trust --reset, if you know why");
                    report.skip(&["sign_in"], "the identity is in doubt");
                }
                Error::NeedInput { missing, .. }
                    if missing == &["host_key"] || missing == &["certificate"] =>
                {
                    report.fail("identity", e, "openwrtctl trust");
                    report.skip(&["sign_in"], "the identity is not known yet");
                }
                Error::SignIn(_) | Error::NeedInput { .. } => {
                    report.pass("identity", "the known host key or certificate");
                    report.fail("sign_in", e, "correct the key or password, then try again");
                }
                _ => {
                    report.skip(&["identity"], "the connection did not work");
                    report.fail("sign_in", e, "");
                }
            }
            report.skip(AFTER_SIGN_IN, "not signed in");
            return;
        }
    }
    settings(router, report);
    changes(transport, report);
    programs(router, report);
    objects(router, report);
    clock(router, report);
}

fn version(b: &Board, report: &mut Report) {
    let name = format!("{} {} on {}", b.distribution, b.version, b.model);
    let supported = b
        .stable()
        .map(|v| matches!(v.branch().as_str(), "24.10" | "25.12"));
    match supported {
        Some(true) if b.distribution == "OpenWrt" => report.pass("openwrt", name),
        _ => report.add(
            "openwrt",
            Status::Warn,
            format!("{name} is not a tested release (24.10, 25.12)"),
            "check the result of every change",
        ),
    }
}

fn settings(router: &dyn Router, report: &mut Report) {
    match router.call(&Call::read("uci", "get").arg("config", "system")) {
        Ok(_) => report.pass("settings", "can be read"),
        Err(e) if e.is_missing() => report.fail("settings", &e, "install the package rpcd"),
        Err(e) => report.fail(
            "settings",
            &e,
            "allow `uci` for this user in the rpcd rules",
        ),
    }
}

/// Changes go through a program that gets the new settings on its input, which the HTTP API
/// cannot give it.
fn changes(transport: Transport, report: &mut Report) {
    match transport {
        Transport::Ssh => report.pass("changes", "possible, with automatic rollback"),
        Transport::Http => report.add(
            "changes",
            Status::Warn,
            "settings cannot be changed over HTTP, only read",
            "to change settings, use SSH: openwrtctl setup HOST",
        ),
    }
}

fn programs(router: &dyn Router, report: &mut Report) {
    match router.exec(&Exec::read(["true"])) {
        Ok(out) if out.exit == 0 => report.pass("programs", "can be run, without input"),
        Ok(out) => report.add(
            "programs",
            Status::Warn,
            format!("`true` ended with status {}", out.exit),
            "",
        ),
        Err(e) => report.add(
            "programs",
            Status::Warn,
            e.to_string(),
            "commands that run programs on the router need the ssh transport",
        ),
    }
}

fn objects(router: &dyn Router, report: &mut Report) {
    let found = match router.objects("*") {
        Ok(f) => f,
        Err(e) => {
            report.add("objects", Status::Warn, e.to_string(), "");
            return;
        }
    };
    let missing: Vec<_> = OBJECTS
        .iter()
        .filter(|(name, ..)| !found.contains_key(*name))
        .collect();
    if missing.is_empty() {
        report.pass("objects", "everything the commands use is there");
        return;
    }
    let what: Vec<String> = missing
        .iter()
        .map(|(name, _, use_)| format!("{name} ({use_})"))
        .collect();
    let packages: Vec<&str> = missing.iter().map(|(_, package, _)| *package).collect();
    report.add(
        "objects",
        Status::Warn,
        format!("not there: {}", what.join(", ")),
        &format!("if you need it, install {}", packages.join(" ")),
    );
}

fn clock(router: &dyn Router, report: &mut Report) {
    let here = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let there: Option<u64> = router
        .exec(&Exec::read(["date", "+%s"]))
        .ok()
        .and_then(|out| out.text().trim().parse().ok());
    let Some(there) = there else {
        report.skip(&["clock"], "the router's clock cannot be read");
        return;
    };
    let difference = here.abs_diff(there);
    let detail = format!("{difference} seconds away from this computer's clock");
    if difference <= MAX_CLOCK_DIFFERENCE {
        report.pass("clock", detail);
    } else {
        let next = "check the time servers with `openwrtctl system`; a wrong clock breaks HTTPS \
                    and package downloads";
        report.add("clock", Status::Warn, safe(&detail), next);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::FakeRouter;

    fn board(version: &str) -> FakeRouter {
        let release = json!({"distribution": "OpenWrt", "version": version});
        FakeRouter::new()
            .on("system", "board", json!({"model": "M", "release": release}))
            .uci("system", &[])
    }

    fn check(router: &FakeRouter) -> Vec<(&'static str, Status)> {
        let mut report = Report::default();
        remote(router, Transport::Ssh, &mut report);
        report.0.iter().map(|c| (c.name, c.status)).collect()
    }

    #[test]
    fn a_failed_sign_in_is_the_only_one() {
        let router =
            FakeRouter::new().handle(|_| Some(Err(Error::SignIn("wrong password".into()))));
        let checks = check(&router);
        assert_eq!(checks[1], ("sign_in", Status::Fail));
        assert!(checks[2..].iter().all(|c| c.1 == Status::Skip));
        assert_eq!(checks.len(), 2 + AFTER_SIGN_IN.len());
        assert_eq!(router.sent().len(), 1);
    }

    #[test]
    fn a_changed_identity_is_not_a_failed_sign_in() {
        let router = FakeRouter::new().handle(|_| {
            Some(Err(Error::IdentityChanged {
                host: "x".into(),
                detail: "y".into(),
            }))
        });
        let checks = check(&router);
        assert_eq!(checks[0], ("identity", Status::Fail));
        assert_eq!(checks[1], ("sign_in", Status::Skip));
    }

    #[test]
    fn a_router_without_programs_gets_warnings_only() {
        let checks = check(&board("25.12.1"));
        let status = |name| checks.iter().find(|c| c.0 == name).unwrap().1;
        assert_eq!(status("openwrt"), Status::Pass);
        assert_eq!(status("settings"), Status::Pass);
        assert_eq!(status("programs"), Status::Warn);
        assert_eq!(status("objects"), Status::Warn);
        assert_eq!(status("clock"), Status::Skip);
        assert_eq!(check(&board("23.05.5"))[2], ("openwrt", Status::Warn));
    }

    #[test]
    fn over_http_changes_are_not_offered() {
        let mut report = Report::default();
        remote(&board("24.10.2"), Transport::Http, &mut report);
        let changes = report.0.iter().find(|c| c.name == "changes").unwrap();
        assert_eq!(changes.status, Status::Warn);
        assert!(changes.next.as_ref().unwrap().contains("SSH"));
        let text = outcome(&report).text;
        assert!(!text.contains("possible"), "{text}");
    }

    #[test]
    fn an_unknown_certificate_is_an_identity_problem() {
        let router = FakeRouter::new()
            .handle(|_| Some(Err(Error::need("not trusted yet", &["certificate"]))));
        let checks = check(&router);
        assert_eq!(checks[0], ("identity", Status::Fail));
        assert_eq!(checks[1], ("sign_in", Status::Skip));
    }

    #[test]
    fn doctor_changes_nothing() {
        let router = board("24.10.2");
        check(&router);
        assert_eq!(router.writes(), []);
    }

    #[test]
    fn without_a_router_nothing_is_sent() {
        let router = FakeRouter::new();
        let out = run(&router.ctx(), &Args {}).unwrap();
        assert_eq!(out.exit, 1);
        assert_eq!(out.data["checks"][0]["next"], "openwrtctl setup HOST");
        assert_eq!(router.sent(), []);
    }
}
