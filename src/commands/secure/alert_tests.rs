use super::collect::{HASHES, SENSORS};
use super::*;
use crate::commands::secure::facts::ACCOUNTS;
use crate::commands::secure::fixtures::{interfaces, router};
use crate::router::ExecOutput;
use crate::testing::FakeRouter;
use std::sync::Mutex;
use tempfile::TempDir;

const T0: i64 = 1_765_000_000;

fn releases() -> Result<Releases> {
    let text = r#"{"stable_version": "25.12.6", "versions_list": ["25.12.6"]}"#;
    Ok(Releases::parse(&serde_json::from_str(text).unwrap()).unwrap())
}

fn info(uptime: i64) -> Value {
    json!({"uptime": uptime, "unixtime": T0, "memory": {"total": 1000, "available": 500},
        "root": {"total": 1000, "free": 500, "avail": 500}})
}

fn healthy() -> FakeRouter {
    router()
        .on("system", "info", info(100_000))
        .prints(&["sh", "-c", SENSORS], "45000\n")
        .prints(
            &["sh", "-c", HASHES],
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  network\n",
        )
}

fn log(lines: &[(u64, &str)]) -> Value {
    let lines: Vec<Value> = lines
        .iter()
        .map(|(id, m)| json!({"id": id, "time": T0 * 1000, "msg": m}))
        .collect();
    json!({ "log": lines })
}

const INTRUDER: &str = "dropbear[1]: Password auth succeeded for 'root' from 198.51.100.7:5";

struct Bench {
    dir: TempDir,
    sent: Mutex<Vec<Value>>,
    online: bool,
    known: Vec<String>,
}

impl Bench {
    fn new() -> Self {
        Bench {
            dir: tempfile::tempdir().unwrap(),
            sent: Mutex::default(),
            online: true,
            known: vec![],
        }
    }
    fn pass(&self, r: &FakeRouter, now: i64, args: Args) -> Result<Outcome> {
        let mut ctx = r.ctx();
        ctx.config.alert.known_clients = self.known.clone();
        let send = |body: &Value| {
            if !self.online {
                return Err(Error::failed("no route"));
            }
            self.sent.lock().unwrap().push(body.clone());
            Ok(())
        };
        let world = World {
            releases: &releases,
            dir: self.dir.path(),
            now,
            send: args.push.then_some(&send),
        };
        let o = pass(&ctx, &args, &world);
        assert!(r.writes().is_empty() && r.applied().is_empty());
        o
    }
    /// `level key` of every alert.
    fn alerts(&self, r: &FakeRouter, now: i64, push: bool) -> Vec<String> {
        let o = self.pass(r, now, args(push)).unwrap();
        keys(&o.data["alerts"])
    }
    fn sent(&self) -> Vec<Value> {
        std::mem::take(&mut self.sent.lock().unwrap())
    }
}

fn args(push: bool) -> Args {
    Args {
        since: None,
        no_update: false,
        push,
    }
}

fn keys(list: &Value) -> Vec<String> {
    let all: Vec<Alert> = serde_json::from_value(list.clone()).unwrap();
    all.iter()
        .map(|a| format!("{:?} {}", a.level, a.key()))
        .collect()
}

#[test]
fn a_healthy_router_is_quiet() {
    let b = Bench::new();
    assert!(b.alerts(&healthy(), T0, false).is_empty());
    assert!(
        b.alerts(
            &healthy().on("system", "info", info(100_600)),
            T0 + 600,
            false
        )
        .is_empty()
    );
}

#[test]
fn conditions() {
    let check = |r: FakeRouter| Bench::new().alerts(&r, T0, false);
    let mut low = info(1);
    low["memory"]["available"] = json!(99);
    low["root"]["avail"] = json!(10);
    assert_eq!(
        check(healthy().on("system", "info", low)),
        ["Warning memory-low", "Warning flash-full"]
    );
    assert_eq!(
        check(healthy().prints(&["sh", "-c", SENSORS], "250000\n-5\n91000\n")),
        ["Warning hot"]
    );
    assert!(check(healthy().prints(&["sh", "-c", SENSORS], "")).is_empty());
    let lan = json!({"interface": [interfaces()[0], interfaces()[1]]});
    let down = check(healthy().on("network.interface", "dump", lan));
    assert_eq!(down[0], "Critical wan-down");
    let open = healthy().prints(&["sh", "-c", ACCOUNTS], "0:empty:root:/bin/ash\n");
    assert_eq!(check(open), ["Critical audit:root-password"]);
    let bad = "dropbear[1]: Bad password attempt for 'root' from 198.51.100.7:5";
    let r = healthy().on("log", "read", log(&[(1, bad); 10]));
    assert_eq!(check(r), ["Warning failed-sign-ins"]);
    let old = router().on(
        "system",
        "board",
        crate::commands::secure::fixtures::board("25.12.1"),
    );
    let r = old
        .on("system", "info", info(9))
        .prints(&["sh", "-c", SENSORS], "");
    let all = check(r.prints(
        &["sh", "-c", HASHES],
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  x\n",
    ));
    assert_eq!(all, ["Info new-release:25.12.6"]);
}

#[test]
fn what_cannot_be_read_is_reported() {
    for (r, part) in [
        (healthy().fails("log", "read", 6), "log"),
        (healthy().fails("system", "info", 6), "memory and uptime"),
        (
            healthy().fails("network.interface", "dump", 4),
            "interfaces",
        ),
        (
            healthy().prints(&["sh", "-c", HASHES], "?"),
            "the settings files",
        ),
        (healthy().on("system", "info", json!({})), "memory"),
    ] {
        let o = Bench::new().pass(&r, T0, args(false)).unwrap();
        assert_eq!(o.exit, 1, "{part}");
        let all = keys(&o.data["alerts"]);
        assert!(
            all.contains(&format!("Warning unreadable:{part}")),
            "{part}: {all:?}"
        );
        assert!(!o.text.contains("All clear"));
    }
}

#[test]
fn skipped_audit_items_are_no_all_clear() {
    use crate::commands::secure::fixtures::RULESET;
    let docker = "table ip nat {\n\tchain DOCKER {\n\t\ttcp dport 22 dnat to 172.17.0.2\n\t}\n}\n";
    let text: &'static str = format!("{RULESET}{docker}").leak();
    let b = Bench::new();
    let o = b
        .pass(&healthy().prints(&["nft"], text), T0, args(false))
        .unwrap();
    assert_eq!(keys(&o.data["alerts"]), ["Warning audit-incomplete"]);
    assert_eq!(o.exit, 1);
    assert!(!o.text.contains("All clear"), "{}", o.text);
    assert!(o.text.contains("wan-ssh"), "{}", o.text);
    // Once everything can be checked again, the condition is over.
    let o = b.pass(&healthy(), T0 + 600, args(false)).unwrap();
    assert!(o.text.contains("All clear"), "{}", o.text);
}

#[test]
fn events_are_changes_since_the_last_run() {
    let mut b = Bench::new();
    b.known = vec!["00-00-5E-00-53-01".into()];
    let near = "192.0.2.5 dev br-lan lladdr 00:00:5e:00:53:01 REACHABLE\n";
    let first = healthy()
        .prints(&["ip"], near)
        .on("log", "read", log(&[(5, "kernel: x")]));
    assert!(b.alerts(&first, T0, false).is_empty());

    let mut i = interfaces();
    i[2]["ipv4-address"][0]["address"] = json!("203.0.113.77");
    let second = healthy()
        .prints(
            &["ip"],
            "192.0.2.5 dev br-lan lladdr 00:00:5e:00:53:01 STALE\n\
            192.0.2.6 dev br-lan lladdr 00:00:5e:00:53:02 STALE\n",
        )
        .on("log", "read", log(&[(5, "kernel: x"), (6, INTRUDER)]))
        .on("system", "info", info(30))
        .on("network.interface", "dump", json!({ "interface": i }))
        .prints(
            &["sh", "-c", HASHES],
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb  network\n\
             bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb  new\n",
        );
    let expected = [
        "Critical unexpected-sign-in:198.51.100.7",
        "Warning restarted",
        "Warning unknown-client:00:00:5e:00:53:02",
        "Warning config-changed:network",
        "Warning config-changed:new",
        "Info wan-address",
    ];
    // Looking without remembering changes nothing.
    let look = Args {
        since: None,
        no_update: true,
        push: false,
    };
    let o = b.pass(&second, T0 + 600, look).unwrap();
    assert_eq!(keys(&o.data["alerts"]), expected);
    assert_eq!(b.alerts(&second, T0 + 600, false), expected);
    // Reported once.
    assert!(b.alerts(&second, T0 + 601, false).is_empty());
}

#[test]
fn a_restart_is_found_with_a_longer_uptime_than_before() {
    let b = Bench::new();
    b.alerts(&healthy().on("system", "info", info(60)), T0, false);
    let again = healthy().on("system", "info", info(3000));
    assert_eq!(b.alerts(&again, T0 + 7200, false), ["Warning restarted"]);
}

#[test]
fn sign_ins_survive_restarts_gaps_and_unreadable_logs() {
    let quiet = healthy().on("log", "read", log(&[(50, "kernel: x")]));
    let found = "Critical unexpected-sign-in:198.51.100.7".to_string();
    // The log started again: smaller numbers are new.
    let b = Bench::new();
    b.alerts(&quiet, T0, false);
    let r = healthy().on("log", "read", log(&[(0, "kernel: boot"), (1, INTRUDER)]));
    assert!(b.alerts(&r, T0 + 60, false).contains(&found));
    // It started again and has grown past the old number.
    let b = Bench::new();
    b.alerts(&quiet, T0, false);
    let r = healthy().on("system", "info", info(60)).on(
        "log",
        "read",
        log(&[(3, INTRUDER), (99, "kernel: x")]),
    );
    assert!(b.alerts(&r, T0 + 600, false).contains(&found));
    // It started again and has grown past the old number; the uptime is not known.
    let b = Bench::new();
    b.alerts(&quiet, T0, false);
    let r = healthy().fails("system", "info", 6).on(
        "log",
        "read",
        log(&[(3, INTRUDER), (99, "kernel: x")]),
    );
    assert!(b.alerts(&r, T0 + 600, false).contains(&found));
    // It could not be read in between.
    let b = Bench::new();
    b.alerts(&quiet, T0, false);
    b.alerts(&healthy().fails("log", "read", 6), T0 + 60, false);
    let r = healthy().on("log", "read", log(&[(50, "kernel: x"), (51, INTRUDER)]));
    assert!(b.alerts(&r, T0 + 120, false).contains(&found));
    // It overflowed.
    let r = healthy().on("log", "read", log(&[(80, "kernel: x")]));
    assert_eq!(b.alerts(&r, T0 + 180, false), ["Info log-gap"]);
}

#[test]
fn the_first_run_does_not_call_an_intruder_all_clear() {
    let b = Bench::new();
    let r = healthy().on("log", "read", log(&[(1, INTRUDER)]));
    let o = b.pass(&r, T0, args(false)).unwrap();
    assert_eq!(keys(&o.data["alerts"]), ["Warning first-run:sign-ins"]);
    assert_eq!((o.exit, o.data["first_run"].as_bool()), (1, Some(true)));
    // With --since the owner asks for the past.
    let since = Args {
        since: Some("1h".into()),
        no_update: false,
        push: false,
    };
    let o = b.pass(&r, T0 + 60, since).unwrap();
    assert_eq!(
        keys(&o.data["alerts"]),
        ["Critical unexpected-sign-in:198.51.100.7"]
    );
}

#[test]
fn since() {
    for (text, expected) in [
        ("30m", T0 - 1800),
        ("12h", T0 - 43200),
        ("7d", T0 - 7 * DAY),
        ("2026-01-31T08:00:00Z", 1_769_846_400),
    ] {
        assert_eq!(parse_since(text, T0).unwrap(), expected, "{text}");
    }
    for bad in ["", "h", "-1h", "1 day", "1w", "五", "yesterday"] {
        assert_eq!(parse_since(bad, T0).unwrap_err().exit_code(), 2, "{bad}");
    }
}

fn broken(error: fn() -> Error) -> FakeRouter {
    FakeRouter::new().handle(move |_| Some(Err(error())))
}

#[test]
fn an_unreachable_router_is_a_finding_and_ends_nothing() {
    let b = Bench::new();
    let open = healthy().prints(&["sh", "-c", ACCOUNTS], "0:empty:root:/bin/ash\n");
    b.alerts(&open, T0, true);
    b.sent();
    let gone = broken(|| Error::Unreachable("secret detail".into()));
    assert_eq!(b.alerts(&gone, T0 + 600, true), ["Critical unreachable"]);
    let sent = b.sent().pop().unwrap();
    assert_eq!(keys(&sent["new"]), ["Critical unreachable"]);
    assert!(keys(&sent["resolved"]).is_empty());
    // One connection problem replaces the other.
    let other = broken(|| Error::SignIn("x".into()));
    b.alerts(&other, T0 + 1200, true);
    assert_eq!(keys(&b.sent()[0]["resolved"]), ["Critical unreachable"]);
    // Back, and the password is set.
    b.alerts(&healthy(), T0 + 1800, true);
    assert_eq!(
        keys(&b.sent()[0]["resolved"]),
        ["Critical audit:root-password", "Critical sign-in-rejected"]
    );
}

#[test]
fn an_item_that_cannot_be_checked_is_not_over() {
    let b = Bench::new();
    let open = healthy().prints(&["sh", "-c", ACCOUNTS], "0:empty:root:/bin/ash\n");
    b.alerts(&open, T0, true);
    b.sent();
    let blind = healthy().handle_exec(|e| {
        (e.argv.get(2).map(String::as_str) == Some(ACCOUNTS)).then(|| {
            Ok(ExecOutput {
                exit: 3,
                ..Default::default()
            })
        })
    });
    b.alerts(&blind, T0 + 600, true);
    assert!(keys(&b.sent()[0]["resolved"]).is_empty());
}

#[test]
fn pushes_news_reminders_and_one_heartbeat_a_day() {
    let b = Bench::new();
    let open = healthy().prints(&["sh", "-c", ACCOUNTS], "0:empty:root:/bin/ash\n");
    b.alerts(&healthy(), T0, true);
    let first = b.sent().pop().unwrap();
    assert_eq!(first["router"], "openwrt");
    b.alerts(&healthy(), T0 + 600, true);
    assert!(b.sent().is_empty());
    b.alerts(&healthy(), T0 + DAY, true);
    assert_eq!(b.sent().len(), 1);

    b.alerts(&open, T0 + DAY + 600, true);
    let new = b.sent().pop().unwrap();
    assert_eq!(keys(&new["new"]), ["Critical audit:root-password"]);
    assert_eq!(
        (new["level"].as_str(), new["heartbeat"].as_bool()),
        (Some("critical"), Some(false))
    );
    b.alerts(&open, T0 + DAY + 1200, true);
    assert!(b.sent().is_empty());
    b.alerts(&open, T0 + 2 * DAY + 600, true);
    let again = b.sent().pop().unwrap();
    assert!(keys(&again["reminders"]).contains(&"Critical audit:root-password".to_string()));
    assert!(keys(&again["new"]).is_empty());
}

#[test]
fn a_failed_push_loses_nothing() {
    let mut b = Bench::new();
    let quiet = healthy().on("log", "read", log(&[(1, "kernel: x")]));
    b.alerts(&quiet, T0, true);
    b.sent();
    b.online = false;
    let open = healthy()
        .prints(&["sh", "-c", ACCOUNTS], "0:empty:root:/bin/ash\n")
        .on("log", "read", log(&[(1, "kernel: x"), (2, INTRUDER)]));
    let o = b.pass(&open, T0 + 600, args(true)).unwrap();
    assert_eq!((o.exit, o.data["push"]["sent"].as_bool()), (1, Some(false)));
    assert!(keys(&o.data["alerts"]).contains(&"Warning push-failed".to_string()));
    // A run by hand in between, and the condition is over before anything was delivered.
    let later = healthy().on("log", "read", log(&[(2, INTRUDER), (3, "kernel: x")]));
    assert!(b.alerts(&later, T0 + 900, false).is_empty());
    b.online = true;
    b.alerts(&later, T0 + 1200, true);
    let sent = b.sent().pop().unwrap();
    assert_eq!(
        keys(&sent["events"]),
        ["Critical unexpected-sign-in:198.51.100.7"]
    );
    assert_eq!(keys(&sent["resolved"]), ["Critical audit:root-password"]);
    b.alerts(&later, T0 + 1800, true);
    assert!(b.sent().is_empty());
}

#[test]
fn a_damaged_state_is_reported() {
    let b = Bench::new();
    b.alerts(&healthy(), T0, false);
    let file = std::fs::read_dir(b.dir.path())
        .unwrap()
        .map(|e| e.unwrap().path());
    let file = file
        .into_iter()
        .find(|p| p.extension().is_some_and(|e| e == "json"))
        .unwrap();
    std::fs::write(&file, "{").unwrap();
    assert_eq!(
        b.alerts(&healthy(), T0 + 600, false),
        ["Warning state-damaged"]
    );
    assert!(b.alerts(&healthy(), T0 + 1200, false).is_empty());
}

#[test]
fn a_wrong_known_client_is_an_error() {
    let mut b = Bench::new();
    b.known = vec!["my phone".into()];
    assert_eq!(
        b.pass(&healthy(), T0, args(false)).unwrap_err().exit_code(),
        2
    );
}
