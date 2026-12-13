use super::*;
use crate::apply::UciOp;
use crate::router::{Call, Effect, SessionInfo};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};

/// A router that behaves like the agent, with a clock that jumps.
#[derive(Default)]
struct Sim(Arc<Mutex<State>>);

#[derive(Default)]
struct State {
    now: u64,
    began: Option<u64>,
    secs: u64,
    confirmed: Option<u64>,
    cancelled: bool,
    restarted: bool,
    asked: Vec<String>,
    /// Which answers a new connection gets between activation and rollback.
    with_new: Trouble,
    /// What begin answers.
    begin: Option<Result<ExecOutput>>,
    /// The router stores something else than was asked for.
    garbles: bool,
    /// The answer to the confirmation is lost, which the router got or did not get.
    confirm_lost: Option<bool>,
    connections: usize,
    ready_connection: Option<usize>,
    confirmed_by: Option<usize>,
    never_again: bool,
    rejected: usize,
    /// Seconds `begin` takes, e.g. to restore an abandoned change first.
    begin_takes: u64,
    /// The watchdog is gone, so only a cancellation restores.
    no_watchdog: bool,
    /// The address this connection comes from; the router's own one is 192.0.2.1.
    client: Option<std::net::IpAddr>,
}

#[derive(Default, Clone, Copy, PartialEq)]
enum Trouble {
    #[default]
    None,
    Unreachable,
    SignIn,
    Restart,
    Hangs,
}

impl State {
    fn phase(&self) -> &'static str {
        let Some(began) = self.began else {
            return "none";
        };
        let end = began + self.secs;
        match () {
            _ if self.restarted => "none",
            _ if self.confirmed.is_some() => "committed",
            _ if self.cancelled => "rolled_back",
            _ if self.no_watchdog => "active",
            _ if self.now >= end + 10 => "rolled_back",
            _ if self.now >= end => "rolling_back",
            _ if self.now >= began + 12 && self.with_new != Trouble::Hangs => "ready",
            _ => "active",
        }
    }
    fn new_active(&self) -> bool {
        matches!(self.phase(), "active" | "ready" | "committed")
    }
}

impl Clock for Sim {
    fn seconds(&self) -> u64 {
        self.0.lock().unwrap().now
    }
    fn sleep(&self, secs: u64) {
        self.0.lock().unwrap().now += secs;
    }
}

fn out(text: &str) -> Result<ExecOutput> {
    Ok(ExecOutput {
        stdout: text.into(),
        ..Default::default()
    })
}

impl Router for Sim {
    fn call(&self, call: &Call) -> Result<Value> {
        if call.label() == "network.interface dump" {
            return Ok(json!({"interface": [{"interface": "lan",
                "ipv4-address": [{"address": "192.0.2.1", "mask": 24}],
                "ipv6-prefix-assignment": [{"local-address": {"address": "fd00::1", "mask": 60}}]}]}));
        }
        assert_eq!(
            (call.label().as_str(), call.effect),
            ("uci get", Effect::Read)
        );
        let s = self.0.lock().unwrap();
        let proto = match s.new_active() {
            true if s.garbles => "none",
            true => "dhcp",
            false => "static",
        };
        Ok(
            json!({"values": {"lan": {".name": "lan", ".type": "interface", ".anonymous": false,
            ".index": 0, "proto": proto}}}),
        )
    }
    fn exec(&self, exec: &Exec) -> Result<ExecOutput> {
        let mut s = self.0.lock().unwrap();
        if exec.argv[2] == BOOTSTRAP {
            assert_eq!(exec.effect, Effect::Write);
            assert!(exec.timeout_secs >= 250, "{}", exec.timeout_secs);
            s.asked.push("begin".into());
            s.now += s.begin_takes;
            let lost = matches!(&s.begin, Some(Err(e)) if !never_ran(e));
            if s.begin.is_none() || lost {
                s.began = Some(s.now);
                s.secs = exec.argv[5].parse().unwrap();
            }
            return s.begin.take().unwrap_or_else(|| out(""));
        }
        let command = exec.argv[4].clone();
        assert_eq!(exec.effect == Effect::Read, command == "status");
        s.asked.push(command.clone());
        match command.as_str() {
            "confirm" if s.phase() == "ready" => {
                let lost = s.confirm_lost.take();
                if lost != Some(false) {
                    s.confirmed = Some(s.now);
                    s.confirmed_by = Some(s.connections);
                }
                if lost.is_some() {
                    return Err(Error::Unreachable("broken".into()));
                }
            }
            "cancel" => s.cancelled = true,
            _ => {}
        }
        if s.phase() == "ready" && s.ready_connection.is_none() {
            s.ready_connection = Some(s.connections);
        }
        out(&format!("{} 5 because\n", s.phase()))
    }
    fn session(&self) -> Result<SessionInfo> {
        let s = self.0.lock().unwrap();
        Ok(SessionInfo {
            transport: "ssh".into(),
            host: "192.0.2.1".into(),
            user: "root".into(),
            client_address: Some(s.client.unwrap_or([192, 0, 2, 100].into())),
        })
    }
    fn reconnect(&self) -> Result<()> {
        let mut s = self.0.lock().unwrap();
        s.now += 1;
        s.connections += 1;
        if s.never_again {
            return Err(Error::Unreachable("no answer".into()));
        }
        if s.new_active() && s.confirmed.is_none() {
            match s.with_new {
                Trouble::None | Trouble::Hangs => {}
                Trouble::Unreachable => return Err(Error::Unreachable("no answer".into())),
                Trouble::SignIn => {
                    s.rejected += 1;
                    return Err(Error::SignIn("wrong password".into()));
                }
                Trouble::Restart => s.restarted = true,
            }
        }
        Ok(())
    }
}

fn change() -> ChangeSet {
    ChangeSet::new("t", vec![UciOp::set("network", "lan", "proto", "dhcp")])
}

fn with(f: impl FnOnce(&mut State)) -> (Sim, Result<()>) {
    let sim = Sim::default();
    f(&mut sim.0.lock().unwrap());
    let result = run(&sim, &change(), &sim, &Witness::default());
    if let Ok(how) = &result {
        assert_eq!(*how, Some(Confirmed::NewConnection));
    }
    (sim, result.map(|_| ()))
}

/// A person who answers after `takes` seconds, and notes in `asked` what the router did then.
struct Answers {
    state: Arc<Mutex<State>>,
    yes: bool,
    takes: u64,
}

impl Person for Answers {
    fn confirms(&self, question: &str, secs: u64) -> bool {
        let mut s = self.state.lock().unwrap();
        let note = format!("person {} {secs}", s.phase());
        s.asked.push(note);
        assert!(question.contains("NEW connection"), "{question}");
        s.now += self.takes;
        self.yes
    }
}

/// On the router itself: `yes` is the person's answer, `None` nobody to ask.
fn here(yes: Option<bool>, takes: u64, change: &ChangeSet) -> (Sim, Result<()>) {
    let sim = Sim::default();
    let person = yes.map(|yes| {
        let state = sim.0.clone();
        Box::new(Answers { state, yes, takes }) as Box<dyn Person>
    });
    let here = Witness { here: true, person };
    let result = run(&sim, change, &sim, &here);
    (sim, result.map(|how| assert!(how.is_some())))
}

fn asked(sim: &Sim) -> Vec<String> {
    sim.0.lock().unwrap().asked.clone()
}

fn count(sim: &Sim, what: &str) -> usize {
    let s = sim.0.lock().unwrap();
    s.asked.iter().filter(|a| *a == what).count()
}

#[test]
fn a_connection_made_after_the_reload_confirms() {
    let (sim, result) = with(|_| {});
    result.unwrap();
    assert_eq!((count(&sim, "confirm"), count(&sim, "finish")), (1, 1));
    let s = sim.0.lock().unwrap();
    assert!(s.confirmed_by > s.ready_connection, "{:?}", s.confirmed_by);
}

#[test]
fn nothing_is_sent_when_nothing_would_change() {
    let sim = Sim::default();
    let same = ChangeSet::new("t", vec![UciOp::set("network", "lan", "proto", "static")]);
    assert_eq!(run(&sim, &same, &sim, &Witness::default()).unwrap(), None);
    assert!(sim.0.lock().unwrap().asked.is_empty());
}

#[test]
fn a_lost_connection_is_never_confirmed() {
    for trouble in [Trouble::Unreachable, Trouble::SignIn, Trouble::Hangs] {
        let (sim, result) = with(|s| s.with_new = trouble);
        assert_eq!(result.unwrap_err().exit_code(), 8);
        assert_eq!(count(&sim, "confirm"), 0);
        assert!(!sim.0.lock().unwrap().new_active());
    }
}

#[test]
fn a_rejected_sign_in_is_not_repeated_before_the_rollback() {
    let (sim, _) = with(|s| s.with_new = Trouble::SignIn);
    assert_eq!(sim.0.lock().unwrap().rejected, 1);
}

#[test]
fn a_router_that_never_comes_back_is_not_called_restored() {
    let (_, result) = with(|s| s.never_again = true);
    let e = result.unwrap_err();
    assert_eq!(e.exit_code(), 6);
    assert!(e.to_string().contains("uci show network"), "{e}");
}

#[test]
fn a_restart_while_waiting_is_recognised_by_the_old_settings() {
    let (_, result) = with(|s| s.with_new = Trouble::Restart);
    assert_eq!(result.unwrap_err().exit_code(), 8);
}

#[test]
fn other_settings_than_requested_are_cancelled() {
    let (sim, result) = with(|s| s.garbles = true);
    let e = result.unwrap_err();
    assert!(
        e.exit_code() == 8 && e.to_string().contains("option proto"),
        "{e}"
    );
    assert_eq!((count(&sim, "confirm"), count(&sim, "cancel")), (0, 1));
}

#[test]
fn a_lost_answer_to_the_confirmation_is_looked_up() {
    for arrived in [true, false] {
        let (sim, result) = with(|s| s.confirm_lost = Some(arrived));
        result.unwrap();
        assert_eq!(count(&sim, "confirm"), if arrived { 1 } else { 2 });
    }
}

#[test]
fn a_refusal_of_the_router_changes_nothing() {
    let (sim, result) = with(|s| {
        s.begin = Some(Ok(ExecOutput {
            exit: 12,
            stderr: b"network has changes that somebody staged".to_vec(),
            ..Default::default()
        }));
    });
    let e = result.unwrap_err();
    assert!(
        e.to_string()
            .starts_with("nothing was changed: network has"),
        "{e}"
    );
    assert_eq!(sim.0.lock().unwrap().asked, ["begin"]);
    let (sim, result) = with(|s| s.begin = Some(Err(Error::ReadOnly("sh".into()))));
    assert_eq!(result.unwrap_err().kind(), "read_only");
    assert_eq!(sim.0.lock().unwrap().asked, ["begin"]);
}

#[test]
fn a_connection_lost_during_the_upload_is_cancelled() {
    let (sim, result) = with(|s| s.begin = Some(Err(Error::Unreachable("broken".into()))));
    assert_eq!(result.unwrap_err().exit_code(), 8);
    assert_eq!((count(&sim, "cancel"), count(&sim, "confirm")), (1, 0));
}

#[test]
fn secrets_travel_on_stdin_and_commands_stay_short() {
    let configs = Configs::from([("wireless".to_string(), vec![])]);
    let e = begin(
        "0123456789abcdef",
        90,
        &configs,
        "set wireless.a.key='hunter22'\n",
    );
    assert!(!e.argv.concat().contains("hunter22"));
    assert!(String::from_utf8_lossy(&e.stdin).contains("hunter22"));
    let quoted: usize = e
        .argv
        .iter()
        .map(|a| a.len() + 2 + 3 * a.matches('\'').count())
        .sum();
    assert!(quoted < 4000, "{quoted}");
}

#[test]
fn nothing_is_awaited_when_nothing_was_sent() {
    let (sim, result) = with(|s| s.begin = Some(Err(Error::NotSent("no stdin".into()))));
    let e = result.unwrap_err();
    assert_eq!(
        (e.exit_code(), e.to_string().contains("restore")),
        (6, false)
    );
    let s = sim.0.lock().unwrap();
    assert_eq!(
        (s.asked.as_slice(), s.now),
        (["begin".to_string()].as_slice(), 0)
    );
}

#[test]
fn an_unexpected_status_of_the_start_is_cancelled() {
    let (sim, result) = with(|s| {
        s.begin = Some(Ok(ExecOutput {
            exit: 137,
            ..Default::default()
        }));
    });
    let e = result.unwrap_err();
    assert!(
        e.exit_code() == 8 && e.to_string().contains("status 137"),
        "{e}"
    );
    assert_eq!(count(&sim, "cancel"), 1);
}

#[test]
fn a_slow_start_does_not_shorten_the_waiting_time() {
    let (sim, result) = with(|s| s.begin_takes = 150);
    result.unwrap();
    assert_eq!(count(&sim, "confirm"), 1);
}

#[test]
fn without_a_watchdog_a_late_cancellation_restores() {
    let (sim, result) = with(|s| {
        s.with_new = Trouble::Hangs;
        s.no_watchdog = true;
    });
    assert_eq!(result.unwrap_err().exit_code(), 8);
    assert_eq!(count(&sim, "cancel"), 1);
}

#[test]
fn on_the_router_a_person_confirms_after_trying_a_new_connection() {
    let (sim, result) = here(Some(true), 30, &change());
    result.unwrap();
    let asked = asked(&sim);
    let person: Vec<&String> = asked.iter().filter(|a| a.starts_with("person")).collect();
    assert_eq!(person.len(), 1, "{asked:?}");
    // Asked only when the new settings are active and read back, with time to try them.
    assert!(person[0].starts_with("person ready "), "{person:?}");
    let secs: u64 = person[0].rsplit(' ').next().unwrap().parse().unwrap();
    assert!(secs >= 120, "{secs}");
    let position = |what: &str| asked.iter().position(|a| a == what);
    assert!(position(person[0]) < position("confirm"), "{asked:?}");
    assert_eq!(sim.0.lock().unwrap().secs, PERSON_SECS);
    assert_eq!((count(&sim, "confirm"), count(&sim, "finish")), (1, 1));
}

#[test]
fn on_the_router_no_or_no_answer_restores_at_once() {
    let (sim, result) = here(Some(false), 5, &change());
    assert_eq!(result.unwrap_err().exit_code(), 8);
    assert_eq!((count(&sim, "confirm"), count(&sim, "cancel")), (0, 1));
    assert!(!sim.0.lock().unwrap().new_active());
    // A "yes" that comes after the router gave up does not keep anything.
    let (sim, result) = here(Some(true), 400, &change());
    assert_eq!(result.unwrap_err().exit_code(), 8);
    assert!(!sim.0.lock().unwrap().new_active());
}

#[test]
fn on_the_router_without_a_person_nothing_that_can_cut_access_is_sent() {
    let (sim, result) = here(None, 0, &change());
    let e = result.unwrap_err();
    assert_eq!(e.exit_code(), 3, "{e}");
    assert!(e.to_string().contains("nothing was changed"), "{e}");
    assert!(e.to_string().contains("network"), "{e}");
    assert!(asked(&sim).is_empty(), "nothing was sent");
}

#[test]
fn on_the_router_a_harmless_change_needs_nobody() {
    let hostname = ChangeSet::new("t", vec![UciOp::set("system", "lan", "proto", "dhcp")]);
    assert!(!hostname.can_cut_access());
    assert!(change().can_cut_access());
    let (sim, result) = here(None, 0, &hostname);
    result.unwrap();
    assert_eq!(count(&sim, "confirm"), 1);
    assert!(!asked(&sim).iter().any(|a| a.starts_with("person")));
    assert_eq!(sim.0.lock().unwrap().secs, 90);
}

#[test]
fn on_the_router_the_person_is_never_asked_about_other_settings() {
    let sim = Sim::default();
    sim.0.lock().unwrap().garbles = true;
    let state = sim.0.clone();
    let person = Box::new(Answers {
        state,
        yes: true,
        takes: 0,
    });
    let here = Witness {
        here: true,
        person: Some(person),
    };
    let result = run(&sim, &change(), &sim, &here);
    assert_eq!(result.unwrap_err().exit_code(), 8);
    assert!(!asked(&sim).iter().any(|a| a.starts_with("person")));
}

/// `ssh 127.0.0.1` or to its own address on the router: a new connection proves nothing there.
#[test]
fn a_connection_from_the_router_itself_needs_a_person_too() {
    for client in [
        "127.0.0.1",
        "::1",
        "192.0.2.1",
        "::ffff:192.0.2.1",
        "fd00::1",
    ] {
        let sim = Sim::default();
        sim.0.lock().unwrap().client = Some(client.parse().unwrap());
        let e = run(&sim, &change(), &sim, &Witness::default()).unwrap_err();
        assert_eq!(e.exit_code(), 3, "{client}: {e}");
        assert!(e.to_string().contains("from the router itself"), "{e}");
        assert!(asked(&sim).is_empty(), "nothing was sent");
        let sim = Sim::default();
        sim.0.lock().unwrap().client = Some(client.parse().unwrap());
        let person = Box::new(Answers {
            state: sim.0.clone(),
            yes: true,
            takes: 30,
        });
        let witness = Witness {
            here: false,
            person: Some(person),
        };
        let how = run(&sim, &change(), &sim, &witness).unwrap();
        assert_eq!(how, Some(Confirmed::Person), "{client}");
        assert!(asked(&sim).iter().any(|a| a.starts_with("person ready")));
    }
    // A connection from elsewhere is confirmed by itself; nobody is asked.
    let (sim, result) = with(|s| s.client = Some("192.0.2.77".parse().unwrap()));
    result.unwrap();
    assert!(!asked(&sim).iter().any(|a| a.starts_with("person")));
}

#[test]
fn what_confirmed_it_is_told() {
    let hostname = ChangeSet::new("t", vec![UciOp::set("system", "lan", "proto", "dhcp")]);
    let sim = Sim::default();
    let here = Witness {
        here: true,
        person: None,
    };
    assert_eq!(
        run(&sim, &hostname, &sim, &here).unwrap(),
        Some(Confirmed::Harmless)
    );
}
