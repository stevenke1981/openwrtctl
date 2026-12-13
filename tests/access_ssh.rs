//! The SSH connection against a fake `ssh` program.
mod access_support;

use access_support::{FakeSsh, has_sh};
use openwrtctl::error::{Error, Result};
use openwrtctl::router::{Call, Exec, Router};
use serde_json::{Value, json};
use std::time::{Duration, Instant};

const SECRET: &str = "hunter22";

fn has(args: &[String], wanted: &[&str]) -> bool {
    args.windows(wanted.len()).any(|w| w == wanted)
}

#[test]
fn options_come_before_the_host_and_nothing_is_asked() {
    let ssh = FakeSsh::new("reply 0\nok");
    let key = ssh.path("a key");
    std::fs::write(&key, "").unwrap();
    let router = ssh.router(|c| {
        c.ssh.user = "admin".into();
        c.ssh.port = 2222;
        c.ssh.key_file = key.display().to_string();
    });
    let out = router
        .exec(&Exec::read(["cat", "/x"]).stdin("data"))
        .unwrap();
    assert_eq!((out.exit, out.text().as_str()), (0, "ok"));
    assert_eq!(out.stderr, b"program's stderr");
    let started = ssh.started();
    assert_eq!(started.len(), 1, "a configured user needs no `ssh -G`");
    let args = &started[0];
    for wanted in [
        &["-T", "-oBatchMode=yes"][..],
        &["-oStrictHostKeyChecking=yes"],
        &["-oConnectTimeout=5"],
        &["-l", "admin"],
        &["-p", "2222"],
        &["-i", &key.display().to_string()],
    ] {
        assert!(has(args, wanted), "{wanted:?} in {args:?}");
    }
    assert_eq!(args[args.len() - 3..args.len() - 1], ["--", "192.0.2.1"]);
    let command = args.last().unwrap();
    assert!(!command.contains("/x"), "{command}");
    assert!(ssh.read("stdin").ends_with("#completedata"));
}

#[test]
fn the_user_is_root_unless_somebody_says_otherwise() {
    for (configured, expected) in [("local", "root"), ("admin", "admin")] {
        let ssh = FakeSsh::new("reply 0\n");
        ssh.resolves_to(configured, "192.0.2.1", 22);
        ssh.router(|_| {}).exec(&Exec::read(["true"])).unwrap();
        assert!(has(&ssh.connections()[0], &["-l", expected]));
    }
}

#[test]
fn a_host_that_is_an_option_starts_nothing() {
    for host in ["-oProxyCommand=touch x", "a b", "x\ny", ""] {
        let ssh = FakeSsh::new("reply 0\n");
        let router = ssh.router(|c| c.router.host = host.into());
        assert!(router.exec(&Exec::read(["true"])).is_err());
        assert!(router.session().is_err());
        assert!(router.reconnect().is_err());
        assert_eq!(ssh.started(), Vec::<Vec<String>>::new(), "{host:?}");
    }
}

#[test]
fn a_program_that_ends_with_255_is_not_a_lost_connection() {
    let ssh = FakeSsh::new("reply 255\nout");
    let out = ssh.router(|_| {}).exec(&Exec::read(["x"])).unwrap();
    assert_eq!((out.exit, out.text().as_str()), (255, "out"));
}

#[test]
fn a_broken_connection_never_repeats_a_write() {
    let ssh = FakeSsh::new("die");
    let router = ssh.router(|_| {});
    let e = router.exec(&Exec::write(["x"])).unwrap_err();
    assert_eq!(e.exit_code(), 6, "{e}");
    assert!(e.to_string().contains("may have been carried out"), "{e}");
    assert_eq!(ssh.connections().len(), 1);
    let e = router.call(&Call::write("system", "reboot")).unwrap_err();
    assert_eq!(e.exit_code(), 6, "{e}");
    assert_eq!(ssh.connections().len(), 2);
}

#[test]
fn failures_of_ssh_itself() {
    for (text, exit) in [
        ("root@192.0.2.1: Permission denied (publickey).", 4),
        ("Host key verification failed.", 3),
        ("WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!", 7),
        (
            "ssh: connect to host 192.0.2.1 port 22: Connection refused",
            6,
        ),
    ] {
        let ssh = FakeSsh::new(&format!("say 255\n{text}\r\n"));
        let e = ssh.router(|_| {}).exec(&Exec::write(["x"])).unwrap_err();
        assert_eq!(e.exit_code(), exit, "{e}");
        assert!(!e.to_string().contains("carried out"), "nothing ran: {e}");
        assert_eq!(ssh.connections().len(), 1);
    }
}

#[test]
fn not_sent_only_when_the_connection_never_came_up() {
    let refused = "say 255\nssh: connect to host 192.0.2.1 port 22: Connection refused\r\n";
    let ssh = FakeSsh::new(refused);
    let e = ssh.router(|_| {}).exec(&Exec::write(["x"])).unwrap_err();
    assert!(matches!(e, Error::NotSent(_)), "{e:?}");
    // Broke after the command had started, or with no message that proves anything.
    for mode in [
        "die",
        "say 255\nConnection to 192.0.2.1 closed by remote host.\r\n",
    ] {
        ssh.mode(mode);
        let e = ssh.router(|_| {}).exec(&Exec::write(["x"])).unwrap_err();
        assert!(matches!(e, Error::Unreachable(_)), "{mode}: {e:?}");
    }
}

#[test]
fn a_missing_ssh_program_is_explained() {
    let ssh = FakeSsh::new("");
    std::fs::remove_file(ssh.ssh()).unwrap();
    let e = ssh.router(|_| {}).exec(&Exec::read(["x"])).unwrap_err();
    assert!(e.to_string().contains("OPENWRTCTL_SSH"), "{e}");
    assert!(matches!(e, Error::NotSent(_)), "{e:?}");
}

#[test]
fn a_program_that_takes_too_long_is_given_up() {
    let ssh = FakeSsh::new("hang 1");
    let start = Instant::now();
    let e = ssh
        .router(|_| {})
        .exec(&Exec::write(["sleep", "60"]).timeout(1))
        .unwrap_err();
    assert!(start.elapsed() < Duration::from_secs(20));
    assert_eq!(e.exit_code(), 1, "the router can be reached: {e}");
    assert!(e.to_string().contains("within 1 seconds"), "{e}");
}

/// `ucode` and `ubus` that write down what they get.
fn recording(mode: &str, ucode_exit: u8) -> FakeSsh {
    let ssh = FakeSsh::new(mode);
    ssh.program(
        "ucode",
        &format!("echo \"$@\" >> \"$ROUTER/ucode\"; cat > \"$ROUTER/request\"; echo '{{}}'; exit {ucode_exit}"),
    );
    ssh.program("ubus", "echo \"$@\" >> \"$ROUTER/ubus\"; echo '{\"a\":1}'");
    ssh
}

#[test]
fn written_values_are_in_no_process_list() {
    if !has_sh() {
        return;
    }
    let ssh = recording("sh", 0);
    let call = Call::write("uci", "set").arg("values", json!({ "key": SECRET }));
    assert_eq!(ssh.router(|_| {}).call(&call).unwrap(), json!({}));
    let request: Value = serde_json::from_str(&ssh.read("request")).unwrap();
    assert_eq!(
        request,
        json!({"object": "uci", "method": "set", "timeout": 30, "params": {"values": {"key": SECRET}}})
    );
    assert!(!ssh.read("ucode").contains(SECRET));
    assert!(!ssh.read("log").contains(SECRET));
    assert_eq!(ssh.read("ubus"), "");
}

#[test]
fn without_ucode_a_secret_is_not_sent_at_all() {
    if !has_sh() {
        return;
    }
    let ssh = recording("sh", 101);
    let router = ssh.router(|_| {});
    let secret = Call::write("uci", "set").arg("values", json!({ "key": SECRET }));
    let e = router.call(&secret).unwrap_err();
    assert!(e.to_string().contains("ucode-mod-ubus"), "{e}");
    assert!(!e.to_string().contains(SECRET));
    assert_eq!(ssh.read("ubus"), "");
    let harmless = Call::write("rc", "init").arg("name", "cron");
    assert_eq!(router.call(&harmless).unwrap(), json!({"a": 1}));
    assert_eq!(
        ssh.read("ubus"),
        "-t 30 -S call rc init {\"name\":\"cron\"}\n"
    );
}

#[test]
fn a_failed_ucode_call_is_not_repeated_with_ubus() {
    if !has_sh() {
        return;
    }
    let ssh = recording("sh", 6);
    let call = Call::write("rc", "init").arg("name", "cron");
    let e = ssh.router(|_| {}).call(&call).unwrap_err();
    assert!(matches!(e, Error::Ubus { code: 6, .. }), "{e}");
    assert_eq!(ssh.read("ubus"), "");
}

#[test]
fn a_group_of_reads_needs_one_connection() {
    if !has_sh() {
        return;
    }
    let ssh = FakeSsh::new("sh");
    ssh.program(
        "ubus",
        "case $6 in none) exit 4;; *) echo \"{\\\"it\\\":\\\"$6\\\"}\";; esac",
    );
    let router = ssh.router(|_| {});
    let read = |method: &str| Call::read("x", method);
    let out: Vec<Result<Value>> = router.calls(&[read("a"), read("none"), read("b")]);
    assert_eq!(out[0].as_ref().unwrap(), &json!({"it": "a"}));
    assert!(out[1].as_ref().unwrap_err().is_missing());
    assert_eq!(out[2].as_ref().unwrap(), &json!({"it": "b"}));
    assert_eq!(ssh.connections().len(), 1);
    // A write stays alone, so that its result is certain.
    router.calls(&[read("a"), Call::write("x", "b")]);
    assert_eq!(ssh.connections().len(), 3);
    ssh.mode("die");
    let out = router.calls(&[read("a"), read("b")]);
    assert!(out.iter().all(|r| r.as_ref().unwrap_err().exit_code() == 6));
}

#[test]
fn the_session_is_asked_once() {
    if !has_sh() {
        return;
    }
    let ssh = FakeSsh::new("sh");
    ssh.program("id", "echo root");
    let router = ssh.router(|_| {});
    for _ in 0..2 {
        let s = router.session().unwrap();
        assert_eq!(s.user, "root");
        assert_eq!(s.client_address.unwrap().to_string(), "192.0.2.100");
    }
    assert_eq!(ssh.connections().len(), 1);
}

#[test]
fn reconnect_uses_a_connection_of_its_own() {
    let ssh = FakeSsh::new("reply 0\n");
    let router = ssh.router(|_| {});
    router.reconnect().unwrap();
    router.exec(&Exec::read(["true"])).unwrap();
    for args in ssh.connections() {
        assert!(has(&args, &["-oControlMaster=no", "-oControlPath=none"]));
    }
    ssh.mode("say 255\nConnection refused");
    assert_eq!(router.reconnect().unwrap_err().exit_code(), 6);
}

#[test]
fn large_input_and_output() {
    if !has_sh() {
        return;
    }
    let ssh = FakeSsh::new("sh");
    let router = ssh.router(|_| {});
    let data: Vec<u8> = (0..3_000_000u32).map(|n| (n % 251) as u8).collect();
    let out = router
        .exec(&Exec::read(["cat"]).stdin(data.clone()))
        .unwrap();
    assert!(out.stdout == data);
    // `yes` reaches the limit in a moment. A shell loop that starts a program for every line
    // needed more than the 30 seconds of the time limit on a CI runner.
    let endless = Exec::read(["yes", "endless output"]);
    if cfg!(unix) {
        let e = router.exec(&endless).unwrap_err();
        assert!(e.to_string().contains("16 MiB"), "{e}");
    }
}
