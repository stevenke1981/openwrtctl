use super::protocol::{Runner, Server, run_command};
use super::scrub;
use super::tests::{request, rpc, server};
use super::tests_tools::probe_tool;
use super::tools::tools;
use crate::error::Error;
use crate::outcome::Outcome;
use crate::router::{Call, Effect, Exec};
use crate::testing::FakeRouter;
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;

/// A server whose only tool is the probe, run by `runner`.
pub(super) fn probe_server(router: &FakeRouter, runner: Runner, deadline: Duration) -> Server {
    Server::with(router.ctx(), vec![probe_tool()], runner, deadline)
}

fn call_probe(s: &Server) -> Value {
    let args = json!({"name": "probe", "arguments": {"path": "x"}});
    rpc(s, request(1, "tools/call", args))["result"].clone()
}

pub(super) fn runner(
    f: impl Fn(&crate::context::Ctx) -> Result<Outcome, Error> + Send + Sync + 'static,
) -> Runner {
    Arc::new(move |ctx, _, _| f(ctx))
}

#[test]
fn a_tool_call_reads_and_every_write_is_refused() {
    let router = FakeRouter::new().on("system", "board", json!({"model": "Test router"}));
    let s = probe_server(
        &router,
        runner(|ctx| {
            let board = ctx.router.call(&Call::read("system", "board"))?;
            // Whatever a command does by mistake, none of this reaches the router.
            for call in [
                Call::write("uci", "set"),
                Call::write("system", "reboot"),
                Call::write("file", "exec"),
            ] {
                let e = ctx.router.call(&call).unwrap_err();
                assert_eq!(e.kind(), "read_only", "{call:?}");
            }
            assert_eq!(
                ctx.router
                    .exec(&Exec::write(["reboot"]))
                    .unwrap_err()
                    .kind(),
                "read_only"
            );
            assert!(ctx.no_input && !ctx.yes);
            assert!(ctx.confirm("Reboot?").is_err());
            Ok(Outcome::new(board, "ok"))
        }),
        Duration::from_secs(30),
    );
    let r = call_probe(&s);
    assert_eq!(r["isError"], false, "{r}");
    assert_eq!(r["structuredContent"]["model"], "Test router");
    assert!(router.writes().is_empty());
    assert!(router.applied().is_empty());
    let sent = router.sent();
    assert!(
        sent.iter().all(|s| match s {
            crate::testing::Sent::Call(c) => c.effect == Effect::Read,
            crate::testing::Sent::Exec(e) => e.effect == Effect::Read,
        }),
        "{sent:?}"
    );
}

#[test]
fn the_real_runner_stays_in_the_command_of_the_tool() {
    let router = FakeRouter::new();
    let ctx = router.ctx();
    let mut t = tools()
        .into_iter()
        .find(|t| t.name == "whoami")
        .expect("whoami exists");
    let argv: Vec<String> = ["openwrtctl", "--no-input", "--json", "whoami"]
        .map(Into::into)
        .to_vec();
    t.path = vec!["status"];
    let e = run_command(&ctx, &t, &argv).unwrap_err();
    assert_eq!(e.kind(), "usage");
    assert!(e.to_string().contains("not this tool"), "{e}");
    // A line that clap rejects is a usage error, not a panic.
    let bad: Vec<String> = ["openwrtctl", "--no-input", "--json", "whoami", "--nonsense"]
        .map(Into::into)
        .to_vec();
    let t = tools().into_iter().find(|t| t.name == "whoami").unwrap();
    assert_eq!(run_command(&ctx, &t, &bad).unwrap_err().kind(), "usage");
    assert!(router.sent().is_empty());
}

#[test]
fn a_call_that_hangs_is_given_up_and_the_server_goes_on() {
    let router = FakeRouter::new();
    let s = probe_server(
        &router,
        runner(|_| {
            std::thread::sleep(Duration::from_millis(600));
            Ok(Outcome::new(json!({"done": true}), "done"))
        }),
        Duration::from_millis(100),
    );
    let r = call_probe(&s);
    assert_eq!(r["isError"], true);
    let text = r["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("took longer than 0.1 seconds"), "{text}");
    // The first call still runs: a second one is refused, not piled on top of it.
    let r = call_probe(&s);
    assert!(
        r["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("still running")
    );
    // The server answers meanwhile, and works again when the call has ended.
    assert!(s.handle(request(2, "ping", json!({}))).is_some());
    std::thread::sleep(Duration::from_millis(900));
    let s2 = probe_server(
        &router,
        runner(|_| Ok(Outcome::new(json!({"done": true}), "done"))),
        Duration::from_secs(5),
    );
    assert_eq!(call_probe(&s2)["isError"], false);
    let r = call_probe(&s);
    assert!(
        r["isError"] == true
            && r["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("longer than"),
        "{r}"
    );
}

#[test]
fn a_panic_in_a_command_is_a_failed_call() {
    let router = FakeRouter::new();
    let s = probe_server(
        &router,
        runner(|_| -> Result<Outcome, Error> { panic!("boom") }),
        Duration::from_secs(5),
    );
    for _ in 0..2 {
        let r = call_probe(&s);
        assert_eq!(r["isError"], true);
        assert!(
            r["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("internal error")
        );
    }
}

#[test]
fn secrets_the_command_let_through_never_reach_the_model() {
    let router = FakeRouter::new();
    let s = probe_server(
        &router,
        runner(|_| {
            let data = json!({
                "networks": [{"ssid": "Home", "key": "hunter2hunter2", "encryption": "psk2",
                              "public_key": "AAAApublic"}],
                "options": [{"option": "wireless.wifinet0.key", "value": "hunter2hunter2"},
                            {"option": "wireless.wifinet0.ssid", "value": "Home"}],
                "values": {"wireless.wifinet0.sae_password": "hunter2hunter2", "host": "ap"},
                "line": "wireless.wifinet0.key='hunter2hunter2'",
            });
            let text = "wireless.wifinet0.key='hunter2hunter2'\n\
                        wireless.wifinet0.encryption='psk2'\n\
                        option password \"hunter2hunter2\"\n\
                        name: \u{1b}[2Jevil\u{202e}";
            Ok(Outcome::new(data, text).with_exit(1))
        }),
        Duration::from_secs(5),
    );
    let r = call_probe(&s);
    let all = r.to_string();
    assert!(!all.contains("hunter2"), "{all}");
    let data = &r["structuredContent"];
    assert_eq!(data["networks"][0]["ssid"], "Home");
    assert_eq!(data["networks"][0]["encryption"], "psk2");
    assert_eq!(data["networks"][0]["public_key"], "AAAApublic");
    assert_eq!(data["options"][1]["value"], "Home");
    assert_eq!(data["values"]["host"], "ap");
    let text = r["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("encryption='psk2'"), "{text}");
    assert!(text.contains("needs attention"));
    assert!(
        !text.contains('\u{1b}') && !text.contains('\u{202e}'),
        "{text:?}"
    );
}

#[test]
fn a_secret_in_an_error_does_not_reach_the_model_either() {
    let router = FakeRouter::new();
    let s = probe_server(
        &router,
        runner(|_| Err(Error::failed("sign-in failed: password=hunter2hunter2"))),
        Duration::from_secs(5),
    );
    let r = call_probe(&s);
    assert_eq!(r["isError"], true);
    assert!(!r.to_string().contains("hunter2"), "{r}");
}

#[test]
fn results_are_limited_in_size() {
    let router = FakeRouter::new();
    let s = probe_server(
        &router,
        runner(|_| {
            Ok(Outcome::new(
                json!({"lines": "x".repeat(5 * 1024 * 1024)}),
                "y",
            ))
        }),
        Duration::from_secs(30),
    );
    let r = call_probe(&s);
    assert_eq!(r["isError"], true);
    assert!(r["content"][0]["text"].as_str().unwrap().contains("narrow"));
    let s = probe_server(
        &router,
        runner(|_| Ok(Outcome::new(json!({"a": 1}), "y".repeat(300_000)))),
        Duration::from_secs(30),
    );
    let r = call_probe(&s);
    assert_eq!(r["isError"], false);
    let text = r["content"][0]["text"].as_str().unwrap();
    assert!(text.len() < 201_000 && text.contains("text cut"));
}

#[test]
fn text_scrubbing_hides_values_and_keeps_the_rest() {
    let cases = [
        ("wireless.a.key='abc12345'", "wireless.a.key=[hidden]"),
        ("option key 'abc12345'", "option key [hidden]"),
        ("option key abc12345", "option key [hidden]"),
        ("list psk abc", "list psk [hidden]"),
        ("\"password\": \"abc12345\",", "\"password\": [hidden]"),
        ("api_token: abc", "api_token: [hidden]"),
        ("Key = abc", "Key = [hidden]"),
    ];
    for (input, expected) in cases {
        assert_eq!(scrub::text(input), expected, "{input}");
    }
    for same in [
        "wireless.a.encryption='psk2'",
        "network.wg0.public_key='AAAA='",
        "the key is too short",
        "key",
        "monkey=1",
        "wireless.a.key='***'",
        "wireless.a.key='[hidden]'",
        "option key",
        "turkey: 5",
    ] {
        assert_eq!(scrub::text(same), same, "{same}");
    }
    // A password that only contains a word of a mask is still a password.
    assert!(!scrub::text("password=hidden123").contains("hidden123"));
    // Several lines: only the secret one changes; a non-ASCII value does not break the cut.
    assert_eq!(
        scrub::text("a=1\nkey=ключ-пароль\nb=2"),
        "a=1\nkey=[hidden]\nb=2"
    );
}

#[test]
fn the_server_offers_no_tool_that_could_write() {
    let s = server(&FakeRouter::new());
    let r = rpc(&s, request(1, "tools/list", json!({})));
    for t in r["result"]["tools"].as_array().unwrap() {
        let name = t["name"].as_str().unwrap();
        assert_eq!(t["annotations"]["readOnlyHint"], true, "{name}");
        assert_eq!(t["annotations"]["destructiveHint"], false, "{name}");
        assert_eq!(t["inputSchema"]["additionalProperties"], false, "{name}");
        for never in [
            "exec",
            "ubus",
            "ubus_call",
            "audit_fix",
            "reboot",
            "backup",
            "restore",
            "setup",
            "trust",
            "config",
            "upgrade",
            "pkg_install",
            "pkg_remove",
            "service_restart",
        ] {
            assert_ne!(name, never);
        }
        let props = t["inputSchema"]["properties"].as_object().unwrap();
        for id in props.keys() {
            for banned in [
                "secret", "password", "key", "stdin", "force", "write", "push", "update", "output",
                "file", "watch", "follow", "yes", "json", "config",
            ] {
                assert!(!id.contains(banned), "{name} offers {id}");
            }
        }
    }
}
