use super::*;
use crate::testing::FakeRouter;
use clap::Parser;

#[derive(Parser)]
struct Cli {
    #[command(flatten)]
    args: Args,
}

fn router() -> FakeRouter {
    FakeRouter::new()
        .uci(
            "wireless",
            &[(
                "w0",
                "wifi-iface",
                json!({"ssid": "a\u{1b}[2J", "key": "hunter22"}),
            )],
        )
        .uci(
            "firewall",
            &[
                (
                    "cfg01aaaa",
                    "rule",
                    json!({"name": "A", "proto": ["tcp", "udp"]}),
                ),
                ("cfg02bbbb", "rule", json!({"name": "B"})),
            ],
        )
        .on(
            "uci",
            "configs",
            json!({"configs": ["wireless", "firewall", "broken"]}),
        )
}

fn go(r: &FakeRouter, line: &[&str]) -> Result<Outcome> {
    let mut ctx = r.ctx();
    ctx.yes = true;
    run(&ctx, &Cli::parse_from([&["uci"], line].concat()).args)
}

#[test]
fn secrets_are_hidden_and_one_bad_file_does_not_hide_the_rest() {
    let o = go(&router(), &["show"]).unwrap();
    assert_eq!(o.exit, 1);
    let all = format!("{}{}", o.text, o.data);
    assert!(
        !all.contains("hunter22") && !o.text.contains('\u{1b}'),
        "{all}"
    );
    assert!(o.text.contains("firewall.cfg02bbbb.name='B'") && o.text.contains("# broken"));
    let o = go(&router(), &["show", "wireless.w0.key", "--show-secrets"]).unwrap();
    assert_eq!(
        o.text,
        "wireless.w0=wifi-iface\nwireless.w0.key='hunter22'\n"
    );
    assert!(go(&router(), &["show", "wireless.w1"]).is_err());
}

#[test]
fn an_index_becomes_the_stable_name() {
    let r = router();
    go(
        &r,
        &[
            "set",
            "firewall.@rule[-1].name=C=1",
            "firewall.@rule[0].enabled=0",
        ],
    )
    .unwrap();
    assert_eq!(
        r.applied()[0].ops,
        [
            UciOp::set("firewall", "cfg02bbbb", "name", "C=1"),
            UciOp::set("firewall", "cfg01aaaa", "enabled", "0"),
        ]
    );
    assert!(go(&r, &["set", "firewall.@rule[2].name=x"]).is_err());
    assert!(r.writes().is_empty());
}

#[test]
fn a_section_can_be_created_and_filled_in_one_go() {
    let r = router();
    go(&r, &["set", "firewall.new=rule", "firewall.new.name=x"]).unwrap();
    assert_eq!(r.applied()[0].ops.len(), 2);
    assert!(go(&r, &["set", "wireless.w0=wifi-device"]).is_err());
    assert!(go(&r, &["set", "firewall.other.name=x"]).is_err());
}

#[test]
fn a_secret_is_never_repeated() {
    let mut ctx = router().ctx();
    for path in [
        "wireless.w0.key=hunter33",
        "wireless.w0.x.key=hunter33",
        "wireless=hunter33",
    ] {
        let args = Cli::parse_from(["uci", "set", path]).args;
        let e = run(&ctx, &args).unwrap_err().to_string();
        assert!(!e.contains("hunter33"), "{e}");
    }
    ctx.yes = true;
    let args = Cli::parse_from(["uci", "set", "wireless.w0.key=hunter33"]).args;
    let o = run(&ctx, &args).unwrap();
    assert!(!format!("{}{}", o.text, o.data).contains("hunter33"));
    assert!(o.text.contains("process list"));
}

#[test]
fn lists_are_edited_as_a_whole() {
    let r = router();
    go(
        &r,
        &[
            "add-list",
            "firewall.@rule[0].proto=icmp",
            "firewall.@rule[0].proto=esp",
        ],
    )
    .unwrap();
    let wanted: Vec<String> = ["tcp", "udp", "icmp", "esp"].map(Into::into).into();
    assert_eq!(
        r.applied()[0].ops,
        [UciOp::set("firewall", "cfg01aaaa", "proto", wanted)]
    );
    go(&r, &["del-list", "firewall.@rule[0].proto=tcp"]).unwrap();
    assert!(go(&r, &["del-list", "firewall.@rule[0].proto=sctp"]).is_err());
}

#[test]
fn deleting_needs_something_that_exists() {
    let r = router();
    go(&r, &["delete", "firewall.@rule[0]", "wireless.w0.ssid"]).unwrap();
    assert_eq!(
        r.applied()[0].ops[0],
        UciOp::remove("firewall", "cfg01aaaa")
    );
    for bad in ["firewall", "firewall.x", "wireless.w0.x", "a.b.c.d"] {
        assert!(go(&r, &["delete", bad]).is_err(), "{bad}");
    }
    assert_eq!(r.applied().len(), 1);
}

#[test]
fn staged_secrets_are_hidden() {
    let r = router().on(
        "uci",
        "changes",
        json!({"changes": {"wireless": [["set", "w0", "key", "hunter22"], ["remove", "w0"]]}}),
    );
    let o = go(&r, &["changes"]).unwrap();
    assert_eq!(
        o.text,
        "wireless: set w0 key (hidden)\nwireless: remove w0\n"
    );
    assert!(!o.data.to_string().contains("hunter22"));
}
