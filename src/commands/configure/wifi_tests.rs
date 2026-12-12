use super::*;
use crate::commands::configure::lan;
use crate::testing::FakeRouter;
use clap::Parser;

#[derive(Parser)]
struct Cli {
    #[command(flatten)]
    args: Args,
}

pub fn router() -> FakeRouter {
    FakeRouter::new()
        .on("network.interface", "dump", lan::tests::dump())
        .uci(
            "wireless",
            &[
                (
                    "radio0",
                    "wifi-device",
                    json!({"band": "2g", "channel": "1"}),
                ),
                (
                    "w0",
                    "wifi-iface",
                    json!({"device": "radio0", "mode": "ap", "ssid": "home",
                    "encryption": "psk2", "key": "old-secret", "network": "lan"}),
                ),
                (
                    "radio1",
                    "wifi-device",
                    json!({"band": "5g", "channel": "36"}),
                ),
                (
                    "w1",
                    "wifi-iface",
                    json!({"device": "radio1", "mode": "ap", "ssid": "home",
                    "encryption": "psk2", "key": "old-secret", "network": "lan"}),
                ),
                (
                    "radio2",
                    "wifi-device",
                    json!({"band": "6g", "disabled": "1"}),
                ),
                (
                    "w2",
                    "wifi-iface",
                    json!({"device": "radio2", "mode": "ap", "ssid": "lab",
                    "encryption": "none", "disabled": "1"}),
                ),
            ],
        )
        .on(
            "network.wireless",
            "status",
            json!({
                "radio0": {"up": true, "interfaces": [{"section": "w0", "ifname": "phy0-ap0",
                    "config": {"key": "old-secret"}}]},
                "radio1": {"up": true, "interfaces": [{"section": "w1", "ifname": "phy1-ap0"}]},
            }),
        )
        .on(
            "hostapd.phy0-ap0",
            "get_clients",
            json!({"clients": {"02:00:5e:10:00:63": {}}}),
        )
        .on("hostapd.phy1-ap0", "get_clients", json!({"clients": {}}))
        .prints(
            &["cat", "/proc/net/arp"],
            "IP address HW type Flags HW address Mask Device\n\
             192.0.2.100 0x1 0x2 02:00:5E:10:00:63 * br-lan\n",
        )
}

fn go(r: &FakeRouter, line: &[&str]) -> Result<Outcome> {
    let mut ctx = r.ctx();
    ctx.yes = true;
    let cli = Cli::try_parse_from([&["wifi"], line].concat());
    run(&ctx, &cli.map_err(|e| Error::Usage(e.to_string()))?.args)
}

#[test]
fn the_overview_never_contains_a_key() {
    let o = go(&router(), &["show"]).unwrap();
    assert!(!format!("{}{}", o.text, o.data).contains("old-secret"));
    assert!(o.text.contains("none (open)") && o.data["networks"][0]["state"] == "on");
    let r = router().fails("network.wireless", "status", 6);
    let o = go(&r, &["show"]).unwrap();
    assert!(o.exit == 1 && o.data["networks"][0]["state"] == "unknown");
}

#[test]
fn a_name_on_two_radios_changes_both() {
    let r = router();
    let o = go(
        &r,
        &[
            "set",
            "home",
            "--ssid",
            "new name",
            "--encryption",
            "sae-mixed",
        ],
    )
    .unwrap();
    assert!(o.text.contains("THIS COMPUTER IS CONNECTED"), "{}", o.text);
    let change = &r.applied()[0];
    assert_eq!(change.rollback_secs, ROLLBACK);
    assert_eq!(
        change.ops,
        [
            UciOp::set("wireless", "w0", "ssid", "new name"),
            UciOp::set("wireless", "w0", "encryption", "sae-mixed"),
            UciOp::set("wireless", "w1", "ssid", "new name"),
            UciOp::set("wireless", "w1", "encryption", "sae-mixed"),
        ]
    );
    let o = go(&r, &["set", "w1", "--channel", "44"]).unwrap();
    assert!(!o.text.contains("THIS COMPUTER") && !o.text.contains("if this computer"));
    assert_eq!(
        r.applied()[1].ops,
        [UciOp::set("wireless", "radio1", "channel", "44")]
    );
}

#[test]
fn an_unknown_connection_gets_a_general_warning() {
    let r = router().fails("hostapd.phy1-ap0", "get_clients", 6);
    let o = go(&r, &["set", "w1", "--disable"]).unwrap();
    assert!(
        o.text.contains("if this computer is connected"),
        "{}",
        o.text
    );
}

#[test]
fn the_country_applies_to_every_radio() {
    let r = router();
    go(&r, &["set", "w0", "--country", "de"]).unwrap();
    let radios = ["radio0", "radio1", "radio2"];
    let wanted = radios.map(|x| UciOp::set("wireless", x, "country", "DE"));
    assert_eq!(r.applied()[0].ops, wanted);
}

#[test]
fn settings_that_cannot_work_are_refused() {
    let r = router();
    for bad in [
        &["set", "home"][..],
        &["set", "nobody", "--disable"],
        &["set", "home", "--channel", "6"],
        &["set", "w1", "--channel", "6"],
        &["set", "w0", "--country", "Germany"],
        &["set", "w0", "--ssid", ""],
        &["set", "w2", "--encryption", "psk2"],
        &["set", "w2", "--encryption", "sae"],
        &["set", "w2", "--key"],
        &["set", "w0", "--enable", "--disable"],
        &["guest", "--ssid", "g"],
    ] {
        assert!(go(&r, bad).is_err(), "{bad:?}");
    }
    // Nobody can be asked for the key.
    assert_eq!(go(&r, &["set", "w0", "--key"]).unwrap_err().exit_code(), 3);
    assert!(r.applied().is_empty() && r.writes().is_empty());
}

#[test]
fn starting_a_radio_names_what_else_starts() {
    let r = router();
    let o = go(&r, &["set", "w2", "--enable"]).unwrap();
    assert!(o.text.contains("no encryption"), "{}", o.text);
    assert_eq!(
        r.applied()[0].ops,
        [
            UciOp::set("wireless", "w2", "disabled", "0"),
            UciOp::set("wireless", "radio2", "disabled", "0"),
        ]
    );
}
