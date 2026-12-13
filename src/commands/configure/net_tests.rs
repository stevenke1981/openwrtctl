use super::*;
use crate::testing::{FakeRouter, Sent};
use clap::Parser;

#[derive(Parser)]
struct Cli {
    #[command(flatten)]
    args: Args,
}

fn router() -> FakeRouter {
    FakeRouter::new()
        .on("network.interface", "dump", lan::tests::dump())
        .uci("dhcp", &[("lan", "dhcp", json!({"interface": "lan"}))])
        .uci(
            "network",
            &[
                ("loopback", "interface", json!({"proto": "static", "ipaddr": "127.0.0.1"})),
                (
                    "lan",
                    "interface",
                    json!({"proto": "static", "ipaddr": "192.0.2.1", "netmask": "255.255.255.0"}),
                ),
                ("wan", "interface", json!({"proto": "dhcp"})),
                (
                    "dmz",
                    "interface",
                    json!({"proto": "static", "ipaddr": ["203.0.113.1/25"], "gateway": "203.0.113.2"}),
                ),
            ],
        )
}

fn go(r: &FakeRouter, line: &str) -> Result<Outcome> {
    let mut ctx = r.ctx();
    ctx.yes = true;
    let words = std::iter::once("net").chain(line.split_whitespace());
    let cli = Cli::try_parse_from(words).map_err(|e| Error::Usage(e.to_string()))?;
    run(&ctx, &cli.args)
}

#[test]
fn the_address_of_this_connection_is_not_taken_away() {
    let r = router();
    for bad in [
        "--address 203.0.113.200/25",
        "--address 192.0.2.9/24",
        "--proto dhcp",
    ] {
        let e = go(&r, &format!("set lan {bad}")).unwrap_err().to_string();
        assert!(e.contains("takes that away"), "{bad}: {e}");
    }
    assert!(r.applied().is_empty());
    // The same address in a larger network is fine.
    go(&r, "set lan --address 192.0.2.1/23").unwrap();
    assert_eq!(
        r.applied()[0].ops,
        [UciOp::set("network", "lan", "netmask", "255.255.254.0")]
    );
}

#[test]
fn another_interface_can_be_moved_and_keeps_its_notation() {
    let r = router();
    let o = go(&r, "set dmz --address 203.0.113.129/25").unwrap();
    assert!(
        o.text.contains("the gateway 203.0.113.2 is not in"),
        "{}",
        o.text
    );
    let address = vec!["203.0.113.129/25".to_string()];
    assert_eq!(
        r.applied()[0].ops,
        [UciOp::set("network", "dmz", "ipaddr", address)]
    );
    go(
        &r,
        "set wan --proto static --address 198.51.100.8/24 --gateway 198.51.100.1 --dns 192.0.2.53",
    )
    .unwrap();
    assert_eq!(
        r.applied()[1].ops,
        [
            UciOp::set("network", "wan", "proto", "static"),
            UciOp::set("network", "wan", "ipaddr", "198.51.100.8"),
            UciOp::set("network", "wan", "netmask", "255.255.255.0"),
            UciOp::set("network", "wan", "gateway", "198.51.100.1"),
            UciOp::set("network", "wan", "dns", vec!["192.0.2.53".to_string()]),
        ]
    );
    go(&r, "set dmz --proto dhcp --dns 192.0.2.53").unwrap();
    assert_eq!(
        r.applied()[2].ops,
        [
            UciOp::set("network", "dmz", "proto", "dhcp"),
            UciOp::unset("network", "dmz", "ipaddr"),
            UciOp::unset("network", "dmz", "gateway"),
            UciOp::set("network", "dmz", "dns", vec!["192.0.2.53".to_string()]),
            UciOp::set("network", "dmz", "peerdns", "0"),
        ]
    );
}

#[test]
fn impossible_settings_are_refused() {
    let r = router();
    for bad in [
        "set wan",
        "set nope --proto dhcp",
        "set loopback --proto dhcp",
        "set wan --address 198.51.100.8/24",
        "set wan --proto static",
        "set wan --proto static --address 198.51.100.8",
        "set wan --proto static --address 198.51.100.0/24",
        "set wan --proto static --address 192.0.2.200/24",
        "set wan --proto static --address 198.51.100.8/24 --gateway 203.0.113.1",
        "set wan --proto static --address 198.51.100.8/24 --gateway 198.51.100.8",
        "set wan --dns example.org",
        "set wan --proto pppoe",
        "set wan --username me",
    ] {
        assert!(go(&r, bad).is_err(), "{bad}");
    }
    assert!(r.applied().is_empty() && r.writes().is_empty());
}

#[test]
fn an_interface_is_stopped_only_when_it_is_not_ours() {
    let r = router();
    assert!(
        go(&r, "down lan")
            .unwrap_err()
            .to_string()
            .contains("goes through lan")
    );
    let cli = Cli::parse_from(["net", "down", "wan"]);
    assert_eq!(run(&r.ctx(), &cli.args).unwrap_err().exit_code(), 3);
    go(&r, "down wan --dry-run").unwrap();
    go(&r, "up lan").unwrap();
    assert!(r.writes().is_empty());

    let mut down = false;
    let r = r.handle(move |c| match (c.method.as_str(), down) {
        ("down", _) => {
            down = true;
            Some(Ok(json!(null)))
        }
        ("dump", true) => Some(Ok(
            json!({"interface": [{"interface": "wan", "up": false}]}),
        )),
        _ => None,
    });
    assert_eq!(go(&r, "down wan").unwrap().exit, 0);
    let wanted = Call::write("network.interface", "down").arg("interface", "wan");
    assert_eq!(r.writes(), [Sent::Call(wanted)]);
}

#[test]
fn the_overview_shows_addresses_and_problems() {
    let o = go(&router(), "show").unwrap();
    assert!(o.text.contains("192.0.2.1/24 fd00::1/60") && o.text.contains("down: NO_DEVICE"));
    assert_eq!(o.data["interfaces"][0]["addresses"][0], "192.0.2.1/24");
}

/// The test router as reached from `client` under the name `host`.
struct From(FakeRouter, &'static str, &'static str);

impl crate::router::Router for From {
    fn call(&self, c: &Call) -> Result<serde_json::Value> {
        self.0.call(c)
    }
    fn exec(&self, e: &crate::router::Exec) -> Result<crate::router::ExecOutput> {
        self.0.exec(e)
    }
    fn session(&self) -> Result<crate::router::SessionInfo> {
        let mut s = self.0.session()?;
        s.client_address = Some(self.1.parse().unwrap());
        s.host = self.2.into();
        Ok(s)
    }
    fn reconnect(&self) -> Result<()> {
        Ok(())
    }
}

fn from(r: &FakeRouter, client: &'static str, host: &'static str, line: &str) -> Result<Outcome> {
    let mut ctx = r.ctx();
    ctx.yes = true;
    ctx.router = Box::new(From(r.clone(), client, host));
    let words = std::iter::once("net").chain(line.split_whitespace());
    let cli = Cli::try_parse_from(words).map_err(|e| Error::Usage(e.to_string()))?;
    run(&ctx, &cli.args)
}

#[test]
fn an_interface_is_not_stopped_when_the_connection_cannot_be_told() {
    // Link-local, or through another router: either could come in over lan.
    // After `down`, lan is down.
    let obedient = || {
        let mut down = false;
        router().handle(move |c| match (c.method.as_str(), down) {
            ("down", _) => {
                down = true;
                Some(Ok(json!(null)))
            }
            ("dump", true) => Some(Ok(
                json!({"interface": [{"interface": "lan", "up": false}]}),
            )),
            _ => None,
        })
    };
    for client in ["fe80::1", "10.9.8.7"] {
        let r = obedient();
        let e = from(&r, client, "gw", "down lan").unwrap_err().to_string();
        assert!(
            e.contains("cannot be told") && e.contains("--force"),
            "{client}: {e}"
        );
        // Stopping the interface whose address this connection uses always cuts it.
        let e = from(&r, client, "192.0.2.1", "down lan --force").unwrap_err();
        assert!(e.to_string().contains("goes through lan"), "{client}: {e}");
        assert!(r.writes().is_empty(), "{client}");
        from(&r, client, "gw", "down lan --force").unwrap();
        let wanted = Call::write("network.interface", "down").arg("interface", "lan");
        assert_eq!(r.writes(), [Sent::Call(wanted)], "{client}");
    }
    // A public address comes through the default route, so lan is not it.
    let r = obedient();
    from(&r, "203.0.113.9", "gw", "down lan").unwrap();
    assert_eq!(r.writes().len(), 1);
}

#[test]
fn an_unknown_connection_keeps_the_address_it_uses() {
    let r = router();
    for client in ["fe80::1", "10.9.8.7"] {
        let e = from(&r, client, "192.0.2.1", "set lan --address 10.0.0.1/24").unwrap_err();
        assert!(e.to_string().contains("takes that away"), "{client}: {e}");
        let o = from(&r, client, "gw", "set lan --address 192.0.2.1/23").unwrap();
        assert!(o.text.contains("cannot be told"), "{client}: {}", o.text);
    }
    assert_eq!(r.applied().len(), 2);
}
