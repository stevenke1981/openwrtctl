use super::*;
use crate::commands::secure::finding::{ITEMS, Status};
use crate::commands::secure::fixtures::{
    RULESET, board, interfaces, router, service_list, zones_default,
};
use crate::error::Error;
use crate::testing::FakeRouter;
use serde_json::Value;

pub fn releases() -> Result<Releases> {
    Ok(Releases::parse(
        &serde_json::from_str(
            r#"{"stable_version": "25.12.6", "versions_list": ["25.12.6", "25.12.5", "24.10.8"]}"#,
        )
        .unwrap(),
    )
    .unwrap())
}

fn findings_of(ctx: &Ctx) -> Vec<Finding> {
    let items = Selection::default();
    audit(ctx, ctx.router.as_ref(), &items, &releases)
        .unwrap()
        .findings
}

fn findings(r: &FakeRouter) -> Vec<Finding> {
    let found = findings_of(&r.ctx());
    assert!(r.writes().is_empty() && r.applied().is_empty());
    // Every item says something, whatever happens.
    for (id, _) in ITEMS {
        assert!(found.iter().any(|f| f.id == *id), "{id}");
    }
    found
}

fn status(all: &[Finding], id: &str) -> Vec<Status> {
    let mut s: Vec<Status> = all
        .iter()
        .filter(|f| f.id == id)
        .map(|f| f.status)
        .collect();
    s.dedup();
    s
}

fn with_rule(options: Value) -> FakeRouter {
    let mut s = zones_default();
    s.push(("extra", "rule", options));
    router().uci("firewall", &s)
}

#[test]
fn a_good_router_passes() {
    let all = findings(&router());
    for f in &all {
        let review = matches!(f.id, "ssh-keys" | "guest-network");
        let expected = if review { Status::Info } else { Status::Pass };
        assert_eq!(f.status, expected, "{f:?}");
    }
}

#[test]
fn nothing_passes_when_nothing_can_be_read() {
    for code in [4, 6, 9] {
        let r = FakeRouter::new().handle(move |c| Some(Err(crate::testing::ubus_error(c, code))));
        let all = findings(&r);
        for f in &all {
            assert_eq!(f.status, Status::Skip, "{f:?}");
        }
        assert_eq!(exit(&all), 1);
        let text = render(&all);
        let n = ITEMS.len();
        assert!(
            text.contains(&format!("incomplete: {n} items were not checked")),
            "{text}"
        );
    }
}

#[test]
fn a_skipped_item_needs_attention_unless_accepted() {
    let all = findings(&router().fails("log", "read", 6));
    assert!(all.iter().all(|f| f.status != Status::Fail));
    assert_eq!(status(&all, "sign-in-failures"), [Status::Skip]);
    assert_eq!(exit(&all), 1);
    let mut ctx = router().fails("log", "read", 6).ctx();
    ctx.config.security.accepted = vec!["sign-in-failures".into(), "sign-in-unexpected".into()];
    assert_eq!(exit(&findings_of(&ctx)), 0);
}

#[test]
fn one_unreadable_part_does_not_hide_the_rest() {
    let r = with_rule(
        json!({"name": "Allow-SSH", "src": "wan", "dest_port": "22", "target": "ACCEPT"}),
    )
    .fails("log", "read", 6);
    let all = findings(&r);
    assert_eq!(status(&all, "sign-in-failures"), [Status::Skip]);
    assert_eq!(status(&all, "wan-ssh"), [Status::Fail]);
    assert_eq!(exit(&all), 1);
}

const FIREWALL: &[&str] = &[
    "wan-input",
    "wan-forward",
    "wan-lan",
    "wan-ssh",
    "wan-web",
    "wan-dns",
    "wan-port",
    "port-forward",
];

#[test]
fn the_firewall_only_passes_when_its_rules_are_loaded() {
    for (r, running) in [
        (
            router().handle_exec(|e| (e.argv[0] == "nft").then(|| Ok(Default::default()))),
            Status::Fail,
        ),
        (
            router().handle_exec(|e| {
                (e.argv[0] == "nft").then(|| Err(Error::failed("not possible here")))
            }),
            Status::Skip,
        ),
    ] {
        let all = findings(&r);
        assert_eq!(status(&all, "firewall-running"), [running]);
        for id in FIREWALL {
            assert_eq!(status(&all, id), [Status::Skip], "{id}");
        }
    }
}

#[test]
fn unsaved_changes_are_no_reason_to_pass() {
    let r = router().on(
        "uci",
        "changes",
        json!({"changes": {"dropbear": [["set", "x"]]}}),
    );
    let all = findings(&r);
    assert_eq!(status(&all, "ssh-password"), [Status::Skip]);
    assert_eq!(status(&all, "wan-input"), [Status::Pass]);
    let all = findings(&router().fails("uci", "changes", 6));
    assert_eq!(status(&all, "dns-rebind"), [Status::Skip]);
}

#[test]
fn an_open_wan_zone_fails_everywhere() {
    let mut s = zones_default();
    s[2].2["input"] = json!("ACCEPT");
    s[2].2["forward"] = json!("ACCEPT");
    let all = findings(&router().uci("firewall", &s));
    for id in [
        "wan-input",
        "wan-forward",
        "wan-ssh",
        "wan-web",
        "wan-dns",
        "wan-port",
    ] {
        assert_eq!(status(&all, id), [Status::Fail], "{id}");
    }
    let text = &all.iter().find(|f| f.id == "wan-input").unwrap().found;
    assert!(text.contains("\"dropbear\" 22"), "{text}");
}

#[test]
fn an_uplink_that_falls_through_to_open_defaults_fails() {
    let mut s = zones_default();
    s[0].2["input"] = json!("ACCEPT");
    s[0].2["forward"] = json!("ACCEPT");
    s[2].2["network"] = json!(["wan"]);
    let all = findings(&router().uci("firewall", &s));
    for id in ["wan-input", "wan-ssh", "wan-lan"] {
        assert_eq!(status(&all, id), [Status::Fail], "{id}");
    }
    // Without a firewall everything is open.
    let r = router().on("uci", "configs", json!({"configs": ["network"]}));
    let all = findings(&r);
    assert_eq!(status(&all, "wan-input"), [Status::Fail]);
    assert_eq!(status(&all, "firewall-running"), [Status::Skip]);
}

#[test]
fn without_a_known_internet_side_nothing_passes() {
    let mut s = zones_default();
    s[2].2 = json!({"name": "outside", "network": "isp", "input": "ACCEPT"});
    let lan = json!([interfaces()[0], interfaces()[1]]);
    let r =
        router()
            .uci("firewall", &s)
            .on("network.interface", "dump", json!({ "interface": lan }));
    let all = findings(&r);
    for id in FIREWALL {
        assert_eq!(status(&all, id), [Status::Skip], "{id}");
    }
}

#[test]
fn what_a_rule_opens() {
    let check = |options: Value| findings(&with_rule(options));
    let rule = |port: &str, proto: &str| json!({"name": "R", "src": "wan", "dest_port": port, "proto": proto, "target": "ACCEPT"});
    let all = check(rule("53", "udp"));
    assert_eq!(status(&all, "wan-dns"), [Status::Fail]);
    assert_eq!(status(&all, "wan-ssh"), [Status::Pass]);
    assert_eq!(
        status(&check(rule("443", "tcp")), "wan-web"),
        [Status::Fail]
    );
    assert_eq!(
        status(&check(rule("445", "tcp")), "wan-port"),
        [Status::Fail]
    );
    assert_eq!(
        status(&check(rule("12345", "tcp")), "wan-port"),
        [Status::Warn]
    );
    assert_eq!(
        status(&check(rule("546", "udp")), "wan-port"),
        [Status::Pass]
    );
    let mut limited = rule("22", "tcp");
    limited["src_ip"] = json!("198.51.100.7");
    assert_eq!(status(&check(limited), "wan-ssh"), [Status::Warn]);
    let mut v6 = rule("22", "tcp");
    v6["family"] = json!("ipv6");
    assert_eq!(status(&check(v6), "wan-ssh"), [Status::Fail]);
    // The port dropbear really uses.
    let r = with_rule(rule("2222", "tcp")).uci(
        "dropbear",
        &[("cfg01", "dropbear", json!({"Port": "2222"}))],
    );
    let all = findings(&r);
    assert_eq!(status(&all, "wan-ssh"), [Status::Fail]);
    assert_eq!(status(&all, "ssh-password"), [Status::Fail]);
    // WireGuard needs its port.
    let wg = [(
        "wg0",
        "interface",
        json!({"proto": "wireguard", "listen_port": "51820"}),
    )];
    let all = findings(&with_rule(rule("51820", "udp")).uci("network", &wg));
    assert_eq!(status(&all, "wan-port"), [Status::Info]);
}

#[test]
fn port_forwards_and_forwardings() {
    let with = |kind: &'static str, options: Value| {
        let mut s = zones_default();
        s.push(("extra", kind, options));
        findings(&router().uci("firewall", &s))
    };
    let forward = |port: &str| json!({"name": "F", "src": "wan", "src_dport": port, "dest": "lan", "dest_ip": "192.0.2.9"});
    assert_eq!(
        status(&with("redirect", forward("8443")), "port-forward"),
        [Status::Warn]
    );
    assert_eq!(
        status(&with("redirect", forward("3389")), "port-forward"),
        [Status::Fail]
    );
    assert_eq!(
        status(&with("redirect", forward("1-65535")), "port-forward").len(),
        1
    );
    let all = with(
        "redirect",
        json!({"src": "wan", "src_dport": "2222", "dest_port": "22"}),
    );
    assert_eq!(status(&all, "wan-ssh"), [Status::Fail]);
    let all = with("forwarding", json!({"src": "wan", "dest": "lan"}));
    assert_eq!(status(&all, "wan-lan"), [Status::Fail]);
}

#[test]
fn accepted_findings_are_shown_but_do_not_count() {
    let r =
        with_rule(json!({"name": "Mail", "src": "wan", "dest_port": "445", "target": "ACCEPT"}));
    let mut ctx = r.ctx();
    ctx.config.security.accepted = vec!["Mail".into(), "firewall-running".into()];
    let all = findings_of(&ctx);
    let f = all.iter().find(|f| f.id == "wan-port").unwrap();
    assert!(f.accepted && f.status == Status::Fail);
    assert_eq!(exit(&all), 0);
    assert!(render(&all).contains("accepted  wan-port \"Mail\""));
}

#[test]
fn sign_in() {
    use crate::commands::secure::facts::ACCOUNTS;
    let shadow = router().prints(
        &["sh", "-c", ACCOUNTS],
        "0:empty:root:/bin/ash\n0:set:helper:/bin/ash\n1000:empty:kid:/bin/ash\n",
    );
    let all = findings(&shadow);
    assert_eq!(status(&all, "root-password"), [Status::Fail]);
    assert_eq!(status(&all, "accounts"), [Status::Warn, Status::Fail]);

    // Settings and running server disagree: the open one counts.
    let all = findings(&router().on("service", "list", service_list(&[])));
    assert_eq!(status(&all, "ssh-password"), [Status::Warn]);
    let defaults = [("cfg01", "dropbear", json!({}))];
    let all = findings(&router().uci("dropbear", &defaults));
    assert_eq!(status(&all, "ssh-password"), [Status::Warn]);
    let all = findings(&router().fails("service", "list", 6));
    assert_eq!(status(&all, "ssh-password"), [Status::Skip]);

    let plain = json!({"listen_http": "0.0.0.0:80", "listen_https": "0.0.0.0:443",
        "redirect_https": "0"});
    let all = findings(&router().uci("uhttpd", &[("main", "uhttpd", plain)]));
    assert_eq!(status(&all, "web-https"), [Status::Warn]);
}

#[test]
fn servers_that_cannot_be_ruled_out_are_not_checked() {
    // dropbear's settings are fine, but OpenSSH may run beside it.
    let all = findings(&router().prints(&["netstat"], ""));
    assert_eq!(status(&all, "ssh-password"), [Status::Skip]);
    let unnamed = "tcp 0 0 0.0.0.0:2222 0.0.0.0:* LISTEN -\n";
    let all = findings(&router().prints(&["netstat"], unnamed));
    assert_eq!(status(&all, "ssh-password"), [Status::Skip]);

    // A web server without the settings of uhttpd.
    let configs = json!({"configs": ["firewall", "network", "dropbear", "wireless", "dhcp"]});
    for program in ["uhttpd", "python3", "-"] {
        let line = format!("tcp 0 0 0.0.0.0:80 0.0.0.0:* LISTEN 5/{program}\n");
        let line = line.replace("5/-", "-");
        let r = router()
            .on("uci", "configs", configs.clone())
            .prints(&["netstat"], line.leak());
        assert_eq!(
            status(&findings(&r), "web-https"),
            [Status::Skip],
            "{program}"
        );
    }
    let r = router().on("uci", "configs", configs);
    assert_eq!(status(&findings(&r), "web-https"), [Status::Skip]);
}

fn with_log(lines: &[&str]) -> FakeRouter {
    let log: Vec<Value> = lines
        .iter()
        .map(|l| json!({"time": 1_765_000_000_000u64, "msg": l}))
        .collect();
    router().on("log", "read", json!({ "log": log }))
}

#[test]
fn sign_ins_in_the_log() {
    let ok = |from: &str| format!("dropbear[1]: Password auth succeeded for 'root' from {from}:5");
    let check = |line: String| findings(&with_log(&[&line]));
    assert_eq!(
        status(&check(ok("192.168.1.5")), "sign-in-unexpected"),
        [Status::Pass]
    );
    // A public address, but of the local network.
    assert_eq!(
        status(&check(ok("2001:db8:1::5")), "sign-in-unexpected"),
        [Status::Pass]
    );
    for from in ["198.51.100.7", "2001:db8:9::5", "nowhere"] {
        let all = check(ok(from));
        assert_eq!(status(&all, "sign-in-unexpected"), [Status::Fail], "{from}");
    }
    let mut ctx = with_log(&[&ok("192.168.1.5")]).ctx();
    ctx.config.security.allowed_networks = vec!["192.0.2.0/24".into()];
    assert_eq!(
        status(&findings_of(&ctx), "sign-in-unexpected"),
        [Status::Fail]
    );

    let bad = "dropbear[1]: Bad password attempt for 'root' from 198.51.100.7:5";
    let all = findings(&with_log(&[bad; 12]));
    let f = all.iter().find(|f| f.id == "sign-in-failures").unwrap();
    assert!(
        f.status == Status::Warn && f.found.contains("2025-12-06"),
        "{}",
        f.found
    );
    assert_eq!(
        status(&findings(&with_log(&[])), "sign-in-failures"),
        [Status::Skip]
    );
}

#[test]
fn a_typo_in_the_allowed_networks_is_an_error() {
    let mut ctx = router().ctx();
    ctx.config.security.allowed_networks = vec!["10.0.0.0/8".into(), "home".into()];
    let e = audit(&ctx, ctx.router.as_ref(), &Selection::default(), &releases)
        .err()
        .unwrap();
    assert_eq!(e.exit_code(), 2);
}

#[test]
fn wifi_never_shows_a_password() {
    let iface = |v: Value| ("w", "wifi-iface", v);
    let r = router().uci(
        "wireless",
        &[
            iface(json!({"ssid": "Guest", "network": "lan", "encryption": "none"})),
            (
                "x",
                "wifi-iface",
                json!({"ssid": "Old\nFAIL x", "encryption": "psk2+tkip",
                "key": "hunter22", "wps_pushbutton": "1"}),
            ),
            ("off", "wifi-iface", json!({"ssid": "Off", "disabled": "1"})),
            (
                "sta",
                "wifi-iface",
                json!({"ssid": "Uplink", "mode": "sta"}),
            ),
        ],
    );
    let all = findings(&r);
    assert_eq!(status(&all, "wifi-encryption"), [Status::Fail]);
    assert_eq!(all.iter().filter(|f| f.id == "wifi-encryption").count(), 2);
    assert_eq!(status(&all, "wifi-wps"), [Status::Warn]);
    assert_eq!(status(&all, "wifi-key"), [Status::Warn]);
    assert_eq!(status(&all, "guest-network"), [Status::Fail, Status::Warn]);
    let out = format!("{}{}", render(&all), json!(all));
    assert!(!out.contains("hunter22"));
    assert!(!render(&all).contains("\nFAIL x"));
}

#[test]
fn guests() {
    let check = |zone: Value, more: &[(&'static str, &'static str, Value)]| {
        let mut i = interfaces();
        i.as_array_mut()
            .unwrap()
            .push(json!({"interface": "guest", "proto": "static",
            "l3_device": "br-guest", "ipv4-address": [{"address": "10.5.0.1", "mask": 24}]}));
        let mut s = zones_default();
        s.push(("g", "zone", zone));
        s.extend(more.iter().cloned());
        let r =
            router()
                .uci("firewall", &s)
                .on("network.interface", "dump", json!({ "interface": i }));
        status(&findings(&r), "guest-network")
    };
    let zone = |input: &str| json!({"name": "guest", "network": "guest", "input": input});
    let to = |dest: &str| ("f", "forwarding", json!({"src": "guest", "dest": dest}));
    assert_eq!(check(zone("REJECT"), &[to("wan")]), [Status::Pass]);
    assert_eq!(
        check(zone("REJECT"), &[to("wan"), to("lan")][1..]),
        [Status::Fail]
    );
    assert_eq!(check(zone("ACCEPT"), &[to("wan")]), [Status::Warn]);
    assert_eq!(
        check(
            json!({"name": "visitors", "network": ["guest", "iot"], "input": "DROP"}),
            &[]
        ),
        [Status::Fail]
    );
}

#[test]
fn services() {
    let upnp = |options: Value| {
        let r = router().uci("upnpd", &[("config", "upnpd", options)]).on(
            "uci",
            "configs",
            json!({"configs": ["upnpd", "dhcp"]}),
        );
        status(&findings(&r), "upnp")
    };
    assert_eq!(upnp(json!({"enabled": "0"})), [Status::Pass]);
    assert_eq!(upnp(json!({})), [Status::Warn]);
    assert_eq!(
        upnp(json!({"enabled": "1", "secure_mode": "0"})),
        [Status::Fail]
    );
    let r = router().uci(
        "dhcp",
        &[("cfg01", "dnsmasq", json!({"rebind_protection": "0"}))],
    );
    assert_eq!(status(&findings(&r), "dns-rebind"), [Status::Warn]);
    let r = router().prints(
        &["netstat"],
        "tcp 0 0 0.0.0.0:23 0.0.0.0:* LISTEN 9/telnetd\n",
    );
    assert_eq!(status(&findings(&r), "risky-services"), [Status::Warn]);
}

#[test]
fn releases_and_support() {
    let check = |version: &str| findings(&router().on("system", "board", board(version)));
    let all = check("24.10.2");
    assert_eq!(status(&all, "release-update"), [Status::Warn]);
    assert_eq!(status(&all, "release-support"), [Status::Fail]);
    assert_eq!(status(&check("25.12.6"), "release-update"), [Status::Pass]);
    for odd in ["SNAPSHOT", "25.12-SNAPSHOT", "25.12.0-rc2", ""] {
        let all = check(odd);
        assert_eq!(status(&all, "release-support"), [Status::Skip], "{odd}");
        assert_eq!(status(&all, "release-update"), [Status::Skip], "{odd}");
    }
    let ctx = router().ctx();
    let offline = || Err(Error::failed("no internet"));
    let items = Selection::default();
    let all = audit(&ctx, ctx.router.as_ref(), &items, &offline)
        .unwrap()
        .findings;
    assert_eq!(status(&all, "release-update"), [Status::Skip]);
    assert_eq!(status(&all, "release-support"), [Status::Skip]);
    // A newer branch is out, whatever date was expected.
    let newer =
        || Releases::parse(&json!({"stable_version": "26.12.0", "versions_list": ["25.12.6"]}));
    let all = audit(&ctx, ctx.router.as_ref(), &items, &newer)
        .unwrap()
        .findings;
    assert_eq!(status(&all, "release-support"), [Status::Fail]);
    assert_eq!(status(&all, "release-update"), [Status::Pass]);
}

#[test]
fn the_release_list_is_only_fetched_when_asked_for() {
    let ctx = router().ctx();
    let items = Selection::new(&["wifi".to_string()], &[]).unwrap();
    let all = audit(&ctx, ctx.router.as_ref(), &items, &|| panic!("fetched"))
        .unwrap()
        .findings;
    assert!(all.iter().all(|f| f.id.starts_with("wifi-")) && !all.is_empty());
}

#[test]
fn custom_rules_cannot_be_judged() {
    let text = RULESET.replace(
        "\tchain input_wan {\n",
        "\tchain input_wan {\n\t\ttcp dport 8443 accept\n",
    );
    let text: &'static str = text.leak();
    let all = findings(&router().prints(&["nft"], text));
    assert_eq!(status(&all, "firewall-custom"), [Status::Skip]);
    let mut s = zones_default();
    s.push((
        "i",
        "include",
        json!({"path": "/etc/my.sh", "fw4_compatible": "1"}),
    ));
    let all = findings(&router().uci("firewall", &s));
    assert_eq!(status(&all, "firewall-custom"), [Status::Skip]);
}

#[test]
fn a_stopped_firewall4_fails_and_fw3_is_not_compared() {
    use crate::commands::secure::facts::FIREWALL;
    let stopped = router().prints(&["nft"], "table inet filter {\n}\n");
    let all = findings(&stopped);
    assert_eq!(status(&all, "firewall-running"), [Status::Fail]);
    let all = findings(&stopped.prints(&["sh", "-c", FIREWALL], "fw3\n"));
    assert_eq!(status(&all, "firewall-running"), [Status::Skip]);
    let f = all.iter().find(|f| f.id == "firewall-running").unwrap();
    assert!(f.found.contains("fw3 (iptables) firewall"), "{}", f.found);
    assert_eq!(status(&all, "wan-input"), [Status::Skip]);
}

#[test]
fn port_forwards_of_other_tables_are_not_called_closed() {
    let docker = "table ip nat {\n\tchain DOCKER {\n\t\tiifname != \"docker0\" tcp dport 22 \
        dnat to 172.17.0.2:22\n\t}\n}\n";
    let text: &'static str = format!("{RULESET}{docker}").leak();
    let all = findings(&router().prints(&["nft"], text));
    for id in [
        "firewall-running",
        "wan-ssh",
        "port-forward",
        "firewall-custom",
    ] {
        assert_eq!(status(&all, id), [Status::Skip], "{id}");
    }
    let running = all.iter().find(|f| f.id == "firewall-running").unwrap();
    assert!(
        running.found.contains("table ip nat chain DOCKER"),
        "{}",
        running.found
    );
}
