use super::connection::CONNECTION;
use super::*;
use crate::apply::UciValue;
use crate::commands::secure::facts::ROOT_KEYS;
use crate::commands::secure::fixtures::{
    Sections, interfaces, router, service_list, zones_default,
};
use crate::config::Config;
use crate::router::Call;
use crate::router::SessionInfo;
use crate::testing::FakeRouter;
use serde_json::Value;

fn releases() -> Result<Releases> {
    Err(Error::failed("no internet"))
}

fn all() -> Selection {
    Selection::default()
}

/// The result of `--dry-run`; checks that it sends no write.
fn planned(ctx: &Ctx, r: &FakeRouter, items: &Selection) -> Value {
    let o = run(ctx, items, true, &releases).unwrap();
    assert!(r.writes().is_empty() && r.applied().is_empty());
    o.data
}

/// `item subject -> new value`, and `item subject` of what was refused.
fn summary(data: &Value) -> (Vec<String>, Vec<String>) {
    let text = |v: &Value| v.as_str().unwrap_or("-").to_string();
    let changes = data["changes"].as_array().unwrap().iter();
    let refused = data["refused"].as_array().unwrap().iter();
    (
        changes
            .map(|c| {
                format!(
                    "{} {} {}={}",
                    text(&c["item"]),
                    text(&c["subject"]),
                    text(&c["option"]),
                    text(&c["new"])
                )
            })
            .collect(),
        refused
            .map(|c| format!("{} {}", text(&c["item"]), text(&c["subject"])))
            .collect(),
    )
}

fn open_firewall() -> Sections {
    let mut s = zones_default();
    s[2].2["input"] = json!("ACCEPT");
    s[2].2["forward"] = json!("ACCEPT");
    let rule = |name: &str, port: &str| json!({"name": name, "src": "wan", "dest_port": port, "proto": "tcp", "target": "ACCEPT"});
    s.push(("cfg20", "rule", rule("SSH", "22")));
    s.push(("cfg21", "rule", rule("SSH and game", "22 3074")));
    s.push((
        "cfg22",
        "redirect",
        json!({"name": "SSH 2", "src": "wan", "src_dport": "2222",
        "dest_port": "22", "proto": "tcp"}),
    ));
    s.push((
        "cfg23",
        "rule",
        json!({"name": "Any", "src": "*", "dest_port": "443",
        "target": "ACCEPT"}),
    ));
    let mut office = rule("Office", "22");
    office["src_ip"] = json!("198.51.100.7");
    s.push(("cfg24", "rule", office));
    s
}

#[test]
fn closes_the_firewall_in_one_change_set() {
    let r = router().uci("firewall", &open_firewall());
    let (changes, refused) = summary(&planned(&r.ctx(), &r, &all()));
    assert_eq!(
        changes,
        [
            "wan-input wan input=REJECT",
            "wan-forward wan forward=REJECT",
            "wan-ssh SSH enabled=0",
            "wan-ssh SSH 2 enabled=0",
        ]
    );
    assert_eq!(
        refused,
        ["wan-ssh SSH and game", "wan-web Any", "wan-ssh Office"]
    );

    let mut ctx = r.ctx();
    ctx.yes = true;
    // The fake applier changes nothing, so reading back must notice.
    let e = run(&ctx, &all(), false, &releases).unwrap_err();
    assert!(e.to_string().contains("does not have the new value"), "{e}");
    let applied = r.applied();
    assert_eq!(applied.len(), 1);
    assert_eq!(applied[0].ops.len(), 4);
    assert_eq!(
        applied[0].ops[2],
        UciOp::Set {
            config: "firewall".into(),
            section: "cfg20".into(),
            option: "enabled".into(),
            value: UciValue::One("0".into()),
        }
    );
    assert!(r.writes().is_empty());
}

#[test]
fn nothing_is_sent_without_confirmation() {
    let r = router().uci("firewall", &open_firewall());
    let e = run(&r.ctx(), &all(), false, &releases).unwrap_err();
    assert_eq!(e.exit_code(), 3);
    assert!(e.to_string().contains("input: ACCEPT -> REJECT"), "{e}");
    assert!(r.writes().is_empty() && r.applied().is_empty());
}

/// A router whose answer for `config` follows the applied changes.
fn obedient(config: &'static str, before: Sections, after: Sections) -> FakeRouter {
    let r = router().uci(config, &after);
    let sections = |s: &Sections| {
        let mut values = serde_json::Map::new();
        for (i, (name, kind, options)) in s.iter().enumerate() {
            let mut v = options.clone();
            v[".type"] = json!(kind);
            v[".index"] = json!(i);
            values.insert(name.to_string(), v);
        }
        json!({ "values": values })
    };
    let before = sections(&before);
    let mut reads = 0;
    r.handle(move |c| {
        if c.method != "get" || c.params["config"] != config {
            return None;
        }
        // Audit and the check before applying; everything later sees the new settings.
        reads += 1;
        (reads <= 2).then(|| Ok(before.clone()))
    })
}

#[test]
fn a_change_is_read_back_and_audited_again() {
    let mut open = zones_default();
    open[2].2["input"] = json!("ACCEPT");
    // Names of anonymous sections change with their content.
    let mut closed = zones_default();
    closed[2].0 = "cfg99";
    let r = obedient("firewall", open, closed);
    let mut ctx = r.ctx();
    ctx.yes = true;
    let items = Selection::new(&["wan-input".into()], &[]).unwrap();
    let o = run(&ctx, &items, false, &releases).unwrap();
    assert_eq!((o.exit, o.data["applied"].as_bool()), (0, Some(true)));
    assert_eq!(o.data["findings"][0]["status"], "pass");
    assert_eq!(r.applied().len(), 1);
}

#[test]
fn the_firewall_is_left_alone_when_the_client_could_be_cut_off() {
    struct From(FakeRouter, Option<IpAddr>);
    impl Router for From {
        fn call(&self, c: &Call) -> Result<Value> {
            self.0.call(c)
        }
        fn exec(&self, e: &Exec) -> Result<crate::router::ExecOutput> {
            self.0.exec(e)
        }
        fn session(&self) -> Result<SessionInfo> {
            let mut s = self.0.session()?;
            s.client_address = self.1;
            Ok(s)
        }
        fn reconnect(&self) -> Result<()> {
            Ok(())
        }
    }
    for client in [
        None,
        Some("198.51.100.7"),
        Some("127.0.0.1"),
        Some("fe80::5"),
        Some("203.0.113.9"),
    ] {
        let r = router().uci("firewall", &open_firewall());
        let mut ctx = r.ctx();
        ctx.router = Box::new(From(r.clone(), client.map(|c| c.parse().unwrap())));
        ctx.yes = true;
        let data = run(&ctx, &all(), false, &releases).unwrap().data;
        let (changes, refused) = summary(&data);
        assert!(changes.is_empty(), "{client:?}: {changes:?}");
        assert!(refused.contains(&"wan-input wan".to_string()), "{client:?}");
        assert!(
            r.applied().is_empty() && r.writes().is_empty(),
            "{client:?}"
        );
    }
}

#[test]
fn a_zone_that_also_has_local_networks_is_left_alone() {
    let mut s = zones_default();
    s[2].2["input"] = json!("ACCEPT");
    s[2].2["network"] = json!(["wan", "wan6", "iot"]);
    let r = router().uci("firewall", &s);
    let (changes, refused) = summary(&planned(&r.ctx(), &r, &all()));
    assert!(changes.is_empty());
    assert_eq!(refused, ["wan-input wan"]);
    // LAN and WAN in one zone, with this computer in it.
    s[2].2 = json!({"name": "x", "network": []});
    s[1].2["network"] = json!(["lan", "wan", "wan6"]);
    let r = router().uci("firewall", &s);
    assert!(summary(&planned(&r.ctx(), &r, &all())).0.is_empty());
}

#[test]
fn an_access_point_is_not_locked() {
    let i = json!([{"interface": "lan", "proto": "static", "l3_device": "br-lan",
        "ipv4-address": [{"address": "192.0.2.1", "mask": 24}],
        "route": [{"target": "0.0.0.0", "mask": 0}]}]);
    let r = router().on("network.interface", "dump", json!({ "interface": i }));
    let (changes, refused) = summary(&planned(&r.ctx(), &r, &all()));
    assert!(changes.is_empty(), "{changes:?}");
    assert!(refused.contains(&"wan-input lan".to_string()));
}

#[test]
fn the_default_forward_is_closed_only_when_the_internet_stays() {
    let mut s = zones_default();
    s[0].2["forward"] = json!("ACCEPT");
    let r = router().uci("firewall", &s);
    let (changes, _) = summary(&planned(&r.ctx(), &r, &all()));
    assert_eq!(changes, ["wan-lan  forward=REJECT"]);
    s.remove(3);
    let r = router().uci("firewall", &s);
    let (changes, refused) = summary(&planned(&r.ctx(), &r, &all()));
    assert!(changes.is_empty());
    assert_eq!(refused, ["wan-lan "]);
}

/// The default settings with the default `forward` open and another local network, `name`.
fn with_network(name: &str, zone: Option<Value>) -> FakeRouter {
    let mut s = zones_default();
    s[0].2["forward"] = json!("ACCEPT");
    s.extend(zone.map(|z| ("cfg30", "zone", z)));
    let mut i = interfaces();
    let device = format!("br-{name}");
    i.as_array_mut().unwrap().push(json!({"interface": name, "up": true, "proto": "static",
        "device": device, "l3_device": device, "ipv4-address": [{"address": "198.51.100.1", "mask": 24}]}));
    router()
        .uci("firewall", &s)
        .on("network.interface", "dump", json!({ "interface": i }))
}

fn reason(data: &Value) -> &str {
    data["refused"][0]["reason"].as_str().unwrap()
}

#[test]
fn the_default_forward_stays_while_any_zone_needs_it() {
    let guest = json!({"name": "guest", "network": ["guest"], "input": "REJECT"});
    let r = with_network("guest", Some(guest.clone()));
    let data = planned(&r.ctx(), &r, &all());
    assert_eq!(summary(&data), (vec![], vec!["wan-lan ".to_string()]));
    assert!(reason(&data).contains("zone \"guest\"") && !reason(&data).contains("lan\""));
    // With its own forwarding, the question names every zone that keeps the internet.
    let mut fw = zones_default();
    fw[0].2["forward"] = json!("ACCEPT");
    fw.extend([("cfg30", "zone", guest)]);
    fw.push((
        "cfg31",
        "forwarding",
        json!({"src": "guest", "dest": "wan"}),
    ));
    let r = with_network("guest", None).uci("firewall", &fw);
    let e = run(&r.ctx(), &all(), false, &releases).unwrap_err();
    assert!(
        e.to_string().contains("zone \"lan\", zone \"guest\""),
        "{e}"
    );
    assert_eq!(
        summary(&planned(&r.ctx(), &r, &all())).0,
        ["wan-lan  forward=REJECT"]
    );
    // A rule for one port is no internet connection.
    let mut s = zones_default();
    s[0].2["forward"] = json!("ACCEPT");
    s[3] = (
        "cfg04",
        "rule",
        json!({"src": "lan", "dest": "wan", "dest_port": "443", "target": "ACCEPT"}),
    );
    let r = router().uci("firewall", &s);
    assert_eq!(summary(&planned(&r.ctx(), &r, &all())).1, ["wan-lan "]);
    // A local network in no zone.
    let r = with_network("iot", None);
    let data = planned(&r.ctx(), &r, &all());
    assert!(
        reason(&data).contains("\"iot\" in no zone"),
        "{}",
        reason(&data)
    );
}

#[test]
fn rules_for_every_port_are_reported_not_switched_off() {
    let mut s = zones_default();
    s.push((
        "cfg25",
        "rule",
        json!({"name": "VPN", "src": "wan", "target": "ACCEPT"}),
    ));
    s.push((
        "cfg26",
        "rule",
        json!({"name": "All", "src": "wan", "proto": "all", "target": "ACCEPT"}),
    ));
    let r = router().uci("firewall", &s);
    let data = planned(&r.ctx(), &r, &all());
    assert_eq!(
        summary(&data),
        (vec![], vec!["wan-ssh VPN".into(), "wan-ssh All".into()])
    );
    assert!(reason(&data).contains("every port"));
}

#[test]
fn accepted_and_unselected_items_stay() {
    let r = router().uci("firewall", &open_firewall());
    let mut ctx = r.ctx();
    ctx.config.security.accepted = vec!["SSH".into(), "wan-forward".into()];
    let skip = Selection::new(&[], &["wan-web".into()]).unwrap();
    let (changes, refused) = summary(&planned(&ctx, &r, &skip));
    assert_eq!(
        changes,
        ["wan-input wan input=REJECT", "wan-ssh SSH 2 enabled=0"]
    );
    assert_eq!(refused, ["wan-ssh SSH and game", "wan-ssh Office"]);
}

#[test]
fn unsaved_changes_of_others_are_not_saved_along() {
    for r in [
        router().on(
            "uci",
            "changes",
            json!({"changes": {"firewall": [["set"]]}}),
        ),
        router().fails("uci", "changes", 6),
    ] {
        let r = r.uci("firewall", &open_firewall());
        let (changes, refused) = summary(&planned(&r.ctx(), &r, &all()));
        assert!(changes.is_empty());
        assert!(refused.contains(&"wan-ssh SSH".to_string()));
    }
}

#[test]
fn settings_that_changed_while_asking_are_not_touched() {
    let mut other = open_firewall();
    other[2].2["input"] = json!("DROP");
    let mut reads = 0;
    let answers = [open_firewall(), other].map(|s| {
        let f = FakeRouter::new().uci("firewall", &s);
        f.call(&Call::read("uci", "get").arg("config", "firewall"))
            .unwrap()
    });
    let r = router().handle(move |c| {
        (c.method == "get" && c.params["config"] == "firewall").then(|| {
            reads += 1;
            Ok(answers[usize::from(reads > 1)].clone())
        })
    });
    let mut ctx = r.ctx();
    ctx.yes = true;
    let e = run(&ctx, &all(), false, &releases).unwrap_err();
    assert!(e.to_string().contains("in the meantime"), "{e}");
    assert!(r.applied().is_empty());
}

/// Password sign-in is allowed, and this connection is `192.0.2.100` port 50000.
fn ssh(login: &'static str) -> FakeRouter {
    router()
        .uci("dropbear", &[("cfg01", "dropbear", json!({"Port": "22"}))])
        .on("service", "list", service_list(&[]))
        .prints(
            &["sh", "-c", CONNECTION],
            "192.0.2.100 50000 192.0.2.1 22\n",
        )
        .on(
            "log",
            "read",
            json!({"log": [{"time": 1_765_000_000_000u64, "msg": login}]}),
        )
}

const KEY: &str = "dropbear[9]: Pubkey auth succeeded for 'root' with ssh-ed25519 key SHA256:x from 192.0.2.100:50000";

#[test]
fn passwords_are_switched_off_only_for_a_proven_key() {
    let of = |r: &FakeRouter| summary(&planned(&r.ctx(), r, &all()));
    let r = ssh(KEY);
    assert_eq!(
        of(&r).0,
        [
            "ssh-password  PasswordAuth=0",
            "ssh-password  RootPasswordAuth=0"
        ]
    );
    for r in [
        ssh("kernel: nothing"),
        ssh("dropbear[9]: Password auth succeeded for 'root' from 192.0.2.100:50000"),
        // Another connection, another computer, another user.
        ssh("dropbear[9]: Pubkey auth succeeded for 'root' with x key y from 192.0.2.100:50001"),
        ssh("dropbear[9]: Pubkey auth succeeded for 'root' with x key y from 192.0.2.101:50000"),
        ssh("dropbear[9]: Pubkey auth succeeded for 'kid' with x key y from 192.0.2.100:50000"),
        ssh(KEY).prints(&["sh", "-c", ROOT_KEYS], ""),
        ssh(KEY).prints(&["sh", "-c", CONNECTION], "\n"),
    ] {
        let (changes, refused) = of(&r);
        assert!(changes.is_empty(), "{changes:?}");
        assert_eq!(refused, ["ssh-password "]);
    }
}

#[test]
fn https_redirect() {
    let plain = json!({"listen_http": "0.0.0.0:80", "listen_https": "0.0.0.0:443"});
    let r = router().uci("uhttpd", &[("main", "uhttpd", plain)]);
    let of = |ctx: &Ctx, r: &FakeRouter| summary(&planned(ctx, r, &all()));
    assert_eq!(of(&r.ctx(), &r).0, ["web-https main redirect_https=1"]);
    // This connection itself uses http.
    let mut ctx = r.ctx();
    ctx.config =
        Config::parse("[router]\ntransport = 'http'\n[http]\nurl = 'http://192.0.2.1/ubus'")
            .unwrap();
    assert_eq!(of(&ctx, &r), (vec![], vec!["web-https main".to_string()]));
    // https does not answer.
    let r = r.prints(
        &["netstat"],
        "tcp 0 0 0.0.0.0:80 0.0.0.0:* LISTEN 1/uhttpd\n",
    );
    assert_eq!(
        of(&r.ctx(), &r),
        (vec![], vec!["web-https main".to_string()])
    );
}

fn weak_wifi(client: &'static str) -> FakeRouter {
    router()
        .uci(
            "wireless",
            &[
                (
                    "a",
                    "wifi-iface",
                    json!({"ssid": "A", "encryption": "psk-mixed",
                    "key": "SECRETSECRET", "wps_pushbutton": "1"}),
                ),
                (
                    "b",
                    "wifi-iface",
                    json!({"ssid": "B", "encryption": "none"}),
                ),
                (
                    "c",
                    "wifi-iface",
                    json!({"ssid": "C", "encryption": "wep", "key": "SECRETSECRET"}),
                ),
                (
                    "d",
                    "wifi-iface",
                    json!({"ssid": "D", "encryption": "none", "key": "OLDSECRET123"}),
                ),
            ],
        )
        .prints(&["hostapd"], "")
        .prints(
            &["ip", "neigh", "show", "192.0.2.100"],
            "192.0.2.100 dev br-lan lladdr 00:00:5E:00:53:01 REACHABLE\n",
        )
        .on(
            "network.wireless",
            "status",
            json!({"radio0": {"interfaces": [{"ifname": "phy0-ap0"}]}}),
        )
        .on(
            "hostapd.phy0-ap0",
            "get_clients",
            json!({"clients": {client: {}}}),
        )
}

#[test]
fn wifi_is_changed_over_a_cable_only() {
    let r = weak_wifi("00:00:5e:00:53:99");
    let data = planned(&r.ctx(), &r, &all());
    assert!(!data.to_string().contains("SECRET"));
    let (changes, refused) = summary(&data);
    assert_eq!(
        changes,
        [
            "wifi-wps A wps_pushbutton=0",
            "wifi-encryption A encryption=sae-mixed"
        ]
    );
    assert_eq!(
        refused,
        [
            "wifi-encryption B",
            "wifi-encryption C",
            "wifi-encryption D"
        ]
    );

    for r in [
        weak_wifi("00:00:5e:00:53:01"),
        weak_wifi("00:00:5e:00:53:99").prints(&["ip"], ""),
        weak_wifi("00:00:5e:00:53:99").fails("hostapd.phy0-ap0", "get_clients", 4),
        weak_wifi("00:00:5e:00:53:99").fails("network.wireless", "status", 6),
    ] {
        let (changes, refused) = summary(&planned(&r.ctx(), &r, &all()));
        assert!(changes.is_empty(), "{changes:?}");
        assert!(refused.contains(&"wifi-encryption A".to_string()));
    }
    // Without WPA3 in hostapd.
    let r = weak_wifi("00:00:5e:00:53:99").handle_exec(|e| {
        (e.argv[0] == "hostapd").then(|| {
            Ok(crate::router::ExecOutput {
                exit: 1,
                ..Default::default()
            })
        })
    });
    let (changes, _) = summary(&planned(&r.ctx(), &r, &all()));
    assert_eq!(changes[1], "wifi-encryption A encryption=psk2");
}

#[test]
fn a_rollback_stops_and_says_what_was_done() {
    struct Fails(FakeRouter);
    impl crate::apply::Applier for Fails {
        fn apply(&self, r: &dyn Router, c: &ChangeSet) -> Result<()> {
            self.0.apply(r, c)?;
            Err(Error::RolledBack("no answer".into()))
        }
    }
    let r = router().uci("firewall", &open_firewall()).uci(
        "dhcp",
        &[("cfg01", "dnsmasq", json!({"rebind_protection": "0"}))],
    );
    let mut ctx = r.ctx();
    ctx.yes = true;
    ctx.applier = Box::new(Fails(r.clone()));
    let e = run(&ctx, &all(), false, &releases).unwrap_err();
    assert_eq!(e.exit_code(), 8);
    assert_eq!(r.applied().len(), 1);
    assert!(e.to_string().contains("nothing was changed before"), "{e}");
}

#[test]
fn a_vpn_bridged_into_the_lan_is_not_cut_off() {
    let open = || router().uci("firewall", &open_firewall());
    for r in [
        open().on(
            "network.device",
            "status",
            json!({"bridge-members": ["lan1", "tap0"]}),
        ),
        open().fails("network.device", "status", 6),
    ] {
        let (changes, refused) = summary(&planned(&r.ctx(), &r, &all()));
        assert!(changes.is_empty(), "{changes:?}");
        assert!(refused.contains(&"wan-input wan".to_string()));
    }
}
