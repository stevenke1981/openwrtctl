use super::*;
use crate::error::Error;
use crate::testing::FakeRouter;
use serde_json::{Value, json};

const NETSTAT: &str = "Active Internet connections (only servers)\n\
Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name\n\
tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN      1234/dropbear\n\
tcp        0      0 :::80                   :::*                    LISTEN      1500/uhttpd\n\
tcp        0      0 127.0.0.1:9000          0.0.0.0:*               LISTEN      55/ubusd\n\
tcp        0      0 192.0.2.1:53            0.0.0.0:*               LISTEN      60/dnsmasq\n\
udp        0      0 0.0.0.0:68              0.0.0.0:*                           1100/udhcpc\n";

/// What `nft list table inet fw4` shows for the settings below.
const RULESET: &str = "table inet fw4 {
	chain input {
		type filter hook input priority filter; policy drop;
		iifname { \"eth1\" } jump input_wan comment \"!fw4: Handle wan IPv4/IPv6 input traffic\"
		iifname { \"br-lan\" } jump input_lan comment \"!fw4: Handle lan IPv4/IPv6 input traffic\"
	}
	chain forward {
		type filter hook forward priority filter; policy drop;
	}
	chain input_wan {
		jump reject_from_wan
	}
	chain input_lan {
		jump accept_from_lan
	}
}
";

fn router(fw: &[(&str, &str, Value)]) -> FakeRouter {
    let mut all = vec![
        (
            "cfg0",
            "defaults",
            json!({"input": "REJECT", "forward": "REJECT"}),
        ),
        (
            "cfg1",
            "zone",
            json!({"name": "lan", "network": ["lan"], "input": "ACCEPT"}),
        ),
        (
            "cfg2",
            "zone",
            json!({"name": "wan", "network": ["wan"], "input": "REJECT"}),
        ),
    ];
    all.extend(fw.iter().map(|(n, k, v)| (*n, *k, v.clone())));
    FakeRouter::new()
            .prints(&["netstat"], NETSTAT)
            .prints(&["find"], "")
            .prints(&["nft", "list", "table"], RULESET)
            .prints(&["nft", "list", "ruleset"], RULESET)
            .on("uci", "configs", json!({"configs": ["firewall"]}))
            .on("uci", "changes", json!({"changes": {}}))
            .on("service", "get_data", json!({}))
            .uci("firewall", &all)
            .on("network.interface", "dump", json!({"interface": [
                {"interface": "lan", "up": true, "l3_device": "br-lan", "ipv4-address": [{"address": "192.0.2.1", "mask": 24}]},
                {"interface": "wan", "up": true, "l3_device": "eth1", "ipv4-address": [{"address": "198.51.100.7", "mask": 24}],
                 "route": [{"target": "0.0.0.0", "mask": 0, "nexthop": "198.51.100.1"}]}]}))
}

fn find<'a>(o: &'a Outcome, proto: &str, port: u64) -> &'a Value {
    o.data["sockets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["proto"] == proto && s["port"] == port)
        .unwrap()
}

#[test]
fn default_firewall_closes_everything_except_what_a_rule_opens() {
    let r = router(&[(
        "cfg3",
        "rule",
        json!({"name": "Allow-SSH", "src": "wan", "proto": "tcp", "dest_port": "22", "target": "ACCEPT"}),
    )]);
    let o = run(&r.ctx(), &Args {}).unwrap();
    assert_eq!(find(&o, "tcp", 22)["scope"], "internet");
    assert_eq!(find(&o, "tcp", 22)["program"], "dropbear");
    assert_eq!(find(&o, "tcp", 80)["scope"], "lan");
    assert_eq!(find(&o, "tcp", 9000)["scope"], "router_only");
    assert_eq!(find(&o, "tcp", 53)["internet"], "closed");
    assert_eq!(find(&o, "tcp", 53)["bind"], "address");
    assert_eq!(o.exit, 1);
    assert_eq!(
        o.data["sockets"][0]["port"], 22,
        "the exposed one is listed first"
    );
    assert!(o.text.contains("INTERNET"), "{}", o.text);
    assert!(r.writes().is_empty());
}

#[test]
fn nothing_exposed_means_exit_zero_and_ipv6_is_checked_too() {
    let r = router(&[]);
    let o = run(&r.ctx(), &Args {}).unwrap();
    assert_eq!(o.exit, 0, "{}", o.text);
    assert_eq!(find(&o, "tcp", 80)["ipv6"]["verdict"], "closed");
    let r = router(&[(
        "cfg3",
        "rule",
        json!({"name": "v6web", "src": "wan", "proto": "tcp", "dest_port": "80", "family": "ipv6", "target": "ACCEPT"}),
    )]);
    let o = run(&r.ctx(), &Args {}).unwrap();
    assert_eq!(
        find(&o, "tcp", 80)["scope"],
        "internet",
        "the wildcard IPv6 socket is reachable over IPv6"
    );
    assert_eq!(find(&o, "tcp", 80)["ipv4"]["verdict"], "closed");
}

#[test]
fn an_accepted_port_is_listed_but_does_not_need_attention() {
    let r = router(&[(
        "cfg3",
        "rule",
        json!({"src": "wan", "proto": "tcp", "dest_port": "22", "target": "ACCEPT"}),
    )]);
    let mut ctx = r.ctx();
    ctx.config.security.accepted = vec!["tcp/22".into()];
    let o = run(&ctx, &Args {}).unwrap();
    assert_eq!(o.exit, 0);
    assert_eq!(find(&o, "tcp", 22)["accepted"], true);
    assert!(o.text.contains("[accepted]"));
}

#[test]
fn what_cannot_be_read_is_unknown_never_closed() {
    let broken = FakeRouter::new()
        .prints(&["netstat"], NETSTAT)
        .prints(&["find"], "");
    let o = run(&broken.ctx(), &Args {}).unwrap();
    assert_eq!(find(&o, "tcp", 22)["internet"], "unknown");
    assert_eq!(find(&o, "tcp", 9000)["scope"], "router_only");
    assert_eq!(o.exit, 1);
    // custom nft files, or no way to look for them, turn closed into unknown
    let r = router(&[]).prints(&["find"], "/usr/share/nftables.d/ruleset-post/x.nft\n");
    let o = run(&r.ctx(), &Args {}).unwrap();
    assert_eq!(find(&o, "tcp", 22)["internet"], "unknown");
    assert!(
        find(&o, "tcp", 22)["internet_reason"]
            .as_str()
            .unwrap()
            .contains("x.nft")
    );
    let r =
        router(&[]).handle_exec(|e| (e.argv[0] == "find").then(|| Err(Error::failed("no exec"))));
    let o = run(&r.ctx(), &Args {}).unwrap();
    assert_eq!(find(&o, "tcp", 22)["internet"], "unknown");
    // rules that are not loaded are not protection
    let r = router(&[]).prints(&["nft", "list", "ruleset"], "");
    let o = run(&r.ctx(), &Args {}).unwrap();
    assert_eq!(find(&o, "tcp", 22)["internet"], "unknown");
    assert!(
        find(&o, "tcp", 22)["internet_reason"]
            .as_str()
            .unwrap()
            .contains("not running")
    );
}

#[test]
fn a_socket_on_a_lan_address_is_not_called_open_to_the_internet() {
    let r = router(&[(
        "cfg3",
        "rule",
        json!({"src": "wan", "proto": "tcp", "dest_port": "53", "target": "ACCEPT"}),
    )]);
    let o = run(&r.ctx(), &Args {}).unwrap();
    assert_eq!(find(&o, "tcp", 53)["internet"], "restricted");
}

#[test]
fn without_nft_closed_becomes_unknown() {
    let r = router(&[]).handle_exec(|e| {
        (e.argv[0] == "nft").then(|| {
            Ok(crate::router::ExecOutput {
                exit: 127,
                ..Default::default()
            })
        })
    });
    let o = run(&r.ctx(), &Args {}).unwrap();
    assert_eq!(find(&o, "tcp", 22)["internet"], "unknown");
    assert!(
        find(&o, "tcp", 22)["internet_reason"]
            .as_str()
            .unwrap()
            .contains("cannot be read")
    );
    assert_eq!(find(&o, "tcp", 9000)["scope"], "router_only");
    assert_eq!(o.exit, 1);
}

#[test]
fn listing_failure_is_an_error() {
    let e = run(&FakeRouter::new().ctx(), &Args {}).unwrap_err();
    assert_eq!(e.exit_code(), 1);
}

fn reason(o: &Outcome) -> String {
    find(o, "tcp", 22)["internet_reason"]
        .as_str()
        .unwrap()
        .to_string()
}

#[test]
fn rules_in_other_tables_make_the_verdict_unknown() {
    let docker = format!(
        "{RULESET}table ip nat {{\n\tchain PREROUTING {{\n\t\ttype nat hook prerouting priority dstnat; policy accept;\n\t}}\n}}\n"
    );
    let o = run(
        &router(&[])
            .prints(
                &["nft", "list", "ruleset"],
                Box::leak(docker.into_boxed_str()),
            )
            .ctx(),
        &Args {},
    )
    .unwrap();
    assert_eq!(find(&o, "tcp", 22)["internet"], "unknown");
    assert!(reason(&o).contains("table ip nat"), "{}", reason(&o));
    assert_eq!(foreign_hooks(RULESET), Vec::<String>::new());
    // a table that only forwards does not reach the router
    assert!(foreign_hooks("table ip filter {\n\tchain FORWARD {\n\t\ttype filter hook forward priority 0;\n\t}\n}\n").is_empty());
}

#[test]
fn saved_settings_are_not_the_running_rules() {
    // settings that were changed but not committed
    let r = router(&[]).on(
        "uci",
        "changes",
        json!({"changes": {"firewall": [["set", "x", "y"]]}}),
    );
    let o = run(&r.ctx(), &Args {}).unwrap();
    assert_eq!(find(&o, "tcp", 22)["internet"], "unknown");
    assert!(reason(&o).contains("not saved yet"), "{}", reason(&o));
    // the changes cannot be looked up
    let r = router(&[]).fails("uci", "changes", 6);
    let o = run(&r.ctx(), &Args {}).unwrap();
    assert!(reason(&o).contains("unsaved changes"), "{}", reason(&o));
    // a rule the running firewall has and the settings do not
    let extra = RULESET.replace(
        "jump reject_from_wan",
        "tcp dport 22 accept comment \"!fw4: Old SSH\"\n\t\tjump reject_from_wan",
    );
    let r = router(&[]).prints(
        &["nft", "list", "ruleset"],
        Box::leak(extra.into_boxed_str()),
    );
    let o = run(&r.ctx(), &Args {}).unwrap();
    assert_eq!(find(&o, "tcp", 22)["internet"], "unknown");
    assert!(reason(&o).contains("Old SSH"), "{}", reason(&o));
}

#[test]
fn a_rule_installed_by_a_service_counts() {
    let r = router(&[]).on(
            "service",
            "get_data",
            json!({"ssh-helper": {"firewall": [
                {"type": "rule", "src": "wan", "proto": "tcp", "dest_port": "22", "target": "ACCEPT"}]}}),
        );
    let o = run(&r.ctx(), &Args {}).unwrap();
    assert_eq!(find(&o, "tcp", 22)["internet"], "unknown", "{}", o.text);
}
