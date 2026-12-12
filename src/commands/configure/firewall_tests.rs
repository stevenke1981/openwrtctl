use super::*;
use crate::testing::FakeRouter;
use clap::Parser;
use serde_json::json;

#[derive(Parser)]
struct Cli {
    #[command(flatten)]
    args: Args,
}

fn router() -> FakeRouter {
    FakeRouter::new()
        .on("network.interface", "dump", lan::tests::dump())
        .uci(
            "dhcp",
            &[("cfg05", "host", json!({"name": "nas", "ip": "192.0.2.10"}))],
        )
        .uci(
            "firewall",
            &[
                ("cfg01", "defaults", json!({"input": "REJECT"})),
                (
                    "cfg02",
                    "zone",
                    json!({"name": "lan", "network": ["lan"], "input": "ACCEPT"}),
                ),
                (
                    "cfg03",
                    "zone",
                    json!({"name": "wan", "network": ["wan", "wan6"], "masq": "1"}),
                ),
                ("cfg04", "forwarding", json!({"src": "lan", "dest": "wan"})),
                (
                    "cfg05",
                    "redirect",
                    json!({"name": "web", "src": "wan", "proto": "tcp", "src_dport": "8000-8010",
                           "dest_ip": "192.0.2.10", "dest": "lan", "target": "DNAT"}),
                ),
                (
                    "cfg06",
                    "redirect",
                    json!({"name": "some", "src": "wan", "src_dport": "22",
                           "src_ip": "203.0.113.0/24", "dest_ip": "192.0.2.10"}),
                ),
                (
                    "cfg07",
                    "redirect",
                    json!({"name": "off", "enabled": "0", "src_dport": "9000"}),
                ),
                (
                    "cfg08",
                    "rule",
                    json!({"name": "VPN", "src": "wan", "proto": "udp", "dest_port": "51820",
                           "target": "ACCEPT"}),
                ),
                (
                    "cfg09",
                    "rule",
                    json!({"name": "Twin", "src": "wan", "target": "DROP"}),
                ),
                (
                    "cfg0a",
                    "rule",
                    json!({"name": "Twin", "src": "lan", "target": "DROP"}),
                ),
            ],
        )
}

fn go(r: &FakeRouter, line: &str) -> Result<Outcome> {
    let mut ctx = r.ctx();
    ctx.yes = true;
    let words = std::iter::once("firewall").chain(line.split_whitespace());
    let cli = Cli::try_parse_from(words).map_err(|e| Error::Usage(e.to_string()))?;
    run(&ctx, &cli.args)
}

#[test]
fn a_forward_names_the_zone_and_warns_about_the_internet() {
    let r = router();
    let o = go(
        &r,
        "forward add --name x --proto tcpudp --port 443 --to 192.0.2.10:8443",
    )
    .unwrap();
    assert!(o.text.contains("EVERYBODY ON THE INTERNET"), "{}", o.text);
    let wanted = UciOp::add(
        "firewall",
        "redirect",
        None,
        vec![
            ("name", "x".into()),
            ("target", "DNAT".into()),
            ("src", "wan".into()),
            ("family", "ipv4".into()),
            ("proto", vec!["tcp".to_string(), "udp".into()].into()),
            ("src_dport", "443".into()),
            ("dest", "lan".into()),
            ("dest_ip", "192.0.2.10".into()),
            ("dest_port", "8443".into()),
        ],
    );
    assert_eq!(r.applied()[0].ops, [wanted]);
    let limited = "forward add --name y --proto tcp --port 444 --to 192.0.2.11 --from 203.0.113.5";
    let o = go(&r, limited).unwrap();
    assert!(
        !o.text.contains("EVERYBODY") && o.text.contains("no fixed lease"),
        "{}",
        o.text
    );
    let o = go(
        &r,
        "forward add --name z --proto tcp --port 444 --from 0.0.0.0/0",
    )
    .unwrap();
    assert!(
        o.text.contains("EVERYBODY") && o.text.contains("router itself"),
        "{}",
        o.text
    );
}

#[test]
fn duplicates_and_overlaps_are_refused() {
    let r = router();
    for bad in [
        "forward add --name web --proto tcp --port 1 --to 192.0.2.10",
        "forward add --name x --proto tcp --port 8005 --to 192.0.2.11",
        "forward add --name x --proto tcpudp --port 7000-8000 --to 192.0.2.11",
        "forward add --name x --proto udp --port 22 --to 192.0.2.11",
        "forward add --name x --proto udp --port 22 --to 192.0.2.11 --from 203.0.113.9",
    ] {
        assert_eq!(go(&r, bad).unwrap_err().exit_code(), 1, "{bad}");
    }
    assert!(r.applied().is_empty());
    for good in [
        "forward add --name x --proto udp --port 8005 --to 192.0.2.11",
        "forward add --name x --proto tcp --port 9000 --to 192.0.2.11",
        "forward add --name x --proto tcp --port 22 --to 192.0.2.11 --from 198.51.100.0/24",
    ] {
        go(&r, good).unwrap();
    }
    let vpn = go(
        &r,
        "forward add --name x --proto udp --port 51820 --to 192.0.2.10",
    )
    .unwrap();
    assert!(vpn.text.contains("its own service stops"), "{}", vpn.text);
}

#[test]
fn impossible_targets_are_refused() {
    let r = router();
    for bad in [
        "--to 203.0.113.1",
        "--to 198.51.100.9",
        "--to 192.0.2.1",
        "--to fd00::9",
        "--to nas",
        "--to 192.0.2.10:99999",
        "--from 2001:db8::/32",
        "--from nobody",
    ] {
        let line = format!("forward add --name x --proto tcp --port 80 {bad}");
        assert!(go(&r, &line).is_err(), "{bad}");
    }
    assert!(go(&r, "forward add --name x --proto icmp --port 80").is_err());
    assert!(
        go(
            &r,
            "forward add --name x --proto tcp --port 80-90 --to 192.0.2.10:80"
        )
        .is_err()
    );
    assert!(r.applied().is_empty());
}

#[test]
fn removing_needs_one_match() {
    let r = router();
    go(&r, "forward remove web").unwrap();
    assert_eq!(r.applied()[0].ops, [UciOp::remove("firewall", "cfg05")]);
    let e = go(&r, "rule remove Twin").unwrap_err().to_string();
    assert!(e.contains("cfg09, cfg0a"), "{e}");
    go(&r, "rule disable cfg0a").unwrap();
    assert_eq!(
        r.applied()[1].ops,
        [UciOp::set("firewall", "cfg0a", "enabled", "0")]
    );
    assert!(go(&r, "forward remove VPN").is_err());
}

#[test]
fn rules_are_checked_and_warned_about() {
    let r = router();
    let o = go(
        &r,
        "rule add --name ssh --target accept --proto tcp --port 22",
    )
    .unwrap();
    assert!(
        o.text.contains("EVERYBODY") && o.text.contains("the router itself"),
        "{}",
        o.text
    );
    let o = go(
        &r,
        "rule add --name v6 --target accept --dest lan --to 2001:db8::5 --from 2001:db8:1::/48",
    );
    assert!(!o.unwrap().text.contains("EVERYBODY"));
    let UciOp::Add { options, .. } = &r.applied()[1].ops[0] else {
        panic!()
    };
    assert!(options.contains(&("family".into(), "ipv6".into())));
    for bad in [
        "rule add --name VPN --target drop",
        "rule add --name x --target accept --src dmz",
        "rule add --name x --target accept --proto icmp --port 1",
        "rule add --name x --target accept --from 192.0.2.1 --to 2001:db8::1",
        "rule add --name x --target accept --proto udp --port 51820",
    ] {
        assert!(go(&r, bad).is_err(), "{bad}");
    }
}

#[test]
fn the_overview_shows_what_is_open() {
    let o = go(&router(), "show").unwrap();
    for part in ["wan everybody", "wan 203.0.113.0/24", "off", "lan", "VPN"] {
        assert!(o.text.contains(part), "{part}: {}", o.text);
    }
    assert!(router().writes().is_empty());
}
