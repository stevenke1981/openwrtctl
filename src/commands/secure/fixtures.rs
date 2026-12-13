//! A router with OpenWrt's default settings for the tests of this package.
use super::facts::{ACCOUNTS, FIREWALL, ROOT_KEYS, STARTUP};
use crate::testing::FakeRouter;
use serde_json::{Value, json};

pub type Sections = Vec<(&'static str, &'static str, Value)>;

pub fn zones_default() -> Sections {
    vec![
        (
            "cfg01",
            "defaults",
            json!({"input": "REJECT", "output": "ACCEPT", "forward": "REJECT"}),
        ),
        (
            "cfg02",
            "zone",
            json!({"name": "lan", "network": ["lan"], "input": "ACCEPT",
            "output": "ACCEPT", "forward": "ACCEPT"}),
        ),
        (
            "cfg03",
            "zone",
            json!({"name": "wan", "network": ["wan", "wan6"], "input": "REJECT",
            "output": "ACCEPT", "forward": "DROP", "masq": "1"}),
        ),
        ("cfg04", "forwarding", json!({"src": "lan", "dest": "wan"})),
        (
            "cfg05",
            "rule",
            json!({"name": "Allow-DHCP-Renew", "src": "wan", "proto": "udp",
            "dest_port": "68", "target": "ACCEPT", "family": "ipv4"}),
        ),
        (
            "cfg06",
            "rule",
            json!({"name": "Allow-Ping", "src": "wan", "proto": "icmp",
            "icmp_type": "echo-request", "family": "ipv4", "target": "ACCEPT"}),
        ),
        (
            "cfg07",
            "rule",
            json!({"name": "Allow-IPSec-ESP", "src": "wan", "dest": "lan",
            "proto": "esp", "target": "ACCEPT"}),
        ),
        (
            "cfg08",
            "rule",
            json!({"name": "Allow-ISAKMP", "src": "wan", "dest": "lan",
            "dest_port": "500", "proto": "udp", "target": "ACCEPT"}),
        ),
    ]
}

pub fn interfaces() -> Value {
    let default = |target: &str| json!([{"target": target, "mask": 0}]);
    json!([
        {"interface": "loopback", "up": true, "proto": "static", "device": "lo", "l3_device": "lo",
         "ipv4-address": [{"address": "127.0.0.1", "mask": 8}]},
        {"interface": "lan", "up": true, "proto": "static", "device": "br-lan",
         "l3_device": "br-lan", "ipv4-address": [{"address": "192.0.2.1", "mask": 24}],
         "ipv6-prefix-assignment": [{"address": "2001:db8:1::", "mask": 60,
            "local-address": {"address": "2001:db8:1::1", "mask": 60}}]},
        {"interface": "wan", "up": true, "proto": "pppoe", "device": "eth1",
         "l3_device": "pppoe-wan", "ipv4-address": [{"address": "203.0.113.9", "mask": 32}],
         "route": default("0.0.0.0")},
        {"interface": "wan6", "up": true, "proto": "dhcpv6", "device": "eth1",
         "l3_device": "eth1", "route": default("::")},
    ])
}

/// `nft list ruleset` for the settings above.
pub const RULESET: &str = r#"table inet fw4 {
	chain input {
		type filter hook input priority filter; policy drop;
		iif "lo" accept comment "!fw4: Accept traffic from loopback"
		ct state vmap { established : accept, related : accept } comment "!fw4: Handle inbound flows"
		iifname "br-lan" jump input_lan comment "!fw4: Handle lan IPv4/IPv6 input traffic"
		iifname { "eth1", "pppoe-wan" } jump input_wan comment "!fw4: Handle wan IPv4/IPv6 input traffic"
		jump handle_reject
	}

	chain forward {
		type filter hook forward priority filter; policy drop;
		iifname "br-lan" jump forward_lan comment "!fw4: Handle lan IPv4/IPv6 forward traffic"
		iifname { "eth1", "pppoe-wan" } jump forward_wan comment "!fw4: Handle wan IPv4/IPv6 forward traffic"
		jump handle_reject
	}

	chain handle_reject {
		meta l4proto tcp reject with tcp reset comment "!fw4: Reject TCP traffic"
		reject comment "!fw4: Reject any other traffic"
	}

	chain input_lan {
		jump accept_from_lan
	}

	chain input_wan {
		meta nfproto ipv4 udp dport 68 counter packets 0 bytes 0 accept comment "!fw4: Allow-DHCP-Renew"
		icmp type echo-request counter packets 9 bytes 9 accept comment "!fw4: Allow-Ping"
		jump reject_from_wan
	}

	chain forward_wan {
		meta l4proto esp counter packets 0 bytes 0 jump accept_to_lan comment "!fw4: Allow-IPSec-ESP"
		udp dport 500 counter packets 0 bytes 0 jump accept_to_lan comment "!fw4: Allow-ISAKMP"
		jump drop_to_wan
	}
}
"#;

const NETSTAT: &str = "Proto Recv-Q Send-Q Local Address Foreign Address State PID/Program name
tcp 0 0 0.0.0.0:22 0.0.0.0:* LISTEN 10/dropbear
tcp 0 0 0.0.0.0:80 0.0.0.0:* LISTEN 11/uhttpd
tcp 0 0 0.0.0.0:443 0.0.0.0:* LISTEN 11/uhttpd
udp 0 0 0.0.0.0:53 0.0.0.0:* 12/dnsmasq
";

pub fn board(version: &str) -> Value {
    json!({"hostname": "OpenWrt", "model": "Test", "release":
        {"distribution": "OpenWrt", "version": version}})
}

/// Everything is readable and nothing is wrong.
pub fn router() -> FakeRouter {
    let configs = [
        "firewall", "network", "dropbear", "uhttpd", "wireless", "dhcp", "system",
    ];
    FakeRouter::new()
        .on("system", "board", board("25.12.6"))
        .on(
            "network.interface",
            "dump",
            json!({"interface": interfaces()}),
        )
        .on(
            "network.device",
            "status",
            json!({"type": "bridge", "bridge-members": ["lan1"]}),
        )
        .on("uci", "configs", json!({ "configs": configs }))
        .on("uci", "changes", json!({"changes": {}}))
        .on("service", "get_data", json!({}))
        .on("service", "list", service_list(&["-s", "-g"]))
        .on(
            "log",
            "read",
            json!({"log": [{"time": 1_765_000_000_000u64, "msg": "kernel: up"}]}),
        )
        .uci("firewall", &zones_default())
        .uci(
            "network",
            &[("lan", "interface", json!({"proto": "static"}))],
        )
        .uci(
            "dropbear",
            &[(
                "cfg01",
                "dropbear",
                json!({"PasswordAuth": "0",
            "RootPasswordAuth": "0", "Port": "22"}),
            )],
        )
        .uci(
            "uhttpd",
            &[(
                "main",
                "uhttpd",
                json!({"listen_http": ["0.0.0.0:80"],
            "listen_https": ["0.0.0.0:443"], "redirect_https": "1"}),
            )],
        )
        .uci(
            "wireless",
            &[
                ("radio0", "wifi-device", json!({"type": "mac80211"})),
                (
                    "default_radio0",
                    "wifi-iface",
                    json!({"device": "radio0", "mode": "ap",
                "ssid": "Home", "network": "lan", "encryption": "sae-mixed",
                "key": "correct horse battery"}),
                ),
            ],
        )
        .uci(
            "dhcp",
            &[("cfg01", "dnsmasq", json!({"rebind_protection": "1"}))],
        )
        .prints(&["netstat"], NETSTAT)
        .prints(&["nft"], RULESET)
        .prints(&["sh", "-c", FIREWALL], "fw4\nfw3\n")
        .prints(
            &["sh", "-c", ACCOUNTS],
            "0:set:root:/bin/ash\n1:locked:daemon:/bin/false\n",
        )
        .prints(&["sh", "-c", ROOT_KEYS], "ssh-ed25519 AAAAC3 me@laptop\n")
        .handle_exec(|e| {
            let marker = e.argv.get(4)?;
            (e.argv.get(2).map(String::as_str) == Some(STARTUP)).then(|| {
                let text = format!("{marker} /etc/rc.local\n# comment\nexit 0\n\n");
                Ok(crate::router::ExecOutput {
                    stdout: text.into_bytes(),
                    ..Default::default()
                })
            })
        })
}

pub fn service_list(dropbear: &[&str]) -> Value {
    let mut command = vec!["/usr/sbin/dropbear", "-F", "-p", "22"];
    command.extend(dropbear);
    json!({"dropbear": {"instances": {"instance1": {"running": true, "command": command}}}})
}
