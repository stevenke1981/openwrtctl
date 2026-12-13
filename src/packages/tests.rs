use super::*;
use crate::testing::FakeRouter;

#[test]
fn package_names() {
    for good in ["tcpdump", "luci-app-x", "libstdcpp6", "6in4", "a.b+c_d"] {
        check_name(good).unwrap();
    }
    for bad in ["", "-F", "a b", "a;b", "../x", "a*", "$(x)", "a/b", "@x"] {
        assert!(check_name(bad).is_err(), "{bad}");
    }
}

#[test]
fn essential_packages() {
    for name in [
        "base-files",
        "busybox",
        "dropbear",
        "kernel",
        "libc",
        "libubox20240329",
        "firewall4",
    ] {
        assert!(essential(name, Transport::Ssh), "{name}");
    }
    for name in ["tcpdump", "luci", "libubox-lua", "kmod-tun"] {
        assert!(!essential(name, Transport::Ssh), "{name}");
    }
    assert!(!essential("uhttpd", Transport::Ssh));
    assert!(essential("uhttpd", Transport::Http));
}

#[test]
fn changes_with_opkg() {
    let r = FakeRouter::new()
        .prints(&["sh"], "/bin/opkg\n")
        .prints(
            &["cat", "/rom/usr/lib/opkg/status"],
            "Package: dnsmasq\nStatus: install user installed\n\nPackage: busybox\nStatus: install user installed\n\nPackage: libfoo1\nABIVersion: 1\nStatus: install ok installed\n",
        )
        .prints(
            &["cat", "/usr/lib/opkg/status"],
            "Package: dnsmasq-full\nStatus: install user installed\n\nPackage: libnettle8\nStatus: install ok installed\nAuto-Installed: yes\n\nPackage: libfoo2\nABIVersion: 2\nStatus: install user installed\n",
        );
    let c = changes(&r).unwrap();
    assert_eq!(c.added, ["dnsmasq-full"]);
    // busybox is gone from the (odd) database, but an image without it must never be ordered.
    assert_eq!(c.removed, ["dnsmasq"]);
}

#[test]
fn changes_with_apk() {
    let r = FakeRouter::new()
        .prints(&["sh"], "/usr/bin/apk\n")
        .prints(&["cat", "/rom/etc/apk/world"], "base-files\nluci\nppp\n")
        .prints(&["cat", "/etc/apk/world"], "base-files\ntcpdump\n")
        .prints(&["apk", "--no-network", "query"], r#"[{"name": "luci"}]"#);
    let c = changes(&r).unwrap();
    assert_eq!(c.added, ["tcpdump"]);
    assert_eq!(c.removed, ["ppp"], "luci is still there as a dependency");
}

#[test]
fn an_unreadable_database_is_not_an_empty_list() {
    let r = FakeRouter::new().prints(&["sh"], "/usr/bin/apk\n");
    assert!(changes(&r).is_err());
    let r = r.prints(&["cat"], "");
    assert!(changes(&r).is_err());
    assert!(Manager::detect(&FakeRouter::new()).is_err());
}

#[test]
fn opkg_plan_follows_dependencies() {
    let r = FakeRouter::new()
        .prints(&["opkg", "list-installed"], "libc - 1.2\n")
        .handle_exec(|e| {
            let text = match e.argv.get(4)?.as_str() {
                "tcpdump" => {
                    "Package: tcpdump\nVersion: 4\nDepends: libc, libpcap1, virtual-x\nSize: 300000\n\n"
                }
                "libpcap1" => "Package: libpcap1\nVersion: 1\nDepends: libc\nSize: 100000\n\n",
                _ => "",
            };
            Some(Ok(crate::router::ExecOutput {
                stdout: text.into(),
                ..Default::default()
            }))
        });
    let p = Manager::Opkg.plan(&r, &["tcpdump".into()]).unwrap();
    assert_eq!(p.new.len(), 2);
    assert_eq!(p.bytes, 400_000);
    let e = Manager::Opkg.plan(&r, &["nothing".into()]).unwrap_err();
    assert!(e.to_string().contains("pkg update"), "{e}");
    assert!(r.writes().is_empty());
}

#[test]
fn apk_upgrades_show_both_versions() {
    let r = FakeRouter::new()
        .prints(
            &["apk", "--no-network", "query"],
            r#"[{"name": "curl", "version": "8.1"}, {"name": "a", "version": "1"}]"#,
        )
        .handle_exec(|e| {
            e.argv.iter().any(|a| a == "--upgradable").then(|| {
                Ok(crate::router::ExecOutput {
                    stdout: br#"[{"name": "curl", "version": "8.2"}]"#.to_vec(),
                    ..Default::default()
                })
            })
        });
    let u = Manager::Apk.upgradable(&r).unwrap();
    assert_eq!(u.len(), 1);
    assert_eq!(u[0].version, "8.1");
    assert_eq!(u[0].available.as_deref(), Some("8.2"));
}

#[test]
fn packages_that_cut_connections() {
    for name in [
        "wpad-basic-mbedtls",
        "wpad-openssl",
        "hostapd-common",
        "dnsmasq",
        "dnsmasq-full",
        "odhcpd-ipv6only",
        "kmod-mt7915e",
        "kmod-ath10k-ct",
        "kmod-r8169",
        "kmod-igc",
        "kmod-dsa-mt7530",
        "kmod-mac80211",
        "kmod-usb-net-rndis",
    ] {
        assert!(cuts_connection(name).is_some(), "{name}");
    }
    for name in [
        "tcpdump",
        "kmod-tun",
        "kmod-usb-storage",
        "luci",
        "kmod-fs-ext4",
    ] {
        assert!(cuts_connection(name).is_none(), "{name}");
    }
}

#[test]
fn a_removal_apk_does_not_describe_is_refused() {
    for answer in [
        "",
        "OK: 20 MiB in 100 packages\n",
        "(1/1) Removing tcpdump (4.99)\n",
    ] {
        let r = FakeRouter::new().prints(&["apk", "del", "--simulate"], answer);
        let e = Manager::Apk.removal(&r, &["tcpdump".into()]).unwrap_err();
        assert!(e.to_string().contains("cannot be checked"), "{e}");
    }
    let r = FakeRouter::new().prints(
        &["apk", "del", "--simulate"],
        "(1/2) Purging tcpdump (4.99)\n(2/2) Purging libpcap1 (1.10)\n",
    );
    let gone = Manager::Apk.removal(&r, &["tcpdump".into()]).unwrap();
    assert_eq!(gone, ["tcpdump", "libpcap1"]);
    let e = Manager::Apk
        .removal(&r, &["tcpdump".into(), "curl".into()])
        .unwrap_err();
    assert!(e.to_string().contains("curl"), "{e}");
}
