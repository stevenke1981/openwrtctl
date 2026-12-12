//! Output formats of `opkg` (21.02 to 24.10) and `apk` 3 (25.12).
use super::Package;
use crate::error::{Error, Result};
use crate::model::{number, text};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// `name - version - description`, as `opkg list`, `find` and `list-installed` print it.
pub fn opkg_list(text: &str) -> Vec<Package> {
    let line = |l: &str| {
        let mut parts = l.splitn(3, " - ");
        let (name, version) = (parts.next()?, parts.next()?);
        // A description can continue on the next lines, which are indented.
        if name.is_empty() || name.contains(char::is_whitespace) {
            return None;
        }
        Some(Package {
            name: name.to_string(),
            version: version.trim().to_string(),
            description: parts.next().unwrap_or_default().trim().to_string(),
            ..Default::default()
        })
    };
    text.lines().filter_map(line).collect()
}

/// `name - installed - available`, as `opkg list-upgradable` prints it.
pub fn opkg_upgradable(text: &str) -> Vec<Package> {
    let mut found = opkg_list(text);
    for p in &mut found {
        p.available = Some(std::mem::take(&mut p.description));
        p.installed = true;
    }
    found
}

/// `Key: value` records separated by empty lines, as in `/usr/lib/opkg/status`.
pub fn opkg_records(text: &str) -> Vec<BTreeMap<String, String>> {
    let mut all = vec![BTreeMap::new()];
    for line in text.lines() {
        if line.trim().is_empty() {
            all.push(BTreeMap::new());
        } else if !line.starts_with(char::is_whitespace)
            && let Some((key, value)) = line.split_once(':')
            && let Some(record) = all.last_mut()
        {
            record.insert(key.to_string(), value.trim().to_string());
        }
    }
    all.retain(|r: &BTreeMap<String, String>| r.contains_key("Package"));
    all
}

/// Name without the ABI version that OpenWrt appends to library packages. The suffix changes with
/// every release, the name does not.
fn plain_name(record: &BTreeMap<String, String>) -> String {
    let name = &record["Package"];
    record
        .get("ABIVersion")
        .filter(|a| !a.is_empty())
        .and_then(|a| name.strip_suffix(a.as_str()))
        .filter(|n| !n.is_empty())
        .unwrap_or(name)
        .to_string()
}

/// Installed packages of a status file: name and whether it was only installed as a dependency.
pub fn opkg_status(text: &str) -> BTreeMap<String, bool> {
    opkg_records(text)
        .iter()
        .filter(|r| {
            r.get("Status")
                .is_some_and(|s| s.split_whitespace().last() == Some("installed"))
        })
        .map(|r| {
            let automatic = r.get("Auto-Installed").is_some_and(|a| a == "yes");
            (plain_name(r), automatic)
        })
        .collect()
}

/// `libc, libpcap1 (>= 1.0), kmod-x` without the versions.
pub fn opkg_depends(value: &str) -> Vec<String> {
    let name = |d: &str| d.split_whitespace().next().map(str::to_string);
    value.split(',').filter_map(name).collect()
}

/// The packages below `What depends on root set`: `\tname version\tdepends on other`.
pub fn opkg_dependents(text: &str) -> Vec<String> {
    let below = text
        .lines()
        .skip_while(|l| !l.starts_with("What depends on"))
        .skip(1);
    let name = |l: &str| l.split_whitespace().next().map(str::to_string);
    below.filter_map(name).collect()
}

/// `apk query --format json`.
pub fn apk_query(output: &str) -> Result<Vec<(Package, Value)>> {
    if output.trim().is_empty() {
        return Ok(vec![]);
    }
    let v: Value = serde_json::from_str(output)
        .map_err(|e| Error::failed(format!("apk answered with something else than JSON: {e}")))?;
    let package = |v: &Value| Package {
        name: text(v, "name"),
        version: text(v, "version"),
        description: text(v, "description"),
        installed: v["status"]
            .as_array()
            .is_some_and(|s| s.iter().any(|s| s == "installed")),
        bytes: number(v, "installed-size"),
        available: None,
    };
    Ok(v.as_array()
        .into_iter()
        .flatten()
        .map(|v| (package(v), v.clone()))
        .filter(|(p, _)| !p.name.is_empty())
        .collect())
}

/// Names in `/etc/apk/world`, without version limits; entries that exclude a package start with
/// `!`.
pub fn apk_world(text: &str) -> BTreeSet<String> {
    text.split_whitespace()
        .filter(|w| !w.starts_with('!'))
        .filter_map(|w| w.split(['@', '~', '<', '>', '=']).next())
        .filter(|w| !w.is_empty())
        .map(str::to_string)
        .collect()
}

/// `(1/3) Purging name (1.2-r3)` lines of `apk del --simulate`.
pub fn apk_purged(text: &str) -> Vec<String> {
    let name = |l: &str| {
        let rest = l.split_once("Purging ")?.1;
        rest.split_whitespace().next().map(str::to_string)
    };
    text.lines().filter_map(name).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opkg_lists() {
        let p = opkg_list(
            "tcpdump - 4.99.4-1 - Network monitoring - and more\n second line\nbase-files - 1637~abc\n",
        );
        assert_eq!(p.len(), 2);
        assert_eq!(p[0].description, "Network monitoring - and more");
        assert_eq!(p[1].version, "1637~abc");
        let u = opkg_upgradable("curl - 8.6.0-1 - 8.12.1-r1\n");
        assert_eq!(u[0].version, "8.6.0-1");
        assert_eq!(u[0].available.as_deref(), Some("8.12.1-r1"));
    }

    #[test]
    fn opkg_status_file() {
        let s = opkg_status(
            "Package: libubox20240329\nABIVersion: 20240329\nStatus: install ok installed\nAuto-Installed: yes\nConffiles:\n /etc/x 00\n\nPackage: tcpdump\nStatus: install user installed\n\nPackage: gone\nStatus: deinstall ok not-installed\n",
        );
        let names: Vec<_> = s.iter().map(|(n, a)| (n.as_str(), *a)).collect();
        assert_eq!(names, [("libubox", true), ("tcpdump", false)]);
        assert_eq!(
            opkg_depends("libc, libpcap1 (>= 1.0)"),
            ["libc", "libpcap1"]
        );
        assert_eq!(
            opkg_dependents(
                "Root set:\n  libpcap1\nWhat depends on root set\n\ttcpdump 4.99\tdepends on libpcap1\n"
            ),
            ["tcpdump"]
        );
    }

    #[test]
    fn apk_formats() {
        let q = apk_query(
            r#"[{"name": "tcpdump", "version": "4.99.5-r1", "installed-size": 700000, "status": ["installed"]}, {"name": "x", "version": "1"}]"#,
        )
        .unwrap();
        assert!(q[0].0.installed && !q[1].0.installed);
        assert_eq!(q[0].0.bytes, Some(700_000));
        assert!(apk_query("").unwrap().is_empty());
        assert!(apk_query("ERROR: x").is_err());
        let w: Vec<_> = apk_world("luci\ncurl>=8\n!dnsmasq\nfoo@extra=1\n")
            .into_iter()
            .collect();
        assert_eq!(w, ["curl", "foo", "luci"]);
        assert_eq!(
            apk_purged("(1/2) Purging luci (26.1)\n(2/2) Purging rpcd (2025-r1)\nOK: 20 MiB"),
            ["luci", "rpcd"]
        );
    }
}
