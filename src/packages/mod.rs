//! The package manager of the router: `opkg` up to 24.10, `apk` from 25.12.
pub mod parse;

use crate::config::Transport;
use crate::error::{Error, Result};
use crate::router::{Exec, Router};
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Manager {
    Opkg,
    Apk,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Package {
    pub name: String,
    pub version: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub description: String,
    pub installed: bool,
    /// The newer version, when one was looked for.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub available: Option<String>,
    /// Flash space: installed size with `apk`, size of the compressed package with `opkg`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
}

/// What installing would add.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Plan {
    pub new: Vec<Package>,
    pub bytes: u64,
    /// Packages whose size the package lists do not give.
    pub unknown_size: Vec<String>,
}

/// Packages that differ from the firmware image.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Changes {
    /// Installed by the user, without automatic dependencies.
    pub added: Vec<String>,
    /// Part of the image but removed since.
    pub removed: Vec<String>,
}

pub fn check_name(name: &str) -> Result<()> {
    let inner = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+');
    let first = name.bytes().next();
    if name.len() <= 100
        && first.is_some_and(|b| b.is_ascii_alphanumeric())
        && name.bytes().all(inner)
    {
        Ok(())
    } else {
        Err(Error::Usage(format!("{name:?} is not a package name")))
    }
}

/// Packages without which the router does not boot or cannot be reached any more.
const ESSENTIAL: [&str; 34] = [
    "apk",
    "apk-mbedtls",
    "apk-openssl",
    "base-files",
    "busybox",
    "ca-bundle",
    "dropbear",
    "firewall",
    "firewall4",
    "fstools",
    "fwtool",
    "getrandom",
    "jshn",
    "jsonfilter",
    "kernel",
    "libc",
    "libgcc",
    "libpthread",
    "logd",
    "mtd",
    "netifd",
    "nftables-json",
    "nftables-nojson",
    "openwrt-keyring",
    "opkg",
    "procd",
    "procd-seccomp",
    "procd-ujail",
    "ubi-utils",
    "ubox",
    "ubus",
    "ubusd",
    "uci",
    "usign",
];
/// Libraries of the programs above; the name is followed by an ABI version.
const ESSENTIAL_LIBRARIES: [&str; 8] = [
    "libblobmsg-json",
    "libgcc",
    "libjson-script",
    "libnl-tiny",
    "libubox",
    "libubus",
    "libuci",
    "libuclient",
];
const ESSENTIAL_HTTP: [&str; 5] = [
    "luci-base",
    "rpcd",
    "uhttpd",
    "uhttpd-mod-ubus",
    "rpcd-mod-file",
];

/// Whether the router needs this package to boot or to stay reachable for us.
pub fn essential(name: &str, transport: Transport) -> bool {
    let library = |l: &&str| {
        name.strip_prefix(*l)
            .is_some_and(|abi| abi.bytes().all(|b| b.is_ascii_digit() || b == b'-'))
    };
    ESSENTIAL.contains(&name)
        || ESSENTIAL_LIBRARIES.iter().any(library)
        || (transport == Transport::Http && ESSENTIAL_HTTP.contains(&name))
}

/// Packages whose removal cuts connections to the router or through it, now or at the next
/// start: Wi-Fi, addresses for the devices, and the drivers of ports and radios.
const CONNECTING: [(&str, &str); 4] = [
    ("wpad", "Wi-Fi with a password needs it"),
    ("hostapd", "Wi-Fi access points need it"),
    (
        "dnsmasq",
        "it gives the devices their addresses (DHCP) and names (DNS)",
    ),
    (
        "odhcpd",
        "it gives the devices their IPv6 addresses and routes",
    ),
];
/// Kernel modules, after `kmod-`, that drive network ports, switches or radios.
const NETWORK_MODULES: [&str; 44] = [
    "8139",
    "alx",
    "amd-xgbe",
    "ath",
    "atl",
    "b43",
    "bnx",
    "brcm",
    "carl9170",
    "cfg80211",
    "dsa",
    "e100",
    "e1000",
    "fec",
    "forcedeth",
    "i40e",
    "ice",
    "igb",
    "igc",
    "iwlwifi",
    "ixgb",
    "mac80211",
    "macb",
    "mdio",
    "mt7",
    "mt76",
    "mvneta",
    "mvpp2",
    "mwl",
    "phy",
    "qca",
    "r8",
    "rt2",
    "rtl8",
    "rtw8",
    "sfp",
    "stmmac",
    "switch",
    "tg3",
    "usb-net",
    "virtio-net",
    "vmxnet3",
    "wil6210",
    "mlx",
];

/// Why removing this package can cut connections, if it can. It is not essential: the router
/// still starts and can be reached some other way.
pub fn cuts_connection(name: &str) -> Option<&'static str> {
    if let Some((_, why)) = CONNECTING.iter().find(|(p, _)| name.starts_with(p)) {
        return Some(why);
    }
    let module = name.strip_prefix("kmod-")?;
    NETWORK_MODULES
        .iter()
        .any(|m| module.starts_with(m))
        .then_some("it can be the driver of a network port, the switch or a radio")
}

/// Looks up every name given as an argument. Names cannot contain wildcards.
const OPKG_INFO: &str = r#"for p; do opkg info "$p" || exit 1; done"#;
/// Dependencies of dependencies; real packages end after three or four.
const MAX_DEPTH: usize = 12;

impl Manager {
    pub fn detect(router: &dyn Router) -> Result<Self> {
        let script = "command -v apk || command -v opkg";
        let out = router.exec(&Exec::read(["sh", "-c", script]))?;
        let path = out.text();
        match path.trim().rsplit('/').next() {
            Some("apk") => Ok(Manager::Apk),
            Some("opkg") => Ok(Manager::Opkg),
            _ => Err(Error::failed(
                "the router has neither apk nor opkg (it may have been removed from the image)",
            )),
        }
    }
    pub fn program(self) -> &'static str {
        match self {
            Manager::Opkg => "opkg",
            Manager::Apk => "apk",
        }
    }
    fn read(self, router: &dyn Router, argv: &[&str], what: &str) -> Result<String> {
        let exec = Exec::read(argv.iter().copied()).timeout(120);
        Ok(router.exec(&exec)?.ok(what)?.text())
    }
    fn query(self, router: &dyn Router, args: &[&str]) -> Result<Vec<(Package, Value)>> {
        // apk refreshes package lists that are older than --cache-max-age, which downloads and
        // writes: a question must not.
        let mut argv = vec!["apk", "--no-network", "query", "--format", "json"];
        argv.extend(args);
        parse::apk_query(&self.read(router, &argv, "apk query")?)
    }
    pub fn installed(self, router: &dyn Router) -> Result<Vec<Package>> {
        let mut found = match self {
            Manager::Opkg => parse::opkg_list(&self.read(
                router,
                &["opkg", "list-installed"],
                "opkg list-installed",
            )?),
            Manager::Apk => {
                let fields = ["--fields", "name,version,description,installed-size,status"];
                let args = [fields[0], fields[1], "--installed", "*"];
                let all = self.query(router, &args)?;
                all.into_iter().map(|(p, _)| p).collect()
            }
        };
        found.iter_mut().for_each(|p| p.installed = true);
        found.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(found)
    }
    pub fn upgradable(self, router: &dyn Router) -> Result<Vec<Package>> {
        if self == Manager::Opkg {
            let argv = ["opkg", "list-upgradable"];
            return Ok(parse::opkg_upgradable(&self.read(
                router,
                &argv,
                "opkg list-upgradable",
            )?));
        }
        // `--upgradable` selects the new versions.
        let args = [
            "--from",
            "system",
            "--upgradable",
            "--fields",
            "name,version",
            "*",
        ];
        let new = self.query(router, &args)?;
        if new.is_empty() {
            return Ok(vec![]);
        }
        let mut old = self.installed(router)?;
        for p in &mut old {
            let newer = new.iter().find(|(n, _)| n.name == p.name);
            p.available = newer.map(|(n, _)| n.version.clone());
        }
        old.retain(|p| p.available.is_some());
        Ok(old)
    }
    /// Packages whose name or description contains `text`.
    pub fn search(self, router: &dyn Router, text: &str) -> Result<Vec<Package>> {
        // Both programs match with shell wildcards.
        if text.trim().is_empty() || text.chars().any(|c| c.is_control() || "*?[]\\".contains(c)) {
            return Err(Error::Usage(format!("cannot search for {text:?}")));
        }
        let pattern = format!("*{text}*");
        let mut found: Vec<Package> = match self {
            Manager::Opkg => {
                let argv = ["opkg", "--nocase", "find", &pattern];
                let mut all = parse::opkg_list(&self.read(router, &argv, "opkg find")?);
                let installed: BTreeSet<String> = self
                    .installed(router)?
                    .into_iter()
                    .map(|p| p.name)
                    .collect();
                for p in &mut all {
                    p.installed = installed.contains(&p.name);
                }
                all
            }
            Manager::Apk => {
                let fields = "name,version,description,status";
                let args = [
                    "--from",
                    "system",
                    "--match",
                    "name,description",
                    "--fields",
                    fields,
                    &pattern,
                ];
                let all = self.query(router, &args)?;
                all.into_iter().map(|(p, _)| p).collect()
            }
        };
        found.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(found)
    }
    /// Everything the package manager says about one package; empty when it does not know it.
    pub fn info(self, router: &dyn Router, name: &str) -> Result<Vec<Value>> {
        check_name(name)?;
        match self {
            Manager::Opkg => {
                let text = self.read(router, &["opkg", "info", name], "opkg info")?;
                let records = parse::opkg_records(&text);
                Ok(records.iter().map(|r| serde_json::json!(r)).collect())
            }
            Manager::Apk => {
                let fields = "name,version,description,arch,license,origin,url,depends,installed-size,file-size,status";
                let args = ["--from", "system", "--fields", fields, name];
                let out = self.query(router, &args)?;
                Ok(out.into_iter().map(|(_, v)| v).collect())
            }
        }
    }
    /// What installing `names` would add, with dependencies.
    pub fn plan(self, router: &dyn Router, names: &[String]) -> Result<Plan> {
        let mut plan = Plan::default();
        match self {
            Manager::Apk => {
                let fields = "name,version,installed-size,status";
                let mut args = vec!["--from", "system", "--recursive", "--fields", fields];
                args.extend(names.iter().map(String::as_str));
                let all = self.query(router, &args)?;
                plan.new = all.into_iter().map(|(p, _)| p).collect();
                plan.new.retain(|p| !p.installed);
            }
            Manager::Opkg => self.opkg_plan(router, names, &mut plan)?,
        }
        plan.bytes = plan.new.iter().filter_map(|p| p.bytes).sum();
        let unknown = plan.new.iter().filter(|p| p.bytes.is_none());
        plan.unknown_size = unknown.map(|p| p.name.clone()).collect();
        Ok(plan)
    }
    fn opkg_plan(self, router: &dyn Router, names: &[String], plan: &mut Plan) -> Result<()> {
        let installed = self.installed(router)?;
        let mut seen: BTreeSet<String> = installed.into_iter().map(|p| p.name).collect();
        let mut wanted: Vec<String> = names.to_vec();
        for depth in 0..MAX_DEPTH {
            wanted.retain(|n| check_name(n).is_ok() && seen.insert(n.clone()));
            if wanted.is_empty() {
                break;
            }
            let mut argv = vec!["sh", "-c", OPKG_INFO, "sh"];
            argv.extend(wanted.iter().map(String::as_str));
            let records = parse::opkg_records(&self.read(router, &argv, "opkg info")?);
            let missing = wanted
                .iter()
                .find(|n| !records.iter().any(|r| r["Package"] == **n));
            // Deeper names can be virtual, and opkg chooses the provider itself.
            if let (0, Some(name)) = (depth, missing) {
                return Err(Error::failed(format!(
                    "opkg does not know the package {name}. The package lists are gone after a restart: run 'openwrtctl pkg update' first"
                )));
            }
            let mut next = Vec::new();
            for r in &records {
                let name = &r["Package"];
                if plan.new.iter().any(|p| p.name == *name) {
                    continue;
                }
                plan.new.push(Package {
                    name: name.clone(),
                    version: r.get("Version").cloned().unwrap_or_default(),
                    bytes: r.get("Size").and_then(|s| s.parse().ok()),
                    ..Default::default()
                });
                next.extend(parse::opkg_depends(
                    r.get("Depends").map_or("", String::as_str),
                ));
            }
            wanted = next;
        }
        Ok(())
    }
    /// Installed packages that need `name`.
    pub fn dependents(self, router: &dyn Router, name: &str) -> Result<Vec<String>> {
        check_name(name)?;
        match self {
            Manager::Opkg => {
                let argv = ["opkg", "whatdepends", name];
                let text = self.read(router, &argv, "opkg whatdepends")?;
                Ok(parse::opkg_dependents(&text))
            }
            Manager::Apk => {
                let args = ["--installed", "--fields", "name,reverse-depends:name", name];
                let names = |v: Value| -> Vec<String> {
                    let all = crate::model::list(&v, "reverse-depends").iter();
                    all.filter_map(|d| d.as_str().map(str::to_string)).collect()
                };
                let out = self.query(router, &args)?;
                Ok(out.into_iter().flat_map(|(_, v)| names(v)).collect())
            }
        }
    }
    /// Everything that disappears with `names`. `apk` also removes dependencies that nothing else
    /// needs, which can include the web server of LuCI.
    pub fn removal(self, router: &dyn Router, names: &[String]) -> Result<Vec<String>> {
        if self == Manager::Opkg {
            return Ok(names.to_vec());
        }
        let mut argv = vec!["apk", "del", "--simulate"];
        argv.extend(names.iter().map(String::as_str));
        let gone = parse::apk_purged(&self.read(router, &argv, "apk del --simulate")?);
        // An answer in another form would let everything through unchecked.
        if let Some(name) = names.iter().find(|n| !gone.contains(n)) {
            return Err(Error::failed(format!(
                "apk del --simulate did not say that it removes {name}, so what else would go cannot be checked; nothing was removed"
            )));
        }
        Ok(gone)
    }
}

/// Compares the installed packages with those of the firmware image in `/rom`.
pub fn changes(router: &dyn Router) -> Result<Changes> {
    let manager = Manager::detect(router)?;
    let file = |path: &str| -> Result<String> {
        Ok(router
            .exec(&Exec::read(["cat", path]))?
            .ok(&format!("reading {path}"))?
            .text())
    };
    let (mut added, mut removed): (Vec<String>, Vec<String>) = match manager {
        Manager::Opkg => {
            let now = parse::opkg_status(&file("/usr/lib/opkg/status")?);
            let image = parse::opkg_status(&file("/rom/usr/lib/opkg/status")?);
            if now.is_empty() || image.is_empty() {
                return Err(Error::failed("the package database of the router is empty"));
            }
            let added = now
                .iter()
                .filter(|(n, automatic)| !**automatic && !image.contains_key(*n));
            (
                added.map(|(n, _)| n.clone()).collect(),
                image.into_keys().filter(|n| !now.contains_key(n)).collect(),
            )
        }
        Manager::Apk => {
            let now = parse::apk_world(&file("/etc/apk/world")?);
            let image = parse::apk_world(&file("/rom/etc/apk/world")?);
            if now.is_empty() || image.is_empty() {
                return Err(Error::failed("the package database of the router is empty"));
            }
            let gone: Vec<String> = image.difference(&now).cloned().collect();
            // Still there as a dependency: not removed.
            let installed: BTreeSet<String> = if gone.is_empty() {
                BTreeSet::new()
            } else {
                let all = manager.installed(router)?;
                all.into_iter().map(|p| p.name).collect()
            };
            (
                now.difference(&image).cloned().collect(),
                gone.into_iter()
                    .filter(|n| !installed.contains(n))
                    .collect(),
            )
        }
    };
    // An image without one of these would not work, whatever the database says.
    removed.retain(|n| !essential(n, Transport::Ssh));
    added.retain(|n| check_name(n).is_ok());
    removed.retain(|n| check_name(n).is_ok());
    Ok(Changes { added, removed })
}

#[cfg(test)]
mod tests;
