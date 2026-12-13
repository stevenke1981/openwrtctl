//! One look at the router: the conditions that hold now, and what is compared with the last run.
use super::{Alert, Kind, Level};
use crate::commands::secure::audit::{Audit, audit};
use crate::commands::secure::facts::{Part, output, required, script};
use crate::commands::secure::finding::{ITEMS, Selection, Status};
use crate::commands::secure::logins::{self, Login, MANY_FAILURES};
use crate::commands::secure::zones::Zones;
use crate::context::Ctx;
use crate::error::{Error, Result};
use crate::firmware::releases::Releases;
use crate::model::number;
use crate::outcome::safe;
use crate::router::{Call, Exec};
use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet};

/// Failed sign-ins are counted over this time.
const DAY_MS: u64 = 24 * 3600 * 1000;

/// Millidegrees, one sensor per line. Routers without a sensor print nothing.
pub const SENSORS: &str = r#"for f in /sys/class/thermal/thermal_zone*/temp /sys/class/hwmon/hwmon*/temp*_input; do
[ -r "$f" ] && cat "$f" 2>/dev/null
done
exit 0"#;

/// Conditions about the connection itself. They replace each other.
pub const CONNECTION: [&str; 3] = ["unreachable", "identity-changed", "sign-in-rejected"];

pub const HASHES: &str = "cd /etc/config && sha256sum -- *";

/// What this run saw.
#[derive(Default)]
pub struct Seen {
    pub conditions: Vec<Alert>,
    /// Conditions that could not be checked: the start of their keys. An earlier one is not over
    /// only because nobody could look.
    pub unknown: Vec<String>,
    pub uptime: Option<u64>,
    pub wan_addresses: Option<BTreeSet<String>>,
    pub logins: Vec<Login>,
    /// First and last message: id and time.
    pub log: Option<((u64, u64), (u64, u64))>,
    /// Hardware addresses and IP addresses of the devices in the local networks.
    pub clients: Option<BTreeMap<String, String>>,
    pub configs: Option<BTreeMap<String, String>>,
    pub zones: Option<Zones>,
    /// By the router's clock, in milliseconds.
    pub now_ms: Option<u64>,
}

impl Seen {
    fn add(&mut self, level: Level, code: &str, subject: &str, message: String) {
        self.conditions.push(Alert {
            level,
            code: code.into(),
            subject: subject.into(),
            kind: Kind::Condition,
            message,
        });
    }
    fn unreadable(&mut self, part: &str, why: &str, affects: &[&str]) {
        let message = format!("{part} could not be read: {}", safe(why));
        self.add(Level::Warning, "unreadable", part, message);
        self.unknown.extend(affects.iter().map(|a| a.to_string()));
    }
}

/// Hardware address as `00:00:5e:00:53:01`.
pub fn mac(text: &str) -> Option<String> {
    let m = text.trim().to_lowercase().replace('-', ":");
    let parts: Vec<&str> = m.split(':').collect();
    let valid = |p: &&str| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit());
    (parts.len() == 6 && parts.iter().all(valid)).then_some(m)
}

/// Never fails because of the router: that it does not answer is a finding too.
pub fn look(ctx: &Ctx, releases: &dyn Fn() -> Result<Releases>) -> Result<Seen> {
    // These have their own place here, and the sign-ins are compared with the last run.
    let skip: Vec<String> = ITEMS
        .iter()
        .map(|(id, _)| id.to_string())
        .filter(|id| id.starts_with("sign-in-") || id == "release-update")
        .collect();
    let items = Selection::new(&[], &skip)?;
    let cache = OnceCell::new();
    let releases = &|| -> Result<Releases> {
        let once = cache.get_or_init(|| releases().map_err(|e| e.to_string()));
        once.clone().map_err(Error::Failed)
    };
    let mut seen = Seen::default();
    let result = audit(ctx, ctx.router.as_ref(), &items, releases)
        .and_then(|a| rest(ctx, &a, releases, &mut seen).map(|()| a));
    let (code, message) = match result {
        Ok(a) => {
            seen.zones = a.zones.ok();
            return Ok(seen);
        }
        Err(Error::Unreachable(_)) => (CONNECTION[0], "the router does not answer"),
        Err(Error::IdentityChanged { .. }) => (
            CONNECTION[1],
            "another host key or certificate answers at the router's address",
        ),
        Err(Error::SignIn(_)) => (CONNECTION[2], "the router rejects the sign-in"),
        Err(e) => return Err(e),
    };
    // What was read before the connection broke may be half of the truth.
    let mut seen = Seen {
        unknown: vec![String::new()],
        ..Default::default()
    };
    seen.add(Level::Critical, code, "", message.into());
    Ok(seen)
}

fn rest(
    ctx: &Ctx,
    a: &Audit,
    releases: &dyn Fn() -> Result<Releases>,
    seen: &mut Seen,
) -> Result<()> {
    let facts = &a.facts;
    let mut skipped: Vec<&str> = vec![];
    for f in &a.findings {
        if f.status == Status::Skip {
            seen.unknown.push(format!("audit:{}", f.id));
            if !f.accepted && !skipped.contains(&f.id) {
                skipped.push(f.id);
            }
        }
        if f.status == Status::Fail && !f.accepted {
            let critical = f.id.starts_with("wan-")
                || matches!(f.id, "root-password" | "firewall-running" | "accounts");
            let level = if critical {
                Level::Critical
            } else {
                Level::Warning
            };
            seen.add(level, "audit", &f.key(), f.found.clone());
        }
    }
    for (part, why) in facts.unreadable() {
        let affects: &[&str] = match part.as_str() {
            "interfaces" => &["wan-down"],
            "log" => &["failed-sign-ins"],
            _ => &[],
        };
        seen.unreadable(&part, &why, affects);
    }
    if let Some(interfaces) = facts.interfaces.known() {
        if !interfaces.iter().any(|i| i.default_route) {
            let message = "the router has no internet connection: there is no default route";
            seen.add(Level::Critical, "wan-down", "", message.into());
        } else {
            let uplinks = interfaces.iter().filter(|i| i.default_route);
            let addresses = uplinks.flat_map(|i| &i.addresses);
            // Providers change the host part of IPv6 addresses all the time.
            let v4 = addresses.filter(|a| a.addr().is_ipv4());
            seen.wan_addresses = Some(v4.map(|a| a.addr().to_string()).collect());
        }
    }
    system(ctx, seen)?;
    if let Some(log) = facts.log.known() {
        seen.logins = logins::parse(log);
        let ends = log.first().zip(log.last());
        seen.log = ends.map(|(f, l)| ((f.id, f.time_ms), (l.id, l.time_ms)));
        let now = seen.now_ms.or(log.last().map(|l| l.time_ms)).unwrap_or(0);
        let recent = |l: &&Login| !l.accepted && l.time_ms + DAY_MS >= now;
        let failed = seen.logins.iter().filter(recent).count();
        if failed >= MANY_FAILURES {
            // Without the number, which would make it a new condition in every run.
            let message = format!("{failed} failed sign-ins within a day");
            seen.add(Level::Warning, "failed-sign-ins", "", message);
        }
    }
    match facts.board.known().and_then(|b| b.stable()) {
        None => seen.unknown.push("new-release".into()),
        Some(version) => match releases() {
            Err(e) => {
                let message = format!(
                    "the list of releases could not be read: {}",
                    safe(&e.to_string())
                );
                seen.add(Level::Info, "unreadable", "releases", message);
                seen.unknown.push("new-release".into());
            }
            Ok(list) => {
                let newest = list.newest(&version.branch()).max(Some(list.stable));
                if let Some(n) = newest.filter(|n| *n > version) {
                    let message = format!("OpenWrt {n} is available, {version} is installed");
                    seen.add(Level::Info, "new-release", &n.to_string(), message);
                }
            }
        },
    }
    if !ctx.config.alert.known_clients.is_empty() {
        let neighbours = Exec::read(["ip", "neigh", "show"]);
        match (
            output(ctx.router.as_ref(), &neighbours)?,
            facts.interfaces.known(),
        ) {
            (Part::Known(text), Some(interfaces)) => {
                let uplinks = interfaces.iter().filter(|i| i.default_route);
                let uplinks: Vec<&str> = uplinks.map(|i| i.device.as_str()).collect();
                seen.clients = Some(clients(&text, &uplinks));
            }
            (other, _) => seen.unreadable("connected devices", &other.reason(), &[]),
        }
    }
    match output(ctx.router.as_ref(), &script(HASHES))? {
        Part::Known(text) => match hashes(&text) {
            Some(h) => seen.configs = Some(h),
            None => seen.unreadable("the settings files", "unexpected answer", &[]),
        },
        other => seen.unreadable("the settings files", &other.reason(), &[]),
    }
    let others = seen.unknown.iter().filter(|u| !u.starts_with("audit:"));
    let mut missing: Vec<String> = skipped.iter().map(|s| s.to_string()).collect();
    missing.extend(others.cloned());
    missing.dedup();
    if !missing.is_empty() {
        let message = format!("not everything could be checked: {}", missing.join(", "));
        seen.add(Level::Warning, "audit-incomplete", "", message);
    }
    Ok(())
}

fn system(ctx: &Ctx, seen: &mut Seen) -> Result<()> {
    let router = ctx.router.as_ref();
    let limits = &ctx.config.alert;
    match required(router.call(&Call::read("system", "info")))? {
        Part::Known(v) => {
            seen.uptime = number(&v, "uptime");
            seen.now_ms = number(&v, "unixtime").map(|s| s * 1000);
            let memory = &v["memory"];
            let of = |k: &str| number(memory, k).unwrap_or(0);
            // Kernels before 3.14 do not report what is available.
            let available = match of("available") {
                0 => of("free") + of("cached") + of("buffered"),
                a => a,
            };
            let disk = &v["root"];
            let free = number(disk, "avail").or(number(disk, "free"));
            for (code, name, free, total) in [
                (
                    "memory-low",
                    "memory",
                    Some(available),
                    number(memory, "total"),
                ),
                ("flash-full", "flash storage", free, number(disk, "total")),
            ] {
                let (Some(free), Some(total)) = (free, total.filter(|t| *t > 0)) else {
                    seen.unreadable(name, "the router does not report it", &[code]);
                    continue;
                };
                let percent = free.saturating_mul(100) / total;
                if percent < u64::from(limits.min_free_percent) {
                    let message = format!("only {percent} % of the {name} is free");
                    seen.add(Level::Warning, code, "", message);
                }
            }
        }
        other => seen.unreadable(
            "memory and uptime",
            &other.reason(),
            &["memory-low", "flash-full"],
        ),
    }
    match output(router, &script(SENSORS))? {
        Part::Known(text) => {
            let degrees = text.lines().filter_map(|l| l.trim().parse::<i64>().ok());
            // Sensors that are switched off report nonsense.
            let hottest = degrees
                .map(|d| d / 1000)
                .filter(|d| (-40..200).contains(d))
                .max();
            if let Some(d) = hottest.filter(|d| *d > i64::from(limits.max_celsius)) {
                seen.add(
                    Level::Warning,
                    "hot",
                    "",
                    format!("the router is {d} °C hot"),
                );
            }
        }
        other => seen.unreadable("temperature", &other.reason(), &["hot"]),
    }
    Ok(())
}

/// `192.0.2.5 dev br-lan lladdr 00:00:5e:00:53:01 REACHABLE`
fn clients(neighbours: &str, uplinks: &[&str]) -> BTreeMap<String, String> {
    let mut found = BTreeMap::new();
    for line in neighbours.lines() {
        let words: Vec<&str> = line.split_whitespace().collect();
        let after = |key: &str| {
            let at = words.iter().position(|w| *w == key)?;
            words.get(at + 1).copied()
        };
        if words.last().is_some_and(|w| *w == "FAILED")
            || after("dev").is_some_and(|d| uplinks.contains(&d))
        {
            continue;
        }
        if let (Some(address), Some(mac)) = (words.first(), after("lladdr").and_then(mac)) {
            found.entry(mac).or_insert_with(|| safe(address));
        }
    }
    found
}

fn hashes(output: &str) -> Option<BTreeMap<String, String>> {
    let mut found = BTreeMap::new();
    for line in output.lines().filter(|l| !l.is_empty()) {
        let (hash, name) = line.split_once(' ')?;
        let hex = hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit());
        found.insert(
            hex.then(|| name.trim_start().to_string())?,
            hash.to_string(),
        );
    }
    (!found.is_empty()).then_some(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn devices_of_the_local_networks() {
        let text = "192.0.2.5 dev br-lan lladdr 00:00:5E:00:53:01 REACHABLE\n\
                    fe80::1 dev br-lan lladdr 00:00:5e:00:53:01 router STALE\n\
                    203.0.113.1 dev eth1 lladdr 00:00:5e:00:53:02 REACHABLE\n\
                    192.0.2.6 dev br-lan  FAILED\n192.0.2.7 dev br-lan  INCOMPLETE\n";
        let found = clients(text, &["eth1"]);
        assert_eq!(found.len(), 1);
        assert_eq!(found["00:00:5e:00:53:01"], "192.0.2.5");
        assert_eq!(mac("00-00-5E-00-53-01").unwrap(), "00:00:5e:00:53:01");
        for bad in ["", "00:00:5e:00:53", "00:00:5e:00:53:0g", "x"] {
            assert_eq!(mac(bad), None);
        }
    }

    #[test]
    fn hashes_of_files() {
        let h = "a".repeat(64);
        let found = hashes(&format!("{h}  network\n{h}  wire less\n")).unwrap();
        assert_eq!(found.keys().collect::<Vec<_>>(), ["network", "wire less"]);
        assert!(hashes("").is_none() && hashes("sha256sum: x: No such file").is_none());
    }
}
