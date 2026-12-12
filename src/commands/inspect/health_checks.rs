//! The individual checks of `health`. Each one is a pure function of what the router said, and
//! none of them reports `Ok` for something it could not read.
use super::util::{Space, SysInfo, bytes, percent, why};
use crate::error::Error;
use crate::model::network::{Iface, Zone, wan_interfaces};
use crate::model::{list, number, text};
use crate::outcome::safe;
use serde::Serialize;
use serde_json::Value;

/// Worst first, so that a sort puts problems on top.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    Critical,
    Warning,
    /// Could not be checked.
    Unknown,
    /// Not applicable or only worth knowing: not counted as passed.
    Info,
    Ok,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Check {
    pub id: &'static str,
    pub level: Level,
    pub title: String,
    pub detail: String,
}

impl Check {
    pub fn new(id: &'static str, level: Level, title: &str, detail: impl Into<String>) -> Self {
        Check {
            id,
            level,
            title: title.into(),
            detail: detail.into(),
        }
    }
    pub fn unknown(id: &'static str, title: &str, e: &Error) -> Self {
        Check::new(id, Level::Unknown, title, why(e))
    }
}

pub struct Limits {
    pub min_free_percent: f64,
    pub max_celsius: f64,
}

fn free_level(free: u64, total: u64, min: f64) -> Level {
    let p = percent(free, total);
    if p < min / 2.0 || free < 256 * 1024 {
        Level::Critical
    } else if p < min {
        Level::Warning
    } else {
        Level::Ok
    }
}

pub fn memory(i: &SysInfo, l: &Limits) -> Check {
    if i.mem_total == 0 {
        return Check::new(
            "memory",
            Level::Unknown,
            "Memory",
            "the router did not report memory",
        );
    }
    let detail = format!(
        "{} of {} available ({:.0}%)",
        bytes(i.mem_available),
        bytes(i.mem_total),
        percent(i.mem_available, i.mem_total)
    );
    let level = free_level(i.mem_available, i.mem_total, l.min_free_percent);
    Check::new("memory", level, "Memory", detail)
}

pub fn space(id: &'static str, title: &str, s: &Option<Space>, l: &Limits) -> Check {
    let Some(s) = s else {
        return Check::new(id, Level::Unknown, title, "the router did not report it");
    };
    let detail = format!(
        "{} of {} free ({:.0}%)",
        bytes(s.free),
        bytes(s.total),
        percent(s.free, s.total)
    );
    Check::new(
        id,
        free_level(s.free, s.total, l.min_free_percent),
        title,
        detail,
    )
}

pub fn load(i: &SysInfo, cores: Option<u32>) -> Check {
    let five = i.load[1];
    let shown = format!("{:.2} {:.2} {:.2}", i.load[0], i.load[1], i.load[2]);
    match cores {
        Some(n) => {
            let per = five / f64::from(n.max(1));
            let level = if per >= 4.0 {
                Level::Critical
            } else if per >= 1.5 {
                Level::Warning
            } else {
                Level::Ok
            };
            let detail =
                format!("{shown} (1, 5, 15 min) on {n} core(s): {per:.2} per core over 5 min");
            Check::new("load", level, "CPU load", detail)
        }
        None if five <= 1.0 => Check::new(
            "load",
            Level::Ok,
            "CPU load",
            format!("{shown}; the number of cores is unknown, but it is below 1 per core"),
        ),
        None => Check::new(
            "load",
            Level::Unknown,
            "CPU load",
            format!(
                "{shown}; the number of cores could not be read, so the load per core is unknown"
            ),
        ),
    }
}

/// `0-3`, `0,2-3` or `0`.
pub fn count_cpus(online: &str) -> Option<u32> {
    let mut n = 0u32;
    for part in online.trim().split(',') {
        n += match part.split_once('-') {
            Some((a, b)) => {
                b.trim()
                    .parse::<u32>()
                    .ok()?
                    .checked_sub(a.trim().parse().ok()?)?
                    + 1
            }
            None => {
                part.trim().parse::<u32>().ok()?;
                1
            }
        };
    }
    (n > 0).then_some(n)
}

/// `(zone name, degrees)`; `raw` lines were unreadable.
pub fn temperature(zones: &[(String, f64)], unreadable: usize, l: &Limits) -> Check {
    if zones.is_empty() {
        return if unreadable > 0 {
            Check::new(
                "temperature",
                Level::Unknown,
                "Temperature",
                "sensors exist but could not be read",
            )
        } else {
            Check::new(
                "temperature",
                Level::Info,
                "Temperature",
                "this router has no temperature sensor to read (not checked)",
            )
        };
    }
    let hottest = zones.iter().map(|z| z.1).fold(f64::MIN, f64::max);
    let level = if hottest >= l.max_celsius {
        Level::Critical
    } else if hottest >= l.max_celsius - 10.0 {
        Level::Warning
    } else {
        Level::Ok
    };
    let all: Vec<String> = zones
        .iter()
        .map(|(n, t)| format!("{} {t:.0} C", safe(n)))
        .collect();
    let mut detail = format!("{} (limit {:.0} C)", all.join(", "), l.max_celsius);
    if unreadable > 0 {
        detail += &format!("; {unreadable} sensor(s) could not be read");
    }
    Check::new("temperature", level, "Temperature", detail)
}

pub fn wan(ifaces: &[Iface], zones: &[Zone]) -> Check {
    let wan = wan_interfaces(ifaces, zones);
    if wan.is_empty() {
        return Check::new(
            "wan",
            Level::Info,
            "Internet connection",
            "no WAN interface found (access point?): not checked",
        );
    }
    let up: Vec<&&Iface> = wan.iter().filter(|i| i.up).collect();
    let down: Vec<String> = wan
        .iter()
        .filter(|i| !i.up)
        .map(|i| {
            format!(
                "{} is down{}",
                safe(&i.name),
                if i.pending { " (still starting)" } else { "" }
            )
        })
        .collect();
    let no_route: Vec<String> = up
        .iter()
        .filter(|i| !i.has_default_route())
        .map(|i| format!("{} is up but has no default route", safe(&i.name)))
        .collect();
    let mut problems = down.clone();
    problems.extend(no_route);
    if problems.is_empty() {
        let names: Vec<String> = wan.iter().map(|i| safe(&i.name)).collect();
        return Check::new(
            "wan",
            Level::Ok,
            "Internet connection",
            format!(
                "{} up with a default route (the internet itself was not tested)",
                names.join(", ")
            ),
        );
    }
    let all_bad = up.iter().all(|i| !i.has_default_route());
    let level = if all_bad {
        Level::Critical
    } else {
        Level::Warning
    };
    Check::new("wan", level, "Internet connection", problems.join("; "))
}

fn speed_of(s: &str) -> Option<u64> {
    let digits: String = s.chars().take_while(char::is_ascii_digit).collect();
    digits.parse().ok()
}

/// Highest speed in `link-supported`, which look like `1000baseT-F`.
fn best_supported(v: &Value) -> Option<u64> {
    list(v, "link-supported")
        .iter()
        .filter_map(|m| m.as_str())
        .filter_map(speed_of)
        .max()
}

/// `network.device status` for the Ethernet ports that have a link.
pub fn links(devices: &Value, wan_devices: &[String]) -> Vec<Check> {
    let mut out = vec![];
    let mut examined = 0;
    let mut compared = 0;
    let Some(map) = devices.as_object() else {
        return out;
    };
    for (name, d) in map {
        let speed = text(d, "speed");
        if speed.is_empty() || d["carrier"] == false || name == "lo" {
            continue;
        }
        examined += 1;
        let (Some(got), Some(best)) = (speed_of(&speed), best_supported(d)) else {
            continue;
        };
        compared += 1;
        let half = speed.ends_with('H');
        let is_wan = wan_devices.contains(name);
        let slow = got < best;
        if !(slow || half) {
            continue;
        }
        let level = if is_wan || half || got <= 10 {
            Level::Warning
        } else {
            Level::Info
        };
        let detail = format!(
            "{} linked at {} Mbit/s{}, the port supports {} Mbit/s (cable, or the device on the other end)",
            safe(name),
            got,
            if half { " half duplex" } else { "" },
            best
        );
        out.push(Check::new("link", level, "Link speed", detail));
    }
    if out.is_empty() {
        let (level, detail) = if examined == 0 {
            (
                Level::Info,
                "no Ethernet port with a link reported its speed (not checked)".to_string(),
            )
        } else if compared == 0 {
            (
                Level::Info,
                format!(
                    "{examined} port(s) have a link, but the router does not say what speed they support (not checked)"
                ),
            )
        } else {
            (
                Level::Ok,
                format!("{compared} port(s) run at the best speed they support"),
            )
        };
        out.push(Check::new("link", level, "Link speed", detail));
    }
    out
}

/// Errors and drops since boot.
pub fn errors(devices: &Value) -> Check {
    let Some(map) = devices.as_object() else {
        return Check::new(
            "errors",
            Level::Unknown,
            "Interface errors",
            "no device statistics were reported",
        );
    };
    let mut bad = vec![];
    let mut seen = 0;
    for (name, d) in map {
        let s = &d["statistics"];
        if name == "lo" || !s.is_object() {
            continue;
        }
        seen += 1;
        let n = |k: &str| number(s, k).unwrap_or(0);
        let packets = n("rx_packets") + n("tx_packets");
        let errs = n("rx_errors") + n("tx_errors");
        let drops = n("rx_dropped") + n("tx_dropped");
        if errs >= 10 && errs * 1000 >= packets {
            bad.push(format!(
                "{}: {errs} errors in {packets} packets",
                safe(name)
            ));
        }
        if drops >= 100 && drops * 100 >= packets {
            bad.push(format!(
                "{}: {drops} dropped of {packets} packets",
                safe(name)
            ));
        }
    }
    if seen == 0 {
        return Check::new(
            "errors",
            Level::Unknown,
            "Interface errors",
            "no device statistics were reported",
        );
    }
    if bad.is_empty() {
        Check::new(
            "errors",
            Level::Ok,
            "Interface errors",
            format!("{seen} devices, no notable errors or drops since boot"),
        )
    } else {
        Check::new(
            "errors",
            Level::Warning,
            "Interface errors",
            format!("since boot: {}", bad.join("; ")),
        )
    }
}

const FATAL: [&str; 5] = [
    "Out of memory",
    "oom-kill",
    "invoked oom-killer",
    "Kernel panic",
    "BUG:",
];

/// `entries` is the log the router still has: its buffer is small, so this is about recent
/// history only.
pub fn log(entries: &[super::logs::LogEntry]) -> Vec<Check> {
    if entries.is_empty() {
        return vec![Check::new(
            "log",
            Level::Unknown,
            "Log",
            "the log is empty, so nothing could be checked",
        )];
    }
    let mut out = vec![];
    let fatal: Vec<&super::logs::LogEntry> = entries
        .iter()
        .filter(|e| e.kernel && FATAL.iter().any(|p| e.msg.contains(p)))
        .collect();
    if fatal.is_empty() {
        out.push(Check::new(
            "oom",
            Level::Ok,
            "Out-of-memory and kernel panics",
            format!(
                "none in the {} lines of log the router still holds",
                entries.len()
            ),
        ));
    } else {
        let last = fatal.last().map(|e| safe(&e.msg)).unwrap_or_default();
        out.push(Check::new(
            "oom",
            Level::Critical,
            "Out-of-memory and kernel panics",
            format!("{} line(s), last: {last}", fatal.len()),
        ));
    }
    let errs: Vec<&super::logs::LogEntry> = entries
        .iter()
        .filter(|e| e.kernel && e.severity <= 3 && !fatal.iter().any(|f| std::ptr::eq(*f, *e)))
        .collect();
    if errs.is_empty() {
        out.push(Check::new(
            "kernel_errors",
            Level::Ok,
            "Kernel errors",
            "none in the log",
        ));
    } else {
        let tail: Vec<String> = errs.iter().rev().take(3).map(|e| safe(&e.msg)).collect();
        out.push(Check::new(
            "kernel_errors",
            Level::Warning,
            "Kernel errors",
            format!(
                "{} line(s) at error level or worse, latest: {}",
                errs.len(),
                tail.join(" | ")
            ),
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::inspect::logs::LogEntry;
    use serde_json::json;

    fn lim() -> Limits {
        Limits {
            min_free_percent: 10.0,
            max_celsius: 90.0,
        }
    }

    #[test]
    fn memory_levels() {
        let mut i = SysInfo {
            mem_total: 1000 << 20,
            mem_available: 500 << 20,
            ..Default::default()
        };
        assert_eq!(memory(&i, &lim()).level, Level::Ok);
        i.mem_available = 80 << 20;
        assert_eq!(memory(&i, &lim()).level, Level::Warning);
        i.mem_available = 20 << 20;
        assert_eq!(memory(&i, &lim()).level, Level::Critical);
        assert_eq!(memory(&SysInfo::default(), &lim()).level, Level::Unknown);
    }

    #[test]
    fn load_needs_the_core_count_or_says_so() {
        let i = SysInfo {
            load: [3.0, 3.0, 3.0],
            ..Default::default()
        };
        assert_eq!(load(&i, Some(4)).level, Level::Ok);
        assert_eq!(load(&i, Some(1)).level, Level::Warning);
        assert_eq!(load(&i, None).level, Level::Unknown);
        assert_eq!(count_cpus("0-3"), Some(4));
        assert_eq!(count_cpus("0,2-3"), Some(3));
        assert_eq!(count_cpus("junk"), None);
    }

    #[test]
    fn temperature_without_sensors_is_not_a_pass() {
        assert_eq!(temperature(&[], 0, &lim()).level, Level::Info);
        assert_eq!(temperature(&[], 2, &lim()).level, Level::Unknown);
        assert_eq!(
            temperature(&[("z".into(), 85.0)], 0, &lim()).level,
            Level::Warning
        );
        assert_eq!(
            temperature(&[("z".into(), 95.0)], 0, &lim()).level,
            Level::Critical
        );
    }

    #[test]
    fn slow_links_and_errors() {
        let d = json!({
            "eth0": {"speed": "100F", "carrier": true, "link-supported": ["10baseT-F", "100baseT-F", "1000baseT-F"],
                     "statistics": {"rx_packets": 1000, "tx_packets": 1000, "rx_errors": 50, "tx_errors": 0}},
            "lan1": {"speed": "1000F", "carrier": true, "link-supported": ["1000baseT-F"],
                     "statistics": {"rx_packets": 1000, "tx_packets": 1000}},
            "lan2": {"speed": "100F", "carrier": true, "link-supported": ["1000baseT-F"]}});
        let c = links(&d, &["eth0".to_string()]);
        assert!(
            c.iter()
                .any(|c| c.level == Level::Warning && c.detail.contains("eth0"))
        );
        assert!(
            c.iter()
                .any(|c| c.level == Level::Info && c.detail.contains("lan2"))
        );
        assert_eq!(errors(&d).level, Level::Warning);
        assert_eq!(errors(&json!({})).level, Level::Unknown);
    }

    #[test]
    fn oom_is_critical() {
        let e = |msg: &str, severity| LogEntry {
            msg: msg.into(),
            kernel: true,
            severity,
            ..Default::default()
        };
        let c = log(&[
            e("Out of memory: Killed process 5 (x)", 3),
            e("ath10k: bad", 3),
        ]);
        assert_eq!(c[0].level, Level::Critical);
        assert_eq!(c[1].level, Level::Warning);
        assert!(!c[1].detail.contains("Out of memory"));
        assert_eq!(log(&[])[0].level, Level::Unknown);
    }

    #[test]
    fn unknown_port_capabilities_are_not_a_pass() {
        let d = json!({"lan1": {"speed": "100F", "carrier": true}});
        assert_eq!(links(&d, &[])[0].level, Level::Info);
        let ok =
            json!({"lan1": {"speed": "1000F", "carrier": true, "link-supported": ["1000baseT-F"]}});
        assert_eq!(links(&ok, &[])[0].level, Level::Ok);
    }
}
