//! Shared by the inspect commands.
use crate::error::{Error, Result};
use crate::model::clients::Env;
use crate::model::network::{Iface, Zone, wan_interfaces};
use crate::model::wireless::Radio;
use crate::model::{list, number};
use crate::router::{Call, Router};
use serde::Serialize;
use serde_json::{Value, json};

/// A part of a report that could not be read: shown as such, never as good.
pub fn unreadable(e: &Error) -> Value {
    json!({ "status": if e.is_missing() { "missing" } else { "unreadable" }, "reason": e.to_string() })
}

pub fn part<T: Serialize>(r: &Result<T>) -> Value {
    match r {
        Ok(v) => serde_json::to_value(v).unwrap_or(Value::Null),
        Err(e) => unreadable(e),
    }
}

pub fn why(e: &Error) -> String {
    let what = if e.is_missing() {
        "not available"
    } else {
        "unreadable"
    };
    format!("{what}: {}", crate::outcome::safe(&e.to_string()))
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Space {
    pub total: u64,
    pub free: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct SysInfo {
    pub uptime: u64,
    /// Seconds since the epoch, shifted by the router's time zone offset.
    pub localtime: u64,
    /// 1, 5 and 15 minutes.
    pub load: [f64; 3],
    pub mem_total: u64,
    pub mem_free: u64,
    /// What programs can still get: free, buffers and cache.
    pub mem_available: u64,
    pub root: Option<Space>,
    pub tmp: Option<Space>,
}

pub fn sysinfo(router: &dyn Router) -> Result<SysInfo> {
    Ok(parse_sysinfo(&router.call(&Call::read("system", "info"))?))
}

pub fn parse_sysinfo(v: &Value) -> SysInfo {
    let load = |i: usize| {
        list(v, "load")
            .get(i)
            .and_then(Value::as_f64)
            .unwrap_or(0.0)
            / 65536.0
    };
    let m = &v["memory"];
    let (total, free) = (
        number(m, "total").unwrap_or(0),
        number(m, "free").unwrap_or(0),
    );
    // procd reports 0 when the kernel has no MemAvailable
    let available = number(m, "available")
        .filter(|a| *a > 0)
        .unwrap_or_else(|| {
            free + number(m, "buffered").unwrap_or(0) + number(m, "cached").unwrap_or(0)
        });
    let space = |k: &str| {
        let s = &v[k];
        // procd's `root` and `tmp` are in KiB (kscale), unlike `memory`, which is in bytes
        let kib = |key: &str| number(s, key).map(|n| n.saturating_mul(1024));
        let total = kib("total")?;
        (total > 0).then(|| Space {
            total,
            free: kib("avail").or_else(|| kib("free")).unwrap_or(0),
        })
    };
    SysInfo {
        uptime: number(v, "uptime").unwrap_or(0),
        localtime: number(v, "localtime").unwrap_or(0),
        load: [load(0), load(1), load(2)],
        mem_total: total,
        mem_free: free,
        mem_available: available.min(total),
        root: space("root"),
        tmp: space("tmp"),
    }
}

/// `2026-12-13 10:20:30`
pub fn clock(epoch: u64) -> String {
    jiff::Timestamp::from_second(epoch as i64)
        .map(|t| t.strftime("%Y-%m-%d %H:%M:%S").to_string())
        .unwrap_or_default()
}

pub fn bytes(n: u64) -> String {
    let units = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < units.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", units[i])
    }
}

pub fn duration(secs: u64) -> String {
    let (d, h, m) = (secs / 86400, secs % 86400 / 3600, secs % 3600 / 60);
    match (d, h) {
        (0, 0) if m == 0 => format!("{secs}s"),
        (0, 0) => format!("{m}m"),
        (0, _) => format!("{h}h {m}m"),
        _ => format!("{d}d {h}h {m}m"),
    }
}

pub fn percent(part: u64, whole: u64) -> f64 {
    if whole == 0 {
        0.0
    } else {
        part as f64 * 100.0 / whole as f64
    }
}

/// Devices the neighbour table must ignore and the Wi-Fi networks to ask for stations.
pub fn clients_env(ifaces: &[Iface], zones: &[Zone], radios: &[Radio]) -> Env {
    Env {
        wan_devices: wan_interfaces(ifaces, zones)
            .iter()
            .map(|i| i.device.clone())
            .filter(|d| !d.is_empty())
            .collect(),
        wifi: radios
            .iter()
            .flat_map(|r| &r.networks)
            .filter(|n| !n.ifname.is_empty())
            .map(|n| {
                (
                    n.ifname.clone(),
                    n.networks.first().cloned().unwrap_or_default(),
                )
            })
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn units() {
        assert_eq!(bytes(1536), "1.5 KiB");
        assert_eq!(bytes(12), "12 B");
        assert_eq!(duration(90061), "1d 1h 1m");
        assert_eq!(clock(86400), "1970-01-02 00:00:00");
    }

    #[test]
    fn real_system_info_shape() {
        // procd system.c: memory in bytes, root and tmp in KiB, load scaled by 65536
        let s = parse_sysinfo(
            &json!({"localtime": 1_700_003_600u64, "unixtime": 1_700_000_000u64,
            "uptime": 5, "load": [65536, 32768, 0],
            "memory": {"total": 268_435_456u64, "free": 100_000_000u64, "shared": 0, "buffered": 1_000_000,
                       "available": 150_000_000u64, "cached": 20_000_000},
            "root": {"total": 100_000, "free": 60_000, "used": 40_000, "avail": 50_000},
            "tmp": {"total": 130_000, "free": 129_000, "used": 1000, "avail": 129_000},
            "swap": {"total": 0, "free": 0}}),
        );
        assert_eq!(s.load[0], 1.0);
        assert_eq!(s.load[1], 0.5);
        assert_eq!(s.mem_available, 150_000_000);
        assert_eq!(
            s.root,
            Some(Space {
                total: 102_400_000,
                free: 51_200_000
            })
        );
        assert_eq!(s.tmp.map(|t| t.total), Some(133_120_000));
    }

    #[test]
    fn old_kernels_report_zero_available_memory() {
        let s = parse_sysinfo(&json!({"memory": {"total": 100, "free": 10, "buffered": 5,
            "available": 0, "cached": 20}}));
        assert_eq!(s.mem_available, 35);
        assert_eq!(s.root, None);
    }
}
