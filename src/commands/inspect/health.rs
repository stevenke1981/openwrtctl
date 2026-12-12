//! `health`: problems first. A check that cannot be done is listed as unknown, never as fine.
use super::health_checks::{self as checks, Check, Level, Limits};
use super::util::sysinfo;
use crate::context::Ctx;
use crate::error::{Error, Result};
use crate::model::network::{Firewall, load_interfaces, wan_interfaces};
use crate::outcome::{Outcome, safe};
use crate::router::{Call, Exec, Router};
use serde_json::json;
use std::fmt::Write;

#[derive(Debug, clap::Args)]
pub struct Args {}

/// Fixed script for BusyBox `ash`: CPU count and temperatures.
const SENSORS: &str = r#"
echo "cpus $(cat /sys/devices/system/cpu/online 2>/dev/null)"
echo "cpuinfo $(grep -c '^processor' /proc/cpuinfo 2>/dev/null)"
for d in /sys/class/thermal/thermal_zone*; do
  [ -d "$d" ] || continue
  t=$(cat "$d/temp" 2>/dev/null)
  echo "temp ${d##*/} ${t:-unreadable} $(cat "$d/type" 2>/dev/null)"
done
echo done
"#;

struct Sensors {
    cores: Option<u32>,
    zones: Vec<(String, f64)>,
    unreadable: usize,
}

fn sensors(router: &dyn Router) -> Result<Sensors> {
    let out = router
        .exec(&Exec::read(["sh", "-c", SENSORS, "sh"]))?
        .ok("reading CPU and temperature information")?
        .text();
    if !out.lines().any(|l| l == "done") {
        return Err(Error::failed(
            "the CPU and temperature script did not finish",
        ));
    }
    let mut s = Sensors {
        cores: None,
        zones: vec![],
        unreadable: 0,
    };
    let mut from_info = None;
    for line in out.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        match f.as_slice() {
            ["cpus", rest] => s.cores = checks::count_cpus(rest),
            ["cpuinfo", n] => from_info = n.parse::<u32>().ok().filter(|n| *n > 0),
            ["temp", zone, raw, ty @ ..] => match raw.parse::<f64>() {
                Ok(t) if t.is_finite() && t > -100_000.0 => {
                    let degrees = if t.abs() >= 1000.0 { t / 1000.0 } else { t };
                    let label = if ty.is_empty() {
                        (*zone).to_string()
                    } else {
                        format!("{zone} ({})", ty.join(" "))
                    };
                    s.zones.push((label, degrees));
                }
                _ => s.unreadable += 1,
            },
            _ => {}
        }
    }
    s.cores = s.cores.or(from_info);
    Ok(s)
}

pub fn run(ctx: &Ctx, _args: &Args) -> Result<Outcome> {
    let r = &*ctx.router;
    let limits = Limits {
        min_free_percent: f64::from(ctx.config.alert.min_free_percent),
        max_celsius: f64::from(ctx.config.alert.max_celsius),
    };
    let mut list: Vec<Check> = vec![];

    let info = sysinfo(r);
    let sens = sensors(r);
    match &info {
        Ok(i) => {
            list.push(checks::memory(i, &limits));
            list.push(checks::space(
                "overlay",
                "Flash storage (/)",
                &i.root,
                &limits,
            ));
            list.push(checks::space("tmp", "/tmp (RAM)", &i.tmp, &limits));
            list.push(checks::load(i, sens.as_ref().ok().and_then(|s| s.cores)));
        }
        Err(e) => {
            for (id, title) in [
                ("memory", "Memory"),
                ("overlay", "Flash storage (/)"),
                ("tmp", "/tmp (RAM)"),
                ("load", "CPU load"),
            ] {
                list.push(Check::unknown(id, title, e));
            }
        }
    }
    match &sens {
        Ok(s) => list.push(checks::temperature(&s.zones, s.unreadable, &limits)),
        Err(e) => list.push(Check::unknown("temperature", "Temperature", e)),
    }

    let ifaces = load_interfaces(r);
    let zones = Firewall::load(r).map(|f| f.zones).unwrap_or_default();
    match &ifaces {
        Ok(i) => list.push(checks::wan(i, &zones)),
        Err(e) => list.push(Check::unknown("wan", "Internet connection", e)),
    }

    match r.call(&Call::read("network.device", "status")) {
        Ok(devices) => {
            let wan_devices: Vec<String> = ifaces
                .as_deref()
                .map(|i| {
                    wan_interfaces(i, &zones)
                        .iter()
                        .flat_map(|w| [w.device.clone(), w.base_device.clone()])
                        .filter(|d| !d.is_empty())
                        .collect()
                })
                .unwrap_or_default();
            list.extend(checks::links(&devices, &wan_devices));
            list.push(checks::errors(&devices));
        }
        Err(e) => {
            list.push(Check::unknown("link", "Link speed", &e));
            list.push(Check::unknown("errors", "Interface errors", &e));
        }
    }

    match super::logs::fetch(r) {
        Ok(entries) => list.extend(checks::log(&entries)),
        Err(e) => {
            list.push(Check::unknown("oom", "Out-of-memory and kernel panics", &e));
            list.push(Check::unknown("kernel_errors", "Kernel errors", &e));
        }
    }

    list.sort_by_key(|c| c.level);
    let count = |l: Level| list.iter().filter(|c| c.level == l).count();
    let problems = count(Level::Critical) + count(Level::Warning);
    let unknown = count(Level::Unknown);
    let (verdict, status) = if problems > 0 {
        (format!("{problems} problem(s) found"), "problems")
    } else if unknown > 0 {
        (
            format!("no problems found, but {unknown} check(s) could not be done"),
            "incomplete",
        )
    } else {
        ("no problems found".to_string(), "ok")
    };
    let mut t = format!("Health: {verdict}\n");
    for c in &list {
        let mark = match c.level {
            Level::Critical => "CRITICAL",
            Level::Warning => "WARNING",
            Level::Unknown => "UNKNOWN",
            Level::Info => "info",
            Level::Ok => "ok",
        };
        let _ = writeln!(t, "  [{mark}] {}: {}", c.title, safe(&c.detail));
    }
    let data =
        json!({ "status": status, "problems": problems, "unknown": unknown, "checks": list });
    Ok(Outcome::new(data, t).with_exit(u8::from(problems + unknown > 0)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::FakeRouter;
    use serde_json::{Value, json};

    const SCRIPT_OUT: &str = "cpus 0-1\ncpuinfo 2\ntemp thermal_zone0 52000 cpu\ndone\n";

    fn healthy() -> FakeRouter {
        FakeRouter::new()
            .on("system", "info", json!({"uptime": 100, "load": [6554, 6554, 6554],
                "memory": {"total": 268435456, "free": 134217728, "available": 134217728},
                "root": {"total": 100000000, "free": 50000000, "avail": 50000000},
                "tmp": {"total": 100000000, "free": 90000000}}))
            .on("network.interface", "dump", json!({"interface": [
                {"interface": "wan", "up": true, "l3_device": "eth1",
                 "route": [{"target": "0.0.0.0", "mask": 0, "nexthop": "198.51.100.1"}]}]}))
            .on("network.device", "status", json!({
                "eth1": {"speed": "1000F", "carrier": true, "link-supported": ["1000baseT-F"],
                         "statistics": {"rx_packets": 5000, "tx_packets": 5000}}}))
            .on("log", "read", json!({"log": [{"msg": "dnsmasq[1]: started", "priority": 30, "source": 0, "time": 1}]}))
            .handle_exec(|e| {
                e.argv.first().is_some_and(|a| a == "sh").then(|| {
                    Ok(crate::router::ExecOutput { stdout: SCRIPT_OUT.into(), ..Default::default() })
                })
            })
    }

    #[test]
    fn a_healthy_router_passes_every_check() {
        let o = run(&healthy().ctx(), &Args {}).unwrap();
        assert_eq!(o.exit, 0, "{}", o.text);
        assert_eq!(o.data["status"], "ok");
        assert!(
            o.text.starts_with("Health: no problems found"),
            "{}",
            o.text
        );
    }

    #[test]
    fn unreadable_checks_are_never_reported_as_fine() {
        let o = run(&FakeRouter::new().ctx(), &Args {}).unwrap();
        assert_eq!(o.exit, 1);
        assert_eq!(o.data["status"], "incomplete");
        let checks = o.data["checks"].as_array().unwrap();
        assert!(checks.iter().all(|c| c["level"] != "ok"), "{}", o.text);
        assert!(o.text.contains("could not be done"), "{}", o.text);
    }

    #[test]
    fn problems_come_first_and_set_the_exit_status() {
        let r = healthy()
            .on("system", "info", json!({"load": [655360, 655360, 655360],
                "memory": {"total": 268435456, "available": 1048576},
                "root": {"total": 100000000, "avail": 50000000}, "tmp": {"total": 1000, "free": 900}}))
            .on("network.interface", "dump", json!({"interface": [
                {"interface": "wan", "up": false, "l3_device": "eth1", "route": []}]}));
        let o = run(&r.ctx(), &Args {}).unwrap();
        assert_eq!(o.exit, 1);
        assert_eq!(o.data["status"], "problems");
        let first = &o.data["checks"][0];
        assert_eq!(first["level"], "critical");
        let ids: Vec<&str> = o.data["checks"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|c| c["level"] == "critical")
            .filter_map(|c| c["id"].as_str())
            .collect();
        assert!(
            ids.contains(&"memory") && ids.contains(&"wan") && ids.contains(&"load"),
            "{ids:?}"
        );
        let rank = |l: &Value| {
            ["critical", "warning", "unknown", "info", "ok"]
                .iter()
                .position(|x| l == x)
                .unwrap()
        };
        let levels: Vec<usize> = o.data["checks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| rank(&c["level"]))
            .collect();
        assert!(levels.windows(2).all(|w| w[0] <= w[1]));
        assert!(r.writes().is_empty());
    }
}
