//! `traffic`: bytes, errors and rate per device between two samples.
use super::util::bytes;
use crate::context::Ctx;
use crate::error::{Error, Result};
use crate::model::number;
use crate::outcome::{Outcome, table};
use crate::router::{Call, Exec, Router};
use serde::Serialize;
use serde_json::{Value, json};
use std::time::{Duration, Instant};

#[derive(Debug, clap::Args)]
pub struct Args {
    /// Length of the measurement in seconds
    #[arg(long, value_name = "SECS", default_value_t = 3, value_parser = clap::value_parser!(u64).range(1..=3600))]
    pub watch: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Counters {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_errors: u64,
    pub tx_errors: u64,
    pub rx_dropped: u64,
    pub tx_dropped: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Row {
    pub device: String,
    pub up: bool,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_errors: u64,
    pub tx_errors: u64,
    pub rx_dropped: u64,
    pub tx_dropped: u64,
    /// Bytes per second over the measurement; `None` when the counters went backwards.
    pub rx_rate: Option<f64>,
    pub tx_rate: Option<f64>,
    /// The device restarted between the samples (or was removed): no rate can be given.
    pub counter_reset: bool,
}

pub fn sample(router: &dyn Router) -> Result<Vec<(String, bool, Counters)>> {
    let v = router.call(&Call::read("network.device", "status"))?;
    let map = v
        .as_object()
        .ok_or_else(|| Error::failed("network.device status returned no devices"))?;
    Ok(map
        .iter()
        .filter(|(_, d)| d["statistics"].is_object())
        .map(|(name, d)| {
            let s = &d["statistics"];
            let n = |k: &str| number(s, k).unwrap_or(0);
            (
                name.clone(),
                d["up"] == true,
                Counters {
                    rx_bytes: n("rx_bytes"),
                    tx_bytes: n("tx_bytes"),
                    rx_errors: n("rx_errors"),
                    tx_errors: n("tx_errors"),
                    rx_dropped: n("rx_dropped"),
                    tx_dropped: n("tx_dropped"),
                },
            )
        })
        .collect())
}

/// Devices in `second` that were not in `first` have no rate.
pub fn compare(
    first: &[(String, bool, Counters)],
    second: &[(String, bool, Counters)],
    elapsed: f64,
) -> Vec<Row> {
    second
        .iter()
        .map(|(name, up, b)| {
            let before = first.iter().find(|(n, ..)| n == name).map(|x| &x.2);
            let reset = before.is_none_or(|a| b.rx_bytes < a.rx_bytes || b.tx_bytes < a.tx_bytes);
            let rate = |a: u64, b: u64| (!reset && elapsed > 0.0).then(|| (b - a) as f64 / elapsed);
            let a = before.cloned().unwrap_or_default();
            Row {
                device: name.clone(),
                up: *up,
                rx_bytes: b.rx_bytes,
                tx_bytes: b.tx_bytes,
                rx_errors: b.rx_errors,
                tx_errors: b.tx_errors,
                rx_dropped: b.rx_dropped,
                tx_dropped: b.tx_dropped,
                rx_rate: rate(a.rx_bytes, b.rx_bytes),
                tx_rate: rate(a.tx_bytes, b.tx_bytes),
                counter_reset: reset,
            }
        })
        .collect()
}

fn rate(r: Option<f64>, reset: bool) -> String {
    match r {
        Some(r) => format!("{}/s", bytes(r as u64)),
        None if reset => "reset".into(),
        None => "?".into(),
    }
}

/// A sample with the time it stands for. The router's own uptime, read before and after the
/// counters, says when they were read; our clock includes the round trip of the call, which differs
/// between the first sample (connecting) and the second.
struct Timed {
    counters: Vec<(String, bool, Counters)>,
    router_secs: Option<f64>,
    local_secs: f64,
}

fn uptime(router: &dyn Router) -> Option<f64> {
    let out = router.exec(&Exec::read(["cat", "/proc/uptime"])).ok()?;
    let text = out.text();
    (out.exit == 0).then_some(())?;
    text.split_whitespace().next()?.parse().ok()
}

fn timed(router: &dyn Router, base: Instant) -> Result<Timed> {
    let (u0, l0) = (uptime(router), base.elapsed().as_secs_f64());
    let counters = sample(router)?;
    let (l1, u1) = (base.elapsed().as_secs_f64(), uptime(router));
    Ok(Timed {
        counters,
        router_secs: u0.zip(u1).map(|(a, b)| (a + b) / 2.0),
        local_secs: (l0 + l1) / 2.0,
    })
}

/// Seconds between two samples and whose clock says so.
fn between(a: &Timed, b: &Timed) -> (f64, &'static str) {
    match a.router_secs.zip(b.router_secs) {
        Some((x, y)) if y > x => (y - x, "router"),
        _ => (b.local_secs - a.local_secs, "local"),
    }
}

pub fn run(ctx: &Ctx, args: &Args) -> Result<Outcome> {
    let base = Instant::now();
    let first = timed(&*ctx.router, base)?;
    std::thread::sleep(Duration::from_secs(args.watch));
    let second = timed(&*ctx.router, base)?;
    let (elapsed, clock) = between(&first, &second);
    let (first, second) = (first.counters, second.counters);
    let mut rows = compare(&first, &second, elapsed);
    rows.retain(|r| r.device != "lo");
    rows.sort_by(|a, b| {
        (b.rx_rate.unwrap_or(0.0) + b.tx_rate.unwrap_or(0.0))
            .total_cmp(&(a.rx_rate.unwrap_or(0.0) + a.tx_rate.unwrap_or(0.0)))
            .then(a.device.cmp(&b.device))
    });
    let mut cells = vec![
        [
            "DEVICE", "STATE", "RX", "TX", "RX RATE", "TX RATE", "ERRORS", "DROPPED",
        ]
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>(),
    ];
    for r in &rows {
        cells.push(vec![
            r.device.clone(),
            if r.up { "up" } else { "down" }.into(),
            bytes(r.rx_bytes),
            bytes(r.tx_bytes),
            rate(r.rx_rate, r.counter_reset),
            rate(r.tx_rate, r.counter_reset),
            (r.rx_errors + r.tx_errors).to_string(),
            (r.rx_dropped + r.tx_dropped).to_string(),
        ]);
    }
    let mut text = table(&cells);
    text += &format!(
        "Rates are averages over {elapsed:.1} s ({clock} clock); byte, error and drop counts are totals since the device started.\n"
    );
    let data: Value = json!({ "seconds": elapsed, "clock": clock, "devices": rows });
    Ok(Outcome::new(data, text))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::FakeRouter;
    use std::sync::{Arc, Mutex};

    fn c(rx: u64, tx: u64) -> Counters {
        Counters {
            rx_bytes: rx,
            tx_bytes: tx,
            ..Default::default()
        }
    }

    #[test]
    fn rates_and_resets() {
        let a = vec![
            ("eth0".to_string(), true, c(1000, 500)),
            ("eth1".to_string(), true, c(9000, 9000)),
        ];
        let b = vec![
            ("eth0".to_string(), true, c(3000, 500)),
            ("eth1".to_string(), true, c(10, 20)),
            ("new0".to_string(), true, c(5, 5)),
        ];
        let rows = compare(&a, &b, 2.0);
        assert_eq!(rows[0].rx_rate, Some(1000.0));
        assert_eq!(rows[0].tx_rate, Some(0.0));
        assert!(rows[1].counter_reset && rows[1].rx_rate.is_none());
        assert!(
            rows[2].counter_reset,
            "a device that appeared has no baseline"
        );
        assert_eq!(rate(rows[1].rx_rate, true), "reset");
    }

    fn counting_router(uptimes: Option<Vec<&'static str>>) -> FakeRouter {
        let n = Arc::new(Mutex::new(0u64));
        let r = FakeRouter::new().handle(move |call| {
            (call.object == "network.device").then(|| {
                let mut k = n.lock().unwrap();
                *k += 1000;
                Ok(json!({"eth0": {"up": true, "statistics": {"rx_bytes": *k, "tx_bytes": 7}}, "lo": {"statistics": {}}}))
            })
        });
        let Some(values) = uptimes else { return r };
        let next = Arc::new(Mutex::new(values.into_iter()));
        r.handle_exec(move |e| {
            (e.argv[0] == "cat").then(|| {
                let v = next.lock().unwrap().next().unwrap_or("0.00 0.00");
                Ok(crate::router::ExecOutput {
                    stdout: format!("{v} 1.00\n").into(),
                    ..Default::default()
                })
            })
        })
    }

    #[test]
    fn the_routers_own_clock_times_the_samples() {
        // The router says 2 s passed between the samples, whatever our sleep and round trips took.
        let r = counting_router(Some(vec!["100.00", "100.00", "102.00", "102.00"]));
        let o = run(&r.ctx(), &Args { watch: 1 }).unwrap();
        assert_eq!(o.data["clock"], "router");
        assert_eq!(o.data["seconds"], 2.0);
        assert_eq!(o.data["devices"][0]["rx_rate"], 500.0);
        assert!(r.writes().is_empty());
        assert_eq!(
            o.data["devices"].as_array().unwrap().len(),
            1,
            "lo is skipped"
        );
    }

    #[test]
    fn without_a_router_clock_the_local_one_is_used_and_said() {
        let r = counting_router(None);
        let o = run(&r.ctx(), &Args { watch: 1 }).unwrap();
        assert_eq!(o.data["clock"], "local");
        let rx = o.data["devices"][0]["rx_rate"].as_f64().unwrap();
        assert!(rx > 100.0 && rx <= 1000.0, "{rx}");
        assert!(o.text.contains("local clock"));
    }
}
