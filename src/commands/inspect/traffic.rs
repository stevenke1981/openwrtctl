//! `traffic`: bytes, errors and rate per device between two samples.
use super::util::bytes;
use crate::context::Ctx;
use crate::error::{Error, Result};
use crate::model::number;
use crate::outcome::{Outcome, table};
use crate::router::{Call, Router};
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

pub fn run(ctx: &Ctx, args: &Args) -> Result<Outcome> {
    let first = sample(&*ctx.router)?;
    let started = Instant::now();
    std::thread::sleep(Duration::from_secs(args.watch));
    let second = sample(&*ctx.router)?;
    let elapsed = started.elapsed().as_secs_f64();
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
        "Rates are averages over {elapsed:.1} s; byte, error and drop counts are totals since the device started.\n"
    );
    let data: Value = json!({ "seconds": elapsed, "devices": rows });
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

    #[test]
    fn two_samples_are_taken_and_nothing_is_written() {
        let n = Arc::new(Mutex::new(0u64));
        let n2 = n.clone();
        let r = FakeRouter::new().handle(move |call| {
            (call.object == "network.device").then(|| {
                let mut k = n2.lock().unwrap();
                *k += 1000;
                Ok(json!({"eth0": {"up": true, "statistics": {"rx_bytes": *k, "tx_bytes": 7}}, "lo": {"statistics": {}}}))
            })
        });
        let o = run(&r.ctx(), &Args { watch: 1 }).unwrap();
        assert_eq!(r.sent().len(), 2);
        assert!(r.writes().is_empty());
        let rx = o.data["devices"][0]["rx_rate"].as_f64().unwrap();
        assert!(rx > 100.0 && rx <= 1000.0, "{rx}");
        assert_eq!(
            o.data["devices"].as_array().unwrap().len(),
            1,
            "lo is skipped"
        );
    }
}
