//! `logs`: the system log, filtered on this side so that no value reaches a shell.
use super::util::clock;
use crate::context::Ctx;
use crate::error::{Error, Result};
use crate::model::{list, number, text};
use crate::outcome::{Outcome, safe};
use crate::router::{Call, Exec, Router};
use serde::Serialize;
use serde_json::{Value, json};
use std::fmt::Write;

#[derive(Debug, clap::Args)]
pub struct Args {
    /// Only this program, e.g. `dnsmasq` (also `dnsmasq-dhcp`)
    #[arg(long, value_name = "NAME")]
    pub program: Option<String>,
    /// This level or worse: emerg, alert, crit, err, warn, notice, info, debug
    #[arg(long, value_name = "LEVEL")]
    pub level: Option<String>,
    /// Only lines that contain this text (ignoring case)
    #[arg(long, value_name = "TEXT")]
    pub grep: Option<String>,
    /// Only the last period, e.g. `90s`, `10m`, `2h`, `1d`
    #[arg(long, value_name = "PERIOD")]
    pub since: Option<String>,
    /// Number of lines to show (the newest ones)
    #[arg(long, short = 'n', default_value_t = 100, value_name = "N")]
    pub lines: usize,
    /// The kernel's own log (dmesg) instead of the system log
    #[arg(long)]
    pub kernel: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct LogEntry {
    /// Milliseconds since the epoch, when the router says.
    pub time_ms: Option<u64>,
    pub kernel: bool,
    /// 0 (emergency) to 7 (debug).
    pub severity: u8,
    pub facility: u8,
    pub program: String,
    pub msg: String,
}

const LEVELS: [&str; 8] = [
    "emerg", "alert", "crit", "err", "warn", "notice", "info", "debug",
];
const FACILITIES: [&str; 12] = [
    "kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron", "authpriv",
    "ftp",
];

pub fn level_number(name: &str) -> Option<u8> {
    let lower = name.to_lowercase();
    let n = match lower.as_str() {
        "error" => "err",
        "warning" => "warn",
        "critical" => "crit",
        "panic" => "emerg",
        other => other,
    };
    LEVELS.iter().position(|l| *l == n).map(|i| i as u8)
}

fn facility_name(f: u8) -> String {
    match FACILITIES.get(f as usize) {
        Some(n) => (*n).to_string(),
        None if (16..24).contains(&f) => format!("local{}", f - 16),
        None => f.to_string(),
    }
}

/// `3600`, `90s`, `10m`, `2h`, `1d`, `1w`.
pub fn parse_period(text: &str) -> Result<u64> {
    let t = text.trim();
    let (digits, unit) = t.split_at(t.find(|c: char| !c.is_ascii_digit()).unwrap_or(t.len()));
    let n: u64 = digits.parse().map_err(|_| bad_period(text))?;
    let mult = match unit {
        "" | "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86400,
        "w" => 604800,
        _ => return Err(bad_period(text)),
    };
    n.checked_mul(mult).ok_or_else(|| bad_period(text))
}

fn bad_period(t: &str) -> Error {
    Error::Usage(format!("{t:?} is not a period such as 90s, 10m, 2h or 1d"))
}

/// `dnsmasq[123]: text` -> (`dnsmasq`, ...). Kernel lines have no program.
fn split_program(msg: &str) -> String {
    match msg.split_once(": ") {
        Some((head, _)) if !head.contains(' ') && !head.starts_with('[') => {
            head.split('[').next().unwrap_or(head).to_string()
        }
        _ => String::new(),
    }
}

/// `log read` (ubox logd): `priority` is the syslog value (facility * 8 + severity), `source` 0 is
/// the kernel and 1 syslog, `time` is milliseconds since the epoch.
pub fn parse_log_read(v: &Value) -> Vec<LogEntry> {
    list(v, "log")
        .iter()
        .map(|e| {
            let p = number(e, "priority").unwrap_or(6);
            let msg = text(e, "msg");
            let kernel = match number(e, "source") {
                Some(source) => source == 0,
                None => p >> 3 == 0,
            };
            LogEntry {
                time_ms: number(e, "time"),
                kernel,
                severity: (p & 7) as u8,
                facility: (p >> 3).min(255) as u8,
                program: if kernel {
                    "kernel".into()
                } else {
                    split_program(&msg)
                },
                msg,
            }
        })
        .collect()
}

/// `Sun Dec 13 10:00:00 2026 daemon.info dnsmasq[1]: text`
pub fn parse_logread(output: &str) -> Vec<LogEntry> {
    output
        .lines()
        .filter_map(|line| {
            // The date has a padded day (`Dec  3`), so count words, not spaces.
            let mut rest = line.trim_start();
            for _ in 0..5 {
                rest = rest.split_once(char::is_whitespace)?.1.trim_start();
            }
            let (tag, msg) = rest.split_once(char::is_whitespace).unwrap_or((rest, ""));
            let msg = msg.trim_start().to_string();
            let (fac, lev) = tag.split_once('.')?;
            let facility = FACILITIES.iter().position(|n| *n == fac).unwrap_or(1) as u8;
            let kernel = facility == 0;
            Some(LogEntry {
                time_ms: None,
                kernel,
                severity: level_number(lev).unwrap_or(6),
                facility,
                program: if kernel {
                    "kernel".into()
                } else {
                    split_program(&msg)
                },
                msg,
            })
        })
        .collect()
}

/// `dmesg -r` (`<4>[   12.3] text`) or plain `dmesg`.
pub fn parse_dmesg(output: &str) -> Vec<LogEntry> {
    output
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            let (sev, rest) = match l.strip_prefix('<').and_then(|r| r.split_once('>')) {
                Some((n, rest)) if n.parse::<u16>().is_ok() => {
                    (n.parse::<u16>().unwrap_or(6) & 7, rest)
                }
                _ => (6, l),
            };
            LogEntry {
                kernel: true,
                severity: sev as u8,
                program: "kernel".into(),
                msg: rest.to_string(),
                ..Default::default()
            }
        })
        .collect()
}

/// Everything the router still holds. `ubus log read`, else `logread`.
pub fn fetch(router: &dyn Router) -> Result<Vec<LogEntry>> {
    let call = Call::read("log", "read")
        .arg("stream", false)
        .arg("oneshot", true);
    match router.call(&call) {
        Ok(v) => Ok(parse_log_read(&v)),
        Err(first) => match router.exec(&Exec::read(["logread"])) {
            Ok(o) if o.exit == 0 => Ok(parse_logread(&o.text())),
            _ => Err(first),
        },
    }
}

fn fetch_kernel(router: &dyn Router) -> Result<Vec<LogEntry>> {
    for argv in [vec!["dmesg", "-r"], vec!["dmesg"]] {
        if let Ok(o) = router.exec(&Exec::read(argv))
            && o.exit == 0
        {
            return Ok(parse_dmesg(&o.text()));
        }
    }
    Ok(fetch(router)?.into_iter().filter(|e| e.kernel).collect())
}

pub fn filter(
    entries: Vec<LogEntry>,
    a: &Args,
    newest_first_cutoff: Option<u64>,
) -> Result<Vec<LogEntry>> {
    let max_sev =
        match &a.level {
            Some(l) => Some(level_number(l).ok_or_else(|| {
                Error::Usage(format!("{l:?} is not a level: {}", LEVELS.join(", ")))
            })?),
            None => None,
        };
    let needle = a.grep.as_ref().map(|g| g.to_lowercase());
    let prog = a.program.as_ref().map(|p| p.to_lowercase());
    let mut out: Vec<LogEntry> = entries
        .into_iter()
        .filter(|e| max_sev.is_none_or(|m| e.severity <= m))
        .filter(|e| {
            needle
                .as_ref()
                .is_none_or(|n| e.msg.to_lowercase().contains(n))
        })
        .filter(|e| {
            prog.as_ref().is_none_or(|p| {
                let name = e.program.to_lowercase();
                name == *p || name.starts_with(&format!("{p}-"))
            })
        })
        .filter(|e| newest_first_cutoff.is_none_or(|c| e.time_ms.is_some_and(|t| t >= c)))
        .collect();
    let skip = out.len().saturating_sub(a.lines.clamp(1, 10_000));
    out.drain(..skip);
    Ok(out)
}

fn router_now(router: &dyn Router, entries: &[LogEntry]) -> Option<(u64, bool)> {
    if let Ok(o) = router.exec(&Exec::read(["date", "+%s"]))
        && let Some(n) = o.text().trim().parse::<u64>().ok().filter(|_| o.exit == 0)
    {
        return Some((n * 1000, true));
    }
    entries
        .iter()
        .filter_map(|e| e.time_ms)
        .max()
        .map(|t| (t, false))
}

pub fn run(ctx: &Ctx, a: &Args) -> Result<Outcome> {
    if let Some(l) = &a.level {
        level_number(l)
            .ok_or_else(|| Error::Usage(format!("{l:?} is not a level: {}", LEVELS.join(", "))))?;
    }
    let period = a.since.as_deref().map(parse_period).transpose()?;
    let r = &*ctx.router;
    let all = if a.kernel {
        fetch_kernel(r)?
    } else {
        fetch(r)?
    };
    let mut note = String::new();
    let cutoff = match period {
        None => None,
        Some(p) => {
            if !all.iter().any(|e| e.time_ms.is_some()) {
                return Err(Error::failed(
                    "--since needs time stamps, which the router's log did not provide here; use --lines instead",
                ));
            }
            let (now, exact) = router_now(r, &all)
                .ok_or_else(|| Error::failed("cannot tell what time it is on the router"))?;
            if !exact {
                note = "The router's clock could not be read: --since counts from the newest log line.\n".into();
            }
            Some(now.saturating_sub(p * 1000))
        }
    };
    let total = all.len();
    let shown = filter(all, a, cutoff)?;
    let mut t = note;
    for e in &shown {
        if let Some(ms) = e.time_ms.filter(|m| *m > 0) {
            let _ = write!(t, "{} ", clock(ms / 1000));
        }
        let _ = writeln!(
            t,
            "{}.{} {}",
            facility_name(e.facility),
            LEVELS[usize::from(e.severity.min(7))],
            safe(&e.msg)
        );
    }
    if shown.is_empty() {
        let _ = writeln!(
            t,
            "No matching lines ({total} lines in the router's log; its buffer is small, older lines are gone)."
        );
    }
    let data = json!({ "lines": shown, "matched_of": total, "times_are": "UTC" });
    Ok(Outcome::new(data, t))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::FakeRouter;

    fn args() -> Args {
        Args {
            program: None,
            level: None,
            grep: None,
            since: None,
            lines: 100,
            kernel: false,
        }
    }

    fn router() -> FakeRouter {
        FakeRouter::new().on("log", "read", json!({"log": [
            {"msg": "dnsmasq-dhcp[1]: DHCPACK(br-lan) 192.0.2.5 aa:bb phone", "id": 1, "priority": 30, "source": 1, "time": 1000000},
            {"msg": "hostapd: phy0-ap0: STA aa:bb:cc IEEE 802.11: disassociated", "id": 2, "priority": 28, "source": 1, "time": 2000000},
            {"msg": "[   10.1] Out of memory: Killed process 77 (x)", "id": 3, "priority": 3, "source": 0, "time": 3000000},
            {"msg": "dropbear[9]: Bad password attempt\u{1b}[2J", "id": 4, "priority": 37, "source": 1, "time": 4000000}]}))
    }

    #[test]
    fn filters_combine() {
        let r = router();
        let mut a = args();
        a.program = Some("dnsmasq".into());
        let o = run(&r.ctx(), &a).unwrap();
        assert_eq!(o.data["lines"].as_array().unwrap().len(), 1);
        let mut a = args();
        a.level = Some("warning".into());
        let o = run(&r.ctx(), &a).unwrap();
        assert_eq!(o.data["lines"].as_array().unwrap().len(), 2);
        let mut a = args();
        a.grep = Some("PASSWORD".into());
        let o = run(&r.ctx(), &a).unwrap();
        assert!(!o.text.contains('\u{1b}'), "{:?}", o.text);
        assert!(
            o.text.contains("auth.notice") || o.text.contains("authpriv"),
            "{}",
            o.text
        );
        let mut a = args();
        a.lines = 1;
        a.kernel = true;
        let o = run(&r.ctx(), &a).unwrap();
        assert!(o.text.contains("Out of memory"), "{}", o.text);
    }

    #[test]
    fn since_counts_from_the_routers_clock_and_reports_a_guess() {
        let r = router().prints(&["date"], "4010\n");
        let mut a = args();
        a.since = Some("10s".into());
        let o = run(&r.ctx(), &a).unwrap();
        assert_eq!(o.data["lines"].as_array().unwrap().len(), 1);
        let o = run(&router().ctx(), &a).unwrap();
        assert!(o.text.contains("newest log line"), "{}", o.text);
        assert!(parse_period("5x").is_err());
        assert_eq!(parse_period("2h").unwrap(), 7200);
    }

    #[test]
    fn logread_text_is_understood() {
        let e = parse_logread(
            "Sun Dec 13 10:00:00 2026 daemon.err dnsmasq[12]: failed\nSun Dec 13 10:00:01 2026 kern.warn kernel: [ 1.0] hot\n",
        );
        assert_eq!(e[0].program, "dnsmasq");
        assert_eq!(e[0].severity, 3);
        assert!(e[1].kernel);
        assert_eq!(parse_dmesg("<3>[ 1.0] bad\n[ 2.0] plain")[0].severity, 3);
    }

    #[test]
    fn an_unknown_level_is_a_usage_error() {
        let mut a = args();
        a.level = Some("loud".into());
        assert_eq!(run(&router().ctx(), &a).unwrap_err().exit_code(), 2);
    }

    #[test]
    fn logread_dates_with_a_padded_day() {
        let e = parse_logread("Sun Dec  3 10:00:00 2026 daemon.err dnsmasq[12]: failed to bind\n");
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].msg, "dnsmasq[12]: failed to bind");
        assert_eq!(e[0].program, "dnsmasq");
        assert_eq!(e[0].severity, 3);
    }
}
