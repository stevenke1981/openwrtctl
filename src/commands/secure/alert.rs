//! `alert`: one pass over health and security, with a webhook for what changed.
mod collect;
mod push;
mod state;

use super::checks;
use super::logins;
use crate::config::state_dir;
use crate::context::Ctx;
use crate::error::{Error, Result};
use crate::firmware::releases::Releases;
use crate::outcome::{Outcome, safe};
use collect::Seen;
use push::Webhook;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use state::{Condition, Loaded, State, Store};
use std::collections::BTreeSet;
use std::path::Path;

#[derive(Debug, clap::Args)]
pub struct Args {
    /// Report sign-ins since then instead of since the last run: 30m, 12h, 7d or a time such as
    /// 2026-01-31T08:00:00Z
    #[arg(long, value_name = "TIME")]
    since: Option<String>,
    /// Do not remember this run
    #[arg(long, conflicts_with = "push")]
    no_update: bool,
    /// Send what changed to the webhook in `alert.webhook_file`
    #[arg(long)]
    push: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Critical,
    Warning,
    Info,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// Holds until it is over.
    Condition,
    /// Happened once.
    Event,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Alert {
    pub level: Level,
    pub code: String,
    pub subject: String,
    pub kind: Kind,
    pub message: String,
}

impl Alert {
    fn key(&self) -> String {
        match self.subject.as_str() {
            "" => self.code.clone(),
            s => format!("{}:{s}", self.code),
        }
    }
    fn event(level: Level, code: &str, subject: &str, message: String) -> Alert {
        Alert {
            level,
            code: code.into(),
            subject: subject.into(),
            kind: Kind::Event,
            message,
        }
    }
}

const DAY: i64 = 24 * 3600;
/// Clocks of router and computer may disagree by this much before a restart is assumed.
const SLACK: i64 = 120;

pub fn run(ctx: &Ctx, args: &Args) -> Result<Outcome> {
    let webhook = match args.push {
        true => Some(Webhook::load(&ctx.config.alert.webhook_file)?),
        false => None,
    };
    let send = webhook.as_ref().map(|w| move |body: &Value| w.send(body));
    let send = send.as_ref().map(|s| s as &Send);
    let world = World {
        releases: &checks::fetch_releases,
        dir: &state_dir()?,
        now: jiff::Timestamp::now().as_second(),
        send,
    };
    pass(ctx, args, &world)
}

type Send<'a> = dyn Fn(&Value) -> Result<()> + 'a;

/// Everything outside of the router, so that tests can replace it.
struct World<'a> {
    releases: &'a dyn Fn() -> Result<Releases>,
    dir: &'a Path,
    now: i64,
    /// Set with `--push`.
    send: Option<&'a Send<'a>>,
}

fn pass(ctx: &Ctx, args: &Args, world: &World) -> Result<Outcome> {
    let now = world.now;
    let since = args
        .since
        .as_deref()
        .map(|t| parse_since(t, now))
        .transpose()?;
    let known = known_clients(ctx)?;
    let store = Store::open(world.dir, &ctx.config.router.host, !args.no_update)?;
    let mut events: Vec<Alert> = vec![];
    let before = match store.load(now)? {
        Loaded::First => None,
        Loaded::Known(s) => Some(*s),
        Loaded::Damaged(why) => {
            let message = format!("{why}; changes since the last run are lost");
            events.push(Alert::event(Level::Warning, "state-damaged", "", message));
            None
        }
    };
    let seen = collect::look(ctx, world.releases)?;
    let mut state = before.clone().unwrap_or_default();
    state.version = State::VERSION;
    state.time = now;
    state.pushes |= world.send.is_some();
    compare(
        ctx,
        before.as_ref(),
        &seen,
        since,
        &known,
        &mut state,
        &mut events,
    );
    if before.is_none() && since.is_none() {
        events.extend(already_there(ctx, &seen, &known));
    }
    let resolved = conditions(&mut state, &seen, now);
    state.queue(&events, resolved);
    // Before sending: a crash must not lose the events.
    store.save(&state)?;

    let unknown = seen.unknown.len();
    let mut alerts = seen.conditions;
    alerts.extend(events);
    let mut pushed = Value::Null;
    if let Some(send) = world.send {
        pushed = match message(&ctx.config.router.name, &state, now) {
            None => json!({"sent": false, "reason": "nothing new"}),
            Some(body) => match send(&body) {
                Ok(()) => {
                    delivered(&mut state, &body, now);
                    store.save(&state)?;
                    json!({"sent": true})
                }
                Err(e) => {
                    let error = safe(&e.to_string());
                    let text = format!("the webhook did not take the message: {error}");
                    alerts.push(Alert::event(Level::Warning, "push-failed", "", text));
                    json!({"sent": false, "reason": error})
                }
            },
        };
    }
    alerts.sort_by_key(|a| a.level);
    let exit = u8::from(alerts.iter().any(|a| a.level < Level::Info));
    let mut text: String = alerts.iter().map(line).collect();
    if alerts.is_empty() {
        text = match unknown {
            0 => "All clear.\n".into(),
            _ => "No alerts, but not everything could be checked.\n".into(),
        };
    }
    if before.is_none() {
        text += match args.no_update {
            true => "No earlier run to compare with.\n",
            false => "First run: changes are reported from now on.\n",
        };
    }
    let data = json!({
        "router": ctx.config.router.name,
        "first_run": before.is_none(),
        "alerts": alerts,
        "push": pushed,
    });
    Ok(Outcome::new(data, text).with_exit(exit))
}

fn line(a: &Alert) -> String {
    let level = match a.level {
        Level::Critical => "CRITICAL",
        Level::Warning => "WARNING",
        Level::Info => "info",
    };
    format!("{level:<8} {}: {}\n", safe(&a.key()), safe(&a.message))
}

fn parse_since(text: &str, now: i64) -> Result<i64> {
    let t = text.trim();
    let wrong = || {
        Error::Usage(format!(
            "--since {text:?} is neither 30m, 12h, 7d nor a time"
        ))
    };
    if let Ok(time) = t.parse::<jiff::Timestamp>() {
        return Ok(time.as_second());
    }
    let unit = t.chars().last().ok_or_else(wrong)?;
    let seconds = match unit {
        's' => 1,
        'm' => 60,
        'h' => 3600,
        'd' => DAY,
        _ => return Err(wrong()),
    };
    let count: u32 = t[..t.len() - 1].parse().map_err(|_| wrong())?;
    Ok(now - i64::from(count) * seconds)
}

fn known_clients(ctx: &Ctx) -> Result<BTreeSet<String>> {
    let all = ctx.config.alert.known_clients.iter();
    all.map(|c| {
        collect::mac(c).ok_or_else(|| {
            Error::Usage(format!(
                "alert.known_clients: {c:?} is not a hardware address"
            ))
        })
    })
    .collect()
}

/// Finds the events and moves the baseline. A part that was not read keeps its old one.
fn compare(
    ctx: &Ctx,
    before: Option<&State>,
    seen: &Seen,
    since: Option<i64>,
    known: &BTreeSet<String>,
    state: &mut State,
    events: &mut Vec<Alert>,
) {
    let mut restarted = false;
    if let Some(uptime) = seen.uptime {
        if let Some((b, old)) = before.and_then(|b| Some((b, b.uptime?))) {
            let passed = state.time - b.time;
            restarted = uptime < old || (uptime as i64) + SLACK < passed;
        }
        if restarted {
            let message = format!("the router restarted {} minutes ago", uptime / 60);
            events.push(Alert::event(Level::Warning, "restarted", "", message));
        }
        state.uptime = Some(uptime);
    }
    if let Some(now) = &seen.wan_addresses {
        if let Some(old) = before.and_then(|b| b.wan_addresses.as_ref())
            && old != now
        {
            let list = |s: &BTreeSet<String>| match s.is_empty() {
                true => "none".to_string(),
                false => s.iter().cloned().collect::<Vec<_>>().join(", "),
            };
            let message = format!(
                "the internet address changed from {} to {}",
                list(old),
                list(now)
            );
            events.push(Alert::event(Level::Info, "wan-address", "", message));
        }
        state.wan_addresses = Some(now.clone());
    }
    // Without both uptimes a restart cannot be ruled out, and then the old number says nothing.
    let unsure = seen.uptime.is_none() || before.is_some_and(|b| b.uptime.is_none());
    sign_ins(ctx, before, seen, since, restarted || unsure, events);
    if let Some((_, last)) = seen.log {
        state.log = Some(last);
    }
    if let Some(now) = &seen.clients {
        let old = before.and_then(|b| b.clients.as_ref());
        let mut reported = old.cloned().unwrap_or_default();
        for (mac, address) in now.iter().filter(|(m, _)| !known.contains(*m)) {
            if reported.insert(mac.clone()) && old.is_some() {
                let message = format!("unknown device {mac} with address {address}");
                events.push(Alert::event(Level::Warning, "unknown-client", mac, message));
            }
        }
        state.clients = Some(reported);
    }
    if let Some(now) = &seen.configs {
        if let Some(old) = before.and_then(|b| b.configs.as_ref()) {
            let names: BTreeSet<&String> = old.keys().chain(now.keys()).collect();
            for name in names {
                let what = match (old.get(name), now.get(name)) {
                    (Some(a), Some(b)) if a == b => continue,
                    (Some(_), Some(_)) => "changed",
                    (None, _) => "is new",
                    (_, None) => "was removed",
                };
                let message = format!("the settings file {} {what}", safe(name));
                events.push(Alert::event(
                    Level::Warning,
                    "config-changed",
                    name,
                    message,
                ));
            }
        }
        state.configs = Some(now.clone());
    }
}

fn sign_ins(
    ctx: &Ctx,
    before: Option<&State>,
    seen: &Seen,
    since: Option<i64>,
    restarted: bool,
    events: &mut Vec<Alert>,
) {
    let old = before.and_then(|b| b.log);
    if since.is_none() && before.is_none() {
        return;
    }
    // Message numbers start again with the log, so after a restart everything in it is new. The
    // router's clock is no help: without a battery it jumps.
    let after = match (old, seen.log) {
        (Some((id, _)), Some(((first, _), (last, _)))) if !restarted && last >= id => {
            if since.is_none() && first > id + 1 {
                let message = "the router's log is too short: messages since the last run are lost, \
                    sign-ins among them would be missing here";
                events.push(Alert::event(Level::Info, "log-gap", "", message.into()));
            }
            Some(id)
        }
        _ => None,
    };
    for l in seen.logins.iter().filter(|l| l.accepted) {
        let new = match since {
            Some(t) => (l.time_ms / 1000) as i64 >= t,
            None => after.is_none_or(|id| l.id > id),
        };
        if new && !logins::expected(&ctx.config.security, seen.zones.as_ref(), l.address) {
            let from = l
                .address
                .map_or("an unknown address".into(), |a| a.to_string());
            let message = format!(
                "{} signed in from {from}, which is not expected",
                safe(&l.user)
            );
            events.push(Alert::event(
                Level::Critical,
                "unexpected-sign-in",
                &from,
                message,
            ));
        }
    }
}

/// What the first run finds is not new, but it is no "all clear" either.
fn already_there(ctx: &Ctx, seen: &Seen, known: &BTreeSet<String>) -> Vec<Alert> {
    let mut found = vec![];
    let logins = seen.logins.iter().filter(|l| l.accepted);
    let odd =
        logins.filter(|l| !logins::expected(&ctx.config.security, seen.zones.as_ref(), l.address));
    let odd: BTreeSet<String> = odd
        .map(|l| {
            l.address
                .map_or("an unknown address".into(), |a| a.to_string())
        })
        .collect();
    if !odd.is_empty() {
        let from = odd.into_iter().collect::<Vec<_>>().join(", ");
        let message = format!("the log already has unexpected sign-ins from {from}");
        found.push(Alert::event(
            Level::Warning,
            "first-run",
            "sign-ins",
            message,
        ));
    }
    let clients = seen.clients.iter().flatten().map(|(mac, _)| mac);
    let unknown: Vec<&str> = clients
        .filter(|m| !known.contains(*m))
        .map(String::as_str)
        .collect();
    if !unknown.is_empty() {
        let message = format!(
            "devices that are not in alert.known_clients: {}",
            unknown.join(", ")
        );
        found.push(Alert::event(Level::Info, "first-run", "clients", message));
    }
    found
}

/// Updates the list of conditions and returns those that are over.
fn conditions(state: &mut State, seen: &Seen, now: i64) -> Vec<Alert> {
    let mut old = std::mem::take(&mut state.conditions);
    for alert in &seen.conditions {
        let before = old.remove(&alert.key());
        let (since, sent) = before.map_or((now, None), |b| (b.since, b.sent));
        let condition = Condition {
            alert: alert.clone(),
            since,
            sent,
        };
        state.conditions.insert(alert.key(), condition);
    }
    let mut over = vec![];
    for (key, c) in old {
        let unknown = seen.unknown.iter().any(|u| key.starts_with(u.as_str()));
        if unknown && !collect::CONNECTION.contains(&key.as_str()) {
            state.conditions.insert(key, c);
        } else {
            over.push(c.alert);
        }
    }
    over
}

/// What has to be sent now, if anything.
fn message(router: &str, state: &State, now: i64) -> Option<Value> {
    let pick = |f: &dyn Fn(&Condition) -> bool| -> Vec<&Alert> {
        state
            .conditions
            .values()
            .filter(|c| f(c))
            .map(|c| &c.alert)
            .collect()
    };
    let new = pick(&|c| c.sent.is_none());
    let due = |sent: i64| now - sent >= DAY || sent > now;
    let reminders = pick(&|c| c.alert.level < Level::Info && c.sent.is_some_and(due));
    let heartbeat = state.delivered.is_none_or(due);
    let quiet = new.is_empty()
        && reminders.is_empty()
        && state.events.is_empty()
        && state.resolved.is_empty();
    if quiet && !heartbeat {
        return None;
    }
    let open: Vec<&Alert> = pick(&|c| c.alert.level < Level::Info);
    let mut text = String::new();
    for (title, list) in [
        ("New", &new),
        ("Happened", &state.events.iter().collect()),
        ("Still", &reminders),
        ("Over", &state.resolved.iter().collect()),
    ] {
        for a in list {
            text += &format!("{title}: {}", line(a));
        }
    }
    if text.is_empty() {
        text = match open.len() {
            0 => "All clear.\n".into(),
            n => format!("{n} known problems, nothing new.\n"),
        };
    }
    let fresh = new.iter().chain(&reminders).copied().chain(&state.events);
    let level = fresh.map(|a| a.level).min().unwrap_or(Level::Info);
    let time = jiff::Timestamp::from_second(now).map_or(String::new(), |t| t.to_string());
    Some(json!({
        "source": "openwrtctl",
        "version": 1,
        "router": router,
        "time": time,
        "level": level,
        "text": format!("{}\n{text}", safe(router)),
        "new": new,
        "events": state.events,
        "reminders": reminders,
        "resolved": state.resolved,
        "heartbeat": quiet,
        "open": open.len(),
        "dropped": state.dropped,
    }))
}

fn delivered(state: &mut State, body: &Value, now: i64) {
    let sent: BTreeSet<String> = ["new", "reminders"]
        .iter()
        .flat_map(|k| crate::model::list(body, k))
        .filter_map(|v| serde_json::from_value::<Alert>(v.clone()).ok())
        .map(|a| a.key())
        .collect();
    for (key, c) in &mut state.conditions {
        if sent.contains(key) {
            c.sent = Some(now);
        }
    }
    state.events.clear();
    state.resolved.clear();
    state.dropped = 0;
    state.delivered = Some(now);
}

#[cfg(test)]
#[path = "alert_tests.rs"]
mod tests;
