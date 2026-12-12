//! OpenWrt needs a time zone twice: as a name and as the POSIX rule the C library uses. The rule is
//! worked out from the time zone database and used only when it gives exactly the same clock
//! changes as the database for the next decades.
use crate::error::{Error, Result};
use jiff::civil::Date;
use jiff::tz::TimeZone;
use jiff::{Timestamp, ToSpan};

const YEARS: i16 = 30;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Zone {
    /// `Europe/Berlin`.
    pub name: String,
    /// `CET-1CEST,M3.5.0,M10.5.0/3`.
    pub rule: String,
}

/// A clock change: when, and what applies from then on.
#[derive(Debug, Clone, PartialEq)]
struct Change {
    at: Timestamp,
    offset: i32,
    abbreviation: String,
    dst: bool,
}

pub fn find(name: &str) -> Result<Zone> {
    find_at(name, Timestamp::now())
}

fn find_at(name: &str, now: Timestamp) -> Result<Zone> {
    let zone = TimeZone::get(name)
        .ok()
        .filter(|z| !z.is_unknown())
        .ok_or_else(|| {
            Error::Usage(format!(
                "{name:?} is not a time zone; use a name such as Europe/Berlin"
            ))
        })?;
    let rule = rule(&zone, now).ok_or_else(|| {
        Error::failed(format!(
            "the clock changes of {name} follow no fixed rule, which OpenWrt needs; set system.@system[0].timezone yourself"
        ))
    })?;
    Ok(Zone {
        name: zone.iana_name().unwrap_or(name).to_string(),
        rule,
    })
}

fn changes(zone: &TimeZone, now: Timestamp) -> Option<(Change, Vec<Change>)> {
    let year = TimeZone::UTC.to_datetime(now).year();
    let new_year = Date::new(year + YEARS, 1, 1).ok()?.at(0, 0, 0, 0);
    let end = TimeZone::UTC.to_timestamp(new_year).ok()?;
    let info = zone.to_offset_info(now);
    let first = Change {
        at: now,
        offset: info.offset().seconds(),
        abbreviation: info.abbreviation().to_string(),
        dst: info.dst().is_dst(),
    };
    let mut all: Vec<Change> = vec![];
    for t in zone.following(now).take_while(|t| t.timestamp() < end) {
        let c = Change {
            at: t.timestamp(),
            offset: t.offset().seconds(),
            abbreviation: t.abbreviation().to_string(),
            dst: t.dst().is_dst(),
        };
        // The database also lists moments at which nothing changes.
        let last = all.last().unwrap_or(&first);
        let same =
            last.offset == c.offset && last.abbreviation == c.abbreviation && last.dst == c.dst;
        if !same {
            all.push(c);
        }
    }
    Some((first, all))
}

fn rule(zone: &TimeZone, now: Timestamp) -> Option<String> {
    let (first, all) = changes(zone, now)?;
    let candidates = if all.is_empty() {
        vec![part(&first, true)]
    } else {
        let standard = all.iter().find(|c| !c.dst)?;
        let summer = all.iter().find(|c| c.dst)?;
        let default = summer.offset == standard.offset + 3600;
        let names = part(standard, true) + &part(summer, !default);
        let starts = dates(&all, true, standard.offset)?;
        let ends = dates(&all, false, summer.offset)?;
        let mut c = vec![];
        for s in &starts {
            for e in &ends {
                c.push(format!("{names},{s},{e}"));
            }
        }
        c
    };
    candidates.into_iter().find(|text| {
        TimeZone::posix(text)
            .ok()
            .and_then(|z| changes(&z, now))
            .is_some_and(|found| found == (first.clone(), all.clone()))
    })
}

/// `CET-1`: POSIX counts west of Greenwich as positive.
fn part(c: &Change, with_offset: bool) -> String {
    let name = match c.abbreviation.chars().all(|c| c.is_ascii_alphabetic()) {
        true => c.abbreviation.clone(),
        false => format!("<{}>", c.abbreviation),
    };
    match with_offset {
        true => name + &hours(-c.offset),
        false => name,
    }
}

fn hours(seconds: i32) -> String {
    let sign = if seconds < 0 { "-" } else { "" };
    let s = seconds.abs();
    match (s / 3600, s / 60 % 60, s % 60) {
        (h, 0, 0) => format!("{sign}{h}"),
        (h, m, 0) => format!("{sign}{h}:{m:02}"),
        (h, m, s) => format!("{sign}{h}:{m:02}:{s:02}"),
    }
}

/// The ways to write the day on which summer time starts or ends as `M3.5.0/2`. Rules such as "the
/// Friday before the last Sunday" need another day and more than 24 hours.
fn dates(all: &[Change], starts: bool, offset_before: i32) -> Option<Vec<String>> {
    let mut found = vec![];
    for shift in [0i32, 1, -1, 2, -2] {
        let mut days = vec![];
        let mut seconds = vec![];
        for c in all.iter().filter(|c| c.dst == starts) {
            let local = jiff::tz::Offset::from_seconds(offset_before)
                .ok()?
                .to_datetime(c.at);
            let t = local.time();
            days.push(local.date().checked_sub(shift.days()).ok()?);
            seconds.push(
                i32::from(t.hour()) * 3600
                    + i32::from(t.minute()) * 60
                    + i32::from(t.second())
                    + shift * 86400,
            );
        }
        let d = days.first()?;
        let same = days
            .iter()
            .all(|x| (x.month(), x.weekday()) == (d.month(), d.weekday()));
        if !same || seconds.iter().any(|s| *s != seconds[0]) {
            continue;
        }
        let week = |x: &Date| (x.day() - 1) / 7 + 1;
        let mut weeks = vec![];
        if days.iter().all(|x| x.day() + 7 > x.days_in_month()) {
            weeks.push(5);
        }
        if days.iter().all(|x| week(x) == week(d)) && week(d) < 5 {
            weeks.push(week(d));
        }
        let time = match seconds[0] {
            7200 => String::new(),
            s => format!("/{}", hours(s)),
        };
        let weekday = d.weekday().to_sunday_zero_offset();
        for w in weeks {
            found.push(format!("M{}.{w}.{weekday}{time}", d.month()));
        }
    }
    Some(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule_of(name: &str) -> Result<String> {
        let now = "2026-12-13T00:00:00Z".parse().unwrap();
        find_at(name, now).map(|z| z.rule)
    }

    #[test]
    fn rules_are_the_ones_openwrt_uses() {
        for (name, rule) in [
            ("Europe/Berlin", "CET-1CEST,M3.5.0,M10.5.0/3"),
            ("Europe/London", "GMT0BST,M3.5.0/1,M10.5.0"),
            ("America/New_York", "EST5EDT,M3.2.0,M11.1.0"),
            ("America/Sao_Paulo", "<-03>3"),
            ("Asia/Taipei", "CST-8"),
            ("Asia/Kolkata", "IST-5:30"),
            ("Asia/Jerusalem", "IST-2IDT,M3.4.4/26,M10.5.0"),
            (
                "Australia/Lord_Howe",
                "<+1030>-10:30<+11>-11,M10.1.0,M4.1.0",
            ),
            ("America/Santiago", "<-04>4<-03>,M9.1.6/24,M4.1.6/24"),
            ("UTC", "UTC0"),
        ] {
            assert_eq!(rule_of(name).unwrap(), rule, "{name}");
        }
    }

    #[test]
    fn zones_without_a_rule_and_unknown_ones_are_refused() {
        // Clocks in Gaza follow Ramadan.
        assert_eq!(rule_of("Asia/Gaza").unwrap_err().exit_code(), 1);
        assert_eq!(rule_of("Mars/Olympus").unwrap_err().exit_code(), 2);
        assert_eq!(rule_of("CET-1CEST'; reboot").unwrap_err().exit_code(), 2);
    }

    #[test]
    fn hardly_any_zone_is_refused() {
        let names = jiff::tz::db().available().map(|n| n.to_string());
        let (ok, refused): (Vec<_>, Vec<_>) = names.partition(|n| rule_of(n).is_ok());
        assert!(ok.len() > 400 && refused.len() < 8, "{refused:?}");
    }
}
