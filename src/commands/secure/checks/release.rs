//! Whether the installed OpenWrt still gets fixes and has them.
use super::Report;
use crate::commands::secure::facts::Part;
use crate::commands::secure::finding::{Status, quote};
use crate::error::Result;
use crate::model::lifecycle::{Releases, Support, support};

pub fn check(r: &mut Report, releases: &dyn Fn() -> Result<Releases>) {
    let (support_id, update_id) = ("release-support", "release-update");
    if !r.selection.has(support_id) && !r.selection.has(update_id) {
        return;
    }
    let skip = |r: &mut Report, why: &str| {
        r.skip(support_id, why);
        r.skip(update_id, why);
    };
    let board = match &r.facts.board {
        Part::Known(b) => b,
        other => return skip(r, &other.reason()),
    };
    if board.distribution != "OpenWrt" {
        let name = quote(&board.distribution);
        let why = format!("this is {name}, not a release of openwrt.org; ask its maker");
        return skip(r, &why);
    }
    let Some(version) = board.stable() else {
        let name = quote(&board.version);
        return skip(
            r,
            &format!("{name} is not a stable release, so there are no dates for it"),
        );
    };
    let online = releases();
    let newest = online.as_ref().ok().and_then(|o| o.stable);
    let upgrade = match newest {
        Some(n) if n > version => format!("Upgrade to OpenWrt {n}."),
        _ => "Upgrade to a supported release.".to_string(),
    };
    let today = jiff::ZonedDateTime::now().date();
    match support(version, today) {
        Support::Until(end) => {
            let found = format!(
                "OpenWrt {} gets security fixes until {end}",
                version.branch()
            );
            r.add(support_id, "", Status::Pass, found, "");
        }
        Support::Ended(end) => {
            let branch = version.branch();
            let found = format!("OpenWrt {branch} has had no security fixes since {end}");
            r.add(support_id, "", Status::Fail, found, upgrade);
        }
        Support::TooOld => {
            let found = format!("OpenWrt {version} has had no security fixes for years");
            r.add(support_id, "", Status::Fail, found, upgrade);
        }
        Support::ProjectedEndPassed(end) => {
            let found = format!(
                "OpenWrt {} was planned to get security fixes until {end}",
                version.branch()
            );
            let todo =
                "Look at https://openwrt.org/docs/guide-developer/security for the final date.";
            r.add(support_id, "", Status::Warn, found, todo);
        }
        Support::Unknown => {
            r.skip(
                support_id,
                format!("OpenWrt {version} is newer than this program"),
            );
        }
    }
    match online {
        Err(e) => r.skip(
            update_id,
            format!("the list of releases cannot be read: {e}"),
        ),
        Ok(list) => match list.newest_like(version) {
            Some(n) if n > version => {
                let found = format!("OpenWrt {version} is installed, {n} has newer fixes");
                r.add(
                    update_id,
                    "",
                    Status::Warn,
                    found,
                    format!("Upgrade to OpenWrt {n}."),
                );
            }
            Some(_) => {
                let found = format!("OpenWrt {version} is the newest of its branch");
                r.add(update_id, "", Status::Pass, found, "");
            }
            None => r.skip(update_id, "the list of releases does not have this branch"),
        },
    }
}

/// Asks openwrt.org. Says nothing about the router or its owner.
pub fn fetch() -> Result<Releases> {
    use crate::error::Error;
    use std::io::Read;
    let failed = |e: reqwest::Error| Error::failed(e.without_url().to_string());
    let client = reqwest::blocking::Client::builder()
        .user_agent(concat!("openwrtctl/", env!("CARGO_PKG_VERSION")))
        .https_only(true)
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .map_err(failed)?;
    let answer = client
        .get(Releases::URL)
        .send()
        .and_then(|a| a.error_for_status())
        .map_err(failed)?;
    let mut text = String::new();
    answer.take(1 << 20).read_to_string(&mut text)?;
    Releases::parse(&text).ok_or_else(|| Error::failed("the answer is not the list of releases"))
}
