//! Whether the installed OpenWrt still gets fixes and has them.
use super::Report;
use crate::commands::secure::facts::Part;
use crate::commands::secure::finding::{Status, quote};
use crate::download::Https;
use crate::error::Result;
use crate::firmware::releases::Releases;
use crate::model::lifecycle::{Support, support};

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
    let newest = online.as_ref().ok().map(|o| o.stable);
    let upgrade = match newest {
        Some(n) if n > version => format!("Upgrade to OpenWrt {n}."),
        _ => "Upgrade to the newest release.".to_string(),
    };
    let branch = version.branch();
    match support(
        version,
        online.as_ref().ok(),
        jiff::ZonedDateTime::now().date(),
    ) {
        Support::Current => {
            let found = format!("OpenWrt {branch} is the branch that gets security fixes");
            r.add(support_id, "", Status::Pass, found, "");
        }
        Support::Ended(end) => {
            let why = match (end, newest) {
                (Some(end), _) => format!("since {end}"),
                (None, Some(n)) if n > version => {
                    format!("since {} was published", n.branch())
                }
                _ => "for years".into(),
            };
            let found = format!("OpenWrt {branch} gets no security fixes any more, {why}");
            r.add(support_id, "", Status::Fail, found, upgrade);
        }
        Support::Unknown => r.skip(
            support_id,
            "support ends with the next major release, and the list of releases cannot be read",
        ),
        Support::Unpublished => {
            r.skip(support_id, "the list of releases does not have this branch");
        }
    }
    match online {
        Err(e) => r.skip(
            update_id,
            format!("the list of releases cannot be read: {e}"),
        ),
        Ok(list) => match list.newest(&version.branch()) {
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
    Releases::load(&Https)
}
