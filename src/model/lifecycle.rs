//! Whether an OpenWrt release still gets security fixes.
//!
//! Since 2026-12-08 a branch is supported only until the next major release is published, so the
//! list of releases decides and dates are only known for branches that ended. Rule and dates:
//! [`POLICY_URL`](crate::firmware::releases::POLICY_URL), "Changes to the Security Support Policy",
//! and the table in `firmware::releases` with its sources, all read on 2026-12-13.
use super::release::Version;
use crate::firmware::releases::{Releases, end_of_life};
use jiff::civil::Date;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Support {
    /// The newest branch.
    Current,
    /// With the last day, when it is known.
    Ended(Option<Date>),
    /// Without the list of releases nobody knows whether a newer branch is out.
    Unknown,
    /// Newer than everything that was published.
    Unpublished,
}

/// `releases`: `None` when the list could not be read.
pub fn support(version: Version, releases: Option<&Releases>, today: Date) -> Support {
    let branch = version.branch();
    let end: Option<Date> = end_of_life(&branch).and_then(|d| d.parse().ok());
    if end.is_some_and(|end| today > end) {
        return Support::Ended(end);
    }
    let first_known = Version {
        year: 19,
        month: 7,
        point: 0,
    };
    match releases {
        _ if version < first_known => Support::Ended(None),
        None => Support::Unknown,
        Some(r) if branch == r.stable.branch() => Support::Current,
        Some(r) if version < r.stable => Support::Ended(end),
        Some(_) => Support::Unpublished,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jiff::civil::date;

    fn v(s: &str) -> Version {
        Version::parse(s).unwrap()
    }
    fn list(stable: &str) -> Releases {
        Releases::parse(&serde_json::json!({ "stable_version": stable })).unwrap()
    }

    #[test]
    fn the_next_branch_ends_support() {
        let today = date(2026, 12, 13);
        let of = |version: &str, stable: &str| support(v(version), Some(&list(stable)), today);
        assert_eq!(of("25.12.0", "25.12.6"), Support::Current);
        // Earlier than expected, before the program knows a date.
        assert_eq!(of("25.12.6", "26.12.0"), Support::Ended(None));
        assert_eq!(of("26.12.1", "27.12.0"), Support::Ended(None));
        assert_eq!(of("26.12.0", "26.12.0"), Support::Current);
        assert_eq!(of("26.12.0", "25.12.6"), Support::Unpublished);
        // The expected month alone ends nothing.
        let late = date(2027, 6, 1);
        assert_eq!(
            support(v("25.12.6"), Some(&list("25.12.9")), late),
            Support::Current
        );
    }

    #[test]
    fn known_ends_need_no_list() {
        let end = Support::Ended(Some(date(2026, 9, 30)));
        assert_eq!(support(v("24.10.8"), None, date(2026, 10, 1)), end);
        // A stale copy of the list does not bring it back.
        assert_eq!(
            support(v("24.10.8"), Some(&list("24.10.8")), date(2026, 10, 1)),
            end
        );
        assert_eq!(
            support(v("17.01.7"), None, date(2026, 10, 1)),
            Support::Ended(None)
        );
        assert_eq!(
            support(v("25.12.6"), None, date(2026, 12, 13)),
            Support::Unknown
        );
    }
}
