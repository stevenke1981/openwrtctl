//! How long OpenWrt branches get security fixes.
//!
//! OpenWrt publishes the dates at
//! <https://openwrt.org/docs/guide-developer/security#support_status>. That page refuses automated
//! readers, so these are the dates endoflife.date takes from that table
//! (<https://endoflife.date/openwrt>), checked on 2026-12-13.
use super::release::Version;
use jiff::civil::{Date, date};

/// Branch and last day of support. The date of the newest branch is OpenWrt's projection.
const SUPPORT_ENDS: &[(&str, Date)] = &[
    ("25.12", date(2027, 2, 28)),
    ("24.10", date(2026, 9, 30)),
    ("23.05", date(2025, 8, 31)),
    ("22.03", date(2024, 7, 31)),
    ("21.02", date(2023, 5, 31)),
    ("19.07", date(2022, 4, 30)),
    ("18.06", date(2020, 12, 31)),
    ("17.01", date(2019, 6, 30)),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Support {
    Until(Date),
    Ended(Date),
    /// The projected end of the newest known branch is over. It is often moved.
    ProjectedEndPassed(Date),
    /// Older than every known branch.
    TooOld,
    /// Newer than this table.
    Unknown,
}

pub fn support(version: Version, today: Date) -> Support {
    let branch = version.branch();
    match SUPPORT_ENDS.iter().position(|(b, _)| *b == branch) {
        Some(i) => match SUPPORT_ENDS[i].1 {
            end if today <= end => Support::Until(end),
            end if i == 0 => Support::ProjectedEndPassed(end),
            end => Support::Ended(end),
        },
        None => {
            let (newest, _) = SUPPORT_ENDS[0];
            match Version::parse(&format!("{newest}.0")) {
                Some(newest) if version < newest => Support::TooOld,
                _ => Support::Unknown,
            }
        }
    }
}

/// `https://downloads.openwrt.org/.versions.json`
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Releases {
    pub stable: Option<Version>,
    /// Every stable release; no release candidates.
    pub all: Vec<Version>,
}

impl Releases {
    pub const URL: &str = "https://downloads.openwrt.org/.versions.json";

    /// `None` when this is not the expected file.
    pub fn parse(text: &str) -> Option<Self> {
        let v: serde_json::Value = serde_json::from_str(text).ok()?;
        let stable = v["stable_version"].as_str().and_then(Version::parse);
        let all: Vec<Version> = v["versions_list"]
            .as_array()?
            .iter()
            .filter_map(|v| Version::parse(v.as_str()?))
            .collect();
        (!all.is_empty()).then_some(Releases { stable, all })
    }
    /// The newest point release of the same branch.
    pub fn newest_like(&self, version: Version) -> Option<Version> {
        let same = |v: &&Version| v.branch() == version.branch();
        self.all.iter().filter(same).max().copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> Version {
        Version::parse(s).unwrap()
    }

    #[test]
    fn support_ends_after_its_last_day() {
        assert_eq!(
            support(v("24.10.8"), date(2026, 9, 30)),
            Support::Until(date(2026, 9, 30))
        );
        assert_eq!(
            support(v("24.10.8"), date(2026, 10, 1)),
            Support::Ended(date(2026, 9, 30))
        );
        assert_eq!(
            support(v("25.12.0"), date(2027, 3, 1)),
            Support::ProjectedEndPassed(date(2027, 2, 28))
        );
        assert_eq!(support(v("15.05.1"), date(2026, 1, 1)), Support::TooOld);
        assert_eq!(support(v("26.12.0"), date(2026, 12, 13)), Support::Unknown);
    }

    #[test]
    fn release_list() {
        let r = Releases::parse(
            r#"{"stable_version": "25.12.6", "versions_list":
                ["25.12.6", "25.12.0-rc5", "24.10.10", "24.10.9", "24.10.0-rc1"]}"#,
        )
        .unwrap();
        assert_eq!(r.stable, Some(v("25.12.6")));
        assert_eq!(r.newest_like(v("24.10.2")), Some(v("24.10.10")));
        assert_eq!(r.newest_like(v("23.05.1")), None);
        assert_eq!(Releases::parse("<html>captive portal</html>"), None);
        assert_eq!(Releases::parse("{}"), None);
    }
}
