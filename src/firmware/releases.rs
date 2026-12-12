//! Which OpenWrt releases exist, which are supported and which updates are.
use super::DOWNLOADS;
use crate::download::Fetch;
use crate::error::{Error, Result};
use crate::model::release::{Board, Version};
use serde::Serialize;
use serde_json::Value;

/// `downloads.openwrt.org/.versions.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Releases {
    pub stable: Version,
    pub old_stable: Option<Version>,
    /// Stable releases only, newest first.
    pub all: Vec<Version>,
}

pub fn versions_url() -> String {
    format!("{DOWNLOADS}/.versions.json")
}

impl Releases {
    pub fn load(net: &dyn Fetch) -> Result<Self> {
        Self::parse(&net.json(&versions_url())?)
    }
    pub fn parse(v: &Value) -> Result<Self> {
        let version = |key: &str| v[key].as_str().and_then(Version::parse);
        let stable = version("stable_version")
            .ok_or_else(|| Error::failed("the list of OpenWrt releases has no stable version"))?;
        let mut all: Vec<Version> = v["versions_list"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|v| Version::parse(v.as_str()?))
            .collect();
        all.push(stable);
        all.sort();
        all.dedup();
        all.reverse();
        Ok(Releases {
            stable,
            old_stable: version("oldstable_version"),
            all,
        })
    }
    /// The newest release of a branch such as `24.10`.
    pub fn newest(&self, branch: &str) -> Option<Version> {
        self.all.iter().copied().find(|v| v.branch() == branch)
    }
    /// Branch names, oldest first.
    fn branches(&self) -> Vec<String> {
        let mut b: Vec<String> = self.all.iter().rev().map(Version::branch).collect();
        b.dedup();
        b
    }
    /// The release to install next: the newest one, or the newest of the branch after ours when
    /// branches would be skipped.
    pub fn next_step(&self, from: &str) -> Version {
        let branches = self.branches();
        let here = branches.iter().position(|b| b == from);
        let next = here.and_then(|i| branches.get(i + 1));
        match next.and_then(|b| self.newest(b)) {
            Some(v) if v < self.stable => v,
            _ => self.stable,
        }
    }
    /// OpenWrt supports an update with settings only to the same branch or the next one.
    pub fn check_step(&self, from: Option<Version>, branch: &str, to: Version) -> Result<()> {
        if let Some(from) = from
            && to < from
        {
            return Err(Error::failed(format!(
                "{to} is older than the installed {from}: settings of a newer release do not work on an older one. Install the older one by hand with a full reset if you need it"
            )));
        }
        let branches = self.branches();
        let place = |b: &str| branches.iter().position(|x| x == b);
        match (place(branch), place(&to.branch())) {
            (Some(a), Some(b)) if b < a => Err(Error::failed(format!(
                "{to} is older than the installed {branch} branch: settings of a newer release do not work on an older one"
            ))),
            (Some(a), Some(b)) if b > a + 1 => Err(Error::failed(format!(
                "OpenWrt does not support an update from {branch} to {} that keeps the settings, because it skips {}. Install {} first (--version {})",
                to.branch(),
                branches[a + 1..b].join(", "),
                self.next_step(branch),
                self.next_step(branch),
            ))),
            (Some(_), Some(_)) => Ok(()),
            (None, _) => Err(Error::failed(format!(
                "the installed branch {branch:?} is not a known release, so it cannot be told whether {to} can take over its settings"
            ))),
            (_, None) => Err(Error::failed(format!("OpenWrt {to} does not exist"))),
        }
    }
    /// Whether the branch still gets security fixes. Since December 2026 only the newest one does.
    pub fn supported(&self, branch: &str) -> bool {
        branch == self.stable.branch()
    }
}

/// `24.10` of `24.10.2`, `24.10-SNAPSHOT` or `24.10.0-rc1`.
pub fn branch_of(version: &str) -> Option<String> {
    let mut parts = version.split(['.', '-']);
    let (year, month) = (parts.next()?, parts.next()?);
    let two = |p: &str| p.len() == 2 && p.bytes().all(|b| b.is_ascii_digit());
    (two(year) && two(month)).then(|| format!("{year}.{month}"))
}

/// Why this is not a plain OpenWrt release, if it is not.
pub fn unofficial(b: &Board) -> Option<String> {
    if b.distribution != "OpenWrt" {
        Some(format!(
            "the router runs {:?} {}, not OpenWrt: the manufacturer's or the fork's settings and drivers may not work with an OpenWrt image",
            b.distribution, b.version
        ))
    } else if b.stable().is_none() {
        Some(format!(
            "the router runs {}, a development version and not a release: whether a release can take over its settings is unknown",
            b.version
        ))
    } else {
        None
    }
}

/// End of the security fixes per branch.
///
/// Sources, read on 2026-12-13: the announcement "Changes to the Security Support Policy" of
/// 2026-12-08 (`POLICY_URL`) for the rule, 24.10 and the plan for 25.12; the table of
/// https://openwrt.org/docs/guide-developer/security (which refuses automated readers) as
/// endoflife.date/openwrt reproduces it for the older ones.
const END_OF_LIFE: [(&str, &str); 6] = [
    ("19.07", "2022-04-30"),
    ("21.02", "2023-05-31"),
    ("22.03", "2024-07-31"),
    ("23.05", "2025-08-31"),
    ("24.10", "2026-09-30"),
    ("25.12", "expected 2027-02"),
];
pub const POLICY_URL: &str =
    "https://lists.openwrt.org/pipermail/openwrt-announce/2026-December.txt";

pub fn end_of_life(branch: &str) -> Option<&'static str> {
    let entry = END_OF_LIFE.iter().find(|(b, _)| *b == branch)?;
    Some(entry.1)
}

/// The list of 2026-12-13, shortened.
#[cfg(test)]
pub const SAMPLE: &str = r#"{"stable_version": "25.12.6", "oldstable_version": "24.10.8",
"upcoming_version": "", "versions_list": ["25.12.6","25.12.5","25.12.0-rc5","25.12.0",
"24.10.8","24.10.2","24.10.0","23.05.6","23.05.0","22.03.7","21.02.7","19.07.10","19.07.9"]}"#;

#[cfg(test)]
mod tests {
    use super::*;

    fn releases() -> Releases {
        Releases::parse(&serde_json::from_str(SAMPLE).unwrap()).unwrap()
    }
    fn v(s: &str) -> Version {
        Version::parse(s).unwrap()
    }
    fn step(from: &str, to: &str) -> Result<()> {
        releases().check_step(Version::parse(from), &branch_of(from).unwrap(), v(to))
    }

    #[test]
    fn reads_the_list() {
        let r = releases();
        assert_eq!(r.stable, v("25.12.6"));
        assert_eq!(r.newest("24.10"), Some(v("24.10.8")));
        assert_eq!(
            r.branches(),
            ["19.07", "21.02", "22.03", "23.05", "24.10", "25.12"]
        );
        assert!(r.supported("25.12") && !r.supported("24.10"));
        assert!(Releases::parse(&Value::Null).is_err());
    }

    #[test]
    fn one_branch_at_a_time() {
        step("24.10.2", "24.10.8").unwrap();
        step("24.10.2", "25.12.6").unwrap();
        step("24.10.2", "24.10.2").unwrap();
        step("24.10.0-rc1", "24.10.8").unwrap();
        let e = step("23.05.6", "25.12.6").unwrap_err().to_string();
        assert!(e.contains("skips 24.10") && e.contains("24.10.8"), "{e}");
        assert_eq!(releases().next_step("23.05"), v("24.10.8"));
        assert_eq!(releases().next_step("24.10"), v("25.12.6"));
        assert_eq!(releases().next_step("25.12"), v("25.12.6"));
    }

    #[test]
    fn older_and_unknown_releases_are_refused() {
        for (from, to) in [
            ("24.10.8", "24.10.2"),
            ("25.12.6", "24.10.8"),
            ("25.12-SNAPSHOT", "24.10.8"),
            ("17.01.7", "19.07.10"),
            ("24.10.8", "26.10.0"),
        ] {
            assert!(step(from, to).is_err(), "{from} -> {to}");
        }
    }

    #[test]
    fn branches_of_any_version() {
        assert_eq!(branch_of("24.10-SNAPSHOT").as_deref(), Some("24.10"));
        assert_eq!(branch_of("25.12.0-rc1").as_deref(), Some("25.12"));
        assert_eq!(branch_of("SNAPSHOT"), None);
        assert_eq!(branch_of("4.8.3"), None);
    }

    #[test]
    fn forks_and_snapshots_are_noticed() {
        let mut b = Board {
            distribution: "OpenWrt".into(),
            version: "24.10.2".into(),
            ..Default::default()
        };
        assert_eq!(unofficial(&b), None);
        b.version = "SNAPSHOT".into();
        assert!(unofficial(&b).unwrap().contains("development"));
        b.version = "24.10.2".into();
        b.distribution = "ImmortalWrt".into();
        assert!(unofficial(&b).unwrap().contains("not OpenWrt"));
        b.distribution = String::new();
        assert!(unofficial(&b).is_some());
    }
}
