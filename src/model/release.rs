//! What runs on the router.
use super::text;
use crate::error::Result;
use crate::router::{Call, Router};
use serde::Serialize;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Board {
    pub hostname: String,
    pub model: String,
    /// Image profile, e.g. `glinet,gl-mt6000`.
    pub board_name: String,
    pub kernel: String,
    /// `OpenWrt`, or the name of a fork.
    pub distribution: String,
    /// `24.10.2`, `24.10-SNAPSHOT` or `SNAPSHOT`.
    pub version: String,
    pub revision: String,
    /// `mediatek/filogic`.
    pub target: String,
}

impl Board {
    pub fn load(router: &dyn Router) -> Result<Self> {
        let v = router.call(&Call::read("system", "board"))?;
        let r = &v["release"];
        Ok(Board {
            hostname: text(&v, "hostname"),
            model: text(&v, "model"),
            board_name: text(&v, "board_name"),
            kernel: text(&v, "kernel"),
            distribution: text(r, "distribution"),
            version: text(r, "version"),
            revision: text(r, "revision"),
            target: text(r, "target"),
        })
    }
    pub fn stable(&self) -> Option<Version> {
        Version::parse(&self.version)
    }
}

/// A stable release such as `24.10.2`. Release candidates and snapshots are none.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Version {
    pub year: u32,
    pub month: u32,
    pub point: u32,
}

impl Version {
    pub fn parse(text: &str) -> Option<Self> {
        let n: Vec<u32> = text
            .trim()
            .split('.')
            .map(|p| p.parse().ok())
            .collect::<Option<_>>()?;
        match n[..] {
            [year, month, point] => Some(Version { year, month, point }),
            _ => None,
        }
    }
    /// `24.10`
    pub fn branch(&self) -> String {
        format!("{:02}.{:02}", self.year, self.month)
    }
}

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}", self.branch(), self.point)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_stable_releases_compare() {
        let v = Version::parse("24.10.2").unwrap();
        assert!(v < Version::parse("25.12.0").unwrap());
        assert_eq!(v.to_string(), "24.10.2");
        assert_eq!(Version::parse("19.07.10").unwrap().to_string(), "19.07.10");
        for other in ["SNAPSHOT", "24.10-SNAPSHOT", "24.10.0-rc1", "24.10", ""] {
            assert_eq!(Version::parse(other), None, "{other}");
        }
    }
}
