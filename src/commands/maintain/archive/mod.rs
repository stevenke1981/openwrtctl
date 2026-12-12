//! Checks a configuration backup on this computer.
pub mod gzip;
pub mod tar;

use crate::error::{Error, Result};
use serde::Serialize;
use tar::Kind;

/// No real configuration is near this size; it stops an archive that unpacks to gigabytes.
const LIMIT: usize = 256 << 20;

pub struct Archive {
    tar: Vec<u8>,
    entries: Vec<tar::Entry>,
}

#[derive(Debug, Serialize)]
pub struct Item {
    pub path: String,
    pub kind: &'static str,
    pub bytes: usize,
    pub mode: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
}

impl Archive {
    /// Unpacks in memory and proves that the archive is complete.
    pub fn read(bytes: &[u8]) -> Result<Self> {
        let tar = gzip::gunzip(bytes, LIMIT)?;
        let entries = tar::entries(&tar)?;
        Ok(Archive { tar, entries })
    }
    /// An error when this is not a configuration backup or must not be unpacked on a router.
    pub fn check(&self) -> Result<()> {
        let bad = tar::dangers(&self.entries);
        if !bad.is_empty() {
            return Err(Error::failed(format!(
                "this archive is not safe to restore: {}",
                bad.join("; ")
            )));
        }
        if !self.entries.iter().any(|e| {
            let name = e.path.trim_start_matches("./");
            name.starts_with("etc/config/") && e.kind == Kind::File
        }) {
            return Err(Error::failed(
                "this is not an OpenWrt configuration backup: it has no etc/config/ files",
            ));
        }
        Ok(())
    }
    pub fn items(&self) -> Vec<Item> {
        let item = |e: &tar::Entry| {
            let (kind, target) = match &e.kind {
                Kind::File => ("file", None),
                Kind::Dir => ("dir", None),
                Kind::Symlink(t) => ("symlink", Some(t.clone())),
                Kind::Hardlink(t) => ("hardlink", Some(t.clone())),
                Kind::Other(_) => ("special", None),
            };
            Item {
                path: e.path.clone(),
                kind,
                bytes: e.data.len(),
                mode: format!("{:04o}", e.mode),
                target,
            }
        };
        self.entries.iter().map(item).collect()
    }
    /// The content of a text file, the last one when it is there twice (that one wins).
    pub fn text(&self, path: &str) -> Option<String> {
        let same = |e: &&tar::Entry| e.path.trim_start_matches("./") == path;
        let e = self.entries.iter().rev().find(same)?;
        Some(String::from_utf8_lossy(&self.tar[e.data.clone()]).into_owned())
    }
    /// The first value of an option in a UCI file of the backup. Only for showing and comparing.
    pub fn uci(&self, config: &str, kind: &str, name: Option<&str>, option: &str) -> Vec<String> {
        let Some(text) = self.text(&format!("etc/config/{config}")) else {
            return vec![];
        };
        let mut inside = false;
        let mut found = Vec::new();
        for line in text.lines() {
            let mut words = line.trim().splitn(3, char::is_whitespace);
            let word = words.next().unwrap_or_default();
            let a = unquote(words.next().unwrap_or_default());
            let b = unquote(words.next().unwrap_or_default());
            match word {
                "config" => inside = a == kind && name.is_none_or(|n| n == b),
                "option" if inside && a == option => found.push(b.to_string()),
                _ => {}
            }
        }
        found
    }
}

fn unquote(word: &str) -> &str {
    word.trim().trim_matches(['\'', '"'])
}

/// A small valid backup for tests.
#[cfg(test)]
pub fn sample() -> Vec<u8> {
    gzip::gzip_stored(&tar::build(&[
        ("etc/config/system", b'0', "", SYSTEM.as_bytes()),
        ("etc/config/network", b'0', "", NETWORK.as_bytes()),
        ("etc/shadow", b'0', "", b"root:$1$example:0:0:99999:7:::\n"),
    ]))
}

#[cfg(test)]
const SYSTEM: &str =
    "\nconfig system\n\toption hostname 'OpenWrt'\n\toption compat_version '1.0'\n";
#[cfg(test)]
const NETWORK: &str = "\nconfig interface 'loopback'\n\toption ipaddr '127.0.0.1'\n\nconfig interface 'lan'\n\toption ipaddr '192.0.2.1'\n";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_settings_from_a_backup() {
        let a = Archive::read(&sample()).unwrap();
        a.check().unwrap();
        assert_eq!(
            a.uci("network", "interface", Some("lan"), "ipaddr"),
            ["192.0.2.1"]
        );
        assert_eq!(a.uci("system", "system", None, "hostname"), ["OpenWrt"]);
        assert!(a.uci("wireless", "wifi-device", None, "path").is_empty());
    }

    #[test]
    fn other_archives_are_refused() {
        let other = gzip::gzip_stored(&tar::build(&[("readme", b'0', "", b"hi")]));
        let e = Archive::read(&other).unwrap().check().unwrap_err();
        assert!(e.to_string().contains("no etc/config/"), "{e}");
        assert!(Archive::read(b"PK\x03\x04").is_err());
    }
}
