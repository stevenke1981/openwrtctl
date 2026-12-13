//! OpenWrt releases and firmware images: what exists, what fits this router and whether an update
//! from one release to another is supported. Nothing here talks to the router.

pub mod asu;
pub mod crc32;
pub mod image;
pub mod profiles;
pub mod releases;

use crate::error::{Error, Result};
use sha2::{Digest, Sha256};

pub const DOWNLOADS: &str = "https://downloads.openwrt.org";

pub fn sha256(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// A SHA-256 in lower case, or an error when it is none.
pub fn parse_sha256(text: &str) -> Result<String> {
    let t = text.trim();
    if t.len() == 64 && t.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(t.to_ascii_lowercase())
    } else {
        Err(Error::Usage(format!(
            "{t:?} is not a SHA-256 checksum (64 hexadecimal digits)"
        )))
    }
}

/// The one sysupgrade image among `images` for the file system the router runs from
/// (`rootfs_type` of `system board`: `squashfs` on most routers, `ext4` on some boards with an SD
/// card or a disk). An image for another file system would reformat the router's storage.
pub fn for_file_system<'a>(
    images: &[&'a serde_json::Value],
    rootfs: Option<&str>,
) -> Result<&'a serde_json::Value> {
    let system = |i: &serde_json::Value| i["filesystem"].as_str().map(str::to_string);
    let fitting: Vec<&serde_json::Value> = match rootfs {
        // One image that does not say: there is no choice to make.
        Some(_) if matches!(images, [only] if system(only).is_none()) => images.to_vec(),
        Some(fs) => images
            .iter()
            .copied()
            .filter(|i| system(i).as_deref() == Some(fs))
            .collect(),
        None => images.to_vec(),
    };
    match (&fitting[..], rootfs) {
        ([only], _) => Ok(only),
        ([], _) if images.is_empty() => Err(Error::failed("there is no sysupgrade image")),
        ([], Some(fs)) => {
            let there: Vec<String> = images.iter().filter_map(|i| system(i)).collect();
            Err(Error::failed(format!(
                "the router runs from {fs}, and there is no sysupgrade image for it (only {}). Installing one for another file system would wipe the storage",
                there.join(", ")
            )))
        }
        (_, None) => Err(Error::failed(
            "there are sysupgrade images for several file systems, and the router does not say which one it runs from (rootfs_type)",
        )),
        _ => Err(Error::failed("there are several sysupgrade images")),
    }
}

/// The target comes from the router and becomes a part of a URL.
pub fn check_target(target: &str) -> Result<()> {
    let part = |p: &str| {
        !p.is_empty()
            && p.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    };
    match target.split_once('/') {
        Some((a, b)) if part(a) && part(b) => Ok(()),
        _ => Err(Error::failed(format!(
            "the router reports the hardware target {target:?}, which is not a name such as mediatek/filogic"
        ))),
    }
}

/// A file name from a server that becomes a part of a URL and of a local path.
pub fn check_file_name(name: &str) -> Result<()> {
    let plain = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+');
    if !name.is_empty() && !name.starts_with('.') && name.bytes().all(plain) {
        Ok(())
    } else {
        Err(Error::failed(format!("{name:?} is not a plain file name")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_that_become_urls_are_plain() {
        check_target("mediatek/filogic").unwrap();
        for bad in ["", "x86", "a/b/c", "../x", "a/..", "a/b?c", "a/ b"] {
            assert!(check_target(bad).is_err(), "{bad}");
        }
        check_file_name("openwrt-25.12.6-x_y-sysupgrade.bin").unwrap();
        for bad in ["", "../x", "a/b", "a\\b", ".x", "a b", "a?b"] {
            assert!(check_file_name(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn checksums() {
        let empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        assert_eq!(sha256(b""), empty);
        assert_eq!(parse_sha256(&empty.to_uppercase()).unwrap(), empty);
        assert!(parse_sha256("e3b0").is_err());
    }
}
