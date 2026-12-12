//! The metadata that OpenWrt appends to `sysupgrade` images (written by `fwtool`).
use super::crc32;
use crate::error::{Error, Result};
use crate::model::text;
use serde::Serialize;
use serde_json::Value;

const MAGIC: &[u8] = b"FWx0";
const TRAILER: usize = 16;
const SIGNATURE: u8 = 0;
const INFO: u8 = 1;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Metadata {
    /// `board_name` values this image is made for.
    pub devices: Vec<String>,
    pub compat_version: String,
    pub compat_message: String,
    pub distribution: String,
    pub version: String,
    pub revision: String,
    pub target: String,
}

pub struct Image<'a> {
    pub metadata: Metadata,
    /// The file without signatures after the metadata. Some servers publish the checksum of this
    /// part, because they sign afterwards.
    pub unsigned: &'a [u8],
}

/// Reads the metadata and checks that the image is undamaged.
pub fn read(file: &[u8]) -> Result<Image<'_>> {
    let mut rest = file;
    loop {
        let Some((before, t)) = rest.split_last_chunk::<TRAILER>() else {
            return Err(none());
        };
        if !t.starts_with(MAGIC) {
            return Err(none());
        }
        let word = |at: usize| u32::from_be_bytes([t[at], t[at + 1], t[at + 2], t[at + 3]]);
        if word(4) != crc32::update(!0, before) {
            return Err(Error::failed(
                "the firmware image is damaged: its checksum does not match",
            ));
        }
        let start = (word(12) as usize)
            .checked_sub(TRAILER)
            .and_then(|size| before.len().checked_sub(size))
            .ok_or_else(|| Error::failed("the firmware image has invalid metadata"))?;
        match t[8] {
            SIGNATURE => rest = &before[..start],
            INFO => {
                let metadata = before[start..]
                    .strip_prefix(&[0; 4])
                    .and_then(|m| m.get(4..))
                    .and_then(|m| serde_json::from_slice(m).ok())
                    .map(|v| parse(&v))
                    .ok_or_else(|| Error::failed("the firmware image has invalid metadata"))?;
                return Ok(Image {
                    metadata,
                    unsigned: rest,
                });
            }
            _ => return Err(none()),
        }
    }
}

fn none() -> Error {
    Error::failed(
        "this file has no OpenWrt sysupgrade metadata, so it cannot be checked which model it is for (a factory or recovery image, another vendor's firmware, or an incomplete file)",
    )
}

fn parse(v: &Value) -> Metadata {
    let or_default = |s: String| if s.is_empty() { "1.0".into() } else { s };
    let compat_version = or_default(text(v, "compat_version"));
    // With another version `supported_devices` holds a message for old routers instead.
    let key = if compat_version == "1.0" {
        "supported_devices"
    } else {
        "new_supported_devices"
    };
    let devices = v[key]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|d| d.as_str().map(str::to_string))
        .collect();
    let version = &v["version"];
    Metadata {
        devices,
        compat_version,
        compat_message: text(v, "compat_message"),
        distribution: text(version, "dist"),
        version: text(version, "version"),
        revision: text(version, "revision"),
        target: text(version, "target"),
    }
}

impl Metadata {
    /// Whether the settings and flash layout of a router with `installed` as its `compat_version`
    /// fit this image. The same rule as OpenWrt's own check.
    pub fn check_compat(&self, installed: &str) -> Result<()> {
        let installed = if installed.is_empty() {
            "1.0"
        } else {
            installed
        };
        if installed == self.compat_version {
            return Ok(());
        }
        let major = |v: &str| v.split('.').next().unwrap_or_default().to_string();
        let what = if major(installed) == major(&self.compat_version) {
            "the settings of the installed release do not work with this image, so it can only be installed without keeping them"
        } else {
            "this image cannot be installed with sysupgrade on the installed release, for example because the flash layout is different"
        };
        let reason = if self.compat_message.is_empty() {
            "see the page of your model on openwrt.org".to_string()
        } else {
            self.compat_message.clone()
        };
        Err(Error::failed(format!(
            "Image version mismatch (router {installed}, image {}): {what}. Reason given by OpenWrt: {reason}",
            self.compat_version
        )))
    }
}

/// An image for tests: some data, the metadata and optionally a signature.
#[cfg(test)]
pub fn build(metadata: &Value, signed: bool) -> Vec<u8> {
    let mut f = vec![0x5a; 5000];
    let mut append = |data: &[u8], kind: u8| {
        f.extend(data);
        let crc = crc32::update(!0, &f);
        f.extend(MAGIC);
        f.extend(crc.to_be_bytes());
        f.extend([kind, 0, 0, 0]);
        f.extend(((data.len() + TRAILER) as u32).to_be_bytes());
    };
    let mut info = vec![0; 8];
    info.extend(metadata.to_string().bytes());
    append(&info, INFO);
    if signed {
        append(b"signature", SIGNATURE);
    }
    f
}

/// Metadata as the 25.12 build system writes it.
#[cfg(test)]
pub fn sample_metadata(board: &str, version: &str, target: &str) -> Value {
    serde_json::json!({"metadata_version": "1.1", "compat_version": "1.0",
        "supported_devices": [board], "version": {"dist": "OpenWrt", "version": version,
        "revision": "r33311-981c978eff", "target": target, "board": "x"}})
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn reads_metadata_with_and_without_signature() {
        let meta = sample_metadata("acme,one", "25.12.6", "mediatek/filogic");
        for signed in [false, true] {
            let file = build(&meta, signed);
            let i = read(&file).unwrap();
            assert_eq!(i.metadata.devices, ["acme,one"]);
            assert_eq!(i.metadata.version, "25.12.6");
            assert_eq!(i.metadata.target, "mediatek/filogic");
            assert_eq!(i.unsigned, build(&meta, false));
        }
    }

    #[test]
    fn damaged_cut_and_foreign_files_are_refused() {
        let file = build(&sample_metadata("acme,one", "25.12.6", "a/b"), true);
        for at in [0, 100, 5010, file.len() - 20, file.len() - 1] {
            let mut bad = file.clone();
            bad[at] ^= 1;
            assert!(read(&bad).is_err(), "{at}");
        }
        for end in [0, 10, 4000, file.len() - 1] {
            assert!(read(&file[..end]).is_err(), "{end}");
        }
        assert!(read(&file[1..]).is_err());
    }

    #[test]
    fn a_new_compat_version_moves_the_device_list() {
        let m = parse(
            &json!({"compat_version": "1.1", "compat_message": "switch to DSA",
            "supported_devices": ["acme,one - Image version mismatch"],
            "new_supported_devices": ["acme,one"]}),
        );
        assert_eq!(m.devices, ["acme,one"]);
        m.check_compat("1.1").unwrap();
        for installed in ["", "1.0"] {
            let e = m.check_compat(installed).unwrap_err().to_string();
            assert!(
                e.contains("Image version mismatch")
                    && e.contains("switch to DSA")
                    && e.contains("without keeping"),
                "{e}"
            );
        }
        let e = m.check_compat("2.0").unwrap_err().to_string();
        assert!(e.contains("flash layout"), "{e}");
    }
}
