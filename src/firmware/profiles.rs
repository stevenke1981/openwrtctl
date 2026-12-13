//! Finding the image for one model in OpenWrt's `profiles.json`.
use super::{DOWNLOADS, check_file_name, check_target, for_file_system, parse_sha256};
use crate::download::Fetch;
use crate::error::{Error, Result};
use crate::model::release::Version;
use crate::model::{list, number, text};
use serde::Serialize;
use serde_json::Value;

/// An image on OpenWrt's download server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Official {
    /// Name of the profile, e.g. `glinet_gl-mt6000`.
    pub profile: String,
    pub name: String,
    pub url: String,
    pub sha256: String,
    /// Only since 25.12.
    pub size: Option<u64>,
    pub revision: String,
}

pub fn folder_url(version: Version, target: &str) -> String {
    format!("{DOWNLOADS}/releases/{version}/targets/{target}")
}

pub struct Profiles {
    version: Version,
    target: String,
    data: Value,
}

impl Profiles {
    pub fn load(net: &dyn Fetch, version: Version, target: &str) -> Result<Self> {
        check_target(target)?;
        let url = format!("{}/profiles.json", folder_url(version, target));
        Self::new(net.json(&url)?, version, target)
    }
    pub fn new(data: Value, version: Version, target: &str) -> Result<Self> {
        let (has, of) = (text(&data, "version_number"), text(&data, "target"));
        if has != version.to_string() || of != target {
            return Err(Error::failed(format!(
                "the image list for OpenWrt {version} {target} is about {has:?} {of:?}"
            )));
        }
        Ok(Profiles {
            version,
            target: target.to_string(),
            data,
        })
    }
    /// The one `sysupgrade` image for exactly this `board_name` and the file system the router
    /// runs from (`None`: it does not say).
    pub fn sysupgrade(&self, board_name: &str, rootfs: Option<&str>) -> Result<Official> {
        let (profile, p) = self.profile(board_name)?;
        let images: Vec<&Value> = list(p, "images")
            .iter()
            .filter(|i| i["type"] == "sysupgrade")
            .collect();
        let image = for_file_system(&images, rootfs).map_err(|e| {
            Error::failed(format!(
                "OpenWrt {} for {board_name}: {e}; see https://firmware-selector.openwrt.org",
                self.version
            ))
        })?;
        let name = text(image, "name");
        check_file_name(&name)?;
        Ok(Official {
            profile: profile.to_string(),
            url: format!("{}/{name}", folder_url(self.version, &self.target)),
            name,
            sha256: parse_sha256(&text(image, "sha256"))
                .map_err(|_| Error::failed("the image list has no checksum for the image"))?,
            size: number(image, "size"),
            revision: text(&self.data, "version_code"),
        })
    }
    /// The type of the image with this checksum, whatever model it is for.
    pub fn type_of(&self, sha256: &str) -> Option<String> {
        self.data["profiles"]
            .as_object()?
            .values()
            .flat_map(|p| list(p, "images"))
            .find(|i| i["sha256"] == sha256)
            .map(|i| text(i, "type"))
    }
    fn profile(&self, board_name: &str) -> Result<(&str, &Value)> {
        let profiles = self.data["profiles"].as_object();
        let mut fitting = profiles
            .into_iter()
            .flatten()
            .filter(|(_, p)| list(p, "supported_devices").iter().any(|d| d == board_name));
        match (fitting.next(), fitting.next()) {
            (Some((name, p)), None) if !board_name.is_empty() => Ok((name, p)),
            (Some((a, _)), Some((b, _))) => Err(Error::failed(format!(
                "OpenWrt {} has more than one profile for {board_name} ({a}, {b}); choose the right image for your hardware on https://firmware-selector.openwrt.org",
                self.version
            ))),
            _ => Err(Error::failed(format!(
                "OpenWrt {} has no image for {board_name:?} in {}: the model is not supported by this release, or (as on x86) its images are not tied to a model",
                self.version, self.target
            ))),
        }
    }
}

/// Two real-looking profiles and what can go wrong with images.
#[cfg(test)]
pub fn sample(version: &str, sha256: &str, size: usize) -> Value {
    let image = |kind: &str, fs: &str, sha: &str| {
        serde_json::json!({"type": kind, "filesystem": fs, "sha256": sha, "size": size,
            "name": format!("openwrt-{version}-acme_one-{fs}-{kind}.bin")})
    };
    let other = "ab".repeat(32);
    serde_json::json!({"target": "mediatek/filogic", "version_number": version,
        "version_code": "r1-abc", "profiles": {
        "acme_one": {"supported_devices": ["acme,one", "acme,one-old"], "images": [
            image("factory", "squashfs", &other), image("sysupgrade", "squashfs", sha256)]},
        "acme_two": {"supported_devices": ["acme,two"], "images": [
            image("sysupgrade", "squashfs", &other), image("sysupgrade", "ext4", &other)]},
        "acme_three": {"supported_devices": ["acme,three"], "images": [
            image("factory", "squashfs", &other)]},
        "acme_four-v1": {"supported_devices": ["acme,four"], "images": []},
        "acme_four-v2": {"supported_devices": ["acme,four"], "images": []},
    }})
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profiles() -> Profiles {
        let v = Version::parse("25.12.6").unwrap();
        let data = sample("25.12.6", &"cd".repeat(32), 10);
        Profiles::new(data, v, "mediatek/filogic").unwrap()
    }

    #[test]
    fn finds_the_image_of_exactly_this_board() {
        let i = profiles().sysupgrade("acme,one", Some("squashfs")).unwrap();
        assert_eq!(i.profile, "acme_one");
        assert_eq!(
            i.url,
            "https://downloads.openwrt.org/releases/25.12.6/targets/mediatek/filogic/openwrt-25.12.6-acme_one-squashfs-sysupgrade.bin"
        );
        assert_eq!(i.size, Some(10));
        assert_eq!(profiles().sysupgrade("acme,one", None).unwrap(), i);
        // One image per file system: the one the router runs from, never a guess.
        let two = |fs| profiles().sysupgrade("acme,two", fs);
        assert!(two(Some("squashfs")).unwrap().name.contains("squashfs"));
        assert!(two(Some("ext4")).unwrap().name.contains("ext4"));
        let e = two(Some("ubifs")).unwrap_err().to_string();
        assert!(
            e.contains("runs from ubifs") && e.contains("squashfs, ext4"),
            "{e}"
        );
        let e = two(None).unwrap_err().to_string();
        assert!(e.contains("rootfs_type"), "{e}");
        let e = profiles().sysupgrade("acme,one", Some("ext4")).unwrap_err();
        assert!(e.to_string().contains("no sysupgrade image for it"), "{e}");
        for (board, why) in [
            ("acme,three", "no sysupgrade image"),
            ("acme,four", "more than one profile"),
            ("acme,on", "no image"),
            ("ACME,ONE", "no image"),
            ("", "no image"),
        ] {
            let e = profiles().sysupgrade(board, None).unwrap_err().to_string();
            assert!(e.contains(why), "{board}: {e}");
        }
    }

    #[test]
    fn a_list_for_something_else_is_refused() {
        let v = Version::parse("25.12.5").unwrap();
        let data = sample("25.12.6", "", 0);
        assert!(Profiles::new(data.clone(), v, "mediatek/filogic").is_err());
        let v = Version::parse("25.12.6").unwrap();
        assert!(Profiles::new(data, v, "ath79/generic").is_err());
    }

    #[test]
    fn the_type_of_a_file_is_known_by_its_checksum() {
        let p = profiles();
        assert_eq!(p.type_of(&"cd".repeat(32)).as_deref(), Some("sysupgrade"));
        assert_eq!(p.type_of(&"ab".repeat(32)).as_deref(), Some("factory"));
        assert_eq!(p.type_of(&"00".repeat(32)), None);
    }
}
