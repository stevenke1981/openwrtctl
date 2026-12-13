//! The attended sysupgrade service of OpenWrt builds an image with the packages of this router.
//! API: https://sysupgrade.openwrt.org (its `openapi.json`) and github.com/openwrt/asu.
use super::{check_file_name, parse_sha256};
use crate::download::{Fetch, JSON_LIMIT, Request};
use crate::error::{Error, Result};
use crate::model::release::Version;
use crate::model::{list, number, text};
use crate::packages::Changes;
use serde::Serialize;
use serde_json::{Value, json};
use std::time::Duration;

pub const SERVER: &str = "https://sysupgrade.openwrt.org";
const POLL: Duration = Duration::from_secs(5);
/// A build takes a few minutes; the queue can be longer.
const PATIENCE: u32 = 240;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Built {
    pub name: String,
    pub url: String,
    pub sha256: String,
    pub size: Option<u64>,
}

/// What is sent: the model, the release and the package names.
pub fn request(version: Version, target: &str, profile: &str, packages: &Changes) -> Value {
    let mut names = packages.added.clone();
    names.extend(packages.removed.iter().map(|p| format!("-{p}")));
    json!({
        "distro": "openwrt",
        "version": version.to_string(),
        "target": target,
        "profile": profile,
        "packages": names,
        // `true` would drop every default package that is not listed, drivers included.
        "diff_packages": false,
        "client": concat!("openwrtctl/", env!("CARGO_PKG_VERSION")),
    })
}

/// Orders the image and waits for it. `rootfs` is the file system the router runs from.
/// `sleep` and `progress` are called between questions.
pub fn build(
    net: &dyn Fetch,
    body: &Value,
    rootfs: Option<&str>,
    sleep: &dyn Fn(Duration),
    progress: &dyn Fn(&str),
) -> Result<Built> {
    let order = format!("{SERVER}/api/v1/build");
    let mut request = Request::post(&order, body.clone(), JSON_LIMIT);
    for _ in 0..PATIENCE {
        let r = net.send(&request)?;
        let v = r.json(&request.url)?;
        match r.status {
            200 => return finished(&v, body, rootfs),
            202 => {
                let hash = text(&v, "request_hash");
                check_file_name(&hash)?;
                request = Request::get(format!("{order}/{hash}"), JSON_LIMIT);
                progress(&match number(&v, "queue_position") {
                    Some(n) if n > 0 => format!("waiting, {n} builds are ahead"),
                    _ => format!("the image is being built ({})", text(&v, "detail")),
                });
                sleep(POLL);
            }
            status => {
                let detail = text(&v, "detail");
                let last = text(&v, "stderr");
                let last = last.lines().last().unwrap_or_default();
                return Err(Error::failed(
                    format!(
                        "the build service cannot make this image (HTTP {status}): {detail} {last}"
                    )
                    .trim_end(),
                ));
            }
        }
    }
    Err(Error::failed(
        "the build service did not finish in 20 minutes; try again later",
    ))
}

fn finished(v: &Value, asked: &Value, rootfs: Option<&str>) -> Result<Built> {
    for (theirs, ours) in [
        ("version_number", "version"),
        ("target", "target"),
        ("id", "profile"),
    ] {
        if text(v, theirs) != text(asked, ours) {
            return Err(Error::failed(format!(
                "the build service answered with {theirs} {:?} instead of {:?}",
                text(v, theirs),
                text(asked, ours)
            )));
        }
    }
    let manifest = v["manifest"].as_object();
    for name in list(asked, "packages").iter().filter_map(Value::as_str) {
        let (name, wanted) = match name.strip_prefix('-') {
            Some(n) => (n, false),
            None => (name, true),
        };
        let there = manifest.is_some_and(|m| m.contains_key(name));
        // A removed default package can come back as a dependency, which does no harm.
        if wanted && !there {
            return Err(Error::failed(format!(
                "the image of the build service lacks the package {name}; it may have another name in this release"
            )));
        }
    }
    let images: Vec<&Value> = list(v, "images")
        .iter()
        .filter(|i| i["type"] == "sysupgrade")
        .collect();
    let image = super::for_file_system(&images, rootfs)
        .map_err(|e| Error::failed(format!("the build service made no fitting image: {e}")))?;
    let (name, folder) = (text(image, "name"), text(v, "bin_dir"));
    check_file_name(&name)?;
    check_file_name(&folder)?;
    Ok(Built {
        url: format!("{SERVER}/store/{folder}/{name}"),
        name,
        sha256: parse_sha256(&text(image, "sha256"))
            .map_err(|_| Error::failed("the build service gave no checksum"))?,
        size: number(image, "size"),
    })
}

#[cfg(test)]
pub fn sample_answer(version: &str, sha256: &str, packages: &[&str]) -> Value {
    let manifest: serde_json::Map<String, Value> = packages
        .iter()
        .map(|p| (p.to_string(), json!("1")))
        .collect();
    json!({"version_number": version, "target": "mediatek/filogic", "id": "acme_one",
        "bin_dir": "00aa", "manifest": manifest, "detail": "done", "images": [
        {"type": "factory", "name": "f.bin", "sha256": "ab".repeat(32)},
        {"type": "sysupgrade", "filesystem": "squashfs", "name": "own-sysupgrade.bin",
         "sha256": sha256}]})
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::download::FakeFetch;

    const BUILD: &str = "https://sysupgrade.openwrt.org/api/v1/build";

    fn order() -> Value {
        let changes = Changes {
            added: vec!["tcpdump".into()],
            removed: vec!["ppp".into()],
        };
        let version = Version::parse("25.12.6").unwrap();
        request(version, "mediatek/filogic", "acme_one", &changes)
    }
    fn run(net: &FakeFetch) -> Result<Built> {
        build(net, &order(), Some("squashfs"), &|_| (), &|_| ())
    }

    #[test]
    fn waits_for_the_image() {
        let sha = "cd".repeat(32);
        let done = sample_answer("25.12.6", &sha, &["tcpdump", "libpcap1"]);
        let net = FakeFetch::default()
            .on(
                BUILD,
                202,
                r#"{"request_hash": "12ab", "queue_position": 3}"#,
            )
            .on(&format!("{BUILD}/12ab"), 202, r#"{"request_hash": "12ab"}"#)
            .on(&format!("{BUILD}/12ab"), 200, done.to_string());
        let b = run(&net).unwrap();
        assert_eq!(
            b.url,
            "https://sysupgrade.openwrt.org/store/00aa/own-sysupgrade.bin"
        );
        assert_eq!(b.sha256, sha);
        let sent = net.sent();
        assert_eq!(sent.len(), 3);
        let body = sent[0].body.as_ref().unwrap();
        assert_eq!(body["packages"], json!(["tcpdump", "-ppp"]));
        assert_eq!(body["diff_packages"], false);
    }

    #[test]
    fn a_wrong_or_failed_build_is_an_error() {
        let sha = "cd".repeat(32);
        let mut other_model = sample_answer("25.12.6", &sha, &["tcpdump"]);
        other_model["id"] = json!("acme_two");
        let mut no_image = sample_answer("25.12.6", &sha, &["tcpdump"]);
        no_image["images"] = json!([]);
        let mut ext4_only = sample_answer("25.12.6", &sha, &["tcpdump"]);
        ext4_only["images"][1]["filesystem"] = json!("ext4");
        let mut climbs = sample_answer("25.12.6", &sha, &["tcpdump"]);
        climbs["bin_dir"] = json!("../x");
        for (status, answer, why) in [
            (200, other_model, "acme_two"),
            (200, sample_answer("24.10.8", &sha, &["tcpdump"]), "24.10.8"),
            (
                200,
                sample_answer("25.12.6", &sha, &[]),
                "lacks the package tcpdump",
            ),
            (
                200,
                sample_answer("25.12.6", "", &["tcpdump"]),
                "no checksum",
            ),
            (200, no_image, "no sysupgrade image"),
            (200, ext4_only, "runs from squashfs"),
            (200, climbs, "not a plain file name"),
            (
                400,
                json!({"detail": "Unsupported profile"}),
                "Unsupported profile",
            ),
            (
                500,
                json!({"detail": "failed", "stderr": "a\nout of space?"}),
                "out of space",
            ),
            (
                202,
                json!({"request_hash": "../../x"}),
                "not a plain file name",
            ),
        ] {
            let net = FakeFetch::default().on(BUILD, status, answer.to_string());
            let e = run(&net).unwrap_err().to_string();
            assert!(e.contains(why), "{why}: {e}");
        }
        let net = FakeFetch::default()
            .on(BUILD, 202, r#"{"request_hash": "1"}"#)
            .on(&format!("{BUILD}/1"), 202, r#"{"request_hash": "1"}"#);
        assert!(run(&net).unwrap_err().to_string().contains("try again"));
    }
}
