//! Every reason not to flash an image that can be found without changing the router.
use super::super::size;
use crate::context::Ctx;
use crate::error::{Error, Result};
use crate::firmware::image::Metadata;
use crate::firmware::profiles::Profiles;
use crate::firmware::releases::{Releases, branch_of, unofficial};
use crate::firmware::{parse_sha256, sha256};
use crate::model::release::{Board, Version};
use crate::model::{number, uci};
use crate::router::Call;

/// The image is made for exactly this hardware.
pub fn fits(image: &Metadata, board: &Board) -> Result<()> {
    if board.board_name.is_empty() || !image.devices.contains(&board.board_name) {
        return Err(Error::failed(format!(
            "this image is for {}, but the router is {:?}. An image for another model can destroy the router",
            image.devices.join(", "),
            board.board_name
        )));
    }
    if image.target != board.target {
        return Err(Error::failed(format!(
            "this image is for the hardware target {:?}, but the router has {:?}",
            image.target, board.target
        )));
    }
    Ok(())
}

/// The router or the image is not a release of OpenWrt itself.
pub fn official(image: &Metadata, board: &Board, force: bool) -> Result<Vec<String>> {
    let mut notes: Vec<String> = unofficial(board).into_iter().collect();
    if image.distribution != "OpenWrt" || Version::parse(&image.version).is_none() {
        notes.push(format!(
            "the image is {:?} {:?} and not a release of OpenWrt",
            image.distribution, image.version
        ));
    }
    if !notes.is_empty() && !force {
        return Err(Error::failed(format!(
            "{}. --force goes on anyway; keep a way to recover the router at hand",
            notes.join("; ")
        )));
    }
    Ok(notes)
}

/// OpenWrt supports the step between the two releases. Call `official` before.
pub fn step(image: &Metadata, board: &Board, releases: &Releases) -> Result<()> {
    let (Some(to), Some(branch)) = (Version::parse(&image.version), branch_of(&board.version))
    else {
        // A snapshot or a fork, which only gets here with --force.
        return Ok(());
    };
    releases.check_step(board.stable(), &branch, to)
}

/// The settings and the flash layout of the router work with the image.
pub fn compat(ctx: &Ctx, image: &Metadata) -> Result<()> {
    let sections = uci::load(ctx.router.as_ref(), "system")?;
    let installed = sections
        .iter()
        .filter(|s| s.kind == "system")
        .find_map(|s| s.get("compat_version"));
    image.check_compat(installed.unwrap_or("1.0"))
}

/// Space that the router needs besides the image while it installs it.
const MEMORY_RESERVE: u64 = 8 << 20;
const TMP_RESERVE: u64 = 1 << 20;

/// The image fits into /tmp, which is memory, and leaves enough for the installation.
pub fn memory(ctx: &Ctx, bytes: u64) -> Result<()> {
    room(ctx, bytes, bytes)
}

/// Before a download on the router itself, where the image is in openwrtctl's own memory first
/// and then once more in /tmp.
pub fn memory_for_download(ctx: &Ctx, bytes: u64) -> Result<()> {
    room(ctx, bytes.saturating_mul(2), bytes)
}

fn room(ctx: &Ctx, memory_needed: u64, tmp_needed: u64) -> Result<()> {
    let info = ctx.router.call(&Call::read("system", "info"))?;
    // 0 comes from kernels that do not tell.
    let memory = number(&info["memory"], "available")
        .filter(|n| *n > 0)
        .or_else(|| number(&info["memory"], "free"));
    let tmp = number(&info["tmp"], "avail")
        .or_else(|| number(&info["tmp"], "free"))
        .map(|kib| kib.saturating_mul(1024));
    let (Some(memory), Some(tmp)) = (memory, tmp) else {
        return Err(Error::failed(
            "the router does not say how much memory is free",
        ));
    };
    for (what, free, need) in [
        (
            "memory",
            memory,
            memory_needed.saturating_add(MEMORY_RESERVE),
        ),
        ("space in /tmp", tmp, tmp_needed.saturating_add(TMP_RESERVE)),
    ] {
        if free < need {
            return Err(Error::failed(format!(
                "too little free {what}: {} needed, {} free. Stop services that use much memory, or restart the router and try again",
                size(need),
                size(free)
            )));
        }
    }
    Ok(())
}

/// A file from the user's disk has to be a known `sysupgrade` image: one that OpenWrt published,
/// or one whose checksum the user got from its source.
pub fn known_file(
    data: &[u8],
    image: &Metadata,
    given: Option<&str>,
    profiles: impl FnOnce(Version, &str) -> Result<Profiles>,
) -> Result<&'static str> {
    let actual = sha256(data);
    if let Some(given) = given
        && parse_sha256(given)? != actual
    {
        return Err(Error::failed(format!(
            "the file has the checksum {actual}, not the one given with --sha256: it is damaged or another file"
        )));
    }
    let listed = match Version::parse(&image.version) {
        Some(v) => profiles(v, &image.target).map(|p| p.type_of(&actual)),
        None => Ok(None),
    };
    let why = match listed {
        Ok(Some(kind)) if kind == "sysupgrade" => return Ok("published by OpenWrt"),
        Ok(Some(kind)) => {
            return Err(Error::failed(format!(
                "this is OpenWrt's {kind:?} image, which must not be installed with sysupgrade. Use the sysupgrade image"
            )));
        }
        Ok(None) => "it is not among the images OpenWrt published".to_string(),
        Err(e) => format!("the list of OpenWrt's images could not be read ({e})"),
    };
    if given.is_some() {
        return Ok("checksum given by you");
    }
    Err(Error::failed(format!(
        "this file cannot be verified: {why}. If you built it or got it from a source you trust, pass its checksum from there with --sha256"
    )))
}
