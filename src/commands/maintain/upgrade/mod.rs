mod gate;
mod install;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod world;

use super::{Env, local, progress, size};
use crate::context::Ctx;
use crate::error::{Error, Result};
use crate::firmware::profiles::{Official, Profiles};
use crate::firmware::releases::{
    POLICY_URL, Releases, branch_of, end_of_life, unofficial, versions_url,
};
use crate::firmware::sha256;
use crate::model::release::{Board, Version};
use crate::outcome::{Outcome, safe};
use serde_json::json;
use std::path::{Path, PathBuf};

#[derive(Debug, clap::Args)]
pub struct Args {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, clap::Subcommand)]
pub enum Command {
    /// Compare the installed release with the newest one. Exit status 1 when an update is due
    Check,
    /// Download the image for this router and check it
    Download {
        /// Default: the next release this router can be updated to
        #[arg(long, value_name = "VERSION")]
        version: Option<String>,
        /// Default: the name on the server, in the current folder
        #[arg(short, long, value_name = "FILE")]
        output: Option<PathBuf>,
        /// Replace an existing file
        #[arg(long)]
        force: bool,
    },
    /// Back up, check and install a firmware image, keeping the settings
    Install(InstallArgs),
}

#[derive(Debug, Default, clap::Args)]
pub struct InstallArgs {
    /// A sysupgrade image on this computer. Default: download the right one
    pub file: Option<PathBuf>,
    /// Release to download
    #[arg(long, value_name = "VERSION", conflicts_with = "file")]
    pub version: Option<String>,
    /// Checksum of FILE from a source you trust; needed for an image that is not on
    /// downloads.openwrt.org
    #[arg(long, value_name = "HEX", requires = "file")]
    pub sha256: Option<String>,
    /// Let sysupgrade.openwrt.org build an image with your packages. The model, the release and
    /// the names of the added and removed packages are sent there
    #[arg(long, conflicts_with = "file")]
    pub with_packages: bool,
    /// Also from or to a snapshot or another distribution. All other checks stay
    #[arg(long)]
    pub force: bool,
    /// Check everything that can be checked without changing the router
    #[arg(long)]
    pub dry_run: bool,
}

pub fn run(ctx: &Ctx, args: &Args) -> Result<Outcome> {
    run_with(ctx, args, &Env::real()?)
}

fn run_with(ctx: &Ctx, args: &Args, env: &Env) -> Result<Outcome> {
    match &args.command {
        Command::Check => check(ctx, env),
        Command::Download {
            version,
            output,
            force,
        } => download(ctx, env, version.as_deref(), output.as_deref(), *force),
        Command::Install(a) => install::run(ctx, env, a),
    }
}

fn check(ctx: &Ctx, env: &Env) -> Result<Outcome> {
    let board = Board::load(ctx.router.as_ref())?;
    let net = env.net.as_ref();
    let releases = Releases::load(net)?;
    let branch = branch_of(&board.version);
    let notice = unofficial(&board);
    let next = releases.next_step(branch.as_deref().unwrap_or_default());
    let due = board.stable().is_none_or(|v| v < next);
    let supported = branch.as_deref().is_some_and(|b| releases.supported(b)) && notice.is_none();
    let end = branch.as_deref().and_then(end_of_life);

    let mut text = format!(
        "Installed: {} {} on {} ({})\nNewest:    OpenWrt {}\n",
        safe(&board.distribution),
        safe(&board.version),
        safe(&board.model),
        safe(&board.board_name),
        releases.stable
    );
    match (&notice, branch.as_deref()) {
        (Some(n), _) => text += &format!("Note: {}\n", safe(n)),
        (None, Some(b)) if supported => {
            let end = end.map_or(String::new(), |e| {
                format!(" ({})", e.replace("expected", "end expected"))
            });
            text += &format!("OpenWrt {b} gets security fixes{end}.\n");
        }
        (None, b) => {
            let since = end.map_or(String::new(), |e| format!(" since {e}"));
            text += &format!(
                "OpenWrt {} gets no security fixes any more{since}. Only the newest branch does: {POLICY_URL}\n",
                b.unwrap_or("?")
            );
        }
    }
    let rootfs = rootfs(ctx.router.as_ref());
    let image = Profiles::load(net, next, &board.target)
        .and_then(|p| p.sysupgrade(&board.board_name, rootfs.as_deref()));
    if due {
        text += &format!("Next step: OpenWrt {next}");
        if next < releases.stable {
            text += &format!(
                ", and {} after that: branches cannot be skipped",
                releases.stable
            );
        }
        text += "\n";
        text += &match &image {
            Ok(i) => format!(
                "Image: {}\nInstall it with: openwrtctl upgrade install\n",
                i.url
            ),
            Err(e) => format!("No image: {}\n", safe(&e.to_string())),
        };
    } else {
        text += "This is the newest release.\n";
    }
    let data = json!({
        "installed": board,
        "unofficial": notice,
        "newest": releases.stable.to_string(),
        "next": due.then(|| next.to_string()),
        "update_available": due,
        "supported": supported,
        "end_of_life": end,
        "policy": POLICY_URL,
        "source": versions_url(),
        "image": image.as_ref().ok(),
        "image_error": image.as_ref().err().map(|e| e.to_string()),
    });
    Ok(Outcome::new(data, text).with_exit(u8::from(due || !supported)))
}

/// The file system the router runs from, when `system board` says it.
fn rootfs(router: &dyn crate::router::Router) -> Option<String> {
    let board = router
        .call(&crate::router::Call::read("system", "board"))
        .ok()?;
    let fs = crate::model::text(&board, "rootfs_type");
    (!fs.is_empty()).then_some(fs)
}

/// The release to get: the one that was asked for, else the next step.
fn choose(releases: &Releases, board: &Board, version: Option<&str>) -> Result<Version> {
    let branch = branch_of(&board.version).unwrap_or_default();
    let Some(text) = version else {
        return Ok(releases.next_step(&branch));
    };
    let v = Version::parse(text)
        .ok_or_else(|| Error::Usage(format!("{text:?} is not a release such as 24.10.2")))?;
    if !releases.all.contains(&v) {
        return Err(Error::Usage(format!(
            "there is no OpenWrt {v}; the newest release is {}",
            releases.stable
        )));
    }
    Ok(v)
}

/// Larger than every image; the real size is checked when the server gives it.
const IMAGE_LIMIT: usize = 512 << 20;

fn fetch(env: &Env, url: &str, sha256_expected: &str, bytes: Option<u64>) -> Result<Vec<u8>> {
    progress(&format!("Downloading {url}"));
    let data = env.net.get(url, IMAGE_LIMIT)?;
    if bytes.is_some_and(|b| b != data.len() as u64) {
        return Err(Error::failed(format!(
            "{url} has {} bytes instead of the announced {}",
            data.len(),
            bytes.unwrap_or_default()
        )));
    }
    if sha256(&data) != sha256_expected {
        // The build service signs after it has listed the checksum.
        let unsigned = crate::firmware::image::read(&data).map(|i| sha256(i.unsigned));
        if !unsigned.is_ok_and(|u| u == sha256_expected) {
            return Err(Error::failed(format!(
                "the checksum of {url} is wrong; the file is damaged or was replaced"
            )));
        }
    }
    Ok(data)
}

fn fetch_official(env: &Env, image: &Official) -> Result<Vec<u8>> {
    fetch(env, &image.url, &image.sha256, image.size)
}

fn download(
    ctx: &Ctx,
    env: &Env,
    version: Option<&str>,
    output: Option<&Path>,
    force: bool,
) -> Result<Outcome> {
    let board = Board::load(ctx.router.as_ref())?;
    let releases = Releases::load(env.net.as_ref())?;
    let version = choose(&releases, &board, version)?;
    let image = Profiles::load(env.net.as_ref(), version, &board.target)?
        .sysupgrade(&board.board_name, rootfs(ctx.router.as_ref()).as_deref())?;
    let file = output.map_or_else(|| PathBuf::from(&image.name), Path::to_path_buf);
    local::check_free(&file, force)?;
    let data = fetch_official(env, &image)?;
    gate::fits(&crate::firmware::image::read(&data)?.metadata, &board)?;
    local::write_private(&file, &data, force)?;
    Ok(Outcome::new(
        json!({"file": file, "version": version.to_string(), "image": image, "bytes": data.len()}),
        format!(
            "OpenWrt {version} for {}: {} ({}), checksum correct\n",
            safe(&board.board_name),
            file.display(),
            size(data.len() as u64)
        ),
    ))
}
