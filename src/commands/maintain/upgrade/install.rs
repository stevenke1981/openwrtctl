use super::super::backup;
use super::super::transfer::TempDir;
use super::super::wait::{Mark, ends_with_router, lost, until_back};
use super::super::{Env, local, pending, progress, size};
use super::{InstallArgs, choose, fetch, fetch_official, gate};
use crate::context::Ctx;
use crate::error::{Error, Result};
use crate::firmware::image::{self, Metadata};
use crate::firmware::profiles::Profiles;
use crate::firmware::releases::Releases;
use crate::firmware::{asu, sha256};
use crate::model::release::Board;
use crate::outcome::{Outcome, safe};
use crate::packages::{self, Changes};
use crate::router::{Call, Exec};
use serde_json::{Value, json};
use std::time::Duration;

/// Writing the flash takes one to five minutes, the first start can take as long.
const PATIENCE: Duration = Duration::from_secs(900);
/// `sysupgrade` reported an error: long enough to see whether the router goes down anyway.
const DOUBT: Duration = Duration::from_secs(90);
/// On the router itself: sysupgrade ends every program within seconds once it really starts.
const STILL_HERE: Duration = Duration::from_secs(20);

struct Candidate {
    data: Vec<u8>,
    metadata: Metadata,
    origin: String,
    /// Built with the packages of this router.
    with_packages: bool,
}

pub fn run(ctx: &Ctx, env: &Env, args: &InstallArgs) -> Result<Outcome> {
    let router = ctx.router.as_ref();
    let board = Board::load(router)?;
    let releases = Releases::load(env.net.as_ref())?;
    let changes = packages::changes(router);

    let candidate = match &args.file {
        Some(file) => {
            let data = std::fs::read(file)
                .map_err(|e| Error::Usage(format!("cannot read {}: {e}", file.display())))?;
            let metadata = image::read(&data)?.metadata;
            gate::fits(&metadata, &board)?;
            let origin = gate::known_file(&data, &metadata, args.sha256.as_deref(), |v, t| {
                Profiles::load(env.net.as_ref(), v, t)
            })?;
            Candidate {
                origin: format!("{} ({origin})", file.display()),
                data,
                metadata,
                with_packages: false,
            }
        }
        None => match load(ctx, env, args, &board, &releases, &changes)? {
            Loaded::Image(c) => *c,
            Loaded::Nothing(outcome) => return Ok(outcome),
        },
    };
    let mut candidate = candidate;
    let image = &candidate.metadata;

    gate::fits(image, &board)?;
    let notes = gate::official(image, &board, args.force)?;
    gate::step(image, &board, &releases)?;
    gate::compat(ctx, image)?;
    gate::memory(ctx, candidate.data.len() as u64)?;
    // The settings are kept through the mounts of a change that waits for its confirmation, and
    // the upgrade would end its watchdog.
    pending::check(router)?;

    let here = ends_with_router(ctx);
    let mut text = facts(&candidate, &board, &changes, &notes);
    if here {
        text += &format!(
            "Note:     openwrtctl runs on this router. It ends when the installation starts and \
             cannot see the router come back. Its backup is saved on the router in {}, which the \
             upgrade does not keep\n",
            env.backups.display()
        );
    }
    let mut result = json!({
        "installed": false,
        "dry_run": args.dry_run,
        "model": board.model,
        "board_name": board.board_name,
        "from": board.version,
        "to": image.version,
        "image": candidate.origin,
        "sha256": sha256(&candidate.data),
        "notes": notes,
        "added_packages": changes.as_ref().ok().map(|c| &c.added),
        "packages_in_image": candidate.with_packages,
    });
    if args.dry_run {
        let text = text
            + "Nothing was changed. The router checks the image itself when it is installed.\n";
        return Ok(Outcome::new(result, text));
    }
    eprint!("{text}");
    ctx.confirm(
        "Install this firmware now? Do not cut the power until the router is back; this can take 10 minutes.",
    )?;

    let file = env.backups.join(local::backup_name(
        &board.hostname,
        &board.version,
        &jiff::ZonedDateTime::now(),
    ));
    let saved = backup::save(ctx, &board, changes.as_ref().ok(), &file, false)
        .map_err(|e| Error::failed(format!("no backup, so nothing was installed: {e}")))?;
    progress(&format!("Saved the settings to {}", file.display()));
    result["backup"] = json!(saved.file);
    if here {
        ctx.confirm(&format!(
            "The backup is {} on this router, and the upgrade does not keep it. Copy it to another computer now, for example with scp. Install?",
            file.display()
        ))?;
    }

    let data = std::mem::take(&mut candidate.data);
    if flash(ctx, env, data).map_err(|e| explain(e, &file))? == Flashed::Started {
        result["installed"] = json!(null);
        result["requested"] = json!(true);
        let text = format!(
            "{} is installing {} {} and restarts. openwrtctl ran on it and ends with it, so it \
             cannot check the result: sign in again in a few minutes and run openwrtctl upgrade \
             check.\nBackup of the old settings, unless you copied it: {} (gone after the upgrade)\n",
            safe(&board.model),
            safe(&image.distribution),
            safe(&image.version),
            file.display()
        );
        return Ok(Outcome::new(result, text));
    }

    let now = Board::load(router).map_err(|e| explain(e, &file))?;
    result["running"] = json!(now.version);
    if now.version != image.version {
        return Err(Error::failed(format!(
            "the router is back but runs {} and not {}. It may have started its old firmware from a second partition. The backup is {}",
            now.version,
            image.version,
            file.display()
        )));
    }
    result["installed"] = json!(true);
    let mut text = format!(
        "{} runs {} {} now.\nBackup of the old settings: {}\n",
        safe(&now.model),
        safe(&now.distribution),
        safe(&now.version),
        file.display()
    );
    if let Ok(c) = &changes
        && !candidate.with_packages
        && !c.added.is_empty()
    {
        text += &format!(
            "Your packages are gone. To install them again: openwrtctl pkg update, then openwrtctl pkg install {}\n",
            safe(&c.added.join(" "))
        );
    }
    Ok(Outcome::new(result, text))
}

enum Loaded {
    Image(Box<Candidate>),
    /// There is nothing to install, or this is only a trial run.
    Nothing(Outcome),
}

/// Finds and downloads the image when no file was given.
fn load(
    ctx: &Ctx,
    env: &Env,
    args: &InstallArgs,
    board: &Board,
    releases: &Releases,
    changes: &Result<Changes>,
) -> Result<Loaded> {
    let router = ctx.router.as_ref();
    let net = env.net.as_ref();
    // On the router itself the download needs room in memory twice: here, then in /tmp.
    let room = |bytes: Option<u64>| match bytes {
        Some(b) if ends_with_router(ctx) => gate::memory_for_download(ctx, b),
        _ => Ok(()),
    };
    let version = choose(releases, board, args.version.as_deref())?;
    // These need no download: say no before several megabytes are loaded.
    let expected = Metadata {
        distribution: "OpenWrt".into(),
        version: version.to_string(),
        ..Default::default()
    };
    gate::official(&expected, board, args.force)?;
    gate::step(&expected, board, releases)?;
    if board.stable() == Some(version) && args.version.is_none() && !args.with_packages {
        return Ok(Loaded::Nothing(Outcome::new(
            json!({"installed": false, "from": board.version, "to": null}),
            format!("OpenWrt {version} is the newest release and already installed.\n"),
        )));
    }
    let rootfs = super::rootfs(router);
    let official = Profiles::load(net, version, &board.target)?
        .sysupgrade(&board.board_name, rootfs.as_deref())?;
    let (data, origin) = if args.with_packages {
        let changes = changes
            .as_ref()
            .map_err(|e| Error::failed(format!("the installed packages could not be read: {e}")))?;
        let body = asu::request(version, &board.target, &official.profile, changes);
        let what = format!(
            "{}: model {}, OpenWrt {version}, packages {}",
            asu::SERVER,
            official.profile,
            body["packages"]
        );
        if args.dry_run {
            return Ok(Loaded::Nothing(Outcome::new(
                json!({"installed": false, "dry_run": true, "request": body, "server": asu::SERVER}),
                format!(
                    "Would send to {}\nNothing was sent or changed.\n",
                    safe(&what)
                ),
            )));
        }
        progress(&format!("Sending to {what}"));
        let sleep = |t: Duration| env.clock.sleep(t);
        let built = asu::build(net, &body, rootfs.as_deref(), &sleep, &|t| progress(t))?;
        room(built.size)?;
        let data = fetch(env, &built.url, &built.sha256, built.size)?;
        (data, built.url)
    } else {
        room(official.size)?;
        (fetch_official(env, &official)?, official.url.clone())
    };
    let metadata = image::read(&data)?.metadata;
    if metadata.version != version.to_string() {
        return Err(Error::failed(format!(
            "the downloaded image says it is {} and not {version}",
            metadata.version
        )));
    }
    Ok(Loaded::Image(Box::new(Candidate {
        data,
        metadata,
        origin,
        with_packages: args.with_packages,
    })))
}

/// What the user has to know before saying yes.
fn facts(c: &Candidate, board: &Board, changes: &Result<Changes>, notes: &[String]) -> String {
    let mut lines = vec![
        format!("Model:    {} ({})", board.model, board.board_name),
        format!("From:     {} {}", board.distribution, board.version),
        format!(
            "To:       {} {}",
            c.metadata.distribution, c.metadata.version
        ),
        format!("Image:    {}, {}", c.origin, size(c.data.len() as u64)),
        "Settings: kept, and saved on this computer first".to_string(),
    ];
    lines.push(match changes {
        Ok(_) if c.with_packages => "Packages: yours are in the image".into(),
        Ok(p) if p.added.is_empty() => "Packages: you added none".into(),
        Ok(p) => format!(
            "Packages: these will be missing afterwards: {}. With --with-packages, {} builds an image that has them; the model and the package names are sent there",
            p.added.join(" "),
            asu::SERVER
        ),
        Err(e) => format!(
            "Packages: it could not be read which ones you added ({e}). Added packages will be missing afterwards"
        ),
    });
    lines.extend(notes.iter().map(|n| format!("Warning:  {n}")));
    lines.iter().map(|l| safe(l) + "\n").collect()
}

#[derive(Debug, PartialEq, Eq)]
enum Flashed {
    /// The router is back with the new firmware.
    Back,
    /// On the router itself: the installation started, and ends this program.
    Started,
}

/// Uploads the image, lets the router check it, installs it and waits for the restart.
fn flash(ctx: &Ctx, env: &Env, data: Vec<u8>) -> Result<Flashed> {
    let router = ctx.router.as_ref();
    let nothing = |e: Error| Error::failed(format!("nothing was installed: {e}"));
    let mut tmp = TempDir::create(router).map_err(nothing)?;
    let total = size(data.len() as u64);
    let report = |done: usize| progress(&format!("Uploaded {} of {total}", size(done as u64)));
    let path = tmp
        .upload("firmware.bin", &data, &report)
        .map_err(nothing)?;
    // On the router itself the copy in /tmp is the one that counts; this one only takes memory.
    drop(data);
    accepted(ctx, &path).map_err(nothing)?;
    pending::check(router).map_err(nothing)?;

    if ends_with_router(ctx) {
        return start_here(ctx, env, tmp, &path);
    }
    let mark = Mark::now(router, env.clock.as_ref()).map_err(nothing)?;
    progress("Installing. Do not cut the power.");
    let exec = Exec::write(["sysupgrade", &path]).timeout(180);
    let refusal = match router.exec(&exec) {
        Ok(o) if o.exit != 0 => Some(String::from_utf8_lossy(&o.stderr).trim().to_string()),
        Ok(_) => None,
        // The image is removed when `tmp` goes.
        Err(Error::NotSent(m)) => {
            return Err(Error::NotSent(format!("nothing was installed: {m}")));
        }
        // Perhaps the program was never started.
        Err(Error::Failed(m)) => Some(m),
        Err(e) if lost(&e) => None,
        Err(e) => {
            tmp.keep();
            return Err(e);
        }
    };
    progress("Waiting until the router is back ...");
    if let Some(said) = refusal {
        match until_back(ctx, env.clock.as_ref(), mark, DOUBT) {
            Ok(_) => {
                tmp.keep();
                return Ok(Flashed::Back);
            }
            // It answers and did not restart: nothing reads the image, which `tmp` removes.
            Err(Error::Failed(_)) => {
                return Err(Error::failed(format!(
                    "sysupgrade on the router stopped, and the old firmware still runs: {said}"
                )));
            }
            Err(Error::Unreachable(_)) => {}
            Err(e) => {
                tmp.keep();
                return Err(e);
            }
        }
    }
    // The file is read while the flash is written: it must stay, whatever the connection reports.
    tmp.keep();
    until_back(ctx, env.clock.as_ref(), mark, PATIENCE).map(|_| Flashed::Back)
}

/// On the router itself: sysupgrade ends this program, so nothing waits for the router.
fn start_here(ctx: &Ctx, env: &Env, mut tmp: TempDir, path: &str) -> Result<Flashed> {
    progress(
        "Installing. Do not cut the power. sysupgrade now closes every program on the router, \
         this one too, writes the flash and restarts.",
    );
    let exec = Exec::write(["sysupgrade", path]).timeout(180);
    match ctx.router.exec(&exec) {
        // Handed over to procd, which is about to end this program.
        Ok(o) if o.exit == 0 => {
            tmp.keep();
            Ok(Flashed::Started)
        }
        // procd may run the installation even when sysupgrade reports an error, and then it
        // reads the image later: it stays, and the restart clears /tmp.
        Ok(o) => {
            tmp.keep();
            let said = String::from_utf8_lossy(&o.stderr).trim().to_string();
            env.clock.sleep(STILL_HERE);
            Err(Error::failed(format!(
                "sysupgrade on the router stopped, and the old firmware still runs: {said}. The \
                 image stays in {path} until the router restarts; remove it with rm -r {} to \
                 free the memory",
                path.rsplit_once('/').map_or(path, |(dir, _)| dir)
            )))
        }
        Err(Error::NotSent(m)) => Err(Error::NotSent(format!("nothing was installed: {m}"))),
        Err(e) => {
            tmp.keep();
            env.clock.sleep(STILL_HERE);
            Err(Error::failed(format!(
                "{e}. openwrtctl still runs {} seconds later, so the installation most likely did \
                 not start. The image stays in {path} until the router restarts",
                STILL_HERE.as_secs()
            )))
        }
    }
}

/// The router's own checks: board, flash layout and, where it is set up, the signature.
fn accepted(ctx: &Ctx, path: &str) -> Result<()> {
    let router = ctx.router.as_ref();
    let out = router.exec(&Exec::write(["sysupgrade", "-T", path]).timeout(120))?;
    if out.exit != 0 {
        let said = String::from_utf8_lossy(&out.stderr).into_owned() + &out.text();
        return Err(Error::failed(format!(
            "the router refuses this image: {}",
            said.trim().replace('\n', " | ")
        )));
    }
    let call = Call::write("system", "validate_firmware_image").arg("path", path);
    let v: Value = match router.call(&call.timeout(120)) {
        Ok(v) => v,
        // Older releases do not have it, and `-T` has done the same checks.
        Err(e) if e.is_missing() => return Ok(()),
        Err(e) => return Err(e),
    };
    if v["valid"] != true {
        return Err(Error::failed(format!(
            "the router refuses this image: {}",
            v["tests"]
        )));
    }
    if v["allow_backup"] == false {
        return Err(Error::failed(
            "this image cannot take over the settings; installing it means a full reset, which openwrtctl does not do",
        ));
    }
    Ok(())
}

fn explain(e: Error, backup: &std::path::Path) -> Error {
    let backup = format!("The backup is {}.", backup.display());
    match e {
        Error::Unreachable(m) => Error::Unreachable(format!(
            "{m}. Give it 10 more minutes and do not cut the power while LEDs blink. Then try the address 192.168.1.1. If it stays away, use failsafe mode (https://openwrt.org/docs/guide-user/troubleshooting/failsafe_and_factory_reset) or the recovery procedure on the page of your model (https://openwrt.org/toh/start). {backup}"
        )),
        Error::IdentityChanged { host, detail } => Error::IdentityChanged {
            host,
            detail: format!(
                "{detail}. After an upgrade this means that the settings, with the host key, were not kept, or that another device answers. {backup}"
            ),
        },
        Error::Failed(m) => Error::Failed(format!("{m}. {backup}")),
        Error::NotSent(m) => Error::NotSent(format!("{m}. {backup}")),
        Error::SignIn(m) => Error::SignIn(format!(
            "{m}. The router answers after the upgrade but does not accept the sign-in. {backup}"
        )),
        e => e,
    }
}
