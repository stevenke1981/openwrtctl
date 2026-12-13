use super::super::archive::Archive;
use super::super::transfer::TempDir;
use super::super::wait::{Mark, restart, until_back};
use super::super::{Env, local, pending, progress};
use super::{About, read, save};
use crate::context::Ctx;
use crate::error::{Error, Result};
use crate::firmware::releases::branch_of;
use crate::model::release::Board;
use crate::model::uci;
use crate::outcome::{Outcome, safe};
use crate::packages;
use serde_json::json;
use std::path::Path;
use std::time::Duration;

const PATIENCE: Duration = Duration::from_secs(300);

pub struct Options {
    pub dry_run: bool,
    pub no_wait: bool,
    /// Also from another model or with another compat_version.
    pub force: bool,
}

pub fn run(ctx: &Ctx, env: &Env, file: &Path, options: Options) -> Result<Outcome> {
    let Options {
        dry_run,
        no_wait,
        force,
    } = options;
    let data = read(file)?;
    let archive = Archive::read(&data)?;
    archive.check()?;
    let router = ctx.router.as_ref();
    let board = Board::load(router)?;
    pending::check(router)?;
    let about = About::load(file, &data);
    let found = compare(ctx, &archive, about.as_ref(), &board)?;
    let serious: Vec<&str> = found
        .iter()
        .filter(|(_, serious)| *serious)
        .map(|(w, _)| w.as_str())
        .collect();
    if !serious.is_empty() && !force {
        return Err(Error::failed(format!(
            "{}. Restored settings that do not fit can make the router unreachable, and nothing undoes them by itself. --force restores it anyway; keep a way to recover the router at hand",
            safe(&serious.join("; "))
        )));
    }
    let warnings: Vec<String> = found.into_iter().map(|(w, _)| w).collect();
    let address = archive
        .uci("network", "interface", Some("lan"), "ipaddr")
        .pop();

    let name = format!("{} ({})", board.hostname, board.model);
    let mut facts = format!(
        "Restoring {} files from {} to {name}.\n",
        archive.items().len(),
        file.display()
    );
    if let Some(a) = &about {
        facts += &format!(
            "The backup is from {} ({}), {} {}, saved {}.\n",
            a.hostname, a.model, a.distribution, a.version, a.created
        );
    }
    if let Some(a) = &address {
        facts += &format!("Afterwards the router has the address {a}.\n");
    }
    let mut text: String = facts.lines().map(|l| safe(l) + "\n").collect();
    for w in &warnings {
        text += &format!("Warning: {}\n", safe(w));
    }
    let data_of = |restored: bool| json!({"restored": restored, "warnings": warnings, "lan_address": address, "dry_run": dry_run});
    if dry_run {
        text += "Nothing was changed.\n";
        return Ok(Outcome::new(data_of(false), text));
    }
    eprint!("{text}");
    ctx.confirm("Replace the settings, passwords and keys of the router and restart it?")?;

    let old = env.backups.join(local::backup_name(
        &board.hostname,
        &board.version,
        &jiff::ZonedDateTime::now(),
    ));
    let changes = packages::changes(router).ok();
    save(ctx, &board, changes.as_ref(), &old, false)?;
    progress(&format!("Saved the current settings to {}", old.display()));

    let undo = format!(
        "The settings from before are in {}; 'openwrtctl backup restore' brings them back",
        old.display()
    );
    {
        let tmp = TempDir::create(router)?;
        let path = tmp.upload("restore.tar.gz", &data, &|_| ())?;
        // Under the lock of the settings agent: nothing may be mounted over the files.
        let exec = pending::locked(&["sysupgrade", "-r", &path]).timeout(180);
        let out = router.exec(&exec).map_err(|e| match e {
            Error::NotSent(m) => Error::NotSent(format!("{m}. Nothing was restored")),
            e => Error::failed(format!(
                "{e}. Part of the files may have been replaced; the router was not restarted. {undo}"
            )),
        })?;
        pending::refusal(&out)?;
        out.ok("sysupgrade -r").map_err(|e| {
            Error::failed(format!(
                "{e}. Part of the files may have been replaced; the router was not restarted. {undo}"
            ))
        })?;
    }
    let not_restarted = |e: Error| {
        let hint = format!(
            "The files were restored, but the router was not restarted, so it does not use them yet: restart it with 'openwrtctl reboot'. {undo}"
        );
        match e {
            Error::Unreachable(m) => Error::Unreachable(format!("{m}. {hint}")),
            Error::NotSent(m) => Error::NotSent(format!("{m}. {hint}")),
            Error::SignIn(m) => Error::SignIn(format!("{m}. {hint}")),
            e => Error::failed(format!("{e}. {hint}")),
        }
    };
    let mark = Mark::now(router, env.clock.as_ref()).map_err(not_restarted)?;
    restart(router).map_err(not_restarted)?;
    let mut result = data_of(true);
    result["previous"] = json!(old);
    if no_wait {
        return Ok(Outcome::new(
            result,
            format!("Restored; the router was told to restart. {undo}.\n"),
        ));
    }
    progress("Waiting until the router is back ...");
    let uptime = until_back(ctx, env.clock.as_ref(), mark, PATIENCE).map_err(|e| {
        let hint = match &address {
            Some(a) => format!("The restored settings give it the address {a}"),
            None => "The restored settings can give it another address".into(),
        };
        let message =
            format!("{e}. The files were restored. {hint}, and other passwords and keys. {undo}");
        match e {
            Error::Unreachable(_) => Error::Unreachable(message),
            Error::SignIn(_) => Error::SignIn(message),
            Error::Failed(_) => Error::Failed(message),
            e => e,
        }
    })?;
    result["uptime"] = json!(uptime);
    Ok(Outcome::new(
        result,
        format!("The settings are restored and the router is back. {undo}.\n"),
    ))
}

/// What suggests that the backup belongs to another model or release; `true` for what needs
/// `--force`.
fn compare(
    ctx: &Ctx,
    archive: &Archive,
    about: Option<&About>,
    board: &Board,
) -> Result<Vec<(String, bool)>> {
    let mut found = Vec::new();
    let mut warnings = Vec::new();
    if let Some(a) = about {
        if a.board_name != board.board_name {
            found.push((format!(
                "the backup is from another model ({}): its network ports and radios do not fit this one, and it can become unreachable",
                a.board_name
            ), true));
        }
        if branch_of(&a.version) != branch_of(&board.version)
            || a.distribution != board.distribution
        {
            warnings.push(format!(
                "the backup is from {} {}, the router runs {} {}: some settings may have another meaning",
                a.distribution, a.version, board.distribution, board.version
            ));
        }
    } else {
        warnings.push("the backup has no description, so its model and release are unknown".into());
    }
    let current = |config: &str| match uci::load(ctx.router.as_ref(), config) {
        Err(e) if e.is_missing() => Ok(vec![]),
        other => other,
    };
    let radios = archive.uci("wireless", "wifi-device", None, "path");
    let here: Vec<String> = current("wireless")?
        .iter()
        .filter_map(|s| s.get("path").map(str::to_string))
        .collect();
    if !here.is_empty() && radios.iter().any(|r| !here.contains(r)) {
        warnings.push("the backup describes radios this router does not have".into());
    }
    let compat = |v: Option<String>| v.unwrap_or_else(|| "1.0".into());
    let theirs = compat(
        archive
            .uci("system", "system", None, "compat_version")
            .pop(),
    );
    let ours = compat(
        current("system")?
            .iter()
            .find_map(|s| s.get("compat_version").map(str::to_string)),
    );
    if theirs != ours {
        found.push((format!(
            "the settings have compat_version {theirs}, the router has {ours}: the network settings are from before or after an incompatible change"
        ), true));
    }
    found.extend(warnings.into_iter().map(|w| (w, false)));
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::super::super::archive;
    use super::super::super::testenv::env;
    use super::super::testing::with_backup;
    use super::*;
    use crate::download::FakeFetch;
    use crate::router::ExecOutput;
    use crate::testing::{FakeRouter, Sent};
    use std::path::PathBuf;

    struct Setup {
        folder: tempfile::TempDir,
        file: PathBuf,
        router: FakeRouter,
    }

    fn setup(backup: &[u8], damage: bool) -> Setup {
        let folder = tempfile::tempdir().unwrap();
        let file = folder.path().join("b.tar.gz");
        std::fs::write(&file, backup).unwrap();
        let mut asked = 0;
        let router = FakeRouter::new()
            .handle_exec(|e| {
                let restore = pending::fake::program(&e.argv).starts_with(&["sysupgrade".into()]);
                restore.then(|| Ok(ExecOutput::default()))
            })
            .on("system", "reboot", json!(null))
            .on(
                "system",
                "board",
                json!({"hostname": "gate", "model": "Acme One", "board_name": "acme,one",
                    "release": {"distribution": "OpenWrt", "version": "25.12.6"}}),
            )
            .handle(move |c| {
                (c.method == "info").then(|| {
                    asked += 1;
                    Ok(json!({"uptime": if asked == 1 { 5000 } else { 20 }}))
                })
            });
        let router = with_backup(router, archive::sample(), damage);
        Setup {
            folder,
            file,
            router,
        }
    }
    impl Setup {
        fn go(&self, yes: bool, dry_run: bool) -> Result<Outcome> {
            self.go_with(yes, dry_run, false)
        }
        fn go_with(&self, yes: bool, dry_run: bool, force: bool) -> Result<Outcome> {
            let mut ctx = self.router.ctx();
            ctx.yes = yes;
            let env = env(&FakeFetch::default(), self.folder.path());
            let options = Options {
                dry_run,
                no_wait: false,
                force,
            };
            run(&ctx, &env, &self.file, options)
        }
        fn programs(&self) -> Vec<String> {
            let name = |s: &Sent| match s {
                Sent::Exec(e)
                    if pending::fake::program(&e.argv)
                        .first()
                        .is_some_and(|p| p == "sysupgrade") =>
                {
                    Some(pending::fake::program(&e.argv)[..2].join(" "))
                }
                Sent::Call(c) if c.method == "reboot" => Some("reboot".into()),
                _ => None,
            };
            self.router.writes().iter().filter_map(name).collect()
        }
    }

    #[test]
    fn saves_the_old_settings_then_restores_and_restarts() {
        let s = setup(&archive::sample(), false);
        let o = s.go(true, false).unwrap();
        assert_eq!(s.programs(), ["sysupgrade -b", "sysupgrade -r", "reboot"]);
        assert_eq!(o.data["restored"], true);
        assert_eq!(o.data["lan_address"], "192.0.2.1");
        let old = o.data["previous"].as_str().unwrap();
        assert_eq!(std::fs::read(old).unwrap(), archive::sample());
    }

    #[test]
    fn nothing_is_written_without_confirmation() {
        let s = setup(&archive::sample(), false);
        assert_eq!(s.go(false, false).unwrap_err().exit_code(), 3);
        let o = s.go(true, true).unwrap();
        assert!(o.text.contains("no description"), "{}", o.text);
        assert!(s.router.writes().is_empty());
    }

    #[test]
    fn dangerous_or_damaged_archives_reach_no_router() {
        let evil = |path: &str, kind: u8, link: &str| {
            archive::gzip::gzip_stored(&archive::tar::build(&[
                ("etc/config/network", b'0', "", b"x"),
                (path, kind, link, b""),
            ]))
        };
        let mut cut = archive::sample();
        cut.truncate(900);
        for bad in [
            evil("/etc/passwd", b'0', ""),
            evil("../x", b'0', ""),
            evil("etc/l", b'2', "/usr/sbin"),
            cut,
            b"text".to_vec(),
        ] {
            let s = setup(&bad, false);
            assert!(s.go(true, false).is_err());
            assert!(s.router.sent().is_empty());
        }
    }

    #[test]
    fn without_a_backup_of_the_old_settings_nothing_is_restored() {
        let s = setup(&archive::sample(), false);
        let broken = s.router.clone().handle_exec(|e| {
            (pending::fake::program(&e.argv).starts_with(&["sysupgrade".into(), "-b".into()])).then(
                || {
                    Ok(ExecOutput {
                        exit: 1,
                        ..Default::default()
                    })
                },
            )
        });
        let s = Setup {
            router: broken,
            ..s
        };
        assert!(s.go(true, false).is_err());
        assert_eq!(s.programs(), ["sysupgrade -b"]);
    }

    #[test]
    fn a_damaged_upload_is_not_restored() {
        let s = setup(&archive::sample(), true);
        assert!(s.go(true, false).is_err());
        assert_eq!(s.programs(), ["sysupgrade -b"]);
    }

    #[test]
    fn another_model_and_release_are_pointed_out() {
        let s = setup(&archive::sample(), false);
        let about = About {
            created: "2026-01-01T00:00:00Z".into(),
            sha256: crate::firmware::sha256(&archive::sample()),
            hostname: "old".into(),
            model: "Acme Two".into(),
            board_name: "acme,two".into(),
            distribution: "OpenWrt".into(),
            version: "23.05.6".into(),
            added_packages: None,
            removed_packages: None,
        };
        std::fs::write(local::sidecar(&s.file), json!(about).to_string()).unwrap();
        s.router.clone().uci(
            "system",
            &[("a", "system", json!({"compat_version": "1.1"}))],
        );
        s.router.clone().uci(
            "wireless",
            &[("radio0", "wifi-device", json!({"path": "soc/a"}))],
        );
        // Another model or compat_version stops it; it would be restored without a way back.
        for dry_run in [true, false] {
            let e = s.go(true, dry_run).unwrap_err().to_string();
            assert!(
                e.contains("another model (acme,two)") && e.contains("--force"),
                "{e}"
            );
            assert!(e.contains("compat_version 1.0"), "{e}");
        }
        assert!(s.router.writes().is_empty());
        let o = s.go_with(true, true, true).unwrap();
        let w = o.data["warnings"].as_array().unwrap();
        assert_eq!(w.len(), 3, "{w:?}");
        assert!(o.text.contains("another model (acme,two)"), "{}", o.text);
        assert!(o.text.contains("23.05.6") && o.text.contains("compat_version 1.0"));
        s.go_with(true, false, true).unwrap();
        assert_eq!(s.programs(), ["sysupgrade -b", "sysupgrade -r", "reboot"]);
    }

    #[test]
    fn nothing_is_restored_while_a_settings_change_waits() {
        let s = setup(&archive::sample(), false);
        let s = Setup {
            router: pending::fake::waiting(s.router.clone()),
            ..s
        };
        for dry_run in [true, false] {
            let e = s.go(true, dry_run).unwrap_err().to_string();
            assert!(e.contains("not finished") && e.contains("uci show"), "{e}");
        }
        assert!(s.router.writes().is_empty());
    }

    #[test]
    fn a_failed_restart_still_says_how_to_undo() {
        let s = setup(&archive::sample(), false);
        let refused = s
            .router
            .clone()
            .handle(|c| (c.method == "reboot").then(|| Err(crate::testing::ubus_error(c, 6))));
        let s = Setup {
            router: refused,
            ..s
        };
        let e = s.go(true, false).unwrap_err().to_string();
        assert!(
            e.contains("not restarted") && e.contains("backup restore"),
            "{e}"
        );
        assert!(s.programs().contains(&"sysupgrade -r".to_string()));
    }
}
