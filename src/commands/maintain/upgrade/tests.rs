use super::super::testenv::env;
use super::world::{Flash, Run, TARGET, World, board, image};
use super::*;
use crate::commands::maintain::archive;
use crate::download::FakeFetch;
use crate::firmware::image::{build, sample_metadata};
use crate::firmware::{asu, profiles, releases};
use crate::testing::Sent;

#[test]
fn the_whole_chain() {
    for flash in [Flash::Works, Flash::CutsConnection] {
        let r = World {
            flash,
            ..Default::default()
        }
        .run();
        let o = r.result.as_ref().unwrap();
        assert_eq!(r.steps(), ["backup", "upload", "test", "flash"]);
        assert_eq!(o.data["installed"], true);
        assert_eq!(o.data["running"], "25.12.6");
        assert!(o.text.contains("pkg install tcpdump"), "{}", o.text);
        assert_eq!(r.backups(), 2, "backup and description");
        let forced = |s: &Sent| match s {
            Sent::Exec(e) => e
                .argv
                .iter()
                .any(|a| a == "-F" || a == "--force" || a == "-n"),
            Sent::Call(c) => c.params.contains_key("force"),
        };
        assert!(!r.router.sent().iter().any(forced));
    }
}

#[test]
fn nothing_is_written_without_confirmation() {
    let r = World {
        yes: false,
        ..Default::default()
    }
    .run();
    assert_eq!(r.result.as_ref().unwrap_err().exit_code(), 3);
    assert!(r.router.writes().is_empty());
    assert_eq!(r.backups(), 0);
}

#[test]
fn a_dry_run_writes_nothing() {
    let mut w = World::default();
    w.args.dry_run = true;
    let r = w.run();
    let o = r.result.as_ref().unwrap();
    for part in [
        "acme,one",
        "24.10.2",
        "25.12.6",
        "tcpdump",
        "Nothing was changed",
    ] {
        assert!(o.text.contains(part), "{part}: {}", o.text);
    }
    assert!(r.router.writes().is_empty());
}

#[test]
fn refuses_another_model_or_target() {
    for (device, target, why) in [
        ("acme,two", TARGET, "another model"),
        ("acme,one-v2", TARGET, "another model"),
        ("acme,one", "ath79/generic", "hardware target"),
    ] {
        World {
            image: build(&sample_metadata(device, "25.12.6", target), false),
            ..Default::default()
        }
        .run()
        .refused(why);
    }
    let mut unknown = board("OpenWrt", "24.10.2");
    unknown["board_name"] = json!("other,model");
    World {
        board: unknown,
        ..Default::default()
    }
    .run()
    .refused("no image for");
}

#[test]
fn refuses_damaged_or_wrong_downloads() {
    World {
        announced: Some("11".repeat(32)),
        ..Default::default()
    }
    .run()
    .refused("checksum");
    World {
        image: b"<html>Not found</html>".to_vec(),
        ..Default::default()
    }
    .run()
    .refused("no OpenWrt sysupgrade metadata");
    World {
        image: image("25.12.5"),
        ..Default::default()
    }
    .run()
    .refused("says it is 25.12.5");
    let w = World::default();
    let short = profiles::sample("25.12.6", &sha256(&w.image), 1);
    let folder = profiles::folder_url(Version::parse("25.12.6").unwrap(), TARGET);
    let net = FakeFetch::default()
        .on(&versions_url(), 200, releases::SAMPLE)
        .on(&format!("{folder}/profiles.json"), 200, short.to_string())
        .on(
            &format!("{folder}/openwrt-25.12.6-acme_one-squashfs-sysupgrade.bin"),
            200,
            w.image.clone(),
        );
    w.run_on(net).refused("instead of the announced 1");
    World::default()
        .run_on(FakeFetch::default())
        .refused("no network");
}

#[test]
fn refuses_snapshots_and_forks_without_force() {
    for (distribution, version, why) in [
        ("OpenWrt", "SNAPSHOT", "development version"),
        ("OpenWrt", "24.10-SNAPSHOT", "development version"),
        ("ImmortalWrt", "24.10.2", "not OpenWrt"),
    ] {
        let world = || World {
            board: board(distribution, version),
            ..Default::default()
        };
        world().run().refused(why);
        let mut w = world();
        w.args.force = true;
        w.args.dry_run = true;
        let o = w.run().result.unwrap();
        assert!(o.text.contains(why), "the warning stays: {}", o.text);
    }
    // --force opens nothing else.
    let mut w = World {
        image: build(&sample_metadata("acme,two", "25.12.6", TARGET), false),
        board: board("ImmortalWrt", "24.10.2"),
        ..Default::default()
    };
    w.args.force = true;
    w.run().refused("another model");
}

#[test]
fn refuses_skipped_branches_and_older_releases() {
    let mut w = World {
        board: board("OpenWrt", "23.05.6"),
        ..Default::default()
    };
    w.args.version = Some("25.12.6".into());
    w.args.force = true;
    w.run().refused("skips 24.10");

    let mut w = World {
        board: board("OpenWrt", "25.12.6"),
        ..Default::default()
    };
    w.args.version = Some("24.10.8".into());
    w.args.force = true;
    w.run().refused("older than the installed");

    let mut w = World::default();
    w.args.version = Some("25.12.99".into());
    w.run().refused("there is no OpenWrt 25.12.99");

    // Without --version the next branch is chosen.
    let mut w = World {
        board: board("OpenWrt", "23.05.6"),
        image: image("24.10.8"),
        ..Default::default()
    };
    w.args.dry_run = true;
    let r = w.run();
    assert!(r.error().contains("checksum"), "asked for 24.10.8");
    let asked = r.net.sent().last().unwrap().url.clone();
    assert!(asked.contains("24.10.8"), "{asked}");
}

#[test]
fn refuses_an_incompatible_image_version() {
    for (installed, why) in [("1.1", "without keeping"), ("2.0", "flash layout")] {
        let mut w = World {
            compat: installed,
            ..Default::default()
        };
        w.args.force = true;
        w.run().refused(why);
    }
    let mut metadata = sample_metadata("acme,one", "25.12.6", TARGET);
    metadata["compat_version"] = json!("1.1");
    metadata["compat_message"] = json!("Config cannot be migrated");
    metadata["new_supported_devices"] = json!(["acme,one"]);
    World {
        image: build(&metadata, false),
        ..Default::default()
    }
    .run()
    .refused("Config cannot be migrated");
}

#[test]
fn refuses_when_memory_is_short() {
    World {
        memory: 1 << 20,
        ..Default::default()
    }
    .run()
    .refused("free memory");
    World {
        tmp_kib: 100,
        ..Default::default()
    }
    .run()
    .refused("/tmp");
}

#[test]
fn files_have_to_be_known() {
    let with_file = |data: Vec<u8>, sha: Option<String>| {
        let mut w = World {
            image: data,
            announced: Some("22".repeat(32)),
            ..Default::default()
        };
        w.args.file = Some("x.bin".into());
        w.args.sha256 = sha;
        w
    };
    let good = image("25.12.6");
    with_file(good.clone(), None).run().refused("--sha256");
    with_file(good.clone(), Some("33".repeat(32)))
        .run()
        .refused("not the one given");
    let r = with_file(good.clone(), Some(sha256(&good))).run();
    assert_eq!(r.result.unwrap().data["installed"], true);

    // Published by OpenWrt, so no checksum is needed.
    let mut w = with_file(good.clone(), None);
    w.announced = None;
    assert_eq!(w.run().result.unwrap().data["installed"], true);

    // A factory image of the same model, even with its correct checksum.
    let w = with_file(good.clone(), Some(sha256(&good)));
    let mut list = profiles::sample("25.12.6", &"00".repeat(32), good.len());
    list["profiles"]["acme_one"]["images"][0]["sha256"] = json!(sha256(&good));
    let folder = profiles::folder_url(Version::parse("25.12.6").unwrap(), TARGET);
    let net = FakeFetch::default()
        .on(&versions_url(), 200, releases::SAMPLE)
        .on(&format!("{folder}/profiles.json"), 200, list.to_string());
    w.run_on(net).refused("\"factory\" image");

    let other = build(&sample_metadata("acme,two", "25.12.6", TARGET), false);
    with_file(other.clone(), Some(sha256(&other)))
        .run()
        .refused("another model");
    let mut cut = good.clone();
    cut.truncate(good.len() / 2);
    with_file(cut.clone(), Some(sha256(&cut)))
        .run()
        .refused("no OpenWrt sysupgrade metadata");
    let snapshot = image("SNAPSHOT");
    with_file(snapshot.clone(), Some(sha256(&snapshot)))
        .run()
        .refused("not a release");
}

#[test]
fn no_backup_no_upload() {
    let mut cut = archive::sample();
    cut.truncate(700);
    let r = World {
        backup: cut,
        ..Default::default()
    }
    .run();
    assert!(r.error().contains("no backup"), "{}", r.error());
    assert_eq!(r.steps(), ["backup"]);
    assert_eq!(r.backups(), 0);
}

#[test]
fn a_damaged_upload_is_not_installed() {
    let r = World {
        damage_upload: true,
        ..Default::default()
    }
    .run();
    assert!(r.error().contains("arrived damaged"), "{}", r.error());
    assert_eq!(r.steps(), ["backup", "upload"]);
}

#[test]
fn the_router_has_the_last_word() {
    let r = World {
        test_exit: 1,
        ..Default::default()
    }
    .run();
    assert!(r.error().contains("Image check failed"), "{}", r.error());
    assert!(r.error().contains("nothing was installed"));
    assert_eq!(r.steps(), ["backup", "upload", "test"]);
    for (validation, why) in [
        (json!({"valid": false, "forceable": true}), "refuses"),
        (json!({"valid": true, "allow_backup": false}), "full reset"),
        (json!({}), "refuses"),
    ] {
        let r = World {
            validation,
            ..Default::default()
        }
        .run();
        assert!(r.error().contains(why), "{}", r.error());
        assert_eq!(r.steps(), ["backup", "upload", "test"]);
    }
}

fn removes_image(r: &Run) -> bool {
    let mut after = r.router.sent().into_iter().skip_while(
        |s| !matches!(s, Sent::Exec(e) if e.argv[0] == "sysupgrade" && e.argv.len() == 2),
    );
    after.any(|s| matches!(s, Sent::Exec(e) if e.argv[0] == "rm"))
}

#[test]
fn failures_after_the_start_are_reported() {
    for (flash, exit, why) in [
        (
            Flash::Refuses,
            1,
            "old firmware still runs: Cannot save config",
        ),
        (Flash::NeverReturns, 6, "failsafe"),
        (Flash::OldFirmwareStarts, 1, "runs 24.10.2 and not 25.12.6"),
    ] {
        let r = World {
            flash,
            ..Default::default()
        }
        .run();
        let e = r.result.as_ref().unwrap_err();
        assert_eq!(e.exit_code(), exit, "{e}");
        assert!(e.to_string().contains(why), "{e}");
        assert!(e.to_string().contains("The backup is"), "{e}");
        // A refused image is read by nobody; otherwise it may still be.
        assert_eq!(removes_image(&r), flash == Flash::Refuses, "{e}");
    }
}

#[test]
fn an_image_for_another_file_system_is_never_chosen() {
    let mut w = World::default();
    w.board["rootfs_type"] = json!("ext4");
    w.run().refused("runs from ext4");
    let mut w = World::default();
    w.board["rootfs_type"] = json!("squashfs");
    assert!(w.run().result.is_ok());
}

#[test]
fn a_connection_that_never_reached_the_router_installed_nothing() {
    let r = World {
        flash: Flash::NotSent,
        ..Default::default()
    }
    .run();
    let e = r.result.as_ref().unwrap_err();
    assert_eq!(e.exit_code(), 6, "{e}");
    assert!(e.to_string().contains("nothing was installed"), "{e}");
    assert!(e.to_string().contains("The backup is"), "{e}");
    assert!(removes_image(&r));
    // It did not wait for a restart.
    let after = r.router.sent().into_iter().skip_while(
        |s| !matches!(s, Sent::Exec(e) if e.argv[0] == "sysupgrade" && e.argv.len() == 2),
    );
    assert!(
        !after
            .into_iter()
            .any(|s| matches!(s, Sent::Call(c) if c.method == "info"))
    );
}

#[test]
fn unconfirmed_settings_are_never_flashed() {
    // Found before anything is written, also in a trial run.
    for dry_run in [false, true] {
        let mut w = World {
            unfinished_change: Some(1),
            ..Default::default()
        };
        w.args.dry_run = dry_run;
        w.run().refused("settings change is not finished");
    }
    // A change that starts after the backup is found right before the flash.
    let r = World {
        unfinished_change: Some(2),
        ..Default::default()
    }
    .run();
    let e = r.error();
    assert!(
        e.contains("nothing was installed") && e.contains("uci show"),
        "{e}"
    );
    assert_eq!(r.steps(), ["backup", "upload", "test"]);
    assert!(
        r.router
            .sent()
            .iter()
            .any(|s| matches!(s, Sent::Exec(e) if e.argv[0] == "rm"))
    );
}

#[test]
fn own_packages_come_from_the_build_service_only_when_asked() {
    let order = format!("{}/api/v1/build", asu::SERVER);
    let service = |w: &World, packages: &[&str]| {
        let answer = asu::sample_answer("25.12.6", &sha256(&w.image), packages);
        w.net().on(&order, 200, answer.to_string()).on(
            &format!("{}/store/00aa/own-sysupgrade.bin", asu::SERVER),
            200,
            w.image.clone(),
        )
    };
    let asked = |r: &Run| r.net.sent().iter().any(|q| q.url.starts_with(asu::SERVER));

    let w = World::default();
    let net = service(&w, &["tcpdump"]);
    assert!(!asked(&w.run_on(net)));

    let mut w = World::default();
    w.args.with_packages = true;
    let net = service(&w, &["tcpdump"]);
    let r = w.run_on(net);
    let o = r.result.as_ref().unwrap();
    assert_eq!(o.data["packages_in_image"], true);
    assert!(!o.text.contains("pkg install"), "{}", o.text);

    let mut w = World::default();
    w.args.with_packages = true;
    let net = service(&w, &[]);
    w.run_on(net).refused("lacks the package tcpdump");

    let mut w = World::default();
    w.args.with_packages = true;
    w.args.dry_run = true;
    let net = service(&w, &["tcpdump"]);
    let r = w.run_on(net);
    assert!(!asked(&r));
    assert!(r.result.unwrap().text.contains("Nothing was sent"));

    // The list of packages cannot be read: an image without them would look complete.
    let mut w = World {
        rom_world: "",
        ..Default::default()
    };
    w.args.with_packages = true;
    let net = service(&w, &["tcpdump"]);
    w.run_on(net).refused("could not be read");
}

#[test]
fn check_reports_what_is_due() {
    let check = |distribution: &str, version: &str| {
        let w = World {
            board: board(distribution, version),
            ..Default::default()
        };
        super::check(&w.router().ctx(), &env(&w.net(), "x".as_ref())).unwrap()
    };
    let o = check("OpenWrt", "24.10.2");
    assert_eq!((o.exit, &o.data["next"]), (1, &json!("25.12.6")));
    assert!(
        o.text
            .contains("no security fixes any more since 2026-09-30"),
        "{}",
        o.text
    );
    let o = check("OpenWrt", "25.12.6");
    assert_eq!((o.exit, &o.data["supported"]), (0, &json!(true)));
    assert!(o.text.contains("newest release"), "{}", o.text);
    let o = check("OpenWrt", "23.05.6");
    assert_eq!(o.data["next"], "24.10.8");
    assert!(o.text.contains("25.12.6 after that"), "{}", o.text);
    let o = check("GL.iNet", "4.8.3");
    assert_eq!(o.exit, 1);
    assert!(o.text.contains("not OpenWrt"), "{}", o.text);
}

#[test]
fn download_saves_a_checked_image() {
    let w = World::default();
    let d = tempfile::tempdir().unwrap();
    let f = d.path().join("i.bin");
    let env = env(&w.net(), d.path());
    let r = w.router();
    download(&r.ctx(), &env, None, Some(&f), false).unwrap();
    assert_eq!(std::fs::read(&f).unwrap(), w.image);
    assert!(download(&r.ctx(), &env, None, Some(&f), false).is_err());
    assert!(r.writes().is_empty());
}

#[test]
fn nothing_to_do_on_the_newest_release() {
    let r = World {
        board: board("OpenWrt", "25.12.6"),
        ..Default::default()
    }
    .run();
    assert!(r.router.writes().is_empty());
    assert!(r.result.unwrap().text.contains("already installed"));
}

#[test]
fn on_the_router_itself_it_installs_and_does_not_wait_for_itself() {
    let r = World {
        local: true,
        flash: Flash::Works,
        ..Default::default()
    }
    .run();
    let o = r.result.as_ref().unwrap();
    assert_eq!(r.steps(), ["backup", "upload", "test", "flash"]);
    assert_eq!(o.data["installed"], serde_json::Value::Null);
    assert_eq!(o.data["requested"], true);
    assert!(o.text.contains("ends with it"), "{}", o.text);
    assert!(o.text.contains("gone after the upgrade"), "{}", o.text);
    // Nothing is asked after sysupgrade, and its image stays.
    let sent = r.router.sent();
    let flashed = sent
        .iter()
        .rposition(|s| matches!(s, Sent::Exec(e) if e.argv[0] == "sysupgrade" && e.argv.len() == 2))
        .unwrap();
    assert_eq!(sent.len(), flashed + 1, "{:?}", &sent[flashed..]);
}

#[test]
fn on_the_router_itself_a_refusal_is_reported_and_the_image_kept() {
    let r = World {
        local: true,
        flash: Flash::Refuses,
        ..Default::default()
    }
    .run();
    let e = r.error();
    assert!(
        e.contains("old firmware still runs") && e.contains("Cannot save config"),
        "{e}"
    );
    // procd may still be about to read it.
    assert!(e.contains("/tmp/openwrtctl.a1B2c3/firmware.bin"), "{e}");
    let sent = r.router.sent();
    let flash =
        |s: &Sent| matches!(s, Sent::Exec(e) if e.argv[0] == "sysupgrade" && e.argv.len() == 2);
    let flashed = sent.iter().rposition(flash).unwrap();
    let removed = |s: &Sent| matches!(s, Sent::Exec(e) if e.argv[0] == "rm");
    assert!(
        !sent[flashed..].iter().any(removed),
        "{:?}",
        &sent[flashed..]
    );
}

#[test]
fn on_the_router_itself_the_download_needs_memory_twice() {
    let len = image("25.12.6").len() as u64;
    let memory = (8 << 20) + len + len / 2;
    // Enough for one copy in /tmp ...
    World {
        memory,
        ..Default::default()
    }
    .run()
    .result
    .unwrap();
    // ... but not for openwrtctl's own copy as well; nothing is downloaded then.
    let r = World {
        memory,
        local: true,
        ..Default::default()
    }
    .run();
    r.refused("free memory");
    let image_asked = r.net.sent().iter().any(|q| q.url.ends_with(".bin"));
    assert!(!image_asked);
}
