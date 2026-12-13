//! A router, the servers of OpenWrt and an upgrade between them, for tests.
use super::super::backup::testing::with_backup;
use super::super::pending;
use super::super::testenv::env;
use super::*;
use crate::commands::maintain::archive;
use crate::download::FakeFetch;
use crate::firmware::image::{build, sample_metadata};
use crate::firmware::{profiles, releases};
use crate::router::{Effect, ExecOutput, Router};
use crate::testing::{FakeRouter, Sent};
use serde_json::Value;

#[derive(Clone, Copy, PartialEq)]
pub enum Flash {
    Works,
    /// The connection breaks first, as it does on a real router.
    CutsConnection,
    Refuses,
    NeverReturns,
    OldFirmwareStarts,
    /// The connection failed before anything reached the router.
    NotSent,
}

/// Everything is fine, unless a test changes something.
pub struct World {
    pub board: Value,
    pub compat: &'static str,
    pub memory: u64,
    pub tmp_kib: u64,
    pub test_exit: i32,
    pub validation: Value,
    pub flash: Flash,
    pub damage_upload: bool,
    pub backup: Vec<u8>,
    pub image: Vec<u8>,
    /// What the server announces; `None`: the right checksum.
    pub announced: Option<String>,
    pub rom_world: &'static str,
    pub args: InstallArgs,
    pub yes: bool,
    /// From this check on (1 is the first), a settings change waits for its confirmation.
    pub unfinished_change: Option<usize>,
    /// openwrtctl runs on the router itself.
    pub local: bool,
}

impl Default for World {
    fn default() -> Self {
        World {
            board: board("OpenWrt", "24.10.2"),
            compat: "1.0",
            memory: 200 << 20,
            tmp_kib: 200 << 10,
            test_exit: 0,
            validation: json!({"valid": true, "allow_backup": true}),
            flash: Flash::CutsConnection,
            damage_upload: false,
            backup: archive::sample(),
            image: image("25.12.6"),
            announced: None,
            rom_world: "base-files\n",
            args: InstallArgs::default(),
            yes: true,
            unfinished_change: None,
            local: false,
        }
    }
}

pub const TARGET: &str = "mediatek/filogic";

pub fn board(distribution: &str, version: &str) -> Value {
    json!({"hostname": "gate", "model": "Acme One", "board_name": "acme,one",
        "release": {"distribution": distribution, "version": version, "target": TARGET}})
}
pub fn image(version: &str) -> Vec<u8> {
    build(&sample_metadata("acme,one", version, TARGET), true)
}

pub struct Run {
    pub router: FakeRouter,
    pub net: FakeFetch,
    pub result: Result<Outcome>,
    pub folder: tempfile::TempDir,
}

impl World {
    pub fn router(&self) -> FakeRouter {
        use std::sync::{Arc, Mutex};
        // Whether the new firmware has been started, and the uptime questions since.
        let flashed = Arc::new(Mutex::new((false, 0)));
        let (compat, flash, test_exit) = (self.compat, self.flash, self.test_exit);
        let (old, memory, tmp) = (self.board.clone(), self.memory, self.tmp_kib);
        let state = flashed.clone();
        let router = FakeRouter::new()
            .uci(
                "system",
                &[("cfg01", "system", json!({ "compat_version": compat }))],
            )
            .on("system", "validate_firmware_image", self.validation.clone())
            .prints(
                &["sh", "-c", "command -v apk || command -v opkg"],
                "/usr/bin/apk\n",
            )
            .prints(&["cat", "/rom/etc/apk/world"], self.rom_world)
            .prints(&["cat", "/etc/apk/world"], "base-files\ntcpdump\n")
            .handle(move |c| {
                let mut s = state.lock().unwrap();
                match c.label().as_str() {
                    "system board" => {
                        let mut b = old.clone();
                        if s.0 && flash != Flash::OldFirmwareStarts {
                            b["release"]["version"] = json!("25.12.6");
                        }
                        Some(Ok(b))
                    }
                    "system info" => {
                        s.1 += u64::from(s.0);
                        if s.0 && (s.1 < 4 || flash == Flash::NeverReturns) {
                            return Some(Err(Error::Unreachable("timed out".into())));
                        }
                        Some(Ok(json!({"uptime": if s.0 { 11 } else { 1_000_000 },
                            "memory": {"available": memory}, "tmp": {"avail": tmp}})))
                    }
                    _ => None,
                }
            });
        let router = with_backup(router, self.backup.clone(), self.damage_upload);
        let (mut checks, from) = (0, self.unfinished_change);
        let router = router.handle_exec(move |e| {
            let checking = pending::fake::program(&e.argv).is_empty();
            checks += usize::from(checking);
            let busy = checking && from.is_some_and(|f| checks >= f);
            let waiting = pending::fake::waiting(FakeRouter::new());
            busy.then(|| waiting.exec(e))
        });
        router.handle_exec(move |e| {
            let exit = |exit: i32, stderr: &str| {
                Some(Ok(ExecOutput {
                    exit,
                    stderr: stderr.into(),
                    ..Default::default()
                }))
            };
            match e.argv.iter().map(String::as_str).collect::<Vec<_>>()[..] {
                ["sysupgrade", "-T", _] => exit(test_exit, "Image check failed."),
                ["sysupgrade", path] if path.starts_with("/tmp/") => {
                    if flash == Flash::Refuses {
                        return exit(1, "Cannot save config");
                    }
                    if flash == Flash::NotSent {
                        return Some(Err(Error::NotSent("no route to host".into())));
                    }
                    flashed.lock().unwrap().0 = true;
                    match flash {
                        Flash::Works => exit(0, ""),
                        _ => Some(Err(Error::Unreachable("connection closed".into()))),
                    }
                }
                _ => None,
            }
        })
    }
    pub fn net(&self) -> FakeFetch {
        let sha = self.announced.clone().unwrap_or(sha256(&self.image));
        let list = |v: &str| {
            let image = if v == "25.12.6" {
                sha.clone()
            } else {
                "00".repeat(32)
            };
            profiles::sample(v, &image, self.image.len()).to_string()
        };
        let mut net = FakeFetch::default().on(&versions_url(), 200, releases::SAMPLE);
        for v in ["24.10.2", "24.10.8", "25.12.6"] {
            let folder = profiles::folder_url(Version::parse(v).unwrap(), TARGET);
            let file = format!("{folder}/openwrt-{v}-acme_one-squashfs-sysupgrade.bin");
            net = net.on(&format!("{folder}/profiles.json"), 200, list(v)).on(
                &file,
                200,
                self.image.clone(),
            );
        }
        net
    }
    pub fn run_on(self, net: FakeFetch) -> Run {
        let folder = tempfile::tempdir().unwrap();
        let router = self.router();
        let mut ctx = router.ctx();
        ctx.yes = self.yes;
        if self.local {
            ctx.config.router.transport = crate::config::Transport::Local;
        }
        let mut args = self.args;
        if let Some(name) = args.file.take() {
            let file = folder.path().join(name);
            std::fs::write(&file, &self.image).unwrap();
            args.file = Some(file);
        }
        let command = Command::Install(args);
        let result = run_with(&ctx, &Args { command }, &env(&net, folder.path()));
        Run {
            router,
            net,
            result,
            folder,
        }
    }
    pub fn run(self) -> Run {
        let net = self.net();
        self.run_on(net)
    }
}

impl Run {
    /// The steps that matter, in order.
    pub fn steps(&self) -> Vec<&'static str> {
        let step = |s: &Sent| match s {
            Sent::Exec(e) if e.effect == Effect::Write => {
                match pending::fake::program(&e.argv)[0].as_str() {
                    "sysupgrade" => match pending::fake::program(&e.argv)[1].as_str() {
                        "-b" => Some("backup"),
                        "-T" => Some("test"),
                        _ => Some("flash"),
                    },
                    "sh" => Some("upload"),
                    _ => None,
                }
            }
            _ => None,
        };
        self.router.sent().iter().filter_map(step).collect()
    }
    pub fn error(&self) -> String {
        self.result.as_ref().unwrap_err().to_string()
    }
    /// Refused before the router was changed in any way.
    pub fn refused(&self, why: &str) {
        let e = self.error();
        assert!(e.contains(why), "expected {why:?}: {e}");
        assert!(self.router.writes().is_empty(), "{why}: {:?}", self.steps());
    }
    pub fn backups(&self) -> usize {
        std::fs::read_dir(self.folder.path().join("backups")).map_or(0, Iterator::count)
    }
}
