//! An imagined router for the `access_*` tests: a fake `ssh` program in a folder of its own.
#![allow(dead_code)]

pub mod server;

use openwrtctl::config::Config;
use openwrtctl::router::ssh::SshRouter;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use tempfile::TempDir;

/// Two valid ed25519 public keys.
pub const KEY: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIAEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB";
pub const OTHER_KEY: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIAICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIC";

/// Compiled once per test program.
fn fake() -> &'static Path {
    static FAKE: OnceLock<PathBuf> = OnceLock::new();
    FAKE.get_or_init(|| {
        let source = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/access_support/fake_ssh.rs"
        );
        let out = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "fake-ssh-{}{}",
            std::process::id(),
            std::env::consts::EXE_SUFFIX
        ));
        let rustc = std::env::var_os("RUSTC").unwrap_or("rustc".into());
        let status = Command::new(rustc)
            .args(["--edition", "2024", "-C", "debuginfo=0", "-o"])
            .arg(&out)
            .arg(source)
            .status()
            .expect("rustc is needed to build the fake ssh");
        assert!(status.success());
        out
    })
}

pub struct FakeSsh {
    pub dir: TempDir,
}

impl FakeSsh {
    /// `mode` is explained in `fake_ssh.rs`.
    pub fn new(mode: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        for name in ["ssh", "ssh-keyscan", "ssh-keygen"] {
            let to = dir
                .path()
                .join(format!("{name}{}", std::env::consts::EXE_SUFFIX));
            std::fs::copy(fake(), to).unwrap();
        }
        let this = FakeSsh { dir };
        this.mode(mode);
        this.resolves_to("local", "192.0.2.1", 22);
        this.write("keyscan", &format!("192.0.2.1 ssh-ed25519 {KEY}\n"));
        this
    }
    pub fn mode(&self, mode: &str) {
        self.write("mode", mode);
    }
    pub fn resolves_to(&self, user: &str, host: &str, port: u16) {
        let known = self.path("known_hosts");
        let known = known.display();
        self.write(
            "config",
            &format!("user {user}\nhostname {host}\nport {port}\nuserknownhostsfile {known}\n"),
        );
    }
    pub fn path(&self, file: &str) -> PathBuf {
        self.dir.path().join(file)
    }
    pub fn write(&self, file: &str, text: &str) {
        std::fs::write(self.path(file), text).unwrap();
    }
    pub fn read(&self, file: &str) -> String {
        std::fs::read_to_string(self.path(file)).unwrap_or_default()
    }
    /// A shell script that is a program on the router.
    pub fn program(&self, name: &str, script: &str) {
        std::fs::create_dir_all(self.path("bin")).unwrap();
        self.write(&format!("bin/{name}"), &format!("#!/bin/sh\n{script}\n"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::Permissions::from_mode(0o755);
            std::fs::set_permissions(self.path(&format!("bin/{name}")), mode).unwrap();
        }
    }
    pub fn ssh(&self) -> PathBuf {
        self.path(&format!("ssh{}", std::env::consts::EXE_SUFFIX))
    }
    pub fn router(&self, change: impl FnOnce(&mut Config)) -> SshRouter {
        let mut config = Config::default();
        config.router.host = "192.0.2.1".into();
        change(&mut config);
        SshRouter::with_program(&config, self.ssh())
    }
    /// Arguments of every program started so far; the first one is the program's name.
    pub fn started(&self) -> Vec<Vec<String>> {
        self.read("log")
            .split_terminator('\x1e')
            .map(|entry| entry.split('\x1f').map(str::to_string).collect())
            .collect()
    }
    /// Only the `ssh` processes that connected.
    pub fn connections(&self) -> Vec<Vec<String>> {
        let mut all = self.started();
        let local = |o: &String| matches!(o.as_str(), "-G" | "-V" | "-O");
        all.retain(|a| a[0] == "ssh" && !a.iter().any(local));
        all
    }
}

/// Whether this computer has a POSIX shell to play the router's.
pub fn has_sh() -> bool {
    let found = Command::new("sh").args(["-c", "exit 0"]).status().is_ok();
    assert!(found || cfg!(windows), "a Unix system without sh");
    if !found {
        eprintln!("skipped: no sh on this computer");
    }
    found
}
