pub mod backup;
pub mod pkg;
pub mod reboot;
pub mod service;
pub mod upgrade;

mod archive;
mod local;
mod pending;
mod transfer;
mod wait;

use crate::download::{Fetch, Https};
use crate::error::Result;
use std::path::PathBuf;
use wait::{Clock, SystemClock};

/// What these commands need besides the router. Tests replace it.
pub struct Env {
    net: Box<dyn Fetch>,
    clock: Box<dyn Clock>,
    /// Automatic backups go here.
    backups: PathBuf,
}

impl Env {
    fn real() -> Result<Self> {
        Ok(Env {
            net: Box::new(Https),
            clock: Box::new(SystemClock::default()),
            backups: crate::config::state_dir()?.join("backups"),
        })
    }
}

/// Progress of long operations.
fn progress(text: &str) {
    eprintln!("{}", crate::outcome::safe(text));
}

/// `1.2 MiB`
fn size(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1 << 20 {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    } else {
        format!("{:.1} MiB", bytes as f64 / f64::from(1 << 20))
    }
}

#[cfg(test)]
mod testenv {
    use super::*;
    use crate::download::FakeFetch;
    use std::cell::Cell;
    use std::rc::Rc;
    use std::time::Duration;

    /// Time passes only while something waits.
    #[derive(Clone, Default)]
    pub struct FakeClock(pub Rc<Cell<Duration>>);

    impl Clock for FakeClock {
        fn now(&self) -> Duration {
            self.0.get()
        }
        fn sleep(&self, time: Duration) {
            self.0.set(self.0.get() + time);
        }
    }

    /// A POSIX shell for scripts that run on the router; `None` on Windows without Git Bash.
    pub fn shell() -> Option<std::path::PathBuf> {
        let candidates = [
            "dash",
            "sh",
            r"C:\Program Files\Git\usr\bin\dash.exe",
            r"C:\Program Files\Git\usr\bin\sh.exe",
        ];
        let works = |s: &std::path::PathBuf| {
            std::process::Command::new(s)
                .args(["-c", "exit 0"])
                .status()
                .is_ok_and(|s| s.success())
        };
        let found = candidates.iter().map(std::path::PathBuf::from).find(works);
        if found.is_none() {
            if !cfg!(windows) {
                panic!("there is no sh");
            }
            eprintln!("skipped: Git Bash is not installed");
        }
        found
    }

    /// The path as the shell of Git for Windows writes it.
    pub fn unix(path: &std::path::Path) -> String {
        let p = path.to_string_lossy().replace('\\', "/");
        match p.split_once(":/") {
            Some((drive, rest)) if drive.len() == 1 => {
                format!("/{}/{rest}", drive.to_lowercase())
            }
            _ => p,
        }
    }

    /// A file that the shell may run.
    pub fn executable(file: &std::path::Path, text: &str) {
        std::fs::write(file, format!("#!/bin/sh\n{text}")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::Permissions::from_mode(0o755);
            std::fs::set_permissions(file, mode).unwrap();
        }
    }

    pub fn env(net: &FakeFetch, folder: &std::path::Path) -> Env {
        Env {
            net: Box::new(net.clone()),
            clock: Box::new(FakeClock::default()),
            backups: folder.join("backups"),
        }
    }
}
