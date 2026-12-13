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

    pub fn env(net: &FakeFetch, folder: &std::path::Path) -> Env {
        Env {
            net: Box::new(net.clone()),
            clock: Box::new(FakeClock::default()),
            backups: folder.join("backups"),
        }
    }
}
