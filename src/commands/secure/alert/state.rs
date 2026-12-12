//! What the last run saw, so that only changes are reported. One file per router.
use super::Alert;
use crate::error::{Error, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, TryLockError};
use std::io::Write;
use std::path::{Path, PathBuf};

/// Undelivered events that are kept at most.
const MAX_PENDING: usize = 500;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct State {
    pub version: u32,
    /// When it was written; seconds since 1970 by this computer's clock.
    pub time: i64,
    pub uptime: Option<u64>,
    pub wan_addresses: Option<BTreeSet<String>>,
    /// The last message seen: id and time by the router's clock.
    pub log: Option<(u64, u64)>,
    /// Devices that were already reported.
    pub clients: Option<BTreeSet<String>>,
    /// SHA-256 of each file in `/etc/config`.
    pub configs: Option<BTreeMap<String, String>>,
    pub conditions: BTreeMap<String, Condition>,
    /// A run with `--push` happened: from then on every run queues what has to be sent.
    pub pushes: bool,
    pub events: Vec<Alert>,
    pub resolved: Vec<Alert>,
    /// Events that no longer fitted into the queue.
    pub dropped: u64,
    /// Last successful delivery.
    pub delivered: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Condition {
    pub alert: Alert,
    pub since: i64,
    /// When it was last delivered.
    pub sent: Option<i64>,
}

impl State {
    pub const VERSION: u32 = 1;

    pub fn queue(&mut self, events: &[Alert], resolved: Vec<Alert>) {
        if !self.pushes {
            return;
        }
        self.events.extend_from_slice(events);
        self.resolved.extend(resolved);
        for queue in [&mut self.events, &mut self.resolved] {
            let extra = queue.len().saturating_sub(MAX_PENDING);
            queue.drain(..extra);
            self.dropped += extra as u64;
        }
    }
}

/// The state file, locked until this is dropped.
pub struct Store {
    file: PathBuf,
    _lock: Option<File>,
}

pub enum Loaded {
    First,
    Known(Box<State>),
    /// The file was damaged and, unless nothing may be written, moved aside.
    Damaged(String),
}

impl Store {
    /// `update`: whether this run writes. Without it nothing is created or locked.
    pub fn open(dir: &Path, host: &str, update: bool) -> Result<Store> {
        // Different hosts never share a file, whatever characters they have.
        let digest = Sha256::digest(host.as_bytes());
        let id: String = digest.iter().take(6).map(|b| format!("{b:02x}")).collect();
        let label: String = host
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
            .take(40)
            .collect();
        let file = dir.join(format!("alert-{label}-{id}.json"));
        if !update {
            return Ok(Store { file, _lock: None });
        }
        fs::create_dir_all(dir)?;
        let lock = File::create(file.with_extension("lock"))?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => {
                return Err(Error::failed(
                    "another `alert` run for this router is still active",
                ));
            }
            Err(TryLockError::Error(e)) => return Err(e.into()),
        }
        Ok(Store {
            file,
            _lock: Some(lock),
        })
    }
    pub fn load(&self, now: i64) -> Result<Loaded> {
        let text = match fs::read(&self.file) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Loaded::First),
            Err(e) => return Err(e.into()),
        };
        match serde_json::from_slice::<State>(&text) {
            Ok(s) if s.version == State::VERSION => return Ok(Loaded::Known(Box::new(s))),
            Ok(s) if s.version > State::VERSION => {
                return Err(Error::failed(format!(
                    "{} was written by a newer version of openwrtctl",
                    self.file.display()
                )));
            }
            _ => {}
        }
        if self._lock.is_none() {
            return Ok(Loaded::Damaged(format!(
                "{} is damaged",
                self.file.display()
            )));
        }
        let aside = self.file.with_extension(format!("damaged-{now}.json"));
        fs::rename(&self.file, &aside)?;
        Ok(Loaded::Damaged(format!(
            "the saved state was damaged and is now {}",
            aside.display()
        )))
    }
    /// Either the old or the new state is on disk, also after a crash.
    pub fn save(&self, state: &State) -> Result<()> {
        if self._lock.is_none() {
            return Ok(());
        }
        let text = serde_json::to_vec_pretty(state).map_err(|e| Error::failed(e.to_string()))?;
        let new = self.file.with_extension("new");
        let mut f = File::create(&new)?;
        f.write_all(&text)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&new, &self.file)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_run_at_a_time_per_router() {
        let dir = tempfile::tempdir().unwrap();
        let held = Store::open(dir.path(), "192.0.2.1", true).unwrap();
        assert!(Store::open(dir.path(), "192.0.2.1", true).is_err());
        assert!(Store::open(dir.path(), "192.0.2.1", false).is_ok());
        assert!(Store::open(dir.path(), "192.0.21", true).is_ok());
        drop(held);
        assert!(Store::open(dir.path(), "192.0.2.1", true).is_ok());
    }

    #[test]
    fn a_damaged_file_is_set_aside() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::open(dir.path(), "r", true).unwrap();
        assert!(matches!(s.load(5), Ok(Loaded::First)));
        for bad in ["", "{\"version\": 1", "{}", "[]"] {
            fs::write(&s.file, bad).unwrap();
            assert!(matches!(s.load(5), Ok(Loaded::Damaged(_))), "{bad}");
            assert!(matches!(s.load(5), Ok(Loaded::First)));
            let aside = s.file.with_extension("damaged-5.json");
            assert_eq!(fs::read_to_string(aside).unwrap(), bad);
        }
        let mut state = State {
            version: State::VERSION,
            ..Default::default()
        };
        s.save(&state).unwrap();
        assert!(matches!(s.load(5), Ok(Loaded::Known(k)) if *k == state));
        state.version += 1;
        s.save(&state).unwrap();
        assert!(s.load(5).is_err());
        assert!(s.file.exists());
    }
}
