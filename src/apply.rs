//! Changing UCI settings without locking the owner out. Owned by the configure work package.
use crate::error::{Error, Result};
use crate::router::Router;
use serde::Serialize;

/// One change. Order matters: later ones see the effect of earlier ones.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum UciOp {
    /// Sets an option of an existing section.
    Set {
        config: String,
        section: String,
        option: String,
        value: UciValue,
    },
    /// Removes an option, or the whole section when `option` is `None`.
    Delete {
        config: String,
        section: String,
        option: Option<String>,
    },
    /// Creates a section. With a `name` it is a named one; it must not exist yet.
    Add {
        config: String,
        kind: String,
        name: Option<String>,
        options: Vec<(String, UciValue)>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum UciValue {
    One(String),
    List(Vec<String>),
}

impl From<&str> for UciValue {
    fn from(s: &str) -> Self {
        UciValue::One(s.to_string())
    }
}

impl From<String> for UciValue {
    fn from(s: String) -> Self {
        UciValue::One(s)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChangeSet {
    /// One line for the user, e.g. `Block SSH from the internet`.
    pub title: String,
    pub ops: Vec<UciOp>,
    /// Seconds the router waits for the confirmation before it restores the old settings.
    pub rollback_secs: u64,
}

impl ChangeSet {
    pub fn new(title: impl Into<String>, ops: Vec<UciOp>) -> Self {
        ChangeSet {
            title: title.into(),
            ops,
            rollback_secs: 90,
        }
    }
}

/// Abstracted so that commands can be tested without a router.
pub trait Applier: Send + Sync {
    /// Applies all changes or none. The router itself restores the old settings unless a *new*
    /// connection confirms the new ones in time (`Error::RolledBack`). The caller has already asked
    /// the user.
    fn apply(&self, router: &dyn Router, change: &ChangeSet) -> Result<()>;
}

pub struct SafeApplier;

impl Applier for SafeApplier {
    fn apply(&self, _: &dyn Router, _: &ChangeSet) -> Result<()> {
        Err(Error::failed("not implemented yet"))
    }
}
