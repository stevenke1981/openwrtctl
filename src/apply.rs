//! Changing UCI settings without locking the owner out. `docs/safety.md` explains how.
pub mod plan;
mod session;
#[cfg(test)]
mod shell_tests;

use crate::error::Result;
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

impl UciValue {
    /// The values that are stored: UCI drops empty ones.
    pub fn values(&self) -> Vec<String> {
        let all = match self {
            UciValue::One(v) => std::slice::from_ref(v),
            UciValue::List(v) => v,
        };
        all.iter().filter(|v| !v.is_empty()).cloned().collect()
    }
}

impl UciOp {
    pub fn config(&self) -> &str {
        match self {
            UciOp::Set { config, .. }
            | UciOp::Delete { config, .. }
            | UciOp::Add { config, .. } => config,
        }
    }
    pub fn set(config: &str, section: &str, option: &str, value: impl Into<UciValue>) -> Self {
        UciOp::Set {
            config: config.into(),
            section: section.into(),
            option: option.into(),
            value: value.into(),
        }
    }
    pub fn unset(config: &str, section: &str, option: &str) -> Self {
        UciOp::Delete {
            config: config.into(),
            section: section.into(),
            option: Some(option.into()),
        }
    }
    pub fn remove(config: &str, section: &str) -> Self {
        UciOp::Delete {
            config: config.into(),
            section: section.into(),
            option: None,
        }
    }
    pub fn add(
        config: &str,
        kind: &str,
        name: Option<&str>,
        options: Vec<(&str, UciValue)>,
    ) -> Self {
        UciOp::Add {
            config: config.into(),
            kind: kind.into(),
            name: name.map(Into::into),
            options: options.into_iter().map(|(k, v)| (k.into(), v)).collect(),
        }
    }
}

impl From<Vec<String>> for UciValue {
    fn from(v: Vec<String>) -> Self {
        UciValue::List(v)
    }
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
    fn apply(&self, router: &dyn Router, change: &ChangeSet) -> Result<()> {
        session::run(router, change, &session::SystemClock::new())
    }
}
