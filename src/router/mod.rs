//! The router as the commands see it.

pub mod http;
pub mod ssh;

use crate::error::{Error, Result};
use serde::Serialize;
use serde_json::{Map, Value};

/// Whether something changes the router. Stated at every call site, so that a read-only
/// connection (`--dry-run`, MCP) can refuse writes no matter which command sends them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    Read,
    Write,
}

/// One ubus call.
#[derive(Debug, Clone, PartialEq)]
pub struct Call {
    pub object: String,
    pub method: String,
    pub params: Map<String, Value>,
    pub effect: Effect,
    pub timeout_secs: u64,
}

impl Call {
    pub fn read(object: impl Into<String>, method: impl Into<String>) -> Self {
        Self::new(object.into(), method.into(), Effect::Read)
    }
    pub fn write(object: impl Into<String>, method: impl Into<String>) -> Self {
        Self::new(object.into(), method.into(), Effect::Write)
    }
    fn new(object: String, method: String, effect: Effect) -> Self {
        Call {
            object,
            method,
            params: Map::new(),
            effect,
            timeout_secs: 30,
        }
    }
    pub fn arg(mut self, name: impl Into<String>, value: impl Into<Value>) -> Self {
        self.params.insert(name.into(), value.into());
        self
    }
    pub fn timeout(mut self, secs: u64) -> Self {
        self.timeout_secs = secs;
        self
    }
    /// `object method`, for messages.
    pub fn label(&self) -> String {
        format!("{} {}", self.object, self.method)
    }
}

/// One program run on the router. Arguments are passed as they are: the connection quotes them, so
/// a value can never turn into shell syntax. A pipeline is `["sh", "-c", FIXED_SCRIPT, "sh", args..]`.
#[derive(Debug, Clone, PartialEq)]
pub struct Exec {
    pub argv: Vec<String>,
    /// Fed to stdin. Secrets go here, never into `argv`.
    pub stdin: Vec<u8>,
    pub effect: Effect,
    pub timeout_secs: u64,
}

impl Exec {
    pub fn read<S: Into<String>>(argv: impl IntoIterator<Item = S>) -> Self {
        Self::new(argv, Effect::Read)
    }
    pub fn write<S: Into<String>>(argv: impl IntoIterator<Item = S>) -> Self {
        Self::new(argv, Effect::Write)
    }
    fn new<S: Into<String>>(argv: impl IntoIterator<Item = S>, effect: Effect) -> Self {
        Exec {
            argv: argv.into_iter().map(Into::into).collect(),
            stdin: Vec::new(),
            effect,
            timeout_secs: 30,
        }
    }
    pub fn stdin(mut self, bytes: impl Into<Vec<u8>>) -> Self {
        self.stdin = bytes.into();
        self
    }
    pub fn timeout(mut self, secs: u64) -> Self {
        self.timeout_secs = secs;
        self
    }
    pub fn label(&self) -> String {
        self.argv.first().cloned().unwrap_or_default()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExecOutput {
    pub exit: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl ExecOutput {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }
    /// The output of a program that has to succeed.
    pub fn ok(self, what: &str) -> Result<Self> {
        if self.exit == 0 {
            return Ok(self);
        }
        let err = String::from_utf8_lossy(&self.stderr);
        Err(Error::Failed(format!(
            "{what} failed with status {}: {}",
            self.exit,
            err.trim()
        )))
    }
}

/// How this connection is signed in. Never contains a secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SessionInfo {
    /// `ssh` or `http`.
    pub transport: String,
    pub host: String,
    pub user: String,
    /// This computer's address as the router sees it, when the router can be asked.
    pub client_address: Option<std::net::IpAddr>,
}

/// A signed-in connection to the router. Implementations connect on first use.
pub trait Router: Send + Sync {
    /// Sends one ubus call and returns its data (`null` when there is none).
    fn call(&self, call: &Call) -> Result<Value>;
    /// Runs a program. `Err` only when it could not be run; its exit status is in the output.
    fn exec(&self, exec: &Exec) -> Result<ExecOutput>;
    fn session(&self) -> Result<SessionInfo>;
    /// Drops the connection and proves that a completely new one works. Used to check that a
    /// network or firewall change did not lock us out.
    fn reconnect(&self) -> Result<()>;
}

/// Lets only reads through.
pub struct ReadOnly<R>(pub R);

impl<R: Router> Router for ReadOnly<R> {
    fn call(&self, call: &Call) -> Result<Value> {
        match call.effect {
            Effect::Read => self.0.call(call),
            Effect::Write => Err(Error::ReadOnly(call.label())),
        }
    }
    fn exec(&self, exec: &Exec) -> Result<ExecOutput> {
        match exec.effect {
            Effect::Read => self.0.exec(exec),
            Effect::Write => Err(Error::ReadOnly(exec.label())),
        }
    }
    fn session(&self) -> Result<SessionInfo> {
        self.0.session()
    }
    fn reconnect(&self) -> Result<()> {
        self.0.reconnect()
    }
}

impl<R: Router + ?Sized> Router for Box<R> {
    fn call(&self, call: &Call) -> Result<Value> {
        (**self).call(call)
    }
    fn exec(&self, exec: &Exec) -> Result<ExecOutput> {
        (**self).exec(exec)
    }
    fn session(&self) -> Result<SessionInfo> {
        (**self).session()
    }
    fn reconnect(&self) -> Result<()> {
        (**self).reconnect()
    }
}
