//! The router as the commands see it.

pub mod http;
pub mod local;
pub mod process;
pub mod remote;
pub mod secrets;
mod shell;
pub mod ssh;
mod ssh_error;
pub mod ssh_target;
pub mod tls;

use crate::error::{Error, Result};
use serde::Serialize;
use serde_json::{Map, Value};
use std::collections::BTreeMap;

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
    /// `ssh`, `http` or `local`.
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
    /// Several calls in order, each with its own result. Over SSH a group of reads needs only one
    /// connection, so prefer this for anything that reads more than two things.
    fn calls(&self, calls: &[Call]) -> Vec<Result<Value>> {
        calls.iter().map(|c| self.call(c)).collect()
    }
    /// Runs a program. `Err` only when it could not be run; its exit status is in the output.
    fn exec(&self, exec: &Exec) -> Result<ExecOutput>;
    /// The ubus objects that match `pattern` (a name, or a prefix and `*`) with their methods:
    /// `{"METHOD": {"ARGUMENT": "string"}}`. Empty when there is none.
    fn objects(&self, pattern: &str) -> Result<BTreeMap<String, Value>> {
        objects_over_exec(self, pattern)
    }
    fn session(&self) -> Result<SessionInfo>;
    /// Drops the connection and proves that a completely new one works. Used to check that a
    /// network or firewall change did not lock us out. With `local` there is no connection, so
    /// this proves nothing about reaching the router.
    fn reconnect(&self) -> Result<()>;
}

fn objects_over_exec<R: Router + ?Sized>(
    router: &R,
    pattern: &str,
) -> Result<BTreeMap<String, Value>> {
    if pattern.starts_with('-') {
        return Err(Error::Usage(format!("{pattern:?} is not a ubus object")));
    }
    let mut argv = vec!["ubus", "-v", "list"];
    if pattern != "*" {
        argv.push(pattern);
    }
    let out = router.exec(&Exec::read(argv))?;
    // ubus status 4: no such object. Other programs' 4 cannot get here.
    if out.exit == 4 {
        return Ok(BTreeMap::new());
    }
    let text = out.ok("ubus list")?.text();
    let mut objects = BTreeMap::new();
    let mut current = None::<String>;
    for line in text.lines() {
        if let Some((name, _)) = line.strip_prefix('\'').and_then(|l| l.split_once('\'')) {
            objects.insert(name.to_string(), Value::Object(Map::new()));
            current = Some(name.to_string());
        } else if let Some(Value::Object(methods)) =
            current.as_ref().and_then(|name| objects.get_mut(name))
            && let Ok(Value::Object(found)) =
                serde_json::from_str::<Value>(&format!("{{{}}}", line.trim()))
        {
            methods.extend(
                found
                    .into_iter()
                    .map(|(name, args)| (name, type_names(args))),
            );
        }
    }
    Ok(objects)
}

/// `ubus list` and the HTTP API name the types differently.
fn type_names(mut args: Value) -> Value {
    for (_, kind) in args.as_object_mut().into_iter().flatten() {
        let name = match kind.as_str().unwrap_or_default() {
            "Integer" => "number".to_string(),
            "Table" => "object".to_string(),
            other => other.trim_matches(['(', ')']).to_lowercase(),
        };
        *kind = Value::from(name);
    }
    args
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
    fn calls(&self, calls: &[Call]) -> Vec<Result<Value>> {
        if calls.iter().all(|c| c.effect == Effect::Read) {
            return self.0.calls(calls);
        }
        calls.iter().map(|c| self.call(c)).collect()
    }
    fn objects(&self, pattern: &str) -> Result<BTreeMap<String, Value>> {
        self.0.objects(pattern)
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
    fn calls(&self, calls: &[Call]) -> Vec<Result<Value>> {
        (**self).calls(calls)
    }
    fn objects(&self, pattern: &str) -> Result<BTreeMap<String, Value>> {
        (**self).objects(pattern)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::FakeRouter;
    use serde_json::json;

    #[test]
    fn objects_come_from_the_list_program() {
        let list = "'system' @1b2c\n\t\"board\":{}\n\t\"watchdog\":{\"frequency\":\"Integer\",\"stop\":\"Boolean\",\"x\":\"(unknown)\"}\n'empty' @2\n";
        let router = FakeRouter::new().prints(&["ubus", "-v", "list"], list);
        let found = router.objects("*").unwrap();
        assert_eq!(
            json!(found),
            json!({
                "system": {
                    "board": {},
                    "watchdog": {"frequency": "number", "stop": "boolean", "x": "unknown"},
                },
                "empty": {},
            })
        );
        assert!(router.objects("-s").is_err());
    }

    #[test]
    fn a_read_only_group_refuses_just_the_writes() {
        let router = FakeRouter::new().on("a", "get", json!(1));
        let guarded = ReadOnly(router.clone());
        let out = guarded.calls(&[Call::read("a", "get"), Call::write("a", "set")]);
        assert_eq!(out[0].as_ref().unwrap(), &json!(1));
        assert!(matches!(out[1], Err(Error::ReadOnly(_))));
        assert_eq!(router.writes(), []);
    }
}
