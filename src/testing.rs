//! A router made of canned answers for command tests.
use crate::apply::{Applier, ChangeSet};
use crate::config::Config;
use crate::context::Ctx;
use crate::error::{Error, Result};
use crate::router::{Call, Effect, Exec, ExecOutput, Router, SessionInfo};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};

type CallHandler = Box<dyn FnMut(&Call) -> Option<Result<Value>> + Send>;
type ExecHandler = Box<dyn FnMut(&Exec) -> Option<Result<ExecOutput>> + Send>;

/// Answers come from the handlers, newest first. A call nobody answers gets ubus status 4, a
/// program nobody answers gets exit status 127. Clones share their state, so a test keeps one to
/// look at what was sent.
#[derive(Clone, Default)]
pub struct FakeRouter {
    inner: Arc<Mutex<Inner>>,
}

#[derive(Default)]
struct Inner {
    calls: Vec<CallHandler>,
    execs: Vec<ExecHandler>,
    sent: Vec<Sent>,
    applied: Vec<ChangeSet>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Sent {
    Call(Call),
    Exec(Exec),
}

impl FakeRouter {
    pub fn new() -> Self {
        Self::default()
    }
    /// Always answers `object method` with `data`.
    pub fn on(self, object: &'static str, method: &'static str, data: Value) -> Self {
        self.handle(move |c| (c.object == object && c.method == method).then(|| Ok(data.clone())))
    }
    /// Always answers `object method` with a ubus status.
    pub fn fails(self, object: &'static str, method: &'static str, code: i64) -> Self {
        self.handle(move |c| {
            (c.object == object && c.method == method).then(|| Err(ubus_error(c, code)))
        })
    }
    /// `uci get config=NAME`. Sections are `(name, type, {options})`, in file order.
    pub fn uci(self, config: &'static str, sections: &[(&str, &str, Value)]) -> Self {
        let mut values = serde_json::Map::new();
        for (index, (name, kind, options)) in sections.iter().enumerate() {
            let mut s = options.clone();
            s[".name"] = json!(name);
            s[".type"] = json!(kind);
            s[".index"] = json!(index);
            s[".anonymous"] = json!(name.starts_with("cfg"));
            values.insert(name.to_string(), s);
        }
        let answer = json!({ "values": values });
        self.handle(move |c| {
            (c.object == "uci" && c.method == "get" && c.params["config"] == config)
                .then(|| Ok(answer.clone()))
        })
    }
    /// For answers that depend on the parameters or on earlier calls.
    pub fn handle(self, f: impl FnMut(&Call) -> Option<Result<Value>> + Send + 'static) -> Self {
        self.inner.lock().unwrap().calls.push(Box::new(f));
        self
    }
    /// Answers a program whose arguments start with `argv` with this output and status 0.
    pub fn prints(self, argv: &'static [&'static str], stdout: &'static str) -> Self {
        self.handle_exec(move |e| {
            let same = e.argv.len() >= argv.len() && e.argv.iter().zip(argv).all(|(a, b)| a == b);
            same.then(|| {
                Ok(ExecOutput {
                    stdout: stdout.into(),
                    ..Default::default()
                })
            })
        })
    }
    pub fn handle_exec(
        self,
        f: impl FnMut(&Exec) -> Option<Result<ExecOutput>> + Send + 'static,
    ) -> Self {
        self.inner.lock().unwrap().execs.push(Box::new(f));
        self
    }
    /// Everything sent so far, in order.
    pub fn sent(&self) -> Vec<Sent> {
        self.inner.lock().unwrap().sent.clone()
    }
    /// What was sent that changes the router. Change sets given to the applier are in `applied`.
    pub fn writes(&self) -> Vec<Sent> {
        let mut sent = self.sent();
        sent.retain(|s| match s {
            Sent::Call(c) => c.effect == Effect::Write,
            Sent::Exec(e) => e.effect == Effect::Write,
        });
        sent
    }
    pub fn applied(&self) -> Vec<ChangeSet> {
        self.inner.lock().unwrap().applied.clone()
    }
    /// A context that uses this router, asks nothing and confirms nothing.
    pub fn ctx(&self) -> Ctx {
        Ctx {
            config: Config::default(),
            yes: false,
            no_input: true,
            router: Box::new(self.clone()),
            applier: Box::new(self.clone()),
        }
    }
}

pub fn ubus_error(call: &Call, code: i64) -> Error {
    Error::Ubus {
        object: call.object.clone(),
        method: call.method.clone(),
        code,
    }
}

impl Router for FakeRouter {
    fn call(&self, call: &Call) -> Result<Value> {
        let mut inner = self.inner.lock().unwrap();
        inner.sent.push(Sent::Call(call.clone()));
        let mut handlers = inner.calls.iter_mut().rev();
        handlers
            .find_map(|h| h(call))
            .unwrap_or_else(|| Err(ubus_error(call, 4)))
    }
    fn exec(&self, exec: &Exec) -> Result<ExecOutput> {
        let mut inner = self.inner.lock().unwrap();
        inner.sent.push(Sent::Exec(exec.clone()));
        let mut handlers = inner.execs.iter_mut().rev();
        handlers.find_map(|h| h(exec)).unwrap_or_else(|| {
            Ok(ExecOutput {
                exit: 127,
                stderr: b"not found".to_vec(),
                ..Default::default()
            })
        })
    }
    fn session(&self) -> Result<SessionInfo> {
        Ok(SessionInfo {
            transport: "ssh".into(),
            host: "192.0.2.1".into(),
            user: "root".into(),
            client_address: Some([192, 0, 2, 100].into()),
        })
    }
    fn reconnect(&self) -> Result<()> {
        Ok(())
    }
}

/// Records the change sets instead of applying them.
impl Applier for FakeRouter {
    fn apply(&self, _: &dyn Router, change: &ChangeSet) -> Result<()> {
        self.inner.lock().unwrap().applied.push(change.clone());
        Ok(())
    }
}
