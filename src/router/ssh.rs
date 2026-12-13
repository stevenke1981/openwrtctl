//! The router over the system's `ssh` program.
use super::process::{self, End, Markers};
use super::remote::Script;
use super::ssh_target::{Destination, Resolved, ssh_program};
use super::{Call, Effect, Exec, ExecOutput, Router, SessionInfo, secrets, ssh_error};
use crate::config::Config;
use crate::error::{Error, Result};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

/// Signing in and the key exchange, which is slow on small routers, on top of `ConnectTimeout`.
const SIGN_IN: Duration = Duration::from_secs(25);

/// Reads `{object, method, params, timeout}` from stdin, so that the parameters never show up in a
/// process list. 101: the ubus module is missing and nothing was sent. 100: other failures.
const UCODE_CALL: &str = r#"let fs, ubus;
try { fs = require("fs"); ubus = require("ubus"); } catch (e) { exit(101); }
let q = json(fs.stdin.read("all"));
let c = ubus.connect(null, q.timeout);
if (!c) { warn("cannot connect to ubus\n"); exit(100); }
let r = c.call(q.object, q.method, q.params);
let e = ubus.error(true);
if (type(e) == "int") exit(e);
if (e) { warn(e, "\n"); exit(100); }
if (r != null) printf("%J\n", r);
"#;

pub struct SshRouter {
    destination: Destination,
    /// Whether connections may be shared. Switched off for good by `reconnect`.
    share: AtomicBool,
    sockets: Option<PathBuf>,
    resolved: Mutex<Option<Resolved>>,
    session: Mutex<Option<SessionInfo>>,
}

impl SshRouter {
    /// Does not connect yet. `ssh` never asks for anything, whether or not there is a terminal.
    pub fn new(config: &Config, _no_input: bool) -> Result<Self> {
        Ok(Self::with_program(config, ssh_program()))
    }
    pub fn with_program(config: &Config, program: PathBuf) -> Self {
        SshRouter {
            destination: Destination::new(config, program),
            share: AtomicBool::new(true),
            sockets: socket_folder(),
            resolved: Mutex::default(),
            session: Mutex::default(),
        }
    }

    fn user(&self) -> Result<String> {
        if !self.destination.user.is_empty() {
            return Ok(self.destination.user.clone());
        }
        let mut known = self.resolved.lock().unwrap_or_else(PoisonError::into_inner);
        if known.is_none() {
            *known = Some(self.destination.resolve()?);
        }
        Ok(known.as_ref().map(|r| r.user.clone()).unwrap_or_default())
    }

    fn sharing(&self) -> Vec<String> {
        let shared = self.share.load(Ordering::Relaxed);
        match self.sockets.as_ref().filter(|_| shared) {
            Some(dir) => {
                let path = dir.join(self.destination.id()).display().to_string();
                vec![
                    "-oControlMaster=auto".into(),
                    "-oControlPersist=60".into(),
                    format!("-oControlPath={}", path.replace('%', "%%")),
                ]
            }
            None => vec!["-oControlMaster=no".into(), "-oControlPath=none".into()],
        }
    }

    fn run(&self, script: Script, timeout: Duration, job: &Job) -> Result<Ran> {
        let d = &self.destination;
        d.check()?;
        let mut command = process::quiet(&d.program);
        command
            .args(d.connection_args(&self.user()?))
            .args(self.sharing())
            .args(["--", &d.host, &script.loader]);
        let markers = Markers {
            begin: script.begin(),
            end: script.end(),
            until_begin: d.connect_timeout + SIGN_IN,
        };
        let done = process::run(&mut command, script.input.clone(), timeout, Some(&markers))
            .map_err(|e| d.cannot_start(&e))?;
        let report = script.report(&done.stderr);
        if !report.begun {
            return Err(match done.end {
                End::TimedOut => Error::Unreachable(format!("{} did not answer in time", d.host)),
                _ => ssh_error::explain(&d.host, &report.before, done.status),
            });
        }
        if done.end == End::TooMuchOutput {
            return Err(Error::failed(format!(
                "{} printed more than {} MiB and was stopped{}",
                job.label,
                process::MAX_STDOUT >> 20,
                job.maybe_done()
            )));
        }
        match report.exit {
            Some(exit) => Ok(Ran {
                script,
                output: ExecOutput {
                    exit,
                    stdout: done.stdout,
                    stderr: report.stderr,
                },
            }),
            None if done.end == End::TimedOut => Err(Error::failed(format!(
                "{} did not finish within {} seconds{}",
                job.label,
                timeout.as_secs(),
                job.maybe_done()
            ))),
            None => Err(Error::Unreachable(format!(
                "the connection to {} broke while {} was running{}",
                d.host,
                job.label,
                job.maybe_done()
            ))),
        }
    }

    fn exec_as(&self, exec: &Exec, label: String, grace: u64) -> Result<ExecOutput> {
        let job = Job {
            label,
            effect: exec.effect,
        };
        let timeout = Duration::from_secs(exec.timeout_secs.saturating_add(grace).max(1));
        let script = Script::one(&exec.argv, &exec.stdin)?;
        Ok(self.run(script, timeout, &job)?.output)
    }

    /// For parameters that must not be seen by other programs on the router.
    fn call_hidden(&self, call: &Call) -> Result<Value> {
        let request = json!({
            "object": call.object,
            "method": call.method,
            "params": call.params,
            "timeout": call.timeout_secs.max(1),
        });
        let exec = Exec {
            argv: vec!["ucode".into(), "-e".into(), UCODE_CALL.into()],
            stdin: request.to_string().into_bytes(),
            effect: call.effect,
            timeout_secs: call.timeout_secs,
        };
        let out = self.exec_as(&exec, call.label(), 10)?;
        if !matches!(out.exit, 101 | 127) {
            return answer(call, out.exit, &out.stdout, &out.stderr);
        }
        if secrets::holds_secret(&call.params) {
            return Err(Error::failed(format!(
                "{} was not sent: without the packages ucode, ucode-mod-fs and ucode-mod-ubus on \
                 the router, its parameters would be visible to other programs there",
                call.label()
            )));
        }
        self.call_plain(call)
    }

    fn call_plain(&self, call: &Call) -> Result<Value> {
        let exec = Exec {
            argv: ubus_argv(call),
            stdin: vec![],
            effect: call.effect,
            timeout_secs: call.timeout_secs,
        };
        let out = self.exec_as(&exec, call.label(), 10)?;
        answer(call, out.exit, &out.stdout, &out.stderr)
    }

    /// Ends the connection that other calls share, if there is one. A host that `check` refuses
    /// never had a connection, and starting `ssh` with it is exactly what `check` prevents.
    fn close_shared(&self) {
        let args = self.sharing();
        if !self.share.swap(false, Ordering::Relaxed) || self.sockets.is_none() {
            return;
        }
        let d = &self.destination;
        if d.check().is_err() {
            return;
        }
        let mut command = process::quiet(&d.program);
        command.args(args).args(["-O", "exit", "--", &d.host]);
        let _ = process::run(&mut command, vec![], Duration::from_secs(5), None);
    }
}

struct Job {
    label: String,
    effect: Effect,
}

impl Job {
    fn maybe_done(&self) -> &'static str {
        match self.effect {
            Effect::Read => "",
            Effect::Write => "; it may still be running or may have been carried out",
        }
    }
}

struct Ran {
    script: Script,
    output: ExecOutput,
}

fn ubus_argv(call: &Call) -> Vec<String> {
    let timeout = call.timeout_secs.max(1).to_string();
    let mut argv: Vec<String> = ["ubus", "-t", &timeout, "-S", "call"]
        .map(String::from)
        .into();
    argv.extend([call.object.clone(), call.method.clone()]);
    if !call.params.is_empty() {
        argv.push(Value::from(call.params.clone()).to_string());
    }
    argv
}

/// The result of `ubus call`, whose exit status is the ubus status.
fn answer(call: &Call, exit: i32, stdout: &[u8], stderr: &[u8]) -> Result<Value> {
    match exit {
        0 => {}
        1..=99 => {
            return Err(Error::Ubus {
                object: call.object.clone(),
                method: call.method.clone(),
                code: exit.into(),
            });
        }
        127 => {
            return Err(Error::failed(
                "the router has no `ubus` program: is this OpenWrt?",
            ));
        }
        _ => {
            let text = String::from_utf8_lossy(stderr);
            return Err(Error::failed(match text.trim() {
                "" => format!("{} failed: ubus is not running", call.label()),
                t => format!("{} failed: {t}", call.label()),
            }));
        }
    }
    let text = String::from_utf8_lossy(stdout);
    let mut values: Vec<Value> = serde_json::Deserializer::from_str(&text)
        .into_iter()
        .collect::<Result<_, _>>()
        .map_err(|e| Error::failed(format!("{}: unreadable answer: {e}", call.label())))?;
    // Some methods (`session list`) reply several times.
    Ok(match values.len() {
        0 => Value::Null,
        1 => values.remove(0),
        _ => Value::Array(values),
    })
}

impl Router for SshRouter {
    fn call(&self, call: &Call) -> Result<Value> {
        if call.object.starts_with('-') || call.method.starts_with('-') {
            return Err(Error::Usage(format!(
                "{} is not a ubus method",
                call.label()
            )));
        }
        if secrets::is_sensitive(call) {
            self.call_hidden(call)
        } else {
            self.call_plain(call)
        }
    }

    /// Reads without secrets go over one connection.
    fn calls(&self, calls: &[Call]) -> Vec<Result<Value>> {
        let simple = |c: &Call| c.effect == Effect::Read && !secrets::is_sensitive(c);
        let valid = |c: &Call| !c.object.starts_with('-') && !c.method.starts_with('-');
        if calls.len() < 2 || !calls.iter().all(|c| simple(c) && valid(c)) {
            return calls.iter().map(|c| self.call(c)).collect();
        }
        let seconds = calls
            .iter()
            .fold(10u64, |s, c| s.saturating_add(c.timeout_secs.max(1)));
        let job = Job {
            label: "a group of ubus calls".into(),
            effect: Effect::Read,
        };
        let argvs: Vec<_> = calls.iter().map(ubus_argv).collect();
        let ran = Script::many(&argvs)
            .and_then(|script| self.run(script, Duration::from_secs(seconds), &job));
        match ran {
            Ok(ran) => {
                let parts = ran.script.split(&ran.output.stdout);
                calls
                    .iter()
                    .enumerate()
                    .map(|(i, call)| match parts.get(i) {
                        Some((stdout, exit)) => answer(call, *exit, stdout, b""),
                        None => Err(Error::failed(format!("{} gave no answer", call.label()))),
                    })
                    .collect()
            }
            Err(e) => calls.iter().map(|_| Err(e.clone())).collect(),
        }
    }

    fn exec(&self, exec: &Exec) -> Result<ExecOutput> {
        self.exec_as(exec, exec.label(), 0)
    }

    fn objects(&self, pattern: &str) -> Result<BTreeMap<String, Value>> {
        super::objects_over_exec(self, pattern)
    }

    fn session(&self) -> Result<SessionInfo> {
        let mut known = self.session.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(s) = known.as_ref() {
            return Ok(s.clone());
        }
        let script = r#"echo "$SSH_CONNECTION"; id -un"#;
        let out = self.exec(&Exec::read(["sh", "-c", script]))?.text();
        let mut lines = out.lines();
        let client_address = lines.next().and_then(client_address);
        let user = match lines.next().map(str::trim) {
            Some(u) if !u.is_empty() => u.to_string(),
            _ => self.user()?,
        };
        let info = SessionInfo {
            transport: "ssh".into(),
            host: self.destination.host.clone(),
            user,
            client_address,
        };
        *known = Some(info.clone());
        Ok(info)
    }

    fn reconnect(&self) -> Result<()> {
        self.close_shared();
        *self.session.lock().unwrap_or_else(PoisonError::into_inner) = None;
        match self.exec(&Exec::read(["true"]).timeout(10))?.exit {
            0 => Ok(()),
            n => Err(Error::failed(format!(
                "the new connection does not work: `true` ended with status {n}"
            ))),
        }
    }
}

/// `SSH_CONNECTION` is `CLIENT PORT SERVER PORT`. Link-local clients have a `%interface`.
fn client_address(line: &str) -> Option<std::net::IpAddr> {
    let address = line.split_whitespace().next()?;
    address.split('%').next()?.parse().ok()
}

/// Folder for the sockets of shared connections. `None` where OpenSSH cannot share (Windows) or
/// the path would be too long for a socket.
fn socket_folder() -> Option<PathBuf> {
    if !cfg!(unix) {
        return None;
    }
    let dir = match std::env::var_os("XDG_RUNTIME_DIR") {
        Some(d) if !d.is_empty() => PathBuf::from(d).join("openwrtctl"),
        _ => crate::config::state_dir().ok()?.join("ssh"),
    };
    // 104 bytes on macOS, with the file name and the suffix `ssh` adds while it connects.
    if dir.as_os_str().len() > 60 {
        return None;
    }
    crate::config::create_private_folder(&dir).ok()?;
    Some(dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_addresses() {
        let ip = |s| client_address(s).map(|a| a.to_string());
        assert_eq!(ip("192.0.2.9 50000 192.0.2.1 22").unwrap(), "192.0.2.9");
        assert_eq!(ip("fe80::2%br-lan 1 fe80::1 22").unwrap(), "fe80::2");
        assert_eq!(ip(""), None);
    }

    #[test]
    fn ubus_answers() {
        let call = Call::read("a", "b");
        let of = |exit, out: &str| answer(&call, exit, out.as_bytes(), b"");
        assert_eq!(of(0, "").unwrap(), Value::Null);
        assert_eq!(of(0, "{\"x\":1}\n").unwrap(), json!({"x": 1}));
        assert_eq!(of(0, "{}\n{}\n").unwrap(), json!([{}, {}]));
        assert!(of(4, "").unwrap_err().is_missing());
        assert_eq!(of(6, "").unwrap_err().exit_code(), 5);
        assert!(!of(127, "").unwrap_err().is_missing());
        assert!(!of(255, "").unwrap_err().is_missing());
        assert!(of(0, "oops").is_err());
    }
}
