//! What the transports that hand a `Script` to a POSIX shell share: `ssh`, and the router's own
//! `sh` for `local`. Only starting the shell and explaining why it never began differ.
use super::process::{End, Finished, MAX_STDOUT};
use super::remote::Script;
use super::{Call, Effect, Exec, ExecOutput, secrets};
use crate::error::{Error, Result};
use serde_json::{Value, json};
use std::time::Duration;

/// Reads `{object, method, params, timeout}` from stdin, so that the parameters never show up in a
/// process list. 101: the ubus module is missing and nothing was sent. 100: other failures.
pub const UCODE_CALL: &str = r#"let fs, ubus;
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

/// Starts a script on the router and waits for it.
pub trait Runner {
    /// `Err` when the script did not finish; `job` says what to tell then.
    fn run(&self, script: Script, timeout: Duration, job: &Job) -> Result<Ran>;
}

pub struct Job {
    pub label: String,
    pub effect: Effect,
}

impl Job {
    pub fn maybe_done(&self) -> &'static str {
        match self.effect {
            Effect::Read => "",
            Effect::Write => "; it may still be running or may have been carried out",
        }
    }
}

pub struct Ran {
    pub script: Script,
    pub output: ExecOutput,
}

/// The end of a script that has begun. `broke`: the error when the shell ended before the
/// program did.
pub fn finish(
    script: Script,
    done: Finished,
    stderr: Vec<u8>,
    exit: Option<i32>,
    timeout: Duration,
    job: &Job,
    broke: impl FnOnce() -> Error,
) -> Result<Ran> {
    if done.end == End::TooMuchOutput {
        return Err(Error::failed(format!(
            "{} printed more than {} MiB and was stopped{}",
            job.label,
            MAX_STDOUT >> 20,
            job.maybe_done()
        )));
    }
    match exit {
        Some(exit) => Ok(Ran {
            script,
            output: ExecOutput {
                exit,
                stdout: done.stdout,
                stderr,
            },
        }),
        None if done.end == End::TimedOut => Err(Error::failed(format!(
            "{} did not finish within {} seconds{}",
            job.label,
            timeout.as_secs(),
            job.maybe_done()
        ))),
        None => Err(broke()),
    }
}

pub fn exec_as<R: Runner + ?Sized>(
    runner: &R,
    exec: &Exec,
    label: String,
    grace: u64,
) -> Result<ExecOutput> {
    let job = Job {
        label,
        effect: exec.effect,
    };
    let timeout = Duration::from_secs(exec.timeout_secs.saturating_add(grace).max(1));
    let script = Script::one(&exec.argv, &exec.stdin)?;
    Ok(runner.run(script, timeout, &job)?.output)
}

pub fn exec<R: Runner + ?Sized>(runner: &R, exec: &Exec) -> Result<ExecOutput> {
    exec_as(runner, exec, exec.label(), 0)
}

pub fn call<R: Runner + ?Sized>(runner: &R, call: &Call) -> Result<Value> {
    if call.object.starts_with('-') || call.method.starts_with('-') {
        return Err(Error::Usage(format!(
            "{} is not a ubus method",
            call.label()
        )));
    }
    if secrets::is_sensitive(call) {
        call_hidden(runner, call)
    } else {
        call_plain(runner, call)
    }
}

/// Reads without secrets go to one shell.
pub fn calls<R: Runner + ?Sized>(runner: &R, calls: &[Call]) -> Vec<Result<Value>> {
    let simple = |c: &Call| c.effect == Effect::Read && !secrets::is_sensitive(c);
    let valid = |c: &Call| !c.object.starts_with('-') && !c.method.starts_with('-');
    if calls.len() < 2 || !calls.iter().all(|c| simple(c) && valid(c)) {
        return calls.iter().map(|c| call(runner, c)).collect();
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
        .and_then(|script| runner.run(script, Duration::from_secs(seconds), &job));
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

/// For parameters that must not be seen by other programs on the router.
fn call_hidden<R: Runner + ?Sized>(runner: &R, call: &Call) -> Result<Value> {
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
    let out = exec_as(runner, &exec, call.label(), 10)?;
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
    call_plain(runner, call)
}

fn call_plain<R: Runner + ?Sized>(runner: &R, call: &Call) -> Result<Value> {
    let exec = Exec {
        argv: ubus_argv(call),
        stdin: vec![],
        effect: call.effect,
        timeout_secs: call.timeout_secs,
    };
    let out = exec_as(runner, &exec, call.label(), 10)?;
    answer(call, out.exit, &out.stdout, &out.stderr)
}

pub fn ubus_argv(call: &Call) -> Vec<String> {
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
pub fn answer(call: &Call, exit: i32, stdout: &[u8], stderr: &[u8]) -> Result<Value> {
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

#[cfg(test)]
mod tests {
    use super::*;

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
