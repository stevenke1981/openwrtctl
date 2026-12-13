//! The router that openwrtctl runs on: the same scripts as over SSH, given to its own `sh`.
use super::process::{self, End, Markers};
use super::remote::Script;
use super::shell::{self, Job, Ran, Runner};
use super::{Call, Exec, ExecOutput, Router, SessionInfo};
use crate::error::{Error, Result};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

/// Every OpenWrt system has it.
pub const RELEASE_FILE: &str = "/etc/openwrt_release";
/// From starting `sh` until the command runs: reading it takes a moment on a busy router.
const START: Duration = Duration::from_secs(15);

pub struct LocalRouter {
    shell: PathBuf,
    /// The file that proves this is OpenWrt; `None` skips the check.
    release: Option<PathBuf>,
    session: Mutex<Option<SessionInfo>>,
    env: Vec<(String, String)>,
    prelude: String,
}

impl LocalRouter {
    /// Runs nothing yet. On a system that is not OpenWrt every use is an error.
    pub fn new() -> Self {
        LocalRouter {
            release: Some(RELEASE_FILE.into()),
            ..Self::with_shell("/bin/sh".into())
        }
    }
    /// Another shell, and no check that this is OpenWrt: for tests that play the router.
    pub fn with_shell(shell: PathBuf) -> Self {
        LocalRouter {
            shell,
            release: None,
            session: Mutex::default(),
            env: vec![],
            prelude: String::new(),
        }
    }
    /// For tests: a variable for every shell.
    pub fn env(mut self, name: &str, value: &str) -> Self {
        self.env.push((name.into(), value.into()));
        self
    }
    /// For tests: shell commands that run before each command.
    pub fn prelude(mut self, text: &str) -> Self {
        self.prelude = format!("{text}\n");
        self
    }

    fn check(&self) -> Result<()> {
        let Some(release) = &self.release else {
            return Ok(());
        };
        let elsewhere = "On another computer, reach the router with `openwrtctl setup HOST`";
        if cfg!(windows) {
            return Err(Error::Usage(format!(
                "transport \"local\" runs openwrtctl on the OpenWrt router itself, not on Windows. {elsewhere}"
            )));
        }
        if !release.is_file() {
            return Err(Error::Usage(format!(
                "transport \"local\" runs openwrtctl on the OpenWrt router itself, and this system is not OpenWrt: {} is missing. {elsewhere}",
                release.display()
            )));
        }
        Ok(())
    }
}

impl Default for LocalRouter {
    fn default() -> Self {
        Self::new()
    }
}

impl Runner for LocalRouter {
    fn run(&self, script: Script, timeout: Duration, job: &Job) -> Result<Ran> {
        self.check()?;
        let shell = self.shell.display().to_string();
        let mut command = process::quiet(&self.shell);
        command
            .args(["-c", &format!("{}{}", self.prelude, script.loader)])
            .envs(self.env.iter().map(|(k, v)| (k, v)))
            // The programs on the router never need it, and some of them show their environment.
            .env_remove(crate::credentials::VARIABLE);
        // As over SSH, Ctrl-C or the end of the terminal session stops openwrtctl but not what
        // it started on the router, such as handing a change to its watchdog.
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            command.process_group(0);
        }
        let markers = Markers {
            begin: script.begin(),
            end: script.end(),
            until_begin: START,
        };
        // Programs that are still running when the time is up go on, as they do over SSH.
        let done = process::run(&mut command, script.input.clone(), timeout, Some(&markers))
            .map_err(|e| Error::NotSent(format!("cannot start {shell}: {e}")))?;
        let report = script.report(&done.stderr);
        if !report.begun {
            // The loader runs nothing before the whole command has arrived.
            return Err(Error::NotSent(match (done.end, report.before.trim()) {
                (End::TimedOut, _) => format!(
                    "{shell} did not start {} within {} seconds; nothing was run",
                    job.label,
                    START.as_secs()
                ),
                (_, "") => format!("{shell} did not start {}; nothing was run", job.label),
                (_, said) => format!(
                    "{shell} did not start {}; nothing was run: {said}",
                    job.label
                ),
            }));
        }
        shell::finish(
            script,
            done,
            report.stderr,
            report.exit,
            timeout,
            job,
            || {
                Error::failed(format!(
                    "{shell} ended while {} was running{}",
                    job.label,
                    job.maybe_done()
                ))
            },
        )
    }
}

impl Router for LocalRouter {
    fn call(&self, call: &Call) -> Result<Value> {
        shell::call(self, call)
    }
    fn calls(&self, calls: &[Call]) -> Vec<Result<Value>> {
        shell::calls(self, calls)
    }
    fn exec(&self, exec: &Exec) -> Result<ExecOutput> {
        shell::exec(self, exec)
    }
    fn objects(&self, pattern: &str) -> Result<BTreeMap<String, Value>> {
        super::objects_over_exec(self, pattern)
    }
    /// The user this program runs as, on the router named by its host name. There is no client.
    fn session(&self) -> Result<SessionInfo> {
        let mut known = self.session.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(s) = known.as_ref() {
            return Ok(s.clone());
        }
        let out = self.exec(&Exec::read(["sh", "-c", "id -un; uname -n"]))?;
        let text = out.ok("id")?.text();
        let mut lines = text.lines().map(str::trim);
        let mut next = |fallback: &str| match lines.next() {
            Some(l) if !l.is_empty() => l.to_string(),
            _ => fallback.to_string(),
        };
        let user = next("unknown");
        let host = next("localhost");
        let info = SessionInfo {
            transport: "local".into(),
            host,
            user,
            client_address: None,
        };
        *known = Some(info.clone());
        Ok(info)
    }
    /// Always works: there is no connection. It proves nothing about whether others can still
    /// reach the router, which is why changes ask a person instead (see `apply`).
    fn reconnect(&self) -> Result<()> {
        *self.session.lock().unwrap_or_else(PoisonError::into_inner) = None;
        match self.exec(&Exec::read(["true"]).timeout(10))?.exit {
            0 => Ok(()),
            n => Err(Error::failed(format!("`true` ended with status {n}"))),
        }
    }
}

#[cfg(test)]
#[path = "local_tests.rs"]
mod tests;
