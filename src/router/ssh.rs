//! The router over the system's `ssh` program.
use super::process::{self, End, Markers};
use super::remote::Script;
use super::shell::{self, Job, Ran, Runner};
use super::ssh_target::{Destination, Resolved, ssh_program};
use super::{Call, Exec, ExecOutput, Router, SessionInfo, ssh_error};
use crate::config::Config;
use crate::error::{Error, Result};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

/// Signing in and the key exchange, which is slow on small routers, on top of `ConnectTimeout`.
const SIGN_IN: Duration = Duration::from_secs(25);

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

impl Runner for SshRouter {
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
        let host = &d.host;
        shell::finish(
            script,
            done,
            report.stderr,
            report.exit,
            timeout,
            job,
            || {
                Error::Unreachable(format!(
                    "the connection to {host} broke while {} was running{}",
                    job.label,
                    job.maybe_done()
                ))
            },
        )
    }
}

impl Router for SshRouter {
    fn call(&self, call: &Call) -> Result<Value> {
        shell::call(self, call)
    }

    /// Reads without secrets go over one connection.
    fn calls(&self, calls: &[Call]) -> Vec<Result<Value>> {
        shell::calls(self, calls)
    }

    fn exec(&self, exec: &Exec) -> Result<ExecOutput> {
        shell::exec(self, exec)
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
}
