//! Where `ssh` connects to: our configuration combined with the user's `ssh_config`.
use super::process;
use crate::config::{Config, expand_home};
use crate::error::{Error, Result};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub struct Destination {
    pub program: PathBuf,
    pub host: String,
    pub user: String,
    pub port: u16,
    pub key: Option<PathBuf>,
    pub connect_timeout: Duration,
}

/// What `ssh -G` says.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Resolved {
    pub user: String,
    pub host_name: String,
    pub port: u16,
    /// The name of the host in the known hosts file, when it is not the address.
    pub alias: Option<String>,
    pub known_hosts: Vec<String>,
    /// The connection goes through another host or program.
    pub proxied: bool,
}

/// `$OPENWRTCTL_SSH` or the `ssh` in the search path.
pub fn ssh_program() -> PathBuf {
    std::env::var_os("OPENWRTCTL_SSH")
        .filter(|p| !p.is_empty())
        .map_or_else(|| "ssh".into(), PathBuf::from)
}

/// A host that could be read as an option or that hides something is never given to `ssh`.
pub fn check_host(host: &str) -> Result<()> {
    if host.is_empty() {
        return Err(Error::need(
            "no router is configured: run `openwrtctl setup HOST`",
            &["host"],
        ));
    }
    let odd = |c: char| c.is_whitespace() || c.is_control();
    if host.starts_with('-') || host.contains(odd) || host.contains('@') {
        return Err(Error::Usage(format!("{host:?} is not a host name")));
    }
    Ok(())
}

impl Destination {
    pub fn new(config: &Config, program: PathBuf) -> Self {
        Destination {
            program,
            host: config.router.host.clone(),
            user: config.ssh.user.clone(),
            port: config.ssh.port,
            key: (!config.ssh.key_file.is_empty()).then(|| expand_home(&config.ssh.key_file)),
            connect_timeout: Duration::from_secs(config.router.connect_timeout_secs.max(1)),
        }
    }

    pub fn check(&self) -> Result<()> {
        check_host(&self.host)?;
        let odd = |c: char| c.is_whitespace() || c.is_control();
        if self.user.starts_with('-') || self.user.contains(odd) {
            return Err(Error::Usage(format!("{:?} is not a user name", self.user)));
        }
        match &self.key {
            Some(k) if !k.is_file() => Err(Error::Usage(format!(
                "the private key {} (ssh.key_file) does not exist",
                k.display()
            ))),
            _ => Ok(()),
        }
    }

    pub fn cannot_start(&self, e: &std::io::Error) -> Error {
        Error::NotSent(format!(
            "cannot start {}: {e}. Install the OpenSSH client or set OPENWRTCTL_SSH",
            self.program.display()
        ))
    }

    /// Everything in front of `-- HOST COMMAND`. Options given here win over the user's files.
    pub fn connection_args(&self, user: &str) -> Vec<String> {
        let mut args: Vec<String> = [
            "-T",
            "-oBatchMode=yes",
            "-oStrictHostKeyChecking=yes",
            "-oServerAliveInterval=5",
            "-oServerAliveCountMax=3",
            "-oLogLevel=INFO",
            "-oClearAllForwardings=yes",
            "-oForwardAgent=no",
            "-oForwardX11=no",
            "-oPermitLocalCommand=no",
            "-oRemoteCommand=none",
        ]
        .map(String::from)
        .into();
        let timeout = self.connect_timeout.as_secs();
        args.push(format!("-oConnectTimeout={timeout}"));
        args.extend(["-l".into(), user.into()]);
        args.extend(self.port_args());
        if let Some(key) = &self.key {
            args.extend([
                "-oIdentitiesOnly=yes".into(),
                "-i".into(),
                key.display().to_string(),
            ]);
        }
        args
    }

    fn port_args(&self) -> Vec<String> {
        match self.port {
            0 => vec![],
            p => vec!["-p".into(), p.to_string()],
        }
    }

    /// Short and stable name for this destination.
    pub fn id(&self) -> String {
        let text = format!("{:?}", (&self.host, &self.user, self.port, &self.key));
        let hash = Sha256::digest(text.as_bytes());
        hash.iter().take(8).map(|b| format!("{b:02x}")).collect()
    }

    /// Asks `ssh` for the effective configuration without connecting.
    pub fn resolve(&self) -> Result<Resolved> {
        self.check()?;
        let mut r = parse(&self.effective(&[])?);
        if !self.user.is_empty() {
            r.user = self.user.clone();
        } else if parse(&self.effective(&["-F", "none"])?).user == r.user {
            // Not set anywhere: `ssh` falls back to the local user name, a router has `root`.
            r.user = "root".into();
        }
        Ok(r)
    }

    fn effective(&self, extra: &[&str]) -> Result<String> {
        let mut command = process::quiet(&self.program);
        command
            .args(extra)
            .args(["-G", "-T"])
            .args(match self.user.as_str() {
                "" => vec![],
                user => vec!["-l", user],
            })
            .args(self.port_args())
            .args(["--", &self.host]);
        let out = process::run(&mut command, vec![], Duration::from_secs(20), None)
            .map_err(|e| self.cannot_start(&e))?;
        if out.status != Some(0) {
            return Err(Error::failed(format!(
                "ssh cannot read its configuration: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    /// `ssh-keygen` or `ssh-keyscan` from the same installation.
    pub fn sibling(&self, name: &str) -> PathBuf {
        match self.program.parent() {
            Some(dir) if dir != Path::new("") => {
                dir.join(format!("{name}{}", std::env::consts::EXE_SUFFIX))
            }
            _ => name.into(),
        }
    }
}

impl Resolved {
    /// The name `ssh` looks up in the known hosts file.
    pub fn known_name(&self) -> String {
        match (&self.alias, self.port) {
            (Some(alias), _) => alias.clone(),
            (None, 0 | 22) => self.host_name.clone(),
            (None, port) => format!("[{}]:{port}", self.host_name),
        }
    }
}

fn parse(text: &str) -> Resolved {
    let mut r = Resolved::default();
    for line in text.lines() {
        let (key, value) = line.trim().split_once(' ').unwrap_or((line.trim(), ""));
        let value = value.trim();
        match key {
            "user" => r.user = value.into(),
            "hostname" => r.host_name = value.to_lowercase(),
            "port" => r.port = value.parse().unwrap_or(22),
            "hostkeyalias" if !value.is_empty() && value != "none" => r.alias = Some(value.into()),
            "userknownhostsfile" => r.known_hosts = paths(value),
            "proxyjump" | "proxycommand" => r.proxied |= !value.is_empty() && value != "none",
            _ => {}
        }
    }
    r
}

/// `ssh -G` separates paths with spaces but does not quote them, so a new one is only taken where
/// something like the start of a path follows.
fn paths(value: &str) -> Vec<String> {
    let starts = |s: &str| {
        let b = s.as_bytes();
        s.starts_with(['/', '~', '"', '%'])
            || (b.len() > 2 && b[0].is_ascii_alphabetic() && b[1] == b':')
            || s.starts_with("__PROGRAMDATA__")
            || s == "none"
    };
    let mut found: Vec<String> = vec![];
    for word in value.split(' ') {
        match found.last_mut() {
            Some(last) if !starts(word) => {
                last.push(' ');
                last.push_str(word);
            }
            _ => found.push(word.to_string()),
        }
    }
    found.retain(|p| !p.is_empty());
    for p in &mut found {
        *p = p.trim_matches('"').to_string();
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_that_are_options_are_refused() {
        for h in [
            "-oProxyCommand=calc",
            "a b",
            "a\nb",
            "a\tb",
            "root@192.0.2.1",
        ] {
            assert_eq!(check_host(h).unwrap_err().exit_code(), 2, "{h:?}");
        }
        assert_eq!(check_host("").unwrap_err().exit_code(), 3);
        for h in ["router", "192.0.2.1", "2001:db8::1", "fe80::1%eth0"] {
            check_host(h).unwrap();
        }
    }

    #[test]
    fn effective_configuration() {
        let r = parse(
            "user steven\nhostname Router.LAN\nport 2222\nproxyusefdpass no\n\
             userknownhostsfile C:\\Users\\A B/.ssh/known_hosts C:\\Users\\A B/.ssh/known_hosts2\n",
        );
        assert_eq!(r.known_name(), "[router.lan]:2222");
        assert_eq!(
            r.known_hosts,
            [
                "C:\\Users\\A B/.ssh/known_hosts",
                "C:\\Users\\A B/.ssh/known_hosts2"
            ]
        );
        assert!(!r.proxied);
        let r = parse("hostname 192.0.2.1\nport 2222\nhostkeyalias home\nproxyjump jump\n");
        assert_eq!(r.known_name(), "home");
        assert!(r.proxied);
    }
}
