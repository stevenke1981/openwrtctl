//! `config.toml`. Every key is optional and unknown keys are errors.
use crate::error::{Error, Result};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub router: Router,
    pub ssh: Ssh,
    pub http: Http,
    pub security: Security,
    pub alert: Alert,
    /// The file this was read from, or would be written to.
    #[serde(skip)]
    pub file: PathBuf,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    /// The system's `ssh` program with your own keys. Everything works.
    #[default]
    Ssh,
    /// The ubus HTTP API of LuCI. Limited to what the router's rpcd rules allow.
    Http,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Router {
    /// Label in alerts.
    pub name: String,
    /// Address or host name. An alias from your SSH configuration works with `ssh`.
    pub host: String,
    pub transport: Transport,
    pub connect_timeout_secs: u64,
}

impl Default for Router {
    fn default() -> Self {
        Router {
            name: "openwrt".into(),
            host: String::new(),
            transport: Transport::Ssh,
            connect_timeout_secs: 5,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Ssh {
    /// Empty: what your SSH configuration says, else `root`.
    pub user: String,
    /// 0: what your SSH configuration says, else 22.
    pub port: u16,
    /// Private key file. Empty: your SSH agent and default keys.
    pub key_file: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Http {
    /// Empty: `https://HOST/ubus`.
    pub url: String,
    pub username: String,
    pub source: Source,
    /// Program and arguments that print the password; no shell is involved.
    pub password_command: Vec<String>,
    /// Service name of the entry in the system's credential store.
    pub keyring_service: String,
    /// `true`: check the certificate against the system's CAs. `false`: pin the first one.
    pub verify: bool,
}

impl Default for Http {
    fn default() -> Self {
        Http {
            url: String::new(),
            username: "root".into(),
            source: Source::Auto,
            password_command: vec![],
            keyring_service: "openwrtctl".into(),
            verify: false,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    /// The first one that is set up: command, keyring, environment, prompt.
    #[default]
    Auto,
    Command,
    Keyring,
    Env,
    Prompt,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Security {
    /// CIDR networks sign-ins are expected from. Empty: every private address.
    pub allowed_networks: Vec<String>,
    /// Names of open ports, port forwards or audit items that are intended.
    pub accepted: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Alert {
    /// JSON file with `url` and `header`.
    pub webhook_file: String,
    /// Warn when less than this share of the flash overlay or the memory is free.
    pub min_free_percent: u8,
    pub max_celsius: u32,
    /// MAC addresses that are known; empty: new clients are not reported.
    pub known_clients: Vec<String>,
}

impl Default for Alert {
    fn default() -> Self {
        Alert {
            webhook_file: String::new(),
            min_free_percent: 10,
            max_celsius: 90,
            known_clients: vec![],
        }
    }
}

impl Security {
    /// Whether a sign-in from `ip` is expected: it is in `allowed_networks` or, when that is
    /// empty, in an address range that is not reachable from the internet.
    pub fn expects(&self, ip: IpAddr) -> Result<bool> {
        let ip = ip.to_canonical();
        if self.allowed_networks.is_empty() {
            return Ok(!is_public(ip));
        }
        for entry in &self.allowed_networks {
            if parse_network(entry)?.contains(&ip) {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

/// Whether hosts on the internet could reach this address. Private, carrier NAT, loopback and
/// link-local addresses are not public.
pub fn is_public(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(a) => {
            let carrier_nat = a.octets()[0] == 100 && a.octets()[1] & 0xc0 == 64;
            !(a.is_private()
                || a.is_loopback()
                || a.is_link_local()
                || a.is_unspecified()
                || carrier_nat)
        }
        IpAddr::V6(a) => {
            !(a.is_loopback()
                || a.is_unique_local()
                || a.is_unicast_link_local()
                || a.is_unspecified())
        }
    }
}

/// `192.0.2.0/24` or a single address.
pub fn parse_network(text: &str) -> Result<IpNet> {
    let t = text.trim();
    t.parse::<IpNet>()
        .or_else(|_| t.parse::<IpAddr>().map(IpNet::from))
        .map_err(|_| Error::Usage(format!("{text:?} is not a network such as 192.0.2.0/24")))
}

impl Config {
    pub fn parse(text: &str) -> Result<Self> {
        toml::from_str(text).map_err(|e| parse_error(text, &e))
    }
    /// Reads `path`, `$OPENWRTCTL_CONFIG` or the default file. Only the default one may be missing.
    pub fn load(path: Option<&Path>) -> Result<Self> {
        Self::read(path, false)
    }
    /// For commands that create the file: any of them may be missing.
    pub fn load_or_new(path: Option<&Path>) -> Result<Self> {
        Self::read(path, true)
    }
    fn read(path: Option<&Path>, may_be_missing: bool) -> Result<Self> {
        let explicit = path
            .map(Path::to_path_buf)
            .or_else(|| std::env::var_os("OPENWRTCTL_CONFIG").map(PathBuf::from));
        let file = match &explicit {
            Some(p) => p.clone(),
            None => default_file()?,
        };
        let config = match std::fs::read_to_string(&file) {
            Ok(text) => {
                Self::parse(&text).map_err(|e| Error::Usage(format!("{}: {e}", file.display())))?
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::NotFound
                    && (explicit.is_none() || may_be_missing) =>
            {
                Self::default()
            }
            Err(e) => return Err(Error::Usage(format!("cannot read {}: {e}", file.display()))),
        };
        Ok(Config { file, ..config })
    }
}

/// Where and what, but never the text there: the line can hold a secret (`password_command`).
/// toml's own message shows the line, and for a wrong type also the value.
pub fn parse_error(text: &str, e: &toml::de::Error) -> Error {
    let message = e.message();
    let what = if message.starts_with("unknown field") {
        "unknown key"
    } else if message.starts_with("invalid type") || message.starts_with("invalid value") {
        "value of the wrong kind"
    } else if message.starts_with("unknown variant") {
        "value that is not one of the allowed ones"
    } else if message.contains("duplicate") {
        "key given twice"
    } else {
        "invalid TOML"
    };
    let Some(span) = e.span().filter(|s| s.start <= text.len()) else {
        return Error::Usage(format!("invalid configuration: {what}"));
    };
    let start = text[..span.start].rfind('\n').map_or(0, |n| n + 1);
    let line_number = text[..span.start].matches('\n').count() + 1;
    let column = text[start..span.start].chars().count() + 1;
    let line = text[start..].lines().next().unwrap_or_default();
    let bare = |k: &str| {
        !k.is_empty()
            && k.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    };
    let key = match line.split_once('=') {
        Some((k, _)) if bare(k.trim()) => format!(" ({})", k.trim()),
        _ => String::new(),
    };
    Error::Usage(format!(
        "invalid configuration: {what}{key} at line {line_number}, column {column}"
    ))
}

/// `~/` at the start of a path is the home folder.
pub fn expand_home(path: &str) -> PathBuf {
    match (path.strip_prefix("~/"), directories::BaseDirs::new()) {
        (Some(rest), Some(dirs)) => dirs.home_dir().join(rest),
        _ => path.into(),
    }
}

/// Creates a folder that only this user can enter.
pub fn create_private_folder(dir: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(dir)
}

/// Replaces a file as a whole: a crash leaves the old or the new one. Only this user can read it.
pub fn write_private(path: &Path, text: &str) -> Result<()> {
    use std::io::Write;
    // Keep a symbolic link (dotfiles) and replace the file it points to.
    let path = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let failed = |e: std::io::Error| Error::failed(format!("cannot write {}: {e}", path.display()));
    if let Some(dir) = path.parent().filter(|d| *d != Path::new("")) {
        create_private_folder(dir).map_err(failed)?;
    }
    let mut random = [0u8; 8];
    getrandom::fill(&mut random).map_err(|e| Error::failed(format!("no random numbers: {e}")))?;
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let unique = u64::from_ne_bytes(random);
    let temporary = path.with_file_name(format!(".{name}.{unique:016x}"));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let written = options
        .open(&temporary)
        .and_then(|mut f| f.write_all(text.as_bytes()).and_then(|()| f.sync_all()))
        .and_then(|()| std::fs::rename(&temporary, &path));
    if written.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    written.map_err(failed)
}

fn dirs() -> Result<directories::ProjectDirs> {
    directories::ProjectDirs::from("", "", "openwrtctl")
        .ok_or_else(|| Error::failed("this account has no home folder"))
}

pub fn default_file() -> Result<PathBuf> {
    Ok(dirs()?.config_dir().join("config.toml"))
}

/// Folder for certificate pins and alert baselines. `$OPENWRTCTL_STATE_DIR` overrides it.
pub fn state_dir() -> Result<PathBuf> {
    match std::env::var_os("OPENWRTCTL_STATE_DIR") {
        Some(d) => Ok(d.into()),
        None => Ok(dirs()?.data_local_dir().to_path_buf()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_survive_a_round_trip() {
        let c = Config::default();
        assert_eq!(Config::parse(&toml::to_string(&c).unwrap()).unwrap(), c);
        assert_eq!(Config::parse("").unwrap(), c);
    }

    #[test]
    fn a_typo_is_an_error() {
        let e = Config::parse("[router]\nhots = 'x'").unwrap_err();
        assert_eq!(e.exit_code(), 2);
        assert!(e.to_string().contains("hots"), "{e}");
    }

    #[test]
    fn a_broken_line_is_located_but_not_shown() {
        for (text, key) in [
            ("[http]\nverify = 'hunter22'\n", "(verify) at line 2"),
            (
                "[http]\nusername = 'root'\npassword_command = ['x', 'hunter22'\n",
                "at line 3",
            ),
            ("[http]\nsource = 'hunter22'\n", "(source) at line 2"),
            ("[http]\nhunter22 = 1\n", "unknown key (hunter22)"),
            ("x = \"hunter22\n", "line 1"),
        ] {
            let e = Config::parse(text).unwrap_err().to_string();
            assert!(e.contains(key), "{e}");
            let shown = e.replace("(hunter22)", "");
            assert!(!shown.contains("hunter22") && !shown.contains('\n'), "{e}");
        }
    }

    #[test]
    fn expected_networks() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let mut s = Security::default();
        for a in ["10.1.2.3", "100.100.1.1", "::ffff:192.168.1.2", "fd00::1"] {
            assert!(s.expects(ip(a)).unwrap(), "{a}");
        }
        for a in ["100.128.0.1", "203.0.113.9", "::ffff:203.0.113.9"] {
            assert!(!s.expects(ip(a)).unwrap(), "{a}");
        }
        s.allowed_networks = vec!["192.0.2.0/24".into()];
        assert!(s.expects(ip("192.0.2.200")).unwrap());
        assert!(!s.expects(ip("10.1.2.3")).unwrap());
        s.allowed_networks = vec!["home".into()];
        assert!(s.expects(ip("10.1.2.3")).is_err());
    }
}
