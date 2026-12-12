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
        toml::from_str(text).map_err(|e| Error::Usage(format!("invalid configuration: {e}")))
    }
    /// Reads `path`, `$OPENWRTCTL_CONFIG` or the default file. Only the default one may be missing.
    pub fn load(path: Option<&Path>) -> Result<Self> {
        let explicit = path
            .map(Path::to_path_buf)
            .or_else(|| std::env::var_os("OPENWRTCTL_CONFIG").map(PathBuf::from));
        let file = match &explicit {
            Some(p) => p.clone(),
            None => default_file()?,
        };
        match std::fs::read_to_string(&file) {
            Ok(text) => Self::parse(&text),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && explicit.is_none() => {
                Ok(Self::default())
            }
            Err(e) => Err(Error::Usage(format!("cannot read {}: {e}", file.display()))),
        }
    }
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
