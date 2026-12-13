//! Changing single keys of `config.toml` without losing comments.
use crate::config::Config;
use crate::error::{Error, Result};
use toml::{Table, Value};

/// What `config init` writes. Every key has its default value.
pub const TEMPLATE: &str = r#"# openwrtctl configuration. Every key is optional.

[router]
# Label in alerts.
name = "openwrt"
# Address or host name. With ssh also an alias from your SSH configuration.
host = ""
# "ssh": your own ssh program and keys. "http": the ubus API that LuCI uses.
transport = "ssh"
connect_timeout_secs = 5

[ssh]
# Empty: what your SSH configuration says, else root.
user = ""
# 0: what your SSH configuration says, else 22.
port = 0
# Private key. Empty: your SSH agent and default keys.
key_file = ""

[http]
# Empty: https://HOST/ubus
url = ""
username = "root"
# Where the password comes from: auto, command, keyring, env or prompt.
source = "auto"
# Program and arguments that print the password, e.g. ["pass", "show", "router"].
password_command = []
# Service name in the system's credential store.
keyring_service = "openwrtctl"
# true: the certificate must be valid for the system's CAs. false: the first one is remembered.
verify = false

[security]
# Networks sign-ins are expected from, e.g. ["192.0.2.0/24"]. Empty: every private address.
allowed_networks = []
# Open ports, port forwards or audit items that are intended.
accepted = []

[alert]
# JSON file with url and header.
webhook_file = ""
min_free_percent = 10
max_celsius = 90
# Known MAC addresses. Empty: new clients are not reported.
known_clients = []
"#;

fn table(config: &Config) -> Result<Table> {
    Table::try_from(config).map_err(|e| Error::failed(format!("cannot write the settings: {e}")))
}

/// `text` with everything that differs between `old` and `new`, and `always` (section, key).
/// The second value tells that comments could not be kept.
pub fn update(
    text: &str,
    old: &Config,
    new: &Config,
    always: &[(&str, &str)],
) -> Result<(String, bool)> {
    let parse = |t: &str| {
        t.parse::<Table>()
            .map_err(|e| Error::Usage(format!("invalid configuration: {e}")))
    };
    let mut expected = parse(text)?;
    let before = table(old)?;
    let mut edited = text.to_string();
    for (section, keys) in table(new)? {
        let Value::Table(keys) = keys else { continue };
        for (key, value) in keys {
            let same = before.get(&section).and_then(|s| s.get(&key)) == Some(&value);
            if same && !always.contains(&(section.as_str(), key.as_str())) {
                continue;
            }
            edited = set_line(&edited, &section, &key, &value);
            let entry = expected
                .entry(section.clone())
                .or_insert_with(|| Value::Table(Table::new()));
            if let Value::Table(t) = entry {
                t.insert(key, value);
            }
        }
    }
    // The edit by lines does not understand every way to write TOML, so it has to prove itself.
    if parse(&edited).is_ok_and(|t| t == expected) {
        return Ok((edited, false));
    }
    let whole = toml::to_string_pretty(&expected)
        .map_err(|e| Error::failed(format!("cannot write the settings: {e}")))?;
    Ok((whole, text.contains('#')))
}

fn set_line(text: &str, section: &str, key: &str, value: &Value) -> String {
    let line = format!("{key} = {value}");
    let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
    let header = |l: &str| l.split('#').next().unwrap_or_default().trim() == format!("[{section}]");
    let Some(start) = lines.iter().position(|l| header(l)) else {
        if lines.last().is_some_and(|l| !l.trim().is_empty()) {
            lines.push(String::new());
        }
        lines.extend([format!("[{section}]"), line]);
        return lines.join("\n") + "\n";
    };
    let end = lines[start + 1..]
        .iter()
        .position(|l| l.trim_start().starts_with('['))
        .map_or(lines.len(), |n| start + 1 + n);
    let found = lines[start + 1..end]
        .iter()
        .position(|l| l.split_once('=').is_some_and(|(k, _)| k.trim() == key));
    match found {
        Some(n) => lines[start + 1 + n] = line,
        None => lines.insert(start + 1, line),
    }
    lines.join("\n") + "\n"
}

#[cfg(test)]
mod tests {
    use super::*;

    fn changed(text: &str) -> (String, bool) {
        let old = Config::parse(text).unwrap();
        let mut new = old.clone();
        new.router.host = "192.0.2.1".into();
        new.ssh.port = 2222;
        let (out, lost) = update(text, &old, &new, &[("router", "transport")]).unwrap();
        assert_eq!(Config::parse(&out).unwrap(), new, "{out}");
        (out, lost)
    }

    #[test]
    fn the_template_is_the_default() {
        assert_eq!(Config::parse(TEMPLATE).unwrap(), Config::default());
        let keys = |t: &Table| -> Vec<String> {
            t.iter()
                .flat_map(|(s, v)| {
                    v.as_table()
                        .unwrap()
                        .keys()
                        .map(move |k| format!("{s}.{k}"))
                })
                .collect()
        };
        let template: Table = TEMPLATE.parse().unwrap();
        assert_eq!(keys(&template), keys(&table(&Config::default()).unwrap()));
    }

    #[test]
    fn other_keys_and_comments_stay() {
        let text = "# mine\n[alert]\nmax_celsius = 70 # hot\n[ssh] # s\nport=22\n";
        let (out, lost) = changed(text);
        assert!(!lost);
        assert!(
            out.starts_with("# mine\n[alert]\nmax_celsius = 70 # hot\n"),
            "{out}"
        );
        assert!(out.contains("transport = \"ssh\""), "{out}");
        let (out, _) = changed(TEMPLATE);
        assert_eq!(out.lines().count(), TEMPLATE.lines().count());
        assert!(!changed("").1);
    }

    #[test]
    fn unusual_toml_is_rewritten_as_a_whole() {
        let (out, lost) = changed("# c\nalert.max_celsius = 70\nssh = { port = 1, user = 'x' }\n");
        assert!(lost);
        assert!(out.contains("max_celsius = 70"), "{out}");
    }
}
