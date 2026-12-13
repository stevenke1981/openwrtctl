//! Everything the audit looks at, read once. A part that cannot be read keeps its reason.
use super::zones::Interface;
use crate::error::{Error, Result};
use crate::model::release::Board;
use crate::model::uci::{self, Section};
use crate::model::{list, number, text};
use crate::outcome::safe;
use crate::router::{Call, Exec, Router, SessionInfo};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, PartialEq)]
pub enum Part<T> {
    Known(T),
    /// The package or file does not exist on this router.
    Missing,
    Unreadable(String),
}

impl<T> Part<T> {
    pub fn known(&self) -> Option<&T> {
        match self {
            Part::Known(v) => Some(v),
            _ => None,
        }
    }
    /// Why there is no value.
    pub fn reason(&self) -> String {
        match self {
            Part::Known(_) => String::new(),
            Part::Missing => "not found on this router".into(),
            Part::Unreadable(r) => r.clone(),
        }
    }
}

/// Failures of one call become a reason; failures of the whole connection stay errors.
pub fn part<T>(result: Result<T>) -> Result<Part<T>> {
    match result {
        Ok(v) => Ok(Part::Known(v)),
        Err(e) if e.is_missing() => Ok(Part::Missing),
        Err(
            e @ (Error::SignIn(_)
            | Error::Unreachable(_)
            | Error::IdentityChanged { .. }
            | Error::NeedInput { .. }
            | Error::Usage(_)),
        ) => Err(e),
        Err(e) => Ok(Part::Unreadable(safe(&e.to_string()))),
    }
}

/// Like `part`, for what every router has: "not found" is no good news then.
pub fn required<T>(result: Result<T>) -> Result<Part<T>> {
    let label = result.as_ref().err().map(|e| safe(&e.to_string()));
    Ok(match part(result)? {
        Part::Missing => Part::Unreadable(label.unwrap_or_default()),
        other => other,
    })
}

pub const CONFIGS: &[&str] = &[
    "firewall", "network", "dropbear", "uhttpd", "wireless", "dhcp", "upnpd",
];

/// `uid:state:name:shell` per account. The password hashes stay on the router.
pub const ACCOUNTS: &str = r#"[ -r /etc/passwd ] && [ -r /etc/shadow ] || exit 3
awk -F: 'function state(p) { return p == "" ? "empty" : (p ~ /^[!*x]/ ? "locked" : "set") }
FILENAME == "/etc/shadow" { shadow[$1] = state($2); next }
{ p = state($2); if ($2 == "x") p = ($1 in shadow) ? shadow[$1] : "locked"
  print $3 ":" p ":" $1 ":" $7 }' /etc/shadow /etc/passwd"#;

/// The only file dropbear reads for root.
pub const ROOT_KEYS: &str = r#"[ -e /etc/dropbear/authorized_keys ] || exit 0
cat /etc/dropbear/authorized_keys"#;

/// Only firewall4 installs `/sbin/fw4`; it also links `/sbin/fw3` to it. The packages conflict.
pub const FIREWALL: &str = "[ -e /sbin/fw4 ] && echo fw4; [ -e /sbin/fw3 ] && echo fw3; exit 0";

/// `$1` starts the name of each file. It is random, so the content of a file cannot pose as it.
pub const STARTUP: &str = r#"for f in /etc/rc.local /etc/crontabs/*; do
[ -f "$f" ] || continue
printf '%s %s\n' "$1" "$f"
cat "$f" || exit 3
echo
done"#;

pub fn script(text: &str) -> Exec {
    Exec::read(["sh", "-c", text, "sh"])
}

fn marker() -> Result<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|e| Error::failed(format!("no random numbers: {e}")))?;
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    Ok(format!("--{hex}--"))
}

fn startup_files(router: &dyn Router) -> Result<Part<BTreeMap<String, Vec<String>>>> {
    let marker = match marker() {
        Ok(m) => m,
        Err(e) => return Ok(Part::Unreadable(safe(&e.to_string()))),
    };
    let exec = Exec::read(["sh", "-c", STARTUP, "sh", &marker]);
    Ok(output(router, &exec)?.parsed(|t| Ok(startup(t, &marker))))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub name: String,
    pub uid: String,
    pub password: String,
}

/// A listening socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Socket {
    pub udp: bool,
    pub address: String,
    pub port: u16,
    /// Empty when the router did not say.
    pub program: String,
}

impl Socket {
    pub fn loopback(&self) -> bool {
        self.address.starts_with("127.") || self.address == "::1"
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogLine {
    /// Counts up until the router restarts.
    pub id: u64,
    pub time_ms: u64,
    pub text: String,
}

pub struct Facts {
    pub board: Part<Board>,
    pub session: Part<SessionInfo>,
    pub interfaces: Part<Vec<Interface>>,
    configs: BTreeMap<&'static str, Part<Vec<Section>>>,
    /// Configurations with changes that are not saved yet: `uci get` already shows them, the
    /// router does not use them.
    pub staged: Part<BTreeSet<String>>,
    /// Firewall rules that services and interfaces install by themselves.
    pub service_rules: Part<Vec<Section>>,
    /// Command lines of the running services.
    pub commands: Part<BTreeMap<String, Vec<Vec<String>>>>,
    pub sockets: Part<Vec<Socket>>,
    /// `nft list ruleset`: other tables can forward ports too.
    pub ruleset: Part<String>,
    /// Whether the router has the old firewall, fw3 with iptables, instead of firewall4.
    pub fw3: Part<bool>,
    pub accounts: Part<Vec<Account>>,
    /// Type and comment of each key that may sign in as root.
    pub root_keys: Part<Vec<String>>,
    /// Non-empty lines per file.
    pub startup: Part<BTreeMap<String, Vec<String>>>,
    pub log: Part<Vec<LogLine>>,
}

impl Facts {
    /// Fails only when the connection as a whole does not work.
    pub fn load(router: &dyn Router) -> Result<Facts> {
        let dump = required(router.call(&Call::read("network.interface", "dump")))?;
        let names = required(router.call(&Call::read("uci", "configs")))?;
        let mut configs = BTreeMap::new();
        for name in CONFIGS {
            configs.insert(*name, config(router, name, &names)?);
        }
        let installed =
            required(router.call(&Call::read("service", "get_data").arg("type", "firewall")))?;
        let service_rules = match (&dump, installed) {
            (Part::Known(dump), Part::Known(services)) => {
                Part::Known(installed_rules(dump, &services))
            }
            (Part::Known(_), other) => Part::Unreadable(other.reason()),
            (other, _) => Part::Unreadable(other.reason()),
        };
        Ok(Facts {
            board: required(Board::load(router))?,
            session: part(router.session())?,
            interfaces: match dump {
                Part::Known(v) if v["interface"].is_array() => {
                    Part::Known(list(&v, "interface").iter().map(Interface::parse).collect())
                }
                Part::Known(_) => Part::Unreadable("the answer has no interfaces".into()),
                other => Part::Unreadable(other.reason()),
            },
            configs,
            staged: match required(router.call(&Call::read("uci", "changes")))? {
                Part::Known(v) => Part::Known(staged(&v)),
                other => Part::Unreadable(other.reason()),
            },
            service_rules,
            commands: match required(router.call(&Call::read("service", "list")))? {
                Part::Known(v) => Part::Known(commands(&v)),
                other => Part::Unreadable(other.reason()),
            },
            sockets: output(router, &Exec::read(["netstat", "-lntupW"]))?.parsed(sockets),
            ruleset: output(router, &Exec::read(["nft", "list", "ruleset"]))?,
            fw3: output(router, &script(FIREWALL))?.parsed(|t| {
                let has = |name: &str| t.lines().any(|l| l.trim() == name);
                Ok(has("fw3") && !has("fw4"))
            }),
            accounts: output(router, &script(ACCOUNTS))?.parsed(accounts),
            root_keys: output(router, &script(ROOT_KEYS))?.parsed(|t| Ok(keys(t))),
            startup: startup_files(router)?,
            log: read_log(router)?,
        })
    }
    pub fn config(&self, name: &str) -> &Part<Vec<Section>> {
        self.configs.get(name).unwrap_or(&Part::Missing)
    }
    /// The parts that could not be read, with the reason.
    pub fn unreadable(&self) -> Vec<(String, String)> {
        fn why<T>(p: &Part<T>) -> Option<String> {
            matches!(p, Part::Unreadable(_)).then(|| p.reason())
        }
        let parts = [
            ("release", why(&self.board)),
            ("connection", why(&self.session)),
            ("interfaces", why(&self.interfaces)),
            ("unsaved settings", why(&self.staged)),
            ("firewall rules of services", why(&self.service_rules)),
            ("running services", why(&self.commands)),
            ("listening programs", why(&self.sockets)),
            ("running firewall rules", why(&self.ruleset)),
            ("accounts", why(&self.accounts)),
            ("SSH keys", why(&self.root_keys)),
            ("startup commands", why(&self.startup)),
            ("log", why(&self.log)),
        ];
        let parts = parts.into_iter().map(|(n, w)| (n.to_string(), w));
        let configs = self
            .configs
            .iter()
            .map(|(n, c)| (format!("settings of {n}"), why(c)));
        parts
            .chain(configs)
            .filter_map(|(n, w)| Some((n, w?)))
            .collect()
    }
    /// The sections of one type; empty when there are none or they cannot be read.
    pub fn sections(&self, config: &str, kind: &str) -> Vec<&Section> {
        let all = self.config(config).known();
        all.into_iter()
            .flatten()
            .filter(|s| s.kind == kind)
            .collect()
    }
}

impl Part<String> {
    fn parsed<T>(self, parse: impl Fn(&str) -> Result<T, String>) -> Part<T> {
        match self {
            Part::Known(text) => match parse(&text) {
                Ok(v) => Part::Known(v),
                Err(reason) => Part::Unreadable(reason),
            },
            Part::Missing => Part::Missing,
            Part::Unreadable(r) => Part::Unreadable(r),
        }
    }
}

/// The output of a program that has to succeed. It is never `Missing`.
pub fn output(router: &dyn Router, exec: &Exec) -> Result<Part<String>> {
    let label = exec.label();
    required(
        router
            .exec(exec)
            .and_then(|o| o.ok(&label))
            .map(|o| o.text()),
    )
}

/// `uci get` says "not found" for a missing file and also when rpcd itself is missing, so the
/// list of files decides.
fn config(router: &dyn Router, name: &str, names: &Part<Value>) -> Result<Part<Vec<Section>>> {
    let names = match names {
        Part::Known(v) if v["configs"].is_array() => list(v, "configs"),
        Part::Known(_) => return Ok(Part::Unreadable("no list of configurations".into())),
        other => return Ok(Part::Unreadable(other.reason())),
    };
    if !names.iter().any(|n| n == name) {
        return Ok(Part::Missing);
    }
    let mut read = required(
        router
            .call(&Call::read("uci", "get").arg("config", name))
            .and_then(|v| match v["values"].is_object() {
                true => Ok(uci::parse(&v)),
                false => Err(Error::failed("the answer has no settings")),
            }),
    )?;
    if let (Part::Known(sections), "network") = (&mut read, name) {
        // This file also has private keys and provider passwords.
        for s in sections {
            s.options
                .retain(|k, _| matches!(k.as_str(), "proto" | "listen_port" | "disabled"));
        }
    }
    Ok(read)
}

fn staged(answer: &Value) -> BTreeSet<String> {
    let changes = answer["changes"].as_object().into_iter().flatten();
    changes
        .filter(|(_, v)| v.as_array().is_none_or(|a| !a.is_empty()))
        .map(|(k, _)| k.clone())
        .collect()
}

/// firewall4 also takes rules from `data.firewall` of interfaces and services.
fn installed_rules(dump: &Value, services: &Value) -> Vec<Section> {
    let mut found = vec![];
    let mut add = |owner: &str, rules: &Value, device: Option<String>| {
        for (n, rule) in rules.as_array().into_iter().flatten().enumerate() {
            let Some(fields) = rule.as_object() else {
                continue;
            };
            let mut s = fields.clone();
            let kind = text(rule, "type");
            match s.get("device") {
                Some(Value::String(d)) if d.is_empty() => {
                    s.remove("device");
                }
                None if device.is_some() && matches!(kind.as_str(), "rule" | "nat") => {
                    s.insert("device".into(), json!(device));
                }
                _ => {}
            }
            if kind != "zone" {
                s.insert("name".into(), json!(format!("{owner} {kind} {n}")));
            }
            s.remove("type");
            s.insert(".type".into(), json!(kind));
            found.extend(uci::parse(&json!({ "values": { "": s } })));
        }
    };
    for i in list(dump, "interface") {
        let device = [text(i, "l3_device"), text(i, "device")];
        let device = device.into_iter().find(|d| !d.is_empty());
        let owner = format!("ubus:{}[{}]", text(i, "interface"), text(i, "proto"));
        add(&owner, &i["data"]["firewall"], device);
    }
    for (name, service) in services.as_object().into_iter().flatten() {
        add(&format!("ubus:{name}"), &service["firewall"], None);
        for (instance, v) in service.as_object().into_iter().flatten() {
            add(&format!("ubus:{name}[{instance}]"), &v["firewall"], None);
        }
    }
    found
}

fn commands(answer: &Value) -> BTreeMap<String, Vec<Vec<String>>> {
    let words = |i: &Value| -> Vec<String> {
        let c = list(i, "command").iter();
        c.filter_map(|w| Some(w.as_str()?.to_string())).collect()
    };
    let services = answer.as_object().into_iter().flatten();
    services
        .map(|(name, s)| {
            let all = s["instances"].as_object().into_iter().flatten();
            let running = all
                .filter(|(_, i)| i["running"] == true)
                .map(|(_, i)| words(i));
            (name.clone(), running.collect())
        })
        .collect()
}

fn sockets(netstat: &str) -> Result<Vec<Socket>, String> {
    let mut found = vec![];
    for line in netstat.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        let udp = match f.first() {
            Some(p) if p.starts_with("tcp") => false,
            Some(p) if p.starts_with("udp") => true,
            _ => continue,
        };
        // A line that is not understood could be the one that matters.
        let (address, port) = f
            .get(3)
            .and_then(|a| a.rsplit_once(':'))
            .and_then(|(a, p)| Some((a, p.parse().ok()?)))
            .ok_or("the list of listening services is not readable")?;
        let program = f.iter().skip(5).find_map(|w| {
            let (pid, name) = w.split_once('/')?;
            pid.bytes().all(|b| b.is_ascii_digit()).then_some(name)
        });
        found.push(Socket {
            udp,
            address: address.to_string(),
            port,
            program: program.unwrap_or_default().to_string(),
        });
    }
    if found.is_empty() {
        return Err("the list of listening services is empty".into());
    }
    Ok(found)
}

fn accounts(output: &str) -> Result<Vec<Account>, String> {
    let found: Vec<Account> = output
        .lines()
        .filter_map(|l| {
            let mut f = l.splitn(4, ':');
            Some(Account {
                uid: f.next()?.to_string(),
                password: f.next()?.to_string(),
                name: f.next()?.to_string(),
            })
        })
        .collect();
    match found.iter().any(|a| a.name == "root") {
        true => Ok(found),
        false => Err("the list of accounts has no root".into()),
    }
}

fn keys(file: &str) -> Vec<String> {
    let is_type = |w: &&str| ["ssh-", "ecdsa-", "sk-"].iter().any(|p| w.starts_with(p));
    file.lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .filter_map(|l| {
            let words: Vec<&str> = l.split_whitespace().collect();
            let at = words.iter().position(is_type)?;
            let blob = words.get(at + 1)?;
            blob.starts_with("AAAA").then(|| {
                let comment = words[at + 2..].join(" ");
                format!("{} {comment}", words[at]).trim().to_string()
            })
        })
        .collect()
}

fn startup(output: &str, marker: &str) -> BTreeMap<String, Vec<String>> {
    let mut found: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut file = String::new();
    let marker = format!("{marker} ");
    for line in output.lines().map(str::trim) {
        if let Some(name) = line.strip_prefix(&marker) {
            file = name.to_string();
        } else if !line.is_empty() && !line.starts_with('#') {
            found
                .entry(file.clone())
                .or_default()
                .push(line.to_string());
        }
    }
    found
}

/// Over ubus every message is its own record; in the output of `logread` a message could pose as
/// another line.
pub fn read_log(router: &dyn Router) -> Result<Part<Vec<LogLine>>> {
    let call = Call::read("log", "read")
        .arg("stream", false)
        .arg("oneshot", true);
    Ok(match required(router.call(&call))? {
        Part::Known(v) if v["log"].is_array() => Part::Known(
            list(&v, "log")
                .iter()
                .map(|l| LogLine {
                    id: number(l, "id").unwrap_or(0),
                    time_ms: number(l, "time").unwrap_or(0),
                    text: text(l, "msg"),
                })
                .collect(),
        ),
        Part::Known(_) => Part::Unreadable("the answer has no log".into()),
        other => Part::Unreadable(other.reason()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::FakeRouter;

    #[test]
    fn a_missing_rpcd_is_not_a_missing_package() {
        let facts = Facts::load(&FakeRouter::new()).unwrap();
        for name in CONFIGS {
            assert!(matches!(facts.config(name), Part::Unreadable(_)), "{name}");
        }
        assert!(matches!(facts.sockets, Part::Unreadable(_)));
        assert!(matches!(facts.log, Part::Unreadable(_)));

        let r = FakeRouter::new()
            .on("uci", "configs", json!({"configs": ["firewall", "dhcp"]}))
            .fails("uci", "get", 6);
        let facts = Facts::load(&r).unwrap();
        assert_eq!(*facts.config("upnpd"), Part::Missing);
        assert!(matches!(facts.config("firewall"), Part::Unreadable(_)));
        assert!(r.writes().is_empty());
    }

    #[test]
    fn an_unreachable_router_is_an_error() {
        let r = FakeRouter::new().handle(|_| Some(Err(Error::Unreachable("gone".into()))));
        assert_eq!(Facts::load(&r).err().unwrap().exit_code(), 6);
    }

    #[test]
    fn listening_sockets() {
        let text = "Active Internet connections (only servers)\n\
            Proto Recv-Q Send-Q Local Address  Foreign Address  State  PID/Program name\n\
            tcp        0      0 0.0.0.0:22     0.0.0.0:*        LISTEN      1234/dropbear\n\
            tcp        0      0 :::80          :::*             LISTEN      99/uhttpd\n\
            udp        0      0 127.0.0.1:53   0.0.0.0:*                    7/dnsmasq\n\
            udp        0      0 fe80::1:546    :::*                         -\n";
        let s = sockets(text).unwrap();
        assert_eq!((s[0].port, s[0].program.as_str()), (22, "dropbear"));
        assert_eq!((s[1].address.as_str(), s[1].port), ("::", 80));
        assert!(s[2].udp && s[2].loopback() && s[2].program == "dnsmasq");
        assert_eq!((s[3].port, s[3].program.as_str()), (546, ""));
        assert!(sockets("tcp 0 0 fe80::1234:5678:9abc 0.0.0.0:* LISTEN -").is_err());
        assert!(sockets("").is_err());
    }

    #[test]
    fn a_file_cannot_pose_as_another() {
        let r = FakeRouter::new().handle_exec(|e| {
            let marker = e.argv.get(4)?.clone();
            let ok = e.argv.get(2).map(String::as_str) == Some(STARTUP)
                && marker.len() == 36
                && marker != "--00000000000000000000000000000000--";
            ok.then(|| {
                let text = format!(
                    "{marker} /etc/rc.local\nrun-me\n==> /etc/crontabs/root\nhidden\n\n\
                     {marker} /etc/crontabs/root\n* * * * * job\n"
                );
                Ok(crate::router::ExecOutput {
                    stdout: text.into_bytes(),
                    ..Default::default()
                })
            })
        });
        let found = startup_files(&r).unwrap();
        let found = found.known().unwrap();
        assert_eq!(
            found["/etc/rc.local"],
            ["run-me", "==> /etc/crontabs/root", "hidden"]
        );
        assert_eq!(found["/etc/crontabs/root"], ["* * * * * job"]);
        assert_ne!(marker().unwrap(), marker().unwrap());
    }

    #[test]
    fn keys_with_options_and_without() {
        let file = "# ssh-rsa AAAAold\nssh-ed25519 AAAAC3 me@laptop\n\
                    restrict,command=\"x y\" ssh-rsa AAAAB3 backup job\nrubbish\n";
        assert_eq!(keys(file), ["ssh-ed25519 me@laptop", "ssh-rsa backup job"]);
    }

    #[test]
    fn private_keys_are_dropped_at_once() {
        let r = FakeRouter::new()
            .on("uci", "configs", json!({"configs": ["network"]}))
            .uci(
                "network",
                &[(
                    "wg0",
                    "interface",
                    json!({"proto": "wireguard", "private_key": "SECRET",
                    "listen_port": "51820"}),
                )],
            );
        let facts = Facts::load(&r).unwrap();
        let wg = facts.sections("network", "interface")[0].clone();
        assert_eq!(wg.get("listen_port"), Some("51820"));
        assert!(!format!("{wg:?}").contains("SECRET"));
    }

    #[test]
    fn rules_of_services_and_interfaces() {
        let dump = json!({"interface": [{"interface": "vpn", "proto": "x", "l3_device": "tun0",
            "data": {"firewall": [{"type": "rule", "src": "wan", "target": "ACCEPT"}]}}]});
        let services = json!({"natpmp": {"firewall": [{"type": "redirect", "src": "wan"}],
            "a": {"firewall": [{"type": "rule", "src": "wan", "proto": ["tcp", "udp"]}]}}});
        let r = installed_rules(&dump, &services);
        assert_eq!(r.len(), 3);
        assert_eq!(
            (r[0].kind.as_str(), r[0].get("device")),
            ("rule", Some("tun0"))
        );
        assert_eq!(r[1].get("name"), Some("ubus:natpmp redirect 0"));
        assert_eq!(r[2].list("proto"), ["tcp", "udp"]);
    }
}
