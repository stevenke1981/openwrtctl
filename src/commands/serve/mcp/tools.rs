//! The tools: which commands are offered, their JSON Schemas (read from the clap definition) and
//! how a call's arguments become a command line.
use crate::cli::Cli;
use clap::{Arg, ArgAction, Command, CommandFactory, ValueHint};
use serde_json::{Map, Value, json};
use std::any::TypeId;
use std::ffi::OsString;
use std::path::PathBuf;

/// A command that is offered. The path is exact: there is no fall back to a parent command,
/// whose arguments could belong to something that writes.
pub struct Spec {
    pub name: &'static str,
    pub title: &'static str,
    pub path: &'static [&'static str],
    /// Always added to the command line.
    pub fixed: &'static [&'static str],
    /// Arguments that are not offered, by clap id.
    pub deny: &'static [&'static str],
    /// The command also asks OpenWrt's servers (downloads.openwrt.org).
    pub open_world: bool,
}

const fn spec(name: &'static str, title: &'static str, path: &'static [&'static str]) -> Spec {
    Spec {
        name,
        title,
        path,
        fixed: &[],
        deny: &[],
        open_world: false,
    }
}

/// A command that also asks OpenWrt's servers.
const fn online(spec: Spec) -> Spec {
    Spec {
        open_world: true,
        ..spec
    }
}

/// Only commands that read. `audit` is the check, never `audit fix`; `alert` runs without
/// `--push` and without touching its baseline.
pub const SPECS: &[Spec] = &[
    spec(
        "status",
        "Model, OpenWrt version, uptime and internet connection",
        &["status"],
    ),
    spec(
        "health",
        "Memory, flash, load, temperature, links and errors in the log",
        &["health"],
    ),
    spec(
        "clients",
        "Devices on the network: leases, Wi-Fi signal and names",
        &["clients"],
    ),
    spec(
        "traffic",
        "Bytes and current rate per interface",
        &["traffic"],
    ),
    spec(
        "ports",
        "Listening services and who can reach them",
        &["ports"],
    ),
    spec("logs", "System log, filtered", &["logs"]),
    spec(
        "uci_show",
        "Settings (secrets are masked)",
        &["uci", "show"],
    ),
    spec(
        "net_show",
        "Interfaces, addresses and routes",
        &["net", "show"],
    ),
    spec(
        "wifi_show",
        "Radios and wireless networks (never the keys)",
        &["wifi", "show"],
    ),
    spec(
        "firewall_show",
        "Zones, rules and port forwards",
        &["firewall", "show"],
    ),
    spec(
        "dhcp_show",
        "Address pool, fixed leases and local DNS names",
        &["dhcp", "show"],
    ),
    spec(
        "system_show",
        "Host name, time zone and time servers",
        &["system", "show"],
    ),
    spec("pkg_list", "Installed packages", &["pkg", "list"]),
    spec("pkg_info", "One package", &["pkg", "info"]),
    spec(
        "service_list",
        "Services and whether they run",
        &["service", "list"],
    ),
    online(spec(
        "upgrade_check",
        "Installed and newest OpenWrt release",
        &["upgrade", "check"],
    )),
    online(spec(
        "audit",
        "Find risky settings (does not fix)",
        &["audit"],
    )),
    online(Spec {
        fixed: &["--no-update"],
        deny: &["push", "no_update"],
        ..spec("alert", "Check health and security once", &["alert"])
    }),
    spec(
        "doctor",
        "Check configuration, sign-in and permissions",
        &["doctor"],
    ),
    spec("whoami", "How openwrtctl is connected", &["whoami"]),
];

/// Never offered, whichever command has them: they write, reveal, leave the machine, run
/// forever or switch off a check. Matched as part of the argument's id.
const DENIED_WORDS: &[&str] = &[
    "secret",
    "password",
    "passwd",
    "passphrase",
    "token",
    "key",
    "psk",
    "stdin",
    "credential",
    "unmask",
    "reveal",
    "plain",
    "force",
    "write",
    "output",
    "file",
    "dir",
    "apply",
    "delete",
    "remove",
    "install",
    "download",
    "upload",
    "accept",
    "yes",
    "confirm",
    "overwrite",
    "push",
    "webhook",
    "url",
    "proxy",
    "with_packages",
    "insecure",
    "unsafe",
    "bypass",
    "ignore",
    "skip_",
    "no_verify",
    "no_check",
    "watch",
    "follow",
    "tail",
    "forever",
    "continuous",
    "loop",
    "repeat",
];
/// A number of seconds that is waited for is capped, so that one call cannot take long.
const TIME_WORDS: &[&str] = &[
    "interval", "secs", "seconds", "sample", "wait", "timeout", "duration", "delay", "sleep",
];
const MAX_WAIT: u64 = 60;
const GLOBAL: &[&str] = &["json", "config", "yes", "no_input", "help", "version"];
/// Longest text taken as one argument value.
const MAX_VALUE: usize = 4096;

#[derive(Debug, Clone, PartialEq)]
enum Scalar {
    Text,
    Unsigned,
    Integer,
    Number,
    Choice(Vec<String>),
}

#[derive(Debug, Clone, PartialEq)]
enum Shape {
    Flag,
    Count,
    One(Scalar),
    Many(Scalar),
}

#[derive(Debug, Clone)]
pub struct Param {
    id: String,
    long: Option<String>,
    short: Option<char>,
    positional: bool,
    shape: Shape,
    required: bool,
    help: String,
    /// Largest accepted number.
    max: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct Tool {
    pub name: &'static str,
    pub title: &'static str,
    pub description: String,
    pub path: Vec<&'static str>,
    pub fixed: Vec<&'static str>,
    pub params: Vec<Param>,
    pub open_world: bool,
}

fn find<'a>(root: &'a Command, path: &[&str]) -> Option<&'a Command> {
    path.iter()
        .try_fold(root, |c, name| c.find_subcommand(name))
}

/// The tools whose command exists in this build.
pub fn tools() -> Vec<Tool> {
    let mut root = Cli::command();
    root.build();
    SPECS.iter().filter_map(|s| tool(&root, s)).collect()
}

#[cfg(test)]
/// Specs whose command does not exist (yet): a mistake in the table, or a package that has not
/// been merged.
pub fn missing() -> Vec<&'static str> {
    let mut root = Cli::command();
    root.build();
    SPECS
        .iter()
        .filter(|s| find(&root, s.path).is_none())
        .map(|s| s.name)
        .collect()
}

pub(super) fn tool(root: &Command, spec: &'static Spec) -> Option<Tool> {
    let (path, cmd) = (spec.path, find(root, spec.path)?);
    let params = cmd.get_arguments().filter_map(|a| param(a, spec)).collect();
    let about = cmd.get_about().map(ToString::to_string).unwrap_or_default();
    let about = if about.is_empty() {
        spec.title.to_string()
    } else {
        about
    };
    Some(Tool {
        name: spec.name,
        title: spec.title,
        description: format!("{about}. Reads the router and changes nothing."),
        path: path.to_vec(),
        fixed: spec.fixed.to_vec(),
        params,
        open_world: spec.open_world,
    })
}

fn is_local_path(a: &Arg) -> bool {
    let t = a.get_value_parser().type_id();
    t == TypeId::of::<PathBuf>()
        || t == TypeId::of::<OsString>()
        || matches!(
            a.get_value_hint(),
            ValueHint::AnyPath
                | ValueHint::FilePath
                | ValueHint::DirPath
                | ValueHint::ExecutablePath
        )
}

fn scalar(a: &Arg) -> Scalar {
    let choices: Vec<String> = a
        .get_possible_values()
        .iter()
        .filter(|p| !p.is_hide_set())
        .map(|p| p.get_name().to_string())
        .collect();
    if !choices.is_empty() {
        return Scalar::Choice(choices);
    }
    let t = a.get_value_parser().type_id();
    let is = |ids: &[TypeId]| ids.iter().any(|id| t == *id);
    if is(&[
        TypeId::of::<u8>(),
        TypeId::of::<u16>(),
        TypeId::of::<u32>(),
        TypeId::of::<u64>(),
        TypeId::of::<usize>(),
    ]) {
        Scalar::Unsigned
    } else if is(&[
        TypeId::of::<i8>(),
        TypeId::of::<i16>(),
        TypeId::of::<i32>(),
        TypeId::of::<i64>(),
        TypeId::of::<isize>(),
    ]) {
        Scalar::Integer
    } else if is(&[TypeId::of::<f32>(), TypeId::of::<f64>()]) {
        Scalar::Number
    } else {
        Scalar::Text
    }
}

fn param(a: &Arg, spec: &Spec) -> Option<Param> {
    let id = a.get_id().as_str();
    let denied = GLOBAL.contains(&id)
        || spec.deny.contains(&id)
        || DENIED_WORDS.iter().any(|w| id.contains(w))
        || a.is_hide_set()
        || matches!(
            a.get_action(),
            ArgAction::Help | ArgAction::HelpShort | ArgAction::HelpLong | ArgAction::Version
        );
    if denied {
        return None;
    }
    let takes_value = !matches!(
        a.get_action(),
        ArgAction::SetTrue | ArgAction::SetFalse | ArgAction::Count
    );
    if takes_value && is_local_path(a) {
        return None;
    }
    let many = matches!(a.get_action(), ArgAction::Append)
        || a.get_num_args().is_some_and(|n| n.max_values() > 1);
    let shape = match a.get_action() {
        ArgAction::SetTrue => Shape::Flag,
        ArgAction::Count => Shape::Count,
        ArgAction::SetFalse => return None,
        _ if many => Shape::Many(scalar(a)),
        _ => Shape::One(scalar(a)),
    };
    let mut help = a.get_help().map(ToString::to_string).unwrap_or_default();
    let defaults: Vec<String> = a
        .get_default_values()
        .iter()
        .map(|d| d.to_string_lossy().into())
        .collect();
    if !defaults.is_empty() {
        help = format!("{help} (default {})", defaults.join(", "))
            .trim()
            .to_string();
    }
    let max = (matches!(
        shape,
        Shape::One(Scalar::Unsigned) | Shape::One(Scalar::Integer)
    ) && TIME_WORDS.iter().any(|w| id.contains(w)))
    .then_some(MAX_WAIT);
    Some(Param {
        id: id.to_string(),
        long: a.get_long().map(String::from),
        short: a.get_short(),
        positional: a.is_positional(),
        shape,
        required: a.is_required_set(),
        help,
        max,
    })
}

fn schema_of(s: &Scalar) -> Value {
    match s {
        Scalar::Text => json!({"type": "string", "maxLength": MAX_VALUE}),
        Scalar::Unsigned => json!({"type": "integer", "minimum": 0}),
        Scalar::Integer => json!({"type": "integer"}),
        Scalar::Number => json!({"type": "number"}),
        Scalar::Choice(c) => json!({"type": "string", "enum": c}),
    }
}

impl Param {
    fn schema(&self) -> Value {
        let mut v = match &self.shape {
            Shape::Flag => json!({"type": "boolean"}),
            Shape::Count => json!({"type": "integer", "minimum": 0, "maximum": 10}),
            Shape::One(s) => schema_of(s),
            Shape::Many(s) => json!({"type": "array", "items": schema_of(s)}),
        };
        if let Some(max) = self.max {
            v["maximum"] = json!(max);
        }
        if !self.help.is_empty() {
            v["description"] = json!(self.help);
        }
        v
    }
}

impl Tool {
    /// The definition for `tools/list`.
    pub fn definition(&self) -> Value {
        let properties: Map<String, Value> = self
            .params
            .iter()
            .map(|p| (p.id.clone(), p.schema()))
            .collect();
        let required: Vec<&str> = self
            .params
            .iter()
            .filter(|p| p.required)
            .map(|p| p.id.as_str())
            .collect();
        json!({
            "name": self.name,
            "title": self.title,
            "description": self.description,
            "inputSchema": {
                "type": "object",
                "properties": properties,
                "required": required,
                "additionalProperties": false,
            },
            "annotations": {
                "title": self.title,
                "readOnlyHint": true,
                "destructiveHint": false,
                "openWorldHint": self.open_world,
            },
        })
    }

    /// The command line for a call, or what is wrong with its arguments.
    pub fn argv(&self, arguments: &Map<String, Value>) -> Result<Vec<String>, String> {
        if let Some(unknown) = arguments
            .keys()
            .find(|k| !self.params.iter().any(|p| &p.id == *k))
        {
            let known: Vec<&str> = self.params.iter().map(|p| p.id.as_str()).collect();
            return Err(format!(
                "unknown argument {unknown:?}; this tool takes: {}",
                known.join(", ")
            ));
        }
        // `--no-input` and `--json` come first: the global flags of openwrtctl.
        let mut argv: Vec<String> = ["openwrtctl", "--no-input", "--json"]
            .map(String::from)
            .to_vec();
        argv.extend(self.path.iter().map(|s| s.to_string()));
        argv.extend(self.fixed.iter().map(|s| s.to_string()));
        let mut positional = Vec::new();
        for p in &self.params {
            let value = arguments.get(&p.id).filter(|v| !v.is_null());
            let Some(value) = value else {
                if p.required {
                    return Err(format!("missing required argument {:?}", p.id));
                }
                continue;
            };
            let target = if p.positional {
                &mut positional
            } else {
                &mut argv
            };
            p.render(value, target)?;
        }
        if !positional.is_empty() {
            // After `--` a value that starts with `-` is still a value.
            argv.push("--".into());
            argv.extend(positional);
        }
        Ok(argv)
    }
}

fn text_of(v: &Value, what: &str, s: &Scalar) -> Result<String, String> {
    let text = match (v, s) {
        (Value::String(t), Scalar::Text) => t.clone(),
        (Value::String(t), Scalar::Choice(c)) if c.contains(t) => t.clone(),
        (Value::String(_), Scalar::Choice(c)) => {
            return Err(format!("{what} must be one of: {}", c.join(", ")));
        }
        (Value::Number(n), Scalar::Unsigned) if n.is_u64() => n.to_string(),
        (Value::Number(n), Scalar::Integer) if n.is_i64() || n.is_u64() => n.to_string(),
        (Value::Number(n), Scalar::Number) => n.to_string(),
        (Value::Number(n), Scalar::Text) => n.to_string(),
        (Value::Bool(b), Scalar::Text) => b.to_string(),
        _ => return Err(format!("{what} has the wrong type")),
    };
    if text.len() > MAX_VALUE || text.chars().any(char::is_control) {
        return Err(format!(
            "{what} is too long or contains a control character"
        ));
    }
    Ok(text)
}

impl Param {
    fn render(&self, value: &Value, out: &mut Vec<String>) -> Result<(), String> {
        let what = format!("argument {:?}", self.id);
        let flag = match (&self.long, self.short) {
            (Some(l), _) => format!("--{l}"),
            (None, Some(s)) => format!("-{s}"),
            (None, None) => String::new(),
        };
        match &self.shape {
            Shape::Flag => {
                if value
                    .as_bool()
                    .ok_or_else(|| format!("{what} must be true or false"))?
                {
                    out.push(flag);
                }
            }
            Shape::Count => {
                let n = value
                    .as_u64()
                    .filter(|n| *n <= 10)
                    .ok_or_else(|| format!("{what} must be 0 to 10"))?;
                out.extend((0..n).map(|_| flag.clone()));
            }
            Shape::One(s) => {
                let text = text_of(value, &what, s)?;
                if let Some(max) = self.max
                    && text.parse::<u64>().map_or(true, |n| n > max)
                {
                    return Err(format!("{what} must be at most {max}"));
                }
                push_value(out, &flag, text);
            }
            Shape::Many(s) => {
                let items = value
                    .as_array()
                    .ok_or_else(|| format!("{what} must be a list"))?;
                if items.len() > 64 {
                    return Err(format!("{what} has too many entries"));
                }
                for item in items {
                    push_value(out, &flag, text_of(item, &what, s)?);
                }
            }
        }
        Ok(())
    }
}

/// `--flag=value` keeps a value that starts with `-` from being read as an option.
fn push_value(out: &mut Vec<String>, flag: &str, value: String) {
    if flag.is_empty() {
        out.push(value);
    } else {
        out.push(format!("{flag}={value}"));
    }
}
