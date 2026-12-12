//! What a change does, worked out before anything is sent: the settings it must lead to and the
//! `uci batch` input that gets there.
use super::{UciOp, UciValue};
use crate::error::{Error, Result};
use crate::model::uci::{self, Section};
use crate::router::Router;
use std::collections::BTreeMap;

/// Sections in file order by configuration name.
pub type Configs = BTreeMap<String, Vec<Section>>;

#[derive(Debug, Clone, PartialEq)]
pub struct Plan {
    pub after: Configs,
    /// Contains secrets; only for the stdin of `uci batch`.
    pub batch: String,
}

pub fn load(router: &dyn Router, ops: &[UciOp]) -> Result<Configs> {
    let mut all = Configs::new();
    for op in ops {
        name(op.config(), "configuration", true)?;
        if !all.contains_key(op.config()) {
            let sections = uci::load(router, op.config()).map_err(|e| match e.is_missing() {
                true => Error::failed(format!("the router has no configuration {:?}", op.config())),
                false => e,
            })?;
            all.insert(op.config().to_string(), sections);
        }
    }
    Ok(all)
}

/// Applies `ops` to `before` the way UCI does. All names and values are checked here.
pub fn plan(before: &Configs, ops: &[UciOp]) -> Result<Plan> {
    let mut after = before.clone();
    let mut batch = String::new();
    for op in ops {
        name(op.config(), "configuration", true)?;
        let sections = after
            .get_mut(op.config())
            .ok_or_else(|| Error::failed(format!("{} was not loaded", op.config())))?;
        match op {
            UciOp::Set {
                config,
                section,
                option,
                value,
            } => {
                let s = find(sections, config, section)?;
                let path = format!("{config}.{section}");
                set(s, &path, option, value, &mut batch)?;
            }
            UciOp::Delete {
                config,
                section,
                option: Some(option),
            } => {
                let s = find(sections, config, section)?;
                let path = format!("{config}.{section}");
                set(s, &path, option, &UciValue::List(vec![]), &mut batch)?;
            }
            UciOp::Delete {
                config,
                section,
                option: None,
            } => {
                find(sections, config, section)?;
                sections.retain(|s| s.name != *section);
                batch += &format!("delete {config}.{section}\n");
            }
            UciOp::Add {
                config,
                kind,
                name: given,
                options,
            } => {
                name(kind, "section type", true)?;
                let path = match given {
                    Some(n) => {
                        name(n, "section name", false)?;
                        if sections.iter().any(|s| s.name == *n) {
                            return Err(Error::failed(format!("{config}.{n} exists already")));
                        }
                        batch += &format!("set {config}.{n}={kind}\n");
                        format!("{config}.{n}")
                    }
                    None => {
                        batch += &format!("add {config} {kind}\n");
                        format!("{config}.@{kind}[-1]")
                    }
                };
                let mut s = Section {
                    name: given.clone().unwrap_or_default(),
                    kind: kind.clone(),
                    anonymous: given.is_none(),
                    options: BTreeMap::new(),
                };
                for (option, value) in options {
                    set(&mut s, &path, option, value, &mut batch)?;
                }
                sections.push(s);
            }
        }
    }
    for config in after.keys() {
        batch += &format!("commit {config}\n");
    }
    Ok(Plan { after, batch })
}

fn find<'a>(sections: &'a mut [Section], config: &str, section: &str) -> Result<&'a mut Section> {
    name(section, "section name", false)?;
    sections
        .iter_mut()
        .find(|s| s.name == section)
        .ok_or_else(|| {
            Error::failed(format!(
                "there is no section {config}.{section} (any more); nothing was changed"
            ))
        })
}

fn set(
    section: &mut Section,
    path: &str,
    option: &str,
    value: &UciValue,
    batch: &mut String,
) -> Result<()> {
    name(option, "option name", false)?;
    let values = value.values();
    for v in &values {
        check_value(v).map_err(|e| Error::Usage(format!("{path}.{option}: {e}")))?;
    }
    let known = section.options.contains_key(option);
    if known && (values.is_empty() || matches!(value, UciValue::List(_))) {
        *batch += &format!("delete {path}.{option}\n");
    }
    if values.is_empty() {
        section.options.remove(option);
        return Ok(());
    }
    let verb = match value {
        UciValue::One(_) => "set",
        UciValue::List(_) => "add_list",
    };
    for v in &values {
        *batch += &format!("{verb} {path}.{option}={}\n", quote(v));
    }
    section.options.insert(option.to_string(), values);
    Ok(())
}

/// For the parser of `uci batch`, which reads quotes like a shell.
fn quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', r"'\''"))
}

fn name(text: &str, what: &str, dash: bool) -> Result<()> {
    let ok = !text.is_empty()
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || (dash && c == '-'));
    if ok {
        return Ok(());
    }
    Err(Error::Usage(format!(
        "{text:?} is not a valid {what}: only letters, digits and _ are possible"
    )))
}

/// UCI files and the programs that read them work line by line.
pub fn check_value(value: &str) -> Result<()> {
    if value.chars().any(char::is_control) {
        return Err(Error::Usage(
            "line breaks and control characters are not possible in a value".into(),
        ));
    }
    Ok(())
}

/// The first place where the router does not have what it should, without the values, which can be
/// secret. Names of anonymous sections change whenever the file does, so they do not count.
pub fn difference(wanted: &Configs, found: &Configs) -> Option<String> {
    for (config, wanted) in wanted {
        let found = found.get(config).map_or(&[][..], Vec::as_slice);
        for (i, w) in wanted.iter().enumerate() {
            let label = if w.anonymous {
                format!("{config}, section {} ({})", i + 1, w.kind)
            } else {
                format!("{config}.{}", w.name)
            };
            let Some(f) = found.get(i) else {
                return Some(format!("{label} is missing"));
            };
            if f.kind != w.kind || f.anonymous != w.anonymous || (!w.anonymous && f.name != w.name)
            {
                return Some(format!("{label} is another section"));
            }
            let filled = |s: &Section| -> BTreeMap<String, Vec<String>> {
                let mut o = s.options.clone();
                o.retain(|_, v| v.iter().any(|v| !v.is_empty()));
                o
            };
            let (a, b) = (filled(w), filled(f));
            if let Some(key) = a.keys().chain(b.keys()).find(|k| a.get(*k) != b.get(*k)) {
                return Some(format!("{label}: option {key}"));
            }
        }
        if found.len() > wanted.len() {
            return Some(format!("{config} has more sections than expected"));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::uci::parse;
    use serde_json::json;

    fn before() -> Configs {
        let sections = parse(&json!({"values": {
            "lan": {".name": "lan", ".type": "interface", ".anonymous": false, ".index": 0,
                    "proto": "static", "dns": ["192.0.2.1", "192.0.2.2"]},
            "cfg02abcd": {".name": "cfg02abcd", ".type": "rule", ".anonymous": true, ".index": 1,
                    "name": "x"},
        }}));
        Configs::from([("network".to_string(), sections)])
    }

    /// A port of `parse_str` and `parse_single_quote` from uci's `file.c`.
    fn uci_argument(line: &str) -> String {
        let mut out = String::new();
        let mut it = line.chars();
        while let Some(c) = it.next() {
            match c {
                '\'' => out.extend(it.by_ref().take_while(|c| *c != '\'')),
                '\\' => out.extend(it.next()),
                '#' | ';' | ' ' => panic!("the argument ends early: {line}"),
                c => out.push(c),
            }
        }
        out
    }

    #[test]
    fn every_value_survives_the_parser_of_uci() {
        for value in [
            "plain",
            "it's",
            "''",
            "a b; c # d",
            r"back\slash\'",
            "$(reboot)`reboot`\"",
            "客廳=1",
            "'",
        ] {
            let ops = [UciOp::set("network", "lan", "x", value)];
            let p = plan(&before(), &ops).unwrap();
            let line = p.batch.lines().next().unwrap();
            let arg = uci_argument(line.strip_prefix("set ").unwrap());
            assert_eq!(arg, format!("network.lan.x={value}"));
            assert_eq!(p.after["network"][0].get("x"), Some(value));
        }
    }

    #[test]
    fn the_plan_and_the_batch_say_the_same() {
        let p = plan(
            &before(),
            &[
                UciOp::set("network", "lan", "proto", "dhcp"),
                UciOp::set("network", "lan", "dns", vec!["192.0.2.9".to_string()]),
                UciOp::unset("network", "lan", "missing"),
                UciOp::remove("network", "cfg02abcd"),
                UciOp::add("network", "rule", None, vec![("name", "y".into())]),
                UciOp::add("network", "interface", Some("g"), vec![("a", "b".into())]),
                UciOp::set("network", "g", "a", ""),
            ],
        )
        .unwrap();
        assert_eq!(
            p.batch,
            "set network.lan.proto='dhcp'\n\
             delete network.lan.dns\n\
             add_list network.lan.dns='192.0.2.9'\n\
             delete network.cfg02abcd\n\
             add network rule\n\
             set network.@rule[-1].name='y'\n\
             set network.g=interface\n\
             set network.g.a='b'\n\
             delete network.g.a\n\
             commit network\n"
        );
        let after = &p.after["network"];
        assert_eq!(after.len(), 3);
        assert_eq!(after[0].list("dns"), ["192.0.2.9"]);
        assert!(after[1].anonymous && after[1].get("name") == Some("y"));
        assert!(after[2].options.is_empty());
    }

    #[test]
    fn nothing_can_break_out_of_a_line() {
        let bad = [
            UciOp::set("network", "lan", "x", "a\nset network.lan.proto=none"),
            UciOp::set("network", "lan", "x y", "a"),
            UciOp::set("network", "@rule[0]", "x", "a"),
            UciOp::set("../shadow", "lan", "x", "a"),
            UciOp::set("network", "gone", "x", "a"),
            UciOp::add("network", "a b", None, vec![]),
            UciOp::add("network", "interface", Some("lan"), vec![]),
        ];
        for op in bad {
            assert!(
                plan(&before(), std::slice::from_ref(&op)).is_err(),
                "{op:?}"
            );
        }
    }

    #[test]
    fn differences_are_found_without_showing_values() {
        let a = before();
        assert_eq!(difference(&a, &a), None);
        let mut renamed = a.clone();
        renamed.get_mut("network").unwrap()[1].name = "cfg02ffff".into();
        assert_eq!(difference(&a, &renamed), None);
        let ops = [UciOp::set("network", "lan", "key", "hunter22")];
        let b = plan(&a, &ops).unwrap().after;
        assert_eq!(
            difference(&b, &a).as_deref(),
            Some("network.lan: option key")
        );
        assert!(difference(&a, &Configs::new()).is_some());
    }
}
