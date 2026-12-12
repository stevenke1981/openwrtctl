//! UCI configuration as ubus reports it.
use crate::error::Result;
use crate::router::{Call, Router};
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Section {
    pub name: String,
    pub kind: String,
    /// The name was made up by UCI (`cfg03...`) and can change when the file does.
    pub anonymous: bool,
    /// A plain option is a list with one entry.
    pub options: BTreeMap<String, Vec<String>>,
}

impl Section {
    /// The first value of an option.
    pub fn get(&self, option: &str) -> Option<&str> {
        self.options.get(option)?.first().map(String::as_str)
    }
    /// All values. A plain option with several words counts as a list, as OpenWrt's own scripts
    /// read it.
    pub fn list(&self, option: &str) -> Vec<&str> {
        self.options
            .get(option)
            .into_iter()
            .flatten()
            .flat_map(|v| v.split_whitespace())
            .collect()
    }
    /// A switch as OpenWrt's scripts read it. `None` when it is not set or has another value.
    pub fn flag(&self, option: &str) -> Option<bool> {
        match self.get(option)? {
            "1" | "on" | "true" | "yes" | "enabled" => Some(true),
            "0" | "off" | "false" | "no" | "disabled" => Some(false),
            _ => None,
        }
    }
}

/// The sections of one configuration file, in file order. A package that is not installed has no
/// file, which is `Error::is_missing`.
pub fn load(router: &dyn Router, config: &str) -> Result<Vec<Section>> {
    Ok(parse(
        &router.call(&Call::read("uci", "get").arg("config", config))?,
    ))
}

pub fn parse(answer: &Value) -> Vec<Section> {
    let Some(values) = answer["values"].as_object() else {
        return vec![];
    };
    let mut found: Vec<(u64, Section)> = values
        .iter()
        .map(|(key, v)| {
            let options = v
                .as_object()
                .into_iter()
                .flatten()
                .filter(|(k, _)| !k.starts_with('.'))
                .map(|(k, v)| (k.clone(), strings(v)))
                .collect();
            let name = v[".name"].as_str().unwrap_or(key).to_string();
            let section = Section {
                name,
                kind: v[".type"].as_str().unwrap_or_default().to_string(),
                anonymous: v[".anonymous"] == true,
                options,
            };
            (v[".index"].as_u64().unwrap_or(u64::MAX), section)
        })
        .collect();
    found.sort_by_key(|(index, _)| *index);
    found.into_iter().map(|(_, s)| s).collect()
}

fn strings(v: &Value) -> Vec<String> {
    match v {
        Value::Array(a) => a.iter().flat_map(strings).collect(),
        Value::String(s) => vec![s.clone()],
        Value::Null => vec![],
        other => vec![other.to_string()],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn sections_keep_file_order_and_lists() {
        let s = parse(&json!({"values": {
            "cfg02": {".anonymous": true, ".type": "zone", ".name": "cfg02", ".index": 1,
                      "name": "wan", "network": ["wan", "wan6"], "masq": "1"},
            "cfg01": {".anonymous": true, ".type": "zone", ".name": "cfg01", ".index": 0,
                      "name": "lan", "network": "lan guest", "input": "ACCEPT"},
        }}));
        assert_eq!(s[0].get("name"), Some("lan"));
        assert_eq!(s[0].list("network"), ["lan", "guest"]);
        assert_eq!(s[1].list("network"), ["wan", "wan6"]);
        assert_eq!(s[1].flag("masq"), Some(true));
        assert_eq!(s[1].flag("input"), None);
        assert!(s[1].anonymous && s[1].kind == "zone");
        assert!(parse(&Value::Null).is_empty());
    }
}
