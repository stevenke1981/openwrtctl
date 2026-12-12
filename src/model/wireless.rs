//! Radios and wireless networks from `network.wireless status`. Only fields that are safe to show
//! are kept: the answer contains the Wi-Fi keys, which must never get past this module.
use super::{list, text};
use crate::error::Result;
use crate::router::{Call, Router};
use serde::Serialize;
use serde_json::Value;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Radio {
    pub name: String,
    pub up: bool,
    pub disabled: bool,
    pub band: String,
    pub channel: String,
    pub htmode: String,
    pub networks: Vec<WifiNet>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct WifiNet {
    /// Device name such as `phy0-ap0`; empty while the radio is down.
    pub ifname: String,
    pub ssid: String,
    /// `ap`, `sta`, `mesh`, ...
    pub mode: String,
    pub encryption: String,
    /// Logical interfaces it is attached to.
    pub networks: Vec<String>,
}

pub fn load(router: &dyn Router) -> Result<Vec<Radio>> {
    Ok(parse(
        &router.call(&Call::read("network.wireless", "status"))?,
    ))
}

pub fn parse(status: &Value) -> Vec<Radio> {
    let Some(radios) = status.as_object() else {
        return vec![];
    };
    radios
        .iter()
        .map(|(name, r)| {
            let c = &r["config"];
            Radio {
                name: name.clone(),
                up: r["up"] == true,
                disabled: r["disabled"] == true,
                band: text(c, "band"),
                channel: text(c, "channel"),
                htmode: text(c, "htmode"),
                networks: list(r, "interfaces")
                    .iter()
                    .map(|i| {
                        let c = &i["config"];
                        let nets = match &c["network"] {
                            Value::Array(a) => a.iter().filter_map(|n| n.as_str()).collect(),
                            Value::String(s) => s.split_whitespace().collect(),
                            _ => vec![],
                        };
                        WifiNet {
                            ifname: text(i, "ifname"),
                            ssid: text(c, "ssid"),
                            mode: text(c, "mode"),
                            encryption: text(c, "encryption"),
                            networks: nets.into_iter().map(str::to_string).collect(),
                        }
                    })
                    .collect(),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn keys_do_not_survive_parsing() {
        let r = parse(
            &json!({"radio0": {"up": true, "config": {"band": "5g", "channel": "36"},
            "interfaces": [{"ifname": "phy0-ap0", "section": "x",
              "config": {"mode": "ap", "ssid": "Home", "key": "hunter2hunter2",
                         "encryption": "sae", "network": ["lan"]}}]}}),
        );
        assert!(!format!("{r:?}").contains("hunter2"));
        assert_eq!(r[0].networks[0].networks, ["lan"]);
        assert_eq!(r[0].band, "5g");
    }
}
