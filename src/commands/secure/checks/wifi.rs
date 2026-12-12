//! Encryption of the router's own Wi-Fi networks. The keys never leave this module.
use super::Report;
use crate::commands::secure::facts::Part;
use crate::commands::secure::finding::{Status, quote};
use crate::model::uci::Section;

const ITEMS: &[&str] = &["wifi-encryption", "wifi-mfp", "wifi-wps", "wifi-key"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Security {
    Open,
    /// Encrypted without a password.
    Enhanced,
    Wep,
    /// WPA1, or TKIP next to anything else.
    Old,
    /// Password, WPA2 only.
    Wpa2,
    /// WPA3 is possible, so management frames can be protected.
    Wpa3,
    /// User accounts (802.1X).
    Enterprise,
}

/// As OpenWrt reads the option (`wireless_vif_parse_encryption`): what it does not know is open.
pub fn security(s: &Section) -> Security {
    let e = s.get("encryption").unwrap_or("none").to_lowercase();
    let starts = |list: &[&str]| list.iter().any(|p| e.starts_with(p));
    if e.starts_with("owe") {
        return Security::Enhanced;
    }
    if e.contains("wep") {
        return Security::Wep;
    }
    let wpa2 = starts(&["wpa2", "wpa3", "psk3", "sae", "dpp"]) || e.contains("psk2");
    if !wpa2 && !e.starts_with("wpa") && !e.contains("psk") {
        return Security::Open;
    }
    if !wpa2 || e.contains("tkip") {
        return Security::Old;
    }
    if starts(&["wpa"]) && !e.contains("psk") {
        return Security::Enterprise;
    }
    match starts(&["sae", "psk3", "dpp"]) {
        true => Security::Wpa3,
        false => Security::Wpa2,
    }
}

/// Networks this router offers, as opposed to those it joins.
pub fn networks<'a>(all: &'a [Section]) -> Vec<&'a Section> {
    let off = |name: &str| {
        let device = all
            .iter()
            .find(|s| s.kind == "wifi-device" && s.name == name);
        device.is_some_and(|d| d.flag("disabled") == Some(true))
    };
    all.iter()
        .filter(|s| s.kind == "wifi-iface" && s.flag("disabled") != Some(true))
        .filter(|s| !matches!(s.get("mode"), Some("sta" | "monitor")))
        .filter(|s| {
            let radios = s.list("device");
            radios.is_empty() || radios.iter().any(|d| !off(d))
        })
        .collect()
}

pub fn wps(s: &Section) -> bool {
    let set = |o: &str| s.get(o).is_some_and(|v| !v.trim().is_empty());
    ["wps_pushbutton", "wps_label"]
        .iter()
        .any(|o| s.flag(o) == Some(true))
        || set("wps_config")
}

/// Why a password is easy to guess.
fn weak(key: &str, ssid: &str) -> Option<(Status, &'static str)> {
    const COMMON: &[&str] = &[
        "12345678",
        "123456789",
        "1234567890",
        "0123456789",
        "87654321",
        "11111111",
        "00000000",
        "88888888",
        "password",
        "password1",
        "passw0rd",
        "qwertyui",
        "qwerty123",
        "iloveyou",
        "goodlife",
        "openwrt1",
        "openwrt123",
        "changeme",
        "internet",
        "1q2w3e4r",
        "abcd1234",
        "admin123",
        "administrator",
        "wireless",
        "sunshine",
        "princess",
        "football",
        "superman",
    ];
    let k = key.to_lowercase();
    if COMMON.contains(&k.as_str()) || k.contains("openwrt") || k == ssid.to_lowercase() {
        return Some((Status::Fail, "is a common or default one"));
    }
    if key.chars().all(|c| Some(c) == key.chars().next()) {
        return Some((Status::Fail, "is a common or default one"));
    }
    let digits = key.bytes().all(|b| b.is_ascii_digit());
    if key.chars().count() < 12 || digits && key.len() < 16 {
        return Some((
            Status::Warn,
            "is short enough to be guessed from a recorded sign-in",
        ));
    }
    None
}

pub fn check(r: &mut Report) {
    let all = match r.facts.config("wireless") {
        Part::Known(s) => s,
        Part::Missing => {
            for id in ITEMS {
                r.add(
                    id,
                    "",
                    Status::Info,
                    "this router has no Wi-Fi settings",
                    "",
                );
            }
            return;
        }
        Part::Unreadable(why) => {
            for id in ITEMS {
                r.skip(id, why);
            }
            return;
        }
    };
    let networks = networks(all);
    if networks.is_empty() {
        for id in ITEMS {
            r.pass(id, &["wireless"], "no Wi-Fi network is switched on");
        }
        return;
    }
    for s in networks {
        network(r, s);
    }
    for (id, found) in [
        ("wifi-encryption", "every network uses WPA2 or WPA3"),
        ("wifi-mfp", "management frames are protected"),
        ("wifi-wps", "WPS is off"),
        ("wifi-key", "no password is a common or short one"),
    ] {
        if !r.has(id) {
            r.pass(id, &["wireless"], found);
        }
    }
}

fn network(r: &mut Report, s: &Section) {
    let ssid = s.get("ssid").or(s.get("mesh_id")).unwrap_or(&s.name);
    let name = quote(ssid);
    let strong = "Set `encryption` to sae-mixed (WPA2 and WPA3) with a long password.";
    let kind = security(s);
    let mut fail = |what: &str| {
        r.add(
            "wifi-encryption",
            ssid,
            Status::Fail,
            format!("{name} {what}"),
            strong,
        );
    };
    match kind {
        Security::Open => fail("has no encryption: everybody can join and listen"),
        Security::Wep => fail("uses WEP, which is broken within minutes"),
        Security::Old => fail("allows WPA1 or TKIP, which are broken"),
        Security::Enhanced => {
            let found = format!("{name} is encrypted (OWE), but everybody can join");
            r.add("wifi-encryption", ssid, Status::Info, found, "");
        }
        _ => {}
    }
    // With WPA3 the default is on.
    let wpa3 = s
        .get("encryption")
        .is_some_and(|e| e.to_lowercase().starts_with("wpa3"));
    let set = matches!(s.get("ieee80211w"), Some("1" | "2"));
    let protected = set || wpa3 && s.get("ieee80211w").is_none();
    let off = s.get("ieee80211w") == Some("0");
    if matches!(kind, Security::Wpa2 | Security::Enterprise) && !protected
        || kind == Security::Wpa3 && off
    {
        let found = format!(
            "{name} does not protect management frames: a stranger can disconnect its devices"
        );
        let todo = "Set `ieee80211w` to 1, or use sae-mixed.";
        r.add("wifi-mfp", ssid, Status::Info, found, todo);
    }
    if matches!(kind, Security::Open | Security::Wep | Security::Old) {
        let found = format!("{name} has no encryption that could protect management frames");
        r.add("wifi-mfp", ssid, Status::Info, found, "");
    }
    if wps(s) {
        let found = format!("{name} has WPS on, a way in that does not need the password");
        r.add(
            "wifi-wps",
            ssid,
            Status::Warn,
            found,
            "Set `wps_pushbutton` and `wps_label` to 0.",
        );
    }
    let password = match kind {
        Security::Old | Security::Wpa2 | Security::Wpa3 => {
            let e = s.get("encryption").unwrap_or_default().to_lowercase();
            !e.starts_with("wpa") || e.contains("psk")
        }
        _ => false,
    };
    if !password {
        return;
    }
    let keys: Vec<&str> = ["key", "sae_password"]
        .iter()
        .flat_map(|o| s.options.get(*o).into_iter().flatten())
        .map(String::as_str)
        .filter(|k| !k.is_empty())
        .collect();
    if keys.is_empty() {
        let found = format!("not checked: the password of {name} is not in the settings");
        r.add("wifi-key", ssid, Status::Skip, found, "");
    }
    if let Some((status, why)) = keys.iter().filter_map(|k| weak(k, ssid)).min() {
        let found = format!("the password of {name} {why}");
        let todo = "Choose at least 16 random characters.";
        r.add("wifi-key", ssid, status, found, todo);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::uci;
    use serde_json::json;

    #[test]
    fn encryption_as_openwrt_reads_it() {
        use Security::*;
        let of = |e: serde_json::Value| {
            let v = json!({"values": {"a": {".type": "wifi-iface", "encryption": e}}});
            security(&uci::parse(&v)[0])
        };
        for (value, expected) in [
            ("none", Open),
            ("", Open),
            ("typo", Open),
            ("aes", Open),
            ("8021x", Open),
            ("wep", Wep),
            ("wep+shared", Wep),
            ("wep-mixed", Wep),
            ("psk", Old),
            ("psk-mixed", Old),
            ("psk-mixed+ccmp", Old),
            ("wpa", Old),
            ("wpa-mixed", Old),
            ("psk2+tkip", Old),
            ("psk2+tkip+ccmp", Old),
            ("wpa2+tkip", Old),
            ("psk2", Wpa2),
            ("psk2+ccmp", Wpa2),
            ("wpa-psk2", Wpa2),
            ("sae", Wpa3),
            ("sae-mixed", Wpa3),
            ("psk3-mixed", Wpa3),
            ("wpa2", Enterprise),
            ("wpa3-192", Enterprise),
            ("wpa3-mixed", Enterprise),
            ("owe", Enhanced),
        ] {
            assert_eq!(of(json!(value)), expected, "{value}");
        }
        assert_eq!(of(serde_json::Value::Null), Open);
    }

    #[test]
    fn weak_passwords() {
        assert_eq!(weak("goodlife", "x").unwrap().0, Status::Fail);
        assert_eq!(
            weak("My Home WiFi 5", "my home wifi 5").unwrap().0,
            Status::Fail
        );
        assert_eq!(weak("aaaaaaaaaaaaaaaaaaaa", "x").unwrap().0, Status::Fail);
        assert_eq!(weak("t7#Kq9!x", "x").unwrap().0, Status::Warn);
        assert_eq!(weak("0912345678123", "x").unwrap().0, Status::Warn);
        assert_eq!(weak("correct horse battery", "x"), None);
    }
}
