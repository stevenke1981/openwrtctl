//! Which values in ubus messages are secrets, judged by their names.
use super::{Call, Effect};
use serde_json::{Map, Value};

pub const HIDDEN: &str = "***";

/// Whether an option of this name holds a password, a key or a token. Also every name that
/// `uci show` hides, so that no secret is shown here or sent in a process list that is hidden there.
pub fn is_secret_name(name: &str) -> bool {
    if crate::commands::configure::change::is_secret(name) {
        return true;
    }
    let n = name.to_ascii_lowercase();
    if n.contains("public") {
        return false;
    }
    const PARTS: &[&str] = &[
        "passw",
        "passphrase",
        "secret",
        "token",
        "psk",
        "private",
        "credential",
        "rpc_session",
    ];
    PARTS.iter().any(|p| n.contains(p))
        || n.ends_with("key")
        || matches!(
            n.as_str(),
            "key1" | "key2" | "key3" | "key4" | "pass" | "pin" | "wpa_pin"
        )
}

/// Replaces the secrets in an answer. Returns how many there were.
pub fn redact(value: &mut Value) -> usize {
    match value {
        Value::Object(map) => map
            .iter_mut()
            .map(|(name, v)| {
                let plain = matches!(v, Value::String(_) | Value::Number(_) | Value::Array(_));
                if plain && is_secret_name(name) {
                    hide(v)
                } else {
                    redact(v)
                }
            })
            .sum(),
        Value::Array(list) => {
            // `uci changes`: ["set", section, option, value]
            if let [
                Value::String(_),
                Value::String(_),
                Value::String(name),
                rest @ ..,
            ] = list.as_mut_slice()
                && is_secret_name(name)
            {
                return rest.iter_mut().map(hide).sum();
            }
            list.iter_mut().map(redact).sum()
        }
        _ => 0,
    }
}

/// Like `redact`, and also hides the bare `value` of `uci get` with `option`.
pub fn redact_answer(params: &Map<String, Value>, answer: &mut Value) -> usize {
    let asked = params.get("option").and_then(Value::as_str);
    let bare = match answer.get_mut("value") {
        Some(v) if asked.is_some_and(is_secret_name) => hide(v),
        _ => 0,
    };
    bare + redact(answer)
}

fn hide(value: &mut Value) -> usize {
    let empty = match value {
        Value::Null | Value::Bool(_) => true,
        Value::String(s) => s.is_empty() || s == HIDDEN,
        Value::Array(a) => a.is_empty(),
        _ => false,
    };
    if empty {
        return 0;
    }
    *value = Value::from(HIDDEN);
    1
}

/// Whether the parameters certainly or probably contain a secret.
pub fn holds_secret(params: &Map<String, Value>) -> bool {
    fn within(v: &Value) -> bool {
        match v {
            Value::Object(m) => holds_secret(m),
            Value::Array(a) => a.iter().any(within),
            _ => false,
        }
    }
    params
        .iter()
        .any(|(name, v)| is_secret_name(name) || name == "data" || within(v))
}

/// Whether the parameters should stay out of process lists. Any free value that is written can be
/// a secret, whatever its name is.
pub fn is_sensitive(call: &Call) -> bool {
    !call.params.is_empty() && (call.effect == Effect::Write || holds_secret(&call.params))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn names_that_the_review_found_missing() {
        for n in [
            "priv_key_pwd",
            "priv_key2_pwd",
            "pincode",
            "credential",
            "r0kh",
            "r1kh",
        ] {
            assert!(is_secret_name(n), "{n}");
        }
        let mut v = json!({"values": {"pincode": 1234, "r0kh": ["02:00:00:00:03:00,ap,secret"]}});
        assert_eq!(redact(&mut v), 2);
        assert!(!v.to_string().contains("1234") && !v.to_string().contains("secret"));
    }

    #[test]
    fn names() {
        for n in [
            "key",
            "key1",
            "password",
            "PrivateKey",
            "preshared_key",
            "sae_password",
            "ubus_rpc_session",
        ] {
            assert!(is_secret_name(n), "{n}");
        }
        for n in [
            "keys",
            "public_key",
            "ssid",
            "encryption",
            "keepalive",
            "key_index_count",
        ] {
            assert!(!is_secret_name(n), "{n}");
        }
    }

    #[test]
    fn answers_lose_their_secrets_wherever_they_are() {
        let mut v = json!({
            "values": { "a": { "ssid": "home", "key": "hunter22", "password": "" } },
            "changes": [["set", "a", "key", "hunter22"], ["set", "a", "ssid", "x"]],
            "radio0": { "interfaces": [{ "config": { "key": "hunter22" } }] },
        });
        assert_eq!(redact_answer(&Map::new(), &mut v), 3);
        assert!(!v.to_string().contains("hunter22"), "{v}");
        assert_eq!(v["values"]["a"]["ssid"], "home");
        let asked = json!({ "option": "key" });
        let mut v = json!({ "value": "hunter22" });
        assert_eq!(redact_answer(asked.as_object().unwrap(), &mut v), 1);
        assert_eq!(v["value"], HIDDEN);
    }

    #[test]
    fn written_values_are_sensitive_whatever_their_name() {
        let params = json!({ "ssid": "x" });
        assert!(is_sensitive(
            &Call::write("uci", "set").arg("values", params.clone())
        ));
        assert!(!is_sensitive(
            &Call::read("uci", "get").arg("config", "wireless")
        ));
        assert!(is_sensitive(
            &Call::read("session", "login").arg("password", "x")
        ));
        assert!(!is_sensitive(&Call::write("system", "reboot")));
    }
}
