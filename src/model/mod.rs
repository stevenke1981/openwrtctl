//! Typed views of router answers that several commands use. Fields can be missing in real
//! answers, so nothing here fails because of one odd record.

pub mod clients;
pub mod lifecycle;
pub mod network;
pub mod release;
pub mod uci;
pub mod wireless;

use serde_json::Value;

/// A string field, empty when missing; numbers are accepted.
pub fn text(v: &Value, key: &str) -> String {
    match &v[key] {
        Value::String(s) => s.trim().to_string(),
        Value::Number(n) => n.to_string(),
        _ => String::new(),
    }
}

/// A whole number field, also when it is sent as a string.
pub fn number(v: &Value, key: &str) -> Option<u64> {
    match &v[key] {
        Value::String(s) => s.trim().parse().ok(),
        n => n.as_u64(),
    }
}

pub fn list<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    v[key].as_array().map_or(&[], Vec::as_slice)
}
