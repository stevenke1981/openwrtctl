//! A second line of defence for what goes to the model. The commands mask secrets themselves;
//! this removes what they missed: values of options that are named like a secret, in JSON and in
//! text, and control characters in text that came from the router. Too much is hidden rather
//! than too little.
use serde_json::Value;

pub const HIDDEN: &str = "[hidden]";

const EXACT: &[&str] = &[
    "key",
    "key1",
    "key2",
    "key3",
    "key4",
    "psk",
    "ppsk",
    "private_key",
    "preshared_key",
    "presharedkey",
    "wpa_key",
    "wep_key",
    "api_key",
    "auth_key",
    "shared_key",
    "sid",
    "ubus_rpc_session",
    "authorization",
    "cookie",
    "credentials",
];
const SUFFIXES: &[&str] = &["password", "passwd", "passphrase", "secret", "token", "psk"];
/// Fields of a `{"option": "key", "value": "..."}` record that hold the value.
const VALUE_FIELDS: &[&str] = &[
    "value", "values", "old", "new", "from", "to", "current", "before", "after", "default",
];
const NAME_FIELDS: &[&str] = &["option", "name", "field", "path", "id", "setting", "item"];

/// Whether an option or field is named like something secret. `psk2` and `public_key` are not.
pub fn is_secret_name(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    EXACT.contains(&n.as_str()) || SUFFIXES.iter().any(|s| n.ends_with(s))
}

/// `wireless.radio0.key` and `/etc/x/key` are named `key`.
fn last_segment(path: &str) -> &str {
    path.rsplit(['.', '/', ' ', ':']).next().unwrap_or(path)
}

fn word_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// Only the marks that commands and this module use. A value that merely contains "hidden" is
/// a password.
fn already_masked(value: &str) -> bool {
    let v = value.trim().trim_matches(['\'', '"', ',', ';']).trim();
    v.is_empty()
        || (v.len() >= 3 && v.chars().all(|c| c == '*' || c == '\u{2022}'))
        || [
            "[hidden]",
            "<hidden>",
            "(hidden)",
            "[redacted]",
            "<redacted>",
            "<secret>",
        ]
        .contains(&v.to_ascii_lowercase().as_str())
}

fn scrub_line(line: &str) -> String {
    let chars: Vec<(usize, char)> = line.char_indices().collect();
    let mut i = 0;
    let mut previous_word = String::new();
    while i < chars.len() {
        if !word_char(chars[i].1) {
            i += 1;
            continue;
        }
        let start = i;
        while i < chars.len() && word_char(chars[i].1) {
            i += 1;
        }
        let word: String = chars[start..i].iter().map(|(_, c)| c).collect();
        let secret = is_secret_name(&word);
        let after = |from: usize| chars.get(from..).unwrap_or(&[]);
        let mut j = i;
        if secret {
            // `"key": ...` has a closing quote before the separator.
            if matches!(chars.get(j), Some((_, '"' | '\''))) {
                j += 1;
            }
            let spaces = after(j)
                .iter()
                .take_while(|(_, c)| *c == ' ' || *c == '\t')
                .count();
            let at = j + spaces;
            let hide_from = match chars.get(at) {
                Some((_, '=' | ':')) => Some(at + 1),
                // `option key 'abc'` and `option key abc` of a configuration export.
                Some((_, '\'' | '"')) if spaces > 0 => Some(at),
                Some(_) if spaces > 0 && matches!(previous_word.as_str(), "option" | "list") => {
                    Some(at)
                }
                _ => None,
            };
            if let Some(from) = hide_from {
                let byte = chars.get(from).map_or(line.len(), |(b, _)| *b);
                let value = &line[byte..];
                if already_masked(value) {
                    previous_word = word;
                    continue;
                }
                let lead = value.len() - value.trim_start().len();
                return format!("{}{}{HIDDEN}", &line[..byte], &value[..lead]);
            }
        }
        previous_word = word.to_ascii_lowercase();
    }
    line.to_string()
}

/// Text for the model: control characters and bidirectional marks are escaped (a new line and a
/// tab stay), and the value of anything named like a secret is hidden.
pub fn text(input: &str) -> String {
    let cleaned: String = input
        .chars()
        .flat_map(|c| {
            let hidden = (c.is_control() && c != '\n' && c != '\t')
                || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}');
            if hidden { c.escape_default().collect() } else { vec![c] }
        })
        .collect();
    cleaned
        .split('\n')
        .map(scrub_line)
        .collect::<Vec<_>>()
        .join("\n")
}

fn hide(v: &mut Value) {
    match v {
        Value::String(s) if !s.is_empty() && !already_masked(s) => *s = HIDDEN.into(),
        Value::Array(a) => a.iter_mut().for_each(hide),
        Value::Object(o) => o.values_mut().for_each(hide),
        _ => {}
    }
}

/// JSON for the model: every string is cleaned like [`text`], and the value of a field named
/// like a secret is hidden (also when a record names the option in one field and has the value
/// in another).
pub fn json(v: &mut Value) {
    match v {
        Value::String(s) => *s = text(s),
        Value::Array(a) => a.iter_mut().for_each(json),
        Value::Object(o) => {
            let names_a_secret = NAME_FIELDS.iter().any(
                |f| matches!(o.get(*f), Some(Value::String(s)) if is_secret_name(last_segment(s))),
            );
            for (k, value) in o.iter_mut() {
                if is_secret_name(last_segment(k))
                    || (names_a_secret && VALUE_FIELDS.contains(&k.as_str()))
                {
                    hide(value);
                } else {
                    json(value);
                }
            }
        }
        _ => {}
    }
}
