//! Checks for values that people type.
use crate::error::{Error, Result};
use std::net::{IpAddr, Ipv4Addr};

/// `AA:BB:CC:DD:EE:FF` in upper case, also from `aa-bb-...`. Group addresses are refused.
pub fn mac(text: &str) -> Result<String> {
    let bytes: Option<Vec<u8>> = text
        .split([':', '-'])
        .map(|p| {
            let hex = p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit());
            hex.then(|| u8::from_str_radix(p, 16).ok())?
        })
        .collect();
    match bytes {
        Some(b) if b.len() == 6 && b[0] & 1 == 0 && b.iter().any(|b| *b != 0) => {
            let hex: Vec<String> = b.iter().map(|b| format!("{b:02X}")).collect();
            Ok(hex.join(":"))
        }
        _ => Err(Error::Usage(format!(
            "{text:?} is not the hardware address of a device, such as 02:00:5E:10:00:01"
        ))),
    }
}

/// A host name; with `dots` also a name with a domain.
pub fn host_name(text: &str, dots: bool) -> Result<String> {
    let label = |l: &str| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    let ok = text.len() <= 253 && text.split('.').all(label) && (dots || !text.contains('.'));
    if ok {
        return Ok(text.to_string());
    }
    Err(Error::Usage(format!(
        "{text:?} is not a host name: letters, digits and - are possible"
    )))
}

pub fn ipv4(text: &str) -> Result<Ipv4Addr> {
    text.trim()
        .parse()
        .map_err(|_| Error::Usage(format!("{text:?} is not an IPv4 address")))
}

pub fn ip(text: &str) -> Result<IpAddr> {
    text.trim()
        .parse()
        .map_err(|_| Error::Usage(format!("{text:?} is not an IP address")))
}

/// First and last port of `443` or `8000-8010` (`8000:8010`).
pub fn ports(text: &str) -> Result<(u16, u16)> {
    let (a, b) = text.split_once(['-', ':']).unwrap_or((text, text));
    match (a.trim().parse(), b.trim().parse()) {
        (Ok(a), Ok(b)) if 0 < a && a <= b => Ok((a, b)),
        _ => Err(Error::Usage(format!(
            "{text:?} is not a port such as 443 or a range such as 8000-8010"
        ))),
    }
}

/// A label for a rule: it is shown in lists and used to find the rule again.
pub fn title(text: &str) -> Result<String> {
    let t = text.trim();
    if t.is_empty() || t.chars().count() > 60 || t.chars().any(char::is_control) {
        return Err(Error::Usage(
            "a name has 1 to 60 printable characters".into(),
        ));
    }
    Ok(t.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hardware_addresses() {
        assert_eq!(mac("02-00-5e-10-00-01").unwrap(), "02:00:5E:10:00:01");
        for bad in [
            "",
            "02:00:5e:10:00",
            "01:00:5e:00:00:01",
            "00:00:00:00:00:00",
            "+2:00:5e:10:00:01",
        ] {
            assert!(mac(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn names_and_ports() {
        assert!(host_name("nas-1", false).is_ok() && host_name("a.lan", true).is_ok());
        for bad in ["", "a b", "-a", "a.lan", "a_b", "a\n"] {
            assert!(host_name(bad, false).is_err(), "{bad}");
        }
        assert_eq!(ports("8000-8010").unwrap(), (8000, 8010));
        for bad in ["0", "10-5", "70000", "http", "1-2-3"] {
            assert!(ports(bad).is_err(), "{bad}");
        }
    }
}
