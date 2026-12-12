//! Wireless facts shared by the `wifi` commands.
use crate::context::Ctx;
use crate::error::{Error, Result};
use crate::model::uci::Section;
use crate::model::{list, text};
use crate::router::{Call, Exec};
use serde::Serialize;
use serde_json::Value;

/// A wireless network as `netifd` runs it. The answer it comes from contains the keys, so it is
/// never passed on.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Running {
    pub radio: String,
    pub radio_up: bool,
    pub section: String,
    /// `phy0-ap0`; empty when it is not running.
    pub device: String,
}

pub fn running(ctx: &Ctx) -> Result<Vec<Running>> {
    let v = ctx.router.call(&Call::read("network.wireless", "status"))?;
    let mut all = vec![];
    for (radio, r) in v.as_object().into_iter().flatten() {
        for i in list(r, "interfaces") {
            all.push(Running {
                radio: radio.clone(),
                radio_up: r["up"] == true,
                section: text(i, "section"),
                device: text(i, "ifname"),
            });
        }
    }
    Ok(all)
}

/// Whether this computer is a client of one of these devices. `None`: it cannot be told.
pub fn connected_over(ctx: &Ctx, devices: &[String]) -> Option<bool> {
    let client = ctx
        .router
        .session()
        .ok()?
        .client_address?
        .to_canonical()
        .to_string();
    let mac = hardware_address(ctx, &client)?;
    for d in devices.iter().filter(|d| !d.is_empty()) {
        let call = Call::read(format!("hostapd.{d}"), "get_clients");
        let v: Value = ctx.router.call(&call).ok()?;
        let clients = v["clients"].as_object()?;
        if clients.keys().any(|m| m.eq_ignore_ascii_case(&mac)) {
            return Some(true);
        }
    }
    Some(false)
}

fn hardware_address(ctx: &Ctx, ip: &str) -> Option<String> {
    if let Ok(hints) = ctx.router.call(&Call::read("luci-rpc", "getHostHints")) {
        let known = hints.as_object()?.iter().find(|(_, h)| {
            let mut ips = list(h, "ipaddrs").iter().chain(list(h, "ip6addrs"));
            ips.any(|i| i == ip)
        });
        if let Some((mac, _)) = known {
            return Some(mac.clone());
        }
    }
    let arp = ctx
        .router
        .exec(&Exec::read(["cat", "/proc/net/arp"]))
        .ok()?;
    let arp = arp.text();
    let line = arp
        .lines()
        .find(|l| l.split_whitespace().next() == Some(ip))?;
    line.split_whitespace().nth(3).map(str::to_string)
}

/// WPA needs 8 to 63 printable ASCII characters; 64 hexadecimal digits would be a raw key.
pub fn check_key(key: &str) -> Result<()> {
    let printable = key.bytes().all(|b| (0x20..0x7f).contains(&b));
    if (8..=63).contains(&key.len()) && printable {
        return Ok(());
    }
    Err(Error::Usage(
        "a Wi-Fi key has 8 to 63 printable characters (letters, digits, signs, no umlauts)".into(),
    ))
}

pub fn check_ssid(ssid: &str) -> Result<()> {
    if (1..=32).contains(&ssid.len()) && !ssid.chars().any(char::is_control) {
        return Ok(());
    }
    Err(Error::Usage(
        "a network name (SSID) has 1 to 32 bytes; letters outside of ASCII need more than one"
            .into(),
    ))
}

/// `auto`, or a channel of the radio's band.
pub fn check_channel(radio: &Section, channel: &str) -> Result<()> {
    if channel == "auto" {
        return Ok(());
    }
    // Before 21.02 the band was only visible in `hwmode`.
    let band = radio.get("band").unwrap_or(match radio.get("hwmode") {
        Some("11a") => "5g",
        Some(_) => "2g",
        None => "",
    });
    let n: u16 = channel
        .parse()
        .map_err(|_| Error::Usage(format!("{channel:?} is not a channel or `auto`")))?;
    let ok = match band {
        "2g" => (1..=14).contains(&n),
        "5g" => {
            (36..=64).contains(&n) && n.is_multiple_of(4)
                || (100..=144).contains(&n) && n.is_multiple_of(4)
                || (149..=177).contains(&n) && n % 4 == 1
        }
        "6g" => (1..=233).contains(&n) && n % 4 == 1 || n == 2,
        _ => (1..=233).contains(&n),
    };
    if ok {
        return Ok(());
    }
    Err(Error::Usage(format!(
        "{} works in the {band} band, which has no channel {n}",
        radio.name
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_names_and_channels() {
        assert!(check_key("12345678").is_ok() && check_key(&"x".repeat(63)).is_ok());
        for bad in ["1234567", "passwört", "1234567\n", &"a".repeat(64)] {
            assert!(check_key(bad).is_err(), "{bad:?}");
        }
        assert!(check_ssid("客廳").is_ok() && check_ssid(&"客".repeat(11)).is_err());
        let radio = |band: &str| Section {
            options: [("band".to_string(), vec![band.to_string()])].into(),
            ..Default::default()
        };
        for (band, channel, ok) in [
            ("2g", "11", true),
            ("2g", "36", false),
            ("5g", "36", true),
            ("5g", "149", true),
            ("5g", "37", false),
            ("6g", "5", true),
            ("5g", "auto", true),
            ("5g", "x", false),
        ] {
            assert_eq!(
                check_channel(&radio(band), channel).is_ok(),
                ok,
                "{band} {channel}"
            );
        }
    }
}
