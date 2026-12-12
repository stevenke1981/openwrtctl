//! What this connection depends on.
use super::Plan;
use crate::commands::secure::facts::{output, required, script};
use crate::commands::secure::finding::quote;
use crate::commands::secure::logins::{self, How};
use crate::commands::secure::zones::tunnel_device;
use crate::error::Result;
use crate::model::list;
use crate::model::uci::Section;
use crate::router::{Call, Exec};
use std::net::IpAddr;

/// A VPN bridged into the local network looks local but comes in through the internet side. Its
/// running connection would even survive the change, and only the next one fail.
pub fn bridged_vpn(p: &Plan, device: &str) -> Result<Option<String>> {
    let call = Call::read("network.device", "status").arg("name", device);
    let answer = required(p.ctx.router.call(&call))?;
    let Some(status) = answer.known() else {
        return Ok(Some(format!(
            "it cannot be ruled out that this connection uses a VPN: {}",
            answer.reason()
        )));
    };
    let mut members = list(status, "bridge-members")
        .iter()
        .filter_map(|m| m.as_str());
    Ok(members.find(|m| tunnel_device(m)).map(|m| {
        format!(
            "the local network includes the VPN device {}, which may need an open port",
            quote(m)
        )
    }))
}

/// Proves that this computer is not connected through the router's Wi-Fi.
pub fn wired(p: &Plan, all: &[Section], client: Option<IpAddr>) -> Result<Result<(), String>> {
    let router = p.ctx.router.as_ref();
    let unsure = |why: &str| {
        Ok(Err(format!(
            "this computer may be connected through this Wi-Fi ({why}); use a cable"
        )))
    };
    let Some(client) = client.map(|c| c.to_canonical()) else {
        return unsure("its address is not known");
    };
    let joined = |s: &Section| {
        s.kind == "wifi-iface"
            && s.flag("disabled") != Some(true)
            && (!matches!(s.get("mode"), None | Some("ap")) || s.flag("wds") == Some(true))
    };
    if all.iter().any(joined) {
        return unsure("the router is linked to other access points");
    }
    let neighbour = Exec::read(["ip", "neigh", "show", &client.to_string()]);
    let table = output(router, &neighbour)?;
    let mac = table.known().and_then(|t| {
        let mut words = t.split_whitespace().skip_while(|w| *w != "lladdr");
        words.nth(1).map(str::to_lowercase)
    });
    let Some(mac) = mac else {
        return unsure("its hardware address is not known");
    };
    let status = required(router.call(&Call::read("network.wireless", "status")))?;
    let Some(status) = status.known().and_then(|s| s.as_object()) else {
        return unsure("the Wi-Fi state is not readable");
    };
    for radio in status.values() {
        for i in list(radio, "interfaces") {
            let Some(name) = i["ifname"].as_str() else {
                continue;
            };
            let call = Call::read(format!("hostapd.{name}"), "get_clients");
            let clients = required(router.call(&call))?;
            let Some(clients) = clients.known().and_then(|c| c["clients"].as_object()) else {
                return unsure("the list of its devices is not readable");
            };
            if clients.keys().any(|m| m.to_lowercase() == mac) {
                return Ok(Err(
                    "this computer is connected through this router's Wi-Fi; use a cable".into(),
                ));
            }
        }
    }
    Ok(Ok(()))
}

pub const CONNECTION: &str = r#"printf '%s\n' "$SSH_CONNECTION""#;

/// A key is installed, and the router's log says that this very connection used one.
pub fn signed_in_with_key(p: &Plan) -> Result<Result<(), String>> {
    let no = |why: &str| Ok(Err(why.to_string()));
    let keys = p.facts.root_keys.known();
    if keys.is_none_or(|k| k.is_empty()) {
        return no("no SSH key is installed; without one you could not sign in any more");
    }
    let Some(session) = p.facts.session.known() else {
        return no("this connection cannot be inspected");
    };
    if session.transport != "ssh" {
        return no("this connection does not use SSH, so it does not prove that your key works");
    }
    if session.user != "root" {
        return no("this connection is not signed in as root");
    }
    let end = output(p.ctx.router.as_ref(), &script(CONNECTION))?;
    let end = end.known().map_or("", String::as_str);
    let mut words = end.split_whitespace();
    let address: Option<IpAddr> = words.next().and_then(|a| a.parse().ok());
    let port: Option<u16> = words.next().and_then(|w| w.parse().ok());
    let (Some(address), Some(port)) = (address, port) else {
        return no("the router does not say which connection this is");
    };
    let log = p.facts.log.known().map_or(&[][..], Vec::as_slice);
    let logins = logins::parse(log);
    let mine = logins.iter().rev().find(|l| {
        let same = l.address.map(|a| a.to_canonical()) == Some(address.to_canonical());
        l.accepted && same && l.port == Some(port)
    });
    match mine {
        Some(l) if l.how == How::Key && l.user == "root" => Ok(Ok(())),
        Some(_) => no("this connection was signed in without a key; set up your key first"),
        None => no("the log does not show that this connection used a key"),
    }
}
