use super::change::{self, DryRun};
use super::radio::{self, Running};
use super::wifi_guest;
use crate::apply::{ChangeSet, UciOp};
use crate::context::Ctx;
use crate::error::{Error, Result};
use crate::model::uci::{self, Section};
use crate::outcome::{Outcome, safe, table};
use serde_json::json;

#[derive(Debug, clap::Args)]
pub struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, clap::Subcommand)]
enum Command {
    /// Show radios and wireless networks
    Show,
    /// Change a wireless network and its radio
    Set(Set),
    /// Create a guest network that reaches the internet but not the local network
    Guest(wifi_guest::Guest),
}

#[derive(Debug, clap::Args)]
#[command(group(clap::ArgGroup::new("what").required(true).multiple(true)))]
struct Set {
    /// Name of the section (see `wifi show`) or of the network; several networks can share a name
    network: String,
    /// New name of the network
    #[arg(long, group = "what")]
    ssid: Option<String>,
    /// Ask for a new key
    #[arg(long, group = "what")]
    key: bool,
    /// Read the new key from stdin
    #[arg(long, group = "what", conflicts_with = "key")]
    key_stdin: bool,
    #[arg(long, value_enum, group = "what")]
    encryption: Option<Encryption>,
    /// Channel of the radio, or `auto`
    #[arg(long, group = "what")]
    channel: Option<String>,
    /// Two-letter code of the country the router is in; it applies to all radios
    #[arg(long, value_name = "CODE", group = "what")]
    country: Option<String>,
    #[arg(long, group = "what")]
    disable: bool,
    #[arg(long, group = "what", conflicts_with = "disable")]
    enable: bool,
    #[command(flatten)]
    dry: DryRun,
}

#[derive(Debug, Clone, Copy, PartialEq, clap::ValueEnum)]
pub enum Encryption {
    /// WPA3 only
    Sae,
    /// WPA3, and WPA2 for older devices
    SaeMixed,
    /// WPA2 only
    Psk2,
}

impl Encryption {
    pub fn name(self) -> &'static str {
        match self {
            Encryption::Sae => "sae",
            Encryption::SaeMixed => "sae-mixed",
            Encryption::Psk2 => "psk2",
        }
    }
    /// 6 GHz allows nothing older than WPA3.
    pub fn fits(self, radio: &Section) -> Result<()> {
        match radio.get("band") == Some("6g") && self != Encryption::Sae {
            true => Err(Error::Usage(format!(
                "{} (6 GHz) needs --encryption sae",
                radio.name
            ))),
            false => Ok(()),
        }
    }
}

/// Seconds: a radio that has to listen for radar first is silent for a minute.
pub const ROLLBACK: u64 = 180;

pub fn run(ctx: &Ctx, args: &Args) -> Result<Outcome> {
    match &args.command {
        Command::Show => show(ctx),
        Command::Set(a) => set(ctx, a),
        Command::Guest(a) => wifi_guest::run(ctx, a),
    }
}

fn is_open(s: &Section) -> bool {
    matches!(s.get("encryption"), None | Some("none" | "open" | "owe"))
}

fn show(ctx: &Ctx) -> Result<Outcome> {
    let all = uci::load(&ctx.router, "wireless")?;
    let (live, problem) = match radio::running(ctx) {
        Ok(r) => (r, None),
        Err(e) => (vec![], Some(e.to_string())),
    };
    let get = |s: &Section, o: &str| s.get(o).unwrap_or_default().to_string();
    let mut radios = vec![
        ["RADIO", "BAND", "CHANNEL", "WIDTH", "COUNTRY", "STATE"]
            .map(String::from)
            .to_vec(),
    ];
    let mut networks = vec![
        [
            "SECTION",
            "NETWORK NAME",
            "RADIO",
            "MODE",
            "ENCRYPTION",
            "NETWORK",
            "ISOLATED",
            "STATE",
        ]
        .map(String::from)
        .to_vec(),
    ];
    let mut data_radios = vec![];
    let mut data_networks = vec![];
    for s in &all {
        let off = s.flag("disabled") == Some(true);
        let known = |up: bool| match (off, &problem, up) {
            (true, ..) => "off",
            (_, Some(_), _) => "unknown",
            (_, _, true) => "on",
            _ => "not running",
        };
        if s.kind == "wifi-device" {
            let up = live.iter().any(|r| r.radio == s.name && r.radio_up);
            let band = if get(s, "band").is_empty() {
                get(s, "hwmode")
            } else {
                get(s, "band")
            };
            data_radios.push(json!({
                "name": s.name, "band": band, "channel": get(s, "channel"),
                "htmode": get(s, "htmode"), "country": get(s, "country"), "state": known(up),
            }));
            radios.push(vec![
                s.name.clone(),
                band,
                get(s, "channel"),
                get(s, "htmode"),
                get(s, "country"),
                known(up).into(),
            ]);
        } else if s.kind == "wifi-iface" {
            let run = live.iter().find(|r| r.section == s.name);
            let up = run.is_some_and(|r| r.radio_up && !r.device.is_empty());
            let encryption = if is_open(s) {
                "none (open)".into()
            } else {
                get(s, "encryption")
            };
            data_networks.push(json!({
                "section": s.name, "ssid": get(s, "ssid"), "radio": get(s, "device"),
                "mode": get(s, "mode"), "encryption": get(s, "encryption"), "open": is_open(s),
                "network": s.list("network"), "isolate": s.flag("isolate") == Some(true),
                "device": run.map(|r| &r.device), "state": known(up),
            }));
            networks.push(vec![
                s.name.clone(),
                get(s, "ssid"),
                get(s, "device"),
                get(s, "mode"),
                encryption,
                s.list("network").join(" "),
                if s.flag("isolate") == Some(true) {
                    "yes"
                } else {
                    "no"
                }
                .into(),
                known(up).into(),
            ]);
        }
    }
    let mut text = format!("{}\n{}", table(&radios), table(&networks));
    if let Some(p) = &problem {
        text += &format!("The running state could not be read: {}\n", safe(p));
    }
    let data = json!({"radios": data_radios, "networks": data_networks, "state_error": problem});
    Ok(Outcome::new(data, text).with_exit(u8::from(problem.is_some())))
}

/// The section of this name, or all networks of the router with this SSID.
fn find<'a>(all: &'a [Section], name: &str) -> Result<Vec<&'a Section>> {
    let networks = || all.iter().filter(|s| s.kind == "wifi-iface");
    if let Some(s) = networks().find(|s| s.name == name) {
        return Ok(vec![s]);
    }
    let same: Vec<&Section> = networks()
        .filter(|s| s.get("ssid") == Some(name) && s.get("mode") != Some("sta"))
        .collect();
    if same.is_empty() {
        let known: Vec<String> = networks()
            .map(|s| format!("{} ({})", s.name, safe(s.get("ssid").unwrap_or("-"))))
            .collect();
        return Err(Error::failed(format!(
            "there is no wireless network {name:?}; there are {}",
            known.join(", ")
        )));
    }
    Ok(same)
}

fn set(ctx: &Ctx, a: &Set) -> Result<Outcome> {
    let all = uci::load(&ctx.router, "wireless")?;
    let networks = find(&all, &a.network)?;
    let mut radios: Vec<&Section> = vec![];
    for n in &networks {
        let device = n.get("device").unwrap_or_default();
        let radio = all
            .iter()
            .find(|s| s.kind == "wifi-device" && s.name == device);
        let radio = radio.ok_or_else(|| {
            Error::failed(format!("the radio {device:?} of {} does not exist", n.name))
        })?;
        if !radios.contains(&radio) {
            radios.push(radio);
        }
    }
    if let Some(s) = &a.ssid {
        radio::check_ssid(s)?;
    }
    if let Some(e) = a.encryption {
        radios.iter().try_for_each(|r| e.fits(r))?;
    }
    if let Some(c) = &a.channel {
        if radios.len() > 1 {
            let names: Vec<&str> = networks.iter().map(|n| n.name.as_str()).collect();
            return Err(Error::Usage(format!(
                "{:?} runs on several radios, which have different channels; name one of {}",
                a.network,
                names.join(", ")
            )));
        }
        radio::check_channel(radios[0], c)?;
    }
    let country = a.country.as_ref().map(|c| c.to_ascii_uppercase());
    if let Some(c) = &country
        && !(c.len() == 2 && c.bytes().all(|b| b.is_ascii_uppercase()))
    {
        return Err(Error::Usage(format!(
            "{c:?} is not a country code such as DE"
        )));
    }
    let new_key = a.key || a.key_stdin;
    for n in &networks {
        let open = is_open(n);
        if new_key && a.encryption.is_none() && open {
            return Err(Error::Usage(format!(
                "{} is an open network, a key alone does not protect it: add --encryption",
                n.name
            )));
        }
        if a.encryption.is_some() && !new_key && (open || n.get("key").is_none()) {
            return Err(Error::Usage(format!(
                "{} has no key yet: add --key",
                n.name
            )));
        }
    }
    let key = match new_key {
        true => Some(change::read_secret(ctx, "Wi-Fi key", a.key_stdin)?),
        false => None,
    };
    key.as_deref().map(radio::check_key).transpose()?;

    let mut ops = vec![];
    let mut warnings = vec![];
    for n in &networks {
        let mut put = |option: &str, value: &str| {
            ops.push(UciOp::set("wireless", &n.name, option, value));
        };
        if let Some(s) = &a.ssid {
            put("ssid", s);
        }
        if let Some(e) = a.encryption {
            put("encryption", e.name());
        }
        if let Some(k) = &key {
            put("key", k);
        }
        if a.disable {
            put("disabled", "1");
        }
        if a.enable {
            put("disabled", "0");
            if is_open(n) && a.encryption.is_none() {
                warnings.push(format!(
                    "{} has no encryption; everybody nearby can use it",
                    n.name
                ));
            }
        }
    }
    for r in &radios {
        if let Some(c) = &a.channel {
            ops.push(UciOp::set("wireless", &r.name, "channel", c.as_str()));
        }
        if a.enable && r.flag("disabled") == Some(true) {
            ops.push(UciOp::set("wireless", &r.name, "disabled", "0"));
            let others = all.iter().filter(|s| {
                s.get("device") == Some(&r.name)
                    && s.flag("disabled") != Some(true)
                    && !networks.contains(s)
            });
            for o in others {
                warnings.push(format!(
                    "the radio {} starts, and with it {} ({})",
                    r.name,
                    o.name,
                    o.get("ssid").unwrap_or("-")
                ));
            }
        }
    }
    if let Some(c) = &country {
        for r in all.iter().filter(|s| s.kind == "wifi-device") {
            ops.push(UciOp::set("wireless", &r.name, "country", c.as_str()));
        }
    }
    let whole_radio = a.channel.is_some() || country.is_some();
    warnings.extend(own_connection(ctx, |r| {
        country.is_some()
            || networks.iter().any(|n| n.name == r.section)
            || (whole_radio && radios.iter().any(|x| x.name == r.radio))
    }));
    let mut change = ChangeSet::new(format!("Change the wireless network {}", a.network), ops);
    change.rollback_secs = ROLLBACK;
    change::run(ctx, a.dry, change, &warnings)
}

/// A warning when this computer is connected over one of the networks that restart.
pub fn own_connection(ctx: &Ctx, affected: impl Fn(&Running) -> bool) -> Option<String> {
    let devices: Option<Vec<String>> = radio::running(ctx).ok().map(|all| {
        all.into_iter()
            .filter(&affected)
            .map(|r| r.device)
            .collect()
    });
    match devices.and_then(|d| radio::connected_over(ctx, &d)) {
        Some(false) => None,
        Some(true) => Some(format!(
            "THIS COMPUTER IS CONNECTED OVER THIS WI-FI. It has to be back on the network with the new settings within {ROLLBACK} seconds, or the router restores the old ones; a cable is safer"
        )),
        None => Some(format!(
            "if this computer is connected over this Wi-Fi, it has to be back within {ROLLBACK} seconds, or the router restores the old settings"
        )),
    }
}

#[cfg(test)]
#[path = "wifi_tests.rs"]
pub mod tests;
