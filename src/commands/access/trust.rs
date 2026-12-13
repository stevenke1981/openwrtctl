use super::known_hosts::{Key, KnownHosts};
use crate::config::{Config, Transport};
use crate::context::Ctx;
use crate::error::{Error, Result};
use crate::outcome::Outcome;
use crate::router::http::{address, host_port, url};
use crate::router::ssh_target::{Destination, ssh_program};
use crate::router::tls::{self, Pins};
use serde_json::json;
use std::time::Duration;

/// Compare the fingerprint with what the router itself shows, for example over a cable:
/// `dropbearkey -y -f /etc/dropbear/dropbear_ed25519_host_key`.
#[derive(Debug, clap::Args)]
pub struct Args {
    /// Replace the identity that was trusted before, after the router was reinstalled
    #[arg(long)]
    pub reset: bool,
}

pub fn run(ctx: &Ctx, args: &Args) -> Result<Outcome> {
    match ctx.config.router.transport {
        Transport::Ssh => {
            let destination = Destination::new(&ctx.config, ssh_program());
            ssh(ctx, &destination, args.reset)
        }
        Transport::Http => http(ctx, &ctx.config, args.reset, &Pins::standard()?),
        Transport::Local => Ok(Outcome::new(
            json!({"host": null, "keys": [], "changed": false, "file": null}),
            "Nothing to trust: openwrtctl runs on the router itself, without a connection.\n",
        )),
    }
}

fn outcome(host: &str, keys: &[String], file: Option<String>, changed: bool) -> Outcome {
    let what = match changed {
        true => format!("{host} is trusted now: {}\n", keys.join(", ")),
        false => format!("{host} was already trusted: {}\n", keys.join(", ")),
    };
    Outcome::new(
        json!({"host": host, "keys": keys, "changed": changed, "file": file}),
        what,
    )
}

fn different(host: &str, old: &[String], new: &[String]) -> Error {
    Error::IdentityChanged {
        host: host.into(),
        detail: format!(
            "trusted is {}, it now shows {}. If you reinstalled the router, add --reset; \
             otherwise someone may be intercepting the connection",
            old.join(", "),
            new.join(", ")
        ),
    }
}

fn ask(ctx: &Ctx, host: &str, new: &[String], replace: bool) -> Result<()> {
    let keys = new.join(", ");
    if replace {
        eprintln!(
            "openwrtctl: warning: the identity of {host} changed. Go on only if you reinstalled \
             the router or replaced its keys"
        );
        ctx.confirm(&format!(
            "Forget the old identity of {host} and trust {keys}?"
        ))
    } else {
        ctx.confirm(&format!("Trust {keys} as the identity of {host}?"))
    }
}

/// Puts the router's host keys into the user's known hosts.
pub fn ssh(ctx: &Ctx, destination: &Destination, reset: bool) -> Result<Outcome> {
    let host = destination.host.as_str();
    let hosts = KnownHosts::new(destination)?;
    let shown = hosts.scan()?;
    let known = hosts.known()?;
    let names = hosts.fingerprints(&shown)?;
    let conflict = !known.is_empty() && !fits(&known, &shown);
    if !known.is_empty() && !conflict {
        return Ok(outcome(host, &names, None, false));
    }
    if conflict && !reset {
        return Err(different(host, &hosts.fingerprints(&known)?, &names));
    }
    ask(ctx, host, &names, conflict)?;
    if conflict {
        hosts.forget()?;
    }
    let file = hosts.add(&shown)?;
    Ok(outcome(
        host,
        &names,
        Some(file.display().to_string()),
        true,
    ))
}

/// At least one key is the same and no key of the same kind is another one.
fn fits(known: &[Key], shown: &[Key]) -> bool {
    let differs = |s: &Key| known.iter().any(|k| k.kind == s.kind) && !known.contains(s);
    shown.iter().any(|s| known.contains(s)) && !shown.iter().any(differs)
}

/// Remembers the router's certificate.
pub fn http(ctx: &Ctx, config: &Config, reset: bool, pins: &Pins) -> Result<Outcome> {
    let url = url(config)?;
    let host = host_port(&url);
    if url.scheme() == "http" {
        return Err(Error::failed(format!(
            "{url} has no certificate: use https:// to be able to check the router's identity"
        )));
    }
    if config.http.verify {
        return Err(Error::failed(
            "http.verify is true: the system's certificate authorities decide, there is nothing \
             to trust here",
        ));
    }
    let (name, port) = address(&url);
    let timeout = Duration::from_secs(config.router.connect_timeout_secs.max(1));
    let shown = tls::learn(&name, port, timeout)?;
    let label = |pin: &str| vec![format!("SHA-256 {pin}")];
    let known = pins.get(&host)?;
    match &known {
        Some(k) if *k == shown => return Ok(outcome(&host, &label(&shown), None, false)),
        Some(k) if !reset => return Err(different(&host, &label(k), &label(&shown))),
        _ => {}
    }
    ask(ctx, &host, &label(&shown), known.is_some())?;
    pins.replace(&host, &shown)?;
    let file = pins.file().display().to_string();
    Ok(outcome(&host, &label(&shown), Some(file), true))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn on_the_router_there_is_nothing_to_trust() {
        let router = crate::testing::FakeRouter::new();
        let mut ctx = router.ctx();
        ctx.config.router.transport = Transport::Local;
        let out = run(&ctx, &Args { reset: true }).unwrap();
        assert!(out.text.contains("Nothing to trust"), "{}", out.text);
        assert_eq!(out.data["changed"], false);
        assert_eq!(router.sent(), []);
    }

    #[test]
    fn one_changed_key_is_a_change() {
        let key = |kind: &str, blob: &str| Key {
            kind: kind.into(),
            blob: blob.into(),
        };
        let known = [key("rsa", "A"), key("ed25519", "B")];
        assert!(fits(&known, &[key("ed25519", "B")]));
        assert!(fits(&known[..1], &[key("rsa", "A"), key("ed25519", "X")]));
        assert!(!fits(&known, &[key("rsa", "A"), key("ed25519", "X")]));
        assert!(!fits(&known, &[key("ecdsa", "C")]));
    }
}
