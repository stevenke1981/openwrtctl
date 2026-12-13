//! The same steps for every command that changes settings: show old and new, ask, apply.
use crate::apply::ChangeSet;
use crate::apply::plan::{self, Configs};
use crate::context::Ctx;
use crate::error::{Error, Result};
use crate::model::uci::Section;
use crate::outcome::{Outcome, safe};
use serde::Serialize;
use serde_json::json;
use std::io::BufRead;

pub const HIDDEN: &str = "(hidden)";

#[derive(Debug, Clone, Copy, clap::Args)]
pub struct DryRun {
    /// Show what would change and send nothing
    #[arg(long)]
    pub dry_run: bool,
}

/// One difference between the old and the new settings. Secrets are replaced.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Difference {
    /// `network.lan`, or `firewall (new rule)`.
    pub section: String,
    /// `None`: the whole section appears or disappears.
    pub option: Option<String>,
    pub old: Option<String>,
    pub new: Option<String>,
}

/// Whether the value of an option must not be shown, judged by the last word of its name: `key`,
/// `pin`, `pass`, the 802.11r key lists `r0kh` and `r1kh`, or an ending such as `pwd`,
/// `password`, `psk`, `secret`, `token` or `credential`. Public keys (`public_key`, `pubkey`,
/// `hostkey`) are published on purpose and are shown; so are switches such as `PasswordAuth`
/// and timers such as `wpa_group_rekey`. The rest is hidden rather than guessed. The MCP server
/// uses the same rule.
pub fn is_secret(option: &str) -> bool {
    let o = option.to_ascii_lowercase();
    let o = o.trim_end_matches(|c: char| c.is_ascii_digit());
    let Some(last) = o.rsplit(['_', '-']).next() else {
        return false;
    };
    const WORDS: &[&str] = &["key", "pin", "pass", "r0kh", "r1kh"];
    const ENDS: &[&str] = &[
        "pwd",
        "password",
        "passwd",
        "passphrase",
        "pincode",
        "psk",
        "secret",
        "token",
        "credential",
        "credentials",
        "privatekey",
        "presharedkey",
        "apikey",
    ];
    let public = o.contains("public") || o.contains("pubkey") || o.ends_with("hostkey");
    let public = public || o.ends_with("host_key");
    !public && (WORDS.contains(&last) || ENDS.iter().any(|e| o.ends_with(e)))
}

pub fn shown(option: &str, values: &[String]) -> String {
    if is_secret(option) {
        return HIDDEN.into();
    }
    safe(&values.join(", "))
}

/// How people recognise a section: `firewall.cfg0a1234 "Allow-Ping"`.
pub fn label(config: &str, s: &Section) -> String {
    let name = ["name", "ssid", "mac"].iter().find_map(|o| s.get(o));
    match (s.name.is_empty(), name) {
        (true, None) => format!("{config} (new {})", s.kind),
        (true, Some(n)) => format!("{config} (new {} \"{}\")", s.kind, safe(n)),
        (false, Some(n)) if s.anonymous => format!("{config}.{} \"{}\"", s.name, safe(n)),
        _ => format!("{config}.{}", s.name),
    }
}

pub fn differences(before: &Configs, after: &Configs) -> Vec<Difference> {
    let mut all = vec![];
    for (config, new) in after {
        let old = before.get(config).map_or(&[][..], Vec::as_slice);
        for s in old {
            if !new.iter().any(|n| n.name == s.name) {
                all.push(Difference {
                    section: label(config, s),
                    option: None,
                    old: Some(s.kind.clone()),
                    new: None,
                });
            }
        }
        for s in new {
            let empty = Section::default();
            let known = old.iter().find(|o| o.name == s.name);
            let section = label(config, s);
            if known.is_none() {
                all.push(Difference {
                    section: section.clone(),
                    option: None,
                    old: None,
                    new: Some(s.kind.clone()),
                });
            }
            let o = known.unwrap_or(&empty);
            let mut keys: Vec<&String> = o.options.keys().chain(s.options.keys()).collect();
            keys.sort();
            keys.dedup();
            for k in keys {
                let (a, b) = (o.options.get(k), s.options.get(k));
                if a != b {
                    all.push(Difference {
                        section: section.clone(),
                        option: Some(k.clone()),
                        old: a.map(|v| shown(k, v)),
                        new: b.map(|v| shown(k, v)),
                    });
                }
            }
        }
    }
    all
}

pub fn describe(all: &[Difference]) -> String {
    let mut text = String::new();
    for d in all {
        let line = match (&d.option, &d.old, &d.new) {
            (None, _, Some(kind)) => format!("{}: add this {kind}", d.section),
            (None, ..) => format!("{}: remove the whole section", d.section),
            (Some(o), None, Some(new)) => format!("{}.{o}: {new}", d.section),
            (Some(o), Some(old), None) => format!("{}.{o}: {old} -> (removed)", d.section),
            (Some(o), Some(old), Some(new)) => format!("{}.{o}: {old} -> {new}", d.section),
            (Some(_), None, None) => continue,
        };
        text += &format!("  {line}\n");
    }
    text
}

/// Shows the change, asks and applies it. `warnings` are part of the question.
pub fn run(ctx: &Ctx, dry: DryRun, change: ChangeSet, warnings: &[String]) -> Result<Outcome> {
    let before = plan::load(&ctx.router, &change.ops)?;
    let after = plan::plan(&before, &change.ops)?.after;
    let changes = differences(&before, &after);
    let title = safe(&change.title);
    let data = |changed: bool| {
        json!({
            "title": change.title,
            "changed": changed,
            "dry_run": dry.dry_run,
            "changes": changes,
            "warnings": warnings,
        })
    };
    if changes.is_empty() {
        return Ok(Outcome::new(data(false), "Nothing to change.\n"));
    }
    let mut text = format!("{title}\n{}", describe(&changes));
    for w in warnings {
        text += &format!("Warning: {}\n", safe(w));
    }
    if dry.dry_run {
        return Ok(Outcome::new(
            data(false),
            format!("{text}Dry run: nothing was changed.\n"),
        ));
    }
    if ctx.no_input {
        // The text becomes part of an error message, which is one line.
        let line = text.trim_end().replace("\n  ", "; ").replace('\n', ". ");
        ctx.confirm(&format!("{line}. Apply this?"))?;
    } else {
        if !ctx.yes {
            eprint!("{text}");
        }
        ctx.confirm("Apply this?")?;
    }
    if plan::load(&ctx.router, &change.ops)? != before {
        return Err(Error::failed(
            "somebody else changed these settings in the meantime; nothing was changed, try again",
        ));
    }
    ctx.applier.apply(&ctx.router, &change)?;
    let how = ctx
        .applier
        .confirmed()
        .unwrap_or(crate::apply::Confirmed::NewConnection);
    Ok(Outcome::new(
        data(true),
        format!("{text}Applied, {} and read back.\n", how.text()),
    ))
}

/// A secret from stdin (one line) or, without `stdin`, from a hidden prompt.
pub fn read_secret(ctx: &Ctx, what: &str, stdin: bool) -> Result<String> {
    if stdin {
        let mut line = String::new();
        std::io::stdin().lock().read_line(&mut line)?;
        let secret = line.trim_end_matches(['\r', '\n']).to_string();
        if secret.is_empty() {
            return Err(Error::need(format!("no {what} arrived on stdin"), &[what]));
        }
        return Ok(secret);
    }
    if ctx.no_input {
        return Err(Error::need(
            format!(
                "the {what} is missing and nobody can be asked; there is an option to read it from stdin"
            ),
            &[what],
        ));
    }
    let secret = rpassword::prompt_password(format!("{what}: "))?;
    if rpassword::prompt_password(format!("{what} again: "))? != secret {
        return Err(Error::Usage(format!(
            "the two entries of the {what} differ"
        )));
    }
    Ok(secret)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apply::UciOp;
    use crate::testing::FakeRouter;

    fn router() -> FakeRouter {
        FakeRouter::new().uci(
            "wireless",
            &[(
                "w0",
                "wifi-iface",
                json!({"ssid": "a", "key": "old-secret"}),
            )],
        )
    }
    fn change() -> ChangeSet {
        ChangeSet::new(
            "New key",
            vec![UciOp::set("wireless", "w0", "key", "new-secret")],
        )
    }
    const REAL: DryRun = DryRun { dry_run: false };

    /// Applies nothing, but says that a person confirmed it.
    struct ByPerson;

    impl crate::apply::Applier for ByPerson {
        fn apply(&self, _: &dyn crate::router::Router, _: &ChangeSet) -> Result<()> {
            Ok(())
        }
        fn confirmed(&self) -> Option<crate::apply::Confirmed> {
            Some(crate::apply::Confirmed::Person)
        }
    }

    #[test]
    fn it_says_what_confirmed_the_change() {
        let r = router();
        let mut ctx = r.ctx();
        ctx.yes = true;
        let o = run(&ctx, REAL, change(), &[]).unwrap();
        assert!(
            o.text.contains("confirmed over a new connection"),
            "{}",
            o.text
        );
        ctx.applier = Box::new(ByPerson);
        let o = run(&ctx, REAL, change(), &[]).unwrap();
        assert!(
            o.text
                .contains("confirmed by you after a new connection worked"),
            "{}",
            o.text
        );
        assert!(!o.text.contains("over a new connection and"), "{}", o.text);
    }

    #[test]
    fn nothing_is_applied_without_a_confirmation() {
        let r = router();
        let e = run(&r.ctx(), REAL, change(), &["careful".into()]).unwrap_err();
        assert_eq!(e.exit_code(), 3);
        let text = e.to_string();
        assert!(
            text.contains("careful") && text.contains("w0.key: (hidden) -> (hidden)"),
            "{text}"
        );
        assert!(!text.contains("secret") && !text.contains('\n'), "{text}");
        assert!(r.applied().is_empty() && r.writes().is_empty());
    }

    #[test]
    fn a_dry_run_sends_nothing_even_with_yes() {
        let r = router();
        let mut ctx = r.ctx();
        ctx.yes = true;
        let o = run(&ctx, DryRun { dry_run: true }, change(), &[]).unwrap();
        assert!(o.data["dry_run"] == true && !o.data.to_string().contains("secret"));
        assert!(r.applied().is_empty() && r.writes().is_empty());
        run(&ctx, REAL, change(), &[]).unwrap();
        assert_eq!(r.applied(), [change()]);
    }

    #[test]
    fn a_change_by_somebody_else_stops_it() {
        let mut first = true;
        let r = router().handle(move |c| {
            (std::mem::take(&mut first) && c.object == "uci")
                .then(|| Ok(json!({"values": {"w0": {".name": "w0", ".type": "wifi-iface"}}})))
        });
        let mut ctx = r.ctx();
        ctx.yes = true;
        assert!(run(&ctx, REAL, change(), &[]).is_err());
        assert!(r.applied().is_empty());
    }

    #[test]
    fn secrets_are_recognised_and_switches_are_not() {
        for o in [
            "key",
            "key1",
            "password",
            "private_key",
            "preshared_key",
            "psk",
            "sae_password",
            "auth_secret",
            "token",
            "wpa_psk",
            "wps_pin",
            "api_key",
            "priv_key_pwd",
            "priv_key2_pwd",
            "pincode",
            "credential",
            "r0kh",
            "r1kh",
            "key3",
            "Auth-Token",
        ] {
            assert!(is_secret(o), "{o}");
        }
        for o in [
            "PasswordAuth",
            "public_key",
            "ssid",
            "encryption",
            "keepalive",
            "mapping",
            "monkey",
            "key_mgmt",
            "wpa_group_rekey",
            "pubkey",
            "hostkey",
            "ft_psk_generate_local",
            "keyfile",
        ] {
            assert!(!is_secret(o), "{o}");
        }
    }
}
