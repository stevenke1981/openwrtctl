//! Who can sign in to the router and how.
use super::Report;
use super::firewall::ssh_from_wan;
use crate::commands::secure::facts::{Facts, LogLine, Part};
use crate::commands::secure::finding::{Status, quote};
use crate::commands::secure::logins::{self, MANY_FAILURES};
use crate::model::uci::Section;
use std::collections::BTreeMap;

pub fn check(r: &mut Report) {
    accounts(r);
    ssh_password(r);
    match &r.facts.root_keys {
        Part::Known(keys) if keys.is_empty() => {
            r.add(
                "ssh-keys",
                "",
                Status::Info,
                "no SSH key can sign in as root",
                "",
            );
        }
        Part::Known(keys) => {
            let names: Vec<String> = keys.iter().map(|k| quote(k)).collect();
            let found = format!(
                "{} SSH keys can sign in as root: {}",
                keys.len(),
                names.join(", ")
            );
            let todo = "Remove those you do not know from /etc/dropbear/authorized_keys.";
            r.add("ssh-keys", "", Status::Info, found, todo);
        }
        other => r.skip("ssh-keys", other.reason()),
    }
    web(r);
    log(r);
}

fn accounts(r: &mut Report) {
    let all = match &r.facts.accounts {
        Part::Known(a) => a,
        other => {
            r.skip("root-password", other.reason());
            r.skip("accounts", other.reason());
            return;
        }
    };
    for a in all {
        let name = quote(&a.name);
        if a.name == "root" {
            let (status, found) = match a.password.as_str() {
                "empty" => (
                    Status::Fail,
                    "root has no password: everybody on the network is in",
                ),
                "set" => (Status::Pass, "root has a password"),
                "locked" => (Status::Pass, "root cannot sign in with a password"),
                _ => (
                    Status::Skip,
                    "not checked: the state of the password is not readable",
                ),
            };
            let todo = if status == Status::Fail {
                "Run `passwd` on the router."
            } else {
                ""
            };
            r.add("root-password", "", status, found, todo);
            continue;
        }
        if a.password == "empty" {
            let found = format!("account {name} has no password");
            let todo = "Lock the account with `passwd -l` or remove it.";
            r.add("accounts", &a.name, Status::Fail, found, todo);
        }
        if a.uid.parse() == Ok(0u32) {
            let found = format!("account {name} has the same rights as root (uid 0)");
            r.add(
                "accounts",
                &a.name,
                Status::Warn,
                found,
                "Remove it if it is not yours.",
            );
        }
    }
    if !r.has("accounts") {
        let found = "no other account has uid 0 or an empty password";
        r.add("accounts", "", Status::Pass, found, "");
    }
}

/// dropbear sections that are switched on.
pub fn dropbear(facts: &Facts) -> Vec<&Section> {
    let mut all = facts.sections("dropbear", "dropbear");
    all.retain(|s| s.flag("enable") != Some(false));
    all
}

/// Whether a dropbear section accepts passwords, and root's password.
pub fn takes_password(s: &Section) -> (bool, bool) {
    let any = s.flag("PasswordAuth") != Some(false);
    let root = s.flag("RootPasswordAuth") != Some(false) && s.flag("RootLogin") != Some(false);
    (any, any && root)
}

fn ssh_password(r: &mut Report) {
    const ID: &str = "ssh-password";
    let runs = |program: &str| -> Option<bool> {
        let sockets = r.facts.sockets.known()?;
        // Without names nothing can be ruled out.
        let mut tcp = sockets.iter().filter(|s| !s.udp);
        if tcp.clone().any(|s| s.program.is_empty()) {
            return None;
        }
        Some(tcp.any(|s| s.program == program))
    };
    if runs("sshd") == Some(true) {
        let found = "not checked: OpenSSH is running, this audit only knows dropbear's settings";
        let todo = "Set `PasswordAuthentication no` in /etc/ssh/sshd_config when you use keys.";
        r.add(ID, "sshd", Status::Skip, found, todo);
    }
    if let Part::Unreadable(why) = r.facts.config("dropbear") {
        return r.skip(ID, why);
    }
    let saved: Vec<(bool, bool)> = dropbear(r.facts).into_iter().map(takes_password).collect();
    let commands = r.facts.commands.known();
    let running = commands.map(|c| c.get("dropbear").cloned().unwrap_or_default());
    let without = |flag: &str| {
        let all = running.iter().flatten();
        all.filter(|c| !c.iter().any(|w| w == flag)).count() > 0
    };
    let by_settings = saved.iter().any(|(any, _)| *any);
    if by_settings || without("-s") {
        let root = saved.iter().any(|(_, root)| *root) || without("-s") && without("-g");
        let who = if root {
            "root"
        } else {
            "users other than root"
        };
        let (status, place) = match ssh_from_wan(r) {
            Some(true) => (Status::Fail, ", also from the internet"),
            Some(false) => (Status::Warn, ""),
            None => (
                Status::Warn,
                "; whether that works from the internet could not be checked",
            ),
        };
        let todo = if by_settings {
            "Install an SSH key, then set `PasswordAuth` and `RootPasswordAuth` to 0."
        } else {
            "The settings forbid it already: run `service dropbear restart`."
        };
        let found = format!("{who} can sign in over SSH with a password{place}");
        return r.add(ID, "", status, found, todo);
    }
    if r.has(ID) {
        return;
    }
    if runs("sshd").is_none() {
        let why = match &r.facts.sockets {
            Part::Known(_) => "the list of listening services does not name every program".into(),
            other => other.reason(),
        };
        return r.skip(ID, format!("OpenSSH cannot be ruled out: {why}"));
    }
    match (&running, saved.is_empty()) {
        (None, _) => r.skip(ID, r.facts.commands.reason()),
        (Some(_), false) => r.pass(ID, &["dropbear"], "SSH only accepts keys"),
        (Some(_), true) => match runs("dropbear") {
            Some(false) => r.pass(ID, &["dropbear"], "no SSH server is running"),
            _ => r.skip(ID, "no SSH settings, but a server may be running"),
        },
    }
}

/// Ports where uhttpd serves, per section: plain, TLS, redirect.
pub fn uhttpd(facts: &Facts) -> Vec<(&Section, bool, bool, bool)> {
    let sections = facts.sections("uhttpd", "uhttpd").into_iter();
    sections
        .map(|s| {
            let plain = !s.list("listen_http").is_empty();
            let tls = !s.list("listen_https").is_empty();
            (s, plain, tls, s.flag("redirect_https") == Some(true))
        })
        .collect()
}

fn web(r: &mut Report) {
    const ID: &str = "web-https";
    if let Part::Unreadable(why) = r.facts.config("uhttpd") {
        return r.skip(ID, why);
    }
    for (s, plain, tls, redirect) in uhttpd(r.facts) {
        if !plain || tls && redirect {
            continue;
        }
        let found = format!(
            "the web interface ({}) takes sign-ins over http: the password can be read on the way",
            quote(&s.name)
        );
        let todo = match tls {
            true => "Set `redirect_https` to 1.",
            false => "Set `listen_https` and `redirect_https`; the package luci-ssl has the rest.",
        };
        r.add(ID, &s.name, Status::Warn, found, todo);
    }
    const OTHERS: &[&str] = &["nginx", "lighttpd", "caddy", "httpd", "haproxy"];
    match r.facts.sockets.known() {
        None => {
            if !r.has(ID) {
                r.skip(
                    ID,
                    "other web servers cannot be ruled out: no list of listening services",
                );
            }
        }
        Some(sockets) => {
            // Only uhttpd with readable settings is judged above.
            let judged = r.facts.config("uhttpd").known().is_some();
            let mut sockets = sockets.iter().filter(|s| !s.loopback() && !s.udp);
            if let Some(s) = sockets.find(|s| {
                let web = matches!(s.port, 80 | 8080) && !(judged && s.program == "uhttpd");
                OTHERS.contains(&s.program.as_str()) || web
            }) {
                let program = match s.program.as_str() {
                    "" => "an unnamed program".to_string(),
                    p => quote(p),
                };
                let found = format!(
                    "not checked: {program} serves the web on port {}, without settings this \
                     audit knows",
                    s.port
                );
                r.add(ID, "other", Status::Skip, found, "");
            }
        }
    }
    if !r.has(ID) {
        r.pass(
            ID,
            &["uhttpd"],
            "the web interface is off or only takes sign-ins over https",
        );
    }
}

pub fn since(log: &[LogLine]) -> String {
    let first = log.iter().map(|l| l.time_ms).find(|t| *t > 0);
    let time = first.and_then(|t| jiff::Timestamp::from_millisecond(t as i64).ok());
    time.map_or("an unknown time".into(), |t| {
        t.strftime("%Y-%m-%d %H:%M UTC").to_string()
    })
}

fn log(r: &mut Report) {
    let ids = ["sign-in-failures", "sign-in-unexpected"];
    let log = match &r.facts.log {
        Part::Known(l) if !l.is_empty() => l,
        other => {
            let why = match other {
                Part::Known(_) => "the log is empty".to_string(),
                other => other.reason(),
            };
            for id in ids {
                r.skip(id, &why);
            }
            return;
        }
    };
    let start = since(log);
    let logins = logins::parse(log);
    let mut failed: BTreeMap<String, usize> = BTreeMap::new();
    for l in logins.iter().filter(|l| !l.accepted) {
        let from = l
            .address
            .map_or("an unknown address".into(), |a| a.to_string());
        *failed.entry(from).or_default() += 1;
    }
    let total: usize = failed.values().sum();
    if total >= MANY_FAILURES {
        let mut worst: Vec<(String, usize)> = failed.into_iter().collect();
        worst.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
        let worst: Vec<String> = worst
            .iter()
            .take(3)
            .map(|(a, n)| format!("{a} ({n})"))
            .collect();
        let found = format!(
            "{total} failed sign-ins since {start}, most from {}",
            worst.join(", ")
        );
        let todo = "Find out who that is; nothing on the internet should reach the sign-in.";
        r.add(ids[0], "", Status::Warn, found, todo);
    } else {
        let found = format!("{total} failed sign-ins in the log, which starts at {start}");
        r.add(ids[0], "", Status::Pass, found, "");
    }
    for l in logins.iter().filter(|l| l.accepted) {
        let expected = logins::expected(r.security, r.zones.as_ref().ok(), l.address);
        let from = l
            .address
            .map_or("an unknown address".into(), |a| a.to_string());
        if !expected
            && !r
                .findings
                .iter()
                .any(|f| f.id == ids[1] && f.subject == from)
        {
            let found = format!(
                "{} signed in from {from}, which is not expected",
                quote(&l.user)
            );
            let todo = "If that was not you, disconnect the router, reinstall it and change all \
                passwords. Else add the network to `security.allowed_networks`.";
            r.add(ids[1], &from, Status::Fail, found, todo);
        }
    }
    if !r.has(ids[1]) {
        let found =
            format!("no sign-in from an unexpected network since {start}, where the log starts");
        r.add(ids[1], "", Status::Pass, found, "");
    }
}
