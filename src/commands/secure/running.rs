//! The rules the router really uses, from `nft list ruleset`. The settings can be right while
//! the firewall is stopped, failed to load or has old rules.
use super::facts::Facts;
use super::finding::quote;
use super::zones::{Policy, Zones};
use crate::model::uci::Section;
use std::collections::BTreeMap;

pub struct Ruleset {
    /// The chains of `table inet fw4`.
    chains: BTreeMap<String, Vec<String>>,
    /// The chains of every other table, as `table <family> <name> chain <name>`.
    others: BTreeMap<String, Vec<String>>,
    fw4: bool,
}

/// The line without quoted texts, which can contain anything.
fn bare(line: &str) -> String {
    line.split('"').step_by(2).collect::<Vec<_>>().join("\"\"")
}

fn has_word(line: &str, words: &[&str]) -> bool {
    bare(line).split_whitespace().any(|w| words.contains(&w))
}

/// The name firewall4 puts into the comment of every rule it writes.
fn rule_name(line: &str) -> Option<&str> {
    line.split_once("comment \"!fw4: ")?.1.strip_suffix('"')
}

impl Ruleset {
    pub fn parse(text: &str) -> Ruleset {
        let mut r = Ruleset {
            chains: BTreeMap::new(),
            others: BTreeMap::new(),
            fw4: false,
        };
        let mut table = String::new();
        let mut chain: Option<String> = None;
        let mut depth = 0usize;
        let mut pending = String::new();
        let header = |line: &str, word: &str| {
            let rest = line.strip_prefix(word)?.strip_suffix(" {")?;
            Some(rest.to_string())
        };
        for line in text.lines() {
            // Long sets go over several lines.
            let line = format!("{pending}{}", line.trim());
            pending.clear();
            let b = bare(&line);
            let (opens, closes) = (b.matches('{').count(), b.matches('}').count());
            if depth == 0 {
                if let Some(name) = header(&line, "table ") {
                    r.fw4 |= name == "inet fw4";
                    table = name;
                    depth = 1;
                }
                continue;
            }
            if depth == 1
                && let Some(name) = header(&line, "chain ")
            {
                let key = match table.as_str() {
                    "inet fw4" => name,
                    _ => format!("table {table} chain {name}"),
                };
                r.map(&key).entry(key.clone()).or_default();
                chain = Some(key);
                depth = 2;
                continue;
            }
            if depth == 2 && chain.is_some() && opens > closes {
                pending = line + " ";
                continue;
            }
            depth = (depth + opens).saturating_sub(closes);
            match &chain {
                _ if depth < 2 => chain = None,
                Some(key) if depth == 2 && !line.is_empty() => {
                    let key = key.clone();
                    r.map(&key).entry(key).or_default().push(line);
                }
                _ => {}
            }
        }
        r
    }

    fn map(&mut self, key: &str) -> &mut BTreeMap<String, Vec<String>> {
        match key.starts_with("table ") {
            true => &mut self.others,
            false => &mut self.chains,
        }
    }

    /// Whether firewall4 has loaded its table.
    pub fn has_fw4(&self) -> bool {
        self.fw4
    }

    fn chain(&self, name: &str) -> &[String] {
        self.chains.get(name).map_or(&[], Vec::as_slice)
    }

    /// `Err` says how the running rules differ from the settings.
    pub fn verify(&self, zones: &Zones, facts: &Facts) -> Result<(), String> {
        let settings = facts
            .config("firewall")
            .known()
            .map_or(&[][..], Vec::as_slice);
        let installed = facts.service_rules.known().map_or(&[][..], Vec::as_slice);
        if !self.fw4 {
            return Err("firewall4 has loaded no rules: the firewall is not running".into());
        }
        let extra = |chain: &str, kinds: &[&str]| {
            let known = names(settings, kinds).chain(names(installed, kinds));
            let known: Vec<String> = known.collect();
            match self.chain(chain).iter().find_map(|l| surplus(l, &known)) {
                Some(extra) => Err(format!(
                    "the running rules have {} in {}, the settings do not",
                    quote(&extra),
                    quote(chain)
                )),
                None => Ok(()),
            }
        };
        // Rules with `src '*'` and redirects of `nat` sections land in the base chains.
        extra("input", &["rule"])?;
        extra("forward", &["rule", "forwarding"])?;
        extra("dstnat", &["redirect", "nat"])?;
        for (chain, wanted) in [
            ("input", zones.default_input),
            ("forward", zones.default_forward),
        ] {
            let rules = self.chain(chain);
            let Some(hook) = rules.iter().find(|l| l.contains(&format!("hook {chain} "))) else {
                return Err(format!(
                    "there is no {chain} filter: the firewall is not running"
                ));
            };
            if wanted != Policy::Accept && hook.contains("policy accept") {
                return Err(format!(
                    "by default, {chain} is accepted, not {}",
                    wanted.name()
                ));
            }
        }
        for z in zones.wan() {
            let name = format!("input_{}", z.name);
            let rules = self.chain(&name);
            let verdict = format!("jump {}_from_{}", z.input.name(), z.name);
            if !rules.contains(&verdict) {
                return Err(format!(
                    "zone {} does not {} input in the running rules",
                    quote(&z.name),
                    z.input.name()
                ));
            }
            extra(&name, &["rule"])?;
            extra(&format!("forward_{}", z.name), &["rule", "forwarding"])?;
            extra(&format!("dstnat_{}", z.name), &["redirect"])?;
        }
        for i in zones.uplinks().filter(|i| !i.device.is_empty()) {
            let device = format!("\"{}\"", i.device);
            for z in zones.of(i).iter().filter(|z| z.by_network(&i.name)) {
                let jump = format!("jump input_{} ", z.name);
                let covered = |l: &String| l.contains(&jump) && l.contains(&device);
                if !self.chain("input").iter().any(covered) {
                    return Err(format!(
                        "the running rules do not know that {} belongs to zone {}",
                        quote(&i.device),
                        quote(&z.name)
                    ));
                }
            }
        }
        Ok(())
    }

    /// Chains with rules that firewall4 did not write itself and that let something in or send it
    /// elsewhere. Those that only reject do no harm. miniupnpd has its own audit item.
    pub fn custom(&self) -> Vec<String> {
        let own = |l: &str| {
            rule_name(l).is_some()
                || ["accept_", "reject_", "drop_"]
                    .iter()
                    .any(|v| l.strip_prefix("jump ").is_some_and(|r| r.starts_with(v)))
                || bare(l).ends_with("jump handle_reject")
                || l.starts_with("type ")
        };
        const OPENS: &[&str] = &[
            "accept", "dnat", "redirect", "jump", "goto", "queue", "tproxy",
        ];
        self.chains
            .iter()
            .filter(|(chain, _)| !chain.starts_with("upnp"))
            .filter(|(_, rules)| {
                rules
                    .iter()
                    .any(|l| !own(l) && has_word(l, OPENS) && !bare(l).contains("jump upnp"))
            })
            .map(|(chain, _)| chain.clone())
            .collect()
    }

    /// Chains of other tables that send connections elsewhere, such as the port forwards of
    /// Docker. firewall4 accepts every forwarded connection once any port forward exists, so
    /// these can open ports that no setting shows. An `accept` there cannot: a connection still
    /// has to pass the chains of firewall4 on the same hook.
    pub fn outside(&self) -> Vec<String> {
        const MOVES: &[&str] = &["dnat", "redirect", "tproxy", "xt", "helper"];
        let moves = |l: &String| has_word(l, MOVES) && !l.starts_with("type ");
        let chains = self.others.iter();
        chains
            .filter(|(_, rules)| rules.iter().any(moves))
            .map(|(chain, _)| chain.clone())
            .collect()
    }
}

/// Comments firewall4 would give to the sections of these types.
fn names<'a>(sections: &'a [Section], kinds: &'a [&str]) -> impl Iterator<Item = String> + 'a {
    let wanted = sections
        .iter()
        .filter(move |s| kinds.contains(&s.kind.as_str()));
    wanted
        .filter(|s| s.flag("enabled") != Some(false))
        .map(|s| match s.get("name") {
            Some(n) if !n.is_empty() => n.to_string(),
            _ if s.kind == "forwarding" => "forwarding".into(),
            _ => "@".into(),
        })
}

/// The name of a rule that lets something in but is not in the settings.
fn surplus(line: &str, known: &[String]) -> Option<String> {
    let name = rule_name(line)?;
    let opens =
        has_word(line, &["accept", "dnat", "redirect"]) || line.contains(" jump accept_to_");
    let generated = matches!(
        name,
        "Accept port redirections"
            | "Accept port forwards"
            | "Accept traffic from loopback"
            | "Handle inbound flows"
            | "Handle forwarded flows"
    );
    let found = known.iter().any(|k| match k.as_str() {
        "@" => name.starts_with('@') || name.starts_with("cfg"),
        "forwarding" => name.starts_with("Accept ") && name.ends_with("forwarding"),
        k => k == name || name.strip_suffix(" (reflection)") == Some(k),
    });
    // nft cuts long comments.
    let cut = name.len() > 60
        && known
            .iter()
            .any(|k| k.starts_with(&name[..name.floor_char_boundary(60)]));
    (opens && !generated && !found && !cut).then(|| name.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::secure::fixtures::{RULESET, router};

    fn check(ruleset: &str) -> Result<(), String> {
        let facts = Facts::load(&router()).unwrap();
        let zones = Zones::new(&facts).unwrap();
        Ruleset::parse(ruleset).verify(&zones, &facts)
    }

    #[test]
    fn the_default_rules_match_the_default_settings() {
        check(RULESET).unwrap();
        assert!(Ruleset::parse(RULESET).custom().is_empty());
    }

    #[test]
    fn differences_are_found() {
        for (from, to, why) in [
            ("jump reject_from_wan", "jump accept_from_wan", "zone"),
            (
                "priority filter; policy drop;",
                "priority filter; policy accept;",
                "default",
            ),
            ("\"eth1\", \"pppoe-wan\"", "\"eth1\"", "pppoe-wan"),
            ("!fw4: Allow-Ping", "!fw4: Old SSH", "Old SSH"),
            ("hook input", "hook output", "not running"),
        ] {
            assert!(RULESET.contains(from), "{from}");
            let e = check(&RULESET.replace(from, to)).unwrap_err();
            assert!(e.contains(why), "{from}: {e}");
        }
        assert!(check("").is_err());
    }

    #[test]
    fn rules_for_every_zone_are_in_the_base_chains() {
        for (chain, rule) in [
            (
                "input",
                "tcp dport 22 counter accept comment \"!fw4: Allow-SSH\"",
            ),
            (
                "forward",
                "tcp dport 80 accept comment \"!fw4: Web anywhere\"",
            ),
            (
                "dstnat",
                "tcp dport 8080 dnat ip to 192.0.2.5:80 comment \"!fw4: Cam\"",
            ),
        ] {
            let marker = format!("\tchain {chain} {{\n");
            let text = match RULESET.contains(&marker) {
                true => RULESET.replace(&marker, &format!("{marker}\t\t{rule}\n")),
                false => RULESET.replacen(
                    "\tchain handle_reject",
                    &format!("{marker}\t\t{rule}\n\t}}\n\n\tchain handle_reject"),
                    1,
                ),
            };
            let e = check(&text).unwrap_err();
            assert!(e.contains(&format!("\"{chain}\"")), "{chain}: {e}");
        }
    }

    #[test]
    fn other_tables_do_not_mix_with_firewall4() {
        let accept = "table inet filter {\n\tchain input {\n\t\ttype filter hook input \
            priority filter; policy accept;\n\t\ttcp dport 22 accept\n\t}\n}\n";
        let text = format!("{accept}{RULESET}");
        check(&text).unwrap();
        let parsed = Ruleset::parse(&text);
        assert!(parsed.custom().is_empty() && parsed.outside().is_empty());

        let docker = "table ip nat {\n\tset s {\n\t\telements = { 1,\n 2 }\n\t}\n\
            \tchain DOCKER {\n\t\tiifname != \"docker0\" tcp dport 8080 \
            dnat to 172.17.0.2:80\n\t}\n}\n";
        let parsed = Ruleset::parse(&format!("{RULESET}{docker}"));
        assert_eq!(parsed.outside(), ["table ip nat chain DOCKER"]);
        assert!(check(&format!("{docker}{RULESET}")).is_ok());
        let e = check(docker).unwrap_err();
        assert!(e.contains("not running"), "{e}");
    }

    #[test]
    fn custom_rules_that_open_something() {
        let with = |rule: &str| {
            let marker = "\tchain input_wan {\n";
            let text = RULESET.replace(marker, &format!("{marker}\t\t{rule}\n"));
            Ruleset::parse(&text).custom()
        };
        assert_eq!(
            with("tcp dport 8443 counter packets 0 bytes 0 accept"),
            ["input_wan"]
        );
        assert_eq!(with("tcp dport { 1,\n 2 } accept"), ["input_wan"]);
        assert_eq!(with("jump my_rules"), ["input_wan"]);
        assert!(with("ip saddr 192.0.2.1 drop comment \"accept\"").is_empty());
    }
}
