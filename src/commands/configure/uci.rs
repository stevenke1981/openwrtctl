use super::change::{self, DryRun, is_secret, shown};
use crate::apply::{ChangeSet, UciOp, UciValue};
use crate::context::Ctx;
use crate::error::{Error, Result};
use crate::model::uci::{self, Section};
use crate::outcome::{Outcome, safe};
use crate::router::Call;
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;

#[derive(Debug, clap::Args)]
pub struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, clap::Subcommand)]
enum Command {
    /// Show settings; passwords and keys are hidden
    Show {
        /// CONFIG[.SECTION[.OPTION]]; a section can also be given as @TYPE[INDEX]
        path: Option<String>,
        /// Print passwords and keys
        #[arg(long)]
        show_secrets: bool,
    },
    /// Set options, or create a section with CONFIG.SECTION=TYPE
    Set {
        /// CONFIG.SECTION.OPTION=VALUE; without =VALUE it is asked for
        #[arg(required = true)]
        paths: Vec<String>,
        /// Read the values that are left out from stdin, one per line
        #[arg(long)]
        values_stdin: bool,
        #[command(flatten)]
        dry: DryRun,
    },
    /// Add values to a list
    AddList {
        /// CONFIG.SECTION.OPTION=VALUE
        #[arg(required = true)]
        paths: Vec<String>,
        #[command(flatten)]
        dry: DryRun,
    },
    /// Remove values from a list
    DelList {
        /// CONFIG.SECTION.OPTION=VALUE
        #[arg(required = true)]
        paths: Vec<String>,
        #[command(flatten)]
        dry: DryRun,
    },
    /// Delete options or whole sections
    Delete {
        /// CONFIG.SECTION[.OPTION]
        #[arg(required = true)]
        paths: Vec<String>,
        #[command(flatten)]
        dry: DryRun,
    },
    /// Show changes that somebody staged but did not save
    Changes,
}

#[derive(Debug, Clone, PartialEq)]
struct Path {
    config: String,
    section: Option<String>,
    option: Option<String>,
}

impl Path {
    fn parse(text: &str) -> Result<Self> {
        let mut parts = text.split('.').map(str::to_string);
        let path = Path {
            config: parts.next().unwrap_or_default(),
            section: parts.next(),
            option: parts.next(),
        };
        let empty = |s: &Option<String>| s.as_ref().is_some_and(String::is_empty);
        let bad = path.config.is_empty() || empty(&path.section) || empty(&path.option);
        if bad || parts.next().is_some() {
            return Err(Error::Usage(format!(
                "{text:?} is not a path such as network.lan.proto"
            )));
        }
        Ok(path)
    }
}

/// Loaded configurations, so that `@rule[3]` becomes the stable name once, before any change.
struct Loaded<'a> {
    ctx: &'a Ctx,
    configs: BTreeMap<String, Vec<Section>>,
}

impl<'a> Loaded<'a> {
    fn new(ctx: &'a Ctx) -> Self {
        Loaded {
            ctx,
            configs: BTreeMap::new(),
        }
    }
    fn find(&mut self, config: &str, section: &str) -> Result<Option<Section>> {
        if !self.configs.contains_key(config) {
            let s = uci::load(&self.ctx.router, config).map_err(|e| no_config(e, config))?;
            self.configs.insert(config.to_string(), s);
        }
        Ok(find(&self.configs[config], section)?.cloned())
    }
    fn need(&mut self, config: &str, section: &str) -> Result<Section> {
        self.find(config, section)?
            .ok_or_else(|| Error::failed(format!("there is no section {config}.{section}")))
    }
}

fn no_config(e: Error, config: &str) -> Error {
    match e.is_missing() {
        true => Error::failed(format!("the router has no configuration {config:?}")),
        false => e,
    }
}

fn find<'a>(sections: &'a [Section], section: &str) -> Result<Option<&'a Section>> {
    let Some(rest) = section.strip_prefix('@') else {
        return Ok(sections.iter().find(|s| s.name == section));
    };
    let (kind, index) = rest
        .strip_suffix(']')
        .and_then(|r| r.split_once('['))
        .and_then(|(k, i)| Some((k, i.parse::<i64>().ok()?)))
        .ok_or_else(|| Error::Usage(format!("{section:?} is not a section such as @rule[0]")))?;
    let same: Vec<&Section> = sections.iter().filter(|s| s.kind == kind).collect();
    let index = match index < 0 {
        true => index.saturating_add(same.len() as i64),
        false => index,
    };
    let index = usize::try_from(index).ok();
    Ok(index.and_then(|i| same.get(i).copied()))
}

pub fn run(ctx: &Ctx, args: &Args) -> Result<Outcome> {
    let (dry, title, ops, warnings) = match &args.command {
        Command::Show { path, show_secrets } => return show(ctx, path.as_deref(), *show_secrets),
        Command::Changes => return changes(ctx),
        Command::Set {
            paths,
            values_stdin,
            dry,
        } => {
            let (ops, warnings) = set(ctx, paths, *values_stdin)?;
            (dry, "Change settings", ops, warnings)
        }
        Command::AddList { paths, dry } => {
            (dry, "Extend lists", edit_lists(ctx, paths, true)?, vec![])
        }
        Command::DelList { paths, dry } => {
            (dry, "Shorten lists", edit_lists(ctx, paths, false)?, vec![])
        }
        Command::Delete { paths, dry } => (dry, "Delete settings", delete(ctx, paths)?, vec![]),
    };
    change::run(ctx, *dry, ChangeSet::new(title, ops), &warnings)
}

fn set(ctx: &Ctx, paths: &[String], stdin: bool) -> Result<(Vec<UciOp>, Vec<String>)> {
    let mut loaded = Loaded::new(ctx);
    let (mut ops, mut warnings) = (vec![], vec![]);
    let mut created: Vec<(String, String)> = vec![];
    for text in paths {
        // The text can contain a secret, so messages only repeat the part before the `=`.
        let (shown, value) = match text.split_once('=') {
            Some((p, v)) => (p, Some(v.to_string())),
            None => (text.as_str(), None),
        };
        let path = Path::parse(shown)?;
        let no_option = || Error::Usage(format!("{shown:?} names no option"));
        let section = path.section.ok_or_else(no_option)?;
        let config = path.config;
        let Some(option) = path.option else {
            let kind = value.filter(|v| !v.is_empty()).ok_or_else(no_option)?;
            match loaded.find(&config, &section)? {
                Some(s) if s.kind == kind => {}
                Some(s) => {
                    return Err(Error::failed(format!(
                        "{config}.{section} exists already with the type {}",
                        s.kind
                    )));
                }
                None => {
                    ops.push(UciOp::add(&config, &kind, Some(&section), vec![]));
                    created.push((config, section));
                }
            }
            continue;
        };
        let name = match created.contains(&(config.clone(), section.clone())) {
            true => section,
            false => loaded.need(&config, &section)?.name,
        };
        let value = match value {
            Some(v) if v.is_empty() => {
                return Err(Error::Usage(format!(
                    "{shown:?} has no value; use `uci delete` to remove an option"
                )));
            }
            Some(v) => {
                if is_secret(&option) {
                    warnings.push(format!(
                        "the value of {option} was visible in this computer's process list and may be in the shell history; leave out =VALUE to be asked for it"
                    ));
                }
                v
            }
            None => change::read_secret(ctx, &format!("value of {shown}"), stdin)?,
        };
        ops.push(UciOp::set(&config, &name, &option, value));
    }
    Ok((ops, warnings))
}

fn edit_lists(ctx: &Ctx, paths: &[String], add: bool) -> Result<Vec<UciOp>> {
    let mut loaded = Loaded::new(ctx);
    let mut lists: Vec<((String, String, String), Vec<String>)> = vec![];
    for text in paths {
        let (path, value) = text
            .split_once('=')
            .filter(|(_, v)| !v.is_empty())
            .ok_or_else(|| Error::Usage("a list needs CONFIG.SECTION.OPTION=VALUE".into()))?;
        let Path {
            config,
            section: Some(section),
            option: Some(option),
        } = Path::parse(path)?
        else {
            return Err(Error::Usage(format!("{path:?} names no option")));
        };
        let section = loaded.need(&config, &section)?;
        let key = (config, section.name.clone(), option);
        let at = lists.iter().position(|(k, _)| *k == key);
        let at = at.unwrap_or_else(|| {
            let old = section.options.get(&key.2).cloned().unwrap_or_default();
            lists.push((key, old));
            lists.len() - 1
        });
        let values = &mut lists[at].1;
        match (add, values.iter().any(|v| v == value)) {
            (true, false) => values.push(value.to_string()),
            (true, true) => {}
            (false, true) => values.retain(|v| v != value),
            (false, false) => {
                return Err(Error::failed(format!("{path} does not contain this value")));
            }
        }
    }
    Ok(lists
        .into_iter()
        .map(|((c, s, o), v)| UciOp::set(&c, &s, &o, UciValue::List(v)))
        .collect())
}

fn delete(ctx: &Ctx, paths: &[String]) -> Result<Vec<UciOp>> {
    let mut loaded = Loaded::new(ctx);
    let mut ops = vec![];
    for text in paths {
        if let Some((path, _)) = text.split_once('=') {
            return Err(Error::Usage(format!(
                "{path} is deleted as a whole; leave out =VALUE"
            )));
        }
        let path = Path::parse(text)?;
        let section = path
            .section
            .ok_or_else(|| Error::Usage(format!("{text:?} names no section")))?;
        let s = loaded.need(&path.config, &section)?;
        ops.push(match path.option {
            None => UciOp::remove(&path.config, &s.name),
            Some(o) if s.options.contains_key(&o) => UciOp::unset(&path.config, &s.name, &o),
            Some(_) => return Err(Error::failed(format!("{text} is not set"))),
        });
    }
    Ok(ops)
}

fn show(ctx: &Ctx, path: Option<&str>, secrets: bool) -> Result<Outcome> {
    let mut unreadable = Map::new();
    let mut data = Map::new();
    let mut text = String::new();
    let path = path.map(Path::parse).transpose()?;
    let configs: Vec<String> = match &path {
        Some(p) => vec![p.config.clone()],
        None => {
            let v = ctx.router.call(&Call::read("uci", "configs"))?;
            let names = crate::model::list(&v, "configs").iter();
            names.filter_map(|c| c.as_str().map(Into::into)).collect()
        }
    };
    for config in &configs {
        let mut sections = match uci::load(&ctx.router, config) {
            Ok(s) => s,
            Err(e) if path.is_some() => return Err(no_config(e, config)),
            Err(e) => {
                text += &format!(
                    "# {} could not be read: {}\n",
                    safe(config),
                    safe(&e.to_string())
                );
                unreadable.insert(config.clone(), json!(e.to_string()));
                continue;
            }
        };
        if let Some(Path {
            section: Some(section),
            option,
            ..
        }) = &path
        {
            let mut s = find(&sections, section)?
                .cloned()
                .ok_or_else(|| Error::failed(format!("there is no section {config}.{section}")))?;
            if let Some(o) = option {
                s.options.retain(|k, _| k == o);
                if s.options.is_empty() {
                    return Err(Error::failed(format!("{config}.{section}.{o} is not set")));
                }
            }
            sections = vec![s];
        }
        for s in &mut sections {
            let name = safe(&format!("{config}.{}", s.name));
            text += &format!("{name}={}\n", safe(&s.kind));
            for (o, values) in &mut s.options {
                let value = match secrets {
                    true => safe(&values.join("' '")),
                    false if is_secret(o) => shown(o, values),
                    false => safe(&values.join("' '")),
                };
                text += &format!("{name}.{}='{value}'\n", safe(o));
                if !secrets && is_secret(o) {
                    *values = vec![change::HIDDEN.into()];
                }
            }
        }
        data.insert(config.clone(), json!(sections));
    }
    let exit = u8::from(!unreadable.is_empty());
    let data = json!({"configs": data, "unreadable": unreadable});
    Ok(Outcome::new(data, text).with_exit(exit))
}

fn changes(ctx: &Ctx) -> Result<Outcome> {
    let v = ctx.router.call(&Call::read("uci", "changes"))?;
    let mut all = v["changes"].as_object().cloned().unwrap_or_default();
    let mut text = String::new();
    for (config, list) in &mut all {
        for c in list.as_array_mut().into_iter().flatten() {
            let Some(words) = c.as_array_mut() else {
                continue;
            };
            // [operation, section, option, value]; a section has no option.
            if words.len() > 3 && words[2].as_str().is_some_and(is_secret) {
                words[3] = json!(change::HIDDEN);
            }
            let words: Vec<String> = words
                .iter()
                .map(|w| safe(&w.as_str().map_or_else(|| w.to_string(), Into::into)))
                .collect();
            text += &format!("{}: {}\n", safe(config), words.join(" "));
        }
    }
    if text.is_empty() {
        text = "No staged changes.\n".into();
    }
    Ok(Outcome::new(json!({"changes": Value::Object(all)}), text))
}

#[cfg(test)]
#[path = "uci_tests.rs"]
mod tests;
