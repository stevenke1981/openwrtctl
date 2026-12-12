//! `audit`: what is risky, and `audit fix`: repair what has one right answer.
use super::checks;
use super::facts::Facts;
use super::finding::{Finding, Selection, render};
use super::fix;
use super::zones::Zones;
use crate::config::parse_network;
use crate::context::Ctx;
use crate::error::Result;
use crate::firmware::releases::Releases;
use crate::outcome::Outcome;
use crate::router::Router;
use serde_json::json;

#[derive(Debug, clap::Args)]
#[command(args_conflicts_with_subcommands = true)]
pub struct Args {
    #[command(flatten)]
    items: Items,
    #[command(subcommand)]
    action: Option<Action>,
}

#[derive(Debug, Clone, Default, clap::Args)]
pub struct Items {
    /// Only these items or groups (release, firewall, sign-in, wifi, services)
    #[arg(long, value_name = "LIST", value_delimiter = ',')]
    only: Vec<String>,
    /// Leave out these items or groups
    #[arg(long, value_name = "LIST", value_delimiter = ',')]
    skip: Vec<String>,
}

#[derive(Debug, clap::Subcommand)]
enum Action {
    /// Repair what has one right answer, after showing it and asking
    Fix {
        #[command(flatten)]
        items: Items,
        /// Only show what would change
        #[arg(long)]
        dry_run: bool,
    },
}

pub fn run(ctx: &Ctx, args: &Args) -> Result<Outcome> {
    run_with(ctx, args, &checks::fetch_releases)
}

type Fetch<'a> = &'a dyn Fn() -> Result<Releases>;

pub fn run_with(ctx: &Ctx, args: &Args, releases: Fetch) -> Result<Outcome> {
    match &args.action {
        None => {
            let selection = Selection::new(&args.items.only, &args.items.skip)?;
            let audit = audit(ctx, ctx.router.as_ref(), &selection, releases)?;
            Ok(outcome(&audit.findings))
        }
        Some(Action::Fix { items, dry_run }) => {
            let selection = Selection::new(&items.only, &items.skip)?;
            fix::run(ctx, &selection, *dry_run, releases)
        }
    }
}

pub struct Audit {
    pub facts: Facts,
    pub zones: Result<Zones, String>,
    pub findings: Vec<Finding>,
}

pub fn audit(ctx: &Ctx, router: &dyn Router, items: &Selection, releases: Fetch) -> Result<Audit> {
    // A typo in the configuration must not turn into "nothing unexpected".
    for network in &ctx.config.security.allowed_networks {
        parse_network(network)?;
    }
    let facts = Facts::load(router)?;
    let zones = Zones::new(&facts);
    let findings = checks::run(&facts, &zones, &ctx.config.security, items, releases);
    Ok(Audit {
        facts,
        zones,
        findings,
    })
}

pub fn exit(findings: &[Finding]) -> u8 {
    u8::from(findings.iter().any(Finding::counts))
}

fn outcome(findings: &[Finding]) -> Outcome {
    Outcome::new(json!({ "findings": findings }), render(findings)).with_exit(exit(findings))
}

#[cfg(test)]
#[path = "audit_tests.rs"]
mod tests;
