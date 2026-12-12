use crate::context::Ctx;
use crate::error::{Error, Result};
use crate::outcome::Outcome;

#[derive(Debug, clap::Args)]
pub struct Args {}

pub fn run(_ctx: &Ctx, _args: &Args) -> Result<Outcome> {
    Err(Error::failed("not implemented yet"))
}
