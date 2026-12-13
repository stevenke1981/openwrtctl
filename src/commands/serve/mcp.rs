//! `mcp`: a Model Context Protocol server on stdio that offers the read-only commands as tools.
//!
//! The tools are not written out: [`tools`] reads the command line definition (clap), so a
//! command has one definition for the command line and for its tool. Every call runs on a
//! connection that refuses writes, whatever the command does.
mod input;
mod protocol;
mod scrub;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_safety;
#[cfg(test)]
mod tests_serve;
#[cfg(test)]
mod tests_tools;
mod tools;

use crate::context::Ctx;
use crate::error::Result;
use crate::outcome::Outcome;
use std::io::IsTerminal;

#[derive(Debug, clap::Args)]
pub struct Args {}

/// Serves until the client closes stdin and then ends the process itself: `cli` would print
/// the result (`--json` prints it as JSON) and stdout must carry nothing but protocol messages.
/// The server is dropped first, so that a connection can sign out.
pub fn run(ctx: &Ctx, _args: &Args) -> Result<Outcome> {
    let code = match serve_stdio(ctx) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("openwrtctl: {}", crate::outcome::safe(&e.to_string()));
            e.exit_code()
        }
    };
    std::process::exit(i32::from(code))
}

fn serve_stdio(ctx: &Ctx) -> Result<()> {
    // A connection of its own, signed in once for the whole session; `Server` makes it
    // read-only.
    let ctx = Ctx::new(ctx.config.clone(), false, true)?;
    let mut server = protocol::Server::new(ctx);
    if std::io::stdin().is_terminal() {
        eprintln!(
            "openwrtctl mcp: waiting for JSON-RPC messages on stdin. This is a protocol server \
             for MCP clients, see docs/mcp.md."
        );
    }
    // Read on a thread of its own, which needs an input it can take along.
    let stdin = std::io::BufReader::new(std::io::stdin());
    let stdout = std::io::stdout().lock();
    server.serve(stdin, stdout)?;
    Ok(())
}
