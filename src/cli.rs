use crate::commands::{self, Command};
use crate::config::Config;
use crate::context::Ctx;
use crate::error::Result;
use crate::outcome::{Outcome, safe};
use clap::Parser;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Debug, Parser)]
#[command(name = "openwrtctl", version, about, max_term_width = 100)]
pub struct Cli {
    /// Print the result as JSON
    #[arg(long, global = true)]
    pub json: bool,
    /// Configuration file
    #[arg(long, global = true, value_name = "FILE")]
    pub config: Option<PathBuf>,
    /// Answer every confirmation with yes
    #[arg(short, long, global = true)]
    pub yes: bool,
    /// Never ask for anything; exit with status 3 instead
    #[arg(long, global = true)]
    pub no_input: bool,
    #[command(subcommand)]
    pub command: Command,
}

pub fn main() -> ExitCode {
    let cli = Cli::parse();
    match execute(&cli) {
        Ok(o) => {
            if cli.json {
                print(&format!("{:#}\n", o.data));
            } else {
                print(&o.text);
            }
            ExitCode::from(o.exit)
        }
        Err(e) => {
            if cli.json {
                print(&format!("{:#}\n", e.to_json()));
            }
            eprintln!("openwrtctl: {}", safe(&e.to_string()));
            ExitCode::from(e.exit_code())
        }
    }
}

fn execute(cli: &Cli) -> Result<Outcome> {
    let file = cli.config.as_deref();
    let config = match cli.command {
        Command::Setup(_) | Command::Config(_) => Config::load_or_new(file)?,
        _ => Config::load(file)?,
    };
    commands::run(&Ctx::new(config, cli.yes, cli.no_input)?, &cli.command)
}

/// Like `print!`, but a closed pipe (`openwrtctl ... | head`) is not a crash.
fn print(text: &str) {
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(text.as_bytes()).and_then(|()| out.flush());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_command_line_is_consistent() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }
}
