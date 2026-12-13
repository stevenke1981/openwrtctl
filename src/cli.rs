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
    // As an MCP server, stdout carries the protocol and nothing else.
    let stdout = !matches!(cli.command, Command::Mcp(_));
    match execute(&cli) {
        Ok(o) => {
            match (stdout, cli.json) {
                (false, _) => {}
                (true, true) => print(&json(&o.data)),
                (true, false) => print(&o.text),
            }
            ExitCode::from(o.exit)
        }
        Err(e) => {
            if cli.json && stdout {
                print(&json(&e.to_json()));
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

/// Pretty JSON in which characters that can change what a terminal shows are escaped: serde
/// escapes only the C0 controls. They can appear only inside strings, where `\uXXXX` means
/// the same character.
fn json(value: &serde_json::Value) -> String {
    let hidden = |c: char| {
        matches!(c, '\u{7f}'..='\u{9f}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{2069}' | '\u{feff}')
    };
    let mut text = String::new();
    for c in format!("{value:#}").chars() {
        match hidden(c) {
            true => text += &format!("\\u{:04x}", u32::from(c)),
            false => text.push(c),
        }
    }
    text + "\n"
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
    fn json_output_hides_terminal_controls_but_keeps_the_value() {
        let value = serde_json::json!({"ssid": "a\u{9b}2J\u{202e}b\u{1b}c 客"});
        let text = json(&value);
        assert!(
            text.is_ascii()
                || !text
                    .chars()
                    .any(|c| matches!(c, '\u{9b}' | '\u{202e}' | '\u{1b}'))
        );
        assert!(
            text.contains("\\u009b") && text.contains("\\u202e"),
            "{text}"
        );
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&text).unwrap(),
            value
        );
        assert!(text.contains('客'));
    }

    #[test]
    fn the_command_line_is_consistent() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }
}
