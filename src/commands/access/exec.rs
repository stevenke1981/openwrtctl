use crate::context::Ctx;
use crate::error::Result;
use crate::outcome::{Outcome, safe};
use crate::router::Exec;
use serde_json::json;
use std::io::IsTerminal;

/// Arguments are passed on as they are; there is no shell. For a pipeline:
/// `openwrtctl exec -- sh -c 'logread | tail'`. The exit status is the one of the program.
#[derive(Debug, clap::Args)]
pub struct Args {
    /// Seconds to wait for the program
    #[arg(long, default_value_t = 60, value_name = "SECS")]
    pub timeout: u64,
    /// Program and arguments
    #[arg(last = true, required = true, value_name = "PROGRAM")]
    pub command: Vec<String>,
}

pub fn run(ctx: &Ctx, args: &Args) -> Result<Outcome> {
    let shown: Vec<String> = args.command.iter().map(|a| shown(a)).collect();
    ctx.confirm(&format!("Run `{}` on the router?", shown.join(" ")))?;
    let out = ctx
        .router
        .exec(&Exec::write(args.command.clone()).timeout(args.timeout))?;
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    if !stderr.is_empty() {
        eprint!("{}", terminal(&stderr, std::io::stderr().is_terminal()));
    }
    let text = terminal(&out.text(), std::io::stdout().is_terminal());
    let data = json!({"exit": out.exit, "stdout": out.text(), "stderr": stderr});
    Ok(Outcome::new(data, text).with_exit(u8::try_from(out.exit).unwrap_or(1)))
}

fn shown(arg: &str) -> String {
    let plain = |c: char| c.is_alphanumeric() || "-_./:=,@%+".contains(c);
    match !arg.is_empty() && arg.chars().all(plain) {
        true => arg.into(),
        false => safe(&crate::router::remote::quote(arg)),
    }
}

/// In a terminal only tabs and line ends keep their effect. Files and pipes get the raw text.
fn terminal(text: &str, is_terminal: bool) -> String {
    if !is_terminal {
        return text.into();
    }
    text.split_inclusive(['\n', '\t'])
        .map(|part| match part.strip_suffix(['\n', '\t']) {
            Some(line) => safe(line.trim_end_matches('\r')) + &part[part.len() - 1..],
            None => safe(part),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::router::ExecOutput;
    use crate::testing::{FakeRouter, Sent};

    fn args(command: &[&str]) -> Args {
        Args {
            timeout: 5,
            command: command.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn nothing_runs_without_confirmation() {
        let router = FakeRouter::new();
        let e = run(&router.ctx(), &args(&["reboot"])).unwrap_err();
        assert_eq!(e.exit_code(), 3);
        assert_eq!(router.sent(), []);
    }

    #[test]
    fn runs_as_a_write_and_passes_the_status_on() {
        let router = FakeRouter::new().handle_exec(|_| {
            Some(Ok(ExecOutput {
                exit: 42,
                stdout: b"a\x1b[2J\n".to_vec(),
                stderr: vec![],
            }))
        });
        let mut ctx = router.ctx();
        ctx.yes = true;
        let out = run(&ctx, &args(&["sh", "-c", "x; y"])).unwrap();
        assert_eq!(out.exit, 42);
        assert_eq!(out.data["stdout"], "a\u{1b}[2J\n");
        let expected = Exec::write(["sh", "-c", "x; y"]).timeout(5);
        assert_eq!(router.writes(), [Sent::Exec(expected)]);
        assert!(run(&ctx.read_only(), &args(&["true"])).is_err());
    }

    #[test]
    fn a_terminal_gets_no_control_characters() {
        assert_eq!(terminal("a\tb\r\n\x1b[2J", true), "a\tb\n\\u{1b}[2J");
        assert_eq!(shown("a b\n"), "'a b\\n'");
        assert_eq!(shown("/etc/config"), "/etc/config");
    }
}
