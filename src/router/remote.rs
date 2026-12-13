//! The text that the router's shell runs, and reading back what it did.
use super::process::find;
use crate::error::{Error, Result};

/// Commands and their markers. The commands travel over stdin, in front of the program's own
/// input, because
/// - dropbear refuses command strings over 9000 bytes,
/// - Git for Windows' `ssh.exe` changes backslashes in its arguments,
/// - the arguments stay out of this computer's process list.
#[derive(Debug)]
pub struct Script {
    /// The command string for `ssh`. It runs nothing unless the whole text has arrived.
    pub loader: String,
    pub input: Vec<u8>,
    nonce: String,
}

/// What the router's side printed on stderr, split at the markers.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// Printed before the command started: messages of `ssh` itself.
    pub before: String,
    pub begun: bool,
    /// Exit status. `None`: the connection ended before the command did.
    pub exit: Option<i32>,
    pub stderr: Vec<u8>,
}

impl Script {
    /// One program with input.
    pub fn one(argv: &[String], stdin: &[u8]) -> Result<Self> {
        let nonce = nonce()?;
        let body = format!("( {} )\necho \"{nonce}-end $?\" >&2\n", line(argv)?);
        Ok(Self::build(nonce, &body, stdin))
    }
    /// Several programs without input, one after the other. `split` takes their output apart.
    pub fn many(argvs: &[Vec<String>]) -> Result<Self> {
        let nonce = nonce()?;
        let mut body = String::new();
        for argv in argvs {
            body += &format!("( {} ) </dev/null\necho \"{nonce}-next $?\"\n", line(argv)?);
        }
        body += &format!("echo \"{nonce}-end 0\" >&2\n");
        Ok(Self::build(nonce, &body, b""))
    }
    fn build(nonce: String, body: &str, stdin: &[u8]) -> Self {
        let text = format!("echo '{nonce}-begin' >&2\n{body}#complete");
        let loader = format!(
            "c=$(dd bs=1 count={} 2>/dev/null); case $c in *'#complete') eval \"$c\";; \
             *) echo 'the command did not arrive completely' >&2; exit 1;; esac",
            text.len()
        );
        let mut input = text.into_bytes();
        input.extend_from_slice(stdin);
        Script {
            loader,
            input,
            nonce,
        }
    }
    pub fn begin(&self) -> String {
        format!("{}-begin", self.nonce)
    }
    pub fn end(&self) -> String {
        format!("{}-end ", self.nonce)
    }
    pub fn report(&self, stderr: &[u8]) -> Report {
        let Some(at) = find(stderr, self.begin().as_bytes()) else {
            return Report {
                before: String::from_utf8_lossy(stderr).into_owned(),
                ..Default::default()
            };
        };
        let before = String::from_utf8_lossy(&stderr[..at]).into_owned();
        let rest = &stderr[at + self.begin().len()..];
        let rest = rest.strip_prefix(b"\n").unwrap_or(rest);
        let (stderr, exit) = match cut(rest, &self.end()) {
            Some((output, exit, _)) => (output, Some(exit)),
            None => (rest, None),
        };
        Report {
            before,
            begun: true,
            exit,
            stderr: stderr.to_vec(),
        }
    }
    /// Output and exit status of every program of `many` that finished.
    pub fn split<'a>(&self, mut stdout: &'a [u8]) -> Vec<(&'a [u8], i32)> {
        let marker = format!("{}-next ", self.nonce);
        let mut found = vec![];
        while let Some((output, exit, rest)) = cut(stdout, &marker) {
            found.push((output, exit));
            stdout = rest;
        }
        found
    }
}

/// Splits at `MARKER<status>\n`. An incomplete marker is none.
fn cut<'a>(text: &'a [u8], marker: &str) -> Option<(&'a [u8], i32, &'a [u8])> {
    let at = find(text, marker.as_bytes())?;
    let rest = &text[at + marker.len()..];
    let end = rest.iter().position(|b| *b == b'\n')?;
    let status = std::str::from_utf8(&rest[..end])
        .ok()?
        .trim()
        .parse()
        .ok()?;
    Some((&text[..at], status, &rest[end + 1..]))
}

fn nonce() -> Result<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|e| Error::failed(format!("no random numbers: {e}")))?;
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    Ok(format!("openwrtctl-{hex}"))
}

fn line(argv: &[String]) -> Result<String> {
    if argv.first().is_none_or(|p| p.is_empty()) {
        return Err(Error::Usage("no program to run on the router".into()));
    }
    if argv.iter().any(|a| a.contains('\0')) {
        return Err(Error::Usage(
            "an argument for the router contains a NUL byte".into(),
        ));
    }
    Ok(argv.iter().map(|a| quote(a)).collect::<Vec<_>>().join(" "))
}

/// One word for a POSIX shell. Nothing is special inside single quotes except the quote itself.
pub fn quote(arg: &str) -> String {
    format!("'{}'", arg.replace('\'', r"'\''"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::router::process;
    use std::time::Duration;

    const AWKWARD: &[&str] = &[
        "",
        " ",
        "plain",
        "two words",
        "it's",
        "'",
        "'\\''",
        "\"$HOME\" `id` $(id) ${x}",
        "a\nb\n",
        "\necho \"x\"\n#complete",
        "\\ \\\\ \\n \\\"",
        "; reboot #",
        "&& || | > < * ? [a-z] ~ ! {a,b} %s %d",
        "-n",
        "--",
        "\t\r\u{1b}[2J\u{7f}",
        "客廳 é",
    ];

    fn strings(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    /// Git for Windows' `sh` is a bash that drops carriage returns; its `dash` does not.
    fn shell() -> &'static str {
        let dash = process::quiet("dash").args(["-c", "exit 0"]).status();
        if cfg!(windows) && dash.is_ok() {
            "dash"
        } else {
            "sh"
        }
    }

    /// Runs the loader as a login shell would. `None` when this computer has no `sh`.
    fn sh(loader: &str, input: &[u8]) -> Option<process::Finished> {
        let mut command = process::quiet(shell());
        command.args(["-c", loader]);
        match process::run(&mut command, input.to_vec(), Duration::from_secs(60), None) {
            Ok(f) => Some(f),
            Err(e) if cfg!(windows) => {
                eprintln!("skipped, no sh: {e}");
                None
            }
            Err(e) => panic!("{e}"),
        }
    }

    #[test]
    fn every_argument_survives_a_real_shell() {
        let mut argv = strings(&["printf", "%s|"]);
        argv.extend(strings(AWKWARD));
        let script = Script::one(&argv, b"").unwrap();
        let Some(out) = sh(&script.loader, &script.input) else {
            return;
        };
        let report = script.report(&out.stderr);
        assert_eq!(report.exit, Some(0), "{report:?}");
        let mut expected: String = AWKWARD.iter().map(|a| format!("{a}|")).collect();
        if cfg!(windows) && shell() == "sh" {
            expected = expected.replace('\r', "");
        }
        assert_eq!(String::from_utf8(out.stdout).unwrap(), expected);
    }

    #[test]
    fn input_errors_and_status_stay_separate() {
        let program = "cat; printf 'no newline' >&2; exit 255";
        let argv = strings(&["sh", "-c", program]);
        let data = b"#complete\n\xff\r\n'";
        let script = Script::one(&argv, data).unwrap();
        let Some(out) = sh(&script.loader, &script.input) else {
            return;
        };
        let report = script.report(&out.stderr);
        assert_eq!(out.stdout, data);
        assert_eq!(report.exit, Some(255));
        assert_eq!(report.stderr, b"no newline");
        assert_eq!(report.before, "");
    }

    #[test]
    fn a_builtin_cannot_end_the_shell_early() {
        for (argv, exit) in [(["exit", "3"], 3), (["no-such-program-x", ""], 127)] {
            let script = Script::one(&strings(&argv), b"").unwrap();
            let Some(out) = sh(&script.loader, &script.input) else {
                return;
            };
            assert_eq!(script.report(&out.stderr).exit, Some(exit));
        }
    }

    #[test]
    fn a_command_that_was_cut_off_does_not_run() {
        let script = Script::one(&strings(&["echo", "ran"]), b"").unwrap();
        for keep in [0, 10, script.input.len() - 1] {
            let Some(out) = sh(&script.loader, &script.input[..keep]) else {
                return;
            };
            assert_eq!(out.stdout, b"", "{keep}");
            assert!(!script.report(&out.stderr).begun);
        }
    }

    #[test]
    fn several_programs_in_one_go() {
        let argvs = [
            strings(&["printf", "a"]),
            strings(&["sh", "-c", "exit 4"]),
            strings(&["echo", "b"]),
        ];
        let script = Script::many(&argvs).unwrap();
        let Some(out) = sh(&script.loader, &script.input) else {
            return;
        };
        let parts = script.split(&out.stdout);
        assert_eq!(parts, [(&b"a"[..], 0), (b"", 4), (b"b\n", 0)]);
        assert_eq!(script.report(&out.stderr).exit, Some(0));
    }

    #[test]
    fn output_cannot_pretend_to_be_a_marker() {
        let script = Script::one(&strings(&["x"]), b"").unwrap();
        let other = Script::one(&strings(&["x"]), b"").unwrap();
        let text = format!("{}\n{}0\n", script.begin(), other.end());
        assert_eq!(script.report(text.as_bytes()).exit, None);
        assert!(!script.loader.contains(&script.nonce));
    }

    #[test]
    fn nothing_to_run_and_nul_are_usage_errors() {
        for argv in [strings(&[]), strings(&[""]), strings(&["a", "b\0c"])] {
            assert_eq!(Script::one(&argv, b"").unwrap_err().exit_code(), 2);
        }
    }
}
