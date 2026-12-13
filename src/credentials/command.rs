//! Programs that print a secret, e.g. `["op", "read", "op://Private/Router/password"]`.
use crate::error::{Error, Result};
use crate::secret::Secret;
use std::io::Read;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

pub const LIMIT: Duration = Duration::from_secs(60);

/// Runs `command` without a shell and returns the first line of its output. Errors name only
/// the program: the arguments and the output may be secret.
pub fn first_line(command: &[String], what: &str, interactive: bool) -> Result<Secret> {
    first_line_within(LIMIT, command, what, interactive)
}

fn first_line_within(
    limit: Duration,
    command: &[String],
    what: &str,
    interactive: bool,
) -> Result<Secret> {
    let Some((program, args)) = command.split_first().filter(|(p, _)| !p.is_empty()) else {
        return Err(Error::Usage(format!("{what} names no program")));
    };
    let failed = |why: String| Error::failed(format!("{what} ({program}): {why}"));
    // As an MCP server stdin carries the protocol; the program must not read from it.
    let stdin = if interactive {
        Stdio::inherit()
    } else {
        Stdio::null()
    };
    let mut child = Command::new(program)
        .args(args)
        .env_remove("OPENWRTCTL_PASSWORD")
        .stdin(stdin)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| failed(format!("cannot be started: {e}")))?;
    let end = Instant::now() + limit;
    let (tx, rx) = mpsc::channel();
    if let Some(stdout) = child.stdout.take() {
        // A thread, because a blocked read cannot be given a time limit.
        std::thread::spawn(move || {
            let mut bytes = Vec::new();
            let read = stdout.take(64 * 1024).read_to_end(&mut bytes);
            let _ = tx.send(read.map(|_| bytes));
        });
    }
    let output = rx.recv_timeout(limit);
    let status = loop {
        match child.try_wait()? {
            Some(status) => break Some(status),
            None if output.is_err() || Instant::now() >= end => break None,
            None => std::thread::sleep(Duration::from_millis(20)),
        }
    };
    let Some(status) = status else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(failed(format!(
            "gave no result within {} s",
            limit.as_secs()
        )));
    };
    if !status.success() {
        return Err(failed(format!("failed ({status})")));
    }
    let output = output
        .map_err(|_| failed("gave no output".into()))?
        .map_err(|e| failed(format!("its output cannot be read: {e}")))?;
    let line = output.split(|b| *b == b'\n').next().unwrap_or_default();
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let line = std::str::from_utf8(line).map_err(|_| failed("its output is not UTF-8".into()))?;
    if line.is_empty() {
        return Err(failed("its first line is empty".into()));
    }
    Ok(Secret::new(line))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shell(script: &str) -> Vec<String> {
        let shell = if cfg!(windows) {
            ["cmd", "/C"]
        } else {
            ["sh", "-c"]
        };
        shell
            .iter()
            .map(|s| s.to_string())
            .chain([script.to_string()])
            .collect()
    }

    #[test]
    fn only_the_first_line_counts() {
        let two = if cfg!(windows) {
            "echo pass word&echo second"
        } else {
            "echo 'pass word'; echo second"
        };
        let found = first_line(&shell(two), "http.password_command", false).unwrap();
        assert_eq!(found.expose(), "pass word");
    }

    #[test]
    fn failures_name_the_program_but_neither_arguments_nor_output() {
        let run = |c: &[String]| first_line(c, "http.password_command", false).unwrap_err();
        let e = run(&shell("echo hunter2&& exit 3")).to_string();
        assert!(
            e.contains("http.password_command") && e.contains('3'),
            "{e}"
        );
        assert!(!e.contains("hunter2"), "{e}");
        let e = run(&shell("exit 0")).to_string();
        assert!(e.contains("empty"), "{e}");
        let e = run(&["openwrtctl-no-such-program".into(), "hunter2".into()]).to_string();
        assert!(
            e.contains("openwrtctl-no-such-program") && !e.contains("hunter2"),
            "{e}"
        );
        assert_eq!(run(&[]).exit_code(), 2);
    }

    #[test]
    fn a_hanging_program_is_stopped() {
        let hang: Vec<String> = if cfg!(windows) {
            ["ping", "-n", "30", "127.0.0.1"].map(String::from).into()
        } else {
            ["sleep", "30"].map(String::from).into()
        };
        let start = Instant::now();
        let e = first_line_within(Duration::from_millis(300), &hang, "x", false).unwrap_err();
        assert!(e.to_string().contains("within"), "{e}");
        assert!(start.elapsed() < Duration::from_secs(10));
    }
}
