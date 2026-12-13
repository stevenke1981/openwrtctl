//! What went wrong when `ssh` did not get as far as running a command.
use crate::error::Error;

/// `text` is what `ssh` printed before the command started, `status` its exit status.
pub fn explain(host: &str, text: &str, status: Option<i32>) -> Error {
    let has = |part: &str| text.contains(part);
    if has("REMOTE HOST IDENTIFICATION HAS CHANGED")
        || has("REVOKED HOST KEY")
        || has("and you have requested strict checking.") && has("has changed")
    {
        let key = text
            .split_whitespace()
            .find(|w| w.starts_with("SHA256:"))
            .map(|k| format!("it now shows the key {}. ", k.trim_end_matches('.')))
            .unwrap_or_default();
        return Error::IdentityChanged {
            host: host.into(),
            detail: format!(
                "{key}Nothing was sent. If you reinstalled the router, run `openwrtctl trust --reset`; \
                 otherwise someone may be intercepting the connection"
            ),
        };
    }
    if has("Host key verification failed") || has("host key is known for") {
        return Error::need(
            format!(
                "the SSH host key of {host} is not known yet: check it with `openwrtctl trust`"
            ),
            &["host_key"],
        );
    }
    if has("Permission denied (")
        || has("Too many authentication failures")
        || has("No supported authentication methods")
    {
        return Error::SignIn(format!(
            "{}. openwrtctl signs in with an SSH key: add your public key under System > \
             Administration > SSH-Keys in LuCI or to /etc/dropbear/authorized_keys, and load the \
             private key into your agent or set ssh.key_file",
            summary(text)
        ));
    }
    if has("Bad configuration option")
        || has("bad configuration option")
        || has("Bad owner or permissions")
        || has("command-line line")
        || has("command-line: line")
    {
        // `ssh` stops while reading its configuration, before it connects.
        return Error::NotSent(format!(
            "ssh rejects its configuration, nothing was sent: {}",
            summary(text)
        ));
    }
    let reason = match summary(text) {
        s if s.is_empty() => format!("{host} cannot be reached over SSH"),
        s => format!("{host} cannot be reached over SSH: {s}"),
    };
    match status {
        Some(255) if before_sign_in(text) => Error::NotSent(format!("{reason}. Nothing was sent")),
        Some(255) | None => Error::Unreachable(reason),
        Some(status) => Error::failed(format!(
            "signed in to {host}, but its shell did not run the command (status {status}): {}",
            summary(text)
        )),
    }
}

/// Messages that `ssh` prints only when it never got as far as signing in, so that no command
/// can have been started. A shared connection that failed is never such a case: its master may
/// have had the command already.
fn before_sign_in(text: &str) -> bool {
    const EARLY: &[&str] = &[
        "Could not resolve hostname",
        ": connect to host ",
        "kex_exchange_identification:",
        "banner exchange:",
        "Unable to negotiate with",
    ];
    let shared = text.contains("mux_client") || text.contains("master");
    !shared && EARLY.iter().any(|m| text.contains(m))
}

/// The last messages in one line, without banners and warnings.
fn summary(text: &str) -> String {
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("**") && !l.starts_with("@@"))
        .filter(|l| !l.starts_with("Warning: Permanently added"))
        .collect();
    let last = lines[lines.len().saturating_sub(3)..].join("; ");
    let short: String = last.chars().take(400).collect();
    short.trim_end_matches('.').to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHANGED: &str = "\
@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\r
@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\r
@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\r
IT IS POSSIBLE THAT SOMEONE IS DOING SOMETHING NASTY!\r
The fingerprint for the ED25519 key sent by the remote host is\r
SHA256:abcDEF.\r
Host key for 192.0.2.1 has changed and you have requested strict checking.\r
Host key verification failed.\r\n";

    #[test]
    fn every_failure_has_its_own_exit_status() {
        for (text, status, exit) in [
            (CHANGED, 255, 7),
            (
                "No ED25519 host key is known for x and you have requested strict checking.\r\nHost key verification failed.\r\n",
                255,
                3,
            ),
            (
                "root@192.0.2.1: Permission denied (publickey,password).\r\n",
                255,
                4,
            ),
            (
                "Received disconnect from 192.0.2.1 port 22:2: Too many authentication failures",
                255,
                4,
            ),
            (
                "ssh: Could not resolve hostname x: Name or service not known",
                255,
                6,
            ),
            (
                "ssh: connect to host 192.0.2.1 port 22: Connection refused",
                255,
                6,
            ),
            (
                "ssh: connect to host 192.0.2.1 port 22: Connection timed out",
                255,
                6,
            ),
            ("", 255, 6),
            (
                "/home/x/.ssh/config: line 1: Bad configuration option: foo",
                255,
                6,
            ),
            ("This account is currently not available.", 1, 1),
        ] {
            let e = explain("192.0.2.1", text, Some(status));
            assert_eq!(e.exit_code(), exit, "{text} -> {e}");
        }
        let e = explain("192.0.2.1", CHANGED, Some(255)).to_string();
        assert!(e.contains("SHA256:abcDEF. Nothing"), "{e}");
    }
}

#[cfg(test)]
mod not_sent {
    use super::*;

    fn kind(text: &str, status: Option<i32>) -> &'static str {
        match explain("192.0.2.1", text, status) {
            Error::NotSent(_) => "not sent",
            Error::Unreachable(_) => "unreachable",
            _ => "other",
        }
    }

    #[test]
    fn only_failures_before_the_sign_in_prove_that_nothing_ran() {
        for text in [
            "ssh: Could not resolve hostname x: Name or service not known",
            "ssh: connect to host 192.0.2.1 port 22: Connection refused",
            "ssh: connect to host 192.0.2.1 port 22: Connection timed out",
            "kex_exchange_identification: read: Connection reset by peer",
            "banner exchange: Connection to 192.0.2.1 port 22: Connection refused",
            "Unable to negotiate with 192.0.2.1 port 22: no matching host key type found",
            "/home/x/.ssh/config: line 1: Bad configuration option: foo",
        ] {
            assert_eq!(kind(text, Some(255)), "not sent", "{text}");
        }
        for text in [
            "",
            "client_loop: send disconnect: Broken pipe",
            "Timeout, server 192.0.2.1 not responding.",
            "Connection to 192.0.2.1 closed by remote host.",
            "mux_client_request_session: read from master failed: Broken pipe\nssh: connect to host 192.0.2.1 port 22: Connection refused",
        ] {
            assert_eq!(kind(text, Some(255)), "unreachable", "{text}");
        }
        // Killed while it waited: it may have got further than its messages tell.
        assert_eq!(
            kind("ssh: connect to host x port 22: Connection refused", None),
            "unreachable"
        );
    }
}
