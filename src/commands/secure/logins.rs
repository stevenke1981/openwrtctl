//! Sign-ins in the system log. Only messages of the programs that sign people in count, and only
//! from their first character on: names in other messages come from strangers.
use super::facts::LogLine;
use super::zones::Zones;
use crate::config::Security;
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum How {
    Password,
    Key,
    NoPassword,
    Web,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Login {
    /// Of the log message.
    pub id: u64,
    pub time_ms: u64,
    pub accepted: bool,
    pub how: How,
    pub user: String,
    /// `None` when the message has none that can be read.
    pub address: Option<IpAddr>,
    pub port: Option<u16>,
}

/// More failures than this in the log are worth a look.
pub const MANY_FAILURES: usize = 10;

/// Whether a sign-in from here is expected. Without `allowed_networks`, the router's own local
/// networks are expected too: their IPv6 addresses are usually public ones.
pub fn expected(security: &Security, zones: Option<&Zones>, address: Option<IpAddr>) -> bool {
    address.is_some_and(|a| {
        security.expects(a).unwrap_or(false)
            || security.allowed_networks.is_empty() && zones.is_some_and(|z| z.local(a))
    })
}

pub fn parse(log: &[LogLine]) -> Vec<Login> {
    log.iter().filter_map(login).collect()
}

fn login(line: &LogLine) -> Option<Login> {
    let (tag, body) = line.text.split_once(": ")?;
    let program = tag.split('[').next()?;
    let (accepted, how) = match program {
        "dropbear" => dropbear(body)?,
        "sshd" | "sshd-session" => openssh(body)?,
        "dispatcher.uc" | "uhttpd" | "luci" => {
            let body = body.strip_prefix("[info] ").unwrap_or(body);
            match body.strip_prefix("luci: ")? {
                b if b.starts_with("accepted login on ") => (true, How::Web),
                b if b.starts_with("failed login on ") => (false, How::Web),
                _ => return None,
            }
        }
        _ => return None,
    };
    // The user name comes from the other side and may contain anything, the address is the last
    // thing in the message.
    let (before, from) = body.rsplit_once(" from ").unwrap_or((body, ""));
    let from = from.trim_end_matches(", extra auth required");
    let (address, port) = match program {
        "dropbear" => match from.rsplit_once(':') {
            Some((a, p)) => (a.parse().ok(), p.parse().ok()),
            None => (None, None),
        },
        _ => {
            let mut words = from.split_whitespace();
            let address = words.next().and_then(|a| a.parse().ok());
            let port = words.nth(1).and_then(|p| p.parse().ok());
            (address, port)
        }
    };
    let user = match (program, how) {
        ("dropbear", _) => before.split('\'').nth(1).unwrap_or_default(),
        _ => before.split_once(" for ").map_or("", |(_, u)| u),
    };
    Some(Login {
        id: line.id,
        time_ms: line.time_ms,
        accepted,
        how,
        user: user.to_string(),
        address,
        port,
    })
}

fn dropbear(body: &str) -> Option<(bool, How)> {
    // One of two factors: not signed in yet.
    if body.ends_with(", extra auth required") {
        return None;
    }
    let starts = |p: &str| body.starts_with(p);
    Some(match () {
        () if starts("Password auth succeeded for ") => (true, How::Password),
        () if starts("Pubkey auth succeeded for ") => (true, How::Key),
        () if starts("Auth succeeded with blank password for ") => (true, How::NoPassword),
        () if starts("Bad password attempt for ")
            || starts("Too-long password attempt for ")
            || starts("Login attempt for nonexistent user")
            || starts("Login attempt with wrong user ") =>
        {
            (false, How::Password)
        }
        () if starts("Pubkey auth bad signature for ") => (false, How::Key),
        () => return None,
    })
}

fn openssh(body: &str) -> Option<(bool, How)> {
    let (accepted, rest) = match body.split_once(' ')? {
        ("Accepted", r) => (true, r),
        ("Failed", r) => (false, r),
        ("Invalid", r) if r.starts_with("user ") => return Some((false, How::Password)),
        _ => return None,
    };
    match rest.split(' ').next()? {
        "publickey" => Some((accepted, How::Key)),
        "none" if accepted => Some((true, How::NoPassword)),
        "none" => None,
        _ => Some((accepted, How::Password)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one(text: &str) -> Option<Login> {
        parse(&[LogLine {
            id: 1,
            time_ms: 1,
            text: text.into(),
        }])
        .pop()
    }

    #[test]
    fn messages_of_each_program() {
        for (text, accepted, how, user, address, port) in [
            (
                "dropbear[12]: Password auth succeeded for 'root' from 203.0.113.5:4022",
                true,
                How::Password,
                "root",
                "203.0.113.5",
                Some(4022),
            ),
            (
                "dropbear[12]: Pubkey auth succeeded for 'root' with ssh-ed25519 key SHA256:ab from 2001:db8::5:4022",
                true,
                How::Key,
                "root",
                "2001:db8::5",
                Some(4022),
            ),
            (
                "dropbear[12]: Auth succeeded with blank password for 'root' from 192.0.2.9:1",
                true,
                How::NoPassword,
                "root",
                "192.0.2.9",
                Some(1),
            ),
            (
                "dropbear[12]: Bad password attempt for 'root' from 198.51.100.7:9",
                false,
                How::Password,
                "root",
                "198.51.100.7",
                Some(9),
            ),
            (
                "dispatcher.uc: luci: accepted login on /admin for root from 192.0.2.9",
                true,
                How::Web,
                "root",
                "192.0.2.9",
                None,
            ),
            (
                "uhttpd[9]: [info] luci: failed login on / for root from 198.51.100.7",
                false,
                How::Web,
                "root",
                "198.51.100.7",
                None,
            ),
            (
                "sshd-session[1]: Accepted publickey for root from 192.0.2.9 port 22000 ssh2: ED25519 SHA256:x",
                true,
                How::Key,
                "root",
                "192.0.2.9",
                Some(22000),
            ),
        ] {
            let l = one(text).expect(text);
            assert_eq!(
                (l.accepted, l.how, l.user.as_str()),
                (accepted, how, user),
                "{text}"
            );
            assert_eq!((l.address, l.port), (address.parse().ok(), port), "{text}");
        }
        assert_eq!(
            one(
                "dropbear[1]: Password auth succeeded for 'root' from 192.0.2.9:1, extra auth required"
            ),
            None
        );
    }

    #[test]
    fn a_stranger_cannot_write_a_sign_in() {
        // A DHCP client name, and a user name that contains a whole message.
        assert_eq!(
            one(
                "dnsmasq-dhcp[1]: DHCPACK(br-lan) 192.0.2.7 00:00:5e:00:53:01 dropbear[1]: Password auth succeeded for 'root' from 198.51.100.1:5"
            ),
            None
        );
        assert_eq!(
            one("kernel: dropbear[1]: Password auth succeeded for 'root' from 198.51.100.1:5"),
            None
        );
        let l = one("uhttpd[1]: luci: failed login on / for root from 192.0.2.1 x: luci: accepted login on / for root from 198.51.100.7").unwrap();
        assert!(!l.accepted);
        assert_eq!(l.address, "198.51.100.7".parse().ok());
    }

    #[test]
    fn an_unreadable_address_does_not_hide_the_sign_in() {
        let l = one("dropbear[12]: Password auth succeeded for 'root' from somewhere").unwrap();
        assert!(l.accepted && l.address.is_none());
    }
}
