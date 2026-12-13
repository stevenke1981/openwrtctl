//! The user's `known_hosts` file, changed only with OpenSSH's own programs and by appending.
use crate::error::{Error, Result};
use crate::router::process::{self, Finished};
use crate::router::ssh_target::{Destination, Resolved, check_host};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key {
    /// `ssh-ed25519`
    pub kind: String,
    /// Base64, as in the file.
    pub blob: String,
}

pub struct KnownHosts<'a> {
    destination: &'a Destination,
    resolved: Resolved,
}

impl<'a> KnownHosts<'a> {
    pub fn new(destination: &'a Destination) -> Result<Self> {
        Ok(KnownHosts {
            resolved: destination.resolve()?,
            destination,
        })
    }

    fn run(&self, program: &str, args: &[&str], input: &str) -> Result<Finished> {
        let path = self.destination.sibling(program);
        let mut command = process::quiet(&path);
        command.args(args);
        process::run(
            &mut command,
            input.as_bytes().to_vec(),
            self.destination.connect_timeout + Duration::from_secs(30),
            None,
        )
        .map_err(|e| Error::failed(format!("cannot start {}: {e}", path.display())))
    }

    /// The keys the router shows now. Anybody on the way could have put them there, which is why
    /// the user has to compare the fingerprints.
    pub fn scan(&self) -> Result<Vec<Key>> {
        let r = &self.resolved;
        if r.proxied {
            return Err(Error::failed(format!(
                "{} is reached through another host, where its key cannot be read: run `ssh {}` \
                 once and compare the fingerprint it shows",
                self.destination.host, self.destination.host
            )));
        }
        check_host(&r.host_name)?;
        let seconds = self.destination.connect_timeout.as_secs().to_string();
        let port = r.port.max(1).to_string();
        let args = ["-T", &seconds, "-p", &port, "--", &r.host_name];
        let out = self.run("ssh-keyscan", &args, "")?;
        let keys = parse(&String::from_utf8_lossy(&out.stdout));
        if keys.is_empty() {
            return Err(Error::Unreachable(format!(
                "{} port {port} shows no SSH host key",
                r.host_name
            )));
        }
        Ok(keys)
    }

    /// The keys that are trusted for this host.
    pub fn known(&self) -> Result<Vec<Key>> {
        let mut keys = vec![];
        for file in &self.resolved.known_hosts {
            if !local(file)?.is_file() {
                continue;
            }
            let args = ["-F", &self.resolved.known_name(), "-f", file];
            let out = self.run("ssh-keygen", &args, "")?;
            keys.extend(parse(&String::from_utf8_lossy(&out.stdout)));
        }
        Ok(keys)
    }

    /// `ED25519 SHA256:...` for every key.
    pub fn fingerprints(&self, keys: &[Key]) -> Result<Vec<String>> {
        let lines: String = keys
            .iter()
            .map(|k| format!("{} {}\n", k.kind, k.blob))
            .collect();
        let out = self.run("ssh-keygen", &["-l", "-f", "-"], &lines)?;
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        let found: Vec<String> = text.lines().filter_map(fingerprint).collect();
        if found.len() != keys.len() {
            return Err(Error::failed(
                "ssh-keygen does not understand the host keys",
            ));
        }
        Ok(found)
    }

    fn file(&self) -> Result<&str> {
        match self.resolved.known_hosts.first().map(String::as_str) {
            None | Some("none" | "/dev/null") => Err(Error::failed(
                "your SSH configuration keeps no known hosts (UserKnownHostsFile), so no key can \
                 be trusted",
            )),
            Some(f) => Ok(f),
        }
    }

    /// Adds the keys and reads them back.
    pub fn add(&self, keys: &[Key]) -> Result<PathBuf> {
        let file = local(self.file()?)?;
        let name = self.resolved.known_name();
        let failed =
            |e: std::io::Error| Error::failed(format!("cannot add to {}: {e}", file.display()));
        if let Some(dir) = file.parent() {
            crate::config::create_private_folder(dir).map_err(failed)?;
        }
        let old = match std::fs::read(&file) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => vec![],
            Err(e) => return Err(failed(e)),
        };
        let mut text = String::new();
        if old.last().is_some_and(|b| *b != b'\n') {
            text.push('\n');
        }
        for k in keys {
            text += &format!("{name} {} {}\n", k.kind, k.blob);
        }
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&file)
            .and_then(|mut f| f.write_all(text.as_bytes()))
            .map_err(failed)?;
        let now = self.known()?;
        match keys.iter().all(|k| now.contains(k)) {
            true => Ok(file),
            false => Err(Error::failed(format!(
                "the key was written to {} but ssh-keygen does not find it there",
                file.display()
            ))),
        }
    }

    /// Removes every key of this host; `ssh-keygen` leaves a copy named `.old`.
    pub fn forget(&self) -> Result<()> {
        for file in &self.resolved.known_hosts {
            if local(file)?.is_file() {
                let args = ["-R", &self.resolved.known_name(), "-f", file];
                self.run("ssh-keygen", &args, "")?;
            }
        }
        match self.known()?.is_empty() {
            true => Ok(()),
            false => Err(Error::failed(
                "the old host key could not be removed from your known hosts",
            )),
        }
    }
}

/// `HOST TYPE KEY` lines; comments and anything that is not a key are left out.
fn parse(text: &str) -> Vec<Key> {
    let mut keys = vec![];
    for line in text.lines().filter(|l| !l.starts_with(['#', '@'])) {
        let mut words = line.split_whitespace().skip(1);
        let (Some(kind), Some(blob)) = (words.next(), words.next()) else {
            continue;
        };
        let kind_ok = |c: char| c.is_ascii_alphanumeric() || "-@.".contains(c);
        let blob_ok = |c: char| c.is_ascii_alphanumeric() || "+/=".contains(c);
        let key = Key {
            kind: kind.into(),
            blob: blob.into(),
        };
        if kind.chars().all(kind_ok) && blob.chars().all(blob_ok) && !keys.contains(&key) {
            keys.push(key);
        }
    }
    keys
}

/// From `256 SHA256:abc no comment (ED25519)`.
fn fingerprint(line: &str) -> Option<String> {
    let hash = line.split_whitespace().find(|w| w.starts_with("SHA256:"))?;
    let kind = line.trim_end().rsplit_once('(')?.1.trim_end_matches(')');
    Some(format!("{kind} {hash}"))
}

/// Git for Windows' programs say `/c/Users/...` and `~`; this program needs the real path.
fn local(path: &str) -> Result<PathBuf> {
    if !cfg!(windows) || !path.starts_with('/') {
        return Ok(crate::config::expand_home(path));
    }
    let b = path.as_bytes();
    if b.len() > 3 && b[1].is_ascii_alphabetic() && b[2] == b'/' {
        return Ok(Path::new(&format!("{}:{}", &path[1..2], &path[2..])).to_path_buf());
    }
    // Windows would take it for a path on the current drive.
    Err(Error::failed(format!(
        "{path} (UserKnownHostsFile) is a path only Git for Windows understands: write it as \
         /c/... in your SSH configuration"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_lines() {
        let text = "# 192.0.2.1:22 SSH-2.0-dropbear\n192.0.2.1 ssh-ed25519 AAAA\n\
                    |1|x=|y= ssh-rsa BBBB\n192.0.2.1 ssh-ed25519 AAAA\n@revoked x ssh-rsa CC\n\
                    x bad\u{1b}kind DDDD\n";
        let found: Vec<_> = parse(text).into_iter().map(|k| k.kind + &k.blob).collect();
        assert_eq!(found, ["ssh-ed25519AAAA", "ssh-rsaBBBB"]);
    }

    #[test]
    fn fingerprint_lines() {
        assert_eq!(
            fingerprint("256 SHA256:ab+c no comment (ED25519)\r").unwrap(),
            "ED25519 SHA256:ab+c"
        );
        assert_eq!(fingerprint("is not a public key file."), None);
    }

    #[test]
    #[cfg(windows)]
    fn paths_of_git_for_windows() {
        let real = |p| local(p).unwrap();
        assert_eq!(
            real("/c/Users/A B/.ssh/x"),
            Path::new("c:/Users/A B/.ssh/x")
        );
        assert_eq!(real("C:\\x/.ssh/y"), Path::new("C:\\x/.ssh/y"));
        assert!(local("/tmp/known").is_err());
    }
}
