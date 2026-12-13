//! Files on this computer that contain secrets.
use crate::error::{Error, Result};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

/// Refuses an existing file. Called before anything is asked from the router.
pub fn check_free(path: &Path, force: bool) -> Result<()> {
    if path.is_dir() {
        return Err(Error::Usage(format!("{} is a folder", path.display())));
    }
    if path.exists() && !force {
        return Err(Error::Usage(format!(
            "{} already exists; use --force to replace it",
            path.display()
        )));
    }
    Ok(())
}

/// Writes a file that only this user can read. It appears under its name only when it is complete.
pub fn write_private(path: &Path, data: &[u8], force: bool) -> Result<()> {
    check_free(path, force)?;
    let mut name = path
        .file_name()
        .ok_or_else(|| Error::Usage(format!("{} is not a file name", path.display())))?
        .to_os_string();
    name.push(".part");
    let part = path.with_file_name(name);
    let context =
        |e: std::io::Error| Error::failed(format!("cannot write {}: {e}", part.display()));
    // A leftover of an interrupted run.
    if part.exists() {
        std::fs::remove_file(&part).map_err(context)?;
    }
    let written = create(&part).map_err(context).and_then(|mut f| {
        restrict(&part)?;
        f.write_all(data)
            .and_then(|()| f.sync_all())
            .map_err(context)?;
        drop(f);
        if std::fs::read(&part).map_err(context)? != data {
            return Err(Error::failed(format!(
                "{} was not written correctly",
                part.display()
            )));
        }
        check_free(path, force)?;
        std::fs::rename(&part, path).map_err(context)
    });
    if written.is_err() {
        let _ = std::fs::remove_file(&part);
    }
    written
}

#[cfg(unix)]
fn create(path: &Path) -> std::io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

#[cfg(not(unix))]
fn create(path: &Path) -> std::io::Result<File> {
    OpenOptions::new().write(true).create_new(true).open(path)
}

#[cfg(not(windows))]
fn restrict(_: &Path) -> Result<()> {
    Ok(())
}

/// New files inherit the rights of their folder, which outside of the user's profile often
/// include every user of the computer.
#[cfg(windows)]
fn restrict(path: &Path) -> Result<()> {
    let failed = |why: String| {
        Error::failed(format!(
            "cannot limit the access to {}: {why}",
            path.display()
        ))
    };
    let system = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
    let system = Path::new(&system).join("System32");
    let run = |program: &str, args: &[&std::ffi::OsStr]| {
        std::process::Command::new(system.join(program))
            .args(args)
            .output()
            .map_err(|e| failed(format!("{program}: {e}")))
    };
    // "DOMAIN\user","S-1-5-21-..." - the SID works in every language and for renamed users.
    let who = run(
        "whoami.exe",
        &[
            "/user".as_ref(),
            "/fo".as_ref(),
            "csv".as_ref(),
            "/nh".as_ref(),
        ],
    )?;
    let who = String::from_utf8_lossy(&who.stdout).into_owned();
    let sid = who.trim().rsplit('"').nth(1).unwrap_or_default();
    if !sid.starts_with("S-1-") || !sid.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return Err(failed("whoami did not name the current user".into()));
    }
    let grant = format!("*{sid}:F");
    let args = [
        path.as_os_str(),
        "/inheritance:r".as_ref(),
        "/grant:r".as_ref(),
        grant.as_ref(),
    ];
    let out = run("icacls.exe", &args)?;
    if !out.status.success() {
        return Err(failed(String::from_utf8_lossy(&out.stderr).trim().into()));
    }
    Ok(())
}

/// `router-25.12.6-20261213-101500.tar.gz`; every part is made safe for a file name.
pub fn backup_name(router: &str, version: &str, at: &jiff::ZonedDateTime) -> String {
    let plain = |s: &str| -> String {
        let keep = |c: char| {
            if c.is_ascii_alphanumeric() || "-_.".contains(c) {
                c
            } else {
                '_'
            }
        };
        let s: String = s.chars().map(keep).take(60).collect();
        s.trim_matches('.').to_string()
    };
    let name = match plain(router) {
        n if n.is_empty() => "openwrt".to_string(),
        n => n,
    };
    format!(
        "{name}-{}-{}.tar.gz",
        plain(version),
        at.strftime("%Y%m%d-%H%M%S")
    )
}

/// The description that belongs to a backup: `x.tar.gz` -> `x.tar.gz.json`.
pub fn sidecar(backup: &Path) -> PathBuf {
    let mut name = backup.as_os_str().to_os_string();
    name.push(".json");
    name.into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_overwrites_by_itself() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("b.tar.gz");
        write_private(&f, b"one", false).unwrap();
        assert_eq!(write_private(&f, b"two", false).unwrap_err().exit_code(), 2);
        assert_eq!(std::fs::read(&f).unwrap(), b"one");
        write_private(&f, b"two", true).unwrap();
        assert_eq!(std::fs::read(&f).unwrap(), b"two");
        assert!(write_private(d.path(), b"x", true).is_err());
        let left = std::fs::read_dir(d.path()).unwrap().count();
        assert_eq!(left, 1, "no .part file stays");
    }

    #[cfg(unix)]
    #[test]
    fn only_the_owner_can_read_it() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("b");
        write_private(&f, b"x", false).unwrap();
        let mode = std::fs::metadata(&f).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    /// SYSTEM and the administrators may stay: they can read every file anyway. A process that
    /// runs as an administrator (CI) gives them to its new files itself, not by inheritance.
    #[cfg(windows)]
    #[test]
    fn only_the_owner_can_read_it() {
        use std::process::Command;
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("b");
        write_private(&f, b"x", false).unwrap();
        let who = Command::new("whoami")
            .args(["/user", "/fo", "csv", "/nh"])
            .output()
            .unwrap();
        let who = String::from_utf8_lossy(&who.stdout).into_owned();
        let me = who.trim().rsplit('"').nth(1).unwrap().to_string();
        assert!(me.starts_with("S-1-"), "{who}");
        // UTF-16 text: the file name, then the access list in SDDL, with SIDs instead of names
        // that depend on the language of Windows.
        let saved = d.path().join("acl");
        let out = Command::new("icacls")
            .arg(&f)
            .arg("/save")
            .arg(&saved)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        let bytes = std::fs::read(&saved).unwrap();
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        let text = String::from_utf16_lossy(&units);
        let dacl = text.lines().nth(1).unwrap_or_default().trim();
        assert!(dacl.starts_with("D:P"), "inherits from its folder: {text}");
        let entries: Vec<Vec<&str>> = dacl
            .split('(')
            .skip(1)
            .map(|e| e.trim_end_matches(')').split(';').collect())
            .collect();
        // SDDL writes the built-in Administrator account (RID 500, the CI user) as `LA`.
        let mine = |sid: &str| sid == me || (sid == "LA" && me.ends_with("-500"));
        assert!(!entries.is_empty(), "{text}");
        for e in &entries {
            assert!(e.len() == 6 && e[0] == "A", "{text}");
            assert!(mine(e[5]) || ["SY", "BA"].contains(&e[5]), "{text}");
        }
        assert!(entries.iter().any(|e| e[2] == "FA" && mine(e[5])), "{text}");
    }

    #[test]
    fn names_from_the_router_stay_file_names() {
        let at: jiff::ZonedDateTime = "2026-12-13T10:15:00[UTC]".parse().unwrap();
        assert_eq!(
            backup_name("../my router", "25.12.6", &at),
            "_my_router-25.12.6-20261213-101500.tar.gz"
        );
        assert!(backup_name("", "", &at).starts_with("openwrt-"));
    }
}
