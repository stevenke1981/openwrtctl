//! A settings change that waits for its confirmation (`src/apply/agent.sh`, docs/safety.md) lives
//! in files mounted over /etc/config. A backup would save it, a firmware upgrade would keep it
//! for good and a restore would write under the mounts, so these wait until it is finished.
use crate::error::{Error, Result};
use crate::outcome::safe;
use crate::router::{Exec, ExecOutput, Router};

const SCRIPT: &str = include_str!("pending.sh");
const BUSY: i32 = 3;

/// Fails while a change is not finished.
pub fn check(router: &dyn Router) -> Result<()> {
    let out = router.exec(&Exec::read(["sh", "-c", SCRIPT, "sh", "check"]))?;
    refusal(&out)?;
    out.ok("the check for an unfinished settings change")?;
    Ok(())
}

/// Runs `program` only while no change is unfinished, and holds the lock of the agent meanwhile,
/// so that none can start. Give the output to [`refusal`] before looking at it.
pub fn locked(program: &[&str]) -> Exec {
    let mut argv = vec!["sh", "-c", SCRIPT, "sh", "locked"];
    argv.extend(program);
    Exec::write(argv)
}

/// The refusal of the script, if it refused.
pub fn refusal(out: &ExecOutput) -> Result<()> {
    if out.exit != BUSY {
        return Ok(());
    }
    let mut why = Vec::new();
    for line in out.text().lines() {
        why.push(match line.split_once(' ') {
            Some(("mounted", path)) => {
                format!("{} is replaced by a copy that is not confirmed", safe(path))
            }
            Some(("state", state)) => format!("a change is in the state {}", safe(state)),
            None if line == "locked" => "another change is being prepared".into(),
            None if line == "unreadable" => "/proc/mounts cannot be read".into(),
            // The status of the program itself.
            _ => return Ok(()),
        });
    }
    if why.is_empty() {
        return Ok(());
    }
    Err(Error::failed(format!(
        "a settings change is not finished on the router: {}. The router confirms or undoes it by itself within 3 minutes: let the openwrtctl command that made it finish, or wait, then try again. 'openwrtctl uci show' shows the settings that are active now",
        why.join("; ")
    )))
}

#[cfg(test)]
pub mod fake {
    use super::*;
    use crate::testing::FakeRouter;

    /// The program that `locked` runs, or the whole command line.
    pub fn program(argv: &[String]) -> &[String] {
        match argv {
            [sh, c, script, _, mode, rest @ ..] if sh == "sh" && c == "-c" && script == SCRIPT => {
                if mode == "locked" {
                    rest
                } else {
                    &[]
                }
            }
            _ => argv,
        }
    }

    /// A router where no change is waiting. Handlers see the program of `locked` through
    /// [`program`].
    pub fn settled(router: FakeRouter) -> FakeRouter {
        router.handle_exec(|e| {
            let check = e.argv.get(2).is_some_and(|s| s == SCRIPT)
                && e.argv.get(4).is_some_and(|m| m == "check");
            check.then(|| Ok(ExecOutput::default()))
        })
    }

    /// A router with a change that waits for its confirmation.
    pub fn waiting(router: FakeRouter) -> FakeRouter {
        router.handle_exec(|e| {
            (e.argv.get(2).is_some_and(|s| s == SCRIPT)).then(|| {
                Ok(ExecOutput {
                    exit: BUSY,
                    stdout: b"mounted /etc/config/network\nstate active\n".to_vec(),
                    ..Default::default()
                })
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    #[test]
    fn the_answer_of_the_script_is_understood() {
        let out = |exit, stdout: &str| ExecOutput {
            exit,
            stdout: stdout.as_bytes().to_vec(),
            ..Default::default()
        };
        let e = refusal(&out(3, "mounted /etc/config/network\nstate active\n")).unwrap_err();
        let e = e.to_string();
        assert!(
            e.contains("/etc/config/network") && e.contains("active"),
            "{e}"
        );
        assert!(e.contains("uci show") && e.contains("wait"), "{e}");
        assert!(refusal(&out(3, "locked\n")).is_err());
        // Status 3 of the program itself, and every other status, are not a refusal.
        assert!(refusal(&out(3, "")).is_ok());
        assert!(refusal(&out(3, "something else\n")).is_ok());
        assert!(refusal(&out(0, "mounted /etc/config/x\n")).is_ok());
    }

    fn shell() -> Option<PathBuf> {
        let candidates = [
            "dash",
            "sh",
            r"C:\Program Files\Git\usr\bin\dash.exe",
            r"C:\Program Files\Git\usr\bin\sh.exe",
        ];
        candidates.iter().map(PathBuf::from).find(|s| {
            Command::new(s)
                .args(["-c", "exit 0"])
                .status()
                .is_ok_and(|s| s.success())
        })
    }

    /// The path as the shell of Git for Windows writes it.
    fn unix(path: &Path) -> String {
        let p = path.to_string_lossy().replace('\\', "/");
        match p.split_once(":/") {
            Some((drive, rest)) if drive.len() == 1 => {
                format!("/{}/{rest}", drive.to_lowercase())
            }
            _ => p,
        }
    }

    struct Root {
        dir: tempfile::TempDir,
        sh: PathBuf,
    }

    impl Root {
        fn new(sh: PathBuf) -> Self {
            let dir = tempfile::tempdir().unwrap();
            for d in ["proc", "etc/config", "var/run", "bin"] {
                std::fs::create_dir_all(dir.path().join(d)).unwrap();
            }
            // A lock that is free, or held by somebody else when `held` exists.
            let flock = "[ \"$1\" = -n ] || exit 2\n[ ! -e \"$ROOT/held\" ]\n";
            for (name, text) in [("flock", flock), ("sleep", "")] {
                let file = dir.path().join("bin").join(name);
                std::fs::write(&file, format!("#!/bin/sh\n{text}")).unwrap();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let mode = std::fs::Permissions::from_mode(0o755);
                    std::fs::set_permissions(&file, mode).unwrap();
                }
            }
            Root { dir, sh }
        }
        fn write(&self, path: &str, text: &str) {
            std::fs::write(self.dir.path().join(path), text).unwrap();
        }
        fn run(&self, args: &[&str]) -> ExecOutput {
            let root = unix(self.dir.path());
            let script = SCRIPT.replacen("\nR=\n", &format!("\nR={root}\n"), 1);
            assert_ne!(script, SCRIPT);
            let o = Command::new(&self.sh)
                .args(["-c", &format!("PATH=\"{root}/bin:$PATH\"; {script}"), "sh"])
                .args(args)
                .env("ROOT", &root)
                .output()
                .unwrap();
            ExecOutput {
                exit: o.status.code().unwrap_or(-1),
                stdout: o.stdout,
                stderr: o.stderr,
            }
        }
        fn mounts(&self, points: &[&str]) {
            let root = unix(self.dir.path());
            let lines: String = points
                .iter()
                .map(|p| format!("/dev/x {root}{p} tmpfs rw 0 0\n"))
                .collect();
            self.write(
                "proc/mounts",
                &format!("overlayfs:/overlay / overlay rw 0 0\n{lines}"),
            );
        }
        fn ran(&self) -> bool {
            self.dir.path().join("ran").exists()
        }
    }

    #[test]
    fn the_script_finds_an_unfinished_change_and_runs_nothing_then() {
        let Some(sh) = shell() else {
            if cfg!(windows) {
                eprintln!("skipped: Git Bash is not installed");
                return;
            }
            panic!("there is no sh");
        };
        let r = Root::new(sh);
        let root = unix(r.dir.path());
        let touch = ["locked", "sh", "-c", "echo x > \"$ROOT/ran\""];
        r.mounts(&["/etc", "/etc/config"]);
        assert_eq!(r.run(&["check"]).exit, 0, "{:?}", r.run(&["check"]));
        std::fs::create_dir_all(r.dir.path().join("var/run/openwrtctl")).unwrap();
        for state in ["committed", "rolled_back the watchdog was stopped"] {
            r.write("var/run/openwrtctl/state", &format!("{state}\n"));
            assert_eq!(r.run(&["check"]).exit, 0, "{state}");
        }
        let o = r.run(&touch);
        assert_eq!(o.exit, 0, "{o:?}");
        assert!(r.ran());
        assert!(r.dir.path().join("var/run/openwrtctl.lock").exists());
        std::fs::remove_file(r.dir.path().join("ran")).unwrap();

        for state in ["active", "prepared", "ready", "committing", ""] {
            r.write("var/run/openwrtctl/state", state);
            let o = r.run(&["check"]);
            assert_eq!(o.exit, 3, "{state}: {o:?}");
            assert!(refusal(&o).is_err(), "{state}");
            let o = r.run(&touch);
            assert!(refusal(&o).is_err(), "{state}: {o:?}");
            assert!(!r.ran(), "{state}");
        }
        r.write("var/run/openwrtctl/state", "committed\n");
        r.mounts(&["/etc/config/network"]);
        let o = r.run(&["check"]);
        assert_eq!(o.text(), "mounted /etc/config/network\n", "{root}");
        assert!(refusal(&r.run(&touch)).is_err());
        assert!(!r.ran());

        r.mounts(&[]);
        r.write("held", "");
        let o = r.run(&touch);
        assert_eq!(o.text(), "locked\n");
        assert!(refusal(&o).is_err());
        assert!(!r.ran());
    }
}
