//! Runs the router's side of a change with a real shell; see `agent_test.sh`.
use super::{ChangeSet, UciOp, session};
use crate::error::Result;
use crate::router::{Call, Exec, ExecOutput, Router, SessionInfo};
use serde_json::{Value, json};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// `None` when this computer cannot play the router. `OPENWRTCTL_TEST_SH` names another shell:
/// CI runs these tests once more with BusyBox, whose applets come first in `PATH` then.
fn shell() -> Option<PathBuf> {
    // The agent reads `/proc/uptime` and `/proc/PID` of the router, which always runs Linux.
    // macOS has no `/proc` (Git for Windows emulates it), so the agent cannot run there.
    if cfg!(unix) && !cfg!(target_os = "linux") {
        eprintln!("skipped: the router's agent needs the /proc of Linux");
        return None;
    }
    if let Some(sh) = std::env::var_os("OPENWRTCTL_TEST_SH") {
        return Some(sh.into());
    }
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
        Some((drive, rest)) if drive.len() == 1 => format!("/{}/{rest}", drive.to_lowercase()),
        _ => p,
    }
}

/// `PATH` with the folder of `sh` first, when `sh` was found by its full path.
fn search_path(sh: &Path) -> Option<std::ffi::OsString> {
    let dir = sh.parent().filter(|d| d.is_absolute())?;
    let rest = std::env::var_os("PATH").unwrap_or_default();
    let folders = std::iter::once(dir.to_path_buf()).chain(std::env::split_paths(&rest));
    Some(std::env::join_paths(folders).unwrap())
}

#[test]
fn the_watchdog_decides_correctly_in_every_scenario() {
    let Some(sh) = shell() else {
        if cfg!(windows) {
            eprintln!("skipped: Git Bash is not installed");
            return;
        }
        if cfg!(target_os = "linux") {
            panic!("there is no sh");
        }
        return;
    };
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/apply");
    let script = source.join("agent_test.sh");
    let text = std::fs::read_to_string(&script).unwrap();
    let scenarios: Vec<&str> = text
        .lines()
        .filter_map(|l| l.strip_prefix('\t')?.strip_suffix(')'))
        .filter(|l| l.chars().all(|c| c.is_ascii_lowercase() || c == '_'))
        .collect();
    assert!(scenarios.len() >= 16, "{scenarios:?}");
    let folder = tempfile::tempdir().unwrap();
    let path = search_path(&sh).unwrap_or_else(|| std::env::var_os("PATH").unwrap_or_default());
    let running: Vec<_> = scenarios
        .iter()
        .map(|s| {
            Command::new(&sh)
                .arg(unix(&script))
                .args([unix(&source), unix(folder.path()), s.to_string()])
                .env("TEST_SHELL", unix(&sh))
                .env("PATH", &path)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap()
        })
        .collect();
    let mut failed = String::new();
    for (name, child) in scenarios.iter().zip(running) {
        let o = child.wait_with_output().unwrap();
        if !String::from_utf8_lossy(&o.stdout).contains(&format!("ok {name}")) {
            failed += &String::from_utf8_lossy(&o.stdout);
            failed += &String::from_utf8_lossy(&o.stderr);
        }
    }
    assert!(failed.is_empty(), "{failed}");
}

/// Runs what the applier sends with a real shell, in the folder that the script has prepared.
struct ShellRouter {
    sh: PathBuf,
    folder: PathBuf,
}

impl Router for ShellRouter {
    fn call(&self, call: &Call) -> Result<Value> {
        if call.label() == "network.interface dump" {
            return Ok(json!({"interface": []}));
        }
        assert_eq!(call.label(), "uci get");
        let file = self.folder.join("etc/config").join("firewall");
        let mut section = json!({".name": "a", ".type": "rule", ".anonymous": false, ".index": 0});
        for line in std::fs::read_to_string(file)?.lines() {
            let (option, value) = line.strip_prefix("a.").unwrap().split_once('=').unwrap();
            section[option] = json!(value.trim_matches('\''));
        }
        Ok(json!({"values": {"a": section}}))
    }
    fn exec(&self, exec: &Exec) -> Result<ExecOutput> {
        let t = unix(&self.folder);
        let argv = exec.argv[1..]
            .iter()
            .map(|a| a.replace("/var/run/", &format!("{t}/var/run/")));
        let stdin = String::from_utf8_lossy(&exec.stdin).replace("\nR=\n", &format!("\nR={t}\n"));
        let script = r#"PATH="$T/bin:$PATH"; export PATH; exec "$SH" "$@""#;
        let mut child = Command::new(&self.sh)
            .args(["-c", script, "sh"])
            .args(argv)
            .envs([("T", t.clone()), ("SH", unix(&self.sh))])
            .envs(search_path(&self.sh).map(|p| ("PATH", p)))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        child.stdin.take().unwrap().write_all(stdin.as_bytes())?;
        let o = child.wait_with_output()?;
        Ok(ExecOutput {
            exit: o.status.code().unwrap_or(-1),
            stdout: o.stdout,
            stderr: o.stderr,
        })
    }
    fn session(&self) -> Result<SessionInfo> {
        Ok(SessionInfo {
            transport: "ssh".into(),
            host: "192.0.2.1".into(),
            user: "root".into(),
            client_address: Some([192, 0, 2, 100].into()),
        })
    }
    fn reconnect(&self) -> Result<()> {
        Ok(())
    }
}

#[test]
fn the_applier_and_the_agent_understand_each_other() {
    let Some(sh) = shell() else {
        return;
    };
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/apply");
    let temporary = tempfile::tempdir().unwrap();
    let mut setup = Command::new(&sh);
    setup.args(
        [
            &source.join("agent_test.sh"),
            &source,
            &temporary.path().into(),
        ]
        .map(|p| unix(p)),
    );
    if let Some(path) = search_path(&sh) {
        setup.env("PATH", path);
    }
    assert!(setup.arg("setup").output().unwrap().status.success());
    let folder = temporary.path().join("setup");
    let file = folder.join("etc/config/firewall");
    std::fs::write(&file, "a.x='1'\n").unwrap();
    let router = ShellRouter {
        sh,
        folder: folder.clone(),
    };
    let change = ChangeSet::new("t", vec![UciOp::set("firewall", "a", "x", "it is 2")]);
    let result = session::run(
        &router,
        &change,
        &session::SystemClock::new(),
        &super::Witness::default(),
    );
    let log = std::fs::read_to_string(folder.join("log")).unwrap_or_default();
    result.unwrap_or_else(|e| panic!("{e}\n{log}"));
    assert_eq!(
        std::fs::read_to_string(&file).unwrap(),
        "a.x='1'\na.x='it is 2'\n"
    );
    assert!(
        std::fs::read_to_string(folder.join("proc/mounts"))
            .unwrap()
            .is_empty()
    );
    assert!(!folder.join("var/run/openwrtctl").exists());
}
