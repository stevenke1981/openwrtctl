//! Runs the router's side of a change with a real shell; see `agent_test.sh`.
use std::path::{Path, PathBuf};
use std::process::Command;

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
        Some((drive, rest)) if drive.len() == 1 => format!("/{}/{rest}", drive.to_lowercase()),
        _ => p,
    }
}

#[test]
fn the_watchdog_decides_correctly_in_every_scenario() {
    let Some(sh) = shell() else {
        assert!(cfg!(windows), "there is no sh");
        eprintln!("skipped: Git Bash is not installed");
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
    let mut path = std::env::var("PATH").unwrap_or_default();
    if let Some(dir) = sh.parent().filter(|d| d.is_absolute()) {
        path = format!("{};{path}", dir.display());
    }
    let running: Vec<_> = scenarios
        .iter()
        .map(|s| {
            Command::new(&sh)
                .arg(unix(&script))
                .args([unix(&source), unix(folder.path()), s.to_string()])
                .env("TEST_SHELL", unix(&sh))
                .env("PATH", &path)
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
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
