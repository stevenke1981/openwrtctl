//! `transport = "local"` where it cannot work: on this computer, which is not the router.
use serde_json::{Value, json};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

/// `None` when this computer is an OpenWrt system after all.
fn config() -> Option<(tempfile::TempDir, std::path::PathBuf)> {
    if cfg!(unix) && Path::new("/etc/openwrt_release").exists() {
        eprintln!("skipped: this is an OpenWrt system");
        return None;
    }
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("config.toml");
    std::fs::write(&file, "[router]\ntransport = \"local\"\n").unwrap();
    Some((dir, file))
}

fn openwrtctl(file: &Path, args: &[&str], input: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_openwrtctl"))
        .arg("--config")
        .arg(file)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn elsewhere_than_on_openwrt_it_is_a_clear_error() {
    let Some((_dir, file)) = config() else { return };
    for args in [&["whoami"][..], &["--json", "whoami"], &["--yes", "reboot"]] {
        let out = openwrtctl(&file, args, "");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {stderr}");
        assert!(stderr.contains("OpenWrt router itself"), "{stderr}");
        assert!(!stderr.contains("panicked"), "{stderr}");
    }
    // Commands that collect several things say it for each of them.
    let out = openwrtctl(&file, &["status"], "");
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stdout).contains("OpenWrt router itself"));
    // Commands that do not need the router still work.
    let out = openwrtctl(&file, &["config", "show"], "");
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("transport = \"local\""));
    let out = openwrtctl(&file, &["trust"], "");
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("Nothing to trust"));
}

#[test]
fn mcp_over_local_answers_with_errors_and_nothing_else_on_stdout() {
    let Some((_dir, file)) = config() else { return };
    let requests = [
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
               "params": {"protocolVersion": "2025-11-25"}}),
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
               "params": {"name": "whoami", "arguments": {}}}),
    ];
    let input: String = requests.iter().map(|r| format!("{r}\n")).collect();
    let out = openwrtctl(&file, &["mcp"], &input);
    assert!(out.status.success(), "{:?}", out.status);
    let lines: Vec<Value> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).expect("every stdout line is a JSON-RPC message"))
        .collect();
    assert_eq!(lines.len(), 2, "{lines:?}");
    let result = &lines[1]["result"];
    assert_eq!(result["isError"], true, "{result}");
    assert!(
        result.to_string().contains("OpenWrt router itself"),
        "{result}"
    );
}
