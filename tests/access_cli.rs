//! The commands as a user runs them: exit status, output and files.
mod access_support;

use access_support::server::{Identity, PASSWORD, Server};
use access_support::{FakeSsh, KEY, OTHER_KEY, has_sh};
use openwrtctl::config::{Config, Transport};
use serde_json::Value;
use std::net::TcpListener;
use std::process::{Command, Stdio};

struct Ran {
    exit: i32,
    out: String,
    err: String,
}

impl Ran {
    fn json(&self) -> Value {
        serde_json::from_str(&self.out).unwrap_or_else(|e| panic!("{e}: {}{}", self.out, self.err))
    }
}

fn run_with(ssh: &FakeSsh, password: Option<&str>, args: &[&str]) -> Ran {
    let mut command = Command::new(env!("CARGO_BIN_EXE_openwrtctl"));
    command
        .args(args)
        .env("OPENWRTCTL_SSH", ssh.ssh())
        .env("OPENWRTCTL_CONFIG", ssh.path("config.toml"))
        .env("OPENWRTCTL_STATE_DIR", ssh.path("state"))
        .env_remove("OPENWRTCTL_PASSWORD")
        // Must not be used for the router.
        .env("HTTPS_PROXY", "http://127.0.0.1:9")
        .env("HTTP_PROXY", "http://127.0.0.1:9")
        .stdin(Stdio::null());
    if let Some(p) = password {
        command.env("OPENWRTCTL_PASSWORD", p);
    }
    let out = command.output().unwrap();
    let ran = Ran {
        exit: out.status.code().unwrap(),
        out: String::from_utf8(out.stdout).unwrap(),
        err: String::from_utf8(out.stderr).unwrap(),
    };
    for secret in [PASSWORD, "hunter33"] {
        let shown = format!("{}{}", ran.out, ran.err);
        assert!(!shown.contains(secret), "{shown}");
        assert!(!ssh.read("config.toml").contains(secret));
        assert!(!ssh.read("state/certificates.json").contains(secret));
    }
    ran
}

fn run(ssh: &FakeSsh, args: &[&str]) -> Ran {
    run_with(ssh, None, args)
}

/// A router that answers once its host key is trusted.
fn strict() -> FakeSsh {
    let ssh = FakeSsh::new("strict");
    let board = r#"{"hostname":"gw","model":"Test","release":{"distribution":"OpenWrt","version":"24.10.2"}}"#;
    ssh.program("ubus", &format!("echo '{board}'"));
    ssh.program("id", "echo root");
    ssh
}

/// Whether this computer can compute fingerprints.
fn has_keygen() -> bool {
    let file = format!("ssh-keygen{}", std::env::consts::EXE_SUFFIX);
    let path = std::env::var_os("PATH").unwrap();
    let found = std::env::split_paths(&path).any(|folder| folder.join(&file).is_file());
    if !found {
        eprintln!("skipped: no ssh-keygen on this computer");
    }
    found
}

#[test]
fn setup_over_ssh_asks_for_the_host_key_first() {
    if !has_sh() || !has_keygen() {
        return;
    }
    let ssh = strict();
    let ran = run(&ssh, &["--json", "setup", "192.0.2.1"]);
    assert_eq!(ran.exit, 3, "{}", ran.err);
    assert!(ran.err.contains("ED25519 SHA256:"), "{}", ran.err);
    assert_eq!(ran.json()["error"]["missing"][0], "confirmation");
    assert!(!ssh.path("config.toml").exists());
    assert!(!ssh.path("known_hosts").exists());

    let ran = run(&ssh, &["--yes", "setup", "192.0.2.1", "--user", "admin"]);
    assert_eq!(ran.exit, 0, "{}", ran.err);
    assert!(
        ran.out.contains("gw (Test), OpenWrt 24.10.2"),
        "{}",
        ran.out
    );
    let config = Config::load(Some(&ssh.path("config.toml"))).unwrap();
    assert_eq!(config.router.host, "192.0.2.1");
    assert_eq!(config.ssh.user, "admin");
    let known = ssh.read("known_hosts");
    assert_eq!(known, format!("192.0.2.1 ssh-ed25519 {KEY}\n"));

    let ran = run(&ssh, &["--json", "trust"]);
    assert_eq!((ran.exit, &ran.json()["changed"]), (0, &Value::Bool(false)));
    assert_eq!(run(&ssh, &["whoami"]).exit, 0);
}

#[test]
fn a_changed_host_key_is_replaced_only_on_request() {
    if !has_sh() || !has_keygen() {
        return;
    }
    let ssh = strict();
    ssh.write(
        "config.toml",
        "[router]\nhost = '192.0.2.1'\n[ssh]\nuser = 'root'\n",
    );
    let old = format!("192.0.2.9 ssh-ed25519 {OTHER_KEY}\n192.0.2.1 ssh-ed25519 {OTHER_KEY}");
    ssh.write("known_hosts", &old);
    assert_eq!(run(&ssh, &["whoami"]).exit, 7);
    for args in [&["trust", "--yes"][..], &["setup", "192.0.2.1", "--yes"]] {
        let ran = run(&ssh, args);
        assert_eq!(ran.exit, 7, "{}", ran.err);
    }
    assert_eq!(run(&ssh, &["trust", "--reset"]).exit, 3);
    assert_eq!(ssh.read("known_hosts"), old);
    let ran = run(&ssh, &["trust", "--reset", "--yes"]);
    assert_eq!(ran.exit, 0, "{}", ran.err);
    assert!(ran.err.contains("warning"), "{}", ran.err);
    let now = ssh.read("known_hosts").replace('\r', "");
    let expected = format!("192.0.2.9 ssh-ed25519 {OTHER_KEY}\n192.0.2.1 ssh-ed25519 {KEY}\n");
    assert_eq!(now, expected);
    assert_eq!(run(&ssh, &["whoami"]).exit, 0);
}

#[test]
fn setup_that_cannot_sign_in_saves_nothing() {
    let ssh = FakeSsh::new("say 255\nroot@192.0.2.1: Permission denied (publickey).\n");
    let mine = "# mine\n[alert]\nmax_celsius = 70\n";
    ssh.write("config.toml", mine);
    let ran = run(&ssh, &["setup", "192.0.2.1", "--yes"]);
    assert_eq!(ran.exit, 4, "{}", ran.err);
    assert!(ran.err.contains("authorized_keys"), "{}", ran.err);
    assert_eq!(ssh.read("config.toml"), mine);
}

#[test]
fn setup_tells_everything_that_is_missing() {
    let ssh = FakeSsh::new("");
    let ran = run(&ssh, &["--json", "setup", "--http", "--keyring"]);
    if cfg!(feature = "keyring") {
        assert_eq!(ran.exit, 3, "{}", ran.err);
        let missing = &ran.json()["error"]["missing"];
        assert_eq!(missing, &serde_json::json!(["host", "password"]));
    } else {
        // The router builds have no credential store: --keyring is refused before anything else.
        assert_eq!(ran.exit, 2, "{}", ran.err);
        assert!(ran.err.contains("credential store"), "{}", ran.err);
    }
}

#[test]
fn setup_over_http_keeps_the_password_out_of_the_files() {
    let ssh = FakeSsh::new("");
    let id = Identity::new();
    let server = Server::new(Some(&id));
    ssh.write("config.toml", "# mine\n[alert]\nmax_celsius = 70\n");
    let port = server.port.to_string();
    let setup = [
        "setup",
        "127.0.0.1",
        "--http",
        "--port",
        &port,
        "--env",
        "--yes",
    ];

    // Without a terminal and without --yes nobody can check the certificate.
    let ran = run_with(&ssh, Some(PASSWORD), &setup[..setup.len() - 1]);
    assert_eq!(ran.exit, 3, "{}", ran.err);
    assert!(ran.err.contains(&id.fingerprint), "{}", ran.err);
    assert_eq!(server.requests(), 0);
    assert!(!ssh.path("state/certificates.json").exists());

    let ran = run_with(&ssh, Some("wrong-hunter33"), &setup);
    assert_eq!(ran.exit, 4, "{}", ran.err);
    assert_eq!(server.calls(), ["session login"]);
    assert!(!ssh.read("config.toml").contains("[http]"));

    let ran = run_with(&ssh, Some(PASSWORD), &setup);
    assert_eq!(ran.exit, 0, "{}", ran.err);
    let text = ssh.read("config.toml");
    assert!(
        text.starts_with("# mine\n[alert]\nmax_celsius = 70\n"),
        "{text}"
    );
    let config = Config::parse(&text).unwrap();
    assert_eq!(config.router.transport, Transport::Http);
    assert_eq!(config.http.url, server.url());
    assert_eq!(run_with(&ssh, Some(PASSWORD), &["whoami"]).exit, 0);
    assert_eq!(run(&ssh, &["whoami"]).exit, 3, "no password now");

    let other = Identity::new();
    server.change(|b| b.identity = Some(other.clone()));
    let before = server.requests();
    assert_eq!(run_with(&ssh, Some(PASSWORD), &["whoami"]).exit, 7);
    assert_eq!(run(&ssh, &["trust", "--yes"]).exit, 7);
    assert_eq!(run(&ssh, &["trust", "--reset"]).exit, 3);
    assert_eq!(server.requests(), before);
    let ran = run(&ssh, &["trust", "--reset", "--yes"]);
    assert!(
        ran.out.contains(&other.fingerprint),
        "{}{}",
        ran.out,
        ran.err
    );
    assert_eq!(run_with(&ssh, Some(PASSWORD), &["whoami"]).exit, 0);
}

#[test]
fn without_a_terminal_no_first_certificate_is_learned() {
    let ssh = FakeSsh::new("");
    let server = Server::new(Some(&Identity::new()));
    let url = server.url();
    ssh.write(
        "config.toml",
        &format!("[router]\ntransport = 'http'\n[http]\nurl = '{url}'\n"),
    );
    for args in [&["whoami"][..], &["--json", "doctor"]] {
        let ran = run_with(&ssh, Some(PASSWORD), args);
        assert!(ran.err.contains("openwrtctl trust") || ran.out.contains("openwrtctl trust"));
        assert_ne!(ran.exit, 0);
    }
    assert_eq!(server.requests(), 0);
    assert!(!ssh.path("state/certificates.json").exists());
}

#[test]
fn exec_passes_arguments_output_and_status_through() {
    if !has_sh() {
        return;
    }
    let ssh = FakeSsh::new("sh");
    ssh.write("config.toml", "[router]\nhost = '192.0.2.1'\n");
    let script = "printf '<%s>' \"$@\"; exit 255";
    let args = [
        "exec", "--", "sh", "-c", script, "sh", "a  'b'", "$HOME", "\\\\x", "--yes",
    ];
    assert_eq!(run(&ssh, &args).exit, 3, "--yes after -- is not ours");
    assert_eq!(ssh.connections().len(), 0);
    let ran = run(&ssh, &[&["--yes"], &args[..]].concat());
    assert_eq!(ran.exit, 255, "{}", ran.err);
    assert_eq!(ran.out, "<a  'b'><$HOME><\\\\x><--yes>");
}

#[test]
fn doctor_reports_without_a_second_sign_in() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let ssh = FakeSsh::new("say 255\nroot@127.0.0.1: Permission denied (publickey).\n");
    ssh.resolves_to("local", "127.0.0.1", port);
    ssh.write("config.toml", "[router]\nhost = 'gw'\n");
    let ran = run(&ssh, &["--json", "doctor"]);
    assert_eq!(ran.exit, 1, "{}", ran.err);
    let data = ran.json();
    let status = |name: &str| {
        let all = data["checks"].as_array().unwrap();
        all.iter().find(|c| c["name"] == name).unwrap()["status"].clone()
    };
    for name in ["configuration", "ssh_program", "address", "identity"] {
        assert_eq!(status(name), "pass", "{data}");
    }
    assert_eq!(status("sign_in"), "fail");
    assert_eq!(status("settings"), "skip");
    assert_eq!(ssh.connections().len(), 1);
}

#[test]
fn errors_of_the_mcp_server_stay_off_its_protocol_channel() {
    let ssh = FakeSsh::new("");
    ssh.write(
        "config.toml",
        "[http]\npassword_command = ['pass', 'token-x9'\n",
    );
    let ran = run(&ssh, &["--json", "mcp"]);
    assert_eq!(ran.exit, 2);
    assert_eq!(ran.out, "", "stdout belongs to the protocol");
    assert!(ran.err.contains("line 2"), "{}", ran.err);
    assert!(!ran.err.contains("token-x9"), "{}", ran.err);
    let ran = run(&ssh, &["--json", "whoami"]);
    assert_eq!(ran.json()["error"]["exit_code"], 2);
}

#[test]
fn a_new_configuration_file() {
    let ssh = FakeSsh::new("");
    assert_eq!(
        run(&ssh, &["whoami"]).exit,
        2,
        "the named file does not exist"
    );
    assert_eq!(run(&ssh, &["config", "init"]).exit, 0);
    assert_eq!(run(&ssh, &["config", "init"]).exit, 1);
    assert_eq!(run(&ssh, &["whoami"]).exit, 3, "no host yet");
    ssh.write("config.toml", "[router]\nhots = 'x'\n");
    let ran = run(&ssh, &["config", "path"]);
    assert_eq!(ran.exit, 2);
    assert!(ran.err.contains("config.toml"), "{}", ran.err);
}
