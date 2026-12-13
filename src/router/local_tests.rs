//! `LocalRouter` with a real shell and fake router programs in a folder of their own.
use super::*;
use crate::router::{Effect, ReadOnly};
use serde_json::json;
use std::path::Path;
use std::time::Instant;

const SECRET: &str = "hunter22";
/// The fake programs come first, and every shell leaves a line in `starts`. `PATH` is set in the
/// shell because Git for Windows' `bin\sh.exe` puts its own folders in front of the one it gets.
const PRELUDE: &str = r#"! [ -d "$ROUTER/bin" ] || PATH=$(cd "$ROUTER/bin" && pwd):$PATH
echo started >> "$ROUTER/starts""#;

/// A POSIX shell to play the router's; `None` on Windows without Git.
fn find_shell() -> Option<PathBuf> {
    if let Some(sh) = std::env::var_os("OPENWRTCTL_TEST_SH") {
        return Some(sh.into());
    }
    let candidates = [
        "dash",
        "sh",
        r"C:\Program Files\Git\usr\bin\dash.exe",
        r"C:\Program Files\Git\usr\bin\sh.exe",
    ];
    let works = |s: &PathBuf| {
        process::quiet(s)
            .args(["-c", "exit 0"])
            .status()
            .is_ok_and(|s| s.success())
    };
    let found = candidates.iter().map(PathBuf::from).find(works);
    if found.is_none() {
        if !cfg!(windows) {
            panic!("a Unix system without sh");
        }
        eprintln!("skipped: no sh on this computer");
    }
    found
}

struct Fake {
    dir: tempfile::TempDir,
    shell: PathBuf,
}

impl Fake {
    fn new() -> Option<Self> {
        Some(Fake {
            dir: tempfile::tempdir().unwrap(),
            shell: find_shell()?,
        })
    }
    fn router(&self) -> LocalRouter {
        let root = self.dir.path().to_string_lossy().replace('\\', "/");
        LocalRouter::with_shell(self.shell.clone())
            .env("ROUTER", &root)
            .prelude(PRELUDE)
    }
    fn path(&self, file: &str) -> PathBuf {
        self.dir.path().join(file)
    }
    fn program(&self, name: &str, script: &str) {
        let bin = self.path("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let file = bin.join(name);
        std::fs::write(&file, format!("#!/bin/sh\n{script}\n")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::Permissions::from_mode(0o755);
            std::fs::set_permissions(&file, mode).unwrap();
        }
    }
    fn read(&self, file: &str) -> String {
        std::fs::read_to_string(self.path(file)).unwrap_or_default()
    }
    fn starts(&self) -> usize {
        self.read("starts").lines().count()
    }
    /// `ucode` and `ubus` that write down what they get.
    fn recording(&self, ucode_exit: u8) {
        self.program(
            "ucode",
            &format!(
                "echo \"$@\" >> \"$ROUTER/ucode\"; cat > \"$ROUTER/request\"; echo '{{}}'; exit {ucode_exit}"
            ),
        );
        self.program("ubus", "echo \"$@\" >> \"$ROUTER/ubus\"; echo '{\"a\":1}'");
    }
}

#[test]
fn programs_get_their_input_and_keep_their_status() {
    let Some(fake) = Fake::new() else { return };
    let exec = Exec::read(["sh", "-c", "cat; printf 'err' >&2; exit 3"]).stdin("da'ta\n");
    let out = fake.router().exec(&exec).unwrap();
    assert_eq!(out.exit, 3);
    assert_eq!(out.stdout, b"da'ta\n");
    assert_eq!(out.stderr, b"err");
    assert_eq!(fake.starts(), 1);
}

#[test]
fn secrets_go_to_ucode_over_stdin_and_never_into_arguments() {
    let Some(fake) = Fake::new() else { return };
    fake.recording(0);
    let call = Call::write("uci", "set").arg("values", json!({ "key": SECRET }));
    assert_eq!(fake.router().call(&call).unwrap(), json!({}));
    let request: Value = serde_json::from_str(&fake.read("request")).unwrap();
    assert_eq!(
        request,
        json!({"object": "uci", "method": "set", "timeout": 30, "params": {"values": {"key": SECRET}}})
    );
    assert!(!fake.read("ucode").contains(SECRET));
    assert_eq!(fake.read("ubus"), "");
}

#[test]
fn without_ucode_a_secret_is_not_sent_at_all() {
    let Some(fake) = Fake::new() else { return };
    fake.recording(101);
    let router = fake.router();
    let secret = Call::write("uci", "set").arg("values", json!({ "key": SECRET }));
    let e = router.call(&secret).unwrap_err();
    assert!(e.to_string().contains("ucode-mod-ubus"), "{e}");
    assert!(!e.to_string().contains(SECRET));
    assert_eq!(fake.read("ubus"), "");
    let harmless = Call::write("rc", "init").arg("name", "cron");
    assert_eq!(router.call(&harmless).unwrap(), json!({"a": 1}));
    assert_eq!(
        fake.read("ubus"),
        "-t 30 -S call rc init {\"name\":\"cron\"}\n"
    );
}

#[test]
fn a_group_of_reads_needs_one_shell() {
    let Some(fake) = Fake::new() else { return };
    fake.program(
        "ubus",
        "case $6 in none) exit 4;; *) echo \"{\\\"it\\\":\\\"$6\\\"}\";; esac",
    );
    let router = fake.router();
    let read = |method: &str| Call::read("x", method);
    let out = router.calls(&[read("a"), read("none"), read("b")]);
    assert_eq!(out[0].as_ref().unwrap(), &json!({"it": "a"}));
    assert!(out[1].as_ref().unwrap_err().is_missing());
    assert_eq!(out[2].as_ref().unwrap(), &json!({"it": "b"}));
    assert_eq!(fake.starts(), 1);
}

#[test]
fn the_session_is_the_user_on_this_router_without_a_client() {
    let Some(fake) = Fake::new() else { return };
    fake.program("id", "echo root");
    fake.program("uname", "echo gate");
    let router = fake.router();
    for _ in 0..2 {
        let s = router.session().unwrap();
        assert_eq!(
            (s.transport.as_str(), s.host.as_str(), s.user.as_str()),
            ("local", "gate", "root")
        );
        assert_eq!(s.client_address, None);
    }
    assert_eq!(fake.starts(), 1);
    router.reconnect().unwrap();
    router.session().unwrap();
    assert_eq!(fake.starts(), 3, "asked again after reconnect");
}

#[test]
fn a_program_that_takes_too_long_is_given_up() {
    let Some(fake) = Fake::new() else { return };
    let start = Instant::now();
    let e = fake
        .router()
        .exec(&Exec::write(["sleep", "60"]).timeout(1))
        .unwrap_err();
    assert!(start.elapsed() < Duration::from_secs(20));
    assert_eq!(e.exit_code(), 1, "{e}");
    assert!(e.to_string().contains("within 1 seconds"), "{e}");
    assert!(e.to_string().contains("may have been carried out"), "{e}");
}

#[test]
fn a_shell_that_cannot_start_sends_nothing() {
    let router = LocalRouter::with_shell("no-such-shell-openwrtctl".into());
    let e = router.exec(&Exec::write(["reboot"])).unwrap_err();
    assert!(matches!(e, Error::NotSent(_)), "{e:?}");
}

#[test]
fn elsewhere_than_on_openwrt_it_is_a_clear_error() {
    let dir = tempfile::tempdir().unwrap();
    let router = LocalRouter {
        release: Some(dir.path().join("openwrt_release")),
        ..LocalRouter::with_shell("no-such-shell-openwrtctl".into())
    };
    for e in [
        router.exec(&Exec::read(["true"])).unwrap_err(),
        router.call(&Call::read("system", "board")).unwrap_err(),
        router.session().unwrap_err(),
        router.reconnect().unwrap_err(),
    ] {
        assert_eq!(e.exit_code(), 2, "{e}");
        assert!(e.to_string().contains("OpenWrt router itself"), "{e}");
        assert!(e.to_string().contains("setup HOST"), "{e}");
    }
    let defaults = LocalRouter::new();
    assert_eq!(defaults.shell, Path::new("/bin/sh"));
    assert_eq!(defaults.release.as_deref(), Some(Path::new(RELEASE_FILE)));
}

/// What MCP relies on: a write is refused before any shell starts.
#[test]
fn read_only_refuses_writes_before_anything_runs() {
    let Some(fake) = Fake::new() else { return };
    fake.recording(0);
    let guarded = ReadOnly(fake.router());
    let write = Call::write("system", "reboot");
    assert!(matches!(guarded.call(&write), Err(Error::ReadOnly(_))));
    let exec = Exec::write(["reboot"]);
    assert!(matches!(guarded.exec(&exec), Err(Error::ReadOnly(_))));
    let out = guarded.calls(&[Call::read("a", "b"), write]);
    assert!(matches!(out[1], Err(Error::ReadOnly(_))));
    assert_eq!(fake.read("ubus"), "-t 30 -S call a b\n");
    assert_eq!(fake.starts(), 1, "only the read ran");
    assert_eq!(Exec::read(["x"]).effect, Effect::Read);
}

#[test]
fn the_password_variable_does_not_reach_the_routers_programs() {
    let Some(fake) = Fake::new() else { return };
    let router = fake.router().env(crate::credentials::VARIABLE, SECRET);
    let script = r#"echo "${OPENWRTCTL_PASSWORD-unset} $ROUTER""#;
    let out = router.exec(&Exec::read(["sh", "-c", script])).unwrap();
    assert!(!out.text().contains(SECRET), "{}", out.text());
    assert!(out.text().starts_with("unset "), "{}", out.text());
}
