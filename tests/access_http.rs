//! The HTTP connection against a small uhttpd on 127.0.0.1.
mod access_support;

use access_support::server::{Identity, PASSWORD, Server};
use openwrtctl::config::Config;
use openwrtctl::error::{Error, Result};
use openwrtctl::router::http::HttpRouter;
use openwrtctl::router::tls::Pins;
use openwrtctl::router::{Call, Exec, Router};
use openwrtctl::secret::Secret;
use serde_json::{Value, json};
use tempfile::TempDir;

struct Case {
    dir: TempDir,
    id: Identity,
    server: Server,
}

impl Case {
    fn new() -> Self {
        let id = Identity::new();
        Case {
            dir: tempfile::tempdir().unwrap(),
            server: Server::new(Some(&id)),
            id,
        }
    }
    fn pins(&self) -> Pins {
        Pins::new(self.dir.path().join("certificates.json"))
    }
    fn router(&self) -> HttpRouter {
        self.router_with(PASSWORD, |_| {})
    }
    fn router_with(&self, password: &str, change: impl FnOnce(&mut Config)) -> HttpRouter {
        let mut config = Config::default();
        config.http.url = self.server.url();
        change(&mut config);
        HttpRouter::with_password(&config, Secret::new(password), Some(self.pins())).learning(true)
    }
}

fn board(router: &HttpRouter) -> Result<Value> {
    router.call(&Call::read("system", "board"))
}

#[test]
fn signs_in_once_and_out_at_the_end() {
    let case = Case::new();
    let router = case.router();
    assert_eq!(case.server.requests(), 0, "nothing before the first call");
    assert_eq!(board(&router).unwrap()["model"], "Test");
    let call = Call::write("system", "reboot");
    assert_eq!(router.call(&call).unwrap(), Value::Null);
    let s = router.session().unwrap();
    assert_eq!((s.transport.as_str(), s.user.as_str()), ("http", "root"));
    assert_eq!(s.client_address, None);
    drop(router);
    assert_eq!(
        case.server.calls(),
        [
            "session login",
            "system board",
            "system reboot",
            "session destroy"
        ]
    );
    let pin = case.pins().get(&case.server.host()).unwrap();
    assert_eq!(pin.unwrap(), case.id.fingerprint);
}

#[test]
fn another_certificate_gets_nothing() {
    let case = Case::new();
    board(&case.router()).unwrap();
    let before = case.server.requests();
    case.server.change(|b| b.identity = Some(Identity::new()));
    let router = case.router();
    for e in [
        board(&router).unwrap_err(),
        router.session().unwrap_err(),
        router.reconnect().unwrap_err(),
    ] {
        assert_eq!(e.exit_code(), 7, "{e}");
        assert!(e.to_string().contains("trust --reset"), "{e}");
    }
    assert_eq!(case.server.requests(), before);
    let pin = case.pins().get(&case.server.host()).unwrap();
    assert_eq!(pin.unwrap(), case.id.fingerprint, "the pin stays");
}

#[test]
fn a_certificate_that_changes_in_between_is_noticed_by_reconnect() {
    let case = Case::new();
    let router = case.router();
    board(&router).unwrap();
    let before = case.server.requests();
    case.server.change(|b| b.identity = Some(Identity::new()));
    assert_eq!(router.reconnect().unwrap_err().exit_code(), 7);
    assert_eq!(case.server.requests(), before);
}

#[test]
fn a_copied_certificate_is_not_enough() {
    let case = Case::new();
    case.pins()
        .add(&case.server.host(), &case.id.fingerprint)
        .unwrap();
    let impostor = Identity::impostor(&case.id);
    case.server.change(|b| b.identity = Some(impostor));
    assert!(board(&case.router()).is_err());
    assert_eq!(case.server.requests(), 0);
}

#[test]
fn an_unreadable_pin_file_stops_everything() {
    let case = Case::new();
    std::fs::write(case.pins().file(), "{").unwrap();
    assert!(board(&case.router()).is_err());
    assert_eq!(case.server.requests(), 0);
}

#[test]
fn nobody_watching_means_no_first_certificate() {
    let case = Case::new();
    let mut config = Config::default();
    config.http.url = case.server.url();
    let router = HttpRouter::with_password(&config, Secret::new(PASSWORD), Some(case.pins()));
    let e = board(&router).unwrap_err();
    assert_eq!(e.exit_code(), 3, "{e}");
    assert_eq!(case.server.requests(), 0);
    assert!(!case.pins().file().exists());
}

#[test]
fn a_program_with_input_is_never_sent_over_http() {
    let case = Case::new();
    let router = case.router();
    board(&router).unwrap();
    let before = case.server.requests();
    let e = router.exec(&Exec::write(["sh"]).stdin("x")).unwrap_err();
    assert!(matches!(e, Error::NotSent(_)), "{e:?}");
    assert!(e.to_string().contains("only be changed over SSH"), "{e}");
    assert_eq!(case.server.requests(), before);
}

#[test]
fn a_closed_port_is_not_sent() {
    let case = Case::new();
    let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/ubus", free.local_addr().unwrap());
    drop(free);
    let router = case.router_with(PASSWORD, |c| c.http.url = url);
    let e = router.call(&Call::write("system", "reboot")).unwrap_err();
    assert!(matches!(e, Error::NotSent(_)), "{e:?}");
}

#[test]
fn the_systems_authorities_do_not_know_a_self_signed_certificate() {
    let case = Case::new();
    let router = case.router_with(PASSWORD, |c| c.http.verify = true);
    let e = board(&router).unwrap_err();
    assert!(e.to_string().contains("not trusted"), "{e}");
    assert_eq!(case.server.requests(), 0);
    assert!(!case.pins().file().exists());
}

#[test]
fn a_wrong_password_is_tried_once() {
    let case = Case::new();
    let router = case.router_with("wrong-hunter33", |_| {});
    for _ in 0..3 {
        let e = board(&router).unwrap_err();
        assert_eq!(e.exit_code(), 4, "{e}");
        assert!(!format!("{e} {e:?}").contains("hunter33"));
    }
    assert!(router.reconnect().is_err());
    drop(router);
    assert_eq!(case.server.calls(), ["session login"]);
}

#[test]
fn an_expired_session_is_renewed_and_the_call_runs_once() {
    let case = Case::new();
    let router = case.router();
    board(&router).unwrap();
    case.server.change(|b| {
        b.session = None;
        b.calls.clear();
    });
    router.call(&Call::write("system", "reboot")).unwrap();
    assert_eq!(
        case.server.calls(),
        [
            "system reboot",
            "session access",
            "session login",
            "system reboot"
        ],
        "the first one was refused, not carried out"
    );
}

#[test]
fn a_forbidden_call_is_not_an_expired_session() {
    let case = Case::new();
    let router = case.router();
    board(&router).unwrap();
    let e = router.call(&Call::write("uci", "set")).unwrap_err();
    assert_eq!(e.exit_code(), 5, "{e}");
    assert_eq!(case.server.count("session login"), 1);
    assert_eq!(case.server.count("uci set"), 1);
    let e = router.call(&Call::read("missing", "x")).unwrap_err();
    assert!(e.is_missing(), "{e}");
}

#[test]
fn a_write_is_not_repeated_after_a_broken_connection() {
    let case = Case::new();
    let router = case.router();
    board(&router).unwrap();
    case.server.change(|b| b.raw = Some(""));
    let e = router.call(&Call::write("system", "reboot")).unwrap_err();
    assert_eq!(e.exit_code(), 6, "{e}");
    assert!(e.to_string().contains("may have been carried out"), "{e}");
    assert_eq!(case.server.count("hangup"), 1);
}

#[test]
fn reconnect_keeps_the_session_that_has_to_confirm() {
    let case = Case::new();
    let router = case.router();
    board(&router).unwrap();
    router.reconnect().unwrap();
    assert_eq!(case.server.count("session login"), 1);
    case.server.change(|b| b.session = None);
    router.reconnect().unwrap();
    assert_eq!(case.server.count("session login"), 2);
}

#[test]
fn redirects_and_other_servers_are_explained() {
    let case = Case::new();
    for (raw, part) in [
        (
            "HTTP/1.1 307 X\r\nLocation: https://192.0.2.9/ubus\r\nContent-Length: 0\r\n\r\n",
            "redirects to https://192.0.2.9/ubus",
        ),
        (
            "HTTP/1.1 404 X\r\nContent-Length: 0\r\n\r\n",
            "uhttpd-mod-ubus",
        ),
        ("HTTP/1.1 200 X\r\nContent-Length: 2\r\n\r\nhi", "ubus API"),
        (
            "HTTP/1.1 200 X\r\nContent-Length: 2\r\n\r\n[]",
            "unreadable",
        ),
        ("HTTP/1.1 200 X\r\nContent-Length: 1\r\n\r\n1", "unreadable"),
    ] {
        case.server.change(|b| b.raw = Some(raw));
        let e = board(&case.router()).unwrap_err().to_string();
        assert!(e.contains(part), "{e}");
        assert!(!e.contains(PASSWORD));
    }
}

#[test]
fn programs_run_through_rpcd() {
    let case = Case::new();
    let router = case.router();
    case.server.change(|b| {
        b.method = |object, method, args| match (object, method) {
            ("file", "exec") => Some(match args["command"].as_str().unwrap() {
                "uptime" => json!([0, {"code": 3, "stdout": args["params"][0], "stderr": "e"}]),
                "big" => json!([8]),
                "forbidden" => json!([6]),
                _ => json!([4]),
            }),
            _ => Some(json!([0, {}])),
        }
    });
    let run = |argv: &[&str]| router.exec(&Exec::read(argv.iter().copied()));
    let out = run(&["uptime", "a 'b'"]).unwrap();
    assert_eq!((out.exit, out.text().as_str()), (3, "a 'b'"));
    assert_eq!(run(&["nothing"]).unwrap().exit, 127);
    assert!(run(&["big"]).unwrap_err().to_string().contains("ssh"));
    let e = run(&["forbidden"]).unwrap_err();
    assert!(matches!(e, Error::Ubus { code: 6, .. }));
    assert!(e.to_string().contains("ssh transport"), "{e}");
}

#[test]
fn a_plain_http_router_works() {
    let case = Case::new();
    let plain = Server::new(None);
    let router = case.router_with(PASSWORD, |c| c.http.url = plain.url());
    board(&router).unwrap();
    let file = router.objects("file").unwrap();
    assert_eq!(file["file"]["exec"]["command"], "string");
    assert!(!case.pins().file().exists());
}

#[test]
fn addresses_with_a_password_are_refused_without_repeating_it() {
    let case = Case::new();
    for bad in [
        "https://root:hunter33@192.0.2.1/ubus",
        "ftp://192.0.2.1/",
        "https://192.0.2.1/ubus?password=hunter33",
    ] {
        let router = case.router_with(PASSWORD, |c| c.http.url = bad.into());
        let e = board(&router).unwrap_err();
        assert_eq!(e.exit_code(), 2, "{e}");
        assert!(!e.to_string().contains("hunter33"), "{e}");
    }
}
