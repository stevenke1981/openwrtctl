use super::{config, config_text, trust};
use crate::config::{Config, Http, Source, Ssh, Transport};
use crate::context::Ctx;
use crate::credentials::{Credentials, from_env};
use crate::error::{Error, Result};
use crate::model::release::Board;
use crate::outcome::{Outcome, safe};
use crate::router::http::{HttpRouter, host_port, url};
use crate::router::local::LocalRouter;
use crate::router::ssh::SshRouter;
use crate::router::ssh_target::{Destination, check_host, ssh_program};
use crate::router::tls::Pins;
use crate::router::{Router, SessionInfo};
use crate::secret::Secret;
use serde_json::json;

/// Nothing is saved unless the connection works. Other settings in the file stay as they are.
#[derive(Debug, clap::Args)]
pub struct Args {
    /// Address, host name, or an alias from your SSH configuration
    pub host: Option<String>,
    /// User on the router
    #[arg(long)]
    pub user: Option<String>,
    /// Port of SSH, or of HTTPS with --http
    #[arg(long, value_parser = clap::value_parser!(u16).range(1..))]
    pub port: Option<u16>,
    /// Private key for SSH
    #[arg(long, value_name = "FILE", conflicts_with = "http")]
    pub key: Option<String>,
    /// Use the ubus HTTP API with a password instead of SSH
    #[arg(long)]
    pub http: bool,
    /// Program and arguments that print the password; give it last
    #[arg(long, num_args = 1.., allow_hyphen_values = true, value_name = "PROGRAM",
          requires = "http", conflicts_with_all = ["keyring", "env"])]
    pub password_command: Option<Vec<String>>,
    /// Keep the password in the system's credential store
    #[arg(long, requires = "http", conflicts_with = "env")]
    pub keyring: bool,
    /// Take the password from OPENWRTCTL_PASSWORD every time
    #[arg(long, requires = "http")]
    pub env: bool,
    /// openwrtctl runs on the router itself: use its own shell, no address or sign-in
    #[arg(long, conflicts_with_all = ["host", "http", "user", "port", "key"])]
    pub local: bool,
}

pub fn run(ctx: &Ctx, args: &Args) -> Result<Outcome> {
    let new = plan(ctx, args)?;
    let mut to_store = None;
    let (session, board) = match new.router.transport {
        Transport::Ssh => {
            let found = over_ssh(ctx, &new)?;
            let on_openwrt = std::path::Path::new(crate::router::local::RELEASE_FILE).exists();
            if let Some(hint) = loopback_hint(&found.0, on_openwrt) {
                eprintln!("openwrtctl: warning: {hint}");
            }
            found
        }
        Transport::Local => test(&LocalRouter::new())?,
        Transport::Http => {
            let address = url(&new)?;
            // The certificate is shown and confirmed like an SSH host key, before any password.
            if address.scheme() == "https" && !new.http.verify {
                trust::http(ctx, &new, false, &Pins::standard()?)?;
            }
            let host = host_port(&address);
            let credentials = Credentials::new(&new, &host, ctx.no_input);
            if args.keyring {
                let password = match from_env()? {
                    Some(p) => p,
                    None => credentials.asked(" and OPENWRTCTL_PASSWORD is not set")?,
                };
                let found = test(&HttpRouter::with_password(&new, password.clone(), None))?;
                to_store = Some((credentials, password));
                found
            } else {
                test(&HttpRouter::new(&new, ctx.no_input)?)?
            }
        }
    };
    save(ctx, &new, to_store, &session, board)
}

/// The configuration to try. Settings of another router are not carried over to a new one.
fn plan(ctx: &Ctx, args: &Args) -> Result<Config> {
    let old = &ctx.config;
    let mut new = old.clone();
    // It is saved to the user's own file, which then replaces the system-wide one.
    new.system = None;
    new.router.transport = match (args.http, args.local) {
        (true, _) => Transport::Http,
        (false, true) => Transport::Local,
        (false, false) => Transport::Ssh,
    };
    if args.local {
        new.router.host.clear();
        if !old.router.host.is_empty() {
            new.ssh = Ssh::default();
            new.http = Http {
                keyring_service: old.http.keyring_service.clone(),
                ..Default::default()
            };
        }
        return Ok(new);
    }
    // Before any connection or password: there is nowhere to keep it.
    if args.keyring && !crate::credentials::vault::AVAILABLE {
        return Err(Error::Usage(
            crate::credentials::vault::missing().to_string(),
        ));
    }
    let mut missing = vec![];
    match &args.host {
        Some(h) => new.router.host = h.clone(),
        None if !ctx.no_input => new.router.host = ask("Address of the router: ")?,
        None => missing.push("host"),
    }
    if args.env && from_env()?.is_none() {
        missing.push("password");
    }
    if args.keyring && ctx.no_input && from_env()?.is_none() {
        missing.push("password");
    }
    if !missing.is_empty() {
        return Err(Error::need(
            format!(
                "missing: {}. The host is the first argument; the password comes from \
                 OPENWRTCTL_PASSWORD here",
                missing.join(", ")
            ),
            &missing,
        ));
    }
    check_host(&new.router.host)?;
    if new.router.host != old.router.host {
        new.ssh = Ssh::default();
        new.http = Http {
            keyring_service: old.http.keyring_service.clone(),
            ..Default::default()
        };
    }
    if args.http {
        if let Some(user) = &args.user {
            new.http.username = user.clone();
        }
        if let Some(port) = args.port {
            new.http.url.clear();
            let mut address = url(&new)?;
            address
                .set_port(Some(port))
                .map_err(|()| Error::Usage("this address cannot have a port".into()))?;
            new.http.url = address.into();
        }
        if let Some(command) = &args.password_command {
            new.http.password_command = command.clone();
            new.http.source = Source::Command;
        } else if args.keyring {
            new.http.source = Source::Keyring;
        } else if args.env {
            new.http.source = Source::Env;
        }
        url(&new)?;
    } else {
        if let Some(user) = &args.user {
            new.ssh.user = user.clone();
        }
        if let Some(port) = args.port {
            new.ssh.port = port;
        }
        if let Some(key) = &args.key {
            new.ssh.key_file = key.clone();
        }
    }
    Ok(new)
}

fn ask(question: &str) -> Result<String> {
    use std::io::Write;
    eprint!("{question}");
    std::io::stderr().flush()?;
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    Ok(answer.trim().to_string())
}

type Found = (SessionInfo, Option<Board>);

/// SSH from the router to itself works, but `local` is the way there.
fn loopback_hint(session: &SessionInfo, on_openwrt: bool) -> Option<String> {
    let client = session.client_address?.to_canonical();
    (on_openwrt && client.is_loopback()).then(|| {
        "this SSH connection goes from the router to itself. openwrtctl setup --local does the \
         same without SSH; either way, changes that can cut access wait for you to confirm them \
         from a new connection"
            .to_string()
    })
}

fn over_ssh(ctx: &Ctx, new: &Config) -> Result<Found> {
    let connect = || test(&SshRouter::new(new, ctx.no_input)?);
    match connect() {
        Err(Error::NeedInput { missing, .. }) if missing == ["host_key"] => {
            trust::ssh(ctx, &Destination::new(new, ssh_program()), false)?;
            connect()
        }
        other => other,
    }
}

/// Signs in and asks what this is. An account that may not read that is still a working one.
fn test(router: &dyn Router) -> Result<Found> {
    let session = router.session()?;
    match Board::load(router) {
        Ok(b) => Ok((session, Some(b))),
        Err(Error::Ubus { code: 6, .. }) => Ok((session, None)),
        Err(e) => Err(e),
    }
}

fn save(
    ctx: &Ctx,
    new: &Config,
    to_store: Option<(Credentials, Secret)>,
    session: &SessionInfo,
    board: Option<Board>,
) -> Result<Outcome> {
    let file = config::file(&ctx.config)?;
    let text = match std::fs::read_to_string(&file) {
        Ok(t) => t,
        // The user's file starts as a copy of the system-wide one the settings came from.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => match &ctx.config.system {
            Some(system) => std::fs::read_to_string(system)
                .map_err(|e| Error::failed(format!("cannot read {}: {e}", system.display())))?,
            None => String::new(),
        },
        Err(e) => {
            return Err(Error::failed(format!(
                "cannot read {}: {e}",
                file.display()
            )));
        }
    };
    let always = [("router", "host"), ("router", "transport")];
    let (edited, comments_lost) = config_text::update(&text, &ctx.config, new, &always)?;
    if let Some((credentials, password)) = to_store {
        credentials.store(&password)?;
    }
    let mut backup = None;
    if comments_lost {
        let copy = file.with_extension("toml.bak");
        crate::config::write_private(&copy, &text)?;
        backup = Some(copy.display().to_string());
    }
    crate::config::write_private(&file, &edited)?;
    let mut saved = Config::load(Some(&file))?;
    saved.file = new.file.clone();
    if saved != *new {
        return Err(Error::failed(format!(
            "{} does not contain what was written to it",
            file.display()
        )));
    }
    let what = match &board {
        Some(b) => format!(
            "{} ({}), {} {}",
            safe(&b.hostname),
            safe(&b.model),
            safe(&b.distribution),
            safe(&b.version)
        ),
        None => "the router; this user may not read its model".into(),
    };
    let mut text = format!(
        "Connected to {what} as {} over {}.\nSaved to {}\n",
        safe(&session.user),
        session.transport,
        file.display()
    );
    if let Some(b) = &backup {
        text += &format!("Comments could not be kept; the old file is {b}\n");
    }
    let data = json!({
        "session": session,
        "board": board,
        "file": file.display().to_string(),
        "backup": backup,
    });
    Ok(Outcome::new(data, text))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::FakeRouter;

    fn args(line: &[&str]) -> Args {
        use clap::Parser;
        #[derive(clap::Parser)]
        struct Line {
            #[command(flatten)]
            args: Args,
        }
        Line::try_parse_from([&["x"], line].concat()).unwrap().args
    }

    #[test]
    fn settings_of_another_router_are_dropped() {
        let mut ctx = FakeRouter::new().ctx();
        ctx.config.router.host = "192.0.2.1".into();
        ctx.config.ssh.port = 2222;
        ctx.config.alert.max_celsius = 70;
        let same = plan(&ctx, &args(&["192.0.2.1", "--user", "admin"])).unwrap();
        assert_eq!((same.ssh.port, same.ssh.user.as_str()), (2222, "admin"));
        let other = plan(&ctx, &args(&["192.0.2.2"])).unwrap();
        assert_eq!((other.ssh.port, other.alert.max_celsius), (0, 70));
    }

    #[test]
    fn http_settings() {
        let ctx = FakeRouter::new().ctx();
        let line = [
            "2001:db8::1",
            "--http",
            "--port",
            "8443",
            "--password-command",
            "pass",
            "-x",
        ];
        let new = plan(&ctx, &args(&line)).unwrap();
        assert_eq!(new.http.url, "https://[2001:db8::1]:8443/ubus");
        assert_eq!(new.http.password_command, ["pass", "-x"]);
        assert_eq!(new.http.source, Source::Command);
    }

    #[test]
    fn local_needs_no_host_and_drops_the_old_routers_settings() {
        let mut ctx = FakeRouter::new().ctx();
        ctx.config.router.host = "192.0.2.1".into();
        ctx.config.ssh.port = 2222;
        ctx.config.system = Some("/etc/openwrtctl/config.toml".into());
        let new = plan(&ctx, &args(&["--local"])).unwrap();
        assert_eq!(new.router.transport, Transport::Local);
        assert_eq!((new.router.host.as_str(), new.ssh.port), ("", 0));
        assert_eq!(new.system, None, "saved to the user's own file");
        for line in [
            &["--local", "192.0.2.1"][..],
            &["--local", "--http"],
            &["--local", "--user", "x"],
        ] {
            use clap::Parser;
            #[derive(clap::Parser)]
            struct Line {
                #[command(flatten)]
                args: Args,
            }
            assert!(
                Line::try_parse_from([&["x"], line].concat()).is_err(),
                "{line:?}"
            );
        }
    }

    #[test]
    fn local_is_saved_only_where_it_works() {
        if std::path::Path::new(crate::router::local::RELEASE_FILE).exists() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let mut ctx = FakeRouter::new().ctx();
        ctx.config.file = dir.path().join("config.toml");
        let e = run(&ctx, &args(&["--local"])).unwrap_err();
        assert_eq!(e.exit_code(), 2, "{e}");
        assert!(e.to_string().contains("OpenWrt router itself"), "{e}");
        assert!(!ctx.config.file.exists());
    }

    #[test]
    fn the_users_file_starts_from_the_system_file() {
        let dir = tempfile::tempdir().unwrap();
        let system = dir.path().join("system.toml");
        std::fs::write(
            &system,
            "# installed\n[router]\ntransport = \"local\"\n[alert]\nmax_celsius = 70\n",
        )
        .unwrap();
        let mut ctx = FakeRouter::new().ctx();
        ctx.config = Config::parse(&std::fs::read_to_string(&system).unwrap()).unwrap();
        ctx.config.file = dir.path().join("mine.toml");
        ctx.config.system = Some(system);
        let new = plan(&ctx, &args(&["--local"])).unwrap();
        let session = SessionInfo {
            transport: "local".into(),
            host: "gate".into(),
            user: "root".into(),
            client_address: None,
        };
        save(&ctx, &new, None, &session, None).unwrap();
        let saved = Config::load(Some(&ctx.config.file)).unwrap();
        assert_eq!(saved.alert.max_celsius, 70);
        assert_eq!(saved.router.transport, Transport::Local);
    }

    /// The router packages are built without a credential store.
    #[test]
    #[cfg(not(feature = "keyring"))]
    fn without_a_credential_store_keyring_is_refused_at_once() {
        let router = FakeRouter::new();
        let ctx = router.ctx();
        let e = plan(&ctx, &args(&["192.0.2.1", "--http", "--keyring"])).unwrap_err();
        assert_eq!(e.exit_code(), 2, "{e}");
        assert!(e.to_string().contains("has none"), "{e}");
        assert_eq!(router.sent(), []);
    }

    #[test]
    fn ssh_to_the_router_itself_points_to_local() {
        let session = |client: &str| SessionInfo {
            transport: "ssh".into(),
            host: "127.0.0.1".into(),
            user: "root".into(),
            client_address: Some(client.parse().unwrap()),
        };
        for client in ["127.0.0.1", "::1", "::ffff:127.0.0.1"] {
            let hint = loopback_hint(&session(client), true).unwrap();
            assert!(hint.contains("setup --local"), "{hint}");
            assert!(loopback_hint(&session(client), false).is_none());
        }
        assert!(loopback_hint(&session("192.0.2.100"), true).is_none());
    }

    #[test]
    fn a_missing_or_wrong_host_is_found_before_connecting() {
        let ctx = FakeRouter::new().ctx();
        let e = plan(&ctx, &args(&[])).unwrap_err();
        assert_eq!(e.to_json()["error"]["missing"][0], "host");
        assert_eq!(
            plan(&ctx, &args(&["a/b", "--http"]))
                .unwrap_err()
                .exit_code(),
            2
        );
        assert_eq!(plan(&ctx, &args(&["a b"])).unwrap_err().exit_code(), 2);
    }
}
