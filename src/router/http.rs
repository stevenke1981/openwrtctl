//! The router over the ubus HTTP API (`uhttpd-mod-ubus`), as LuCI uses it.
use super::tls::{self, PinVerifier, Pins};
use super::{Call, Effect, Exec, ExecOutput, Router, SessionInfo};
use crate::config::Config;
use crate::credentials::Credentials;
use crate::error::{Error, Result};
use crate::secret::Secret;
use reqwest::Url;
use reqwest::blocking::Client;
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::io::Read;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

const NO_SESSION: &str = "00000000000000000000000000000000";
/// Seconds without a call after which the router forgets the session.
const SESSION_SECS: u64 = 300;
const MAX_ANSWER: u64 = 16 << 20;
/// `UH_UBUS_MAX_POST_SIZE` of uhttpd.
const MAX_REQUEST: usize = 64 << 10;

const ACCESS_DENIED: i64 = -32002;
const SESSION_NOT_FOUND: i64 = -32001;
const OBJECT_NOT_FOUND: i64 = -32000;

type PasswordSource = Box<dyn Fn() -> Result<Secret> + Send + Sync>;

pub struct HttpRouter {
    config: Config,
    password: PasswordSource,
    pins: Option<Pins>,
    /// Whether a first certificate may be trusted without `trust` or `setup`. Never where nobody
    /// watches (`--no-input`, `mcp`): a certificate learned there was checked by nobody.
    learn: bool,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    client: Option<(Client, Option<Arc<PinVerifier>>)>,
    session: Option<Secret>,
    password: Option<Secret>,
    /// The router said no. It is not asked again: repeated failures can lock the account.
    refused: Option<String>,
    warned: bool,
    last_id: u64,
}

/// What came back for one JSON-RPC request.
enum Reply {
    /// The method ran: ubus status and data.
    Status(i64, Value),
    /// uhttpd refused the request: the method did not run.
    Refused(i64),
}

struct Request<'a> {
    object: &'a str,
    method: &'a str,
    params: &'a Map<String, Value>,
    effect: Effect,
    timeout: Duration,
}

impl HttpRouter {
    /// Does not connect yet.
    pub fn new(config: &Config, no_input: bool) -> Result<Self> {
        let source = config.clone();
        let password = Box::new(move || {
            let host = host_port(&url(&source)?);
            Credentials::new(&source, &host, no_input).password()
        });
        Ok(Self::build(config, password, None).learning(!no_input))
    }
    /// With a password that is already known and, for tests, another file for the certificates.
    /// It does not learn a first certificate unless `learning` says so.
    pub fn with_password(config: &Config, password: Secret, pins: Option<Pins>) -> Self {
        Self::build(config, Box::new(move || Ok(password.clone())), pins)
    }
    fn build(config: &Config, password: PasswordSource, pins: Option<Pins>) -> Self {
        HttpRouter {
            config: config.clone(),
            password,
            pins,
            learn: false,
            state: Mutex::default(),
        }
    }
    pub fn learning(mut self, learn: bool) -> Self {
        self.learn = learn;
        self
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn connect_timeout(&self) -> Duration {
        Duration::from_secs(self.config.router.connect_timeout_secs.max(1))
    }

    /// Checks the certificate, or learns it, before anything is sent.
    fn client(&self, st: &mut State, url: &Url) -> Result<(Client, Option<Arc<PinVerifier>>)> {
        if let Some(c) = &st.client {
            return Ok(c.clone());
        }
        super::tls::install_provider();
        let mut builder = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .pool_idle_timeout(Duration::from_secs(10))
            .connect_timeout(self.connect_timeout());
        let mut verifier = None;
        if url.scheme() == "http" {
            if !st.warned {
                st.warned = true;
                eprintln!(
                    "openwrtctl: warning: {url} is not encrypted, the password can be read on \
                     the network"
                );
            }
        } else if !self.config.http.verify {
            let standard;
            let pins = match &self.pins {
                Some(p) => p,
                None => {
                    standard = Pins::standard()?;
                    &standard
                }
            };
            let host = host_port(url);
            let pin = match pins.get(&host)? {
                Some(p) => p,
                None if !self.learn => {
                    return Err(Error::need(
                        format!(
                            "the certificate of {host} is not trusted yet and nobody can check it \
                             here: run `openwrtctl trust` or `openwrtctl setup` in a terminal first"
                        ),
                        &["certificate"],
                    ));
                }
                None => {
                    let (name, port) = address(url);
                    let learned = tls::learn(&name, port, self.connect_timeout())?;
                    let learned = pins.add(&host, &learned)?;
                    eprintln!(
                        "openwrtctl: trusting the certificate of {host} from now on, SHA-256 \
                         {learned}"
                    );
                    learned
                }
            };
            let v = PinVerifier::new(Some(pin));
            builder = builder.tls_backend_preconfigured(v.client_config()?);
            verifier = Some(v);
        }
        let client = builder
            .build()
            .map_err(|e| Error::failed(format!("cannot set up HTTP: {}", causes(&e))))?;
        st.client = Some((client.clone(), verifier.clone()));
        Ok((client, verifier))
    }

    /// Sends one JSON-RPC message. Nothing here repeats a request.
    fn post(
        &self,
        st: &mut State,
        method: &str,
        params: Value,
        timeout: Duration,
        effect: Effect,
    ) -> Result<Value> {
        let url = url(&self.config)?;
        let (client, verifier) = self.client(st, &url)?;
        st.last_id += 1;
        let body = json!({"jsonrpc": "2.0", "id": st.last_id, "method": method, "params": params})
            .to_string();
        if body.len() > MAX_REQUEST {
            return Err(Error::failed(
                "this request is too large for the HTTP API (64 KiB): use the ssh transport",
            ));
        }
        let host = host_port(&url);
        let maybe = match effect {
            Effect::Read => "",
            Effect::Write => "; the request may have been carried out",
        };
        let response = client
            .post(url.clone())
            .header("content-type", "application/json")
            .timeout(timeout)
            .body(body)
            .send()
            .map_err(|e| {
                if let Some(now) = verifier.as_ref().and_then(|v| v.mismatch()) {
                    return changed(&host, &now);
                }
                let e = e.without_url();
                let text = causes(&e);
                if e.is_connect() && text.contains("certificate") {
                    return Error::failed(format!(
                        "the certificate of {host} is not trusted by this computer: {text}. Set \
                         http.verify = false to trust this one certificate"
                    ));
                }
                // No byte of a request is written before the connection is up.
                if e.is_connect() {
                    return Error::NotSent(format!("{host} cannot be reached: {text}"));
                }
                Error::Unreachable(format!("{host} did not answer: {text}{maybe}"))
            })?;
        let status = response.status();
        if status.is_redirection() {
            let to = response
                .headers()
                .get("location")
                .and_then(|l| l.to_str().ok())
                .unwrap_or("another address");
            return Err(Error::failed(format!(
                "{host} redirects to {to}; redirects are not followed, set http.url instead"
            )));
        }
        if status.as_u16() == 404 {
            return Err(Error::failed(format!(
                "{host} has no ubus API at {}: install the package uhttpd-mod-ubus or set http.url",
                url.path()
            )));
        }
        if !status.is_success() {
            return Err(Error::failed(format!("{host} answered with HTTP {status}")));
        }
        let mut bytes = vec![];
        response
            .take(MAX_ANSWER + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| {
                Error::Unreachable(format!("the answer of {host} broke off: {e}{maybe}"))
            })?;
        if bytes.len() as u64 > MAX_ANSWER {
            return Err(Error::failed(format!(
                "{host} sent more than 16 MiB{maybe}"
            )));
        }
        // Names of other people's networks and devices need not be valid UTF-8.
        serde_json::from_str(&String::from_utf8_lossy(&bytes))
            .map_err(|_| Error::failed(format!("{host} did not answer as a ubus API does{maybe}")))
    }

    fn send(&self, st: &mut State, session: &Secret, r: &Request) -> Result<Reply> {
        let params = json!([session.expose(), r.object, r.method, r.params]);
        let mut answer = self.post(st, "call", params, r.timeout, r.effect)?;
        if let Some(code) = answer["error"]["code"].as_i64() {
            return Ok(Reply::Refused(code));
        }
        match answer["result"][0].as_i64() {
            Some(status) => Ok(Reply::Status(status, taken(&mut answer, "/result/1"))),
            None => Err(Error::failed(format!(
                "{} {}: unreadable answer",
                r.object, r.method
            ))),
        }
    }

    fn sign_in(&self, st: &mut State) -> Result<Secret> {
        if let Some(s) = &st.session {
            return Ok(s.clone());
        }
        if let Some(why) = &st.refused {
            return Err(Error::SignIn(why.clone()));
        }
        // The certificate is checked before anybody is asked for a password.
        self.client(st, &url(&self.config)?)?;
        let password = match &st.password {
            Some(p) => p.clone(),
            None => (self.password)()?,
        };
        let user = &self.config.http.username;
        let mut params = Map::new();
        params.insert("username".into(), json!(user));
        params.insert("password".into(), json!(password.expose()));
        params.insert("timeout".into(), json!(SESSION_SECS));
        let request = Request {
            object: "session",
            method: "login",
            params: &params,
            effect: Effect::Read,
            timeout: self.connect_timeout() + Duration::from_secs(20),
        };
        match self.send(st, &Secret::new(NO_SESSION), &request)? {
            Reply::Status(0, data) => {
                let id = data["ubus_rpc_session"].as_str().unwrap_or_default();
                if id.is_empty() {
                    return Err(Error::failed("the router gave no session"));
                }
                let session = Secret::new(id);
                st.password = Some(password);
                st.session = Some(session.clone());
                Ok(session)
            }
            Reply::Status(6, _) => {
                let why = format!(
                    "wrong password for {user}, or rpcd does not allow this user. It was tried \
                     once and will not be tried again"
                );
                st.password = None;
                st.refused = Some(why.clone());
                Err(Error::SignIn(why))
            }
            Reply::Status(code, _) => Err(ubus(&request, code)),
            Reply::Refused(code) => Err(Error::failed(format!(
                "the router does not offer a sign-in over HTTP (error {code}): is rpcd running?"
            ))),
        }
    }

    /// uhttpd gives the same answer for a forbidden method and for a session that is gone.
    fn session_is_gone(&self, st: &mut State, session: &Secret) -> Result<bool> {
        let request = Request {
            object: "session",
            method: "access",
            params: &Map::new(),
            effect: Effect::Read,
            timeout: self.connect_timeout() + Duration::from_secs(10),
        };
        Ok(!matches!(
            self.send(st, session, &request)?,
            Reply::Status(0, _)
        ))
    }

    fn request(&self, st: &mut State, r: &Request) -> Result<Value> {
        let mut fresh = st.session.is_none();
        loop {
            let session = self.sign_in(st)?;
            return match self.send(st, &session, r)? {
                Reply::Status(0, data) => Ok(data),
                Reply::Status(code, _) => Err(ubus(r, code)),
                Reply::Refused(ACCESS_DENIED | SESSION_NOT_FOUND) => {
                    // The call did not run, so it can be sent again, also when it is a write.
                    if !fresh && self.session_is_gone(st, &session)? {
                        st.session = None;
                        fresh = true;
                        continue;
                    }
                    Err(ubus(r, 6))
                }
                Reply::Refused(OBJECT_NOT_FOUND) => Err(ubus(r, 4)),
                Reply::Refused(-32003) => Err(ubus(r, 7)),
                Reply::Refused(code) => Err(Error::failed(format!(
                    "{} {}: the HTTP API refused the request (error {code})",
                    r.object, r.method
                ))),
            };
        }
    }
}

fn ubus(r: &Request, code: i64) -> Error {
    Error::Ubus {
        object: r.object.into(),
        method: r.method.into(),
        code,
    }
}

fn changed(host: &str, now: &str) -> Error {
    Error::IdentityChanged {
        host: host.into(),
        detail: format!(
            "its certificate now has the SHA-256 {now}. Nothing was sent. If you reinstalled the \
             router or renewed the certificate, run `openwrtctl trust --reset`; otherwise someone \
             may be intercepting the connection"
        ),
    }
}

/// The address of the API: `http.url`, or made from `router.host`.
pub fn url(config: &Config) -> Result<Url> {
    let bad = |text: &str| Error::Usage(format!("{text:?} is not the address of a router"));
    let host = config.router.host.as_str();
    let url = if config.http.url.is_empty() {
        super::ssh_target::check_host(host)?;
        let host = match host.parse::<std::net::Ipv6Addr>() {
            Ok(ip) => format!("[{ip}]"),
            Err(_) => host.to_string(),
        };
        let url = Url::parse(&format!("https://{host}/ubus")).map_err(|_| bad(&host))?;
        if url.path() != "/ubus" {
            return Err(bad(&host));
        }
        url
    } else {
        // The text is not repeated here: it may contain a password.
        Url::parse(&config.http.url)
            .map_err(|e| Error::Usage(format!("http.url is not valid: {e}")))?
    };
    if !url.username().is_empty() || url.password().is_some() {
        return Err(Error::Usage("http.url must not contain a password".into()));
    }
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        return Err(Error::Usage(
            "http.url must start with https:// or http://".into(),
        ));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(Error::Usage("http.url must not contain ? or #".into()));
    }
    Ok(url)
}

/// Host without brackets, and port.
pub fn address(url: &Url) -> (String, u16) {
    let host = url.host_str().unwrap_or_default();
    (
        host.trim_matches(['[', ']']).to_string(),
        url.port_or_known_default().unwrap_or(443),
    )
}

/// `HOST:PORT`, the name of a certificate and of a stored password.
pub fn host_port(url: &Url) -> String {
    let port = url.port_or_known_default().unwrap_or(443);
    format!("{}:{port}", url.host_str().unwrap_or_default())
}

/// A part of an answer, `null` when it is not there (`value[..]` would panic).
fn taken(answer: &mut Value, pointer: &str) -> Value {
    answer
        .pointer_mut(pointer)
        .map(Value::take)
        .unwrap_or_default()
}

fn causes(e: &dyn std::error::Error) -> String {
    let mut text = e.to_string();
    let mut next = e.source();
    while let Some(e) = next {
        let cause = e.to_string();
        if !text.contains(&cause) {
            text += &format!(": {cause}");
        }
        next = e.source();
    }
    text
}

impl Router for HttpRouter {
    fn call(&self, call: &Call) -> Result<Value> {
        let request = Request {
            object: &call.object,
            method: &call.method,
            params: &call.params,
            effect: call.effect,
            timeout: Duration::from_secs(call.timeout_secs.max(1)),
        };
        self.request(&mut self.lock(), &request)
    }

    /// `file exec` of rpcd-mod-file. `env` is never sent, because rpcd refuses it in a session.
    fn exec(&self, exec: &Exec) -> Result<ExecOutput> {
        let Some((program, args)) = exec.argv.split_first().filter(|(p, _)| !p.is_empty()) else {
            return Err(Error::Usage("no program to run on the router".into()));
        };
        // Nothing was sent: the settings are not touched, and callers must not wait for a
        // rollback.
        if !exec.stdin.is_empty() {
            return Err(Error::NotSent(format!(
                "{program} was not started: over HTTP a program gets no input, so settings can \
                 only be changed over SSH (openwrtctl setup HOST)"
            )));
        }
        if exec.argv.iter().any(|a| a.contains('\0')) {
            return Err(Error::Usage("an argument contains a NUL byte".into()));
        }
        let mut params = Map::new();
        params.insert("command".into(), json!(program));
        params.insert("params".into(), json!(args));
        let request = Request {
            object: "file",
            method: "exec",
            params: &params,
            effect: exec.effect,
            timeout: Duration::from_secs(exec.timeout_secs.max(1)),
        };
        let mut st = self.lock();
        let answer = match self.request(&mut st, &request) {
            Err(Error::Ubus { code: 6, .. }) => {
                return Err(Error::Ubus {
                    object: format!("running {program} over HTTP"),
                    method: "(not in the rpcd rules of this user; the ssh transport can do it)"
                        .into(),
                    code: 6,
                });
            }
            // rpcd did not find the program; a missing `file` object is told apart below.
            Err(Error::Ubus { code: 4, .. }) => {
                let objects = self.list(&mut st, "file")?;
                if objects.is_empty() {
                    return Err(Error::failed(format!(
                        "{program} cannot run over HTTP without the package rpcd-mod-file: use \
                         the ssh transport"
                    )));
                }
                return Ok(ExecOutput {
                    exit: 127,
                    stdout: vec![],
                    stderr: format!("{program}: not found").into_bytes(),
                });
            }
            Err(Error::Ubus { code: 8, .. }) => {
                return Err(Error::failed(format!(
                    "{program} printed more than the HTTP API can return (256 KiB): use the ssh \
                     transport"
                )));
            }
            other => other?,
        };
        let text = |key: &str| answer[key].as_str().unwrap_or_default().as_bytes().to_vec();
        let exit = answer["code"]
            .as_i64()
            .and_then(|c| i32::try_from(c).ok())
            .ok_or_else(|| Error::failed(format!("{program}: the router gave no exit status")))?;
        Ok(ExecOutput {
            exit,
            stdout: text("stdout"),
            stderr: text("stderr"),
        })
    }

    fn objects(&self, pattern: &str) -> Result<BTreeMap<String, Value>> {
        self.list(&mut self.lock(), pattern)
    }

    /// There is no call that tells a client its address, so that stays unknown.
    fn session(&self) -> Result<SessionInfo> {
        self.sign_in(&mut self.lock())?;
        Ok(SessionInfo {
            transport: "http".into(),
            host: host_port(&url(&self.config)?),
            user: self.config.http.username.clone(),
            client_address: None,
        })
    }

    /// New TCP and TLS connections, but the same session while it lives: `uci confirm` is only
    /// accepted from the session that applied the change, and staged changes belong to it.
    fn reconnect(&self) -> Result<()> {
        let mut st = self.lock();
        st.client = None;
        if let Some(session) = st.session.clone() {
            if !self.session_is_gone(&mut st, &session)? {
                return Ok(());
            }
            st.session = None;
        }
        self.sign_in(&mut st).map(drop)
    }
}

impl HttpRouter {
    fn list(&self, st: &mut State, pattern: &str) -> Result<BTreeMap<String, Value>> {
        let timeout = self.connect_timeout() + Duration::from_secs(20);
        let mut answer = self.post(st, "list", json!([pattern]), timeout, Effect::Read)?;
        if let Some(code) = answer["error"]["code"].as_i64() {
            return Err(Error::failed(format!(
                "the HTTP API does not list its objects (error {code})"
            )));
        }
        match taken(&mut answer, "/result") {
            Value::Object(found) => Ok(found.into_iter().collect()),
            _ => Err(Error::failed("ubus list: unreadable answer")),
        }
    }
}

impl Drop for HttpRouter {
    fn drop(&mut self) {
        let mut st = self.lock();
        let Some(session) = st.session.take() else {
            return;
        };
        let request = Request {
            object: "session",
            method: "destroy",
            params: &Map::new(),
            effect: Effect::Write,
            timeout: Duration::from_secs(2),
        };
        // It expires by itself if this fails.
        let _ = self.send(&mut st, &session, &request);
    }
}
