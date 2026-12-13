//! A small uhttpd with rpcd behind it, on 127.0.0.1.
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const PASSWORD: &str = "hunter22";

#[derive(Clone)]
pub struct Identity {
    key: Arc<CertifiedKey>,
    pub fingerprint: String,
}

impl Identity {
    pub fn new() -> Self {
        let made = rcgen::generate_simple_self_signed(vec!["OpenWrt".into()]).unwrap();
        Self::from_parts(made.cert.der().clone(), made.signing_key.serialize_der())
    }
    /// The public certificate of `other` with a key that does not belong to it.
    pub fn impostor(other: &Identity) -> Self {
        let key = rcgen::KeyPair::generate().unwrap();
        Self::from_parts(other.key.cert[0].clone(), key.serialize_der())
    }
    fn from_parts(cert: CertificateDer<'static>, key: Vec<u8>) -> Self {
        let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(key));
        let key = openwrtctl::router::tls::provider()
            .key_provider
            .load_private_key(key)
            .unwrap();
        Identity {
            fingerprint: openwrtctl::router::tls::fingerprint(&cert),
            key: Arc::new(CertifiedKey::new(vec![cert], key)),
        }
    }
}

#[derive(Debug)]
struct Always(Arc<CertifiedKey>);
impl ResolvesServerCert for Always {
    fn resolve(&self, _: ClientHello) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

fn tls(id: &Identity) -> Arc<ServerConfig> {
    let provider = openwrtctl::router::tls::provider();
    let config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(rustls::ALL_VERSIONS)
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(Always(id.key.clone())));
    Arc::new(config)
}

/// How the router behaves. Tests change it while it runs.
pub struct Behaviour {
    pub identity: Option<Identity>,
    pub session: Option<String>,
    logins: usize,
    /// Answers `(object, method, arguments)`; `None` is "access denied".
    pub method: fn(&str, &str, &Value) -> Option<Value>,
    /// Instead of any answer from ubus: a whole HTTP response, or nothing at all.
    pub raw: Option<&'static str>,
    /// `object method` of every ubus call that arrived, refused ones included.
    pub calls: Vec<String>,
    /// Bodies of all requests.
    pub bodies: Vec<String>,
}

#[derive(Clone)]
pub struct Server {
    pub port: u16,
    scheme: &'static str,
    pub state: Arc<Mutex<Behaviour>>,
}

impl Server {
    /// Without an identity it speaks plain HTTP.
    pub fn new(identity: Option<&Identity>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let server = Server {
            port: listener.local_addr().unwrap().port(),
            scheme: if identity.is_some() { "https" } else { "http" },
            state: Arc::new(Mutex::new(Behaviour {
                identity: identity.cloned(),
                session: None,
                logins: 0,
                method: standard,
                raw: None,
                calls: vec![],
                bodies: vec![],
            })),
        };
        let shared = server.state.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let shared = shared.clone();
                std::thread::spawn(move || connection(&shared, stream));
            }
        });
        server
    }
    pub fn url(&self) -> String {
        format!("{}://127.0.0.1:{}/ubus", self.scheme, self.port)
    }
    pub fn host(&self) -> String {
        format!("127.0.0.1:{}", self.port)
    }
    pub fn change(&self, f: impl FnOnce(&mut Behaviour)) {
        f(&mut self.state.lock().unwrap());
    }
    pub fn calls(&self) -> Vec<String> {
        self.state.lock().unwrap().calls.clone()
    }
    pub fn count(&self, call: &str) -> usize {
        self.calls().iter().filter(|c| *c == call).count()
    }
    pub fn requests(&self) -> usize {
        self.state.lock().unwrap().bodies.len()
    }
}

pub fn standard(object: &str, method: &str, _: &Value) -> Option<Value> {
    match (object, method) {
        ("system", "board") => Some(json!([0, {
            "hostname": "OpenWrt", "model": "Test",
            "release": {"distribution": "OpenWrt", "version": "24.10.2"},
        }])),
        ("system", "reboot") => Some(json!([0])),
        ("session", "access") => Some(json!([0, {}])),
        ("session", "destroy") => Some(json!([0])),
        _ => None,
    }
}

fn connection(shared: &Mutex<Behaviour>, stream: TcpStream) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(20)));
    let identity = shared.lock().unwrap().identity.clone();
    match identity {
        None => serve(shared, stream),
        Some(id) => {
            let tls = ServerConnection::new(tls(&id)).unwrap();
            serve(shared, StreamOwned::new(tls, stream));
        }
    }
}

fn serve(shared: &Mutex<Behaviour>, stream: impl Read + Write) {
    let mut stream = BufReader::new(stream);
    while let Some(body) = read_body(&mut stream) {
        let response = {
            let mut b = shared.lock().unwrap();
            b.bodies.push(body.clone());
            match b.raw {
                Some("") => {
                    b.calls.push("hangup".into());
                    return;
                }
                Some(raw) => raw.to_string(),
                None => {
                    let answer = ubus(&mut b, &serde_json::from_str(&body).unwrap()).to_string();
                    let length = answer.len();
                    format!("HTTP/1.1 200 OK\r\nContent-Length: {length}\r\n\r\n{answer}")
                }
            }
        };
        let out = stream.get_mut();
        if out.write_all(response.as_bytes()).is_err() || out.flush().is_err() {
            return;
        }
    }
}

fn ubus(b: &mut Behaviour, request: &Value) -> Value {
    let reply = |key: &str, v: Value| json!({"jsonrpc": "2.0", "id": request["id"], key: v});
    let refuse = |code: i64| reply("error", json!({"code": code, "message": "no"}));
    let params = &request["params"];
    if request["method"] == "list" {
        return reply("result", json!({"file": {"exec": {"command": "string"}}}));
    }
    let text = |n: usize| params[n].as_str().unwrap_or_default().to_string();
    let (sid, object, method) = (text(0), text(1), text(2));
    b.calls.push(format!("{object} {method}"));
    if params[3].get("ubus_rpc_session").is_some() {
        return refuse(-32602);
    }
    if object == "missing" {
        return refuse(-32000);
    }
    if (object.as_str(), method.as_str()) == ("session", "login") {
        if sid != "0".repeat(32) || params[3]["password"] != PASSWORD {
            return reply("result", json!([6]));
        }
        b.logins += 1;
        let session = format!("{:032}", b.logins);
        b.session = Some(session.clone());
        return reply("result", json!([0, {"ubus_rpc_session": session}]));
    }
    if b.session.as_ref() != Some(&sid) {
        return refuse(-32002);
    }
    match (b.method)(&object, &method, &params[3]) {
        Some(result) => reply("result", result),
        None => refuse(-32002),
    }
}

fn read_body(stream: &mut impl BufRead) -> Option<String> {
    let mut length = 0;
    loop {
        let mut line = String::new();
        if stream.read_line(&mut line).ok()? == 0 {
            return None;
        }
        let line = line.trim_end().to_ascii_lowercase();
        if line.is_empty() {
            break;
        }
        if let Some(n) = line.strip_prefix("content-length: ") {
            length = n.parse().unwrap();
        }
    }
    let mut body = vec![0; length];
    stream.read_exact(&mut body).ok()?;
    String::from_utf8(body).ok()
}
