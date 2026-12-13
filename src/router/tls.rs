//! Trust on first use for the router's self-signed certificate.
use crate::error::{Error, Result};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

/// The certificates trusted so far: `HOST:PORT` -> SHA-256 in hexadecimal.
pub struct Pins {
    file: PathBuf,
}

impl Pins {
    pub fn new(file: PathBuf) -> Self {
        Pins { file }
    }
    pub fn standard() -> Result<Self> {
        Ok(Pins::new(
            crate::config::state_dir()?.join("certificates.json"),
        ))
    }
    pub fn file(&self) -> &Path {
        &self.file
    }
    /// An unreadable file is an error: treating it as empty would trust anything again.
    fn load(&self) -> Result<BTreeMap<String, String>> {
        let bad = |e: String| {
            Error::failed(format!(
                "cannot read the trusted certificates in {}: {e}",
                self.file.display()
            ))
        };
        match std::fs::read_to_string(&self.file) {
            Ok(text) => serde_json::from_str(&text).map_err(|e| bad(e.to_string())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BTreeMap::new()),
            Err(e) => Err(bad(e.to_string())),
        }
    }
    pub fn get(&self, host: &str) -> Result<Option<String>> {
        Ok(self.load()?.remove(host))
    }
    /// Stores the certificate unless the host has one by now; returns the one that counts.
    pub fn add(&self, host: &str, fingerprint: &str) -> Result<String> {
        let _lock = self.lock()?;
        let mut all = self.load()?;
        let counts = all.entry(host.into()).or_insert(fingerprint.into()).clone();
        self.save(&all)?;
        Ok(counts)
    }
    /// Trusts another certificate from now on.
    pub fn replace(&self, host: &str, fingerprint: &str) -> Result<()> {
        let _lock = self.lock()?;
        let mut all = self.load()?;
        all.insert(host.into(), fingerprint.into());
        self.save(&all)
    }
    /// Keeps two processes from losing each other's entries.
    fn lock(&self) -> Result<std::fs::File> {
        let path = self.file.with_extension("lock");
        if let Some(dir) = path.parent() {
            crate::config::create_private_folder(dir)?;
        }
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(path)?;
        file.lock()?;
        Ok(file)
    }
    fn save(&self, all: &BTreeMap<String, String>) -> Result<()> {
        let text = serde_json::to_string_pretty(all)
            .map_err(|e| Error::failed(format!("cannot save the certificate: {e}")))?;
        crate::config::write_private(&self.file, &(text + "\n"))
    }
}

#[cfg(not(any(feature = "aws-lc", feature = "ring")))]
compile_error!("enable the feature `aws-lc` or `ring` for TLS");

/// The cryptography of every TLS connection: aws-lc, or ring in the router packages.
#[cfg(feature = "aws-lc")]
pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// ring has no post-quantum key exchange, which is why rustls marks it as deprecated. It is the
/// one that builds for MIPS routers.
#[cfg(all(feature = "ring", not(feature = "aws-lc")))]
#[allow(deprecated)]
pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Makes `provider` the process default, which reqwest needs. Call before building a client.
pub fn install_provider() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        // Err: another one is installed already, which is fine.
        let _ = Arc::unwrap_or_clone(provider()).install_default();
    });
}

/// Lower-case hexadecimal SHA-256 of a certificate.
pub fn fingerprint(certificate: &[u8]) -> String {
    let hash = Sha256::digest(certificate);
    hash.iter().map(|b| format!("{b:02x}")).collect()
}

/// Accepts exactly one certificate, or any when none is given, and remembers what it saw. The
/// server still has to prove that it owns the key.
#[derive(Debug)]
pub struct PinVerifier {
    expected: Option<String>,
    seen: Mutex<Option<String>>,
    provider: Arc<CryptoProvider>,
}

impl PinVerifier {
    pub fn new(expected: Option<String>) -> Arc<Self> {
        Arc::new(PinVerifier {
            expected,
            seen: Mutex::default(),
            provider: provider(),
        })
    }
    /// The fingerprint of the certificate the server showed last.
    pub fn seen(&self) -> Option<String> {
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
    /// The other certificate, when the server showed one that is not the expected one.
    pub fn mismatch(&self) -> Option<String> {
        let seen = self.seen()?;
        self.expected
            .as_ref()
            .is_some_and(|e| *e != seen)
            .then_some(seen)
    }
    pub fn client_config(self: &Arc<Self>) -> Result<ClientConfig> {
        Ok(ClientConfig::builder_with_provider(self.provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(|e| Error::failed(format!("TLS is not available: {e}")))?
            .dangerous()
            .with_custom_certificate_verifier(self.clone())
            .with_no_client_auth())
    }
}

impl ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let seen = fingerprint(end_entity);
        let accepted = self.expected.as_ref().is_none_or(|e| *e == seen);
        *self.seen.lock().unwrap_or_else(PoisonError::into_inner) = Some(seen);
        if accepted {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ))
        }
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let algorithms = &self.provider.signature_verification_algorithms;
        verify_tls12_signature(message, cert, dss, algorithms)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let algorithms = &self.provider.signature_verification_algorithms;
        verify_tls13_signature(message, cert, dss, algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Does one handshake, sends nothing else, and returns the certificate's fingerprint.
pub fn learn(host: &str, port: u16, timeout: Duration) -> Result<String> {
    let unreachable = |e: &dyn std::fmt::Display| {
        Error::NotSent(format!("no TLS connection to {host} port {port}: {e}"))
    };
    let verifier = PinVerifier::new(None);
    let name = ServerName::try_from(host.to_string())
        .map_err(|_| Error::Usage(format!("{host:?} is not a host name")))?;
    let mut socket = connect(host, port, timeout)?;
    let slow = timeout + Duration::from_secs(10);
    socket.set_read_timeout(Some(slow))?;
    socket.set_write_timeout(Some(slow))?;
    let mut tls = ClientConnection::new(Arc::new(verifier.client_config()?), name)
        .map_err(|e| unreachable(&e))?;
    while tls.is_handshaking() {
        tls.complete_io(&mut socket).map_err(|e| unreachable(&e))?;
    }
    tls.send_close_notify();
    let _ = tls.complete_io(&mut socket);
    verifier
        .seen()
        .ok_or_else(|| unreachable(&"the server showed no certificate"))
}

/// Tries every address of a host.
pub fn connect(host: &str, port: u16, timeout: Duration) -> Result<TcpStream> {
    let failed =
        |e: std::io::Error| Error::NotSent(format!("{host} port {port} cannot be reached: {e}"));
    let mut last = std::io::Error::other("the name has no address");
    for address in (host, port).to_socket_addrs().map_err(failed)? {
        match TcpStream::connect_timeout(&address, timeout) {
            Ok(s) => return Ok(s),
            Err(e) => last = e,
        }
    }
    Err(failed(last))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pins_are_kept_and_a_broken_file_is_not_empty() {
        let dir = tempfile::tempdir().unwrap();
        let pins = Pins::new(dir.path().join("a").join("certificates.json"));
        assert_eq!(pins.get("x:443").unwrap(), None);
        assert_eq!(pins.add("x:443", "aa").unwrap(), "aa");
        pins.add("y:443", "bb").unwrap();
        assert_eq!(pins.add("x:443", "cc").unwrap(), "aa", "never replaced");
        pins.replace("y:443", "dd").unwrap();
        assert_eq!(pins.get("x:443").unwrap().unwrap(), "aa");
        assert_eq!(pins.get("y:443").unwrap().unwrap(), "dd");
        std::fs::write(pins.file(), "{").unwrap();
        assert!(pins.get("x:443").is_err());
        assert!(pins.replace("x:443", "cc").is_err());
    }
}
