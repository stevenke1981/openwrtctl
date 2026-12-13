//! The system's credential store: Credential Manager, Keychain or Secret Service.
use crate::error::{Error, Result};
use crate::secret::Secret;

pub trait Vault: Send + Sync {
    fn get(&self, service: &str, account: &str) -> Result<Option<Secret>>;
    fn set(&self, service: &str, account: &str, password: &Secret) -> Result<()>;
    /// Whether there was one.
    fn delete(&self, service: &str, account: &str) -> Result<bool>;
}

pub struct SystemVault;

/// Whether this build has a credential store at all.
pub const AVAILABLE: bool = cfg!(feature = "keyring");

/// The library's message can contain the stored bytes, so only the kind of problem is shown.
#[cfg(feature = "keyring")]
fn failed(e: keyring::Error) -> Error {
    let why = match e {
        keyring::Error::NoDefaultStore => "there is none on this system",
        keyring::Error::NoStorageAccess(_) => "it is locked or access was denied",
        keyring::Error::BadEncoding(_) => "the stored password is not text",
        keyring::Error::TooLong(..) => "the entry is too long",
        keyring::Error::Invalid(..) => "the account or service name is not usable",
        _ => "the system reported an error",
    };
    Error::failed(format!("credential store: {why}"))
}

#[cfg(feature = "keyring")]
impl Vault for SystemVault {
    fn get(&self, service: &str, account: &str) -> Result<Option<Secret>> {
        match keyring::Entry::new(service, account).and_then(|e| e.get_password()) {
            Ok(password) => Ok(Some(Secret::new(password)).filter(|p| !p.is_empty())),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(failed(e)),
        }
    }
    fn set(&self, service: &str, account: &str, password: &Secret) -> Result<()> {
        keyring::Entry::new(service, account)
            .and_then(|e| e.set_password(password.expose()))
            .map_err(failed)
    }
    fn delete(&self, service: &str, account: &str) -> Result<bool> {
        match keyring::Entry::new(service, account).and_then(|e| e.delete_credential()) {
            Ok(()) => Ok(true),
            Err(keyring::Error::NoEntry) => Ok(false),
            Err(e) => Err(failed(e)),
        }
    }
}

/// Builds without the `keyring` feature (the router packages) have no credential store.
pub fn missing() -> Error {
    Error::failed(
        "credential store: this build of openwrtctl has none; use password_command, \
         OPENWRTCTL_PASSWORD or the prompt",
    )
}

#[cfg(not(feature = "keyring"))]
impl Vault for SystemVault {
    fn get(&self, _service: &str, _account: &str) -> Result<Option<Secret>> {
        Err(missing())
    }
    fn set(&self, _service: &str, _account: &str, _password: &Secret) -> Result<()> {
        Err(missing())
    }
    fn delete(&self, _service: &str, _account: &str) -> Result<bool> {
        Err(missing())
    }
}

#[cfg(all(test, feature = "keyring"))]
mod tests {
    use super::*;

    /// Writes to the real store, so it runs only on request; removes its entry again.
    #[test]
    #[ignore = "uses the system's credential store"]
    fn round_trip_through_the_real_store() {
        let service = format!("openwrtctl-selftest-{}", std::process::id());
        let dummy = Secret::new("not a real password");
        let (v, s) = (SystemVault, service.as_str());
        assert_eq!(v.get(s, "root@192.0.2.1:443").unwrap(), None);
        v.set(s, "root@192.0.2.1:443", &dummy).unwrap();
        let found = v.get(s, "root@192.0.2.1:443");
        assert!(v.delete(s, "root@192.0.2.1:443").unwrap());
        assert_eq!(found.unwrap(), Some(dummy));
        assert!(!v.delete(s, "root@192.0.2.1:443").unwrap());
    }
}
