//! Where the password for the HTTP API comes from. It is never written to a file.

mod command;
pub mod vault;

use crate::config::{Config, Source};
use crate::error::{Error, Result};
use crate::secret::Secret;
use std::sync::Arc;
use vault::{SystemVault, Vault};

pub const VARIABLE: &str = "OPENWRTCTL_PASSWORD";

pub struct Credentials {
    source: Source,
    command: Vec<String>,
    service: String,
    /// `USER@HOST`, also the name of the entry in the credential store.
    account: String,
    no_input: bool,
    vault: Arc<dyn Vault>,
}

impl Credentials {
    pub fn new(config: &Config, host: &str, no_input: bool) -> Self {
        let http = &config.http;
        Credentials {
            source: http.source,
            command: http.password_command.clone(),
            service: http.keyring_service.clone(),
            account: format!("{}@{host}", http.username),
            no_input,
            vault: Arc::new(SystemVault),
        }
    }
    pub fn with_vault(mut self, vault: Arc<dyn Vault>) -> Self {
        self.vault = vault;
        self
    }

    pub fn password(&self) -> Result<Secret> {
        match self.source {
            Source::Command => self.by_command(),
            Source::Keyring => self.stored()?.ok_or_else(|| {
                self.missing(&format!(
                    "the credential store has no entry {} for {}",
                    self.service, self.account
                ))
            }),
            Source::Env => from_env()?
                .ok_or_else(|| self.missing(&format!("the variable {VARIABLE} is not set"))),
            Source::Prompt => self.asked(""),
            Source::Auto => self.first(),
        }
    }

    fn first(&self) -> Result<Secret> {
        if !self.command.is_empty() {
            return self.by_command();
        }
        // A computer without a credential store is normal here.
        let mut note = String::new();
        match self.stored() {
            Ok(Some(p)) => return Ok(p),
            Ok(None) => {}
            Err(e) => note = format!(" ({e})"),
        }
        match from_env()? {
            Some(p) => Ok(p),
            None => self.asked(&note),
        }
    }

    fn missing(&self, why: &str) -> Error {
        Error::need(
            format!(
                "no password for {}: {why}. Set http.password_command, run \
                 `openwrtctl setup HOST --http --keyring`, or set {VARIABLE}",
                self.account
            ),
            &["password"],
        )
    }

    fn by_command(&self) -> Result<Secret> {
        command::first_line(&self.command, "http.password_command", !self.no_input)
    }

    /// `None`: there is no such entry.
    pub fn stored(&self) -> Result<Option<Secret>> {
        self.vault.get(&self.service, &self.account)
    }

    /// Saves the password and reads it back.
    pub fn store(&self, password: &Secret) -> Result<()> {
        self.vault.set(&self.service, &self.account, password)?;
        match self.stored()? {
            Some(p) if p == *password => Ok(()),
            _ => Err(Error::failed(
                "the credential store did not keep the password",
            )),
        }
    }

    pub fn asked(&self, note: &str) -> Result<Secret> {
        if self.no_input {
            return Err(self.missing(&format!("nobody can be asked{note}")));
        }
        rpassword::prompt_password(format!("Password for {}: ", self.account))
            .map(Secret::new)
            .map_err(|e| Error::failed(format!("cannot read the password: {e}")))
    }
}

/// `None` when the variable is not set or empty.
pub fn from_env() -> Result<Option<Secret>> {
    match std::env::var(VARIABLE) {
        Ok(v) if v.is_empty() => Ok(None),
        Ok(v) => Ok(Some(Secret::new(v))),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(_) => Err(Error::Usage(format!("{VARIABLE} is not valid text"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    #[derive(Default)]
    struct Memory(Mutex<BTreeMap<String, Secret>>);

    impl Vault for Memory {
        fn get(&self, service: &str, account: &str) -> Result<Option<Secret>> {
            let all = self.0.lock().unwrap();
            Ok(all.get(&format!("{service} {account}")).cloned())
        }
        fn set(&self, service: &str, account: &str, password: &Secret) -> Result<()> {
            let name = format!("{service} {account}");
            self.0.lock().unwrap().insert(name, password.clone());
            Ok(())
        }
        fn delete(&self, _: &str, _: &str) -> Result<bool> {
            unreachable!()
        }
    }

    fn with(source: Source) -> Credentials {
        let mut config = Config::default();
        config.http.source = source;
        Credentials::new(&config, "192.0.2.1:443", true).with_vault(Arc::<Memory>::default())
    }

    #[test]
    fn a_stored_password_is_found_again_for_the_same_router_only() {
        let c = with(Source::Keyring);
        assert_eq!(c.password().unwrap_err().exit_code(), 3);
        c.store(&Secret::new("hunter22")).unwrap();
        assert_eq!(c.password().unwrap().expose(), "hunter22");
        let mut other = with(Source::Keyring).with_vault(c.vault.clone());
        other.account = "root@192.0.2.2:443".into();
        assert!(other.password().is_err());
    }

    #[test]
    fn the_command_comes_before_the_store() {
        let mut c = with(Source::Auto);
        c.store(&Secret::new("hunter22")).unwrap();
        assert_eq!(c.password().unwrap().expose(), "hunter22");
        c.command = vec!["openwrtctl-no-such-program".into()];
        assert!(c.password().is_err(), "a broken command is not skipped");
    }

    #[test]
    fn nobody_to_ask_is_exit_3() {
        let e = with(Source::Prompt).password().unwrap_err();
        assert_eq!(e.exit_code(), 3);
        assert_eq!(e.to_json()["error"]["missing"][0], "password");
    }
}
