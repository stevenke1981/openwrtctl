use crate::apply::{Applier, Person, SafeApplier, Terminal, Witness};
use crate::config::{Config, Transport};
use crate::error::{Error, Result};
use crate::router::{ReadOnly, Router, http::HttpRouter, local::LocalRouter, ssh::SshRouter};
use std::io::{IsTerminal, Write};

/// What every command gets.
pub struct Ctx {
    pub config: Config,
    /// Answer every confirmation with yes.
    pub yes: bool,
    /// Never ask; a missing answer is exit status 3.
    pub no_input: bool,
    pub router: Box<dyn Router>,
    pub applier: Box<dyn Applier>,
}

impl Ctx {
    /// Nothing is sent before the first call.
    pub fn new(config: Config, yes: bool, no_input: bool) -> Result<Self> {
        let no_input = no_input || !std::io::stdin().is_terminal();
        let router: Box<dyn Router> = match config.router.transport {
            Transport::Ssh => Box::new(SshRouter::new(&config, no_input)?),
            Transport::Http => Box::new(HttpRouter::new(&config, no_input)?),
            Transport::Local => Box::new(LocalRouter::new()),
        };
        // On the router itself no new connection can show that the owner still reaches it; the
        // applier finds out by itself when an SSH connection comes from the router.
        let witness = Witness {
            here: config.router.transport == Transport::Local,
            person: (!no_input).then(|| Box::new(Terminal) as Box<dyn Person>),
        };
        Ok(Ctx {
            router,
            applier: Box::new(SafeApplier::new(witness)),
            config,
            yes,
            no_input,
        })
    }
    /// The same connection, refusing every write.
    pub fn read_only(mut self) -> Self {
        self.router = Box::new(ReadOnly(self.router));
        self
    }
    /// Asks before something is changed. `what` is a question such as `Restart the router?`.
    pub fn confirm(&self, what: &str) -> Result<()> {
        if self.yes {
            return Ok(());
        }
        if self.no_input {
            return Err(Error::need(
                format!("{what} Not confirmed: add --yes."),
                &["confirmation"],
            ));
        }
        eprint!("{what} [y/N] ");
        std::io::stderr().flush()?;
        let mut answer = String::new();
        std::io::stdin().read_line(&mut answer)?;
        if matches!(answer.trim().to_lowercase().as_str(), "y" | "yes") {
            Ok(())
        } else {
            Err(Error::Declined)
        }
    }
}
