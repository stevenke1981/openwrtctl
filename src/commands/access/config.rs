use super::config_text::TEMPLATE;
use crate::config::{self, Config};
use crate::context::Ctx;
use crate::error::{Error, Result};
use crate::outcome::Outcome;
use serde_json::json;
use std::path::PathBuf;

#[derive(Debug, clap::Args)]
pub struct Args {
    #[command(subcommand)]
    pub action: Action,
}

#[derive(Debug, clap::Subcommand)]
pub enum Action {
    /// Write a configuration file with every key and its default value
    Init {
        /// Replace an existing file
        #[arg(long)]
        force: bool,
    },
    /// Show the settings in use, defaults included
    Show,
    /// Show where the configuration file is
    Path,
}

/// The file in use, or the one that would be.
pub fn file(config: &Config) -> Result<PathBuf> {
    match config.file.as_os_str().is_empty() {
        true => config::default_file(),
        false => Ok(config.file.clone()),
    }
}

pub fn run(ctx: &Ctx, args: &Args) -> Result<Outcome> {
    let file = file(&ctx.config)?;
    let shown = file.display().to_string();
    match args.action {
        Action::Path => Ok(Outcome::new(
            json!({"file": shown, "exists": file.exists()}),
            shown + "\n",
        )),
        Action::Init { force } => {
            if file.exists() && !force {
                return Err(Error::failed(format!(
                    "{shown} already exists; --force replaces it"
                )));
            }
            config::write_private(&file, TEMPLATE)?;
            Ok(Outcome::new(
                json!({"file": shown}),
                format!("Wrote {shown}. Next: openwrtctl setup HOST\n"),
            ))
        }
        Action::Show => {
            let mut c = ctx.config.clone();
            // Arguments of the program may name or even be a secret.
            c.http.password_command.truncate(1);
            if ctx.config.http.password_command.len() > 1 {
                c.http.password_command.push("***".into());
            }
            let text = toml::to_string(&c)
                .map_err(|e| Error::failed(format!("cannot show the settings: {e}")))?;
            let mut data = json!(c);
            data["file"] = json!(shown);
            Ok(Outcome::new(data, format!("# {shown}\n{text}")))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::FakeRouter;

    #[test]
    fn init_does_not_replace_a_file_by_itself() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctx = FakeRouter::new().ctx();
        ctx.config.file = dir.path().join("new").join("config.toml");
        let init = |force| Args {
            action: Action::Init { force },
        };
        run(&ctx, &init(false)).unwrap();
        std::fs::write(&ctx.config.file, "mine").unwrap();
        assert!(run(&ctx, &init(false)).is_err());
        assert_eq!(std::fs::read_to_string(&ctx.config.file).unwrap(), "mine");
        run(&ctx, &init(true)).unwrap();
        assert_eq!(
            Config::load(Some(&ctx.config.file)).unwrap().file,
            ctx.config.file
        );
    }

    #[test]
    fn show_hides_the_arguments_of_the_password_program() {
        let mut ctx = FakeRouter::new().ctx();
        ctx.config.http.password_command = vec!["echo".into(), "hunter22".into()];
        let out = run(
            &ctx,
            &Args {
                action: Action::Show,
            },
        )
        .unwrap();
        assert!(out.text.contains("echo") && !out.text.contains("hunter22"));
        assert!(!out.data.to_string().contains("hunter22"));
    }
}
