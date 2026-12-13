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
    /// Show which configuration file is used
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
    let source = ctx.config.source()?;
    let system = ctx.config.system.is_some();
    match args.action {
        Action::Path => {
            let shown = source.display().to_string();
            // Writing goes to the user's own file, which then replaces the system-wide one.
            let writes_to = file(&ctx.config).ok().map(|f| f.display().to_string());
            Ok(Outcome::new(
                json!({"file": shown, "exists": source.exists(), "system": system,
                       "writes_to": writes_to}),
                shown + "\n",
            ))
        }
        Action::Init { force } => {
            let file = file(&ctx.config)?;
            let shown = file.display().to_string();
            if file.exists() && !force {
                return Err(Error::failed(format!(
                    "{shown} already exists; --force replaces it"
                )));
            }
            config::write_private(&file, TEMPLATE)?;
            let mut text = format!("Wrote {shown}. Next: openwrtctl setup HOST\n");
            if system {
                text += &format!(
                    "It replaces {} for you; on the router itself, use openwrtctl setup --local\n",
                    source.display()
                );
            }
            Ok(Outcome::new(json!({"file": shown}), text))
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
            let shown = source.display().to_string();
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
    fn the_path_is_the_system_file_while_it_is_used() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctx = FakeRouter::new().ctx();
        ctx.config.file = dir.path().join("mine.toml");
        ctx.config.system = Some(dir.path().join("system.toml"));
        std::fs::write(ctx.config.system.as_ref().unwrap(), "").unwrap();
        let path = run(
            &ctx,
            &Args {
                action: Action::Path,
            },
        )
        .unwrap();
        assert_eq!(
            path.text.trim(),
            dir.path().join("system.toml").display().to_string()
        );
        assert_eq!(path.data["system"], true);
        assert_eq!(path.data["exists"], true);
        assert_eq!(
            path.data["writes_to"],
            ctx.config.file.display().to_string()
        );
        // Writing goes to the user's own file.
        let init = run(
            &ctx,
            &Args {
                action: Action::Init { force: false },
            },
        )
        .unwrap();
        assert!(ctx.config.file.exists());
        assert!(init.text.contains("replaces"), "{}", init.text);
        assert_eq!(
            std::fs::read_to_string(dir.path().join("system.toml")).unwrap(),
            ""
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
