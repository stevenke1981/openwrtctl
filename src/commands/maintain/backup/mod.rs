mod restore;

use super::archive::Archive;
use super::transfer::TempDir;
use super::{Env, local, pending, size};
use crate::context::Ctx;
use crate::error::{Error, Result};
use crate::firmware::sha256;
use crate::model::release::Board;
use crate::outcome::{Outcome, safe, table};
use crate::packages::{self, Changes};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::path::{Path, PathBuf};

#[derive(Debug, clap::Args)]
pub struct Args {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, clap::Subcommand)]
pub enum Command {
    /// Save the configuration of the router to a file. It contains passwords and keys
    Create {
        /// Default: a name with host, version and time in the current folder
        #[arg(short, long, value_name = "FILE")]
        output: Option<PathBuf>,
        /// Replace an existing file
        #[arg(long)]
        force: bool,
    },
    /// Check a backup and list its files, without a router
    Show { file: PathBuf },
    /// Replace the configuration of the router with a backup and restart it
    Restore {
        file: PathBuf,
        /// Check everything, change nothing
        #[arg(long)]
        dry_run: bool,
        /// Do not wait until the router is back
        #[arg(long)]
        no_wait: bool,
        /// Also a backup of another model or with another compat_version
        #[arg(long)]
        force: bool,
    },
}

pub fn run(ctx: &Ctx, args: &Args) -> Result<Outcome> {
    run_with(ctx, args, &Env::real()?)
}

fn run_with(ctx: &Ctx, args: &Args, env: &Env) -> Result<Outcome> {
    match &args.command {
        Command::Create { output, force } => create(ctx, output.as_deref(), *force),
        Command::Show { file } => show(file),
        Command::Restore {
            file,
            dry_run,
            no_wait,
            force,
        } => restore::run(
            ctx,
            env,
            file,
            restore::Options {
                dry_run: *dry_run,
                no_wait: *no_wait,
                force: *force,
            },
        ),
    }
}

/// Saved next to a backup. Contains no secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct About {
    pub created: String,
    /// Of the backup this belongs to.
    pub sha256: String,
    pub hostname: String,
    pub model: String,
    pub board_name: String,
    pub distribution: String,
    pub version: String,
    /// Packages the user installed. They are not in the backup.
    pub added_packages: Option<Vec<String>>,
    /// Packages of the firmware image the user removed.
    pub removed_packages: Option<Vec<String>>,
}

impl About {
    /// The description of this backup, if it has one that is really about it.
    fn load(backup: &Path, data: &[u8]) -> Option<Self> {
        let text = std::fs::read(local::sidecar(backup)).ok()?;
        let about: About = serde_json::from_slice(&text).ok()?;
        (about.sha256 == sha256(data)).then_some(about)
    }
}

#[derive(Debug, Serialize)]
pub struct Saved {
    pub file: PathBuf,
    pub bytes: usize,
    pub files: usize,
    pub about: About,
}

/// Makes a backup, checks that it is complete and saves it with its description.
pub fn save(
    ctx: &Ctx,
    board: &Board,
    changes: Option<&Changes>,
    file: &Path,
    force: bool,
) -> Result<Saved> {
    local::check_free(file, force)?;
    let sidecar = local::sidecar(file);
    local::check_free(&sidecar, force)?;
    let data = take(ctx)?;
    let archive = Archive::read(&data)?;
    archive.check()?;
    if let Some(folder) = file.parent().filter(|f| !f.as_os_str().is_empty()) {
        std::fs::create_dir_all(folder)?;
    }
    let about = About {
        created: jiff::Timestamp::now().to_string(),
        sha256: sha256(&data),
        hostname: board.hostname.clone(),
        model: board.model.clone(),
        board_name: board.board_name.clone(),
        distribution: board.distribution.clone(),
        version: board.version.clone(),
        added_packages: changes.map(|c| c.added.clone()),
        removed_packages: changes.map(|c| c.removed.clone()),
    };
    local::write_private(file, &data, force)?;
    let text = format!("{:#}\n", json!(about));
    local::write_private(&sidecar, text.as_bytes(), force)?;
    Ok(Saved {
        file: file.to_path_buf(),
        bytes: data.len(),
        files: archive.items().len(),
        about,
    })
}

/// The archive that `sysupgrade -b` makes. It goes through a file because the answer to one
/// program is limited in size; every supported release has this option. Settings that wait for
/// their confirmation must not end up in it, and none can start while it is made.
fn take(ctx: &Ctx) -> Result<Vec<u8>> {
    let tmp = TempDir::create(ctx.router.as_ref())?;
    let path = tmp.file("backup.tar.gz");
    let exec = pending::locked(&["sysupgrade", "-b", &path]).timeout(180);
    let out = ctx.router.exec(&exec)?;
    pending::refusal(&out)?;
    out.ok("sysupgrade -b")?;
    tmp.download("backup.tar.gz")
}

const SECRET: &str = "It contains passwords and private keys: keep it where only you can read it.";

fn create(ctx: &Ctx, output: Option<&Path>, force: bool) -> Result<Outcome> {
    let board = Board::load(ctx.router.as_ref())?;
    let file = match output {
        Some(f) => f.to_path_buf(),
        None => {
            local::backup_name(&board.hostname, &board.version, &jiff::ZonedDateTime::now()).into()
        }
    };
    local::check_free(&file, force)?;
    let changes = packages::changes(ctx.router.as_ref());
    let saved = save(ctx, &board, changes.as_ref().ok(), &file, force)?;
    let mut text = format!(
        "Saved {} files ({}) to {}\n{SECRET}\n",
        saved.files,
        size(saved.bytes as u64),
        file.display()
    );
    match &changes {
        Ok(c) if c.added.is_empty() => {}
        Ok(c) => {
            text += &format!(
                "{} packages you installed are not part of it; their names are in {}\n",
                c.added.len(),
                local::sidecar(&file).display()
            )
        }
        Err(e) => {
            text += &format!(
                "Which packages you installed could not be read: {}\n",
                safe(&e.to_string())
            );
        }
    }
    let mut data = json!(saved);
    data["packages_error"] = json!(changes.err().map(|e| e.to_string()));
    Ok(Outcome::new(data, text))
}

fn read(file: &Path) -> Result<Vec<u8>> {
    std::fs::read(file).map_err(|e| Error::Usage(format!("cannot read {}: {e}", file.display())))
}

fn show(file: &Path) -> Result<Outcome> {
    let data = read(file)?;
    let archive = Archive::read(&data)?;
    let about = About::load(file, &data);
    let problem = archive.check().err().map(|e| e.to_string());
    let items = archive.items();
    let mut text = String::new();
    if let Some(a) = &about {
        text += &format!(
            "{} ({}), {} {}, saved {}\n",
            safe(&a.hostname),
            safe(&a.model),
            safe(&a.distribution),
            safe(&a.version),
            safe(&a.created)
        );
        if let Some(p) = a.added_packages.as_ref().filter(|p| !p.is_empty()) {
            text += &format!("Added packages: {}\n", safe(&p.join(" ")));
        }
    }
    let mut rows = vec![["MODE", "BYTES", "FILE"].map(str::to_string).to_vec()];
    for i in &items {
        let link = i.target.as_ref().map(|t| format!(" -> {t}"));
        let name = format!("{}{}", i.path, link.unwrap_or_default());
        rows.push(vec![i.mode.clone(), i.bytes.to_string(), name]);
    }
    text += &table(&rows);
    if let Some(p) = &problem {
        text += &format!("\nNot usable: {}\n", safe(p));
    }
    let exit = u8::from(problem.is_some());
    Ok(Outcome::new(
        json!({"files": items, "about": about, "problem": problem}),
        text,
    )
    .with_exit(exit))
}

#[cfg(test)]
pub mod testing {
    use super::super::{archive, pending, transfer::fake};
    use crate::router::ExecOutput;
    use crate::testing::FakeRouter;

    /// A router that makes `data` as its backup.
    pub fn with_backup(r: FakeRouter, data: Vec<u8>, damage: bool) -> FakeRouter {
        let (r, files) = fake::tmp(r, damage);
        pending::fake::settled(r).handle_exec(move |e| {
            let [program, option, path] = pending::fake::program(&e.argv) else {
                return None;
            };
            (program == "sysupgrade" && option == "-b").then(|| {
                files.lock().unwrap().insert(path.clone(), data.clone());
                Ok(ExecOutput::default())
            })
        })
    }
    pub fn router() -> FakeRouter {
        with_backup(FakeRouter::new(), archive::sample(), false)
    }
}

#[cfg(test)]
mod tests {
    use super::super::archive;
    use super::*;
    use crate::testing::FakeRouter;

    fn board(r: FakeRouter) -> FakeRouter {
        r.on(
            "system",
            "board",
            json!({"hostname": "gate", "model": "Acme One", "board_name": "acme,one",
                "release": {"distribution": "OpenWrt", "version": "24.10.2"}}),
        )
    }

    #[test]
    fn saves_a_checked_backup_with_its_description() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("b.tar.gz");
        let r = board(testing::router());
        let o = create(&r.ctx(), Some(&f), false).unwrap();
        assert!(o.text.contains("passwords"), "{}", o.text);
        assert!(o.text.contains("could not be read"), "{}", o.text);
        assert_eq!(std::fs::read(&f).unwrap(), archive::sample());
        let data = read(&f).unwrap();
        assert_eq!(About::load(&f, &data).unwrap().board_name, "acme,one");
        assert!(About::load(&f, b"other").is_none());

        let before = r.writes().len();
        let e = create(&r.ctx(), Some(&f), false).unwrap_err();
        assert!(e.to_string().contains("already exists"), "{e}");
        assert_eq!(r.writes().len(), before, "refused before asking the router");
        create(&r.ctx(), Some(&f), true).unwrap();
        assert_eq!(show(&f).unwrap().exit, 0);
    }

    #[test]
    fn unconfirmed_settings_are_not_saved() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("b.tar.gz");
        let r = board(pending::fake::waiting(testing::router()));
        let e = create(&r.ctx(), Some(&f), false).unwrap_err().to_string();
        assert!(e.contains("not finished") && e.contains("uci show"), "{e}");
        assert!(!f.exists());
        for sent in r.sent() {
            if let crate::testing::Sent::Exec(e) = sent
                && e.argv.iter().any(|a| a == "sysupgrade")
            {
                assert_eq!(e.argv[..2], ["sh", "-c"], "only after the check");
            }
        }
    }

    #[test]
    fn an_incomplete_backup_is_not_saved() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("b.tar.gz");
        let mut cut = archive::sample();
        cut.truncate(cut.len() - 300);
        let empty = archive::gzip::gzip_stored(&archive::tar::build(&[("x", b'0', "", b"")]));
        for data in [cut, empty, b"Failed".to_vec(), vec![]] {
            let r = board(testing::with_backup(FakeRouter::new(), data, false));
            assert!(create(&r.ctx(), Some(&f), false).is_err());
            assert!(!f.exists());
        }
        assert!(create(&board(FakeRouter::new()).ctx(), Some(&f), false).is_err());
    }
}
