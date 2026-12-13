use super::size;
use crate::config::Transport;
use crate::context::Ctx;
use crate::error::{Error, Result};
use crate::model::number;
use crate::outcome::{Outcome, safe, table};
use crate::packages::{Manager, Package, check_name, cuts_connection, essential};
use crate::router::{Call, Exec, ExecOutput};
use serde_json::{Value, json};

#[derive(Debug, clap::Args)]
pub struct Args {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, clap::Subcommand)]
pub enum Command {
    /// Installed packages
    List {
        /// Only packages with a newer version
        #[arg(long)]
        upgradable: bool,
    },
    /// Find packages by name or description
    Search { text: String },
    /// Everything known about one package
    Info { name: String },
    /// Load the current package lists
    Update,
    /// Install packages with their dependencies
    Install {
        #[arg(required = true)]
        names: Vec<String>,
        /// Show what would be installed and change nothing
        #[arg(long)]
        dry_run: bool,
        /// Install although there seems to be too little space
        #[arg(long)]
        force: bool,
    },
    /// Remove packages
    Remove {
        #[arg(required = true)]
        names: Vec<String>,
        /// Show what would be removed and change nothing
        #[arg(long)]
        dry_run: bool,
        /// Also packages whose removal can cut connections (Wi-Fi, DHCP, network drivers)
        #[arg(long)]
        force: bool,
    },
}

/// Space that stays free so that settings can still be saved.
const RESERVE: u64 = 512 << 10;

const DISCOURAGED: &str = "OpenWrt advises against upgrading all packages one by one: versions that \
do not fit the installed firmware can break the router, and the flash fills up because the old \
versions stay in the image. Install the next firmware release instead: openwrtctl upgrade check";

pub fn run(ctx: &Ctx, args: &Args) -> Result<Outcome> {
    match &args.command {
        Command::List { upgradable: false } => list(ctx),
        Command::List { upgradable: true } => upgradable(ctx),
        Command::Search { text } => search(ctx, text),
        Command::Info { name } => info(ctx, name),
        Command::Update => update(ctx),
        Command::Install {
            names,
            dry_run,
            force,
        } => install(ctx, names, *dry_run, *force),
        Command::Remove {
            names,
            dry_run,
            force,
        } => remove(ctx, names, *dry_run, *force),
    }
}

fn listing(head: &[&str], found: &[Package], row: impl Fn(&Package) -> Vec<String>) -> String {
    let mut rows = vec![head.iter().map(|h| h.to_string()).collect()];
    rows.extend(found.iter().map(row));
    table(&rows)
}

fn list(ctx: &Ctx) -> Result<Outcome> {
    let router = ctx.router.as_ref();
    // rpcd knows the names and versions; it is there with LuCI and needs no program.
    let all = Call::read("rpc-sys", "packagelist").arg("all", true);
    let found: Vec<Package> = match router.call(&all) {
        Ok(v) if v["packages"].as_object().is_some_and(|p| !p.is_empty()) => v["packages"]
            .as_object()
            .into_iter()
            .flatten()
            .map(|(name, version)| Package {
                name: name.clone(),
                version: version.as_str().unwrap_or_default().to_string(),
                installed: true,
                ..Default::default()
            })
            .collect(),
        Ok(_) | Err(Error::Ubus { .. }) => Manager::detect(router)?.installed(router)?,
        Err(e) => return Err(e),
    };
    let rows = |p: &Package| vec![p.name.clone(), p.version.clone()];
    let text = listing(&["PACKAGE", "VERSION"], &found, rows);
    Ok(Outcome::new(json!({ "packages": found }), text))
}

fn upgradable(ctx: &Ctx) -> Result<Outcome> {
    let router = ctx.router.as_ref();
    let found = Manager::detect(router)?.upgradable(router)?;
    let rows = |p: &Package| {
        let new = p.available.clone().unwrap_or_else(|| "?".into());
        vec![p.name.clone(), p.version.clone(), new]
    };
    let text = if found.is_empty() {
        "No newer packages are known. 'openwrtctl pkg update' loads the current lists.\n".into()
    } else {
        let head = ["PACKAGE", "INSTALLED", "AVAILABLE"];
        format!("{}\n{DISCOURAGED}\n", listing(&head, &found, rows))
    };
    let advice = (!found.is_empty()).then_some(DISCOURAGED);
    Ok(Outcome::new(
        json!({"packages": found, "advice": advice}),
        text,
    ))
}

fn search(ctx: &Ctx, text: &str) -> Result<Outcome> {
    let router = ctx.router.as_ref();
    let found = Manager::detect(router)?.search(router, text)?;
    let rows = |p: &Package| {
        let mark = if p.installed { "yes" } else { "" };
        vec![
            p.name.clone(),
            p.version.clone(),
            mark.into(),
            p.description.clone(),
        ]
    };
    let out = if found.is_empty() {
        "Nothing found. 'openwrtctl pkg update' loads the current package lists.\n".into()
    } else {
        let head = ["PACKAGE", "VERSION", "INSTALLED", "DESCRIPTION"];
        listing(&head, &found, rows)
    };
    Ok(Outcome::new(json!({ "packages": found }), out))
}

fn info(ctx: &Ctx, name: &str) -> Result<Outcome> {
    let router = ctx.router.as_ref();
    let found = Manager::detect(router)?.info(router, name)?;
    if found.is_empty() {
        return Err(Error::failed(format!(
            "no package {name} is known; 'openwrtctl pkg update' loads the current package lists"
        )));
    }
    let mut text = String::new();
    for record in &found {
        for (key, value) in record.as_object().into_iter().flatten() {
            let value = match value {
                Value::String(s) => s.clone(),
                Value::Array(a) => {
                    let words = a.iter().map(|v| v.as_str().unwrap_or_default());
                    words.collect::<Vec<_>>().join(", ")
                }
                v => v.to_string(),
            };
            text += &format!("{}: {}\n", safe(key), safe(&value));
        }
        text.push('\n');
    }
    let text = text.trim_end().to_string() + "\n";
    Ok(Outcome::new(json!({ "packages": found }), text))
}

fn update(ctx: &Ctx) -> Result<Outcome> {
    let router = ctx.router.as_ref();
    let program = Manager::detect(router)?.program();
    let exec = Exec::write([program, "update"]).timeout(300);
    let out = router.exec(&exec)?;
    if out.exit != 0 {
        return Err(Error::failed(format!(
            "{program} update failed with status {}: {}",
            out.exit,
            said(&out)
        )));
    }
    Ok(Outcome::new(
        json!({"updated": true}),
        "The package lists are current.\n",
    ))
}

/// The last lines a program printed.
fn said(out: &ExecOutput) -> String {
    let text = String::from_utf8_lossy(&out.stderr).into_owned() + "\n" + &out.text();
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    lines[lines.len().saturating_sub(6)..].join(" | ")
}

/// Space for new files in bytes: the overlay on routers, the root file system otherwise.
fn free_space(ctx: &Ctx) -> Result<u64> {
    let info = ctx.router.call(&Call::read("system", "info"))?;
    let root = &info["root"];
    number(root, "avail")
        .or_else(|| number(root, "free"))
        .map(|kib| kib.saturating_mul(1024))
        .ok_or_else(|| Error::failed("the router does not say how much flash space is free"))
}

fn check_names(names: &[String]) -> Result<Vec<String>> {
    let mut names = names.to_vec();
    names.sort();
    names.dedup();
    names.iter().try_for_each(|n| check_name(n))?;
    Ok(names)
}

fn install(ctx: &Ctx, names: &[String], dry_run: bool, force: bool) -> Result<Outcome> {
    let names = check_names(names)?;
    let router = ctx.router.as_ref();
    let manager = Manager::detect(router)?;
    let plan = manager.plan(router, &names)?;
    if plan.new.is_empty() {
        return Ok(Outcome::new(
            json!({"installed": [], "already": names}),
            "Already installed.\n",
        ));
    }
    let free = free_space(ctx)?;
    if plan.bytes.saturating_add(RESERVE) > free && !force {
        return Err(Error::failed(format!(
            "too little flash space: about {} needed, {} free, and {} have to stay free for settings. --force tries it anyway",
            size(plan.bytes),
            size(free),
            size(RESERVE)
        )));
    }
    let rows = |p: &Package| {
        let bytes = p.bytes.map_or("?".into(), size);
        vec![p.name.clone(), p.version.clone(), bytes]
    };
    let mut text = listing(&["PACKAGE", "VERSION", "SIZE"], &plan.new, rows);
    text += &format!("About {} of {} free.\n", size(plan.bytes), size(free));
    if !plan.unknown_size.is_empty() {
        text += "The size of some packages is unknown.\n";
    }
    if dry_run {
        return Ok(Outcome::new(
            json!({"dry_run": true, "plan": plan, "free_bytes": free}),
            text + "Nothing was changed.\n",
        ));
    }
    eprint!("{text}");
    ctx.confirm(&format!("Install {} packages?", plan.new.len()))?;
    let verb = match manager {
        Manager::Opkg => "install",
        Manager::Apk => "add",
    };
    let mut argv = vec![manager.program(), verb];
    argv.extend(names.iter().map(String::as_str));
    let out = router.exec(&Exec::write(argv).timeout(600))?;
    let now = manager.installed(router)?;
    let has = |n: &str| now.iter().any(|p| p.name == n);
    if out.exit != 0 || !names.iter().all(|n| has(n)) {
        let added: Vec<&str> = plan.new.iter().map(|p| p.name.as_str()).collect();
        let added: Vec<&str> = added.into_iter().filter(|n| has(n)).collect();
        let added = if added.is_empty() {
            "nothing".into()
        } else {
            added.join(", ")
        };
        return Err(Error::failed(format!(
            "{} {verb} ended with status {} and did not install everything. Installed: {added}. It said: {}",
            manager.program(),
            out.exit,
            said(&out)
        )));
    }
    Ok(Outcome::new(
        json!({"installed": plan.new}),
        format!("Installed {}.\n", names.join(", ")),
    ))
}

/// What openwrtctl itself needs when it runs on the router: ucode keeps secrets out of process
/// lists. `libucode` is followed by an ABI version.
const LOCAL_NEEDS: [&str; 4] = ["openwrtctl", "ucode", "ucode-mod-fs", "ucode-mod-ubus"];

/// Why a package must stay, if it must.
fn stays(name: &str, transport: Transport) -> Option<&'static str> {
    if essential(name, transport) {
        return Some("the router needs it to start or to stay reachable");
    }
    let libucode = name
        .strip_prefix("libucode")
        .is_some_and(|abi| abi.bytes().all(|b| b.is_ascii_digit() || b == b'-'));
    match transport == Transport::Local && (LOCAL_NEEDS.contains(&name) || libucode) {
        true if name == "openwrtctl" => Some(
            "this program runs on the router from it; remove it with the package manager itself",
        ),
        true => Some("openwrtctl runs on this router and needs it"),
        false => None,
    }
}

fn remove(ctx: &Ctx, names: &[String], dry_run: bool, force: bool) -> Result<Outcome> {
    let names = check_names(names)?;
    let transport = ctx.config.router.transport;
    if let Some((name, why)) = names
        .iter()
        .find_map(|n| stays(n, transport).map(|why| (n, why)))
    {
        return Err(Error::failed(format!("{name} stays: {why}")));
    }
    let router = ctx.router.as_ref();
    let manager = Manager::detect(router)?;
    let installed = manager.installed(router)?;
    let there = |n: &&String| installed.iter().any(|p| p.name == **n);
    if let Some(n) = names.iter().find(|n| !there(n)) {
        return Err(Error::failed(format!("{n} is not installed")));
    }
    for name in &names {
        let mut needed_by = manager.dependents(router, name)?;
        needed_by.retain(|d| !names.contains(d));
        if !needed_by.is_empty() {
            return Err(Error::failed(format!(
                "{name} is needed by {}. Remove these as well, in the same command, or keep it",
                needed_by.join(", ")
            )));
        }
    }
    let gone = manager.removal(router, &names)?;
    if let Some((name, why)) = gone
        .iter()
        .find_map(|n| stays(n, transport).map(|why| (n, why)))
    {
        return Err(Error::failed(format!(
            "{name} stays: it would be removed together with {}, and {why}",
            names.join(", ")
        )));
    }
    let cutting: Vec<String> = gone
        .iter()
        .filter_map(|n| cuts_connection(n).map(|why| format!("{n} ({why})")))
        .collect();
    if !cutting.is_empty() && !force {
        return Err(Error::failed(format!(
            "removing {} can cut connections to the router or through it, now or after the next start. --force removes it anyway",
            safe(&cutting.join(", "))
        )));
    }
    let mut text = format!("Will be removed: {}\n", safe(&gone.join(", ")));
    if dry_run {
        text += "Nothing was changed.\n";
        return Ok(Outcome::new(json!({"dry_run": true, "remove": gone}), text));
    }
    eprint!("{text}");
    ctx.confirm(&format!("Remove {} packages?", gone.len().max(names.len())))?;
    let verb = match manager {
        Manager::Opkg => "remove",
        Manager::Apk => "del",
    };
    let mut argv = vec![manager.program(), verb];
    argv.extend(names.iter().map(String::as_str));
    let out = router.exec(&Exec::write(argv).timeout(300))?;
    // Both can keep a package and still report success.
    let now = manager.installed(router)?;
    let mut kept = names.clone();
    kept.retain(|n| now.iter().any(|p| p.name == *n));
    if out.exit != 0 || !kept.is_empty() {
        return Err(Error::failed(format!(
            "{} {verb} ended with status {}. Still there: {}. It said: {}",
            manager.program(),
            out.exit,
            kept.join(", "),
            said(&out)
        )));
    }
    Ok(Outcome::new(
        json!({ "removed": gone }),
        format!("Removed {}.\n", safe(&gone.join(", "))),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{FakeRouter, Sent};

    /// An `apk` router where `tcpdump` can be installed and removed.
    fn router(free_kib: u64, works: bool) -> FakeRouter {
        let mut has = vec!["luci".to_string(), "rpcd".into()];
        FakeRouter::new()
            .on("system", "info", json!({"root": {"avail": free_kib}}))
            .prints(&["sh", "-c"], "/usr/bin/apk\n")
            .handle_exec(move |e| {
                let arg = |a: &str| e.argv.iter().any(|x| x == a);
                let last = e.argv.last()?.clone();
                let verb = e.argv.iter().skip(1).find(|a| !a.starts_with("--"))?;
                let out = match verb.as_str() {
                    "del" if arg("--simulate") => match last.as_str() {
                        "luci" => "(1/2) Purging luci (1)\n(2/2) Purging uhttpd (1)\n".into(),
                        n => format!("(1/1) Purging {n} (1)\n"),
                    },
                    "add" => {
                        if works {
                            has.push(last);
                        }
                        String::new()
                    }
                    "del" => {
                        has.retain(|n| *n != last || !works);
                        String::new()
                    }
                    "query" if arg("--recursive") => {
                        let status = if has.contains(&last) {
                            json!(["installed"])
                        } else {
                            json!([])
                        };
                        json!([{"name": last, "version": "1", "installed-size": 1_000_000,
                            "status": status}])
                        .to_string()
                    }
                    "query" if arg("name,reverse-depends:name") => {
                        let by = if last == "rpcd" { vec!["luci"] } else { vec![] };
                        json!([{"name": last, "reverse-depends": by}]).to_string()
                    }
                    "query" => {
                        let all: Vec<Value> = has.iter().map(|n| json!({"name": n})).collect();
                        json!(all).to_string()
                    }
                    _ => return None,
                };
                Some(Ok(ExecOutput {
                    stdout: out.into(),
                    ..Default::default()
                }))
            })
    }
    fn go(r: &FakeRouter, yes: bool, transport: Transport, command: Command) -> Result<Outcome> {
        let mut ctx = r.ctx();
        ctx.yes = yes;
        ctx.config.router.transport = transport;
        run(&ctx, &Args { command })
    }
    fn add(dry_run: bool, force: bool) -> Command {
        Command::Install {
            names: vec!["tcpdump".into()],
            dry_run,
            force,
        }
    }
    fn del(names: &[&str], dry_run: bool) -> Command {
        del_forced(names, dry_run, false)
    }
    fn del_forced(names: &[&str], dry_run: bool, force: bool) -> Command {
        Command::Remove {
            names: names.iter().map(|n| n.to_string()).collect(),
            dry_run,
            force,
        }
    }
    fn written(r: &FakeRouter) -> Vec<String> {
        let line = |s: &Sent| match s {
            Sent::Exec(e) => e.argv.join(" "),
            Sent::Call(c) => c.label(),
        };
        r.writes().iter().map(line).collect()
    }

    #[test]
    fn installs_after_confirmation_only() {
        let r = router(8000, true);
        let e = go(&r, false, Transport::Ssh, add(false, false)).unwrap_err();
        assert_eq!(e.exit_code(), 3);
        let o = go(&r, true, Transport::Ssh, add(true, false)).unwrap();
        assert!(o.text.contains("976.6 KiB"), "{}", o.text);
        assert!(r.writes().is_empty());
        go(&r, true, Transport::Ssh, add(false, false)).unwrap();
        assert_eq!(written(&r), ["apk add tcpdump"]);
        let o = go(&r, true, Transport::Ssh, add(false, false)).unwrap();
        assert!(o.text.contains("Already"));
    }

    #[test]
    fn checks_the_free_space() {
        let r = router(1200, true);
        let e = go(&r, true, Transport::Ssh, add(false, false)).unwrap_err();
        assert!(e.to_string().contains("too little"), "{e}");
        assert!(r.writes().is_empty());
        go(&r, true, Transport::Ssh, add(false, true)).unwrap();
    }

    #[test]
    fn success_is_read_back() {
        let r = router(8000, false);
        assert!(go(&r, true, Transport::Ssh, add(false, false)).is_err());
        let e = go(&r, true, Transport::Ssh, del(&["luci"], false)).unwrap_err();
        assert!(e.to_string().contains("Still there: luci"), "{e}");
    }

    #[test]
    fn essential_packages_stay() {
        let r = router(8000, true);
        for name in [
            "dropbear",
            "base-files",
            "busybox",
            "netifd",
            "kernel",
            "libc",
        ] {
            assert!(go(&r, true, Transport::Ssh, del(&["x", name], false)).is_err());
        }
        assert!(r.sent().is_empty());
        // Removing `luci` takes the web server along, which is our way in with HTTP.
        let e = go(&r, true, Transport::Http, del(&["luci"], false)).unwrap_err();
        assert!(e.to_string().contains("uhttpd stays"), "{e}");
        let e = go(&r, true, Transport::Ssh, del(&["rpcd"], false)).unwrap_err();
        assert!(e.to_string().contains("needed by luci"), "{e}");
        let e = go(&r, true, Transport::Ssh, del(&["nothing"], false)).unwrap_err();
        assert!(e.to_string().contains("not installed"), "{e}");
        assert!(r.writes().is_empty());
    }

    #[test]
    fn on_the_router_what_openwrtctl_needs_stays() {
        let r = router(8000, true);
        for name in [
            "ucode",
            "ucode-mod-ubus",
            "ucode-mod-fs",
            "libucode20230711",
            "openwrtctl",
        ] {
            let e = go(&r, true, Transport::Local, del(&[name], false)).unwrap_err();
            assert!(e.to_string().contains("stays"), "{e}");
            assert!(stays(name, Transport::Ssh).is_none(), "{name}");
        }
        assert!(r.sent().is_empty());
        assert!(stays("dropbear", Transport::Local).is_some());
        assert!(stays("libucode-extra", Transport::Local).is_none());
    }

    #[test]
    fn what_cuts_connections_needs_force() {
        for name in [
            "wpad-basic-mbedtls",
            "dnsmasq",
            "odhcpd-ipv6only",
            "kmod-mt7915e",
        ] {
            let r = router(8000, true);
            let install = Command::Install {
                names: vec![name.into()],
                dry_run: false,
                force: false,
            };
            go(&r, true, Transport::Ssh, install).unwrap();
            let before = r.writes().len();
            for dry_run in [true, false] {
                let e = go(&r, true, Transport::Ssh, del(&[name], dry_run)).unwrap_err();
                let e = e.to_string();
                assert!(e.contains(name) && e.contains("--force"), "{e}");
            }
            assert_eq!(r.writes().len(), before, "{name}");
            go(&r, true, Transport::Ssh, del_forced(&[name], false, true)).unwrap();
            assert_eq!(written(&r).last(), Some(&format!("apk del {name}")));
        }
    }

    #[test]
    fn removes_after_confirmation_only() {
        let r = router(8000, true);
        assert!(go(&r, false, Transport::Ssh, del(&["luci"], false)).is_err());
        let o = go(&r, true, Transport::Ssh, del(&["luci"], true)).unwrap();
        assert_eq!(o.data["remove"], json!(["luci", "uhttpd"]));
        assert!(r.writes().is_empty());
        go(&r, true, Transport::Ssh, del(&["luci"], false)).unwrap();
        assert_eq!(written(&r), ["apk del luci"]);
    }

    #[test]
    fn lists_with_rpcd_or_without() {
        let list = || Command::List { upgradable: false };
        let r = router(0, true).on("rpc-sys", "packagelist", json!({"packages": {"a": "1"}}));
        let o = go(&r, false, Transport::Ssh, list()).unwrap();
        assert_eq!(o.data["packages"][0]["name"], "a");
        let o = go(&router(0, true), false, Transport::Ssh, list()).unwrap();
        assert_eq!(o.data["packages"][0]["name"], "luci");
    }

    #[test]
    fn upgrading_everything_is_discouraged() {
        let r = FakeRouter::new()
            .prints(&["sh"], "/bin/opkg\n")
            .prints(&["opkg", "list-upgradable"], "curl - 1 - 2\n");
        let list = Command::List { upgradable: true };
        let o = go(&r, false, Transport::Ssh, list).unwrap();
        assert!(o.text.contains("advises against"), "{}", o.text);
    }
}
