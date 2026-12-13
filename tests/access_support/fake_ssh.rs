//! Stands in for `ssh`, `ssh-keyscan` and `ssh-keygen`, depending on its own file name. The tests
//! compile it with `rustc`. Everything it does is decided by files next to it:
//! `mode` (first line: what to do, rest: text), `config` (output of `ssh -G`), `keyscan`,
//! `known_hosts`, `bin` (programs of the imagined router). It appends its arguments to `log`.
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio, exit};

fn main() {
    let me = std::env::current_exe().unwrap();
    let dir = me.parent().unwrap().to_path_buf();
    let name = me.file_stem().unwrap().to_string_lossy().into_owned();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("log"))
        .unwrap();
    let entry = format!("{name}\x1f{}\x1e", args.join("\x1f"));
    log.write_all(entry.as_bytes()).unwrap();
    let read = |file: &str| std::fs::read_to_string(dir.join(file)).unwrap_or_default();
    match name.as_str() {
        "ssh-keyscan" => {
            print!("{}", read("keyscan"));
            return;
        }
        "ssh-keygen" => {
            // By its full path: Windows would look next to this program first and start it again.
            let file = format!("ssh-keygen{}", std::env::consts::EXE_SUFFIX);
            let real = std::env::split_paths(&std::env::var_os("PATH").unwrap())
                .map(|folder| folder.join(&file))
                .find(|p| p.is_file() && p.parent() != Some(dir.as_path()))
                .unwrap();
            let status = Command::new(real).args(&args).status().unwrap();
            exit(status.code().unwrap_or(1));
        }
        _ => {}
    }
    let has = |option: &str| args.iter().any(|a| a == option);
    if has("-V") {
        eprintln!("OpenSSH_0.0 (fake)");
        return;
    }
    if has("-G") {
        match has("-F") {
            true => println!("user local"),
            false => print!("{}", read("config")),
        }
        return;
    }
    if has("-O") {
        return;
    }
    let mut input = vec![];
    std::io::stdin().read_to_end(&mut input).unwrap();
    std::fs::write(dir.join("stdin"), &input).unwrap();
    let mode = read("mode");
    let (what, text) = mode.split_once('\n').unwrap_or((&mode, ""));
    let mut words = what.split(' ');
    let (what, number) = (words.next().unwrap(), words.next().unwrap_or("0"));
    let number: i32 = number.parse().unwrap();
    // The first line of the input is `echo 'NONCE-begin' >&2`.
    let first = String::from_utf8_lossy(&input).lines().next().unwrap_or("").to_string();
    let nonce = first.split('\'').nth(1).unwrap_or("").trim_end_matches("-begin").to_string();
    let quantum = "** WARNING: connection is not using a post-quantum key exchange algorithm.\r\n";
    match what {
        // `ssh` itself fails with this message.
        "say" => {
            eprint!("{text}");
            exit(number);
        }
        // The program prints `text` and ends with this status.
        "reply" => {
            print!("{text}");
            eprint!("{quantum}{nonce}-begin\nprogram's stderr{nonce}-end {number}\n");
            exit(number);
        }
        "die" => {
            print!("half");
            eprint!("{nonce}-begin\nclient_loop: send disconnect: Connection reset\r\n");
            exit(255);
        }
        "hang" => {
            if number == 1 {
                eprint!("{nonce}-begin\n");
            }
            std::thread::sleep(std::time::Duration::from_secs(60));
        }
        "sh" => shell(&dir, &args, &input),
        // Like `sh`, but only when the key in `keyscan` is in `known_hosts`.
        "strict" => {
            let known = read("known_hosts");
            let key = read("keyscan").split(' ').nth(2).unwrap_or("?").trim().to_string();
            if known.contains(&key) {
                shell(&dir, &args, &input);
            } else if known.contains("ssh-ed25519") {
                eprint!("@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\r\n");
            }
            eprint!("Host key verification failed.\r\n");
            exit(255);
        }
        other => panic!("unknown mode {other:?}"),
    }
}

/// The programs in `bin` come first. `PATH` is set in the shell as well: Git for Windows'
/// `bin\sh.exe` puts its own folders in front of the `PATH` it is given.
const BIN_FIRST: &str = r#"! [ -d "$ROUTER/bin" ] || PATH=$(cd "$ROUTER/bin" && pwd):$PATH"#;

fn shell(dir: &Path, args: &[String], input: &[u8]) {
    let mut path = vec![dir.join("bin")];
    path.extend(std::env::split_paths(&std::env::var_os("PATH").unwrap()));
    let script = format!("{BIN_FIRST}\n{}", args.last().unwrap());
    let mut child = Command::new("sh")
        .args(["-c", &script])
        .env("PATH", std::env::join_paths(path).unwrap())
        .env("SSH_CONNECTION", "192.0.2.100 50000 192.0.2.1 22")
        .env("ROUTER", dir.to_string_lossy().replace('\\', "/"))
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let _ = child.stdin.take().unwrap().write_all(input);
    exit(child.wait().unwrap().code().unwrap_or(255));
}
