use super::tools::{SPECS, Spec, missing, tool, tools};
use clap::{Arg, ArgAction, Command, CommandFactory, Parser, ValueEnum};
use serde_json::{Value, json};
use std::path::PathBuf;

/// Every kind of argument the commands can have.
#[derive(Debug, Parser)]
#[command(name = "probe", about = "A probe")]
struct Probe {
    /// How many
    #[arg(long, default_value_t = 5)]
    limit: u64,
    #[arg(long)]
    ratio: Option<f64>,
    #[arg(long, short = 'v')]
    verbose: bool,
    #[arg(short = 'd', action = ArgAction::Count)]
    debug: u8,
    #[arg(long, value_enum)]
    mode: Option<Mode>,
    #[arg(long = "name", action = ArgAction::Append)]
    names: Vec<String>,
    #[arg(long)]
    output: Option<String>,
    #[arg(long)]
    show_secrets: bool,
    #[arg(long)]
    report: Option<PathBuf>,
    #[arg(long, hide = true)]
    hidden: Option<String>,
    #[arg(long, short = 'q')]
    only_short: Option<String>,
    /// A name on the router
    path: String,
    more: Vec<String>,
}

#[derive(Debug, Clone, ValueEnum)]
enum Mode {
    Fast,
    Slow,
}

const PROBE: Spec = Spec {
    name: "probe",
    title: "Probe",
    path: &["probe"],
    fixed: &[],
    deny: &["only_short"],
    open_world: false,
};

fn probe_root() -> Command {
    let mut root = Command::new("openwrtctl")
        .arg(
            Arg::new("json")
                .long("json")
                .global(true)
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("no_input")
                .long("no-input")
                .global(true)
                .action(ArgAction::SetTrue),
        )
        .subcommand(Probe::command());
    root.build();
    root
}

#[test]
fn the_schema_comes_from_clap_and_leaves_out_what_writes() {
    static SPEC: Spec = PROBE;
    let t = tool(&probe_root(), &SPEC).unwrap();
    let def = t.definition();
    let props = def["inputSchema"]["properties"].as_object().unwrap();
    let mut names: Vec<&str> = props.keys().map(String::as_str).collect();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            "debug", "limit", "mode", "more", "names", "path", "ratio", "verbose"
        ]
    );
    assert_eq!(props["limit"]["type"], "integer");
    assert!(
        props["limit"]["description"]
            .as_str()
            .unwrap()
            .contains("How many")
    );
    assert!(
        props["limit"]["description"]
            .as_str()
            .unwrap()
            .contains("default 5")
    );
    assert_eq!(props["ratio"]["type"], "number");
    assert_eq!(props["verbose"]["type"], "boolean");
    assert_eq!(props["debug"]["type"], "integer");
    assert_eq!(props["mode"]["enum"], json!(["fast", "slow"]));
    assert_eq!(props["names"]["type"], "array");
    assert_eq!(props["names"]["items"]["type"], "string");
    assert_eq!(def["inputSchema"]["required"], json!(["path"]));
    assert_eq!(
        def["description"],
        "A probe. Reads the router and changes nothing."
    );
}

#[test]
fn arguments_become_a_command_line_that_clap_reads_back() {
    static SPEC: Spec = PROBE;
    let root = probe_root();
    let t = tool(&root, &SPEC).unwrap();
    let args = |v: Value| serde_json::from_value::<serde_json::Map<String, Value>>(v).unwrap();
    let argv = t
        .argv(&args(json!({
            "limit": 7, "ratio": 0.5, "verbose": true, "debug": 2, "mode": "slow",
            "names": ["a", "--b"], "path": "-rf /", "more": ["x", "--y"],
        })))
        .unwrap();
    assert_eq!(
        argv,
        [
            "openwrtctl",
            "--no-input",
            "--json",
            "probe",
            "--limit=7",
            "--ratio=0.5",
            "--verbose",
            "-d",
            "-d",
            "--mode=slow",
            "--name=a",
            "--name=--b",
            "--",
            "-rf /",
            "x",
            "--y"
        ]
    );
    let m = root.clone().try_get_matches_from(&argv).unwrap();
    let (_, p) = m.subcommand().unwrap();
    assert_eq!(p.get_one::<u64>("limit"), Some(&7));
    assert_eq!(p.get_one::<String>("path").unwrap(), "-rf /");
    assert_eq!(
        p.get_many::<String>("names").unwrap().collect::<Vec<_>>(),
        ["a", "--b"]
    );
    assert!(!p.get_flag("show_secrets"));

    for (bad, why) in [
        (json!({}), "missing required"),
        (json!({"path": "p", "limit": "7"}), "wrong type"),
        (json!({"path": "p", "limit": -1}), "wrong type"),
        (json!({"path": "p", "mode": "warp"}), "one of"),
        (json!({"path": "p", "names": "a"}), "list"),
        (json!({"path": "p", "verbose": "yes"}), "true or false"),
        (json!({"path": "p", "debug": 11}), "0 to 10"),
        (json!({"path": "p\u{0}"}), "control character"),
        (
            json!({"path": "p", "output": "/etc/passwd"}),
            "unknown argument",
        ),
        (json!({"path": "p", "report": "x"}), "unknown argument"),
        (
            json!({"path": "p", "show_secrets": true}),
            "unknown argument",
        ),
        (json!({"path": "p", "hidden": "x"}), "unknown argument"),
        (json!({"path": "p", "only_short": "x"}), "unknown argument"),
        (json!({"path": "x".repeat(5000)}), "too long"),
    ] {
        let e = t.argv(&args(bad.clone())).unwrap_err();
        assert!(e.contains(why), "{bad}: {e}");
    }
    // `null` counts as absent.
    assert!(t.argv(&args(json!({"path": "p", "limit": null}))).is_ok());
}

pub(super) fn probe_tool() -> super::tools::Tool {
    static SPEC: Spec = PROBE;
    tool(&probe_root(), &SPEC).unwrap()
}

#[test]
fn seconds_that_are_waited_for_are_capped() {
    #[derive(Debug, Parser)]
    #[command(name = "waiter")]
    struct Waiter {
        #[arg(long, default_value_t = 1)]
        interval: u64,
        #[arg(long)]
        sample_secs: Option<u32>,
        #[arg(long, default_value_t = 100)]
        lines: u64,
    }
    static SPEC: Spec = Spec {
        name: "waiter",
        title: "Waiter",
        path: &["waiter"],
        fixed: &[],
        deny: &[],
        open_world: false,
    };
    let mut root = Command::new("openwrtctl").subcommand(Waiter::command());
    root.build();
    let t = tool(&root, &SPEC).unwrap();
    let props = t.definition()["inputSchema"]["properties"].clone();
    assert_eq!(props["interval"]["maximum"], 60);
    assert_eq!(props["sample_secs"]["maximum"], 60);
    assert!(props["lines"].get("maximum").is_none());
    let args = |v: Value| serde_json::from_value::<serde_json::Map<String, Value>>(v).unwrap();
    assert!(t.argv(&args(json!({"interval": 60}))).is_ok());
    for bad in [json!({"interval": 61}), json!({"sample_secs": 100000})] {
        let e = t.argv(&args(bad.clone())).unwrap_err();
        assert!(e.contains("at most 60"), "{bad}: {e}");
    }
}

#[test]
fn what_could_write_reveal_or_never_end_is_never_offered() {
    #[derive(Debug, Parser)]
    #[command(name = "risky")]
    #[allow(dead_code)]
    struct Risky {
        #[arg(long)]
        show_secrets: bool,
        #[arg(long)]
        key_stdin: bool,
        #[arg(long)]
        watch: Option<u64>,
        #[arg(long)]
        follow: bool,
        #[arg(long)]
        force: bool,
        #[arg(long)]
        skip_checks: bool,
        #[arg(long)]
        insecure: bool,
        #[arg(long)]
        url: Option<String>,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        write: bool,
        #[arg(long)]
        wifi_password: Option<String>,
        #[arg(long)]
        only: Option<String>,
    }
    static SPEC: Spec = Spec {
        name: "risky",
        title: "Risky",
        path: &["risky"],
        fixed: &[],
        deny: &[],
        open_world: false,
    };
    let mut root = Command::new("openwrtctl").subcommand(Risky::command());
    root.build();
    let def = tool(&root, &SPEC).unwrap().definition();
    let mut names: Vec<&str> = def["inputSchema"]["properties"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    names.sort_unstable();
    assert_eq!(names, ["dry_run", "only"]);
}

#[test]
fn a_command_that_does_not_exist_is_left_out_not_an_error() {
    let mut root = Command::new("openwrtctl").subcommand(Command::new("status"));
    root.build();
    let offered: Vec<_> = SPECS.iter().filter_map(|s| tool(&root, s)).collect();
    assert_eq!(offered.len(), 1);
    assert_eq!(offered[0].name, "status");
}

#[test]
fn the_tool_table_matches_the_commands() {
    // Names are unique; commands that are not merged yet are not offered.
    let mut names: Vec<&str> = SPECS.iter().map(|s| s.name).collect();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), SPECS.len());
    assert_eq!(tools().len() + missing().len(), SPECS.len());
    assert!(tools().iter().any(|t| t.name == "alert"));
    let alert = tools().into_iter().find(|t| t.name == "alert").unwrap();
    let argv = alert.argv(&serde_json::Map::new()).unwrap();
    assert_eq!(
        argv,
        ["openwrtctl", "--no-input", "--json", "alert", "--no-update"]
    );
}

#[test]
fn tools_that_ask_openwrt_org_say_so() {
    for t in tools() {
        let def = t.definition();
        let online = ["upgrade_check", "audit", "alert"].contains(&t.name);
        assert_eq!(def["annotations"]["openWorldHint"], online, "{}", t.name);
    }
    let names: Vec<&str> = tools().iter().map(|t| t.name).collect();
    assert!(names.contains(&"upgrade_check") && names.contains(&"audit"));
}

#[test]
#[ignore = "run after the packages are merged: every tool needs its subcommand"]
fn every_tool_exists_in_the_merged_command_line() {
    assert_eq!(missing(), Vec::<&str>::new());
}

#[test]
#[ignore = "run after the packages are merged: checks the real commands"]
fn the_merged_tools_offer_nothing_that_writes_or_reveals() {
    for t in tools() {
        let def = t.definition();
        let name = t.name;
        assert_eq!(def["annotations"]["readOnlyHint"], true, "{name}");
        for id in def["inputSchema"]["properties"].as_object().unwrap().keys() {
            for banned in [
                "secret", "password", "key", "stdin", "force", "write", "push", "update", "output",
                "file", "watch", "follow", "yes", "json", "config", "skip_",
            ] {
                assert!(!id.contains(banned), "{name} offers {id}");
            }
        }
    }
    let names: Vec<String> = tools().iter().map(|t| t.name.to_string()).collect();
    for never in [
        "exec",
        "ubus",
        "ubus_call",
        "audit_fix",
        "reboot",
        "backup",
        "setup",
    ] {
        assert!(!names.iter().any(|n| n == never), "{never}");
    }
}
