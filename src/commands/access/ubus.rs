use crate::context::Ctx;
use crate::error::{Error, Result};
use crate::outcome::{Outcome, safe, table};
use crate::router::{Call, secrets};
use serde_json::{Map, Value, json};
use std::io::Read;

#[derive(Debug, clap::Args)]
pub struct Args {
    #[command(subcommand)]
    pub action: Action,
}

#[derive(Debug, clap::Subcommand)]
pub enum Action {
    /// List the ubus objects, or the methods of one
    List {
        /// Object, or the start of its name and `*`
        object: Option<String>,
    },
    /// Call a method. Passwords and keys in the answer are hidden
    Call(CallArgs),
}

#[derive(Debug, clap::Args)]
pub struct CallArgs {
    pub object: String,
    pub method: String,
    /// Arguments. A value that is valid JSON is sent as such (`1`, `true`, `["a"]`, `"1"`),
    /// anything else as text
    #[arg(value_name = "KEY=VALUE")]
    pub values: Vec<String>,
    /// All arguments as one JSON object; `-` reads it from stdin, which keeps passwords out of
    /// your process list
    #[arg(long, value_name = "JSON")]
    pub json_args: Option<String>,
    /// The method changes something: ask and send it. Without this only methods that are known to
    /// read are sent
    #[arg(long)]
    pub write: bool,
    /// Seconds to wait for the answer
    #[arg(long, default_value_t = 30, value_name = "SECS")]
    pub timeout: u64,
}

pub fn run(ctx: &Ctx, args: &Args) -> Result<Outcome> {
    match &args.action {
        Action::List { object } => list(ctx, object.as_deref()),
        Action::Call(a) => call(ctx, a),
    }
}

fn list(ctx: &Ctx, pattern: Option<&str>) -> Result<Outcome> {
    let found = ctx.router.objects(pattern.unwrap_or("*"))?;
    if let Some(p) = pattern.filter(|_| found.is_empty()) {
        return Err(Error::failed(format!("there is no ubus object {p:?}")));
    }
    let mut text = String::new();
    for (name, methods) in &found {
        text += &format!("{}\n", safe(name));
        if pattern.is_none() {
            continue;
        }
        let rows: Vec<Vec<String>> = methods
            .as_object()
            .into_iter()
            .flatten()
            .map(|(method, args)| {
                let args: Vec<String> = args
                    .as_object()
                    .into_iter()
                    .flatten()
                    .map(|(k, kind)| format!("{k}:{}", kind.as_str().unwrap_or("?")))
                    .collect();
                vec![format!("  {method}"), args.join(" ")]
            })
            .collect();
        text += &table(&rows);
    }
    Ok(Outcome::new(found, text))
}

/// Methods that only read, for every object except those in `reads`.
const READING: &[&str] = &[
    "assoclist",
    "board",
    "changes",
    "configs",
    "countrylist",
    "devices",
    "dump",
    "freqlist",
    "get",
    "get_clients",
    "get_features",
    "get_status",
    "getBoardJSON",
    "getDHCPLeases",
    "getDSLStatus",
    "getHostHints",
    "getNetworkDevices",
    "getWirelessDevices",
    "info",
    "ipv4leases",
    "ipv6leases",
    "list",
    "state",
    "status",
    "txpowerlist",
];

/// Whether this is known to change nothing and to give out no secret. `file read` can return any
/// file and `session` the ids of other people's sessions, so they are not on the list.
fn reads(object: &str, method: &str) -> bool {
    match object {
        "file" => matches!(method, "list" | "stat" | "md5"),
        "session" => method == "access",
        "log" => method == "read",
        _ => READING.contains(&method),
    }
}

fn parameters(args: &CallArgs) -> Result<Map<String, Value>> {
    let mut all = match args.json_args.as_deref() {
        None => Map::new(),
        Some(given) => {
            let mut text = given.to_string();
            if given == "-" {
                text.clear();
                std::io::stdin().take(1 << 20).read_to_string(&mut text)?;
            }
            // The parser's message could repeat a part of the text.
            serde_json::from_str(&text)
                .map_err(|_| Error::Usage("--json-args is not a JSON object".into()))?
        }
    };
    for pair in &args.values {
        let Some((key, value)) = pair.split_once('=').filter(|(k, _)| !k.is_empty()) else {
            return Err(Error::Usage("arguments look like KEY=VALUE".into()));
        };
        let value = serde_json::from_str(value).unwrap_or_else(|_| Value::from(value));
        if all.insert(key.into(), value).is_some() {
            return Err(Error::Usage(format!("{key:?} is given twice")));
        }
    }
    Ok(all)
}

fn call(ctx: &Ctx, args: &CallArgs) -> Result<Outcome> {
    let (object, method) = (args.object.as_str(), args.method.as_str());
    let params = parameters(args)?;
    let mut call = if args.write {
        let mut shown = Value::Object(params.clone());
        secrets::redact(&mut shown);
        ctx.confirm(&format!(
            "Call {} {} {} on the router?",
            safe(object),
            safe(method),
            safe(&shown.to_string())
        ))?;
        Call::write(object, method)
    } else if reads(object, method) {
        Call::read(object, method)
    } else {
        return Err(Error::Usage(format!(
            "{object} {method} is not known to only read: add --write to call it anyway"
        )));
    };
    call = call.timeout(args.timeout);
    call.params = params;
    let mut answer = ctx.router.call(&call)?;
    let hidden = secrets::redact_answer(&call.params, &mut answer);
    if hidden > 0 {
        eprintln!(
            "openwrtctl: {hidden} secret values are shown as {}",
            secrets::HIDDEN
        );
    }
    let text = match &answer {
        Value::Null => String::new(),
        v => {
            let lines = format!("{v:#}");
            let lines: Vec<String> = lines.lines().map(safe).collect();
            lines.join("\n") + "\n"
        }
    };
    Ok(Outcome::new(json!(answer), text))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{FakeRouter, Sent};

    fn args(line: &[&str]) -> Args {
        use clap::Parser;
        #[derive(clap::Parser)]
        struct Line {
            #[command(flatten)]
            args: Args,
        }
        Line::try_parse_from([&["x"], line].concat()).unwrap().args
    }

    #[test]
    fn arguments_keep_their_type() {
        let router = FakeRouter::new().on("iwinfo", "info", json!({"ssid": "x"}));
        let line = [
            "call", "iwinfo", "info", "a=1", "b=\"1\"", "c=x=y", "d=[true]", "e=",
        ];
        run(&router.ctx(), &args(&line)).unwrap();
        let Sent::Call(c) = &router.sent()[0] else {
            panic!()
        };
        let expected = json!({"a": 1, "b": "1", "c": "x=y", "d": [true], "e": ""});
        assert_eq!(json!(c.params), expected);
        assert_eq!(router.writes(), []);
    }

    #[test]
    fn unknown_methods_need_write_and_a_confirmation() {
        let router = FakeRouter::new().on("system", "reboot", Value::Null);
        for line in [
            &["call", "system", "reboot"][..],
            &["call", "file", "read", "path=/etc/shadow"],
            &["call", "session", "list"],
            &["call", "session", "get"],
            &["call", "uci", "set"],
        ] {
            let e = run(&router.ctx(), &args(line)).unwrap_err();
            assert_eq!(e.exit_code(), 2, "{line:?}");
        }
        let reboot = args(&["call", "system", "reboot", "--write"]);
        assert_eq!(run(&router.ctx(), &reboot).unwrap_err().exit_code(), 3);
        assert_eq!(router.sent(), []);
        let mut ctx = router.ctx();
        ctx.yes = true;
        run(&ctx, &reboot).unwrap();
        assert_eq!(
            router.writes(),
            [Sent::Call(Call::write("system", "reboot"))]
        );
    }

    #[test]
    fn secrets_are_hidden_in_answers_questions_and_errors() {
        let answer = json!({"values": {"w": {"ssid": "a\u{1b}b", "key": "hunter22"}}});
        let router = FakeRouter::new().on("uci", "get", answer);
        let out = run(
            &router.ctx(),
            &args(&["call", "uci", "get", "config=wireless"]),
        )
        .unwrap();
        assert!(!out.text.contains("hunter22") && !out.data.to_string().contains("hunter22"));
        assert!(!out.text.contains('\u{1b}'));
        let line = ["call", "x", "y", "password=hunter22", "--write"];
        let e = run(&router.ctx(), &args(&line)).unwrap_err();
        assert!(!e.to_string().contains("hunter22"), "{e}");
        let e = run(
            &router.ctx(),
            &args(&["call", "x", "get", "--json-args", "hunter22"]),
        );
        assert!(!e.unwrap_err().to_string().contains("hunter22"));
    }

    #[test]
    fn lists_methods_of_one_object() {
        let list = "'log' @1\n\t\"read\":{\"lines\":\"Integer\"}\n";
        let router = FakeRouter::new().prints(&["ubus", "-v", "list"], list);
        let out = run(&router.ctx(), &args(&["list", "log"])).unwrap();
        assert_eq!(out.text, "log\n  read  lines:number\n");
        assert_eq!(run(&router.ctx(), &args(&["list"])).unwrap().text, "log\n");
    }
}
