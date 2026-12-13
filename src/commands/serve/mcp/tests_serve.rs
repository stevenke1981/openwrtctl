//! The server loop: input is read while a call runs.
use super::tests::request;
use super::tests_safety::{probe_server, runner};
use crate::outcome::Outcome;
use crate::testing::FakeRouter;
use serde_json::{Value, json};
use std::io::{BufReader, Cursor, Read};
use std::sync::mpsc;
use std::time::Duration;

fn call(id: u64) -> Value {
    let args = json!({"name": "probe", "arguments": {"path": "x"}});
    request(id, "tools/call", args)
}

fn cancel(id: u64) -> Value {
    json!({"jsonrpc": "2.0", "method": "notifications/cancelled",
        "params": {"requestId": id, "reason": "the user pressed escape"}})
}

/// A tool that takes `millis` and then answers.
fn slow_server(millis: u64, deadline: Duration) -> super::protocol::Server {
    probe_server(
        &FakeRouter::new(),
        runner(move |_| {
            std::thread::sleep(Duration::from_millis(millis));
            Ok(Outcome::new(json!({"done": true}), "done"))
        }),
        deadline,
    )
}

fn lines(out: Vec<u8>) -> Vec<Value> {
    String::from_utf8(out)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).expect("every output line is JSON"))
        .collect()
}

fn input(messages: &[Value]) -> Cursor<Vec<u8>> {
    let text: String = messages.iter().map(|m| format!("{m}\n")).collect();
    Cursor::new(text.into_bytes())
}

fn text(v: &Value) -> &str {
    v["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_default()
}

/// Input that arrives when the test sends it, like a pipe.
struct Feed {
    lines: mpsc::Receiver<Vec<u8>>,
    current: Cursor<Vec<u8>>,
}

impl Read for Feed {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        loop {
            let n = self.current.read(buf)?;
            if n > 0 {
                return Ok(n);
            }
            match self.lines.recv() {
                Ok(next) => self.current = Cursor::new(next),
                Err(_) => return Ok(0),
            }
        }
    }
}

#[test]
fn ping_is_answered_while_a_call_runs() {
    let mut s = slow_server(400, Duration::from_secs(30));
    let mut out = Vec::new();
    let messages = [call(1), request(2, "ping", json!({}))];
    s.serve(input(&messages), &mut out).unwrap();
    let got = lines(out);
    assert_eq!(got.len(), 2, "{got:?}");
    assert_eq!((&got[0]["id"], &got[0]["result"]), (&json!(2), &json!({})));
    assert_eq!(got[1]["id"], 1);
    assert_eq!(got[1]["result"]["isError"], false, "{}", got[1]);
}

#[test]
fn calls_that_arrive_meanwhile_wait_their_turn() {
    let mut s = slow_server(50, Duration::from_secs(30));
    let mut out = Vec::new();
    s.serve(input(&[call(1), call(2), call(3)]), &mut out)
        .unwrap();
    let got = lines(out);
    let ids: Vec<&Value> = got.iter().map(|l| &l["id"]).collect();
    assert_eq!(ids, [&json!(1), &json!(2), &json!(3)]);
    assert!(
        got.iter().all(|l| l["result"]["isError"] == false),
        "{got:?}"
    );
}

#[test]
fn a_call_past_its_time_is_given_up_and_blocks_new_ones_while_it_runs() {
    let mut s = slow_server(500, Duration::from_millis(100));
    let mut out = Vec::new();
    s.serve(input(&[call(1), call(2)]), &mut out).unwrap();
    let got = lines(out);
    assert_eq!(got.len(), 2, "{got:?}");
    assert!(
        text(&got[0]).contains("longer than 0.1 seconds"),
        "{}",
        got[0]
    );
    assert_eq!(got[1]["id"], 2);
    assert!(text(&got[1]).contains("still running"), "{}", got[1]);
}

#[test]
fn a_cancelled_call_is_not_answered_and_blocks_new_ones_only_while_it_runs() {
    let mut s = slow_server(300, Duration::from_secs(30));
    let (send, lines_in) = mpsc::channel::<Vec<u8>>();
    let feed = Feed {
        lines: lines_in,
        current: Cursor::new(vec![]),
    };
    let line = |v: Value| format!("{v}\n").into_bytes();
    let feeder = std::thread::spawn(move || {
        for v in [call(1), cancel(1), call(3)] {
            send.send(line(v)).unwrap();
        }
        // The cancelled call has ended by now.
        std::thread::sleep(Duration::from_millis(900));
        send.send(line(call(4))).unwrap();
        send.send(line(request(5, "ping", json!({})))).unwrap();
    });
    let mut out = Vec::new();
    s.serve(BufReader::new(feed), &mut out).unwrap();
    feeder.join().unwrap();
    let got = lines(out);
    let ids: Vec<&Value> = got.iter().map(|l| &l["id"]).collect();
    assert_eq!(ids, [&json!(3), &json!(5), &json!(4)], "{got:?}");
    assert!(text(&got[0]).contains("still running"), "{}", got[0]);
    assert_eq!(got[2]["result"]["isError"], false, "{}", got[2]);
}

#[test]
fn a_cancelled_call_that_waits_never_runs() {
    let mut s = slow_server(300, Duration::from_secs(30));
    let mut out = Vec::new();
    s.serve(input(&[call(1), call(2), cancel(2)]), &mut out)
        .unwrap();
    let got = lines(out);
    let ids: Vec<&Value> = got.iter().map(|l| &l["id"]).collect();
    assert_eq!(ids, [&json!(1)], "{got:?}");
}
