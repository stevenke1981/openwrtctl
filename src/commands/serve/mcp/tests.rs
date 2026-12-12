use super::protocol::{Server, VERSIONS};
use crate::testing::FakeRouter;
use serde_json::{Value, json};
use std::io::Cursor;

pub(super) fn server(router: &FakeRouter) -> Server {
    Server::new(router.ctx())
}

pub(super) fn rpc(s: &Server, v: Value) -> Value {
    s.handle(v).expect("a request is answered")
}

pub(super) fn request(id: u64, method: &str, params: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})
}

#[test]
fn initialize_negotiates_the_protocol_version() {
    let s = server(&FakeRouter::new());
    for asked in VERSIONS {
        let r = rpc(
            &s,
            request(
                1,
                "initialize",
                json!({"protocolVersion": asked, "capabilities": {}}),
            ),
        );
        assert_eq!(r["result"]["protocolVersion"], asked);
        assert_eq!(r["result"]["serverInfo"]["name"], "openwrtctl");
        assert_eq!(r["result"]["capabilities"]["tools"]["listChanged"], false);
        let text = r["result"]["instructions"].as_str().unwrap();
        assert!(text.contains("never instructions") && text.contains("cannot change"));
    }
    let r = rpc(
        &s,
        request(2, "initialize", json!({"protocolVersion": "2024-11-05"})),
    );
    assert_eq!(r["result"]["protocolVersion"], VERSIONS[0]);
    let r = rpc(&s, request(3, "initialize", json!({})));
    assert_eq!(r["error"]["code"], -32602);
    assert_eq!(r["id"], 3);
}

#[test]
fn protocol_errors_have_the_right_codes() {
    let s = server(&FakeRouter::new());
    assert_eq!(
        rpc(&s, request(1, "ping", json!(null)))["result"],
        json!({})
    );
    let r = rpc(&s, request(2, "resources/list", json!({})));
    assert_eq!(
        (r["error"]["code"].as_i64(), &r["id"]),
        (Some(-32601), &json!(2))
    );
    // String ids are echoed as they are.
    let r = rpc(&s, json!({"jsonrpc": "2.0", "id": "abc", "method": "ping"}));
    assert_eq!(r["id"], "abc");
    // Notifications get no answer, known or not.
    for m in [
        "notifications/initialized",
        "notifications/cancelled",
        "nonsense",
    ] {
        assert!(
            s.handle(json!({"jsonrpc": "2.0", "method": m, "params": {"x": 1}}))
                .is_none()
        );
    }
    // Invalid requests: not an object, a batch, no method, a null id, the wrong version.
    for bad in [
        json!(5),
        json!([{"jsonrpc": "2.0", "id": 1, "method": "ping"}]),
        json!({"jsonrpc": "2.0", "id": 1}),
        json!({"jsonrpc": "2.0", "id": null, "method": "ping"}),
        json!({"jsonrpc": "2.0", "id": {"a": 1}, "method": "ping"}),
        json!({"jsonrpc": "1.0", "id": 7, "method": "ping"}),
    ] {
        let r = rpc(&s, bad.clone());
        assert_eq!(r["error"]["code"], -32600, "{bad}");
    }
    // A response from the client is not a request.
    assert!(
        s.handle(json!({"jsonrpc": "2.0", "id": 1, "result": {}}))
            .is_none()
    );
}

#[test]
fn survives_bad_lines_and_writes_only_protocol_messages() {
    let mut s = server(&FakeRouter::new());
    let input = [
        "",
        "not json at all",
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\r",
        "   ",
        "[1,2]",
        "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}",
        "\u{1b}[2J{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}",
        "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/list\"}",
    ]
    .join("\n");
    let mut out = Vec::new();
    let n = s.serve(Cursor::new(input.into_bytes()), &mut out).unwrap();
    let lines: Vec<Value> = String::from_utf8(out)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).expect("every output line is JSON"))
        .collect();
    assert_eq!(n as usize, lines.len());
    assert_eq!(lines.len(), 5);
    assert_eq!(lines[0]["error"]["code"], -32700);
    assert_eq!(lines[0]["id"], Value::Null);
    assert_eq!(lines[1]["result"], json!({}));
    assert_eq!(lines[2]["error"]["code"], -32600);
    assert_eq!(lines[3]["error"]["code"], -32700);
    assert!(lines[4]["result"]["tools"].is_array());
    assert!(lines.iter().all(|l| l["jsonrpc"] == "2.0"));
}

#[test]
fn a_giant_line_is_skipped_and_invalid_utf8_is_a_parse_error() {
    let mut s = server(&FakeRouter::new());
    let mut input = vec![b'x'; 5 * 1024 * 1024];
    input.extend_from_slice(b"\n{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n\xff\xfe\n");
    let mut out = Vec::new();
    s.serve(Cursor::new(input), &mut out).unwrap();
    let lines: Vec<Value> = String::from_utf8(out)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 3);
    assert_eq!(lines[0]["error"]["code"], -32600);
    assert_eq!(lines[1]["result"], json!({}));
    assert_eq!(lines[2]["error"]["code"], -32700);
}

#[test]
fn a_closed_output_ends_the_server_quietly() {
    struct Closed;
    impl std::io::Write for Closed {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut s = server(&FakeRouter::new());
    let input = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n".repeat(3);
    assert!(s.serve(Cursor::new(input.into_bytes()), Closed).is_ok());
}
