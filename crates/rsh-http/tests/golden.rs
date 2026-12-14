//! Golden byte-exact serialisation of response plans.

use rsh_http::*;

fn s(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

#[test]
fn message_with_exact_casing_order_and_raw_lines() {
    let m = Message::new("HTTP/1.1 404 Not Found")
        .header("Server", "example-server/1.0")
        .header("content-type", "text/html; charset=us-ascii")
        .raw_header("X-Odd:no-space\r\n")
        .raw_header("Folded: a\r\n b\r\n")
        .header("Content-Length", "3")
        .body("abc");
    assert_eq!(
        s(&Payload::Message(m).to_bytes()),
        "HTTP/1.1 404 Not Found\r\nServer: example-server/1.0\r\ncontent-type: text/html; charset=us-ascii\r\nX-Odd:no-space\r\nFolded: a\r\n b\r\nContent-Length: 3\r\n\r\nabc"
    );
}

#[test]
fn bare_lf_line_endings() {
    let mut m = Message::new("HTTP/1.0 200 OK").header("A", "1").body("x");
    m.line_ending = "\n".into();
    assert_eq!(
        s(&Payload::Message(m).to_bytes()),
        "HTTP/1.0 200 OK\nA: 1\n\nx"
    );
}

#[test]
fn chunked_body_every_knob() {
    let body = BodySpec::Chunked(ChunkedSpec {
        chunks: vec![
            ChunkSpec {
                data: vec![b'a'; 26].into(),
                ..ChunkSpec::default()
            },
            ChunkSpec {
                ext: ";name=value".into(),
                data: "xyz".into(),
                ..ChunkSpec::default()
            },
            ChunkSpec {
                size: Some("ffff".into()),
                data: "lie".into(),
                ..ChunkSpec::default()
            },
        ],
        last: LastChunkSpec {
            ext: ";end".into(),
            trailers: vec![
                HeaderSpec::field("X-Checksum", "1"),
                HeaderSpec::raw("x-raw:2\r\n"),
            ],
            ..LastChunkSpec::default()
        },
        hex_case: HexCase::Upper,
        size_width: 4,
    });
    let m = Message::new("HTTP/1.1 200 OK")
        .header("Transfer-Encoding", "chunked")
        .with_body(body);
    let expected = format!(
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n001A\r\n{}\r\n0003;name=value\r\nxyz\r\nffff\r\nlie\r\n0000;end\r\nX-Checksum: 1\r\nx-raw:2\r\n\r\n",
        "a".repeat(26)
    );
    assert_eq!(s(&Payload::Message(m).to_bytes()), expected);
}

#[test]
fn chunked_lower_case_and_truncated() {
    let body = BodySpec::Chunked(ChunkedSpec {
        chunks: vec![ChunkSpec {
            data: vec![b'z'; 171].into(),
            ..ChunkSpec::default()
        }],
        last: LastChunkSpec {
            omit: true,
            ..LastChunkSpec::default()
        },
        ..ChunkedSpec::default()
    });
    let m = Message::new("HTTP/1.1 200 OK").with_body(body);
    let out = Payload::Message(m).to_bytes();
    assert!(s(&out).starts_with("HTTP/1.1 200 OK\r\n\r\nab\r\nzzz"));
    assert!(s(&out).ends_with("zz\r\n"));
}

#[test]
fn write_modes_control_segmentation() {
    let body = BodySpec::Chunked(ChunkedSpec {
        chunks: vec![
            ChunkSpec {
                data: "a".into(),
                ..ChunkSpec::default()
            },
            ChunkSpec {
                delay_ms: 10,
                data: "b".into(),
                ..ChunkSpec::default()
            },
        ],
        ..ChunkedSpec::default()
    });
    let mut m = Message::new("HTTP/1.1 200 OK").with_body(body);
    let coalesced = m.segments();
    assert_eq!(coalesced.len(), 2);
    assert_eq!(s(&coalesced[0].bytes), "HTTP/1.1 200 OK\r\n\r\n1\r\na\r\n");
    assert_eq!(coalesced[1].delay_ms, 10);
    assert_eq!(s(&coalesced[1].bytes), "1\r\nb\r\n0\r\n\r\n");
    m.write_mode = WriteMode::PerPart;
    let parts = m.segments();
    assert_eq!(parts.len(), 4);
    assert_eq!(s(&parts[0].bytes), "HTTP/1.1 200 OK\r\n\r\n");
    m.body_delay_ms = 7;
    assert_eq!(m.segments()[1].delay_ms, 7);
}

#[test]
fn plan_delays_and_interim_order() {
    let plan = ResponsePlan::raw("HTTP/1.1 200 OK\r\n\r\n")
        .delayed(100)
        .with_interim(
            5,
            Payload::Raw {
                segments: vec![Segment::new(
                    "HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n",
                )],
            },
        );
    let segs = plan.segments();
    assert_eq!(segs.len(), 2);
    assert_eq!(segs[0].delay_ms, 105);
    assert_eq!(segs[1].delay_ms, 0);
    assert_eq!(
        s(&plan.to_bytes()),
        "HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 200 OK\r\n\r\n"
    );
    let silent = ResponsePlan::silent(After::Close).delayed(40);
    assert!(silent.segments().is_empty());
    assert_eq!(silent.trailing_delay_ms(), 40);
}

#[test]
fn plan_document_deserialises_to_exact_bytes() {
    let doc = r#"{
        "delay_ms": 12,
        "response": {
            "type": "message",
            "status_line": "HTTP/1.1 400 Bad Request",
            "headers": [
                {"name": "Server", "value": "example"},
                {"raw": "Connection: close\r\n"},
                {"name": {"hex": "582d42696e"}, "value": {"base64": "/wA="}}
            ],
            "body": {"type": "bytes", "data": "<html></html>"}
        },
        "after": {"type": "close"}
    }"#;
    let plan: ResponsePlan = serde_json::from_str(doc).unwrap();
    assert_eq!(plan.after, After::Close);
    assert_eq!(plan.delay_ms, 12);
    let mut expected =
        b"HTTP/1.1 400 Bad Request\r\nServer: example\r\nConnection: close\r\nX-Bin: ".to_vec();
    expected.extend_from_slice(&[0xff, 0x00]);
    expected.extend_from_slice(b"\r\n\r\n<html></html>");
    assert_eq!(plan.to_bytes(), expected);
    // Lossless round trip, binary included.
    let json = serde_json::to_string(&plan).unwrap();
    assert_eq!(serde_json::from_str::<ResponsePlan>(&json).unwrap(), plan);
    // Unknown fields are refused rather than ignored.
    assert!(serde_json::from_str::<ResponsePlan>(r#"{"delay": 1}"#).is_err());
}

#[test]
fn after_variants_serde() {
    for a in [
        After::KeepAlive,
        After::Close,
        After::Reset,
        After::HalfClose { linger_ms: 30 },
        After::Hang { duration_ms: 5 },
        After::TakeOver,
    ] {
        let j = serde_json::to_string(&a).unwrap();
        assert_eq!(serde_json::from_str::<After>(&j).unwrap(), a);
    }
    assert_eq!(
        serde_json::to_string(&After::KeepAlive).unwrap(),
        r#"{"type":"keep_alive"}"#
    );
}
