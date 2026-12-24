//! Syslog (RFC 5424 with octet counting, over TCP and TLS, JSON / template / CEF bodies) and
//! file sinks, against local listeners on ephemeral ports and a temporary directory.

mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use common::T0;
use rsh_base::{Env, TestEnv};
use rsh_publish::Severity;
use rsh_publish::sink::file::FileSink;
use rsh_publish::sink::syslog::{
    SyslogConfig, SyslogSink, parse_octet_counted, parse_sd_params, syslog_severity,
};
use rsh_publish::sink::{Batch, DeliveryItem, ItemKind, ResponseClass, Sink};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

fn env() -> Arc<dyn Env> {
    Arc::new(TestEnv::new(T0 as u64, 3))
}

fn item(id: &str, severity: Option<Severity>, body: Value) -> DeliveryItem {
    DeliveryItem {
        id: id.into(),
        kind: ItemKind::Alert,
        severity,
        body,
    }
}

fn batch(id: &str, items: Vec<DeliveryItem>) -> Batch {
    Batch {
        id: id.into(),
        destination: "syslog".into(),
        attempt: 1,
        items,
    }
}

async fn read_frames<S: AsyncRead + Unpin>(mut s: S, n: usize) -> Vec<String> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        let (frames, _) = parse_octet_counted(&buf).expect("malformed framing");
        if frames.len() >= n {
            return frames;
        }
        let k = tokio::time::timeout(Duration::from_secs(5), s.read(&mut tmp))
            .await
            .expect("read timed out")
            .expect("read failed");
        if k == 0 {
            return frames;
        }
        buf.extend_from_slice(&tmp[..k]);
    }
}

/// The MSG part of an RFC 5424 message with one SD-ELEMENT: scans the structured data with its
/// quoting and escapes instead of searching for `"] "`, which may appear inside a value.
fn msg_of(frame: &str) -> &str {
    let mut rest = frame;
    for _ in 0..6 {
        rest = rest.split_once(' ').unwrap().1;
    }
    let mut quoted = false;
    let mut escaped = false;
    for (i, c) in rest.char_indices() {
        match c {
            _ if escaped => escaped = false,
            '\\' if quoted => escaped = true,
            '"' => quoted = !quoted,
            ']' if !quoted => return &rest[i + 2..],
            _ => {}
        }
    }
    panic!("no end of structured data in {frame}");
}

async fn tcp_server(n: usize) -> (SocketAddr, JoinHandle<Vec<String>>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let h = tokio::spawn(async move {
        let (s, _) = l.accept().await.unwrap();
        read_frames(s, n).await
    });
    (addr, h)
}

fn cfg(addr: SocketAddr, extra: Value) -> SyslogConfig {
    let mut v = json!({
        "name": "syslog",
        "host": addr.ip().to_string(),
        "port": addr.port(),
        "transport": {"type": "tcp"},
        "hostname": "decoy-gw",
        "body": {"type": "json"},
        "connect_timeout_ms": 1000,
        "write_timeout_ms": 1000
    });
    if let (Some(m), Value::Object(x)) = (v.as_object_mut(), extra) {
        m.extend(x);
    }
    serde_json::from_value(v).unwrap()
}

#[tokio::test]
async fn tcp_json_frames_resist_injection() {
    let (addr, server) = tcp_server(3).await;
    let sink = SyslogSink::new(cfg(addr, json!({})), env()).unwrap();
    let hostile_id = "a\"] [x@1 y=\"z\\";
    let bodies = [
        json!({"title": "line one\n<13>1 2025-01-01T00:00:00Z forged - - - injected"}),
        json!({"title": "bidi \u{202e} and \u{2028}"}),
        json!({"n": 3}),
    ];
    let items = vec![
        item(hostile_id, Some(Severity::High), bodies[0].clone()),
        item("a2", None, bodies[1].clone()),
        item("a3", Some(Severity::Critical), bodies[2].clone()),
    ];
    let r = sink.deliver(&batch("bt-0001", items)).await.unwrap();
    assert_eq!((r.requests, r.items), (3, 3));
    let frames = server.await.unwrap();
    assert_eq!(frames.len(), 3, "octet counting keeps one frame per item");
    for (i, f) in frames.iter().enumerate() {
        assert!(!f.contains('\n') && !f.contains('\r'), "{f:?}");
        assert!(!f.contains('\u{2028}') && !f.contains('\u{202e}'), "{f:?}");
        let sev = [Some(Severity::High), None, Some(Severity::Critical)][i];
        let pri = 16 * 8 + u16::from(syslog_severity(sev));
        let expected = format!(
            "<{pri}>1 {} decoy-gw rshoney - alert [",
            rsh_publish::Timestamp::from_unix_secs(T0).to_rfc3339()
        );
        assert!(f.starts_with(&expected), "{f}");
        // The message after the structured data is the item body as JSON.
        let msg: Value = serde_json::from_str(msg_of(f)).unwrap();
        assert_eq!(msg, bodies[i]);
    }
    let (id, params) = parse_sd_params(&frames[0]).unwrap();
    assert_eq!(id, "rshoney@32473");
    assert_eq!(params["id"], hostile_id, "SD-PARAM escaping round-trips");
    assert_eq!(params["severity"], "high");
    assert_eq!(parse_sd_params(&frames[1]).unwrap().1["severity"], "none");
}

#[tokio::test]
async fn template_bodies_are_escaped_and_truncated() {
    let (addr, server) = tcp_server(1).await;
    let sink = SyslogSink::new(
        cfg(
            addr,
            json!({"body": {"type": "template", "template": "alert {{ item.title }}"}, "max_message_bytes": 256}),
        ),
        env(),
    )
    .unwrap();
    let title = format!("first\nsecond\u{0}{}", "x".repeat(500));
    sink.deliver(&batch(
        "bt-0002",
        vec![item("a1", None, json!({"title": title}))],
    ))
    .await
    .unwrap();
    let f = &server.await.unwrap()[0];
    assert!(f.len() <= 256, "{}", f.len());
    assert!(f.ends_with("…[truncated]"), "{f}");
    assert!(!f.contains('\n') && !f.contains('\0'));
    assert!(f.contains("alert first"), "{f}");
}

#[tokio::test]
async fn cef_bodies_escape_header_and_extensions() {
    let (addr, server) = tcp_server(1).await;
    let sink = SyslogSink::new(
        cfg(
            addr,
            json!({"body": {
                "type": "cef",
                "vendor": "RSHoney",
                "product": "Decoy|Net",
                "version": "1.0",
                "extensions": {"src": "{{ item.src }}", "msg": "{{ item.title }}"}
            }}),
        ),
        env(),
    )
    .unwrap();
    sink.deliver(&batch(
        "bt-0003",
        vec![item(
            "a1",
            Some(Severity::Medium),
            json!({"src": "198.18.0.1", "title": "a=b\\c\nd|e", "rule_id": "r|1"}),
        )],
    ))
    .await
    .unwrap();
    let f = &server.await.unwrap()[0];
    let cef = &f[f.find("CEF:0|").unwrap()..];
    assert!(
        cef.starts_with("CEF:0|RSHoney|Decoy\\|Net|1.0|r\\|1|"),
        "{cef}"
    );
    assert!(
        cef.ends_with("|msg=a\\=b\\\\c\\nd|e src=198.18.0.1"),
        "{cef}"
    );
    assert!(!f.contains('\n'));
}

#[tokio::test]
async fn connection_failures_are_transient() {
    let dead = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap()
    };
    let sink = SyslogSink::new(cfg(dead, json!({})), env()).unwrap();
    let e = sink
        .deliver(&batch("bt-0004", vec![item("a1", None, json!({}))]))
        .await
        .unwrap_err();
    assert_eq!(e.class(), ResponseClass::Connect);
    assert!(e.is_retryable());
}

#[tokio::test]
async fn config_validation() {
    let addr: SocketAddr = "127.0.0.1:6514".parse().unwrap();
    for extra in [
        json!({"facility": 24}),
        json!({"sd_id": "bad id"}),
        json!({"sd_params": {"a=b": "x"}}),
        json!({"sd_params": {"ok": "{{ unclosed"}}),
        json!({"host": "evil host"}),
        json!({"host": "198.18.0.1", "pinned_hosts": ["siem.zz"]}),
        json!({"max_message_bytes": 100}),
        json!({"body": {"type": "cef", "vendor": "v", "product": "p", "version": "1", "extensions": {"bad key": "x"}}}),
        json!({"transport": {"type": "tls", "server_name": "bad name!", "trust": {"builtin_roots": true}}}),
    ] {
        assert!(
            SyslogSink::new(cfg(addr, extra.clone()), env()).is_err(),
            "{extra}"
        );
    }
    assert!(
        SyslogSink::new(
            cfg(
                addr,
                json!({"host": "siem.zz", "pinned_hosts": ["*.zz", "siem.zz"]})
            ),
            env()
        )
        .is_ok()
    );
}

// ---------------------------------------------------------------------------------------------
// TLS

struct TlsFixture {
    acceptor: tokio_rustls::TlsAcceptor,
    pem: String,
}

#[allow(deprecated)] // ring provider: see the crate README on post-quantum key exchange.
fn tls_fixture() -> TlsFixture {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der()));
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![ck.cert.der().clone()], key)
        .unwrap();
    TlsFixture {
        acceptor: tokio_rustls::TlsAcceptor::from(Arc::new(cfg)),
        pem: ck.cert.pem(),
    }
}

async fn tls_server(
    acceptor: tokio_rustls::TlsAcceptor,
    n: usize,
) -> (SocketAddr, JoinHandle<Option<Vec<String>>>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let h = tokio::spawn(async move {
        let (s, _) = l.accept().await.ok()?;
        let tls = acceptor.accept(s).await.ok()?;
        Some(read_frames(tls, n).await)
    });
    (addr, h)
}

#[tokio::test]
async fn tls_transport_with_pinned_root() {
    let fx = tls_fixture();
    let (addr, server) = tls_server(fx.acceptor.clone(), 2).await;
    let sink = SyslogSink::new(
        cfg(
            addr,
            json!({"transport": {
                "type": "tls",
                "server_name": "localhost",
                "trust": {"builtin_roots": false, "extra_root_pems": [fx.pem]}
            }}),
        ),
        env(),
    )
    .unwrap();
    let r = sink
        .deliver(&batch(
            "bt-0005",
            vec![
                item("a1", None, json!({"x": 1})),
                item("a2", None, json!({"x": 2})),
            ],
        ))
        .await
        .unwrap();
    assert_eq!(r.requests, 2);
    let frames = server.await.unwrap().unwrap();
    assert_eq!(frames.len(), 2);
    assert!(frames[1].ends_with("{\"x\":2}"), "{}", frames[1]);
}

#[tokio::test]
async fn tls_refuses_untrusted_or_misnamed_servers() {
    let fx = tls_fixture();
    // Public roots only: the self-signed certificate is not trusted.
    let (addr, _server) = tls_server(fx.acceptor.clone(), 1).await;
    let sink = SyslogSink::new(
        cfg(
            addr,
            json!({"transport": {"type": "tls", "server_name": "localhost", "trust": {"builtin_roots": true}}}),
        ),
        env(),
    )
    .unwrap();
    let e = sink
        .deliver(&batch("bt-0006", vec![item("a1", None, json!({}))]))
        .await
        .unwrap_err();
    assert_eq!(e.class(), ResponseClass::Connect);

    // Trusted root, wrong name.
    let (addr, _server) = tls_server(fx.acceptor.clone(), 1).await;
    let sink = SyslogSink::new(
        cfg(
            addr,
            json!({"transport": {
                "type": "tls",
                "server_name": "siem.zz",
                "trust": {"builtin_roots": false, "extra_root_pems": [fx.pem]}
            }}),
        ),
        env(),
    )
    .unwrap();
    let e = sink
        .deliver(&batch("bt-0007", vec![item("a1", None, json!({}))]))
        .await
        .unwrap_err();
    assert_eq!(e.class(), ResponseClass::Connect);
}

// ---------------------------------------------------------------------------------------------
// The loss window

#[tokio::test]
async fn a_connection_the_collector_closed_is_not_written_into() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let (closed, after_close) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (first, _) = l.accept().await.unwrap();
        // Reads the first batch and restarts: the connection is closed.
        let one = read_frames(first, 1).await;
        closed.send(()).unwrap();
        let (second, _) = l.accept().await.unwrap();
        (one, read_frames(second, 2).await)
    });
    let sink = SyslogSink::new(cfg(addr, json!({})), env()).unwrap();
    sink.deliver(&batch("bt-0100", vec![item("a1", None, json!({"n": 1}))]))
        .await
        .unwrap();
    after_close.await.unwrap();
    // The close has arrived by the time the next batch is due.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let items = vec![
        item("a2", None, json!({"n": 2})),
        item("a3", None, json!({"n": 3})),
    ];
    sink.deliver(&batch("bt-0101", items)).await.unwrap();
    let (one, two) = tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .expect("the second batch came on a new connection")
        .unwrap();
    assert_eq!(one.len(), 1);
    assert!(
        two[0].ends_with("{\"n\":2}") && two[1].ends_with("{\"n\":3}"),
        "{two:?}"
    );
}

// ---------------------------------------------------------------------------------------------
// RELP

/// What a fake collector does with one connection.
#[derive(Clone, Copy)]
struct Behaviour {
    /// Messages it answers before it drops the connection.
    takes: usize,
    /// What it answers each with.
    code: &'static str,
}

/// Reads one RELP frame: transaction, command and data.
async fn relp_frame(s: &mut tokio::net::TcpStream) -> Option<(String, String, String)> {
    let word = async |s: &mut tokio::net::TcpStream| {
        let mut out = Vec::new();
        loop {
            let b = tokio::io::AsyncReadExt::read_u8(s).await.ok()?;
            if b == b' ' || b == b'\n' {
                return Some((String::from_utf8(out).ok()?, b));
            }
            out.push(b);
        }
    };
    let (txnr, _) = word(s).await?;
    let (command, _) = word(s).await?;
    let (length, end) = word(s).await?;
    let mut data = vec![0u8; length.parse().ok()?];
    s.read_exact(&mut data).await.ok()?;
    if end != b'\n' {
        assert_eq!(s.read_u8().await.ok()?, b'\n');
    }
    Some((txnr, command, String::from_utf8(data).ok()?))
}

/// A collector: one behaviour per connection, and what each connection sent.
fn relp_collector(
    l: TcpListener,
    behaviours: Vec<Behaviour>,
) -> tokio::sync::mpsc::UnboundedReceiver<(usize, String)> {
    use tokio::io::AsyncWriteExt as _;
    let (seen, receiver) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        for (connection, b) in behaviours.into_iter().enumerate() {
            let (mut s, _) = l.accept().await.unwrap();
            let (txnr, command, offers) = relp_frame(&mut s).await.unwrap();
            assert_eq!(command, "open");
            assert!(offers.contains("commands=syslog"), "{offers}");
            let answer = "200 OK\nrelp_version=0\ncommands=syslog";
            s.write_all(format!("{txnr} rsp {} {answer}\n", answer.len()).as_bytes())
                .await
                .unwrap();
            let mut taken = 0;
            while taken < b.takes {
                let Some((txnr, command, message)) = relp_frame(&mut s).await else {
                    break;
                };
                assert_eq!(command, "syslog");
                seen.send((connection, message)).unwrap();
                let reply = format!("{txnr} rsp {} {}\n", b.code.len(), b.code);
                if s.write_all(reply.as_bytes()).await.is_err() {
                    break;
                }
                taken += 1;
            }
            if b.takes == 0 {
                // Says nothing more, and stays.
                tokio::time::sleep(Duration::from_secs(20)).await;
                continue;
            }
            // Ends after its answers, still reading what is on the way: closing with bytes
            // unread would reset the connection and could drop answers not yet sent.
            let _ = s.shutdown().await;
            tokio::spawn(async move {
                let mut rest = [0u8; 4096];
                while matches!(s.read(&mut rest).await, Ok(n) if n > 0) {}
            });
        }
    });
    receiver
}

fn relp_cfg(addr: SocketAddr) -> SyslogConfig {
    cfg(
        addr,
        json!({"transport": {"type": "relp"}, "write_timeout_ms": 500}),
    )
}

fn numbered(id: &str, n: usize) -> Batch {
    batch(
        id,
        (0..n)
            .map(|i| item(&format!("a{i}"), None, json!({"n": i})))
            .collect(),
    )
}

fn numbers(seen: &[(usize, String)]) -> Vec<(usize, u64)> {
    seen.iter()
        .map(|(connection, m)| {
            let body: Value = serde_json::from_str(msg_of(m)).unwrap();
            (*connection, body["n"].as_u64().unwrap())
        })
        .collect()
}

#[tokio::test]
async fn relp_counts_a_message_only_when_the_collector_answered_it() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let mut seen = relp_collector(
        l,
        vec![
            Behaviour {
                takes: 300,
                code: "200 OK",
            },
            Behaviour {
                takes: usize::MAX,
                code: "200 OK",
            },
        ],
    );
    let sink = SyslogSink::new(relp_cfg(addr), env()).unwrap();
    let many = numbered("bt-0200", 500);
    let e = sink.deliver(&many).await.unwrap_err();
    assert_eq!(e.class(), ResponseClass::Protocol, "{e}");
    let r = sink.deliver(&many).await.unwrap();
    assert_eq!((r.requests, r.items), (200, 500));
    let mut all = Vec::new();
    while let Ok(m) = seen.try_recv() {
        all.push(m);
    }
    // The second connection starts with the first message that had no answer.
    let expected: Vec<(usize, u64)> = (0..300)
        .map(|n| (0, n))
        .chain((300..500).map(|n| (1, n)))
        .collect();
    assert_eq!(numbers(&all), expected);
}

#[tokio::test]
async fn relp_does_not_count_what_is_refused_or_unanswered() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let mut seen = relp_collector(
        l,
        vec![
            Behaviour {
                takes: 1,
                code: "500 no",
            },
            Behaviour {
                takes: 0,
                code: "200 OK",
            },
        ],
    );
    let sink = SyslogSink::new(relp_cfg(addr), env()).unwrap();
    let two = numbered("bt-0201", 2);
    let e = sink.deliver(&two).await.unwrap_err();
    assert_eq!(e.class(), ResponseClass::Protocol, "{e}");
    assert_eq!(numbers(&[seen.recv().await.unwrap()]), [(0, 0)]);
    let e = sink.deliver(&two).await.unwrap_err();
    assert_eq!(e.class(), ResponseClass::Timeout, "{e}");
}

// ---------------------------------------------------------------------------------------------
// file sink

fn file_sink(dir: &std::path::Path, format: Value) -> FileSink {
    FileSink::new(
        serde_json::from_value(json!({
            "name": "archive",
            "directory": dir,
            "prefix": "alerts",
            "format": format,
            "fsync": true
        }))
        .unwrap(),
    )
    .unwrap()
}

#[tokio::test]
async fn file_sink_writes_atomically_and_idempotently() {
    let dir = tempfile::tempdir().unwrap();
    let sink = file_sink(dir.path(), json!({"type": "json_lines"}));
    let b = batch(
        "bt-0010",
        vec![
            item("a1", None, json!({"t": "x\u{2028}y"})),
            item("a2", None, json!({"t": "z"})),
        ],
    );
    let r = sink.deliver(&b).await.unwrap();
    assert_eq!(r.requests, 1);
    let path = dir.path().join("alerts-bt-0010.jsonl");
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(!text.contains('\u{2028}'));
    let lines: Vec<Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines, vec![json!({"t": "x\u{2028}y"}), json!({"t": "z"})]);
    // Delivering the same batch again changes nothing.
    let again = batch("bt-0010", vec![item("a9", None, json!({"other": true}))]);
    let r = sink.deliver(&again).await.unwrap();
    assert_eq!(r.requests, 0);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
    // No temporary file is left behind.
    let names: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(names, vec!["alerts-bt-0010.jsonl"]);
}

#[tokio::test]
async fn file_sink_templates_and_refusals() {
    let dir = tempfile::tempdir().unwrap();
    let sink = file_sink(
        dir.path(),
        json!({"type": "template", "template": "{{ item_id }} {{ item.title }}"}),
    );
    sink.deliver(&batch(
        "bt-0011",
        vec![item("a1", None, json!({"title": "one\ntwo\r\nthree"}))],
    ))
    .await
    .unwrap();
    let text = std::fs::read_to_string(dir.path().join("alerts-bt-0011.txt")).unwrap();
    assert_eq!(text.lines().count(), 1, "{text:?}");
    assert!(text.starts_with("a1 one"));

    // A batch id that would escape the directory is refused.
    let e = sink
        .deliver(&batch("../../etc/x", vec![item("a1", None, json!({}))]))
        .await
        .unwrap_err();
    assert_eq!(e.class(), ResponseClass::Local);
    assert!(!e.is_retryable());

    for bad in [
        json!({"name": "a", "directory": dir.path(), "prefix": "../x", "format": {"type": "json_lines"}}),
        json!({"name": "a", "directory": dir.path(), "prefix": "Upper", "format": {"type": "json_lines"}}),
        json!({"name": "a", "directory": dir.path().join("missing"), "prefix": "x", "format": {"type": "json_lines"}}),
        json!({"name": "a", "directory": dir.path(), "prefix": "x", "format": {"type": "template", "template": "{{"}}),
    ] {
        assert!(
            FileSink::new(serde_json::from_value(bad.clone()).unwrap()).is_err(),
            "{bad}"
        );
    }
}
