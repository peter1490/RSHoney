//! Capture rig against local servers: TCP (FIN, RST, client close, recv modes, timeout), UDP,
//! TLS and STARTTLS, and the capture store round trip.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rsh_base::{Env, SystemEnv};
use rsh_lab::capture::model::{Condition, ConditionKind, OutcomeKind, Party, RecvEnd};
use rsh_lab::capture::rig::{RawRun, RigConfig, RunIds, run_probe};
use rsh_lab::capture::store::Capture;
use rsh_lab::capture::view::Captures;
use rsh_lab::capture::{CaptureOptions, capture};
use rsh_lab::corpus::{ProbeSet, load_set};
use rsh_lab::target::TargetDef;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

fn set(probes: &str) -> (tempfile::TempDir, ProbeSet) {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("rig.yaml");
    std::fs::write(
        &p,
        format!(
            "set: rig\nversion: 1\ndefaults: {{ transport: tcp, service: svc }}\nprobes:\n{probes}"
        ),
    )
    .unwrap();
    let s = load_set(&p).unwrap();
    (dir, s)
}

fn target(addr: SocketAddr) -> TargetDef {
    TargetDef::from_yaml(
        &format!("ref: rig\nvariant: A\nhost: localhost\nservices:\n  svc: \"{addr}\"\n"),
        "rig",
    )
    .unwrap()
}

async fn run(probes: &str, addr: SocketAddr) -> RawRun {
    let (_d, s) = set(probes);
    let p = s.probes.first().unwrap();
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let ids = RunIds {
        capture_id: "t".into(),
        seq: 0,
        rep: 0,
    };
    let cfg = RigConfig {
        connect_timeout_ms: 2_000,
        ..RigConfig::default()
    };
    run_probe(p, "rig", &target(addr), &cfg, env, &ids).await
}

async fn read_head(s: &mut (impl AsyncReadExt + Unpin)) -> Vec<u8> {
    let mut req = Vec::new();
    let mut b = [0u8; 512];
    while !req.windows(4).any(|w| w == b"\r\n\r\n") {
        match s.read(&mut b).await {
            Ok(0) | Err(_) => break,
            Ok(n) => req.extend_from_slice(&b[..n]),
        }
    }
    req
}

/// One-shot TCP server; `rst` closes with a reset, `hold` keeps the connection open.
async fn tcp_server(reply: &'static [u8], rst: bool, hold: bool) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let _ = read_head(&mut s).await;
        s.write_all(reply).await.unwrap();
        if hold {
            let mut b = [0u8; 64];
            while matches!(s.read(&mut b).await, Ok(n) if n > 0) {}
        } else if rst {
            tokio::time::sleep(Duration::from_millis(100)).await;
            s.set_zero_linger().unwrap();
            drop(s);
        } else {
            s.shutdown().await.unwrap();
        }
    });
    addr
}

const SEND: &str = "      - send: 'PING\\r\\n\\r\\n'\n";

#[tokio::test]
async fn tcp_fin_by_server() {
    let addr = tcp_server(b"HELLO\r\n", false, false).await;
    let r = run(
        &format!(
            "  - id: p\n    steps:\n{SEND}      - recv: {{ until: close, timeout_ms: 3000 }}\n"
        ),
        addr,
    )
    .await;
    assert_eq!(r.rx, b"HELLO\r\n");
    assert_eq!(r.tx, b"PING\r\n\r\n");
    assert_eq!(r.run.outcome.kind, OutcomeKind::Fin);
    assert_eq!(r.run.outcome.by, Party::Server);
    let recv = r.run.step(1).unwrap();
    assert!(recv.response_us.is_some());
    assert_eq!(recv.rx, Some([0, 7]));
    assert!(r.run.timing.connect_us.is_some());
    assert_eq!(r.run.expansions.len(), 0);
}

#[tokio::test]
async fn tcp_rst_by_server() {
    let addr = tcp_server(b"HELLO\r\n", true, false).await;
    let r = run(
        &format!(
            "  - id: p\n    steps:\n{SEND}      - recv: {{ until: close, timeout_ms: 3000 }}\n"
        ),
        addr,
    )
    .await;
    assert_eq!(r.rx, b"HELLO\r\n");
    assert_eq!(r.run.outcome.kind, OutcomeKind::Rst, "{:?}", r.run.outcome);
    assert_eq!(r.run.outcome.by, Party::Server);
}

#[tokio::test]
async fn delimiter_bytes_and_client_close() {
    let addr = tcp_server(b"a\r\nb\r\nEND\r\n", false, true).await;
    let r = run(
        &format!(
            "  - id: p\n    steps:\n{SEND}      - recv: {{ until: bytes, bytes: 3, timeout_ms: 3000 }}\n      - recv: {{ until: delimiter, delimiter: 'END\\r\\n', timeout_ms: 3000 }}\n      - close: {{ mode: fin }}\n"
        ),
        addr,
    )
    .await;
    assert_eq!(r.rx, b"a\r\nb\r\nEND\r\n");
    let s1 = r.run.step(1).unwrap();
    assert_eq!(s1.rx, Some([0, 3]));
    assert_eq!(s1.end, Some(RecvEnd::Complete));
    let s2 = r.run.step(2).unwrap();
    assert_eq!(s2.end, Some(RecvEnd::Complete));
    assert_eq!(r.run.outcome.by, Party::Client, "{:?}", r.run.outcome);
    assert_eq!(r.run.outcome.kind, OutcomeKind::Fin);
}

#[tokio::test]
async fn silent_server_times_out_then_rst() {
    let addr = tcp_server(b"", false, true).await;
    let r = run(
        &format!("  - id: p\n    steps:\n{SEND}      - recv: {{ until: idle, idle_ms: 100, timeout_ms: 300 }}\n      - close: {{ mode: rst }}\n"),
        addr,
    )
    .await;
    assert!(r.rx.is_empty());
    let s = r.run.step(1).unwrap();
    assert_eq!(s.end, Some(RecvEnd::Timeout));
    assert!(s.response_us.is_none());
    assert_eq!(r.run.outcome.by, Party::Client);
    assert_eq!(r.run.outcome.kind, OutcomeKind::Rst);
}

#[tokio::test]
async fn refused_port() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    drop(l);
    let r = run(&format!("  - id: p\n    steps:\n{SEND}"), addr).await;
    assert_eq!(
        r.run.outcome.kind,
        OutcomeKind::Refused,
        "{:?}",
        r.run.outcome
    );
}

#[tokio::test]
async fn udp_datagrams() {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut b = [0u8; 512];
        let (n, peer) = sock.recv_from(&mut b).await.unwrap();
        let mut out = b"pong:".to_vec();
        out.extend_from_slice(&b[..n]);
        sock.send_to(&out, peer).await.unwrap();
        sock.send_to(b"second", peer).await.unwrap();
    });
    let r = run(
        "  - id: p\n    transport: udp\n    steps:\n      - send: 'ping'\n      - recv: { until: idle, idle_ms: 200, timeout_ms: 2000 }\n",
        addr,
    )
    .await;
    assert_eq!(r.rx, b"pong:pingsecond");
    let rx_events = r
        .run
        .events
        .iter()
        .filter(|e| e.dir == rsh_lab::capture::model::Dir::Rx)
        .count();
    assert_eq!(rx_events, 2, "one chunk per datagram");
}

fn tls_acceptor() -> tokio_rustls::TlsAcceptor {
    // Test-only provider; post-quantum key exchange (the deprecation reason) is irrelevant.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let cert: CertificateDer<'static> = ck.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der()));
    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .unwrap();
    tokio_rustls::TlsAcceptor::from(Arc::new(cfg))
}

#[tokio::test]
async fn tls_and_starttls() {
    // Direct TLS.
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let acc = tls_acceptor();
    tokio::spawn(async move {
        let (s, _) = l.accept().await.unwrap();
        let mut t = acc.accept(s).await.unwrap();
        let _ = read_head(&mut t).await;
        t.write_all(b"SECURE\r\n").await.unwrap();
        t.shutdown().await.unwrap();
    });
    let r = run(
        &format!("  - id: p\n    transport: tls\n    steps:\n{SEND}      - recv: {{ until: close, timeout_ms: 3000 }}\n"),
        addr,
    )
    .await;
    assert_eq!(r.rx, b"SECURE\r\n", "{:?}", r.run);
    let tls = r.run.tls.first().expect("tls record");
    assert_eq!(tls.at_step, None);
    assert!(
        tls.version.contains('3') || tls.version.contains('2'),
        "{}",
        tls.version
    );
    assert_eq!(tls.sni.as_deref(), Some("localhost"));
    assert_eq!(r.certs.first().map(Vec::len), Some(1));
    let wire = r.wire.as_ref().expect("wire bytes");
    assert_eq!(wire.0.first(), Some(&0x16), "client hello record");
    assert_eq!(r.run.outcome.by, Party::Server);

    // STARTTLS.
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let acc = tls_acceptor();
    tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        s.write_all(b"220 ready\r\n").await.unwrap();
        let mut b = [0u8; 64];
        let mut got = Vec::new();
        while !got.ends_with(b"\r\n") {
            let n = s.read(&mut b).await.unwrap();
            if n == 0 {
                return;
            }
            got.extend_from_slice(&b[..n]);
        }
        s.write_all(b"220 go ahead\r\n").await.unwrap();
        let mut t = acc.accept(s).await.unwrap();
        let _ = read_head(&mut t).await;
        t.write_all(b"250 inside\r\n").await.unwrap();
        t.shutdown().await.unwrap();
    });
    let r = run(
        "  - id: p\n    steps:\n      - recv: { until: delimiter, delimiter: '\\r\\n', timeout_ms: 3000 }\n      - send: 'STARTTLS\\r\\n'\n      - recv: { until: delimiter, delimiter: '\\r\\n', timeout_ms: 3000 }\n      - starttls: {}\n      - send: 'EHLO\\r\\n\\r\\n'\n      - recv: { until: close, timeout_ms: 3000 }\n",
        addr,
    )
    .await;
    assert_eq!(
        r.rx, b"220 ready\r\n220 go ahead\r\n250 inside\r\n",
        "{:?}",
        r.run.steps
    );
    assert_eq!(r.run.tls.first().and_then(|t| t.at_step), Some(3));
}

#[tokio::test]
async fn capture_store_round_trip() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let req = read_head(&mut s).await;
                let _ = s.write_all(&req).await;
                let _ = s.shutdown().await;
            });
        }
    });
    let (_d, s) = set(
        "  - id: echo\n    steps:\n      - send: 'X {{rand.hex:8#a}} {{rand.hex:8#a}}\\r\\n\\r\\n'\n      - recv: { until: close, timeout_ms: 3000 }\n  - id: other\n    service: nope\n    steps:\n      - send: 'x'\n",
    );
    let out = tempfile::tempdir().unwrap();
    let mut opts = CaptureOptions::new(Condition {
        kind: ConditionKind::Immediate,
        label: "immediate".into(),
        note: None,
    });
    opts.reps = 3;
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let dir = capture(&s, &target(addr), &opts, env, out.path())
        .await
        .unwrap();
    let cap = Capture::load(&dir).unwrap();
    assert_eq!(cap.runs.len(), 3);
    assert_eq!(
        cap.manifest.skipped.len(),
        1,
        "probe on a missing service is skipped"
    );
    for r in &cap.runs {
        let tx = cap.blob(&r.tx).unwrap();
        let rx = cap.blob(&r.rx).unwrap();
        assert_eq!(tx, rx, "echo server");
        assert_eq!(r.expansions.len(), 2);
        assert_eq!(
            r.expansions[0].value, r.expansions[1].value,
            "#name repeats"
        );
    }
    let views = Captures::load(std::slice::from_ref(&dir)).unwrap();
    assert_eq!(views.runs_of("echo").len(), 3);
    // A tampered blob is detected.
    let first = &cap.runs[0].rx;
    let blob = dir
        .join("blobs")
        .join(&first.sha256[..2])
        .join(&first.sha256);
    std::fs::write(&blob, b"tampered").unwrap();
    assert!(cap.blob(first).is_err());
}
