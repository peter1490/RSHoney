//! The server fingerprints of an HTTP/2 answer and of a SYN-ACK, compared between captures.
//! UNVERIFIED — not captured from a reference system: the servers here send hand-written
//! frames, and the packets are built by the test.

mod common;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use common::ShiftEnv;
use rsh_base::Env;
use rsh_fingerprint::tcp::{build_ipv4_tcp, flags};
use rsh_lab::capture::model::{Condition, ConditionKind};
use rsh_lab::capture::{CaptureOptions, capture};
use rsh_lab::corpus::load_set;
use rsh_lab::fingerprints::{FingerprintReport, Observed, PACKETS_FILE, compare_fingerprints};
use rsh_lab::target::load_target;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// SETTINGS (MAX_CONCURRENT_STREAMS), its acknowledgement, then `:status 200` on stream 1.
fn answer(max_streams: u32) -> Vec<u8> {
    let mut out = vec![0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 3];
    out.extend_from_slice(&max_streams.to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 4, 1, 0, 0, 0, 0]);
    out.extend_from_slice(&[0, 0, 1, 1, 5, 0, 0, 0, 1, 0x88]);
    out
}

async fn server(max_streams: u32) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut request = [0u8; 24];
                if s.read_exact(&mut request).await.is_ok() {
                    let _ = s.write_all(&answer(max_streams)).await;
                    let _ = s.shutdown().await;
                    let _ = s.read_to_end(&mut Vec::new()).await;
                }
            });
        }
    });
    addr
}

async fn captured(root: &Path, name: &str, max_streams: u32) -> PathBuf {
    let corpus = common::write_set(
        root,
        "h2-opening",
        r#"  - id: preface
    steps:
      - send: 'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n'
      - recv: { until: close, timeout_ms: 5000 }
"#,
    );
    let addr = server(max_streams).await;
    let target = common::write_target(root, name, "A", addr, name);
    let set = load_set(&corpus).unwrap();
    let t = load_target(&target).unwrap();
    let mut opts = CaptureOptions::new(Condition {
        kind: ConditionKind::Immediate,
        label: "immediate".into(),
        note: None,
    });
    opts.reps = 2;
    let env: Arc<dyn Env> = ShiftEnv::new();
    capture(&set, &t, &opts, env, &root.join(format!("captures-{name}")))
        .await
        .unwrap()
}

/// A classic pcap of raw IP packets: one SYN and its SYN-ACK with the given TTL.
fn packets(ttl: u8) -> Vec<u8> {
    let options = [2, 4, 5, 180];
    let syn = build_ipv4_tcp(64, true, 1, flags::SYN, 100, 0, 65_535, &options, &[]);
    let mut syn_ack = build_ipv4_tcp(
        ttl,
        true,
        0,
        flags::SYN | flags::ACK,
        7,
        101,
        65_160,
        &options,
        &[],
    );
    for i in 0..4 {
        syn_ack.swap(12 + i, 16 + i);
    }
    for i in 0..2 {
        syn_ack.swap(20 + i, 22 + i);
    }
    let mut out = Vec::new();
    for word in [0xa1b2_c3d4u32, 0x0004_0002, 0, 0, 65_535, 101] {
        out.extend_from_slice(&word.to_le_bytes());
    }
    for p in [syn, syn_ack] {
        let n = u32::try_from(p.len()).unwrap();
        for word in [1u32, 2, n, n] {
            out.extend_from_slice(&word.to_le_bytes());
        }
        out.extend_from_slice(&p);
    }
    out
}

fn compare(reference: &Path, candidate: &Path) -> FingerprintReport {
    let r = Observed::load(&[reference.to_path_buf()]).unwrap();
    let c = Observed::load(&[candidate.to_path_buf()]).unwrap();
    compare_fingerprints(&r, &c)
}

fn passed(report: &FingerprintReport, kind: &str) -> Option<bool> {
    report
        .items
        .iter()
        .find(|i| i.kind == kind)
        .map(|i| i.passed)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http2_openings_and_syn_acks_are_compared() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let reference = captured(root, "reference", 100).await;
    let same = captured(root, "same", 100).await;
    let other = captured(root, "other", 128).await;

    // Without packet files there is nothing to say about TCP.
    let report = compare(&reference, &same);
    assert_eq!(passed(&report, "http2_server"), Some(true), "{report:#?}");
    assert_eq!(passed(&report, "tcp_syn_ack"), None, "{report:#?}");
    let report = compare(&reference, &other);
    assert_eq!(passed(&report, "http2_server"), Some(false), "{report:#?}");

    std::fs::write(reference.join(PACKETS_FILE), packets(64)).unwrap();
    std::fs::write(same.join(PACKETS_FILE), packets(64)).unwrap();
    std::fs::write(other.join(PACKETS_FILE), packets(128)).unwrap();
    let report = compare(&reference, &same);
    assert_eq!(passed(&report, "tcp_syn_ack"), Some(true), "{report:#?}");
    let report = compare(&reference, &other);
    assert_eq!(passed(&report, "tcp_syn_ack"), Some(false), "{report:#?}");
    // A packet file on one side only is a difference, not a silent pass.
    let bare = captured(root, "bare", 100).await;
    let report = compare(&reference, &bare);
    assert_eq!(passed(&report, "tcp_syn_ack"), Some(false), "{report:#?}");

    // A packet file that cannot be read is an error.
    std::fs::write(bare.join(PACKETS_FILE), b"not a capture").unwrap();
    assert!(Observed::load(&[bare]).is_err());
}
