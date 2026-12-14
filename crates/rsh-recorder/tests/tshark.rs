//! Optional cross-check with Wireshark's `tshark` in Docker: it must follow the synthesised
//! stream and yield the original bytes, with no expert warnings and valid checksums.
//!
//! Ignored by default (needs Docker and, the first time, network access to build the
//! `rsh-recorder-tshark:1` image from Alpine). Run with:
//! `cargo test --test tshark -- --ignored --nocapture`

mod common;
mod tls_support;

use std::io::Write;
use std::process::{Command, Stdio};

use common::*;
use rsh_base::ConnInfo;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

static RUN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
const IMAGE: &str = "rsh-recorder-tshark:1";
const DOCKERFILE: &str = "FROM alpine:3.21\nRUN apk add --no-cache tshark\n";

fn docker_ok() -> bool {
    Command::new("docker")
        .args(["version", "--format", "{{.Server.Version}}"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn ensure_image() -> bool {
    let present = Command::new("docker")
        .args(["image", "inspect", IMAGE])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if present {
        return true;
    }
    let Ok(mut child) = Command::new("docker")
        .args(["build", "-t", IMAGE, "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
    else {
        return false;
    };
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(DOCKERFILE.as_bytes());
    }
    child.wait().map(|s| s.success()).unwrap_or(false)
}

fn tshark(capture: &[u8], args: &[&str]) -> String {
    let mut child = Command::new("docker")
        .args(["run", "-i", "--rm", "--network", "none", "--name"])
        .arg(format!(
            "rsh-recorder-tshark-{}-{}",
            std::process::id(),
            RUN.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        ))
        .arg(IMAGE)
        .args(["tshark", "-r", "-"])
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("docker run");
    child.stdin.take().unwrap().write_all(capture).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "tshark failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

/// Parses `-z follow,<proto>,raw,N` output into (peer→decoy, decoy→peer) bytes. Lines
/// without a leading tab come from "Node 0", indented lines from "Node 1"; the nodes are
/// matched to the peer by address.
fn parse_follow_raw(out: &str, peer: &str) -> (Vec<u8>, Vec<u8>) {
    let mut node0 = Vec::new();
    let mut node1 = Vec::new();
    let mut node0_is_peer = true;
    let mut in_body = false;
    for line in out.lines() {
        if let Some(addr) = line.strip_prefix("Node 0: ") {
            node0_is_peer = addr.trim() == peer;
            continue;
        }
        if line.starts_with("Node 1:") {
            in_body = true;
            continue;
        }
        if !in_body || line.starts_with("====") || line.trim().is_empty() {
            continue;
        }
        let (target, hexs) = match line.strip_prefix('\t') {
            Some(rest) => (&mut node1, rest),
            None => (&mut node0, line),
        };
        target.extend(hex::decode(hexs.trim()).expect("hex line"));
    }
    if node0_is_peer {
        (node0, node1)
    } else {
        (node1, node0)
    }
}

#[tokio::test]
#[ignore = "needs Docker; builds rsh-recorder-tshark:1 on first run"]
async fn tshark_follows_the_synthesised_stream() {
    if !docker_ok() {
        eprintln!("skipped: Docker unavailable");
        return;
    }
    if !ensure_image() {
        eprintln!("skipped: could not build {IMAGE}");
        return;
    }
    let (rec, sink, _obs, env) = recorder();
    let session = rec.start_session(ConnInfo::for_test());
    let (mut client, server) = tokio::io::duplex(1 << 20);
    let mut io = session.wrap_connection(server);
    let request: Vec<u8> = b"POST /upload HTTP/1.1\r\n\r\n"
        .iter()
        .copied()
        .chain((0..9000u32).map(|i| (i % 253) as u8))
        .collect();
    let response: Vec<u8> = (0..20_000u32).map(|i| (i * 31 % 256) as u8).collect();
    client.write_all(&request).await.unwrap();
    let mut got = vec![0u8; request.len()];
    io.read_exact(&mut got).await.unwrap();
    env.advance(std::time::Duration::from_millis(3));
    io.write_all(&response).await.unwrap();
    io.shutdown().await.unwrap();
    client.shutdown().await.unwrap();
    let mut tail = Vec::new();
    io.read_to_end(&mut tail).await.unwrap();
    drop(io);
    let done = session.finish().await.unwrap();
    let capture = artifact_bytes(&sink, &done.manifest, "wire.pcapng").unwrap();

    let follow = tshark(&capture, &["-q", "-z", "follow,tcp,raw,0"]);
    let peer = ConnInfo::for_test().peer.to_string();
    let (c2s, s2c) = parse_follow_raw(&follow, &peer);
    assert_eq!(c2s, request, "client→server bytes differ");
    assert_eq!(s2c, response, "server→client bytes differ");

    // No expert warnings or errors at the TCP/IP layer (bad checksums, lost segments, ACKs of
    // unseen data…). The payload is decoded as plain data so application dissectors do not
    // comment on the synthetic test content.
    let expert = tshark(
        &capture,
        &[
            "-d",
            "tcp.port==443,data",
            "-o",
            "ip.check_checksum:TRUE",
            "-o",
            "tcp.check_checksum:TRUE",
            "-Y",
            "_ws.expert.severity >= warning",
            "-T",
            "fields",
            "-e",
            "frame.number",
            "-e",
            "_ws.expert.message",
        ],
    );
    assert!(
        expert.trim().is_empty(),
        "tshark expert findings:\n{expert}"
    );
}

/// Removes the Decryption Secrets Blocks from a little-endian PCAPNG file.
fn without_secrets(capture: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut off = 0;
    while off + 8 <= capture.len() {
        let ty = u32::from_le_bytes(capture[off..off + 4].try_into().unwrap());
        let len = u32::from_le_bytes(capture[off + 4..off + 8].try_into().unwrap()) as usize;
        if ty != 0x0000_000A {
            out.extend_from_slice(&capture[off..off + len]);
        }
        off += len;
    }
    out
}

#[tokio::test]
#[ignore = "needs Docker; builds rsh-recorder-tshark:1 on first run"]
async fn tshark_decrypts_tls_with_the_embedded_key_log() {
    if !docker_ok() {
        eprintln!("skipped: Docker unavailable");
        return;
    }
    if !ensure_image() {
        eprintln!("skipped: could not build {IMAGE}");
        return;
    }
    let (rec, sink, _obs, _env) = recorder();
    let request = b"GET /owa/auth/logon.aspx HTTP/1.1\r\nHost: decoy.example.test\r\n\r\n";
    let response = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
    let run = tls_support::run_tls_session(&rec, request, response).await;
    let capture = artifact_bytes(&sink, &run.done.manifest, "wire.pcapng").unwrap();

    // With the embedded secrets, tshark recovers the application data on its own.
    let peer = ConnInfo::for_test().peer.to_string();
    let follow = tshark(&capture, &["-q", "-z", "follow,tls,raw,0"]);
    let (c2s, s2c) = parse_follow_raw(&follow, &peer);
    assert_eq!(c2s, request);
    assert_eq!(s2c, response);
    // Control: without the Decryption Secrets Block, nothing is decrypted.
    let follow = tshark(
        &without_secrets(&capture),
        &["-q", "-z", "follow,tls,raw,0"],
    );
    let (c2s, s2c) = parse_follow_raw(&follow, &peer);
    assert!(c2s.is_empty() && s2c.is_empty());
}
