//! Cross-check with Wireshark's `tshark` in a container: every kind of capture the recorder
//! writes opens in it, streams follow to the original bytes and no expert warnings are
//! raised.
//!
//! The tests run when the image is there and say SKIPPED when it is not (tests pull and
//! build nothing). Build it once with
//! `docker build -t rsh-recorder-tshark:1 crates/rsh-recorder/tests/tshark`.

mod common;
mod tls_support;

use std::io::Write;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::process::{Command, Stdio};

use common::*;
use rsh_base::ConnInfo;
use rsh_recorder::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

static RUN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
const IMAGE: &str = "rsh-recorder-tshark:1";

/// Whether the image is present; otherwise says why the test does nothing.
fn tshark_ready() -> bool {
    let present = Command::new("docker")
        .args(["image", "inspect", IMAGE])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !present {
        println!("SKIPPED: docker image {IMAGE} is not present (see tests/tshark/Dockerfile)");
    }
    present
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

/// Follows TCP stream `n`, its port decoded as plain data so that no application dissector
/// takes it over.
fn follow(capture: &[u8], n: u32, peer: SocketAddr) -> (Vec<u8>, Vec<u8>) {
    let peer = match peer.ip() {
        IpAddr::V4(ip) => format!("{ip}:{}", peer.port()),
        IpAddr::V6(ip) => format!("[{ip}]:{}", peer.port()),
    };
    let stream = format!("follow,tcp,raw,{n}");
    parse_follow_raw(
        &tshark(capture, &["-d", "tcp.port==443,data", "-q", "-z", &stream]),
        &peer,
    )
}

/// No expert warnings or errors at the TCP/IP layer (bad checksums, lost segments, ACKs of
/// unseen data…).
fn assert_no_expert_findings(capture: &[u8]) {
    let expert = tshark(
        capture,
        &[
            "-d",
            "tcp.port==443,data",
            "-o",
            "ip.check_checksum:TRUE",
            "-o",
            "tcp.check_checksum:TRUE",
            "-o",
            "udp.check_checksum:TRUE",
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

fn pattern(n: u32, step: u32) -> Vec<u8> {
    (0..n).map(|i| (i.wrapping_mul(step) % 251) as u8).collect()
}

/// An exchange recorded over one connection: the request is read, the response written, the
/// connection closed by both.
async fn exchange(session: &SessionHandle, conn: ConnInfo, request: &[u8], response: &[u8]) {
    let (mut client, server) = tokio::io::duplex(1 << 20);
    let mut io = session.wrap(server, StreamSpec::wire(conn));
    client.write_all(request).await.unwrap();
    let mut got = vec![0u8; request.len()];
    io.read_exact(&mut got).await.unwrap();
    io.write_all(response).await.unwrap();
    io.shutdown().await.unwrap();
    client.shutdown().await.unwrap();
    let mut tail = Vec::new();
    io.read_to_end(&mut tail).await.unwrap();
}

#[tokio::test]
async fn tshark_follows_the_synthesised_stream() {
    if !tshark_ready() {
        return;
    }
    let (rec, sink, _obs, env) = recorder();
    let session = rec.start_session(ConnInfo::for_test());
    let request: Vec<u8> = b"POST /upload HTTP/1.1\r\n\r\n"
        .iter()
        .copied()
        .chain((0..9000u32).map(|i| (i % 253) as u8))
        .collect();
    let response = pattern(20_000, 31);
    env.advance(std::time::Duration::from_millis(3));
    exchange(&session, ConnInfo::for_test(), &request, &response).await;
    let done = session.finish().await.unwrap();
    let capture = artifact_bytes(&sink, &done.manifest, "wire.pcapng").unwrap();

    let (c2s, s2c) = follow(&capture, 0, ConnInfo::for_test().peer);
    assert_eq!(c2s, request, "client→server bytes differ");
    assert_eq!(s2c, response, "server→client bytes differ");
    assert_no_expert_findings(&capture);
}

#[tokio::test]
async fn tshark_reads_ipv6_and_a_spilled_capture() {
    if !tshark_ready() {
        return;
    }
    let (rec, sink, _obs, _env) = recorder();
    let mut conn = ConnInfo::for_test();
    conn.peer = SocketAddr::new(
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x57)),
        51844,
    );
    conn.local = SocketAddr::new(
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0, 0, 0x20)),
        443,
    );
    let session = rec.start_session(conn.clone());
    let (mut client, server) = tokio::io::duplex(1 << 20);
    let mut io = session.wrap_connection(server);
    let mut c2s = Vec::new();
    let mut s2c = Vec::new();
    for round in 1..6u32 {
        let request = pattern(3000 * round, 7);
        client.write_all(&request).await.unwrap();
        let mut got = vec![0u8; request.len()];
        io.read_exact(&mut got).await.unwrap();
        session.spill().await.unwrap();
        let response = pattern(1700 * round, 13);
        io.write_all(&response).await.unwrap();
        let mut got = vec![0u8; response.len()];
        client.read_exact(&mut got).await.unwrap();
        session.spill().await.unwrap();
        c2s.extend(request);
        s2c.extend(response);
    }
    assert!(session.spills().await >= 5);
    drop(io);
    let done = session.finish().await.unwrap();
    let capture = artifact_bytes(&sink, &done.manifest, "wire.pcapng").unwrap();
    let (got_c2s, got_s2c) = follow(&capture, 0, conn.peer);
    assert_eq!(got_c2s, c2s);
    assert_eq!(got_s2c, s2c);
    assert_no_expert_findings(&capture);
}

#[tokio::test]
async fn tshark_reads_datagrams_and_raw_packets() {
    if !tshark_ready() {
        return;
    }
    let (rec, sink, _obs, _env) = recorder();
    let conn = ConnInfo::for_test();
    let session = rec.start_session(conn.clone());
    let local: SocketAddr = "198.51.100.20:161".parse().unwrap();
    session.record_datagram(conn.peer, local, Direction::Inbound, b"get-request");
    session.record_datagram(conn.peer, local, Direction::Outbound, b"get-response");
    let iface = session.raw_interface(101, "rsh-netstack").unwrap();
    let mut packet = Vec::new();
    etherparse::PacketBuilder::ipv4([192, 0, 2, 1], [192, 0, 2, 2], 61)
        .udp(40000, 69)
        .write(&mut packet, b"raw udp payload")
        .unwrap();
    session.record_raw_packet(iface, &packet);
    let done = session.finish().await.unwrap();

    let wire = artifact_bytes(&sink, &done.manifest, "wire.pcapng").unwrap();
    let fields = [
        "-T",
        "fields",
        "-e",
        "ip.src",
        "-e",
        "udp.dstport",
        "-e",
        "data.data",
        "-d",
        "udp.port==161,data",
    ];
    let rows: Vec<String> = tshark(&wire, &fields).lines().map(str::to_owned).collect();
    assert_eq!(
        rows,
        [
            format!("203.0.113.57\t161\t{}", hex::encode("get-request")),
            format!("198.51.100.20\t51844\t{}", hex::encode("get-response")),
        ]
    );
    assert_no_expert_findings(&wire);

    let raw = artifact_bytes(&sink, &done.manifest, "raw.pcapng").unwrap();
    let rows = tshark(
        &raw,
        &[
            "-d",
            "udp.port==69,data",
            "-T",
            "fields",
            "-e",
            "ip.src",
            "-e",
            "ip.ttl",
            "-e",
            "udp.dstport",
            "-e",
            "data.data",
        ],
    );
    assert_eq!(
        rows.trim_end(),
        format!("192.0.2.1\t61\t69\t{}", hex::encode("raw udp payload"))
    );
    assert_no_expert_findings(&raw);
}

/// The decoded companion of the captured IMAP `COMPRESS=DEFLATE` session: tshark follows it to
/// the clear bytes and its IMAP dissector reads the commands.
#[tokio::test]
async fn tshark_reads_the_inflated_companion() {
    if !tshark_ready() {
        return;
    }
    let dir = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/captured-dovecot-2.4.1-compress"
    );
    let chunks: Vec<(bool, Vec<u8>)> = std::fs::read_to_string(format!("{dir}/chunks.jsonl"))
        .unwrap()
        .lines()
        .map(|l| {
            let v: serde_json::Value = serde_json::from_str(l).unwrap();
            (
                v["dir"] == "in",
                hex::decode(v["hex"].as_str().unwrap()).unwrap(),
            )
        })
        .collect();
    let (rec, sink, _obs, _env) = recorder();
    let session = rec.start_session(ConnInfo::for_test());
    let (mut client, server) = tokio::io::duplex(1 << 20);
    let mut io = session.wrap_connection(server);
    let handle = io.handle().unwrap();
    for (inbound, data) in &chunks {
        if *inbound {
            client.write_all(data).await.unwrap();
            let mut got = vec![0u8; data.len()];
            io.read_exact(&mut got).await.unwrap();
        } else {
            io.write_all(data).await.unwrap();
            let mut got = vec![0u8; data.len()];
            client.read_exact(&mut got).await.unwrap();
        }
        if data.ends_with(b"COMPRESS DEFLATE\r\n") {
            assert!(handle.inflate_from(Direction::Inbound, None, InflateFormat::RawDeflate));
        }
        if data.starts_with(b"2 OK Begin compression") {
            assert!(handle.inflate_from(Direction::Outbound, None, InflateFormat::RawDeflate));
        }
    }
    drop(io);
    let done = session.finish().await.unwrap();
    let capture = artifact_bytes(&sink, &done.manifest, "inflated.pcapng").unwrap();
    let (c2s, s2c) = follow(&capture, 0, ConnInfo::for_test().peer);
    assert_eq!(c2s, std::fs::read(format!("{dir}/rawlog.in")).unwrap());
    assert_eq!(s2c, std::fs::read(format!("{dir}/rawlog.out")).unwrap());
    let commands = tshark(
        &capture,
        &[
            "-d",
            "tcp.port==443,imap",
            "-Y",
            "imap.request",
            "-T",
            "fields",
            "-e",
            "imap.request.command",
        ],
    );
    // (tshark names a `UID FETCH` by the command it applies to.)
    for command in ["NAMESPACE", "LIST", "SELECT", "FETCH", "LOGOUT"] {
        assert!(commands.contains(command), "{command} in {commands:?}");
    }
    assert_no_expert_findings(&capture);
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
async fn tshark_decrypts_tls_with_the_embedded_key_log() {
    if !tshark_ready() {
        return;
    }
    let (rec, sink, _obs, _env) = recorder();
    let request = b"GET /owa/auth/logon.aspx HTTP/1.1\r\nHost: decoy.example.test\r\n\r\n";
    let response = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
    let run = tls_support::run_tls_session(&rec, request, response).await;
    let capture = artifact_bytes(&sink, &run.done.manifest, "wire.pcapng").unwrap();

    // With the embedded secrets, tshark recovers the application data on its own.
    let peer = ConnInfo::for_test().peer.to_string();
    let out = tshark(&capture, &["-q", "-z", "follow,tls,raw,0"]);
    let (c2s, s2c) = parse_follow_raw(&out, &peer);
    assert_eq!(c2s, request);
    assert_eq!(s2c, response);
    // Control: without the Decryption Secrets Block, nothing is decrypted.
    let out = tshark(
        &without_secrets(&capture),
        &["-q", "-z", "follow,tls,raw,0"],
    );
    let (c2s, s2c) = parse_follow_raw(&out, &peer);
    assert!(c2s.is_empty() && s2c.is_empty());

    // The clear-text capture of the same connection needs no secrets.
    let plain = artifact_bytes(&sink, &run.done.manifest, "plaintext.pcapng").unwrap();
    let (c2s, s2c) = follow(&plain, 0, ConnInfo::for_test().peer);
    assert_eq!(c2s, request);
    assert_eq!(s2c, response);
    assert_no_expert_findings(&plain);
}
