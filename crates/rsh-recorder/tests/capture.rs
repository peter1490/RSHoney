//! End-to-end: sessions recorded through `RecordingIo`, written as PCAPNG and read back with
//! independent parsers.

mod common;

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use common::*;
use rsh_base::{BoxFuture, BoxedIo, ConnInfo, TlsSummary, TlsUpgrader, UpgradeError};
use rsh_recorder::pcapng::{LINKTYPE_RAW, SECRETS_TYPE_TLS_KEY_LOG};
use rsh_recorder::*;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

fn conn_v6() -> ConnInfo {
    let mut c = ConnInfo::for_test();
    c.peer = "[2001:db8::57]:40000".parse().unwrap();
    c.local = "[2001:db8:1::20]:25".parse().unwrap();
    c
}

#[tokio::test]
async fn tcp_session_is_followable_in_synthesised_capture() {
    let (rec, sink, obs, env) = recorder();
    let conn = ConnInfo::for_test();
    let session = rec.start_session(conn.clone());
    let (client, server) = tokio::io::duplex(1 << 16);
    let mut server = session.wrap_connection(server);
    let request = b"GET /remote/login HTTP/1.1\r\nHost: x\r\n\r\n".to_vec();
    let response: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();

    let req2 = request.clone();
    let resp2 = response.clone();
    let client_task = tokio::spawn(async move {
        let mut client = client;
        client.write_all(&req2[..10]).await.unwrap();
        client.write_all(&req2[10..]).await.unwrap();
        let mut got = vec![0u8; resp2.len()];
        client.read_exact(&mut got).await.unwrap();
        assert_eq!(got, resp2);
        let mut rest = Vec::new();
        client.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty());
        client.shutdown().await.unwrap();
    });
    let mut got = vec![0u8; request.len()];
    server.read_exact(&mut got).await.unwrap();
    env.advance(Duration::from_millis(12));
    server.write_all(&response).await.unwrap();
    server.shutdown().await.unwrap();
    let mut tail = Vec::new();
    server.read_to_end(&mut tail).await.unwrap();
    client_task.await.unwrap();
    let handle = server.handle().unwrap();
    drop(server);
    assert_eq!(handle.snapshot().end(), StreamEnd::Clean);

    let done = session.finish().await.unwrap();
    let m = &done.manifest;
    assert_eq!(m.streams.len(), 1);
    assert_eq!(m.streams[0].end, StreamEnd::Clean);
    assert_eq!(m.streams[0].bytes_recorded.inbound, request.len() as u64);
    assert_eq!(m.streams[0].bytes_recorded.outbound, response.len() as u64);
    assert!(!m.truncated());

    let bytes = artifact_bytes(&sink, m, "wire.pcapng").unwrap();
    let cap = parse_pcapng(&bytes);
    assert_eq!(cap.blocks[0], "SHB");
    assert_eq!(cap.blocks[1], "IDB");
    assert_eq!(
        cap.interfaces,
        vec![(LINKTYPE_RAW, Some("rsh-synth-wire".into()), 9)]
    );
    assert!(
        cap.user_appl
            .as_deref()
            .unwrap()
            .starts_with("rsh-recorder ")
    );
    assert_eq!(
        Some(cap.packets.len() as u64),
        capture_packets(m, "wire.pcapng")
    );
    // First packet is the client's SYN at the session's wall-clock start, labelled synthesised.
    assert_eq!(cap.packets[0].ts_ns, 1_767_225_600_000_000_000);
    assert!(
        cap.packets[0]
            .comment
            .as_deref()
            .unwrap()
            .contains("synthesised")
    );
    let first = decode(&cap.packets[0].data);
    assert_eq!(first.src, conn.peer);
    assert_eq!(first.dst, conn.local);
    assert!(matches!(
        first.transport,
        Transport::Tcp {
            syn: true,
            mss: Some(1460),
            ..
        }
    ));
    // Direction flags: inbound = from the peer.
    for p in &cap.packets {
        let d = decode(&p.data);
        let want = if d.src == conn.peer { 1 } else { 2 };
        assert_eq!(p.flags, Some(want));
    }
    // The response is stamped 12 ms after the start.
    let resp_pkt = cap
        .packets
        .iter()
        .find(|p| decode(&p.data).src == conn.local && !decode(&p.data).payload.is_empty())
        .unwrap();
    assert_eq!(resp_pkt.ts_ns, 1_767_225_600_012_000_000);

    let convs = tcp_conversations(&cap);
    assert_eq!(convs.len(), 1);
    let c = convs.values().next().unwrap();
    assert_eq!(c.client, Some(conn.peer));
    assert_eq!(c.c2s, request);
    assert_eq!(c.s2c, response);
    assert!(c.holes.is_empty(), "{:?}", c.holes);
    assert!(c.fin_from_client && c.fin_from_server);
    assert!(!c.rst_from_client && !c.rst_from_server);
    assert!(c.max_segment <= 1460);

    // Seal, artifacts and events.
    let trusted = [rec.trusted_key()];
    let parsed = verify_manifest_json(&done.manifest_json, &trusted).unwrap();
    assert_eq!(&parsed, m);
    let checks = verify_artifacts(m, &sink).await.unwrap();
    assert!(checks.iter().all(|c| c.status == ArtifactStatus::Intact));
    assert_eq!(sink.get(&done.manifest_sha256).unwrap(), done.manifest_json);
    let events = obs.events();
    assert!(matches!(
        events.first(),
        Some(RecorderEvent::CaptureStarted { .. })
    ));
    assert!(matches!(
        events.last(),
        Some(RecorderEvent::CaptureFinished { sequence: 0, .. })
    ));
    assert_eq!(rec.bytes_in_use(), 0);
}

/// Stand-in for TLS: XORs every byte with 0x5A, so wire and clear text differ.
struct XorIo<S>(S);

impl<S: AsyncRead + Unpin> AsyncRead for XorIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let r = Pin::new(&mut self.0).poll_read(cx, buf);
        for b in &mut buf.filled_mut()[before..] {
            *b ^= 0x5A;
        }
        r
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for XorIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let x: Vec<u8> = buf.iter().map(|b| b ^ 0x5A).collect();
        Pin::new(&mut self.0).poll_write(cx, &x)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

struct XorUpgrader;

impl TlsUpgrader for XorUpgrader {
    fn upgrade<'a>(
        &'a self,
        io: BoxedIo,
        _conn: &'a ConnInfo,
    ) -> BoxFuture<'a, Result<(BoxedIo, TlsSummary), UpgradeError>> {
        Box::pin(async move {
            let summary = TlsSummary {
                version: "TLSv1.3".into(),
                cipher_suite: "TLS_AES_128_GCM_SHA256".into(),
                sni: Some("mail.example.test".into()),
                alpn: None,
            };
            Ok((Box::new(XorIo(io)) as BoxedIo, summary))
        })
    }
}

#[tokio::test]
async fn starttls_records_wire_and_plaintext_layers_with_key_log() {
    let (rec, sink, _obs, _env) = recorder();
    let mut conn = ConnInfo::for_test();
    conn.local = "198.51.100.20:25".parse().unwrap();
    let session = rec.start_session(conn.clone());
    let (client, server) = tokio::io::duplex(4096);
    let wire = session.wrap_connection(server);
    let wire_handle = wire.handle().unwrap();
    let upgrader = session.tls_upgrader(Arc::new(XorUpgrader), Some(wire_handle.clone()));

    let client_task = tokio::spawn(async move {
        let mut client = client;
        client.write_all(b"STARTTLS\r\n").await.unwrap();
        let mut ok = [0u8; 5];
        client.read_exact(&mut ok).await.unwrap();
        assert_eq!(&ok, b"220\r\n");
        let mut tls = XorIo(client);
        tls.write_all(b"AUTH PLAIN AGFkbWluAGFkbWlu\r\n")
            .await
            .unwrap();
        let mut reply = [0u8; 9];
        tls.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"535 nope\n");
        tls.shutdown().await.unwrap();
    });

    let mut wire = wire;
    let mut cmd = [0u8; 10];
    wire.read_exact(&mut cmd).await.unwrap();
    wire.write_all(b"220\r\n").await.unwrap();
    let boxed: BoxedIo = Box::new(wire);
    let (mut tls, summary) = upgrader.upgrade(boxed, &conn).await.unwrap();
    assert_eq!(summary.version, "TLSv1.3");
    let line = "CLIENT_HANDSHAKE_TRAFFIC_SECRET 0011223344556677 8899aabbccddeeff";
    assert!(session.add_tls_key_log_line(&format!("{line}\n")));
    assert!(!session.add_tls_key_log_line("garbage line"));
    let mut auth = [0u8; 29];
    tls.read_exact(&mut auth).await.unwrap();
    assert_eq!(&auth, b"AUTH PLAIN AGFkbWluAGFkbWlu\r\n");
    tls.write_all(b"535 nope\n").await.unwrap();
    let mut rest = Vec::new();
    tls.read_to_end(&mut rest).await.unwrap();
    tls.shutdown().await.unwrap();
    client_task.await.unwrap();
    drop(tls);

    let done = session.finish().await.unwrap();
    let m = &done.manifest;
    assert_eq!(m.streams.len(), 2);
    let (w, p) = (&m.streams[0], &m.streams[1]);
    assert_eq!(w.layer, Layer::Wire);
    assert_eq!(w.tls.as_ref().map(|t| t.version.as_str()), Some("TLSv1.3"));
    assert_eq!(p.layer, Layer::Plaintext);
    assert_eq!(p.parent, Some(w.id));
    assert_eq!(p.label.as_deref(), Some("tls-plaintext"));
    assert_eq!(m.key_log_lines_rejected, 1);

    // Key log exposed separately…
    let keylog = artifact_bytes(&sink, m, "keylog.txt").unwrap();
    assert_eq!(keylog, format!("{line}\n").into_bytes());
    // …and embedded in the wire capture, before any packet.
    let wire_cap = parse_pcapng(&artifact_bytes(&sink, m, "wire.pcapng").unwrap());
    assert_eq!(&wire_cap.blocks[..3], &["SHB", "DSB", "IDB"]);
    assert_eq!(
        wire_cap.secrets,
        vec![(SECRETS_TYPE_TLS_KEY_LOG, keylog.clone())]
    );
    let wc = tcp_conversations(&wire_cap);
    let wc = wc.values().next().unwrap();
    let mut expect_c2s = b"STARTTLS\r\n".to_vec();
    expect_c2s.extend(b"AUTH PLAIN AGFkbWluAGFkbWlu\r\n".iter().map(|b| b ^ 0x5A));
    assert_eq!(wc.c2s, expect_c2s);
    let mut expect_s2c = b"220\r\n".to_vec();
    expect_s2c.extend(b"535 nope\n".iter().map(|b| b ^ 0x5A));
    assert_eq!(wc.s2c, expect_s2c);
    // Clear-text layer in its own file, same addresses.
    let plain_cap = parse_pcapng(&artifact_bytes(&sink, m, "plaintext.pcapng").unwrap());
    assert!(plain_cap.secrets.is_empty());
    let pc = tcp_conversations(&plain_cap);
    let (key, pc) = pc.iter().next().unwrap();
    assert_eq!(*key, (conn.peer, conn.local));
    assert_eq!(pc.c2s, b"AUTH PLAIN AGFkbWluAGFkbWlu\r\n");
    assert_eq!(pc.s2c, b"535 nope\n");
    assert!(pc.holes.is_empty());
}

#[tokio::test]
async fn udp_datagrams_and_ipv6_tcp_share_the_wire_capture() {
    let (rec, sink, _obs, env) = recorder();
    let conn = conn_v6();
    let session = rec.start_session(conn.clone());
    let mut spec = StreamSpec::wire(conn.clone()).with_label("smtp");
    spec.initiator = Initiator::Decoy;
    let (a, b) = tokio::io::duplex(1024);
    let mut io = session.wrap(b, spec);
    io.write_all(b"EHLO twin\r\n").await.unwrap();
    drop(a);
    let mut sink_buf = Vec::new();
    let _ = io.read_to_end(&mut sink_buf).await;
    drop(io);

    let peer: SocketAddr = "[2001:db8::99]:500".parse().unwrap();
    let local: SocketAddr = "[2001:db8:1::20]:500".parse().unwrap();
    env.advance(Duration::from_millis(1));
    session.record_datagram(peer, local, Direction::Inbound, b"ike-sa-init");
    env.advance(Duration::from_millis(1));
    session.record_datagram(peer, local, Direction::Outbound, &[0u8; 3000]);
    session.record_datagram(peer, local, Direction::Inbound, b"");

    let done = session.finish().await.unwrap();
    let m = &done.manifest;
    assert_eq!(m.datagram_flows.len(), 1);
    assert_eq!(m.datagram_flows[0].inbound_datagrams, 2);
    assert_eq!(m.datagram_flows[0].outbound_datagrams, 1);
    let cap = parse_pcapng(&artifact_bytes(&sink, m, "wire.pcapng").unwrap());
    let udp: Vec<Decoded> = cap
        .packets
        .iter()
        .map(|p| decode(&p.data))
        .filter(|d| d.transport == Transport::Udp)
        .collect();
    assert_eq!(udp.len(), 3);
    assert_eq!((udp[0].src, udp[0].dst), (peer, local));
    assert_eq!(udp[0].payload, b"ike-sa-init");
    assert_eq!((udp[1].src, udp[1].dst), (local, peer));
    assert_eq!(udp[1].payload.len(), 3000);
    assert!(udp[2].payload.is_empty());
    // The TCP stream was opened by the decoy: its SYN comes from the local address.
    let convs = tcp_conversations(&cap);
    let (key, c) = convs.iter().next().unwrap();
    assert_eq!(*key, (conn.local, conn.peer));
    assert_eq!(c.c2s, b"EHLO twin\r\n");
    assert!(c.max_segment <= 1440);
}

#[tokio::test]
async fn raw_packets_are_written_as_supplied() {
    let mut cfg = RecorderConfig::default();
    cfg.limits.max_raw_packet_bytes = 100;
    let (rec, sink, obs, env) = recorder_with(cfg);
    let session = rec.start_session(ConnInfo::for_test());
    session.add_tls_key_log_line("CLIENT_RANDOM 00 11");
    let iface = session.raw_interface(LINKTYPE_RAW, "netstack0").unwrap();
    let pkts: Vec<Vec<u8>> = vec![vec![0x45, 1, 2, 3], vec![0xFF; 7], vec![0x60; 150]];
    for p in &pkts {
        session.record_raw_packet(iface, p);
        env.advance(Duration::from_micros(3));
    }
    session.record_raw_packet(99, b"ignored: unknown interface");
    let done = session.finish().await.unwrap();
    let m = &done.manifest;
    let cap = parse_pcapng(&artifact_bytes(&sink, m, "raw.pcapng").unwrap());
    assert_eq!(&cap.blocks[..3], &["SHB", "DSB", "IDB"]);
    assert_eq!(cap.interfaces[0].0, LINKTYPE_RAW);
    assert_eq!(cap.interfaces[0].1.as_deref(), Some("netstack0"));
    assert_eq!(cap.packets.len(), 3);
    assert_eq!(cap.packets[0].data, pkts[0]);
    assert_eq!(cap.packets[1].data, pkts[1]);
    assert_eq!(cap.packets[2].data, pkts[2][..100]);
    assert_eq!(cap.packets[2].origlen, 150);
    assert_eq!(cap.packets[1].ts_ns - cap.packets[0].ts_ns, 3_000);
    assert_eq!(m.raw_interfaces[0].packets, 3);
    let raw = m.artifacts.iter().find(|a| a.name == "raw.pcapng").unwrap();
    assert!(raw.truncated);
    assert!(obs.events().iter().any(|e| matches!(
        e,
        RecorderEvent::LimitHit {
            limit: LimitKind::RawPacketCut,
            ..
        }
    )));
}

#[tokio::test]
async fn session_cap_truncates_recording_but_not_the_stream() {
    let mut cfg = RecorderConfig::default();
    cfg.limits.max_session_bytes = 3000;
    cfg.limits.chunk_overhead_bytes = 0;
    let (rec, sink, obs, _env) = recorder_with(cfg);
    let session = rec.start_session(ConnInfo::for_test());
    let (client, server) = tokio::io::duplex(1 << 16);
    let mut server = session.wrap_connection(server);
    let payload: Vec<u8> = (0..10_000u32).map(|i| (i * 7) as u8).collect();
    let p2 = payload.clone();
    let t = tokio::spawn(async move {
        let mut client = client;
        for c in p2.chunks(1000) {
            client.write_all(c).await.unwrap();
        }
        client.shutdown().await.unwrap();
        let mut back = Vec::new();
        client.read_to_end(&mut back).await.unwrap();
        back
    });
    let mut got = Vec::new();
    server.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, payload, "the stream itself is unaffected by the cap");
    server.write_all(b"bye").await.unwrap();
    server.shutdown().await.unwrap();
    assert_eq!(t.await.unwrap(), b"bye");
    drop(server);

    let done = session.finish().await.unwrap();
    let m = &done.manifest;
    let s = &m.streams[0];
    assert!(s.truncated);
    assert_eq!(s.bytes_seen.inbound, 10_000);
    assert_eq!(s.bytes_seen.outbound, 3);
    assert!(s.bytes_recorded.inbound <= 3000);
    assert_eq!(s.bytes_recorded.outbound, 0);
    assert!(m.truncated());
    assert_eq!(m.limits.hit[0].limit, LimitKind::SessionBytes);
    assert_eq!(m.limits.configured.max_session_bytes, 3000);
    assert!(obs.events().iter().any(|e| matches!(
        e,
        RecorderEvent::LimitHit {
            limit: LimitKind::SessionBytes,
            stream: Some(StreamId(0)),
            ..
        }
    )));
    let wire = m
        .artifacts
        .iter()
        .find(|a| a.name == "wire.pcapng")
        .unwrap();
    assert!(wire.truncated);

    let cap = parse_pcapng(&artifact_bytes(&sink, m, "wire.pcapng").unwrap());
    let c = tcp_conversations(&cap).into_values().next().unwrap();
    let rec_in = s.bytes_recorded.inbound as usize;
    assert_eq!(c.c2s, payload[..rec_in]);
    // The unrecorded bytes are a visible hole before each side's FIN.
    assert_eq!(c.holes.len(), 2, "{:?}", c.holes);
    let (from_client, exp, found) = c.holes[0];
    assert!(from_client);
    assert_eq!(found.wrapping_sub(exp) as usize, payload.len() - rec_in);
    let (from_client, exp, found) = c.holes[1];
    assert!(!from_client);
    assert_eq!(found.wrapping_sub(exp), 3);
    assert!(c.fin_from_client && c.fin_from_server);
    let comments: Vec<&str> = cap
        .packets
        .iter()
        .filter_map(|p| p.comment.as_deref())
        .collect();
    assert!(comments.iter().any(|c| c.contains("truncated")));
    assert!(comments.iter().any(|c| c.contains("not recorded")));
}

#[tokio::test]
async fn ending_variants_map_to_fin_or_rst() {
    let (rec, sink, _obs, _env) = recorder();
    let session = rec.start_session(ConnInfo::for_test());
    let mk = |port: u16| {
        let mut c = ConnInfo::for_test();
        c.peer.set_port(port);
        StreamSpec::wire(c)
    };
    // Peer reset (error from the inner stream).
    let mut a = session.wrap(ErrIo(std::io::ErrorKind::ConnectionReset), mk(1001));
    let mut buf = [0u8; 4];
    assert_eq!(
        a.read(&mut buf).await.unwrap_err().kind(),
        std::io::ErrorKind::ConnectionReset
    );
    // Timeout marked by the caller.
    let (_x, y) = tokio::io::duplex(64);
    let b = session.wrap(y, mk(1002));
    b.handle()
        .unwrap()
        .mark_end(TerminationKind::Timeout, Some("idle 300s".into()));
    // Local abort.
    let (_x2, y2) = tokio::io::duplex(64);
    let c = session.wrap(y2, mk(1003));
    c.handle()
        .unwrap()
        .mark_end(TerminationKind::LocalAbort, None);
    // Dropped without anything.
    let (_x3, y3) = tokio::io::duplex(64);
    let d = session.wrap(y3, mk(1004));
    // Still open at finish.
    let (_x4, y4) = tokio::io::duplex(64);
    let e = session.wrap(y4, mk(1005));
    drop((a, b, c, d));

    let done = session.finish().await.unwrap();
    let ends: Vec<StreamEnd> = done.manifest.streams.iter().map(|s| s.end).collect();
    assert_eq!(
        ends,
        vec![
            StreamEnd::PeerReset,
            StreamEnd::Timeout,
            StreamEnd::LocalAbort,
            StreamEnd::Dropped,
            StreamEnd::OpenAtFinish
        ]
    );
    assert_eq!(
        done.manifest.streams[1].end_detail.as_deref(),
        Some("idle 300s")
    );
    drop(e);
    let cap = parse_pcapng(&artifact_bytes(&sink, &done.manifest, "wire.pcapng").unwrap());
    let convs = tcp_conversations(&cap);
    let by_port = |p: u16| {
        convs
            .iter()
            .find(|(k, _)| k.0.port() == p)
            .map(|(_, v)| v)
            .unwrap()
    };
    assert!(by_port(1001).rst_from_client);
    assert!(by_port(1002).fin_from_server && !by_port(1002).rst_from_server);
    assert!(by_port(1003).rst_from_server);
    assert!(by_port(1004).fin_from_server);
    let open = by_port(1005);
    assert!(!open.fin_from_server && !open.rst_from_server && !open.fin_from_client);
}

/// A stream whose reads and writes fail with one error kind.
struct ErrIo(std::io::ErrorKind);

impl AsyncRead for ErrIo {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Poll::Ready(Err(std::io::Error::new(self.0, "injected")))
    }
}

impl AsyncWrite for ErrIo {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Poll::Ready(Err(std::io::Error::new(self.0, "injected")))
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn bodies_are_hashed_deduplicated_and_bounded() {
    let mut cfg = RecorderConfig::default();
    cfg.limits.max_object_bytes = 1000;
    cfg.upload_chunk_bytes = 4096;
    let (rec, sink, obs, _env) = recorder_with(cfg);
    let session = rec.start_session(ConnInfo::for_test());
    let a = session
        .store_body(BodyMeta::new(BodyRole::Request), b"user=admin&pass=admin")
        .await
        .unwrap();
    assert_eq!(a.sha256, Sha256Digest::of(b"user=admin&pass=admin"));
    let mut meta = BodyMeta::new(BodyRole::Upload);
    meta.label = Some("shell.php".into());
    let b = session
        .store_body(meta, b"user=admin&pass=admin")
        .await
        .unwrap();
    assert_eq!(a.sha256, b.sha256);
    let big: Vec<u8> = vec![b'A'; 5000];
    let c = session
        .store_body_from(BodyMeta::new(BodyRole::Response), &big[..])
        .await
        .unwrap();
    assert!(c.truncated);
    assert_eq!(c.size, 1000);
    assert_eq!(c.sha256, Sha256Digest::of(&big[..1000]));
    let mut w = session
        .body_writer(BodyMeta::new(BodyRole::Fetched))
        .await
        .unwrap();
    w.write(b"part1-").await.unwrap();
    w.write(b"part2").await.unwrap();
    let d = w.finish().await.unwrap();
    assert_eq!(d.sha256, Sha256Digest::of(b"part1-part2"));
    let done = session.finish().await.unwrap();
    let names: Vec<&str> = done
        .manifest
        .artifacts
        .iter()
        .map(|a| a.name.as_str())
        .collect();
    assert_eq!(
        names,
        vec!["body-0001", "body-0002", "body-0003", "body-0004"]
    );
    assert_eq!(sink.len(), 4); // three distinct bodies + the manifest
    let dedups: Vec<bool> = obs
        .events()
        .iter()
        .filter_map(|e| match e {
            RecorderEvent::ArtifactStored { deduplicated, .. } => Some(*deduplicated),
            _ => None,
        })
        .collect();
    assert_eq!(dedups, vec![false, true, false, false]);
    if let ArtifactKind::Body { offered_bytes, .. } = &done.manifest.artifacts[2].kind {
        assert!(*offered_bytes > 1000);
    } else {
        panic!("not a body");
    }
    // After finish, more bodies are refused.
}

#[tokio::test]
async fn notes_are_passed_through_as_json_lines() {
    let (rec, sink, _obs, env) = recorder();
    let session = rec.start_session(ConnInfo::for_test());
    #[derive(serde::Serialize)]
    struct Served<'a> {
        source: &'a str,
        fidelity: &'a str,
    }
    session
        .note(
            "response_source",
            Some(StreamId(0)),
            &Served {
                source: "replica",
                fidelity: "exact",
            },
        )
        .unwrap();
    env.advance(Duration::from_secs(1));
    session.note("command", None, "uname -a").unwrap();
    let done = session.finish().await.unwrap();
    let a = done
        .manifest
        .artifacts
        .iter()
        .find(|a| a.name == "notes.jsonl")
        .unwrap();
    assert!(a.first_at < a.last_at);
    let text = String::from_utf8(sink.get(&a.sha256).unwrap().to_vec()).unwrap();
    let lines: Vec<serde_json::Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0]["kind"], "response_source");
    assert_eq!(lines[0]["data"]["source"], "replica");
    assert_eq!(lines[0]["stream"], 0);
    assert_eq!(lines[1]["data"], "uname -a");
    assert_eq!(lines[1]["at"], "2026-01-01T00:00:01.000000000Z");
}

#[tokio::test]
async fn dir_sink_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let sink = DirSink::open(dir.path(), true).await.unwrap();
    let env = Arc::new(rsh_base::TestEnv::default());
    let rec = Recorder::new(
        RecorderConfig::default(),
        Arc::new(sink.clone()),
        Arc::new(NullObserver),
        env,
        ManifestSigner::from_seed([3u8; 32], "k"),
    );
    let session = rec.start_session(ConnInfo::for_test());
    let (mut a, b) = tokio::io::duplex(64);
    let mut io = session.wrap_connection(b);
    a.write_all(b"hello").await.unwrap();
    let mut buf = [0u8; 5];
    io.read_exact(&mut buf).await.unwrap();
    drop(io);
    let done = session.finish().await.unwrap();
    for art in &done.manifest.artifacts {
        assert!(sink.object_path(&art.sha256).exists(), "{}", art.name);
    }
    let on_disk = std::fs::read(sink.object_path(&done.manifest_sha256)).unwrap();
    let m = verify_manifest_json(&on_disk, &[rec.trusted_key()]).unwrap();
    let checks = verify_artifacts(&m, &sink).await.unwrap();
    assert!(checks.iter().all(|c| c.status == ArtifactStatus::Intact));
    assert_eq!(
        std::fs::read_dir(dir.path().join("tmp")).unwrap().count(),
        0
    );
}

#[tokio::test]
async fn note_key_log_and_body_limits_are_recorded() {
    let mut cfg = RecorderConfig::default();
    cfg.limits.max_notes_bytes = 200;
    cfg.limits.max_key_log_bytes = 30;
    cfg.limits.max_bodies_per_session = 1;
    let (rec, _sink, _obs, _env) = recorder_with(cfg);
    let session = rec.start_session(ConnInfo::for_test());
    assert!(session.note("k", None, "short").is_ok());
    assert!(matches!(
        session.note("k", None, &"x".repeat(300)),
        Err(RecorderError::Limit(LimitKind::Notes))
    ));
    assert!(session.add_tls_key_log_line("CLIENT_RANDOM 00 11"));
    assert!(!session.add_tls_key_log_line("CLIENT_RANDOM 0011223344 5566778899"));
    assert!(
        session
            .store_body(BodyMeta::new(BodyRole::Request), b"a")
            .await
            .is_ok()
    );
    assert!(matches!(
        session
            .store_body(BodyMeta::new(BodyRole::Request), b"b")
            .await,
        Err(RecorderError::Limit(LimitKind::Bodies))
    ));
    let done = session.finish().await.unwrap();
    let hit: Vec<LimitKind> = done.manifest.limits.hit.iter().map(|h| h.limit).collect();
    assert_eq!(
        hit,
        vec![LimitKind::Notes, LimitKind::KeyLog, LimitKind::Bodies]
    );
    let notes = done
        .manifest
        .artifacts
        .iter()
        .find(|a| a.name == "notes.jsonl")
        .unwrap();
    assert!(notes.truncated);
    let keylog = done
        .manifest
        .artifacts
        .iter()
        .find(|a| a.name == "keylog.txt")
        .unwrap();
    assert!(keylog.truncated);
    assert!(done.manifest.truncated());
}
