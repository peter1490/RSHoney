//! DNS sinkhole over UDP and TCP, NTP responder, UDP catch-all — through real sockets.

mod common;

use std::time::Duration;

use common::*;
use rsh_fakenet::dns::wire::{Builder, Name, Question, class, parse_message, rtype};
use rsh_fakenet::{Answer, FakeNetEvent, NamePattern, Protocol, StaticResolver};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

fn query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut b = Builder::new(id, 0x0100);
    b.question(&Question {
        name: Name::parse(name).unwrap(),
        qtype,
        qclass: class::IN,
    });
    b.finish()
}

async fn udp_exchange(server: std::net::SocketAddr, msg: &[u8]) -> Vec<u8> {
    let sock = UdpSocket::bind((LOCALHOST, 0)).await.unwrap();
    sock.send_to(msg, server).await.unwrap();
    let mut buf = vec![0u8; 4096];
    let (n, _) = tokio::time::timeout(Duration::from_secs(3), sock.recv_from(&mut buf))
        .await
        .expect("dns reply")
        .unwrap();
    buf.truncate(n);
    buf
}

#[tokio::test]
async fn dns_udp_and_tcp_answers_and_records() {
    let mut cfg = base_config();
    cfg.dns.nxdomain = vec![NamePattern::parse("*.nx.example")];
    let h = start(cfg, StaticResolver::new(), std::sync::Arc::default()).await;
    let udp = h.handle.bound().dns_udp[0];

    let a =
        parse_message(&udp_exchange(udp, &query(1, "c2.evil.example", rtype::A)).await).unwrap();
    assert_eq!(a.header.id, 1);
    assert_eq!(a.header.ancount, 1);
    let aaaa =
        parse_message(&udp_exchange(udp, &query(2, "c2.evil.example", rtype::AAAA)).await).unwrap();
    assert_eq!(aaaa.header.ancount, 1);
    let nx = parse_message(&udp_exchange(udp, &query(3, "x.nx.example", rtype::A)).await).unwrap();
    assert_eq!(nx.header.flags & 0x0f, 3);
    let mx = parse_message(&udp_exchange(udp, &query(4, "corp.example", rtype::MX)).await).unwrap();
    assert_eq!(mx.header.ancount, 1);

    // DNS over TCP: two queries on one connection.
    let mut tcp = TcpStream::connect(h.handle.bound().dns_tcp[0])
        .await
        .unwrap();
    for (id, name) in [(10u16, "tcp-one.example"), (11, "tcp-two.example")] {
        let q = query(id, name, rtype::A);
        let mut framed = (q.len() as u16).to_be_bytes().to_vec();
        framed.extend_from_slice(&q);
        tcp.write_all(&framed).await.unwrap();
        let mut len = [0u8; 2];
        tcp.read_exact(&mut len).await.unwrap();
        let mut resp = vec![0u8; u16::from_be_bytes(len) as usize];
        tcp.read_exact(&mut resp).await.unwrap();
        let m = parse_message(&resp).unwrap();
        assert_eq!(m.header.id, id);
        assert_eq!(m.header.ancount, 1);
    }
    drop(tcp);

    let events = wait_for(&h.observer, |ev| {
        ev.iter()
            .filter(|e| e.as_verdict().is_some_and(|v| v.protocol == Protocol::Dns))
            .count()
            >= 6
    })
    .await;
    let dns: Vec<_> = events
        .iter()
        .filter_map(FakeNetEvent::as_verdict)
        .filter(|v| v.protocol == Protocol::Dns)
        .collect();
    let c2 = dns
        .iter()
        .find(|v| v.summary == "A c2.evil.example")
        .unwrap();
    assert_eq!(c2.answer, Answer::Sinkholed);
    assert_eq!(c2.dns.as_ref().unwrap().answers, vec!["A 10.66.0.1"]);
    assert_eq!(c2.ctx.destination_name.as_deref(), Some("c2.evil.example"));
    assert!(dns.iter().any(|v| v.answer == Answer::NxDomain));
    assert!(
        dns.iter().any(
            |v| v.summary == "A tcp-two.example" && v.ctx.transport == rsh_base::Transport::Tcp
        )
    );
    h.handle.shutdown().await;
}

#[tokio::test]
async fn ntp_answers_and_udp_catch_all_records() {
    let h = start(
        base_config(),
        StaticResolver::new(),
        std::sync::Arc::default(),
    )
    .await;
    let sock = UdpSocket::bind((LOCALHOST, 0)).await.unwrap();
    let mut req = vec![0u8; 48];
    req[0] = (4 << 3) | 3;
    req[40..48].copy_from_slice(&[9, 9, 9, 9, 9, 9, 9, 9]);
    sock.send_to(&req, h.handle.bound().ntp[0]).await.unwrap();
    let mut buf = [0u8; 128];
    let (n, _) = tokio::time::timeout(Duration::from_secs(3), sock.recv_from(&mut buf))
        .await
        .expect("ntp reply")
        .unwrap();
    assert_eq!(n, 48);
    assert_eq!(buf[0] & 0x07, 4);
    assert_eq!(&buf[24..32], &[9u8; 8]);
    let secs = u32::from_be_bytes([buf[40], buf[41], buf[42], buf[43]]) as u64;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 2_208_988_800;
    assert!(secs.abs_diff(now & 0xffff_ffff) < 5, "server time is sane");

    // A monlist-style probe is never answered.
    sock.send_to(
        &[0x17, 0x00, 0x03, 0x2a, 0, 0, 0, 0],
        h.handle.bound().ntp[0],
    )
    .await
    .unwrap();

    sock.send_to(b"beacon-1234", h.handle.bound().udp[0])
        .await
        .unwrap();
    let events = wait_for(&h.observer, |ev| {
        ev.iter()
            .any(|e| e.as_verdict().is_some_and(|v| v.protocol == Protocol::Udp))
            && ev.iter().any(|e| matches!(e, FakeNetEvent::Anomaly { .. }))
    })
    .await;
    let udp = events
        .iter()
        .filter_map(FakeNetEvent::as_verdict)
        .find(|v| v.protocol == Protocol::Udp)
        .unwrap();
    assert_eq!(udp.payload.as_ref().unwrap().preview, "beacon-1234");
    assert_eq!(udp.bytes_in, 11);
    assert!(events.iter().any(|e| matches!(
        e,
        FakeNetEvent::Anomaly {
            kind: rsh_fakenet::AnomalyKind::ReflectionProbe,
            ..
        }
    )));
    let report = h.handle.shutdown().await;
    assert!(!report.forced);
}

#[tokio::test]
async fn start_refuses_dns_without_sink() {
    let mut cfg = base_config();
    cfg.dns.sink = rsh_fakenet::SinkAddressing::Fixed {
        v4: vec![],
        v6: vec![],
    };
    let res = rsh_fakenet::FakeNet::start(
        cfg,
        rsh_fakenet::FakeNetDeps::default(),
        std::sync::Arc::new(rsh_base::SystemEnv::new()),
    )
    .await;
    assert!(matches!(res, Err(rsh_fakenet::StartError::Config(_))));
}

fn udp_verdicts(events: &[FakeNetEvent]) -> Vec<rsh_fakenet::Verdict> {
    events
        .iter()
        .filter_map(FakeNetEvent::as_verdict)
        .filter(|v| v.protocol == Protocol::Udp)
        .cloned()
        .collect()
}

#[tokio::test]
async fn udp_flood_is_budgeted_and_suppression_is_reported() {
    let mut cfg = base_config();
    cfg.limits.max_udp_events_per_sec = 3;
    let h = start(cfg, StaticResolver::new(), std::sync::Arc::default()).await;
    let target = h.handle.bound().udp[0];
    let sock = UdpSocket::bind((LOCALHOST, 0)).await.unwrap();
    for i in 0..40u32 {
        sock.send_to(format!("flood-{i}").as_bytes(), target)
            .await
            .unwrap();
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let flood = udp_verdicts(&h.observer.events());
    // At most two one-second windows can have been open during the burst.
    assert!(
        !flood.is_empty() && flood.len() <= 6,
        "{} verdicts",
        flood.len()
    );
    // The next admitted event reports how many were dropped.
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    sock.send_to(b"after-the-flood", target).await.unwrap();
    let events = wait_for(&h.observer, |ev| {
        udp_verdicts(ev).iter().any(|v| {
            v.payload
                .as_ref()
                .is_some_and(|p| p.preview == "after-the-flood")
        })
    })
    .await;
    let last = udp_verdicts(&events)
        .into_iter()
        .find(|v| {
            v.payload
                .as_ref()
                .is_some_and(|p| p.preview == "after-the-flood")
        })
        .unwrap();
    assert!(
        last.notes.iter().any(|n| n.contains("suppressed")),
        "{:?}",
        last.notes
    );
    h.handle.shutdown().await;
}

#[tokio::test]
async fn dropping_the_handle_stops_the_listeners() {
    let h = start(
        base_config(),
        StaticResolver::new(),
        std::sync::Arc::default(),
    )
    .await;
    let dns_tcp = h.handle.bound().dns_tcp[0];
    let tcp = h.handle.bound().tcp[0];
    assert!(TcpStream::connect(dns_tcp).await.is_ok());
    drop(h.handle);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    for addr in [dns_tcp, tcp] {
        loop {
            if TcpStream::connect(addr).await.is_err() {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "{addr} still accepting after the handle was dropped"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}
