//! Resource bounds: half-open caps and eviction, per-source and global budgets, delayed-send
//! cap, amplification, timers and expiry under a deterministic clock.

mod support;

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use rsh_proto_ike::crypto::HashAlg;
use rsh_proto_ike::event::CloseReason;
use rsh_proto_ike::persona::{SpiInput, SpiMethod};
use rsh_proto_ike::responder::Rate;
use rsh_proto_ike::{Action, DropReason, IkeEvent, Limits};
use support::*;

fn spoofed(i: u32) -> String {
    let ip = Ipv4Addr::from(0x0a00_0000u32 + i);
    SocketAddr::new(IpAddr::V4(ip), 500).to_string()
}

fn with_spi(bytes: &[u8], i: u32) -> Vec<u8> {
    let mut b = bytes.to_vec();
    b[..4].copy_from_slice(&i.to_be_bytes());
    b
}

fn tight_limits() -> Limits {
    Limits {
        max_half_open: 32,
        max_half_open_per_source: 4,
        max_tracked_sources: 64,
        source_rate: Rate {
            burst: 8,
            per_second: 4,
        },
        expensive_rate: Rate {
            burst: 48,
            per_second: 16,
        },
        max_pending_sends: 16,
        ..Limits::default()
    }
}

#[test]
fn spoofed_flood_keeps_state_and_work_bounded() {
    let mut cfg = config();
    cfg.limits = tight_limits();
    let mut h = Harness::with(persona("gateway-a"), cfg, 1, Arc::new(TestAuth::default()));
    let mut c = V2Client::new(1, v2_sa(vec![v2_cbc_proposal(19)]), 19);
    let probe = c.sa_init();
    let mut answered = 0usize;
    for i in 0..2_000u32 {
        let actions = h.send(&spoofed(i), LOCAL, &with_spi(&probe, i));
        answered += sends(&actions).len();
        let s = h.r.state_sizes();
        assert!(s.half_open <= 32, "{s:?}");
        assert!(s.tracked_sources <= 64, "{s:?}");
        assert!(s.pending_sends <= 16, "{s:?}");
        assert!(s.timers <= 2 * (2 * 32 + 16 + 64) + 2, "{s:?}");
        if i % 100 == 0 {
            h.advance(Duration::from_millis(10));
        }
    }
    // Every datagram got at most one answer; Diffie-Hellman work stayed within the budget
    // (48 burst plus 16/s over the 0.2 s that elapsed).
    assert!(answered <= 2_000);
    let c = h.r.counters();
    assert!(c.expensive_operations <= 48 + 16, "{c:?}");
    assert!(c.dropped(DropReason::ExpensiveBudget) > 1_000);
    assert!(c.exchanges_evicted > 0);
    h.events();
    // Time passes: everything expires and the table drains.
    let _ = h.advance(Duration::from_secs(60));
    assert_eq!(h.r.state_sizes().half_open, 0);
    assert!(
        h.r.state_sizes().timers <= 16,
        "{:?} next {:?} now {:?}",
        h.r.state_sizes(),
        h.r.next_timeout(),
        h.now()
    );
}

#[test]
fn overload_reaction_is_sent_without_state() {
    let mut cfg = config();
    cfg.limits.expensive_rate = Rate {
        burst: 2,
        per_second: 1,
    };
    let mut h = Harness::with(persona("gateway-a"), cfg, 2, Arc::new(TestAuth::default()));
    let mut c = V2Client::new(2, v2_sa(vec![v2_cbc_proposal(19)]), 19);
    let probe = c.sa_init();
    let mut cookies = 0;
    for i in 0..5u32 {
        let r = one_send(&h.send(&spoofed(i), LOCAL, &with_spi(&probe, i)));
        let m = parse(&r);
        if m.payloads[0].payload_type == rsh_proto_ike::codec::pt::V2_N {
            assert_eq!(first_notify(&m).notify_type, 16390);
            cookies += 1;
        }
    }
    assert_eq!(
        cookies, 3,
        "persona A answers overload with a cookie demand"
    );
    assert_eq!(h.r.state_sizes().half_open, 2);
    assert_eq!(h.r.counters().dropped(DropReason::ExpensiveBudget), 3);
}

#[test]
fn per_source_cap_and_rate_limit() {
    let mut cfg = config();
    cfg.limits.max_half_open_per_source = 3;
    cfg.limits.source_rate = Rate {
        burst: 10,
        per_second: 1,
    };
    let mut h = Harness::with(persona("gateway-a"), cfg, 3, Arc::new(TestAuth::default()));
    let c = V1Client::new(3, &[V1_AES128_SHA1_PSK_G2]);
    let probe = c.mm1();
    for i in 0..20u32 {
        h.send(PEER, LOCAL, &with_spi(&probe, i));
    }
    assert_eq!(h.r.state_sizes().half_open, 3);
    let counters = h.r.counters();
    assert_eq!(counters.dropped(DropReason::SourceHalfOpenCap), 7);
    assert_eq!(counters.dropped(DropReason::SourceRate), 10);
    // The bucket refills with time.
    h.env.advance(Duration::from_secs(2));
    h.send(PEER, LOCAL, &with_spi(&probe, 99));
    assert_eq!(h.r.counters().dropped(DropReason::SourceRate), 10);
}

#[test]
fn full_table_evicts_the_oldest() {
    let mut cfg = config();
    cfg.limits.max_half_open = 4;
    let mut h = Harness::with(persona("gateway-a"), cfg, 4, Arc::new(TestAuth::default()));
    let c = V1Client::new(4, &[V1_AES128_SHA1_PSK_G2]);
    let probe = c.mm1();
    for i in 0..6u32 {
        h.send(&spoofed(i), LOCAL, &with_spi(&probe, i));
        h.env.advance(Duration::from_millis(1));
    }
    assert_eq!(h.r.state_sizes().half_open, 4);
    assert_eq!(h.r.counters().exchanges_evicted, 2);
    let evicted: Vec<SocketAddr> = h
        .events()
        .into_iter()
        .filter_map(|e| match e {
            IkeEvent::SaClosed(s) if s.reason == CloseReason::Evicted => Some(s.conn.peer),
            _ => None,
        })
        .collect();
    assert_eq!(evicted, vec![addr(&spoofed(0)), addr(&spoofed(1))]);
}

#[test]
fn delayed_sends_are_capped() {
    let mut p = persona("gateway-b");
    if let Some(v2) = p.ikev2.as_mut() {
        v2.cookies.demand = rsh_proto_ike::persona::CookieDemand::Never;
    }
    let mut cfg = config();
    cfg.limits.max_pending_sends = 2;
    let mut h = Harness::with(p, cfg, 5, Arc::new(TestAuth::default()));
    let mut c = V2Client::new(5, v2_sa(vec![v2_cbc_proposal(19)]), 19);
    let probe = c.sa_init();
    for i in 0..5u32 {
        assert!(h.send(&spoofed(i), LOCAL, &with_spi(&probe, i)).is_empty());
    }
    assert_eq!(h.r.state_sizes().pending_sends, 2);
    assert_eq!(h.r.counters().dropped(DropReason::PendingSendsFull), 3);
    assert_eq!(
        h.r.next_timeout(),
        Some(h.now() + Duration::from_millis(40))
    );
    let out = sends(&h.advance(Duration::from_millis(40)));
    assert_eq!(out.len(), 2);
    assert_eq!(h.r.state_sizes().pending_sends, 0);
}

#[test]
fn ikev2_retransmission_and_half_open_expiry() {
    // A: exponential 2 s, 4 s, capped at 6 s; three retransmissions; expiry at 30 s.
    let mut h = Harness::new("gateway-a", 6);
    let mut c = V2Client::new(6, v2_sa(vec![v2_cbc_proposal(19)]), 19);
    // A large request so that the amplification budget allows every retransmission.
    c.vids = vec![vec![0x42; 300]];
    let first = one_send(&h.send(PEER, LOCAL, &c.sa_init()));
    let mut times = Vec::new();
    for step in 1..=80u64 {
        for d in sends(&h.advance(Duration::from_millis(500))) {
            assert_eq!(d.bytes, first);
            times.push(step * 500);
        }
    }
    assert_eq!(times, vec![2_000, 6_000, 12_000]);
    assert_eq!(h.r.state_sizes().half_open, 0);
    assert!(h.events().iter().any(|e| matches!(
        e,
        IkeEvent::SaClosed(s) if s.reason == CloseReason::Expired
    )));

    // A request refreshes the lifetime: the next message arrives before expiry.
    let mut h = Harness::new("gateway-a", 6);
    let mut c = V2Client::new(7, v2_sa(vec![v2_cbc_proposal(19)]), 19);
    let r = one_send(&h.send(PEER, LOCAL, &c.sa_init()));
    let mut s = c.session(&r);
    h.advance(Duration::from_secs(29));
    let inner = s.auth_payloads(&V2Session::idi(3, b"x@example.test"), b"k");
    let actions = h.send(PEER, LOCAL, &s.sealed(35, inner));
    assert_eq!(authorizations(&actions).len(), 1);
    h.advance(Duration::from_secs(29));
    assert_eq!(h.r.state_sizes().half_open, 1, "refreshed by the request");
    h.advance(Duration::from_secs(2));
    assert_eq!(h.r.state_sizes().half_open, 0);
}

/// A driver that polls late does not send what was due during an exchange that is over.
#[test]
fn nothing_is_retransmitted_after_the_lifetime() {
    let mut h = Harness::new("gateway-a", 6);
    let mut c = V2Client::new(6, v2_sa(vec![v2_cbc_proposal(19)]), 19);
    c.vids = vec![vec![0x42; 300]];
    one_send(&h.send(PEER, LOCAL, &c.sa_init()));
    assert!(sends(&h.advance(Duration::from_secs(31))).is_empty());
    assert_eq!(h.r.state_sizes().half_open, 0);
}

/// Bytes sent in answer to each request never exceed the persona's factor, including
/// retransmissions, for a battery of small probes.
#[test]
fn amplification_factor_is_never_exceeded() {
    for name in ["gateway-a", "gateway-b"] {
        let mut h = Harness::new(name, 8);
        let factor = h.r.persona().max_amplification;
        let mut requests: BTreeMap<SocketAddr, usize> = BTreeMap::new();
        let mut sent: BTreeMap<SocketAddr, usize> = BTreeMap::new();
        let record = |actions: Vec<Action>, sent: &mut BTreeMap<SocketAddr, usize>| {
            for d in sends(&actions) {
                *sent.entry(d.peer).or_default() += d.bytes.len();
            }
        };
        let v1 = V1Client::new(8, &[V1_AES128_SHA1_PSK_G2]);
        let mut v1a = V1Client::new(9, &[V1_AES128_SHA1_PSK_G2]);
        let mut v2 = V2Client::new(10, v2_sa(vec![v2_cbc_proposal(19)]), 19);
        let mut probes: Vec<Vec<u8>> = vec![v1.mm1(), v1a.am1(), v2.sa_init()];
        // A minimal IKEv2 probe (short nonce) and a junk header.
        let mut small = parse(&v2.sa_init());
        for p in &mut small.payloads {
            if let rsh_proto_ike::codec::Body::Nonce { data } = &mut p.body {
                data.truncate(16);
            }
        }
        small.finalize().unwrap();
        probes.push(small.encode().unwrap());
        let mut junk = v2.sa_init()[..28].to_vec();
        junk[17] = 0x30;
        junk[24..28].copy_from_slice(&28u32.to_be_bytes());
        probes.push(junk);
        for (i, probe) in probes.iter().enumerate() {
            let peer = spoofed(100 + i as u32);
            requests.insert(addr(&peer), probe.len());
            let actions = h.send(&peer, LOCAL, probe);
            record(actions, &mut sent);
        }
        for _ in 0..200 {
            let actions = h.advance(Duration::from_millis(250));
            record(actions, &mut sent);
        }
        for (peer, total) in &sent {
            let req = requests[peer];
            assert!(
                (*total as f64) <= factor * req as f64,
                "{name}: {total} bytes sent for a {req}-byte request"
            );
        }
    }
}

#[test]
fn tracked_sources_are_bounded_by_lru() {
    let mut cfg = config();
    cfg.limits.max_tracked_sources = 8;
    let mut h = Harness::with(persona("gateway-a"), cfg, 9, Arc::new(TestAuth::default()));
    for i in 0..100u32 {
        h.send(&spoofed(i), LOCAL, &[0u8; 10]);
    }
    assert_eq!(h.r.state_sizes().tracked_sources, 8);
    assert_eq!(h.r.counters().dropped(DropReason::TooShort), 100);
}

/// A responder SPI that is a function of the peer and its SPI alone would give two exchanges
/// the same key: the second gets another one, and the first is left alone.
#[test]
fn a_second_exchange_under_a_keyed_spi_leaves_the_first_alone() {
    let mut p = persona("gateway-a");
    p.responder_spi.method = SpiMethod::KeyedHash {
        hash: HashAlg::Sha256,
        inputs: vec![
            SpiInput::PeerAddress,
            SpiInput::PeerPort,
            SpiInput::InitiatorSpi,
        ],
    };
    let mut cfg = config();
    cfg.limits.max_half_open = 8;
    let mut h = Harness::with(p, cfg, 1, Arc::new(TestAuth::default()));
    let mut c = V1Client::new(1, &[V1_AES128_SHA1_PSK_G2]);
    c.vids = vec![hex::decode("4a131c81070358455c5728f20e95452f").unwrap()];
    let first = c.mm1();
    let second = one_send(&h.send(PEER, LOCAL, &first));
    // The exchange goes on from another port.
    let mm3 = c.mm3(&second, None);
    let mm4 = one_send(&h.send(PEER_FLOAT, LOCAL, &mm3));
    // A late repeat of its first message from where it came from: not a new exchange.
    assert!(h.send(PEER, LOCAL, &first).is_empty());
    assert_eq!(h.r.state_sizes().half_open, 1);
    // Another first message with the same SPI from there: a second exchange, its SPI its own.
    let mut other = V1Client::new(1, &[V1_AES128_SHA1_PSK_G2]);
    other.vids = vec![b"another".to_vec()];
    let answer = one_send(&h.send(PEER, LOCAL, &other.mm1()));
    assert_eq!(h.r.state_sizes().half_open, 2);
    assert_ne!(
        parse(&answer).header.responder_spi,
        parse(&second).header.responder_spi
    );
    // The first one is where it was.
    assert_eq!(one_send(&h.send(PEER_FLOAT, LOCAL, &mm3)), mm4);
    assert!(
        !h.events()
            .iter()
            .any(|e| matches!(e, IkeEvent::SaClosed(_)))
    );
    let probe = V1Client::new(4, &[V1_AES128_SHA1_PSK_G2]).mm1();
    for i in 0..64u32 {
        h.send(&spoofed(i), LOCAL, &with_spi(&probe, i));
        h.env.advance(Duration::from_millis(1));
        assert!(h.r.state_sizes().half_open <= 8, "{:?}", h.r.state_sizes());
    }
}
