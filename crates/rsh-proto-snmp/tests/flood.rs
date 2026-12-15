//! Reflection and flood control: amplification cap on every answer, per-source and global
//! budgets under spoofed floods, bounded state, drop counters.

mod common;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use common::*;
use rsh_proto_snmp::persona::{AmplificationDesc, BucketDesc};
use rsh_proto_snmp::stats::DropReason;
use rsh_proto_snmp::{SnmpEvent, SnmpPersona};

/// Deterministic pseudo-random spoofed sources.
struct Spoof(u64);

impl Spoof {
    fn next(&mut self) -> SocketAddr {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let x = (self.0 >> 16) as u32;
        let port = (self.0 >> 48) as u16 | 1024;
        SocketAddr::new(IpAddr::V4(Ipv4Addr::from(x)), port)
    }
}

fn cap(p: &SnmpPersona, req_len: usize) -> usize {
    let a = &p.safety.amplification;
    let f = (a.max_factor * req_len as f64).floor() as usize;
    f.max(a.allowance_bytes)
}

/// The classic reflection probe: a get-bulk from the top with a large max-repetitions.
fn bulk_probe(rid: i32) -> Vec<u8> {
    get_bulk("public", rid, 0, 100, &["1.3.6.1"])
}

fn send(hs: &mut Harness, from: SocketAddr, req: &[u8]) -> Vec<Vec<u8>> {
    let now = hs.now();
    hs.agent
        .handle_datagram(now, from, local(), req)
        .into_iter()
        .map(|t| t.payload.to_vec())
        .collect()
}

#[test]
fn spoofed_flood_is_capped_by_global_budget_and_amplification() {
    let p = persona("edge-router");
    let mut hs = Harness::with(p.clone(), &tree());
    let mut spoof = Spoof(1);
    let req = bulk_probe(7);
    let limit = cap(&p, req.len());
    let mut answered = 0usize;
    let mut bytes_out = 0usize;
    for _ in 0..10_000 {
        for r in send(&mut hs, spoof.next(), &req) {
            assert!(r.len() <= limit, "{} > {limit}", r.len());
            answered += 1;
            bytes_out += r.len();
        }
    }
    // Global burst 2000 at a single instant.
    assert_eq!(answered, 2000);
    assert_eq!(hs.agent.drops().get(DropReason::RateGlobal), 8000);
    // State stays bounded by max_sources even though 2000 distinct sources got through.
    assert_eq!(hs.agent.tracked_sources(), 1024);
    // Aggregate amplification of the flood is bounded too.
    assert!(bytes_out <= answered * limit);
    // One second later the global bucket has refilled by its rate (1000/s).
    hs.env.advance(Duration::from_secs(1));
    let mut more = 0;
    for _ in 0..5000 {
        more += send(&mut hs, spoof.next(), &req).len();
    }
    assert_eq!(more, 1000);
}

#[test]
fn single_source_flood_hits_per_source_budget() {
    let mut hs = Harness::new("edge-router");
    let from = peer();
    let mut answered = 0;
    for rid in 0..1000 {
        answered += send(
            &mut hs,
            from,
            &get(1, "public", rid + 1, &["1.3.6.1.2.1.1.1.0"]),
        )
        .len();
    }
    assert_eq!(answered, 200);
    assert_eq!(hs.agent.drops().get(DropReason::RateSource), 800);
    // Refill at 100/s.
    hs.env.advance(Duration::from_millis(500));
    let mut later = 0;
    for rid in 0..100 {
        later += send(
            &mut hs,
            from,
            &get(1, "public", rid + 1, &["1.3.6.1.2.1.1.1.0"]),
        )
        .len();
    }
    assert_eq!(later, 50);
}

#[test]
fn bulk_answers_are_truncated_to_the_cap() {
    let p = persona("edge-router");
    let mut hs = Harness::with(p.clone(), &tree());
    let req = bulk_probe(1);
    let resp = hs.ask(&req).unwrap();
    let pdu = response_pdu(&resp);
    assert_eq!(pdu.error_status, 0);
    assert!(resp.len() <= cap(&p, req.len()));
    assert!(pdu.varbinds.len() > 3, "still a useful answer");
    assert!(pdu.varbinds.len() < 100, "but truncated");
    let amp = hs
        .obs
        .take()
        .into_iter()
        .any(|e| matches!(e, SnmpEvent::Amplification(_)));
    assert!(amp, "truncation is reported");
}

#[test]
fn unanswerable_within_cap_becomes_too_big_or_silence() {
    let mut p = persona("edge-router");
    p.safety.amplification = AmplificationDesc {
        max_factor: 1.0,
        allowance_bytes: 0,
        allow_exceed: false,
    };
    let mut hs = Harness::with(p.clone(), &tree());
    // sysDescr's answer is larger than the request: tooBig with no varbinds (v2c) fits.
    let req = get(1, "public", 1, &["1.3.6.1.2.1.1.1.0"]);
    let resp = hs.ask(&req).expect("tooBig");
    assert!(resp.len() <= req.len());
    let pdu = response_pdu(&resp);
    assert_eq!(pdu.error_status, 1);
    assert!(pdu.varbinds.is_empty());
    // v1 tooBig echoes the request varbinds, i.e. exactly the request size: still fits.
    let req = get(0, "public", 1, &["1.3.6.1.2.1.1.1.0"]);
    let resp = hs.ask(&req).expect("v1 tooBig");
    assert_eq!(resp.len(), req.len());
    // With factor 0.5 nothing fits: silence, counted.
    p.safety.amplification.max_factor = 0.5;
    let mut hs = Harness::with(p, &tree());
    assert!(
        hs.ask(&get(1, "public", 1, &["1.3.6.1.2.1.1.1.0"]))
            .is_none()
    );
    assert_eq!(hs.agent.drops().get(DropReason::Amplification), 1);
}

#[test]
fn v3_discovery_flood_reports_are_capped() {
    let p = persona("edge-router");
    let mut hs = Harness::with(p.clone(), &tree());
    let mut spoof = Spoof(99);
    let mut m = Manager::new("");
    let req = m.discovery();
    let limit = cap(&p, req.len());
    let mut n = 0;
    for _ in 0..3000 {
        for r in send(&mut hs, spoof.next(), &req) {
            assert!(r.len() <= limit);
            n += 1;
        }
    }
    assert_eq!(n, 2000);
}

#[test]
fn delay_mode_bounds_pending_and_drops_the_rest() {
    // Printer: per-source 20 + 10/s, over-budget delay up to 500 ms, max_pending 64.
    let mut hs = Harness::new("printer");
    let from = peer();
    for rid in 0..500 {
        let out = send(
            &mut hs,
            from,
            &get(1, "public", rid + 1, &["1.3.6.1.2.1.1.7.0"]),
        );
        assert!(out.is_empty(), "printer answers are always scheduled");
        assert!(hs.agent.pending_responses() <= 64);
    }
    let pending = hs.agent.pending_responses();
    // 20 burst + 5 borrowed within 500 ms.
    assert_eq!(pending, 25);
    assert_eq!(hs.agent.drops().get(DropReason::DelayTooLong), 475);
    // All pending answers are released within the delay bound plus the persona's timing.
    let horizon = hs.now() + Duration::from_millis(500 + 5);
    let released = hs.agent.handle_timeout(horizon);
    assert_eq!(released.len(), 25);
    assert_eq!(hs.agent.pending_responses(), 0);
}

#[test]
fn pending_queue_is_bounded_globally() {
    let mut p = persona("printer");
    p.safety.rate.per_source = BucketDesc {
        burst: 10_000,
        per_sec: 10_000.0,
    };
    p.safety.rate.global = BucketDesc {
        burst: 10_000,
        per_sec: 10_000.0,
    };
    let mut hs = Harness::with(p, &tree());
    let mut spoof = Spoof(5);
    for rid in 0..1000 {
        send(
            &mut hs,
            spoof.next(),
            &get(1, "public", rid + 1, &["1.3.6.1.2.1.1.7.0"]),
        );
    }
    assert_eq!(hs.agent.pending_responses(), 64);
    assert_eq!(hs.agent.drops().get(DropReason::PendingFull), 1000 - 64);
}

#[test]
fn source_table_is_bounded_and_evictions_summarised() {
    let mut p = persona("edge-router");
    p.safety.rate.global = BucketDesc {
        burst: 100_000,
        per_sec: 100_000.0,
    };
    let mut hs = Harness::with(p, &tree());
    let mut spoof = Spoof(11);
    for rid in 0..5000 {
        send(
            &mut hs,
            spoof.next(),
            &get(1, "public", rid + 1, &["1.3.6.1.2.1.1.7.0"]),
        );
    }
    assert_eq!(hs.agent.tracked_sources(), 1024);
    let walks = hs
        .obs
        .take()
        .into_iter()
        .filter(|e| matches!(e, SnmpEvent::Walk(_)))
        .count();
    assert_eq!(walks, 5000 - 1024);
    // Idle sources are summarised and forgotten.
    hs.env.advance(Duration::from_secs(121));
    let now = hs.now();
    hs.agent.handle_timeout(now);
    assert_eq!(hs.agent.tracked_sources(), 0);
}

#[test]
fn oversize_requests_dropped_before_any_work() {
    let mut hs = Harness::new("printer");
    let big = vec![0x30u8; 1501];
    assert!(send(&mut hs, peer(), &big).is_empty());
    assert_eq!(hs.agent.drops().get(DropReason::OversizeRequest), 1);
    assert_eq!(hs.agent.tracked_sources(), 0);
}
