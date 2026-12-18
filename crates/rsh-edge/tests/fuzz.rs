//! Property tests: arbitrary bytes on the capture side and on the tunnel side of both ends.
//! Nothing may panic, nothing unauthenticated may come out, and whatever is forwarded arrives
//! byte for byte.

mod common;

use std::cell::RefCell;
use std::net::SocketAddr;
use std::time::Duration;

use common::*;
use proptest::prelude::*;
use proptest::test_runner::{Config, TestRunner};
use rsh_edge::sensor::CaptureOutcome;

fn world() -> World {
    let mut w = World::with(
        LinkProfile::clean(),
        |c| {
            c.capture_caps.per_source_pps = 1_000_000;
            c.capture_caps.per_source_burst = 1_000_000;
            c.capture_caps.global_pps = 1_000_000;
            c.capture_caps.global_burst = 1_000_000;
            c.reply_caps.pps = 1_000_000;
            c.reply_caps.burst = 1_000_000;
        },
        true,
    );
    w.establish();
    w
}

fn runner(cases: u32) -> TestRunner {
    TestRunner::new(Config {
        cases,
        failure_persistence: None,
        ..Config::default()
    })
}

/// What the hub received for a forwarded capture must be the capture itself (or the capture
/// minus Ethernet padding, which the sensor strips and counts).
fn assert_delivered_identically(
    w: &World,
    raw: &[u8],
    stripped_before: u64,
) -> Result<(), TestCaseError> {
    let got = w.h_io.delivered.last().map(|d| d.1.clone());
    prop_assert!(got.is_some(), "forwarded but not delivered");
    let got = got.unwrap_or_default();
    if w.sensor.counters().link_padding_stripped > stripped_before {
        prop_assert!(raw.starts_with(&got) && got.len() < raw.len());
    } else {
        prop_assert_eq!(&got[..], raw);
    }
    Ok(())
}

#[test]
fn arbitrary_captures_never_panic_and_forward_identically() {
    let w = RefCell::new(world());
    runner(2000)
        .run(&proptest::collection::vec(any::<u8>(), 0..1600), |raw| {
            let mut w = w.borrow_mut();
            let before = w.sensor.counters().link_padding_stripped;
            let r = w.capture(&raw);
            if matches!(r, CaptureOutcome::Forwarded { .. }) {
                assert_delivered_identically(&w, &raw, before)?;
            }
            Ok(())
        })
        .expect("property holds");
}

/// IP headers with arbitrary fields addressed to a decoy, followed by arbitrary bytes: these
/// reach the forwarding path, unlike uniformly random bytes.
fn decoy_packet() -> impl Strategy<Value = Vec<u8>> {
    let v4 = (
        any::<[u8; 12]>(),
        any::<[u8; 4]>(),
        proptest::collection::vec(any::<u8>(), 0..1500),
    )
        .prop_map(|(head, src, tail)| {
            let mut p = head.to_vec();
            p[0] = 0x40 | (p[0] & 0x0f);
            p.extend_from_slice(&src);
            p.extend_from_slice(&DECOY4);
            p.extend_from_slice(&tail);
            p
        });
    let v6 = (
        any::<[u8; 8]>(),
        any::<[u8; 16]>(),
        proptest::collection::vec(any::<u8>(), 0..1500),
    )
        .prop_map(|(head, src, tail)| {
            let mut p = head.to_vec();
            p[0] = 0x60 | (p[0] & 0x0f);
            p.extend_from_slice(&src);
            p.extend_from_slice(&DECOY6);
            p.extend_from_slice(&tail);
            p
        });
    prop_oneof![v4, v6]
}

#[test]
fn malformed_decoy_packets_are_forwarded_byte_identically() {
    let w = RefCell::new(world());
    let forwarded = RefCell::new(0u32);
    runner(1500)
        .run(&decoy_packet(), |raw| {
            let mut w = w.borrow_mut();
            let before = w.sensor.counters().link_padding_stripped;
            let r = w.capture(&raw);
            match r {
                CaptureOutcome::Forwarded { .. } => {
                    *forwarded.borrow_mut() += 1;
                    assert_delivered_identically(&w, &raw, before)?;
                }
                CaptureOutcome::Dropped(_) | CaptureOutcome::NotDecoy => {}
                CaptureOutcome::Queued { .. } => prop_assert!(false, "tunnel is up"),
            }
            Ok(())
        })
        .expect("property holds");
    assert!(
        *forwarded.borrow() > 1000,
        "most decoy-addressed packets are forwarded"
    );
}

#[test]
fn arbitrary_tunnel_datagrams_never_panic_or_inject() {
    let w = RefCell::new(world());
    let strategy = (
        proptest::collection::vec(any::<u8>(), 0..2000),
        any::<bool>(),
        0u8..6,
    );
    runner(3000)
        .run(&strategy, |(mut d, from_hub, kind)| {
            let mut w = w.borrow_mut();
            // Bias towards the four WireGuard message types and their exact sizes.
            if kind < 4 {
                let len = [148usize, 92, 64, 32 + (d.len() % 1500)][usize::from(kind)];
                d.resize(len, 0);
                if let Some(b) = d.first_mut() {
                    *b = kind + 1;
                }
                if let Some(z) = d.get_mut(1..4) {
                    z.fill(0);
                }
            }
            let from: SocketAddr = if from_hub {
                w.hub_addr
            } else {
                "203.0.113.200:5555".parse().expect("addr")
            };
            let injected = w.s_io.injected.len();
            let mut io = std::mem::take(&mut w.s_io);
            w.sensor.on_datagram(0, from, &d, &mut io);
            w.s_io = io;
            prop_assert_eq!(
                w.s_io.injected.len(),
                injected,
                "unauthenticated datagram injected"
            );
            w.s_io.out.clear();
            Ok(())
        })
        .expect("property holds");
    // The session survives the noise.
    let p = ipv4(ATTACKER4, DECOY4, 6, 64, 1, 0, &[], &tcp_syn(1, 2));
    let mut w = w.borrow_mut();
    assert!(matches!(w.capture(&p), CaptureOutcome::Forwarded { .. }));
    assert_eq!(w.delivered().last(), Some(&p));
}

#[test]
fn arbitrary_hub_datagrams_never_panic_deliver_or_answer() {
    let w = RefCell::new(world());
    let strategy = (
        proptest::collection::vec(any::<u8>(), 0..2000),
        0u8..6,
        any::<u16>(),
    );
    runner(3000)
        .run(&strategy, |(mut d, kind, port)| {
            let mut w = w.borrow_mut();
            if kind < 4 {
                let len = [148usize, 92, 64, 32 + (d.len() % 1500)][usize::from(kind)];
                d.resize(len, 0);
                if let Some(b) = d.first_mut() {
                    *b = kind + 1;
                }
                if let Some(z) = d.get_mut(1..4) {
                    z.fill(0);
                }
            }
            let from: SocketAddr = SocketAddr::from(([198, 18, 0, 1], port.max(1)));
            let delivered = w.h_io.delivered.len();
            let sent = w.h_io.all_sent.len();
            let mut io = std::mem::take(&mut w.h_io);
            w.hub.on_datagram(from, &d, &mut io);
            w.h_io = io;
            prop_assert_eq!(w.h_io.delivered.len(), delivered, "garbage delivered");
            prop_assert_eq!(w.h_io.all_sent.len(), sent, "hub answered garbage");
            Ok(())
        })
        .expect("property holds");
    let mut w = w.borrow_mut();
    w.step(Duration::from_millis(100));
    let p = ipv4(ATTACKER4, DECOY4, 17, 64, 1, 0, &[], &[0u8; 8]);
    assert!(matches!(w.capture(&p), CaptureOutcome::Forwarded { .. }));
    assert_eq!(w.delivered().last(), Some(&p));
}

#[test]
fn arbitrary_farm_replies_are_injected_identically_or_refused() {
    let w = RefCell::new(world());
    let strategy = prop_oneof![
        proptest::collection::vec(any::<u8>(), 0..1600),
        decoy_packet().prop_map(|p| swap_addresses(&p)),
    ];
    runner(1500)
        .run(&strategy, |raw| {
            let mut w = w.borrow_mut();
            let before = w.s_io.injected.len();
            let _ = w.hub_send(&raw);
            if w.s_io.injected.len() > before {
                prop_assert_eq!(w.s_io.injected.len(), before + 1);
                prop_assert_eq!(w.s_io.injected.last(), Some(&raw));
            }
            Ok(())
        })
        .expect("property holds");
}
