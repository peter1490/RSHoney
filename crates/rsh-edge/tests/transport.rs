//! Sensor and hub connected in-process over a simulated network (lossy, reordering,
//! duplicating, MTU-limited). Asserts byte-identical delivery in both directions, rekeying,
//! roaming, revocation, silence towards unknown keys, path verdicts and per-packet latency.

mod common;

use std::collections::HashMap;
use std::time::{Duration, Instant};

use common::*;
use rsh_edge::event::{DropReason, EdgeEvent};
use rsh_edge::path::{DfMode, PathVerdict};
use rsh_edge::sensor::CaptureOutcome;
use rsh_edge::tunnel::TunnelState;

fn counts(v: &[Vec<u8>]) -> HashMap<Vec<u8>, usize> {
    let mut m = HashMap::new();
    for p in v {
        *m.entry(p.clone()).or_insert(0) += 1;
    }
    m
}

#[test]
fn sensor_to_hub_is_byte_identical_on_a_clean_link() {
    let mut w = World::new(LinkProfile::clean());
    w.establish();
    let packets = attacker_packets();
    for (name, p) in &packets {
        let r = w.capture(p);
        assert!(
            matches!(r, CaptureOutcome::Forwarded { .. }),
            "{name}: {r:?}"
        );
    }
    let got = w.delivered();
    assert_eq!(got.len(), packets.len());
    for ((name, sent), recv) in packets.iter().zip(&got) {
        assert_eq!(sent, recv, "{name} altered in transit");
    }
    // Explicit spot checks of what a rewriting forwarder would change.
    let syn = &got[0];
    assert_eq!(syn[8], 49, "TTL must not be decremented");
    assert_eq!(&syn[4..6], &[0xbe, 0xef], "IPv4 ID must be preserved");
    assert_eq!(
        &syn[10..12],
        &packets[0].1[10..12],
        "header checksum untouched"
    );
    let v6 = got
        .iter()
        .find(|p| p.first() == Some(&0x60) && p.get(6) == Some(&6))
        .expect("v6 syn");
    assert_eq!(v6[7], 57, "hop limit must not be decremented");
    // Fragments travel as fragments, never reassembled.
    let frags: Vec<_> = got
        .iter()
        .filter(|p| p.len() > 20 && p[0] == 0x45 && p[4..6] == [0x51, 0x51])
        .collect();
    assert_eq!(frags.len(), 3, "three IPv4 fragments delivered separately");
    assert!(w.sensor.counters().fragments >= 5);
    // Malformed packets travelled in the lossless envelope and are flagged as such.
    let wrapped: Vec<_> = w.h_io.delivered.iter().filter(|(_, _, wr)| *wr).collect();
    assert_eq!(
        wrapped.len(),
        2,
        "trailing-bytes and truncated packets are wrapped"
    );
    assert!(w.h_io.delivered.iter().all(|(s, _, _)| s == "edge-1"));
}

#[test]
fn hub_to_sensor_is_byte_identical_on_a_clean_link() {
    let mut w = World::new(LinkProfile::clean());
    w.establish();
    let replies = farm_replies();
    for (name, p) in &replies {
        w.hub_send(p).unwrap_or_else(|e| panic!("{name}: {e}"));
    }
    assert_eq!(
        w.s_io.injected.len(),
        replies.len(),
        "drops: {:?}",
        w.sensor.counters().drops
    );
    for ((name, sent), got) in replies.iter().zip(&w.s_io.injected) {
        assert_eq!(sent, got, "{name} altered in transit");
    }
    assert_eq!(w.sensor.counters().injected, replies.len() as u64);
}

#[test]
fn byte_identity_survives_a_lossy_reordering_duplicating_link() {
    let mut w = World::new(LinkProfile::hostile());
    w.establish();
    let packets = attacker_packets();
    let replies = farm_replies();
    let mut sent_up = Vec::new();
    let mut sent_down = Vec::new();
    for round in 0..20 {
        for (_, p) in &packets {
            let mut q = p.clone();
            // Make each round's packets distinct so duplicates are detectable.
            if let Some(last) = q.last_mut() {
                *last ^= round as u8;
            }
            if w.capture(&q) != CaptureOutcome::Dropped(DropReason::SourceCap) {
                sent_up.push(q);
            }
        }
        for (_, p) in &replies {
            let mut q = p.clone();
            if let Some(last) = q.last_mut() {
                *last ^= round as u8;
            }
            if w.hub_send(&q).is_ok() {
                sent_down.push(q);
            }
        }
        w.step(Duration::from_millis(100));
    }
    let up_sent = counts(&sent_up);
    let up_got = counts(&w.delivered());
    let down_sent = counts(&sent_down);
    let down_got = counts(&w.s_io.injected);
    for (p, n) in &up_got {
        let s = up_sent.get(p).copied().unwrap_or(0);
        assert!(s > 0, "hub delivered a packet that was never captured");
        assert!(
            *n <= s,
            "duplicated datagram delivered twice (replay protection)"
        );
    }
    for (p, n) in &down_got {
        let s = down_sent.get(p).copied().unwrap_or(0);
        assert!(s > 0, "sensor injected a packet the farm never sent");
        assert!(
            *n <= s,
            "duplicated datagram injected twice (replay protection)"
        );
    }
    let up = up_got.values().sum::<usize>();
    let down = down_got.values().sum::<usize>();
    assert!(
        up * 10 >= sent_up.len() * 7,
        "too much loss upstream: {up}/{}",
        sent_up.len()
    );
    assert!(
        down * 10 >= sent_down.len() * 7,
        "too much loss downstream: {down}/{}",
        sent_down.len()
    );
    let replays: u64 = w.hub.status().iter().map(|s| s.tunnel.replays).sum::<u64>()
        + w.sensor
            .nodes()
            .iter()
            .map(|n| n.tunnel.replays)
            .sum::<u64>();
    assert!(
        replays > 0,
        "the link duplicated datagrams; some must have been refused"
    );
}

#[test]
fn full_size_packets_use_an_unfragmented_path_when_it_exists() {
    let mut w = World::new(LinkProfile::clean());
    w.establish();
    let report = w.sensor.nodes()[0].path.clone().expect("path report");
    assert_eq!(report.verdict, PathVerdict::Unfragmented);
    assert_eq!(report.required_inner, 1500);
    assert_eq!(w.s_io.steady, Some(DfMode::Set));
    let big = ipv4(ATTACKER4, DECOY4, 17, 64, 1, 0x4000, &[], &vec![7u8; 1480]);
    assert!(matches!(w.capture(&big), CaptureOutcome::Forwarded { .. }));
    assert_eq!(w.delivered().last(), Some(&big));
    assert_eq!(w.mtu_drops, 0);
}

#[test]
fn full_size_packets_fall_back_to_outer_fragmentation_on_a_1500_path() {
    let link = LinkProfile {
        mtu: 1500,
        ..LinkProfile::clean()
    };
    let mut w = World::new(link);
    w.establish();
    let report = w.sensor.nodes()[0].path.clone().expect("path report");
    assert_eq!(report.verdict, PathVerdict::Fragmented, "{report:?}");
    assert!(
        report
            .max_unfragmented_inner
            .is_some_and(|m| (1400..1500).contains(&m)),
        "{report:?}"
    );
    assert_eq!(w.s_io.steady, Some(DfMode::Clear));
    let big6 = ipv6(ATTACKER6, DECOY6, 17, 64, &vec![9u8; 1460]);
    assert!(matches!(w.capture(&big6), CaptureOutcome::Forwarded { .. }));
    assert_eq!(w.delivered().last(), Some(&big6));
    let reply = swap_addresses(&big6);
    w.hub_send(&reply).expect("send");
    assert_eq!(w.s_io.injected.last(), Some(&reply));
}

#[test]
fn an_insufficient_path_is_reported_and_the_node_refused() {
    let link = LinkProfile {
        mtu: 1500,
        fragments: false,
        ..LinkProfile::clean()
    };
    let mut w = World::new(link);
    w.start();
    let mut report = None;
    for _ in 0..200 {
        w.step(Duration::from_millis(100));
        report = w.sensor.nodes()[0].path.clone();
        if report.is_some() {
            break;
        }
    }
    let report = report.expect("probe finished");
    assert_eq!(report.verdict, PathVerdict::Insufficient);
    assert!(
        report.message.contains("1500"),
        "message names the requirement: {}",
        report.message
    );
    assert!(
        w.s_obs.events().iter().any(
            |e| matches!(e, EdgeEvent::PathReport(r) if r.verdict == PathVerdict::Insufficient)
        )
    );
    assert!(!w.sensor.nodes()[0].eligible);
    let p = ipv4(ATTACKER4, DECOY4, 6, 64, 1, 0, &[], &tcp_syn(1, 2));
    assert_eq!(w.capture(&p), CaptureOutcome::Dropped(DropReason::NoNode));
}

#[test]
fn an_insufficient_path_can_be_used_degraded_when_configured() {
    let link = LinkProfile {
        mtu: 1500,
        fragments: false,
        ..LinkProfile::clean()
    };
    let mut w = World::with(
        link,
        |c| c.path.on_insufficient = rsh_edge::path::InsufficientAction::Degrade,
        true,
    );
    w.establish();
    assert_eq!(
        w.sensor.nodes()[0].path.as_ref().map(|r| r.verdict),
        Some(PathVerdict::Insufficient)
    );
    let small = ipv4(ATTACKER4, DECOY4, 6, 64, 1, 0, &[], &tcp_syn(1, 2));
    assert!(matches!(
        w.capture(&small),
        CaptureOutcome::Forwarded { .. }
    ));
    assert_eq!(w.delivered().last(), Some(&small));
}

#[test]
fn rekey_keeps_traffic_flowing() {
    let mut w = World::new(LinkProfile::clean());
    w.establish();
    let before = w.sensor.nodes()[0].tunnel.handshakes_completed;
    let p1 = ipv4(ATTACKER4, DECOY4, 6, 64, 1, 0, &[], &tcp_syn(1000, 22));
    assert!(matches!(w.capture(&p1), CaptureOutcome::Forwarded { .. }));
    for i in 0..3u16 {
        w.sensor.rekey_all(&mut w.s_io);
        w.pump();
        w.step(Duration::from_millis(100));
        let p = ipv4(
            ATTACKER4,
            DECOY4,
            6,
            64,
            100 + i,
            0,
            &[],
            &tcp_syn(1000 + i, 22),
        );
        assert!(matches!(w.capture(&p), CaptureOutcome::Forwarded { .. }));
        assert_eq!(w.delivered().last(), Some(&p), "delivery after rekey {i}");
        let reply = swap_addresses(&p);
        w.hub_send(&reply).expect("hub send after rekey");
        assert_eq!(w.s_io.injected.last(), Some(&reply));
    }
    let after = w.sensor.nodes()[0].tunnel.handshakes_completed;
    assert!(after >= before + 3, "handshakes {before} -> {after}");
    assert_eq!(w.sensor.nodes()[0].state, TunnelState::Up);
}

#[test]
fn roaming_sensor_is_followed_by_the_hub() {
    let mut w = World::new(LinkProfile::clean());
    w.establish();
    let old = w.sensor_addr;
    w.sensor_addr = "198.18.7.7:41000".parse().expect("addr");
    let p = ipv4(
        ATTACKER4,
        DECOY4,
        17,
        64,
        5,
        0,
        &[],
        &[1, 2, 3, 4, 0, 8, 0, 0],
    );
    assert!(matches!(w.capture(&p), CaptureOutcome::Forwarded { .. }));
    assert_eq!(w.delivered().last(), Some(&p));
    let reply = swap_addresses(&p);
    w.hub_send(&reply).expect("send");
    assert_eq!(
        w.s_io.injected.last(),
        Some(&reply),
        "reply reached the new address"
    );
    assert_eq!(
        w.h_io.all_sent.last().map(|(to, _)| *to),
        Some(w.sensor_addr)
    );
    assert!(w.h_obs.events().iter().any(|e| matches!(e,
        EdgeEvent::SensorRoamed { from, to, .. } if *from == old && *to == w.sensor_addr)));
}

#[test]
fn a_revoked_key_stops_traffic_and_gets_no_answer() {
    let mut w = World::new(LinkProfile::clean());
    w.establish();
    assert!(w.hub.revoke("edge-1"));
    assert!(
        w.h_obs
            .events()
            .iter()
            .any(|e| matches!(e, EdgeEvent::SensorRevoked { .. }))
    );
    let sent_before = w.h_io.all_sent.len();
    let delivered_before = w.h_io.delivered.len();
    let p = ipv4(ATTACKER4, DECOY4, 6, 64, 9, 0, &[], &tcp_syn(5, 6));
    let _ = w.capture(&p);
    assert!(w.hub_send(&swap_addresses(&p)).is_err());
    for _ in 0..900 {
        w.step(Duration::from_millis(100));
    }
    // The sensor notices, keeps retrying, and the hub stays silent throughout.
    assert_eq!(w.h_io.delivered.len(), delivered_before);
    assert_eq!(
        w.h_io.all_sent.len(),
        sent_before,
        "hub must not answer a revoked key"
    );
    assert_ne!(w.sensor.nodes()[0].state, TunnelState::Up);
    assert!(
        w.s_obs
            .events()
            .iter()
            .any(|e| matches!(e, EdgeEvent::TunnelDown { .. }))
    );
    assert!(w.hub.counters().revoked > 0);
}

#[test]
fn unknown_keys_and_garbage_get_silence() {
    let mut w = World::with(LinkProfile::clean(), |_| {}, false);
    w.start();
    for _ in 0..100 {
        w.step(Duration::from_millis(100));
    }
    assert!(
        w.h_io.all_sent.is_empty(),
        "the hub answered an unknown key"
    );
    assert!(w.hub.counters().unknown_keys > 0);
    assert_ne!(w.sensor.nodes()[0].state, TunnelState::Up);
    // Garbage of every WireGuard message type, from anywhere.
    for t in 0u8..=255 {
        let mut d = vec![t, 0, 0, 0];
        d.extend(std::iter::repeat_n(t, usize::from(t) * 3));
        w.hub
            .on_datagram("203.0.113.9:9".parse().expect("addr"), &d, &mut w.h_io);
    }
    assert!(w.h_io.all_sent.is_empty());
    assert!(w.h_io.delivered.is_empty());
}

#[test]
fn heartbeats_reach_the_hub_and_carry_counters_only() {
    let mut w = World::new(LinkProfile::clean());
    w.establish();
    let p = ipv4(ATTACKER4, DECOY4, 6, 64, 9, 0, &[], &tcp_syn(5, 6));
    w.capture(&p);
    for _ in 0..120 {
        w.step(Duration::from_millis(100));
    }
    let st = &w.hub.status()[0];
    let hb = st.last_heartbeat.clone().expect("heartbeat");
    assert!(hb.forwarded >= 1);
    assert_eq!(hb.tunnel, TunnelState::Up);
    assert!(hb.clock_unix_ms >= 1_800_000_000_000);
    let json = serde_json::to_value(&hb).expect("json");
    // Exactly these fields, whatever order the map keeps them in (serde_json's
    // `preserve_order`, turned on by another workspace member, keeps declaration order).
    let mut keys: Vec<_> = json.as_object().expect("object").keys().cloned().collect();
    keys.sort();
    assert_eq!(
        keys,
        [
            "captured",
            "clock_unix_ms",
            "drops",
            "forwarded",
            "injected",
            "queue_depth",
            "seq",
            "tunnel",
            "uptime_ms",
            "v"
        ]
    );
    // Heartbeats and probes are control traffic: never delivered as data.
    assert_eq!(w.delivered(), vec![p]);
}

#[test]
fn packets_captured_while_connecting_are_held_then_flushed_in_order() {
    let mut w = World::new(LinkProfile::clean());
    let a = ipv4(ATTACKER4, DECOY4, 6, 64, 1, 0, &[], &tcp_syn(1, 2));
    let b = ipv4(ATTACKER4, DECOY4, 6, 64, 2, 0, &[], &tcp_syn(1, 2));
    assert_eq!(
        w.sensor.on_capture(&a, &mut w.s_io),
        CaptureOutcome::Queued { node: 0 }
    );
    assert_eq!(
        w.sensor.on_capture(&b, &mut w.s_io),
        CaptureOutcome::Queued { node: 0 }
    );
    w.start();
    assert_eq!(w.delivered(), vec![a, b]);
}

#[test]
fn replies_that_do_not_come_from_a_decoy_are_refused() {
    let mut w = World::new(LinkProfile::clean());
    w.establish();
    // Source is not a decoy: the farm must not use the sensor to spoof arbitrary addresses.
    let bad_src = ipv4(ATTACKER4, ATTACKER4, 6, 64, 1, 0, &[], &tcp_syn(1, 2));
    w.hub_send(&bad_src).expect("hub accepts; sensor refuses");
    // Destination is a decoy (would loop) or a farm address.
    let to_decoy = ipv4(DECOY4, [198, 51, 100, 65], 6, 64, 1, 0, &[], &tcp_syn(1, 2));
    w.hub_send(&to_decoy).expect("send");
    let to_farm = ipv4(DECOY4, [192, 0, 2, 10], 6, 64, 1, 0, &[], &tcp_syn(1, 2));
    w.hub_send(&to_farm).expect("send");
    assert!(w.s_io.injected.is_empty());
    let d = &w.sensor.counters().drops;
    assert_eq!(d.get(DropReason::BadReplySource), 1);
    assert_eq!(d.get(DropReason::BadReplyDestination), 2);
}

#[test]
fn per_packet_latency_is_synchronous_and_small() {
    let mut w = World::with(
        LinkProfile::clean(),
        |c| {
            c.capture_caps.per_source_pps = 10_000_000;
            c.capture_caps.per_source_burst = 10_000_000;
            c.capture_caps.global_pps = 10_000_000;
            c.capture_caps.global_burst = 10_000_000;
            c.reply_caps.pps = 10_000_000;
            c.reply_caps.burst = 10_000_000;
            c.reply_caps.bytes_per_sec = 100_000_000_000;
            c.reply_caps.byte_burst = 100_000_000_000;
        },
        true,
    );
    w.establish();
    let n = 5000;
    let mut up = Vec::with_capacity(n);
    let mut down = Vec::with_capacity(n);
    for i in 0..n {
        let p = ipv4(
            ATTACKER4,
            DECOY4,
            6,
            64,
            i as u16,
            0,
            &[],
            &tcp_syn(40000, 443),
        );
        let t = Instant::now();
        let r = w.sensor.on_capture(&p, &mut w.s_io);
        let dt = t.elapsed();
        // No batching: the encrypted datagram exists when on_capture returns.
        assert!(matches!(r, CaptureOutcome::Forwarded { .. }), "{r:?}");
        assert_eq!(
            w.s_io.out.len(),
            1,
            "exactly one datagram per packet, emitted synchronously"
        );
        up.push(dt);
        let (_, d, _) = w.s_io.out.pop().expect("datagram");
        w.hub.on_datagram(w.sensor_addr, &d, &mut w.h_io);
        assert_eq!(w.h_io.delivered.pop().map(|x| x.1), Some(p.clone()));

        let reply = swap_addresses(&p);
        let t = Instant::now();
        w.hub.send("edge-1", &reply, &mut w.h_io).expect("send");
        let (_, d) = w.h_io.out.pop().expect("datagram");
        w.sensor.on_datagram(0, w.hub_addr, &d, &mut w.s_io);
        down.push(t.elapsed());
        assert_eq!(w.s_io.injected.pop(), Some(reply));
    }
    up.sort();
    down.sort();
    let pct = |v: &[Duration], q: usize| v[(v.len() * q / 100).min(v.len() - 1)];
    eprintln!(
        "sensor capture->encrypted datagram: p50 {:?} p99 {:?} max {:?}; hub send->sensor inject: p50 {:?} p99 {:?} max {:?}",
        pct(&up, 50),
        pct(&up, 99),
        up[up.len() - 1],
        pct(&down, 50),
        pct(&down, 99),
        down[down.len() - 1]
    );
    // Generous bounds (debug build, shared CI machine): the point is "no timer in the path".
    assert!(pct(&up, 99) < Duration::from_millis(5));
    assert!(pct(&down, 99) < Duration::from_millis(10));
}

#[test]
fn spoofed_sources_are_refused() {
    let mut w = World::new(LinkProfile::clean());
    w.establish();
    let from_decoy = ipv4([198, 51, 100, 66], DECOY4, 6, 64, 1, 0, &[], &tcp_syn(1, 2));
    let from_farm = ipv4([192, 0, 2, 10], DECOY4, 6, 64, 1, 0, &[], &tcp_syn(1, 2));
    let mut ctrl = [0u8; 16];
    ctrl[0] = 0x01;
    ctrl[15] = 0x02;
    let from_ctrl = ipv6(ctrl, DECOY6, 6, 64, &tcp_syn(1, 2));
    for p in [from_decoy, from_farm, from_ctrl] {
        assert_eq!(
            w.capture(&p),
            CaptureOutcome::Dropped(DropReason::SpoofedSource)
        );
    }
    assert!(w.delivered().is_empty());
}

#[test]
fn source_caps_drop_and_count() {
    let mut w = World::with(
        LinkProfile::clean(),
        |c| {
            c.capture_caps.per_source_pps = 10;
            c.capture_caps.per_source_burst = 20;
        },
        true,
    );
    w.establish();
    let p = ipv4(ATTACKER4, DECOY4, 6, 64, 1, 0, &[], &tcp_syn(1, 2));
    let mut fwd = 0;
    for _ in 0..100 {
        if matches!(
            w.sensor.on_capture(&p, &mut w.s_io),
            CaptureOutcome::Forwarded { .. }
        ) {
            fwd += 1;
        }
    }
    assert_eq!(fwd, 20);
    assert_eq!(w.sensor.counters().drops.get(DropReason::SourceCap), 80);
    // Another source is unaffected.
    let q = ipv4([203, 0, 113, 99], DECOY4, 6, 64, 1, 0, &[], &tcp_syn(1, 2));
    assert!(matches!(
        w.sensor.on_capture(&q, &mut w.s_io),
        CaptureOutcome::Forwarded { .. }
    ));
    assert!(
        w.s_obs
            .events()
            .iter()
            .any(|e| matches!(e, EdgeEvent::CapReached(_)))
    );
}
