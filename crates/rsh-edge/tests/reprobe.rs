//! When the path is probed again: periodically, after a reconnection, after a roam, and for a
//! node found insufficient. The network is the in-memory one of `tests/common`.

mod common;

use std::time::Duration;

use common::*;
use rsh_edge::event::{DropReason, EdgeEvent};
use rsh_edge::path::{DfMode, PathReport, PathVerdict};
use rsh_edge::sensor::CaptureOutcome;
use rsh_edge::tunnel::TunnelState;

/// Runs the world for `seconds`, in ticks of 100 ms.
fn run(w: &mut World, seconds: u64) {
    for _ in 0..seconds * 10 {
        w.step(Duration::from_millis(100));
    }
}

/// Runs until `done`, at most `seconds`; the time it took.
fn until(w: &mut World, seconds: u64, done: impl Fn(&World) -> bool) -> u64 {
    for tick in 0..seconds * 10 {
        if done(w) {
            return tick / 10;
        }
        w.step(Duration::from_millis(100));
    }
    panic!("not reached in {seconds} s: {:?}", w.sensor.nodes());
}

fn reports(w: &World) -> Vec<PathReport> {
    w.s_obs
        .events()
        .into_iter()
        .filter_map(|e| match e {
            EdgeEvent::PathReport(r) => Some(r),
            _ => None,
        })
        .collect()
}

fn verdict(w: &World) -> Option<PathVerdict> {
    w.sensor.nodes()[0].path.as_ref().map(|r| r.verdict)
}

fn packet(id: u16) -> Vec<u8> {
    ipv4(
        ATTACKER4,
        DECOY4,
        6,
        64,
        id,
        0,
        &[],
        &tcp_syn(1000 + id, 22),
    )
}

fn lost_the_tunnel(w: &World) -> bool {
    w.s_obs
        .events()
        .iter()
        .any(|e| matches!(e, EdgeEvent::TunnelDown { .. }))
}

/// Loses every data packet until the sensor gives the tunnel up. The handshakes still pass, so
/// it is up again at once.
fn drop_the_tunnel(w: &mut World) {
    w.link.loss = 1.0;
    until(w, 120, lost_the_tunnel);
    w.link.loss = 0.0;
    assert_eq!(w.sensor.nodes()[0].state, TunnelState::Up);
}

fn shrink(w: &mut World) {
    w.link.mtu = 1500;
}

#[test]
fn a_periodic_probe_notices_a_shrunk_path_and_keeps_the_old_verdict_meanwhile() {
    let mut w = World::with(
        LinkProfile::clean(),
        |c| c.path.reprobe_interval_s = 60,
        true,
    );
    w.establish();
    assert_eq!(verdict(&w), Some(PathVerdict::Unfragmented));
    assert_eq!(w.s_io.steady, Some(DfMode::Set));
    shrink(&mut w);

    run(&mut w, 50);
    assert_eq!(reports(&w).len(), 1, "no probe before the interval");
    assert_eq!(w.s_io.steady, Some(DfMode::Set));

    // The DF mode changes as soon as the full-size tests decide, before the search for the
    // largest size that passes (many timeouts) is over and reported.
    until(&mut w, 30, |w| w.s_io.steady == Some(DfMode::Clear));
    assert_eq!(reports(&w).len(), 1);
    assert_eq!(verdict(&w), Some(PathVerdict::Unfragmented), "old report");
    assert!(w.sensor.nodes()[0].eligible);
    let p = packet(1);
    assert!(matches!(w.capture(&p), CaptureOutcome::Forwarded { .. }));
    assert_eq!(w.delivered().last(), Some(&p));

    until(&mut w, 60, |w| reports(w).len() == 2);
    assert_eq!(verdict(&w), Some(PathVerdict::Fragmented));
}

#[test]
fn a_periodic_probe_refuses_a_node_that_no_longer_carries_the_size_and_takes_it_back() {
    let mut w = World::with(
        LinkProfile::clean(),
        |c| c.path.reprobe_interval_s = 60,
        true,
    );
    w.establish();
    shrink(&mut w);
    w.link.fragments = false;
    until(&mut w, 120, |w| {
        verdict(w) == Some(PathVerdict::Insufficient)
    });
    assert!(!w.sensor.nodes()[0].eligible);
    assert_eq!(
        w.capture(&packet(1)),
        CaptureOutcome::Dropped(DropReason::NoNode)
    );
    w.link.mtu = 9000;
    until(&mut w, 120, |w| {
        verdict(w) == Some(PathVerdict::Unfragmented)
    });
    assert!(w.sensor.nodes()[0].eligible);
    assert_eq!(w.s_io.steady, Some(DfMode::Set));
}

#[test]
fn without_an_interval_a_working_path_is_probed_once() {
    let mut w = World::new(LinkProfile::clean());
    w.establish();
    shrink(&mut w);
    run(&mut w, 900);
    assert_eq!(reports(&w).len(), 1);
    assert_eq!(w.sensor.nodes()[0].state, TunnelState::Up);
}

#[test]
fn packets_lost_during_the_first_probe_do_not_refuse_the_node_for_good() {
    let mut w = World::new(LinkProfile::clean());
    w.start();
    until(&mut w, 30, |w| w.sensor.nodes()[0].state == TunnelState::Up);
    // A short outage: the tunnel is never declared down.
    w.link.loss = 1.0;
    run(&mut w, 12);
    w.link.loss = 0.0;
    until(&mut w, 60, |w| verdict(w).is_some());
    assert_eq!(verdict(&w), Some(PathVerdict::Insufficient));
    assert!(!w.sensor.nodes()[0].eligible);

    run(&mut w, 250);
    assert_eq!(reports(&w).len(), 1, "not before the retry time");
    until(&mut w, 120, |w| reports(w).len() == 2);
    assert_eq!(verdict(&w), Some(PathVerdict::Unfragmented));
    assert!(w.sensor.nodes()[0].eligible);
    assert_eq!(w.sensor.nodes()[0].state, TunnelState::Up);
}

#[test]
fn a_reconnection_probes_again() {
    let mut w = World::new(LinkProfile::clean());
    w.establish();
    drop_the_tunnel(&mut w);
    // The path the tunnel came back on is a smaller one.
    shrink(&mut w);
    until(&mut w, 120, |w| reports(w).len() == 2);
    assert_eq!(verdict(&w), Some(PathVerdict::Fragmented));
    assert_eq!(w.s_io.steady, Some(DfMode::Clear));
    let p = packet(2);
    assert!(matches!(w.capture(&p), CaptureOutcome::Forwarded { .. }));
    assert_eq!(w.delivered().last(), Some(&p));
}

#[test]
fn a_roam_reported_by_the_hub_probes_again_but_not_too_often() {
    let mut w = World::new(LinkProfile::clean());
    w.establish();
    run(&mut w, 40);
    assert_eq!(reports(&w).len(), 1);

    // The sensor now reaches the hub from another address, over a smaller path.
    w.sensor_addr = "203.0.113.77:40000".parse().unwrap();
    shrink(&mut w);
    assert!(matches!(
        w.capture(&packet(3)),
        CaptureOutcome::Forwarded { .. }
    ));
    until(&mut w, 60, |w| reports(w).len() == 2);
    assert_eq!(verdict(&w), Some(PathVerdict::Fragmented));
    assert!(
        w.h_obs
            .events()
            .iter()
            .any(|e| matches!(e, EdgeEvent::SensorRoamed { .. }))
    );

    // A second roam straight away waits for the spacing, then is served.
    w.sensor_addr = "203.0.113.78:40000".parse().unwrap();
    w.link.mtu = 9000;
    assert!(matches!(
        w.capture(&packet(4)),
        CaptureOutcome::Forwarded { .. }
    ));
    let waited = until(&mut w, 90, |w| reports(w).len() == 3);
    assert_eq!(verdict(&w), Some(PathVerdict::Unfragmented));
    // Spacing counts from the start of the previous probe, which took a few seconds itself.
    assert!(waited >= 1, "{waited}");

    run(&mut w, 120);
    assert_eq!(reports(&w).len(), 3, "one probe per roam");
}

#[test]
fn an_assumed_path_is_never_probed() {
    let mut w = World::with(
        LinkProfile::clean(),
        |c| {
            c.path.assume = Some(PathVerdict::Unfragmented);
            c.path.reprobe_interval_s = 60;
        },
        true,
    );
    w.establish();
    w.sensor_addr = "203.0.113.77:40000".parse().unwrap();
    assert!(matches!(
        w.capture(&packet(5)),
        CaptureOutcome::Forwarded { .. }
    ));
    drop_the_tunnel(&mut w);
    run(&mut w, 200);
    assert_eq!(reports(&w).len(), 1);
    assert_eq!(w.hub.counters().probes_answered, 0);
}
