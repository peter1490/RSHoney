//! Configuration lifecycle and liveness, end to end through the simulated network: signed
//! desired state verified and applied atomically, tunnels kept across an apply, refused
//! candidates leave everything unchanged, automatic rollback when no node comes up, and the
//! hub's liveness verdict on a silent sensor.

mod common;

use std::time::Duration;

use common::*;
use ed25519_dalek::SigningKey;
use rsh_edge::control::{DesiredState, sign_document, verify_document};
use rsh_edge::event::{ConfigSource, EdgeEvent};
use rsh_edge::keys::PrivateKey;
use rsh_edge::sensor::CaptureOutcome;
use rsh_edge::tunnel::TunnelState;

const NEW_DECOY: [u8; 4] = [198, 51, 100, 99];

fn desired(w: &World, version: u64) -> DesiredState {
    let cfg = w.sensor.config();
    let mut decoys = cfg.decoys.clone();
    decoys.push("198.51.100.99/32".parse().expect("net"));
    DesiredState {
        version,
        sensor_id: cfg.sensor_id.clone(),
        expires_at: None,
        decoys,
        farm_nodes: cfg.farm_nodes.clone(),
        selection_seed: cfg.selection_seed,
        capture_caps: None,
        reply_caps: None,
        claim: None,
        path: None,
    }
}

#[test]
fn signed_document_is_verified_and_applied_without_reconnecting() {
    let mut w = World::new(LinkProfile::clean());
    w.establish();
    let handshakes = w.sensor.nodes()[0].tunnel.handshakes_completed;
    let p = ipv4(ATTACKER4, NEW_DECOY, 6, 64, 1, 0, &[], &tcp_syn(1, 2));
    assert_eq!(w.capture(&p), CaptureOutcome::NotDecoy, "not a decoy yet");

    let sk = SigningKey::from_bytes(&[42u8; 32]);
    let doc = sign_document(&desired(&w, 7), &sk);
    let state = verify_document(
        &doc,
        &sk.verifying_key(),
        64 * 1024,
        "edge-test-1",
        w.sensor.config_version(),
        std::time::UNIX_EPOCH + Duration::from_secs(1_800_000_000),
    )
    .expect("valid document");
    let candidate = state.apply_to(w.sensor.config());
    w.sensor
        .apply(
            candidate,
            state.version,
            ConfigSource::ControlPlane,
            Some(Duration::from_secs(60)),
        )
        .expect("applied");
    assert_eq!(w.sensor.config_version(), 7);
    assert!(
        w.s_obs
            .events()
            .iter()
            .any(|e| matches!(e, EdgeEvent::ConfigApplied { version: 7, .. }))
    );

    // Same node, same keys: the tunnel survived, nothing re-handshook.
    assert_eq!(w.sensor.nodes()[0].state, TunnelState::Up);
    assert_eq!(w.sensor.nodes()[0].tunnel.handshakes_completed, handshakes);
    assert!(matches!(w.capture(&p), CaptureOutcome::Forwarded { .. }));
    assert_eq!(w.delivered().last(), Some(&p));
    // The apply is confirmed (a node is up): no rollback later.
    for _ in 0..700 {
        assert!(w.sensor.on_tick(&mut w.s_io).is_none());
        w.env.advance(Duration::from_millis(100));
        w.pump();
    }
    assert_eq!(w.sensor.config_version(), 7);

    // The same document again is a replay: refused by version.
    assert!(
        verify_document(
            &doc,
            &sk.verifying_key(),
            64 * 1024,
            "edge-test-1",
            w.sensor.config_version(),
            std::time::UNIX_EPOCH + Duration::from_secs(1_800_000_000),
        )
        .is_err()
    );
}

#[test]
fn an_invalid_candidate_changes_nothing() {
    let mut w = World::new(LinkProfile::clean());
    w.establish();
    let mut candidate = w.sensor.config().clone();
    candidate.decoys.clear();
    assert!(
        w.sensor
            .apply(candidate, 3, ConfigSource::ControlPlane, None)
            .is_err()
    );
    let mut candidate = w.sensor.config().clone();
    candidate.capture.interface = "eth9".into();
    assert!(
        w.sensor
            .apply(candidate, 4, ConfigSource::ControlPlane, None)
            .is_err()
    );
    assert_eq!(w.sensor.config_version(), 0);
    assert_eq!(
        w.s_obs
            .events()
            .iter()
            .filter(|e| matches!(e, EdgeEvent::ConfigRejected { .. }))
            .count(),
        2
    );
    let p = ipv4(ATTACKER4, DECOY4, 6, 64, 1, 0, &[], &tcp_syn(1, 2));
    assert!(matches!(w.capture(&p), CaptureOutcome::Forwarded { .. }));
    assert_eq!(w.delivered().last(), Some(&p));
}

#[test]
fn an_apply_that_loses_every_node_is_rolled_back() {
    let mut w = World::new(LinkProfile::clean());
    w.establish();
    // The new configuration pins a key the hub does not hold: no handshake can complete.
    let wrong = PrivateKey::from_bytes([9u8; 32]);
    let mut candidate = w.sensor.config().clone();
    candidate.farm_nodes[0].public_key = wrong.public_key();
    w.sensor
        .apply(
            candidate,
            11,
            ConfigSource::ControlPlane,
            Some(Duration::from_secs(20)),
        )
        .expect("applied");
    assert_eq!(w.sensor.config_version(), 11);
    let mut rollback = None;
    for _ in 0..400 {
        w.env.advance(Duration::from_millis(100));
        if let Some(rb) = w.sensor.on_tick(&mut w.s_io) {
            rollback = Some(rb);
            break;
        }
        w.hub.on_tick(&mut w.h_io);
        w.pump();
    }
    let rb = rollback.expect("rolled back");
    assert_eq!(rb.restored.farm_nodes[0].public_key, w.hub_key.public_key());
    assert_eq!(w.sensor.config_version(), 0);
    assert!(w.s_obs.events().iter().any(|e| matches!(
        e,
        EdgeEvent::ConfigRolledBack {
            version: 11,
            restored: 0,
            ..
        }
    )));
    // The restored configuration reconnects and carries traffic again.
    w.pump();
    for _ in 0..100 {
        if w.sensor.nodes()[0].state == TunnelState::Up {
            break;
        }
        w.step(Duration::from_millis(100));
    }
    assert_eq!(w.sensor.nodes()[0].state, TunnelState::Up);
    let p = ipv4(ATTACKER4, DECOY4, 17, 64, 1, 0, &[], &[0u8; 8]);
    assert!(matches!(w.capture(&p), CaptureOutcome::Forwarded { .. }));
    assert_eq!(w.delivered().last(), Some(&p));
}

#[test]
fn the_hub_declares_a_silent_sensor_down() {
    let mut w = World::new(LinkProfile::clean());
    w.establish();
    assert!(w.hub.status()[0].alive);
    // The sensor disappears: only the hub's clock runs.
    for _ in 0..400 {
        w.env.advance(Duration::from_millis(100));
        w.hub.on_tick(&mut w.h_io);
        w.h_io.out.clear();
    }
    assert!(!w.hub.status()[0].alive);
    assert!(
        w.h_obs
            .events()
            .iter()
            .any(|e| matches!(e, EdgeEvent::SensorDown { .. }))
    );
}
