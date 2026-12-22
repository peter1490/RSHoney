//! What keeps a sensor from capturing what it must not: rollbacks that do not undo a
//! withdrawal, changes confirmed only by the tunnel they ran through, addresses no document
//! may take, state that survives, and the signed kill list.

mod common;

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use common::*;
use ed25519_dalek::SigningKey;
use ipnet::IpNet;
use proptest::prelude::*;
use rsh_base::Env as _;
use rsh_edge::config::ControlConfig;
use rsh_edge::control::{ControlError, Controller, DESIRED_STATE_KIND, Initial, sign_document};
use rsh_edge::event::{EdgeEvent, SensorProblem};
use rsh_edge::keys::PrivateKey;
use rsh_edge::kill::{Identity, KILL_SWITCH_KIND, KillStatus, KillSwitches};
use rsh_edge::sensor::{CaptureOutcome, SensorCore, Withheld};
use rsh_edge::tunnel::TunnelState;
use serde_json::{Value, json};

const A: [u8; 4] = [198, 51, 100, 20];
const B: [u8; 4] = [198, 51, 100, 66];
const D: [u8; 4] = [198, 51, 100, 99];

fn sk() -> SigningKey {
    SigningKey::from_bytes(&[42u8; 32])
}

fn start_time() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_800_000_000)
}

fn control(state_file: Option<PathBuf>) -> ControlConfig {
    let public: String = sk()
        .verifying_key()
        .to_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    ControlConfig {
        url: "https://control.example/api/v1/nodes/desired-state".into(),
        trusted_keys: BTreeMap::from([("k".to_owned(), public)]),
        token_file: "/nonexistent".into(),
        state_file,
        max_age_secs: 0,
        max_clock_skew_secs: 300,
        ca_file: None,
        interval_secs: 60,
        timeout_secs: 5,
        max_document_bytes: 64 * 1024,
        apply_grace_secs: 60,
        kill_url: None,
        kill_state_file: None,
        kill_interval_secs: 15,
        kill_max_age_secs: 300,
        kill_warn_secs: 300,
        kill_current_secs: 300,
    }
}

/// A desired state giving this sensor `decoys` (id, address).
fn desired(w: &World, generation: u64, decoys: &[(&str, &str)]) -> Vec<u8> {
    let addresses: Vec<&str> = decoys.iter().map(|(_, a)| *a).collect();
    let decoys: Vec<Value> = decoys
        .iter()
        .map(|(id, a)| {
            json!({"id": id, "addresses": [a], "sensor_group": "dmz", "lifecycle": "active"})
        })
        .collect();
    let state = json!({
        "generation": generation,
        "issued_at": "2027-01-15T07:59:00Z",
        "decoys": decoys,
        "sensors": [{"id": "sns_1", "group": "dmz", "addresses": addresses, "state": "active",
            "tunnel_public_key": w.sensor_key.public_key().to_base64()}],
        "farm_nodes": [{"name": "farm-a", "state": "active"}],
    });
    sign_document(DESIRED_STATE_KIND, state.to_string(), &sk(), "k")
}

fn controller(w: &World, state: Option<&Path>) -> Controller {
    Controller::new(
        &control(state.map(Path::to_owned)),
        w.sensor.config().clone(),
        w.sensor_key.public_key(),
    )
    .unwrap()
}

/// As the runtime does it: accept, apply with grace when it widens, record.
fn pull(w: &mut World, c: &mut Controller, bytes: &[u8]) -> bool {
    let now = w.env.now();
    let Ok(Some(ch)) = c.accept(bytes, w.sensor.config(), w.sensor.config_version(), now) else {
        return false;
    };
    let grace = ch.widens.then(|| Duration::from_secs(60));
    w.sensor
        .apply_change(ch.candidate, ch.generation, grace)
        .unwrap();
    let _ = c.applied(ch.generation, bytes);
    true
}

fn syn(dst: [u8; 4]) -> Vec<u8> {
    ipv4(ATTACKER4, dst, 6, 64, 1, 0, &[], &tcp_syn(1, 2))
}

fn captures(w: &mut World, dst: [u8; 4]) -> bool {
    w.capture(&syn(dst)) != CaptureOutcome::NotDecoy
}

fn run(w: &mut World, secs: u64) {
    for _ in 0..secs * 10 {
        w.step(Duration::from_millis(100));
    }
}

/// Nothing gets through, handshakes included.
fn cut(w: &mut World) {
    w.link.mtu = 0;
    w.link.fragments = false;
}

fn rolled_back(w: &World) -> bool {
    w.s_obs
        .events()
        .iter()
        .any(|e| matches!(e, EdgeEvent::ConfigRolledBack { .. }))
}

fn established() -> World {
    let mut w = World::new(LinkProfile::clean());
    w.establish();
    w
}

// ------------------------------------------------------------------------------ rollback

#[test]
fn a_rollback_never_brings_back_a_withdrawn_address() {
    let mut w = established();
    assert!(captures(&mut w, A));
    cut(&mut w);
    run(&mut w, 100);
    assert_ne!(w.sensor.nodes()[0].state, TunnelState::Up);
    let mut c = controller(&w, None);
    // Withdraws .20, keeps .66, adds .99.
    let d = desired(
        &w,
        8,
        &[("dcy_b", "198.51.100.66"), ("dcy_d", "198.51.100.99")],
    );
    assert!(pull(&mut w, &mut c, &d));
    assert!(!captures(&mut w, A));
    run(&mut w, 90);
    assert!(rolled_back(&w), "the widening was not confirmed");
    assert_eq!(w.sensor.config_version(), 0);
    assert!(!captures(&mut w, A), "a withdrawn address came back");
    assert!(!captures(&mut w, D), "the added address went");
    assert!(captures(&mut w, B), "what both had stays");
    // The farm comes back: still nothing for the withdrawn one.
    w.link = LinkProfile::clean();
    run(&mut w, 60);
    assert!(!captures(&mut w, A));
}

#[test]
fn a_withdrawal_during_a_trial_survives_its_rollback() {
    let mut w = established();
    cut(&mut w);
    let mut c = controller(&w, None);
    let first = desired(
        &w,
        8,
        &[
            ("dcy_a", "198.51.100.20"),
            ("dcy_b", "198.51.100.66"),
            ("dcy_d", "198.51.100.99"),
        ],
    );
    assert!(pull(&mut w, &mut c, &first));
    run(&mut w, 30);
    // A narrowing document while the first is on trial.
    let second = desired(
        &w,
        9,
        &[("dcy_b", "198.51.100.66"), ("dcy_d", "198.51.100.99")],
    );
    assert!(pull(&mut w, &mut c, &second));
    run(&mut w, 60);
    assert!(
        rolled_back(&w),
        "the trial goes on across a narrowing change"
    );
    assert!(!captures(&mut w, A));
    assert!(captures(&mut w, B));
}

#[test]
fn a_change_that_cuts_the_tunnel_is_rolled_back() {
    let mut w = established();
    let mut c = controller(&w, None);
    let d = desired(
        &w,
        8,
        &[("dcy_a", "198.51.100.20"), ("dcy_d", "198.51.100.99")],
    );
    assert!(pull(&mut w, &mut c, &d));
    // From this instant nothing gets through, while the tunnel still counts as up.
    cut(&mut w);
    run(&mut w, 90);
    assert!(rolled_back(&w));
    assert_eq!(w.sensor.config_version(), 0);
}

#[test]
fn a_heartbeat_sent_before_the_change_does_not_confirm_it() {
    let mut w = established();
    let mut c = controller(&w, None);
    // A heartbeat is on its way when the change arrives.
    w.env.advance(Duration::from_secs(11));
    let _ = w.sensor.on_tick(&mut w.s_io);
    assert!(!w.s_io.out.is_empty());
    let d = desired(
        &w,
        8,
        &[("dcy_a", "198.51.100.20"), ("dcy_d", "198.51.100.99")],
    );
    assert!(pull(&mut w, &mut c, &d));
    // Delivered and acknowledged; then the link goes.
    w.pump();
    cut(&mut w);
    run(&mut w, 90);
    assert!(rolled_back(&w));
}

#[test]
fn a_change_with_a_working_tunnel_is_confirmed() {
    let mut w = established();
    let mut c = controller(&w, None);
    let d = desired(
        &w,
        8,
        &[("dcy_a", "198.51.100.20"), ("dcy_d", "198.51.100.99")],
    );
    assert!(pull(&mut w, &mut c, &d));
    run(&mut w, 5);
    cut(&mut w);
    run(&mut w, 200);
    assert!(!rolled_back(&w));
    assert_eq!(w.sensor.config_version(), 8);
}

#[test]
fn a_document_cannot_take_the_sensors_own_network() {
    let w = established();
    let mut c = controller(&w, None);
    let own = [
        SENSOR_ADDR.rsplit_once(':').unwrap().0,
        "192.168.1.1",
        "10.0.0.53",
        "fd00::53",
    ];
    c.set_host_addresses(own.iter().map(|a| a.parse().unwrap()).collect());
    let mut decoys: Vec<(&str, &str)> = own.iter().map(|a| ("dcy_x", *a)).collect();
    decoys.push(("dcy_d", "198.51.100.99"));
    let ch = c
        .accept(&desired(&w, 9, &decoys), w.sensor.config(), 0, start_time())
        .unwrap()
        .unwrap();
    assert_eq!(
        ch.candidate.decoys,
        ["198.51.100.99/32".parse::<IpNet>().unwrap()]
    );
    assert_eq!(ch.notes.len(), own.len(), "{:?}", ch.notes);
}

// ------------------------------------------------------------------------------ state file

#[test]
fn losing_the_state_file_does_not_lower_the_generation() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("desired.json");
    let w = established();
    let mut c = controller(&w, Some(&path));
    let newer = desired(&w, 9, &[("dcy_d", "198.51.100.99")]);
    let older = desired(&w, 3, &[("dcy_a", "198.51.100.20")]);
    c.applied(9, &newer).unwrap();
    for stored in [None, Some(&older)] {
        match stored {
            None => std::fs::remove_file(&path).unwrap(),
            Some(o) => std::fs::write(&path, o).unwrap(),
        }
        let mut again = controller(&w, Some(&path));
        match again.initial(start_time()) {
            Initial::Waiting(ch) | Initial::Withdrawn(ch, _) => {
                assert!(ch.candidate.decoys.is_empty());
            }
            Initial::Restored(..) => panic!("an old document was taken up"),
        }
        assert!(matches!(
            again.accept(&older, w.sensor.config(), 0, start_time()),
            Err(ControlError::Stale {
                got: 3,
                accepted: 9
            })
        ));
        assert!(
            again
                .accept(&newer, w.sensor.config(), 0, start_time())
                .unwrap()
                .is_some()
        );
    }
}

#[test]
fn a_write_that_fails_is_tried_again() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("desired.json");
    let mut w = established();
    let mut c = controller(&w, Some(&path));
    let first = desired(
        &w,
        7,
        &[("dcy_a", "198.51.100.20"), ("dcy_d", "198.51.100.99")],
    );
    assert!(pull(&mut w, &mut c, &first));
    assert!(!c.unsaved());
    // A directory in the way of the file (also for a test run as root).
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir_all(path.join("in-the-way")).unwrap();
    let second = desired(&w, 8, &[("dcy_d", "198.51.100.99")]);
    assert!(pull(&mut w, &mut c, &second));
    assert!(c.unsaved());
    assert!(c.retry_save().is_err());
    std::fs::remove_dir_all(&path).unwrap();
    // The disk is fine again; the same document is pulled at every interval.
    assert!(!pull(&mut w, &mut c, &second));
    assert!(!c.unsaved());
    let mut restarted = controller(&w, Some(&path));
    let Initial::Restored(ch, _) = restarted.initial(start_time()) else {
        panic!("not restored");
    };
    assert_eq!(ch.generation, 8);
}

// ------------------------------------------------------------------------------ kill list

struct Kill {
    switches: KillSwitches,
    identity: Identity,
}

fn issued(w: &World, ago: Duration) -> String {
    let secs = w
        .env
        .now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .saturating_sub(ago)
        .as_secs();
    time::OffsetDateTime::from_unix_timestamp(secs as i64)
        .unwrap()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap()
}

/// A list signed `ago` seconds ago: (switch id, scope, target).
fn list(w: &World, generation: u64, ago: u64, engaged: &[(&str, &str, &str)]) -> Vec<u8> {
    let engaged: Vec<Value> = engaged
        .iter()
        .map(|(id, scope, target)| {
            if target.is_empty() {
                json!({"id": id, "scope": scope})
            } else {
                json!({"id": id, "scope": scope, "target": target})
            }
        })
        .collect();
    let body = json!({
        "generation": generation,
        "issued_at": issued(w, Duration::from_secs(ago)),
        "engaged": engaged,
    });
    sign_document(KILL_SWITCH_KIND, body.to_string(), &sk(), "k")
}

impl Kill {
    fn new(state: Option<&Path>) -> Self {
        let mut identity = Identity {
            local_id: "edge-test-1".into(),
            sensor_id: Some("sns_1".into()),
            group: Some("dmz".into()),
            decoys: BTreeMap::new(),
        };
        identity
            .decoys
            .insert("dcy_a".into(), [IpAddr::from(A)].into());
        identity
            .decoys
            .insert("dcy_b".into(), [IpAddr::from(B)].into());
        let mut cfg = control(state.map(Path::to_owned));
        cfg.kill_state_file = state.map(|s| s.with_extension("kill"));
        Self {
            switches: KillSwitches::new(&cfg).unwrap(),
            identity,
        }
    }

    fn give(&mut self, w: &World, bytes: &[u8]) -> Result<(), ControlError> {
        self.switches.accept(bytes, w.env.now(), w.env.monotonic())
    }

    fn withheld(&self, w: &World) -> Withheld {
        self.switches.withheld(&self.identity, w.env.monotonic())
    }

    fn enforce(&self, w: &mut World) {
        let withheld = self.withheld(w);
        w.sensor.withhold(withheld);
    }

    fn dark(&self, w: &World) -> bool {
        self.withheld(w).dark.is_some()
    }
}

#[test]
fn a_killed_decoy_is_not_captured_and_nothing_is_sent_for_it() {
    let mut w = established();
    let mut k = Kill::new(None);
    k.give(&w, &list(&w, 1, 0, &[])).unwrap();
    k.enforce(&mut w);
    assert!(captures(&mut w, A) && captures(&mut w, B));
    k.give(&w, &list(&w, 2, 0, &[("s1", "decoy", "dcy_a")]))
        .unwrap();
    k.enforce(&mut w);
    assert!(!captures(&mut w, A), "killed");
    assert!(captures(&mut w, B));
    let injected = w.s_io.injected.len();
    let _ = w.hub_send(&swap_addresses(&syn(A)));
    assert_eq!(
        w.s_io.injected.len(),
        injected,
        "a reply for a killed decoy"
    );
    // Released by a newer list.
    k.give(&w, &list(&w, 3, 0, &[])).unwrap();
    k.enforce(&mut w);
    assert!(captures(&mut w, A));
}

#[test]
fn a_switch_on_everything_the_sensor_or_its_group_withdraws_everything() {
    let mut w = established();
    for (scope, target, everything) in [
        ("global", "", true),
        ("sensor", "sns_1", true),
        ("sensor", "edge-test-1", true),
        ("sensor", "sns_2", false),
        ("sensor_group", "dmz", true),
        ("sensor_group", "lan", false),
        ("decoy", "dcy_zz", false),
        ("session", "ses_1", false),
        ("twin_farm", "", false),
    ] {
        let mut k = Kill::new(None);
        k.give(&w, &list(&w, 1, 0, &[("s", scope, target)]))
            .unwrap();
        k.enforce(&mut w);
        assert_eq!(!captures(&mut w, A), everything, "{scope} {target}");
        assert_eq!(!captures(&mut w, B), everything, "{scope} {target}");
    }
}

#[test]
fn a_rollback_does_not_undo_a_kill() {
    let mut w = established();
    let mut k = Kill::new(None);
    k.give(&w, &list(&w, 1, 0, &[("s1", "decoy", "dcy_a")]))
        .unwrap();
    k.enforce(&mut w);
    cut(&mut w);
    let mut c = controller(&w, None);
    let d = desired(
        &w,
        8,
        &[
            ("dcy_a", "198.51.100.20"),
            ("dcy_b", "198.51.100.66"),
            ("dcy_d", "198.51.100.99"),
        ],
    );
    assert!(pull(&mut w, &mut c, &d));
    run(&mut w, 90);
    assert!(rolled_back(&w));
    assert!(!captures(&mut w, A));
}

#[test]
fn no_list_that_is_missing_old_or_forged_lifts_a_kill() {
    let w = established();
    let mut k = Kill::new(None);
    assert!(k.dark(&w), "nothing received yet");
    k.give(&w, &list(&w, 5, 0, &[("s1", "decoy", "dcy_a")]))
        .unwrap();
    let killed: std::collections::BTreeSet<IpAddr> = [IpAddr::from(A)].into();
    assert_eq!(k.withheld(&w).addresses, killed);
    let forged = sign_document(
        KILL_SWITCH_KIND,
        json!({"generation": 9, "issued_at": issued(&w, Duration::ZERO), "engaged": []})
            .to_string(),
        &SigningKey::from_bytes(&[1; 32]),
        "k",
    );
    let other_kind = sign_document(
        DESIRED_STATE_KIND,
        json!({"generation": 9, "issued_at": issued(&w, Duration::ZERO), "engaged": []})
            .to_string(),
        &sk(),
        "k",
    );
    let without_switches = sign_document(
        KILL_SWITCH_KIND,
        json!({"generation": 9, "issued_at": issued(&w, Duration::ZERO)}).to_string(),
        &sk(),
        "k",
    );
    for (name, document) in [
        ("garbage", b"{}".to_vec()),
        ("truncated", list(&w, 9, 0, &[])[1..].to_vec()),
        ("another key", forged),
        ("another kind", other_kind),
        ("no switches field", without_switches),
        ("older", list(&w, 4, 0, &[])),
        ("newer but old", list(&w, 9, 3600, &[])),
        ("same generation, fewer", list(&w, 5, 0, &[])),
        ("from the future", {
            let body = json!({"generation": 9, "issued_at": "2030-01-01T00:00:00Z",
                "engaged": []});
            sign_document(KILL_SWITCH_KIND, body.to_string(), &sk(), "k")
        }),
    ] {
        assert!(k.give(&w, &document).is_err(), "{name}");
        assert_eq!(k.withheld(&w).addresses, killed, "{name}");
    }
    k.switches
        .fetch_failed(&ControlError::Fetch("refused".into()));
    assert_eq!(k.withheld(&w).addresses, killed);
    // A list that cannot replace the applied one still adds its switches.
    assert!(
        k.give(&w, &list(&w, 2, 0, &[("s2", "decoy", "dcy_b")]))
            .is_err()
    );
    assert_eq!(k.withheld(&w).addresses.len(), 2);
    k.give(&w, &list(&w, 10, 0, &[])).unwrap();
    assert_eq!(k.withheld(&w), Withheld::default());
}

#[test]
fn a_pre_shared_key_out_of_reach_does_not_keep_a_document_from_applying() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let psk = dir.path().join("psk");
    std::fs::write(&psk, "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=").unwrap();
    std::fs::set_permissions(&psk, std::fs::Permissions::from_mode(0o600)).unwrap();
    let w = World::new(LinkProfile::clean());
    let mut cfg = w.sensor.config().clone();
    let other = PrivateKey::generate(&*w.env);
    cfg.farm_nodes
        .push(node("farm-b", "192.0.2.11:51820", &other));
    for n in &mut cfg.farm_nodes {
        n.preshared_key_file = Some(psk.clone());
    }
    let mut core = SensorCore::new(
        cfg.clone(),
        w.sensor_key.clone(),
        w.env.clone(),
        w.s_obs.clone(),
    )
    .unwrap();
    // The identity switch: the file, root's, can no longer be read.
    std::fs::remove_file(&psk).unwrap();
    // One node leaves and comes back, then everything is withdrawn.
    let mut fewer = cfg.clone();
    fewer.farm_nodes.truncate(1);
    core.apply_change(fewer, 1, None).unwrap();
    core.apply_change(cfg.clone(), 2, None).unwrap();
    cfg.decoys.clear();
    cfg.claim = None;
    core.check_change(&cfg).unwrap();
    core.apply_change(cfg, 3, None).unwrap();
    assert!(core.capturing().is_empty());
}

#[test]
fn a_restored_control_plane_is_heard_and_lifts_nothing() {
    let w = established();
    let mut k = Kill::new(None);
    k.give(&w, &list(&w, 5000, 0, &[("s1", "decoy", "dcy_a")]))
        .unwrap();
    // A backup: the generation starts far behind and the switch is not in it.
    for generation in 100..200 {
        w.env.advance(Duration::from_secs(15));
        assert!(k.give(&w, &list(&w, generation, 0, &[])).is_err());
        let withheld = k.withheld(&w);
        assert_eq!(withheld.dark, None, "generation {generation}");
        assert!(withheld.addresses.contains(&IpAddr::from(A)), "released");
    }
    // A kill engaged now is applied.
    let _ = k.give(&w, &list(&w, 200, 0, &[("s2", "decoy", "dcy_b")]));
    assert_eq!(k.withheld(&w).addresses.len(), 2);
    // The same old list again and again is no sign of life.
    let replayed = list(&w, 201, 0, &[]);
    for _ in 0..19 {
        w.env.advance(Duration::from_secs(16));
        let _ = k.give(&w, &replayed);
    }
    assert!(k.dark(&w));
}

#[test]
fn a_switch_an_older_list_added_goes_only_with_a_newer_generation() {
    let w = established();
    let mut k = Kill::new(None);
    k.give(&w, &list(&w, 5, 0, &[])).unwrap();
    assert!(
        k.give(&w, &list(&w, 4, 0, &[("s1", "decoy", "dcy_a")]))
            .is_err()
    );
    assert_eq!(k.withheld(&w).addresses.len(), 1);
    // The same generation signed again says nothing new about it.
    w.env.advance(Duration::from_secs(30));
    k.give(&w, &list(&w, 5, 0, &[])).unwrap();
    assert_eq!(k.withheld(&w).addresses.len(), 1, "released");
    k.give(&w, &list(&w, 6, 0, &[])).unwrap();
    assert!(k.withheld(&w).addresses.is_empty());
}

#[test]
fn a_wall_clock_set_back_does_not_keep_an_old_list_young() {
    let w = established();
    let mut k = Kill::new(None);
    let only = list(&w, 1, 0, &[]);
    k.give(&w, &only).unwrap();
    let wall = w.env.now();
    w.env.advance(Duration::from_secs(301));
    // The same list again, to a wall clock that says no time has passed.
    let _ = k.switches.accept(&only, wall, w.env.monotonic());
    assert!(k.dark(&w), "five minutes without a list");
}

#[test]
fn a_scope_this_sensor_does_not_know_stops_it() {
    let w = established();
    let mut k = Kill::new(None);
    k.give(&w, &list(&w, 1, 0, &[("s1", "rack", "r1")]))
        .unwrap();
    assert!(k.dark(&w));
    k.give(&w, &list(&w, 2, 0, &[])).unwrap();
    assert!(!k.dark(&w));
}

#[test]
fn a_sensor_that_cannot_hear_a_kill_goes_dark() {
    let mut w = established();
    let mut k = Kill::new(None);
    let ok = list(&w, 1, 0, &[]);
    k.give(&w, &ok).unwrap();
    assert!(!k.dark(&w));
    w.env.advance(Duration::from_secs(299));
    assert!(!k.dark(&w));
    w.env.advance(Duration::from_secs(2));
    let why = k.withheld(&w).dark.unwrap();
    assert!(why.contains("300 s"), "{why}");
    assert_eq!(k.switches.status(w.env.monotonic()), KillStatus::Stale);
    k.enforce(&mut w);
    assert!(!captures(&mut w, A) && !captures(&mut w, B));
    // The same list once more, signed long ago, is not a sign of life.
    assert!(k.give(&w, &ok).is_err());
    assert!(k.dark(&w));
    k.give(&w, &list(&w, 1, 0, &[])).unwrap();
    assert!(!k.dark(&w), "a current list brings it back");
}

/// Only a signed list says anything: whatever else comes back changes nothing.
#[test]
fn an_answer_that_is_not_a_signed_list_changes_nothing() {
    let w = established();
    let mut k = Kill::new(None);
    k.give(&w, &list(&w, 1, 0, &[("s1", "decoy", "dcy_a")]))
        .unwrap();
    let before = k.withheld(&w);
    for round in 0..30 {
        w.env.advance(Duration::from_secs(9));
        for status in [204, 301, 302, 401, 403, 404, 410, 429, 500, 502, 503] {
            k.switches.fetch_failed(&ControlError::Status(status));
        }
        k.switches
            .fetch_failed(&ControlError::Fetch("connection refused".into()));
        for body in [
            &b""[..],
            b"<!DOCTYPE html><html><body>Sign in to the guest network</body></html>",
            b"{\"engaged\": []}",
        ] {
            assert!(k.give(&w, body).is_err());
        }
        assert_eq!(k.withheld(&w), before, "round {round}");
    }
    // 270 s of nothing but that; only the age ends it.
    w.env.advance(Duration::from_secs(31));
    assert!(k.dark(&w));
    assert!(k.withheld(&w).addresses.contains(&IpAddr::from(A)));
}

/// The defaults, as an operator who sets nothing has them.
fn with_defaults(state: Option<&Path>) -> Kill {
    let mut k = Kill::new(state);
    let minimal = format!(
        "url: \"https://c.example/d\"\ntrusted_keys: {{k: \"{}\"}}\ntoken_file: /t\n",
        control(None).trusted_keys["k"]
    );
    let mut cfg: ControlConfig = serde_yaml_ng::from_str(&minimal).unwrap();
    cfg.kill_state_file = state.map(|s| s.with_extension("kill"));
    k.switches = KillSwitches::new(&cfg).unwrap();
    k
}

/// docs/01: a control-plane outage does not take decoys down.
#[test]
fn an_outage_is_reported_early_and_ends_capture_only_after_a_day() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("desired.json");
    let w = established();
    let mut k = with_defaults(Some(&path));
    k.give(&w, &list(&w, 1, 0, &[("s1", "decoy", "dcy_a")]))
        .unwrap();
    let problems = |k: &Kill| {
        k.switches
            .problems(&k.withheld(&w), false, w.env.monotonic())
    };
    w.env.advance(Duration::from_secs(299));
    assert_eq!(problems(&k), [SensorProblem::Killed]);
    assert!(!k.switches.overdue(w.env.monotonic()));
    w.env.advance(Duration::from_secs(2));
    assert_eq!(
        problems(&k),
        [SensorProblem::Killed, SensorProblem::KillList]
    );
    assert!(k.switches.overdue(w.env.monotonic()));
    assert!(!k.dark(&w));
    // Half a day later the sensor restarts: it runs on under the stored list.
    w.env.advance(Duration::from_secs(43_200));
    let mut k = with_defaults(Some(&path));
    k.switches.restore(w.env.now(), w.env.monotonic()).unwrap();
    assert!(!k.dark(&w));
    assert_eq!(k.withheld(&w).addresses, [IpAddr::from(A)].into());
    // What is current enough to release is not what is young enough to run on: a list
    // signed hours ago releases nothing, though it is newer.
    assert!(k.give(&w, &list(&w, 2, 20_000, &[])).is_err());
    assert!(
        k.withheld(&w).addresses.contains(&IpAddr::from(A)),
        "released"
    );
    assert!(!k.dark(&w));
    // Heard 20 000 s ago now: that is when the day is counted from.
    w.env.advance(Duration::from_secs(86_400 - 20_000 - 1));
    assert!(!k.dark(&w));
    w.env.advance(Duration::from_secs(2));
    let why = k.withheld(&w).dark.unwrap();
    assert!(why.contains("86400 s"), "{why}");
}

/// A list signed now by the control plane, seen by a sensor whose clock is `off` seconds
/// wrong.
fn give_off(w: &World, k: &mut Kill, document: &[u8], off: i64) -> Result<(), ControlError> {
    let now = w.env.now();
    let wall = if off < 0 {
        now - Duration::from_secs(off.unsigned_abs())
    } else {
        now + Duration::from_secs(off.unsigned_abs())
    };
    k.switches.accept(document, wall, w.env.monotonic())
}

#[test]
fn a_clock_off_by_minutes_does_not_stop_the_sensor() {
    for off in [-3000, -600, -301, 301, 600, 3000] {
        let w = established();
        let mut k = with_defaults(None);
        let first = list(&w, 1, 0, &[("s1", "decoy", "dcy_a")]);
        let _ = give_off(&w, &mut k, &first, off);
        assert!(!k.dark(&w), "{off}: {:?}", k.withheld(&w).dark);
        assert_eq!(k.withheld(&w).addresses.len(), 1, "{off}");
        // The control plane signs again: from here lists are compared with each other.
        for _ in 0..40 {
            w.env.advance(Duration::from_secs(30));
            give_off(
                &w,
                &mut k,
                &list(&w, 1, 0, &[("s1", "decoy", "dcy_a")]),
                off,
            )
            .unwrap();
        }
        // A list signed before those, replayed, releases nothing.
        let old = list(&w, 2, 900, &[]);
        assert!(give_off(&w, &mut k, &old, off).is_err(), "{off}");
        assert_eq!(
            k.withheld(&w).addresses.len(),
            1,
            "{off}: released by a replay"
        );
        // A release goes through.
        give_off(&w, &mut k, &list(&w, 3, 0, &[]), off).unwrap();
        assert!(k.withheld(&w).addresses.is_empty(), "{off}");
    }
}

/// Lists recorded earlier and played back at their own pace look like a signer at work. The
/// sensor's clock tells them apart, as far as it can be trusted.
#[test]
fn recorded_lists_played_back_are_not_current() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("desired.json");
    let w = established();
    let mut k = with_defaults(Some(&path));
    k.give(&w, &list(&w, 9, 0, &[("s1", "decoy", "dcy_a")]))
        .unwrap();
    // The switch was released (10) and engaged again (11) while the sensor was off.
    let mut recorded = Vec::new();
    for _ in 0..20 {
        w.env.advance(Duration::from_secs(30));
        recorded.push(list(&w, 10, 0, &[]));
    }
    w.env.advance(Duration::from_secs(20 * 3600));
    let mut k = with_defaults(Some(&path));
    k.switches.restore(w.env.now(), w.env.monotonic()).unwrap();
    for document in &recorded {
        w.env.advance(Duration::from_secs(30));
        assert!(k.give(&w, document).is_err());
        assert_eq!(k.withheld(&w).addresses.len(), 1, "released by a recording");
    }
    // Nor do they keep the sensor alive: a day after they were signed, give or take the
    // clock error tolerated, it is dark.
    w.env.advance(Duration::from_secs(4 * 3600 + 3600 + 60));
    assert!(k.dark(&w));
    // The control plane itself brings it back.
    k.give(&w, &list(&w, 12, 0, &[])).unwrap();
    assert!(!k.dark(&w));
}

/// A sensor whose clock is further off than tolerated: a kill still applies, whichever way
/// the clock is wrong; a release waits until the clock is right.
#[test]
fn a_clock_off_by_hours_delays_releases_and_never_a_kill() {
    for off in [-1_000_000, -7200, -3700, 7200, 80_000] {
        let w = established();
        let mut k = with_defaults(None);
        for _ in 0..5 {
            w.env.advance(Duration::from_secs(30));
            k.give(&w, &list(&w, 1, 0, &[])).unwrap();
        }
        // The clock is set wrong while the sensor runs.
        w.env.advance(Duration::from_secs(30));
        let kill = list(&w, 2, 0, &[("s1", "decoy", "dcy_a")]);
        assert!(give_off(&w, &mut k, &kill, off).is_err(), "{off}");
        assert_eq!(k.withheld(&w).addresses.len(), 1, "{off}: not applied");
        assert!(!k.dark(&w), "{off}");
        w.env.advance(Duration::from_secs(30));
        assert!(give_off(&w, &mut k, &list(&w, 3, 0, &[]), off).is_err());
        assert_eq!(k.withheld(&w).addresses.len(), 1, "{off}: released");
        // Set right again.
        w.env.advance(Duration::from_secs(30));
        k.give(&w, &list(&w, 3, 0, &[])).unwrap();
        assert!(k.withheld(&w).addresses.is_empty(), "{off}");
    }
    // Dated ahead and of an older generation it adds nothing: that may be a recording.
    let w = established();
    let mut k = with_defaults(None);
    k.give(&w, &list(&w, 5, 0, &[])).unwrap();
    let old = list(&w, 4, 0, &[("s1", "decoy", "dcy_a")]);
    assert!(give_off(&w, &mut k, &old, -7200).is_err());
    assert!(k.withheld(&w).addresses.is_empty());
}

/// The control plane's clock was fast and is put right, or the sensor's runs a little fast:
/// lists become current again without a restart of the sensor.
#[test]
fn a_corrected_signer_and_a_drifting_clock_are_followed() {
    let w = established();
    let mut k = with_defaults(None);
    let fast = w.env.now() + Duration::from_secs(1200);
    let wall = |at: SystemTime, secs: u64| at + Duration::from_secs(secs);
    let start = w.env.monotonic();
    let signed = |at: SystemTime, generation: u64, engaged: Value| {
        let secs = at.duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;
        let issued_at = time::OffsetDateTime::from_unix_timestamp(secs)
            .unwrap()
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap();
        let body = json!({"generation": generation, "issued_at": issued_at, "engaged": engaged});
        sign_document(KILL_SWITCH_KIND, body.to_string(), &sk(), "k")
    };
    let engaged = json!([{"id": "s1", "scope": "decoy", "target": "dcy_a"}]);
    let right = w.env.now();
    for t in (0..600).step_by(30) {
        let mono = start + Duration::from_secs(t);
        let _ = k.switches.accept(
            &signed(wall(fast, t), 1, engaged.clone()),
            wall(right, t),
            mono,
        );
    }
    let mut released = None;
    for t in (600..3 * 86_400).step_by(600) {
        let mono = start + Duration::from_secs(t);
        let list = signed(wall(right, t), 2, json!([]));
        if k.switches.accept(&list, wall(right, t), mono).is_ok() {
            released = released.or(Some(t));
        }
        assert!(k.switches.withheld(&k.identity, mono).dark.is_none(), "{t}");
    }
    assert!(released.is_some(), "never current again");

    // 100 ppm, half a year.
    let mut k = with_defaults(None);
    for t in (0..180 * 86_400).step_by(3600) {
        let mono = start + Duration::from_secs(t + t / 10_000);
        let list = signed(wall(right, t), 1, json!([]));
        k.switches.accept(&list, wall(right, t), mono).unwrap();
    }
}

/// The same list served again and again is not a sign of life, whatever the clock says.
#[test]
fn a_replayed_list_ages_on_a_skewed_clock_too() {
    // A clock that is ahead counts the list that much older from the start.
    for (off, lives) in [(-3000, 86_400), (0, 86_400), (600, 85_800)] {
        let w = established();
        let mut k = with_defaults(None);
        let only = list(&w, 1, 0, &[]);
        let _ = give_off(&w, &mut k, &only, off);
        for _ in 0..23 {
            w.env.advance(Duration::from_secs(3600));
            let _ = give_off(&w, &mut k, &only, off);
        }
        w.env.advance(Duration::from_secs(lives - 23 * 3600 - 2));
        assert!(!k.dark(&w), "{off}");
        w.env.advance(Duration::from_secs(3));
        assert!(k.dark(&w), "{off}");
    }
}

/// After a restart the stored list is aged by the wall clock, the one there is.
#[test]
fn a_restart_with_a_wrong_clock() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("desired.json");
    let w = established();
    let mut k = with_defaults(Some(&path));
    k.give(&w, &list(&w, 1, 0, &[])).unwrap();
    let restart = |off: i64| {
        let mut k = with_defaults(Some(&path));
        let now = w.env.now();
        let wall = if off < 0 {
            now - Duration::from_secs(off.unsigned_abs())
        } else {
            now + Duration::from_secs(off.unsigned_abs())
        };
        k.switches.restore(wall, w.env.monotonic()).unwrap();
        k
    };
    for off in [-3600, -600, 0, 600, 86_000] {
        assert!(!restart(off).dark(&w), "{off}");
    }
    // A clock that lost the date: the age of the list cannot be told.
    for off in [-4000, -1_000_000_000, 90_000] {
        assert!(restart(off).dark(&w), "{off}");
    }
    let mut k = restart(-1_000_000_000);
    // The stored list once more is not news; what is signed later is.
    let _ = k.give(&w, &list(&w, 1, 0, &[]));
    assert!(k.dark(&w));
    w.env.advance(Duration::from_secs(1));
    k.give(&w, &list(&w, 1, 0, &[])).unwrap();
    assert!(!k.dark(&w));
}

/// What was heard counts after a restart too, though it was not the list applied.
#[test]
fn a_restored_control_plane_is_remembered_as_heard() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("desired.json");
    let w = established();
    let mut k = with_defaults(Some(&path));
    k.give(&w, &list(&w, 9, 0, &[])).unwrap();
    // Restored from a backup, it signs an older generation from now on, for 25 hours.
    for _ in 0..25 * 60 {
        w.env.advance(Duration::from_secs(60));
        assert!(k.give(&w, &list(&w, 5, 0, &[])).is_err());
    }
    // It goes away, and the sensor restarts.
    let restart = |w: &World| {
        let mut k = with_defaults(Some(&path));
        k.switches.restore(w.env.now(), w.env.monotonic()).unwrap();
        k
    };
    w.env.advance(Duration::from_secs(60));
    assert!(!restart(&w).dark(&w), "heard a minute ago");
    assert_eq!(restart(&w).switches.generation(), 9);
    w.env.advance(Duration::from_secs(86_400));
    assert!(restart(&w).dark(&w));
}

/// A machine that starts with the same wrong time after every power cut still counts the
/// time it ran without a list.
#[test]
fn a_clock_that_starts_over_at_every_restart_does_not_stop_the_count() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("desired.json");
    let w = established();
    let mut k = with_defaults(Some(&path));
    let wall = w.env.now();
    k.give(&w, &list(&w, 1, 0, &[])).unwrap();
    let mut hours = 0;
    while !k.dark(&w) {
        assert!(hours < 30, "still capturing after {hours} h");
        // Ten hours a run; the runtime looks for a due write every five seconds.
        for _ in 0..10 * 60 {
            w.env.advance(Duration::from_secs(60));
            k.switches.save_due(w.env.monotonic()).unwrap();
        }
        hours += 10;
        k = with_defaults(Some(&path));
        k.switches.restore(wall, w.env.monotonic()).unwrap();
    }
    assert_eq!(hours, 30, "dark before its time");
}

/// Lists that release nothing: which of them add, and what the sensor says about it.
#[test]
fn a_list_that_may_not_release_adds_only_if_it_is_new() {
    let w = established();
    let problem = |k: &Kill| {
        let withheld = k.withheld(&w);
        k.switches
            .problems(&withheld, false, w.env.monotonic())
            .contains(&rsh_edge::event::SensorProblem::KillList)
    };
    let mut k = with_defaults(None);
    k.give(&w, &list(&w, 5, 0, &[])).unwrap();
    assert!(!problem(&k));
    // The applied generation with other switches: a control plane contradicting itself.
    assert!(
        k.give(&w, &list(&w, 5, 0, &[("s1", "decoy", "dcy_a")]))
            .is_err()
    );
    assert_eq!(k.withheld(&w).addresses.len(), 1);
    assert!(problem(&k), "a contradiction goes unreported");

    // A recorded list of an older generation: its kills are over.
    let mut k = with_defaults(None);
    k.give(&w, &list(&w, 5, 0, &[])).unwrap();
    let old = list(&w, 4, 1000, &[("s1", "decoy", "dcy_a")]);
    assert!(k.give(&w, &old).is_err());
    assert!(k.withheld(&w).addresses.is_empty(), "an old kill is back");
    // Signed a moment ago it is a control plane restored from a backup, and its kills hold.
    let restored = list(&w, 4, 0, &[("s1", "decoy", "dcy_a")]);
    assert!(k.give(&w, &restored).is_err());
    assert_eq!(k.withheld(&w).addresses.len(), 1);
    assert!(problem(&k), "an older generation goes unreported");

    // A newer one that took long to arrive.
    let mut k = with_defaults(None);
    k.give(&w, &list(&w, 5, 2000, &[("s0", "decoy", "dcy_b")]))
        .unwrap_err();
    let late = list(&w, 6, 1000, &[("s1", "decoy", "dcy_a")]);
    assert!(k.give(&w, &late).is_err());
    assert_eq!(k.withheld(&w).addresses.len(), 2, "a late kill is ignored");
}

/// Lists handed over faster than they were signed are recordings, not a signer at work.
#[test]
fn lists_played_back_in_a_hurry_release_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("desired.json");
    let w = established();
    let mut k = with_defaults(Some(&path));
    k.give(&w, &list(&w, 9, 0, &[("s1", "decoy", "dcy_a")]))
        .unwrap();
    let mut k = with_defaults(Some(&path));
    k.switches.restore(w.env.now(), w.env.monotonic()).unwrap();
    for ago in [3000, 1000] {
        w.env.advance(Duration::from_secs(1));
        assert!(k.give(&w, &list(&w, 10, ago, &[])).is_err());
        assert_eq!(k.withheld(&w).addresses.len(), 1, "released, {ago} s old");
    }
}

/// The file says when the applied list was last signed, not when it first came.
#[test]
fn a_list_signed_again_is_dated_on_disk() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("desired.json");
    let w = established();
    let mut k = with_defaults(Some(&path));
    for _ in 0..30 {
        k.give(&w, &list(&w, 1, 0, &[])).unwrap();
        w.env.advance(Duration::from_secs(3600));
    }
    let mut k = with_defaults(Some(&path));
    k.switches.restore(w.env.now(), w.env.monotonic()).unwrap();
    assert!(!k.dark(&w), "heard an hour ago");
}

/// What the signer's clock was is not forgotten from one day to the next: a list that was on
/// its way for forty minutes is not current just because it is the first of a new period.
#[test]
fn a_late_list_is_late_on_the_second_day_too() {
    let w = established();
    let mut k = with_defaults(None);
    for _ in 0..288 {
        k.give(&w, &list(&w, 5, 0, &[("s1", "decoy", "dcy_a")]))
            .unwrap();
        w.env.advance(Duration::from_secs(300));
    }
    for _ in 0..4 {
        assert!(k.give(&w, &list(&w, 6, 2400, &[])).is_err());
        assert_eq!(k.withheld(&w).addresses.len(), 1, "released");
        w.env.advance(Duration::from_secs(1));
    }
}

/// A sensor that cannot tell how old its list is leaves what the file says of it alone.
#[test]
fn a_kill_taken_with_a_wrong_clock_does_not_make_the_list_younger() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("desired.json");
    let w = established();
    let mut k = with_defaults(Some(&path));
    let signed = w.env.now();
    k.give(&w, &list(&w, 5, 0, &[])).unwrap();
    w.env.advance(Duration::from_secs(20 * 3600));
    k.switches.save_due(w.env.monotonic()).unwrap();
    // Restarted with a clock two hours behind the list: a kill arrives, and is kept.
    let mut k = with_defaults(Some(&path));
    let behind = signed - Duration::from_secs(7200);
    k.switches.restore(behind, w.env.monotonic()).unwrap();
    assert!(k.dark(&w));
    let kill = list(&w, 6, 0, &[("s1", "decoy", "dcy_a")]);
    assert!(k.switches.accept(&kill, behind, w.env.monotonic()).is_err());
    // And again with one that says no time has passed.
    let mut k = with_defaults(Some(&path));
    k.switches.restore(signed, w.env.monotonic()).unwrap();
    assert_eq!(k.withheld(&w).addresses.len(), 1);
    assert!(!k.dark(&w));
    w.env.advance(Duration::from_secs(5 * 3600));
    assert!(k.dark(&w), "25 hours without a list");
}

/// More switches than there is room for stop everything, after a restart too; and two
/// switches that share an id are two.
#[test]
fn switches_that_do_not_fit_are_not_forgotten_at_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("desired.json");
    let w = established();
    let mut k = with_defaults(Some(&path));
    k.give(&w, &list(&w, 9, 0, &[])).unwrap();
    let twice = [("s", "decoy", "dcy_a"), ("s", "decoy", "dcy_b")];
    assert!(k.give(&w, &list(&w, 5, 0, &twice)).is_err());
    assert_eq!(k.withheld(&w).addresses.len(), 2);
    assert!(!k.dark(&w));
    let ids: Vec<String> = (0..20_001).map(|i| format!("ksw_{i:05}")).collect();
    let many: Vec<_> = ids.iter().map(|i| (i.as_str(), "decoy", "x")).collect();
    assert!(k.give(&w, &list(&w, 5, 0, &many)).is_err());
    assert!(k.dark(&w));
    let mut k = with_defaults(Some(&path));
    k.switches.restore(w.env.now(), w.env.monotonic()).unwrap();
    assert!(k.dark(&w), "forgotten at the restart");
    assert_eq!(k.withheld(&w).addresses.len(), 2);
}

/// A kill list of `bytes` of payload: switches as the control plane writes them.
fn long_list(w: &World, generation: u64, bytes: usize) -> (Vec<u8>, usize) {
    let mut engaged = vec![r#"{"id":"k-b","scope":"decoy","target":"dcy_b"}"#.to_owned()];
    let mut length = 100;
    for i in 0.. {
        let e = format!(r#"{{"id":"ksw_{i:032}","scope":"session","target":"ses_{i:032}"}}"#);
        if length + e.len() + 1 > bytes {
            break;
        }
        length += e.len() + 1;
        engaged.push(e);
    }
    let payload = format!(
        r#"{{"generation":{generation},"issued_at":"{}","engaged":[{}]}}"#,
        issued(w, Duration::ZERO),
        engaged.join(",")
    );
    let size = payload.len();
    (sign_document(KILL_SWITCH_KIND, payload, &sk(), "k"), size)
}

/// The control plane signs up to 8 MiB of payload.
#[test]
fn the_largest_list_the_control_plane_signs_is_read() {
    let w = established();
    let mut k = with_defaults(None);
    let (largest, payload) = long_list(&w, 7, 8 << 20);
    assert!(payload > (8 << 20) - 200 && payload <= 8 << 20, "{payload}");
    k.give(&w, &largest).unwrap();
    assert!(!k.dark(&w));
    assert_eq!(k.withheld(&w).addresses, [IpAddr::from(B)].into());
    // Heard as an older generation: what a sensor does not act on is not kept, and does not
    // fill the room for what it does.
    k.give(&w, &list(&w, 8, 0, &[])).unwrap();
    assert!(k.give(&w, &long_list(&w, 7, 8 << 20).0).is_err());
    assert!(!k.dark(&w), "{:?}", k.withheld(&w).dark);
    assert_eq!(k.withheld(&w).addresses, [IpAddr::from(B)].into());
}

#[test]
fn a_list_too_large_is_reported_and_stops_nothing_at_once() {
    let w = established();
    let mut k = Kill::new(None);
    k.give(&w, &list(&w, 1, 0, &[("s1", "decoy", "dcy_a")]))
        .unwrap();
    let before = k.withheld(&w);
    let problems = |k: &Kill| {
        k.switches
            .problems(&k.withheld(&w), false, w.env.monotonic())
    };
    // The test configuration reads 64 KiB.
    for _ in 0..3 {
        assert!(matches!(
            k.give(&w, &long_list(&w, 2, 70_000).0),
            Err(ControlError::TooLarge(_))
        ));
        assert_eq!(k.withheld(&w), before);
        assert!(problems(&k).contains(&SensorProblem::KillListTooLarge));
        // The pull itself stops reading at the limit.
        k.switches.fetch_failed(&ControlError::TooLarge(65_536));
        assert_eq!(k.withheld(&w), before);
        assert!(problems(&k).contains(&SensorProblem::KillListTooLarge));
        assert_eq!(k.switches.status(w.env.monotonic()), KillStatus::Refused);
    }
    k.give(&w, &list(&w, 3, 0, &[])).unwrap();
    assert!(!problems(&k).contains(&SensorProblem::KillListTooLarge));
}

#[test]
fn the_kill_list_survives_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("desired.json");
    let w = established();
    let mut k = Kill::new(Some(&path));
    k.give(&w, &list(&w, 5, 0, &[("s1", "decoy", "dcy_a")]))
        .unwrap();
    // Added by a list that could not replace it.
    let _ = k.give(&w, &list(&w, 3, 0, &[("s2", "decoy", "dcy_b")]));
    let restart = |w: &World| {
        let mut next = Kill::new(Some(&path));
        next.switches
            .restore(w.env.now(), w.env.monotonic())
            .unwrap();
        next
    };
    let next = restart(&w);
    assert!(!next.dark(&w), "a stored list within the age");
    assert_eq!(next.withheld(&w).addresses.len(), 2);
    assert_eq!(next.switches.generation(), 5);
    // Much later: dark, the switches still known, and an older list releases nothing.
    w.env.advance(Duration::from_secs(3600));
    let mut next = restart(&w);
    assert!(next.dark(&w));
    assert_eq!(next.withheld(&w).addresses.len(), 2);
    let _ = next.give(&w, &list(&w, 4, 0, &[]));
    assert_eq!(next.withheld(&w).addresses.len(), 2);
    // A damaged file: dark until a list arrives.
    std::fs::write(path.with_extension("kill"), b"{").unwrap();
    let mut damaged = Kill::new(Some(&path));
    assert!(
        damaged
            .switches
            .restore(w.env.now(), w.env.monotonic())
            .is_err()
    );
    assert!(damaged.dark(&w));
}

#[test]
fn a_failed_kill_list_write_is_a_problem_and_is_retried() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("desired.json");
    let mut w = established();
    let mut k = Kill::new(Some(&path));
    std::fs::create_dir_all(path.with_extension("kill").join("in-the-way")).unwrap();
    k.give(&w, &list(&w, 1, 0, &[])).unwrap();
    assert!(k.switches.unsaved());
    let problems = k
        .switches
        .problems(&k.withheld(&w), true, w.env.monotonic());
    assert_eq!(
        problems,
        [
            SensorProblem::StateNotSaved,
            SensorProblem::KillStateNotSaved
        ]
    );
    // The hub hears of it in the heartbeat.
    w.sensor.set_problems(problems.clone());
    run(&mut w, 12);
    let heard = w.hub.status()[0].last_heartbeat.clone().unwrap();
    assert_eq!(heard.problems, problems);
    // The control plane is not told the list applies: a restart would not know it.
    assert_eq!(
        k.switches.reported(w.env.monotonic()),
        (0, KillStatus::Unsaved)
    );
    assert_eq!(k.switches.generation(), 1);
    std::fs::remove_dir_all(path.with_extension("kill")).unwrap();
    k.switches.save_due(w.env.monotonic()).unwrap();
    assert!(!k.switches.unsaved());
    assert_eq!(
        k.switches.reported(w.env.monotonic()),
        (1, KillStatus::Applied)
    );
}

#[test]
fn a_dark_sensor_drops_what_waits_for_a_tunnel() {
    let mut w = World::new(LinkProfile::clean());
    // The handshake has not been answered yet.
    w.sensor.start(&mut w.s_io);
    assert!(matches!(
        w.sensor.on_capture(&syn(A), &mut w.s_io),
        CaptureOutcome::Queued { .. }
    ));
    w.sensor.withhold(Withheld {
        dark: Some("test".into()),
        addresses: Default::default(),
    });
    assert_eq!(w.sensor.queue_depth(), 0);
    assert!(w.sensor.capturing().is_empty());
    w.pump();
    run(&mut w, 5);
    assert!(w.delivered().is_empty(), "delivered after the withdrawal");
}

#[test]
fn the_kill_list_url_follows_the_desired_states() {
    let mut c = control(Some("/var/lib/rsh-edge/desired.json".into()));
    for (url, kill) in [
        (
            "https://c.example/api/v1/nodes/desired-state",
            "https://c.example/api/v1/nodes/kill-switches",
        ),
        ("https://c.example", "https://c.example/kill-switches"),
        ("https://c.example/", "https://c.example/kill-switches"),
    ] {
        c.url = url.into();
        assert_eq!(c.kill_url(), kill);
    }
    assert_eq!(
        c.kill_state_path().unwrap(),
        PathBuf::from("/var/lib/rsh-edge/desired.json.kill-switches")
    );
    let mut cfg = sensor_config(&rsh_edge::keys::PrivateKey::from_bytes([3; 32]));
    cfg.control = Some(ControlConfig {
        kill_interval_secs: 30,
        ..c.clone()
    });
    cfg.validate().unwrap();
    for bad in [
        ControlConfig {
            kill_max_age_secs: 0,
            ..c.clone()
        },
        ControlConfig {
            kill_interval_secs: 31,
            ..c.clone()
        },
        ControlConfig {
            kill_warn_secs: 0,
            ..c.clone()
        },
        ControlConfig {
            kill_current_secs: 29,
            ..c.clone()
        },
        ControlConfig {
            kill_url: Some("http://c.example/k".into()),
            ..c.clone()
        },
    ] {
        cfg.control = Some(bad);
        assert!(cfg.validate().is_err());
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, failure_persistence: None,
        ..ProptestConfig::default() })]

    /// Whatever arrives as a kill list: no panic, and it releases nothing.
    #[test]
    fn arbitrary_kill_lists_release_nothing(
        bytes in proptest::collection::vec(any::<u8>(), 0..300),
        payload in "\\PC{0,200}",
    ) {
        let w = World::new(LinkProfile::clean());
        let mut k = Kill::new(None);
        k.give(&w, &list(&w, 5, 0, &[("s1", "decoy", "dcy_a")])).unwrap();
        let signed = sign_document(KILL_SWITCH_KIND, payload, &sk(), "k");
        for document in [bytes, signed] {
            prop_assert!(k.give(&w, &document).is_err());
            prop_assert!(k.withheld(&w).addresses.contains(&IpAddr::from(A)));
        }
    }
}

// ----------------------------------------------------------------- a revision rolled back

/// As the runtime does it: a revision rolled back a moment ago is not applied again.
fn offer(w: &mut World, c: &mut Controller, bytes: &[u8]) -> bool {
    let now = w.env.now();
    let Ok(Some(ch)) = c.accept(bytes, w.sensor.config(), w.sensor.config_version(), now) else {
        return false;
    };
    if ch.widens && w.sensor.holds_back(ch.generation) {
        return false;
    }
    let grace = ch.widens.then(|| Duration::from_secs(60));
    w.sensor
        .apply_change(ch.candidate, ch.generation, grace)
        .unwrap();
    let _ = c.applied(ch.generation, bytes);
    true
}

fn with_d(w: &World, generation: u64) -> Vec<u8> {
    desired(
        w,
        generation,
        &[("dcy_a", "198.51.100.20"), ("dcy_d", "198.51.100.99")],
    )
}

/// The link is back. The WireGuard library retransmits its handshake on the real clock, which
/// these tests do not move, so a new one is asked for.
fn restore(w: &mut World) {
    w.link = LinkProfile::clean();
    w.sensor.rekey_all(&mut w.s_io);
    w.pump();
}

/// With the farm away the same document must not be applied and rolled back every minute.
#[test]
fn a_rolled_back_revision_waits_longer_each_time() {
    let mut w = established();
    cut(&mut w);
    let mut c = controller(&w, None);
    let d8 = with_d(&w, 8);
    let mut changes = 0;
    let mut last = false;
    // One hour, a pull every ten seconds.
    for _ in 0..360 {
        offer(&mut w, &mut c, &d8);
        run(&mut w, 10);
        let now = captures(&mut w, D);
        if now != last {
            changes += 1;
            last = now;
        }
    }
    // Applied at 0, 2, 5, 10, 19 and 36 minutes: the wait doubles.
    assert_eq!(changes, 12);
    assert_eq!(w.sensor.rolled_back(), Some(8));
}

/// However often it failed, it is tried again every hour.
#[test]
fn the_wait_has_a_limit() {
    let mut w = established();
    cut(&mut w);
    let mut c = controller(&w, None);
    let d8 = with_d(&w, 8);
    let (mut waited, mut longest) = (0, 0);
    for _ in 0..600 {
        offer(&mut w, &mut c, &d8);
        run(&mut w, 30);
        waited = if captures(&mut w, D) { 0 } else { waited + 30 };
        longest = longest.max(waited);
    }
    assert!((3000..=3660).contains(&longest), "{longest}");
}

#[test]
fn the_return_of_the_tunnel_ends_the_wait() {
    let mut w = established();
    cut(&mut w);
    let mut c = controller(&w, None);
    let d8 = with_d(&w, 8);
    assert!(offer(&mut w, &mut c, &d8));
    run(&mut w, 70);
    assert!(rolled_back(&w));
    assert!(w.sensor.holds_back(8));
    // Away for much longer than the grace period.
    for _ in 0..4 {
        run(&mut w, 120);
        offer(&mut w, &mut c, &d8);
        run(&mut w, 70);
    }
    assert!(w.sensor.holds_back(8), "the wait is long by now");
    restore(&mut w);
    let mut waited = 0;
    while w.sensor.holds_back(8) {
        assert!(waited < 120, "the tunnel returned and the wait did not end");
        run(&mut w, 5);
        waited += 5;
    }
    assert!(offer(&mut w, &mut c, &d8));
    run(&mut w, 70);
    assert!(captures(&mut w, D));
    assert_eq!(w.sensor.config_version(), 8);
    assert_eq!(w.sensor.rolled_back(), None);
}

/// The control: a change that itself cuts the tunnel is healed by its rollback, and that
/// return is no reason to try it again at once.
#[test]
fn a_tunnel_healed_by_the_rollback_does_not_end_the_wait() {
    let mut w = established();
    let mut c = controller(&w, None);
    let d8 = with_d(&w, 8);
    assert!(offer(&mut w, &mut c, &d8));
    cut(&mut w);
    run(&mut w, 61);
    assert!(rolled_back(&w));
    // The previous configuration works.
    restore(&mut w);
    run(&mut w, 40);
    assert!(w.sensor.holds_back(8), "tried again at once");
}

#[test]
fn neither_a_withdrawal_nor_a_newer_revision_waits() {
    let mut w = established();
    cut(&mut w);
    let mut c = controller(&w, None);
    let d8 = with_d(&w, 8);
    assert!(offer(&mut w, &mut c, &d8));
    run(&mut w, 70);
    assert!(w.sensor.holds_back(8));
    // A withdrawal, in a newer document that adds nothing.
    let narrow = desired(&w, 9, &[]);
    assert!(offer(&mut w, &mut c, &narrow));
    assert!(!captures(&mut w, A), "a withdrawal waited");
    // A newer document that adds is tried at once, whatever went before.
    let d10 = with_d(&w, 10);
    assert!(offer(&mut w, &mut c, &d10));
    assert!(captures(&mut w, D));

    // Also with no withdrawal in between.
    let mut w = established();
    cut(&mut w);
    let mut c = controller(&w, None);
    let d8 = with_d(&w, 8);
    assert!(offer(&mut w, &mut c, &d8));
    run(&mut w, 70);
    assert!(w.sensor.holds_back(8));
    let d9 = with_d(&w, 9);
    assert!(offer(&mut w, &mut c, &d9), "a newer revision waited");
    assert!(captures(&mut w, D));
}

/// A clock that fell behind since the document was applied: the stored one is still the one
/// accepted, and a sensor that restarts goes on with it.
#[test]
fn a_clock_behind_does_not_undo_what_was_accepted() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("desired.json");
    let w = established();
    let mut c = controller(&w, Some(&path));
    let d = desired(&w, 9, &[("dcy_a", "198.51.100.20")]);
    c.applied(9, &d).unwrap();
    for behind in [600, 7200, 1_000_000_000] {
        let wall = w.env.now() - Duration::from_secs(behind);
        let mut again = controller(&w, Some(&path));
        assert!(
            matches!(again.initial(wall), Initial::Restored(..)),
            "{behind}"
        );
    }
}

// ----------------------------------------------------------- orders of arrival and wrong clocks

/// A kill that came with a clock behind, to a sensor that had no list yet: nothing that is not
/// newer than the list that named it lifts it.
#[test]
fn a_kill_taken_before_any_list_is_not_lifted_by_an_older_one() {
    let w = established();
    let mut k = with_defaults(None);
    let kill = list(&w, 10, 0, &[("s1", "decoy", "dcy_a")]);
    assert!(give_off(&w, &mut k, &kill, -7200).is_err());
    let _ = k.give(&w, &list(&w, 8, 0, &[]));
    assert!(
        k.withheld(&w).addresses.contains(&IpAddr::from(A)),
        "released by an older list"
    );
    k.give(&w, &list(&w, 11, 0, &[])).unwrap();
    assert!(k.withheld(&w).addresses.is_empty());
    assert!(!k.dark(&w));
}

/// A newer list that arrived late added a kill. A list between it and the applied one, though
/// current, is not newer than the one that named the kill.
#[test]
fn a_late_kill_is_not_lifted_by_a_list_older_than_the_one_that_named_it() {
    let w = established();
    let mut k = with_defaults(None);
    k.give(&w, &list(&w, 9, 0, &[])).unwrap();
    assert!(
        k.give(&w, &list(&w, 11, 2000, &[("s1", "decoy", "dcy_a")]))
            .is_err()
    );
    assert_eq!(k.withheld(&w).addresses.len(), 1);
    w.env.advance(Duration::from_secs(1));
    let _ = k.give(&w, &list(&w, 10, 0, &[]));
    assert_eq!(
        k.withheld(&w).addresses.len(),
        1,
        "released by an older list"
    );
    k.give(&w, &list(&w, 11, 0, &[("s1", "decoy", "dcy_a")]))
        .unwrap();
    assert_eq!(k.withheld(&w).addresses.len(), 1);
    k.give(&w, &list(&w, 12, 0, &[])).unwrap();
    assert!(k.withheld(&w).addresses.is_empty(), "never released");

    // The same when the applied list holds the switch already, and across a restart.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("desired.json");
    let mut k = with_defaults(Some(&path));
    let kill = [("s1", "decoy", "dcy_a")];
    k.give(&w, &list(&w, 9, 0, &kill)).unwrap();
    assert!(k.give(&w, &list(&w, 12, 2000, &kill)).is_err());
    let mut k = with_defaults(Some(&path));
    k.switches.restore(w.env.now(), w.env.monotonic()).unwrap();
    w.env.advance(Duration::from_secs(1));
    assert!(k.give(&w, &list(&w, 11, 0, &[])).is_err());
    assert_eq!(
        k.withheld(&w).addresses.len(),
        1,
        "released after a restart"
    );
    k.give(&w, &list(&w, 13, 0, &[])).unwrap();
    assert!(k.withheld(&w).addresses.is_empty());
}

/// A restored control plane engages a switch while the sensor's clock is hours off, either way.
#[test]
fn a_restored_control_planes_kill_applies_whatever_the_clock_says() {
    for off in [-100_000, -7200, 0, 7200, 80_000] {
        let mut w = established();
        let mut k = with_defaults(None);
        k.give(&w, &list(&w, 100, 0, &[])).unwrap();
        w.env.advance(Duration::from_secs(60));
        let _ = give_off(
            &w,
            &mut k,
            &list(&w, 5, 0, &[("s1", "decoy", "dcy_a")]),
            off,
        );
        assert_eq!(k.withheld(&w).addresses.len(), 1, "{off}: not applied");
        // Signed before the applied list, it may be a recording: it adds nothing.
        let _ = give_off(
            &w,
            &mut k,
            &list(&w, 4, 600, &[("s2", "decoy", "dcy_b")]),
            off,
        );
        assert_eq!(
            k.withheld(&w).addresses.len(),
            1,
            "{off}: an old kill is back"
        );
        k.enforce(&mut w);
        assert!(!captures(&mut w, A));
    }
}

/// A clock that is days behind when the sensor starts does not make an old recording new.
#[test]
fn a_recording_is_not_news_to_a_sensor_that_starts_with_its_clock_behind() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("desired.json");
    let w = established();
    let mut k = with_defaults(Some(&path));
    let recording = list(&w, 9, 0, &[]);
    w.env.advance(Duration::from_secs(5 * 3600));
    k.give(&w, &list(&w, 9, 0, &[])).unwrap();
    // 30 hours later it starts with a clock 35 hours behind.
    w.env.advance(Duration::from_secs(30 * 3600));
    let wall = w.env.now() - Duration::from_secs(35 * 3600);
    let mut k = with_defaults(Some(&path));
    k.switches.restore(wall, w.env.monotonic()).unwrap();
    assert!(k.dark(&w));
    let _ = k.switches.accept(&recording, wall, w.env.monotonic());
    assert!(k.dark(&w), "an old recording counted as heard");
    // Nor after another start.
    let mut k = with_defaults(Some(&path));
    k.switches.restore(wall, w.env.monotonic()).unwrap();
    let _ = k.switches.accept(&recording, wall, w.env.monotonic());
    assert!(k.dark(&w), "after a restart");
    // A list signed now, the clock put right.
    k.give(&w, &list(&w, 9, 0, &[])).unwrap();
    assert!(!k.dark(&w));
}

/// Two lists signed in the same second: neither lifts what the other names unless it is newer.
#[test]
fn lists_of_the_same_second_with_different_switches() {
    let w = established();
    let mut k = with_defaults(None);
    k.give(&w, &list(&w, 5, 0, &[("s1", "decoy", "dcy_a")]))
        .unwrap();
    assert!(
        k.give(&w, &list(&w, 5, 0, &[("s2", "decoy", "dcy_b")]))
            .is_err()
    );
    assert_eq!(k.withheld(&w).addresses.len(), 2);
    let _ = k.give(&w, &list(&w, 4, 0, &[]));
    assert_eq!(k.withheld(&w).addresses.len(), 2);
    k.give(&w, &list(&w, 6, 0, &[])).unwrap();
    assert!(k.withheld(&w).addresses.is_empty());
}

/// State files: the form the version before wrote, and one with an age and no list.
#[test]
fn state_files_of_every_shape_are_taken_up() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("desired.json");
    let file = path.with_extension("kill");
    let w = established();
    let signed = String::from_utf8(list(&w, 7, 0, &[("s1", "decoy", "dcy_a")])).unwrap();
    let extra = json!({"id": "s2", "scope": "decoy", "target": "dcy_b"});
    let start = |w: &World| {
        let mut k = with_defaults(Some(&path));
        k.switches.restore(w.env.now(), w.env.monotonic()).unwrap();
        k
    };
    let old = json!({"list": signed, "additions": [extra]});
    std::fs::write(&file, old.to_string()).unwrap();
    let mut k = start(&w);
    assert_eq!(k.switches.generation(), 7);
    assert!(!k.dark(&w));
    assert_eq!(k.withheld(&w).addresses.len(), 2);
    k.give(&w, &list(&w, 8, 0, &[])).unwrap();
    assert!(k.withheld(&w).addresses.is_empty());

    let ageless =
        json!({"list": null, "additions": [extra], "heard": i64::MAX, "age_secs": u64::MAX});
    std::fs::write(&file, ageless.to_string()).unwrap();
    let mut k = start(&w);
    assert!(k.dark(&w), "no list, no capture");
    k.give(&w, &list(&w, 1, 0, &[])).unwrap();
    assert!(!k.dark(&w));

    let absurd = json!({"list": signed, "heard": i64::MAX, "age_secs": u64::MAX});
    std::fs::write(&file, absurd.to_string()).unwrap();
    assert!(start(&w).dark(&w));
}

/// An attacker plays a recorded release and what followed to a sensor that restarts, with a
/// clock that is right, slow or fast. Only what was signed within the tolerated error of the
/// clock, and `kill_current_secs`, may lift anything.
#[test]
fn a_recorded_sequence_after_a_restart_with_a_wrong_clock() {
    for off in [-3000i64, 0, 3000] {
        for age in [600u64, 3000, 8000, 30_000] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("desired.json");
            let w = established();
            let mut k = with_defaults(Some(&path));
            k.give(&w, &list(&w, 9, 0, &[("s1", "decoy", "dcy_a")]))
                .unwrap();
            let mut recorded = Vec::new();
            for _ in 0..4 {
                w.env.advance(Duration::from_secs(30));
                recorded.push(list(&w, 10, 0, &[]));
            }
            w.env.advance(Duration::from_secs(age));
            let at = |w: &World| {
                let now = w.env.now();
                if off < 0 {
                    now - Duration::from_secs(off.unsigned_abs())
                } else {
                    now + Duration::from_secs(off.unsigned_abs())
                }
            };
            let mut k = with_defaults(Some(&path));
            k.switches.restore(at(&w), w.env.monotonic()).unwrap();
            for document in &recorded {
                w.env.advance(Duration::from_secs(30));
                let _ = k.switches.accept(document, at(&w), w.env.monotonic());
            }
            let released = k.withheld(&w).addresses.is_empty();
            // 3600 s of clock error tolerated, 300 s to be current, 240 s of play.
            let may = i64::try_from(age).unwrap() + off <= 3600 + 300 + 240;
            assert!(may || !released, "clock {off}, {age} s old: released");
        }
    }
}

/// With a grace period shorter than the heartbeat interval, the ordinary wait for the next
/// heartbeat is no silence: a change that cuts the tunnel itself waits longer each time.
#[test]
fn a_short_grace_does_not_make_the_next_heartbeat_a_return() {
    let mut w = established();
    let mut c = controller(&w, None);
    let d8 = with_d(&w, 8);
    // Applied, cut by the change itself, rolled back and healed: once.
    let fail = |w: &mut World, c: &mut Controller| {
        let now = w.env.now();
        let ch = c
            .accept(&d8, w.sensor.config(), w.sensor.config_version(), now)
            .unwrap()
            .unwrap();
        w.sensor
            .apply_change(ch.candidate, 8, Some(Duration::from_secs(3)))
            .unwrap();
        cut(w);
        let mut waited = 0;
        while w.sensor.config_version() == 8 {
            assert!(waited < 10, "not rolled back");
            run(w, 1);
            waited += 1;
        }
        restore(w);
    };
    fail(&mut w, &mut c);
    while w.sensor.holds_back(8) {
        run(&mut w, 1);
    }
    fail(&mut w, &mut c);
    // The second wait is twenty seconds, heartbeats come every ten.
    for second in 1..19 {
        run(&mut w, 1);
        assert!(w.sensor.holds_back(8), "tried again after {second} s");
    }
}

/// The README's worst cases for somebody who holds lists back on the way: after a restart
/// they pass for current up to the tolerated clock error late, so a decoy stays up 25 hours
/// after the last signature, and 26 with a clock that is an hour behind.
#[test]
fn held_back_lists_keep_a_decoy_up_no_longer_than_the_readme_says() {
    for (behind, held, up_for) in [
        (0, 3890, 25 * 3600),
        (3600, 7490, 26 * 3600),
        (7200, 11090, 27 * 3600),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("desired.json");
        let w = established();
        let mut k = with_defaults(Some(&path));
        k.give(&w, &list(&w, 1, 0, &[])).unwrap();
        w.env.advance(Duration::from_secs(30));
        let first = list(&w, 1, 0, &[]);
        w.env.advance(Duration::from_secs(30));
        let second = list(&w, 1, 0, &[]);
        // Both arrive late, at the pace they were signed.
        w.env.advance(Duration::from_secs(held - 30));
        let mut k = with_defaults(Some(&path));
        let off = -behind;
        let wall = w.env.now() - Duration::from_secs(behind as u64);
        k.switches.restore(wall, w.env.monotonic()).unwrap();
        assert!(give_off(&w, &mut k, &first, off).is_err());
        w.env.advance(Duration::from_secs(30));
        give_off(&w, &mut k, &second, off).expect("passes for current");
        w.env.advance(Duration::from_secs(up_for - held - 2));
        assert!(!k.dark(&w), "{behind}");
        w.env.advance(Duration::from_secs(4));
        assert!(k.dark(&w), "{behind}: up longer than stated");
    }
}
