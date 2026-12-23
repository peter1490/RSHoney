//! Revoking, lifting and reinstating sensor keys, in memory and across hub restarts.

mod common;

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use common::*;
use rsh_base::TestEnv;
use rsh_edge::event::{CollectingObserver, EdgeEvent};
use rsh_edge::hub::{Hub, HubConfig, HubError, HubLimits, SensorEntry};
use rsh_edge::keys::{PrivateKey, PublicKey};
use rsh_edge::tunnel::TunnelState;

struct Rig {
    env: Arc<TestEnv>,
    observer: Arc<CollectingObserver>,
    key: PrivateKey,
}

impl Rig {
    fn new() -> Self {
        let env = Arc::new(TestEnv::new(1_800_000_000, 11));
        let key = PrivateKey::generate(&*env);
        Self {
            env,
            observer: Arc::default(),
            key,
        }
    }

    fn entry(&self, id: &str) -> SensorEntry {
        SensorEntry {
            id: id.to_owned(),
            public_key: PrivateKey::generate(&*self.env).public_key(),
            preshared_key_file: None,
        }
    }

    fn hub(
        &self,
        list: Option<&Path>,
        sensors: Vec<SensorEntry>,
        max_sensors: usize,
    ) -> Result<Hub, HubError> {
        Hub::new(
            self.key.clone(),
            HubConfig {
                sensors,
                limits: HubLimits {
                    revocation_file: list.map(Path::to_owned),
                    max_sensors,
                    ..HubLimits::default()
                },
            },
            self.env.clone(),
            self.observer.clone(),
        )
    }

    fn unsaved_events(&self) -> usize {
        self.observer
            .events()
            .iter()
            .filter(|e| matches!(e, EdgeEvent::RevocationsNotSaved { .. }))
            .count()
    }

    fn unrevoked(&self) -> Vec<PublicKey> {
        self.observer
            .events()
            .iter()
            .filter_map(|e| match e {
                EdgeEvent::KeyUnrevoked { public_key } => Some(*public_key),
                _ => None,
            })
            .collect()
    }
}

fn ids(hub: &Hub) -> Vec<String> {
    let mut v: Vec<String> = hub.status().into_iter().map(|s| s.id).collect();
    v.sort();
    v
}

#[test]
fn unrevoking_lifts_the_block_without_authorising_the_key() {
    let rig = Rig::new();
    let (a, b) = (rig.entry("a"), rig.entry("b"));
    let mut hub = rig.hub(None, vec![a.clone(), b.clone()], 8).unwrap();
    assert!(!hub.unrevoke(&a.public_key), "not revoked");
    assert!(!hub.revoke("nobody"));
    assert!(hub.revoke("a"));
    assert!(hub.is_revoked(&a.public_key));
    assert_eq!(hub.revoked_keys(), vec![a.public_key]);
    assert!(matches!(hub.add_sensor(a.clone()), Err(HubError::Revoked)));

    assert!(hub.unrevoke(&a.public_key));
    assert!(!hub.is_revoked(&a.public_key));
    assert_eq!(ids(&hub), vec!["b"], "lifting is not authorising");
    assert_eq!(rig.unrevoked(), vec![a.public_key]);
    hub.add_sensor(a).unwrap();
    assert_eq!(ids(&hub), vec!["a", "b"]);
}

#[test]
fn reinstating_adds_the_sensor_or_leaves_the_key_revoked() {
    let rig = Rig::new();
    let (a, b) = (rig.entry("a"), rig.entry("b"));
    let mut hub = rig.hub(None, vec![a.clone(), b.clone()], 2).unwrap();
    hub.revoke("a");

    // Every way adding can fail keeps the revocation.
    let taken_id = SensorEntry {
        id: "b".to_owned(),
        ..a.clone()
    };
    assert!(matches!(
        hub.reinstate(taken_id),
        Err(HubError::DuplicateId(_))
    ));
    let missing_psk = SensorEntry {
        preshared_key_file: Some("/nonexistent/psk".into()),
        ..a.clone()
    };
    assert!(matches!(hub.reinstate(missing_psk), Err(HubError::Key(_))));
    hub.add_sensor(rig.entry("c")).unwrap();
    assert!(matches!(hub.reinstate(a.clone()), Err(HubError::TooMany)));
    assert!(hub.is_revoked(&a.public_key));
    assert_eq!(rig.unrevoked(), vec![]);

    hub.revoke("c");
    hub.reinstate(a.clone()).unwrap();
    assert!(!hub.is_revoked(&a.public_key));
    assert_eq!(ids(&hub), vec!["a", "b"]);
    assert_eq!(rig.unrevoked(), vec![a.public_key]);
    // A key that was never revoked is reinstated as an ordinary addition.
    hub.revoke("b");
    let d = rig.entry("d");
    hub.reinstate(d.clone()).unwrap();
    assert_eq!(rig.unrevoked(), vec![a.public_key]);
}

#[test]
fn a_revoked_sensor_stays_out_until_it_is_reinstated() {
    let mut w = World::new(LinkProfile::clean());
    w.establish();
    let key = w.sensor_key.public_key();
    let entry = SensorEntry {
        id: "edge-1".to_owned(),
        public_key: key,
        preshared_key_file: None,
    };
    w.hub.revoke("edge-1");
    let p = ipv4(ATTACKER4, DECOY4, 6, 64, 1, 0, &[], &tcp_syn(1, 22));
    w.capture(&p);
    for _ in 0..600 {
        w.step(Duration::from_millis(100));
    }
    assert!(w.delivered().is_empty());
    assert!(w.hub.counters().revoked > 0);

    w.hub.reinstate(entry).unwrap();
    // A real sensor retransmits its initiation on boringtun's own clock, which this world
    // does not advance.
    w.sensor.rekey_all(&mut w.s_io);
    w.pump();
    w.step(Duration::from_millis(100));
    assert_eq!(w.sensor.nodes()[0].state, TunnelState::Up);
    let p = ipv4(ATTACKER4, DECOY4, 6, 64, 2, 0, &[], &tcp_syn(2, 22));
    w.capture(&p);
    assert_eq!(w.delivered().last(), Some(&p));
}

#[test]
fn a_revocation_survives_a_restart_and_wins_over_the_configuration() {
    let dir = tempfile::tempdir().unwrap();
    let list = dir.path().join("revoked.json");
    let rig = Rig::new();
    let (a, b) = (rig.entry("a"), rig.entry("b"));
    let mut hub = rig.hub(Some(&list), vec![a.clone(), b.clone()], 8).unwrap();
    hub.revoke("a");
    drop(hub);

    // The configuration still lists the revoked key: the other sensor is served.
    let mut hub = rig.hub(Some(&list), vec![a.clone(), b.clone()], 8).unwrap();
    assert!(hub.is_revoked(&a.public_key));
    assert_eq!(ids(&hub), vec!["b"]);
    assert!(matches!(hub.add_sensor(a.clone()), Err(HubError::Revoked)));
    hub.reinstate(a.clone()).unwrap();
    drop(hub);
    let hub = rig.hub(Some(&list), vec![a.clone()], 8).unwrap();
    assert!(!hub.is_revoked(&a.public_key), "lifted for good");

    // A lifted revocation stays lifted too.
    let mut hub = hub;
    hub.revoke("a");
    assert!(hub.unrevoke(&a.public_key));
    drop(hub);
    let hub = rig.hub(Some(&list), vec![a.clone()], 8).unwrap();
    assert_eq!(ids(&hub), vec!["a"]);
}

#[test]
fn a_list_that_cannot_be_trusted_stops_the_hub() {
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new();
    let a = rig.entry("a");
    let corrupt = dir.path().join("corrupt.json");
    std::fs::write(&corrupt, br#"{"version":1,"revoked":["#).unwrap();
    for list in [
        corrupt.clone(),
        dir.path().to_owned(),
        dir.path().join("no-such-directory/revoked.json"),
    ] {
        assert!(
            matches!(
                rig.hub(Some(&list), vec![a.clone()], 8),
                Err(HubError::Revocations(_))
            ),
            "{list:?}"
        );
        assert!(matches!(
            rig.hub(Some(&list), Vec::new(), 8),
            Err(HubError::Revocations(_))
        ));
    }
    // The bad file is left for the operator to look at.
    assert_eq!(
        std::fs::read(&corrupt).unwrap(),
        br#"{"version":1,"revoked":["#
    );
}

#[test]
fn a_revocation_that_cannot_be_written_holds_and_is_written_later() {
    let dir = tempfile::tempdir().unwrap();
    let sub = dir.path().join("state");
    std::fs::create_dir(&sub).unwrap();
    let list = sub.join("revoked.json");
    let rig = Rig::new();
    let (a, b) = (rig.entry("a"), rig.entry("b"));
    let mut hub = rig.hub(Some(&list), vec![a.clone(), b.clone()], 8).unwrap();
    let mut io = HubSide::default();

    // The directory goes away (an unmounted volume).
    std::fs::remove_dir_all(&sub).unwrap();
    assert!(hub.revoke("a"));
    assert!(hub.is_revoked(&a.public_key), "in force at once");
    assert!(matches!(hub.add_sensor(a.clone()), Err(HubError::Revoked)));
    assert_eq!(rig.unsaved_events(), 1);

    // Lifting is refused while the list cannot say so.
    assert!(!hub.unrevoke(&a.public_key));
    assert!(matches!(
        hub.reinstate(a.clone()),
        Err(HubError::Revocations(_))
    ));
    assert!(hub.is_revoked(&a.public_key));
    assert_eq!(ids(&hub), vec!["b"]);
    assert_eq!(rig.unrevoked(), vec![]);

    std::fs::create_dir(&sub).unwrap();
    rig.env.advance(Duration::from_secs(11));
    hub.on_tick(&mut io);
    let again = rig.hub(Some(&list), vec![a.clone()], 8).unwrap();
    assert!(again.is_revoked(&a.public_key), "written by the retry");
}

#[tokio::test]
async fn the_running_hub_takes_revocation_commands() {
    let dir = tempfile::tempdir().unwrap();
    let list = dir.path().join("revoked.json");
    let rig = Rig::new();
    let a = rig.entry("a");
    let hub = rig.hub(Some(&list), vec![a.clone()], 8).unwrap();
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (handle, _packets, task) = rsh_edge::hub::spawn(hub, socket);

    assert!(!handle.unrevoke(a.public_key).await);
    assert!(handle.revoke("a").await);
    assert!(matches!(
        handle.add_sensor(a.clone()).await,
        Err(HubError::Revoked)
    ));
    assert!(handle.unrevoke(a.public_key).await);
    assert!(handle.status().await.unwrap().0.is_empty());
    handle.add_sensor(a.clone()).await.unwrap();
    assert!(handle.revoke("a").await);
    handle.reinstate(a.clone()).await.unwrap();
    assert_eq!(handle.status().await.unwrap().0.len(), 1);

    handle.shutdown().await;
    task.await.unwrap().unwrap();
    assert!(!handle.unrevoke(a.public_key).await, "stopped hub");
    assert!(handle.reinstate(a.clone()).await.is_err());
    assert_eq!(rsh_edge::revocation::load(&list).unwrap(), vec![]);
}
