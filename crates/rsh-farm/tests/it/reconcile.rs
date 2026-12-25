//! Reconciliation from the signed desired state: add, change and remove decoys; a bad
//! version rolled back; a document with a bad signature refused; a desired state that stops
//! this node.

use crate::common;

use std::time::Duration;

use common::*;
use rsh_core::fleet::{Decoy, NodeState, SurfaceTls};
use rsh_farm::frontend::Endpoint;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Whether a connection to `addr` gets no answer (refused, reset or closed).
pub async fn no_answer(addr: std::net::SocketAddr) -> bool {
    let Ok(mut s) = TcpStream::connect(addr).await else {
        return true;
    };
    let _ = s.write_all(&get_request("/favicon.ico")).await;
    let mut buf = [0u8; 64];
    match tokio::time::timeout(Duration::from_secs(3), s.read(&mut buf)).await {
        Ok(Ok(0)) | Ok(Err(_)) => true,
        Ok(Ok(_)) => false,
        Err(_) => panic!("connection neither answered nor closed"),
    }
}

fn http_only(fleet: &Fleet, id: &rsh_core::ids::DecoyId, ip: [u8; 4]) -> Decoy {
    fleet.decoy_with(id, ip, vec![Fleet::surface_http()])
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn add_change_and_remove_decoys() {
    let mut farm = Farm::start(FarmOpts {
        decoys_from: Some(Box::new(|f: &Fleet| vec![http_only(f, &f.decoy, DECOY_IP)])),
        ..FarmOpts::default()
    })
    .await;
    let d1 = farm.fleet.decoy.to_string();
    let d2 = farm.fleet.decoy2.to_string();
    let a1 = farm.addr(DECOY_IP, 80);
    assert_eq!(
        http_once(a1, &get_request("/favicon.ico")).await,
        golden("favicon.http")
    );

    // Add a second decoy.
    let one = http_only(&farm.fleet, &farm.fleet.decoy, DECOY_IP);
    let two = http_only(&farm.fleet, &farm.fleet.decoy2, DECOY2_IP);
    let r = farm.apply(vec![one.clone(), two.clone()]).await;
    assert_eq!(r.added, vec![d2.clone()], "{r:?}");
    assert_eq!(r.unchanged, vec![d1.clone()], "{r:?}");
    assert_eq!(farm.node().generation(), Some(2));
    let a2 = farm.addr(DECOY2_IP, 80);
    assert_eq!(
        http_once(a2, &get_request("/favicon.ico")).await,
        golden("favicon.http")
    );
    // The unchanged decoy kept its listener.
    assert_eq!(farm.addr(DECOY_IP, 80), a1);

    // Change the first decoy (an HTTPS surface added). A session open on the old version
    // keeps being served.
    let mut old_session = TcpStream::connect(a1)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    old_session
        .write_all(&get_request("/favicon.ico"))
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        read_response(&mut old_session).await,
        golden("favicon.http")
    );
    let mut changed = one.clone();
    changed.profiles[0].surfaces.push(Fleet::surface_https());
    let r = farm.apply(vec![changed.clone(), two.clone()]).await;
    assert_eq!(r.changed, vec![d1.clone()], "{r:?}");
    assert_eq!(r.unchanged, vec![d2.clone()], "{r:?}");
    let https = farm.addr(DECOY_IP, 443);
    let mut tls = tls_connect(https, &[b"http/1.1"]).await;
    tls.write_all(&get_request("/favicon.ico"))
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(read_response(&mut tls).await, golden("favicon.http"));
    drop(tls);
    old_session
        .write_all(&get_request("/static/app%2Dmain.js"))
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        read_response(&mut old_session).await,
        golden("static-script.http")
    );
    drop(old_session);

    // Remove the second decoy: its endpoint goes away.
    let r = farm.apply(vec![changed]).await;
    assert_eq!(r.removed, vec![d2.clone()], "{r:?}");
    assert!(
        farm.node()
            .bound(&Endpoint::tcp(decoy_addr(DECOY2_IP, 80)))
            .is_none()
    );
    assert!(no_answer(a2).await, "removed decoy still answers");
    assert_eq!(
        http_once(a1, &get_request("/favicon.ico")).await,
        golden("favicon.http")
    );

    let events = farm.wait_summaries(4).await;
    assert_events_valid(&events);
    farm.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bad_version_is_rolled_back() {
    let mut farm = Farm::start(FarmOpts::default()).await;
    let d1 = farm.fleet.decoy.to_string();
    let http = farm.http_addr();
    let https = farm.https_addr();

    // A TLS persona the catalogue does not know: the new version cannot be built.
    let mut bad = farm.fleet.decoy();
    bad.profiles[0].surfaces[1].tls = Some(SurfaceTls {
        tls_persona: "no-such-tls-persona".into(),
        certificate: "web".into(),
    });
    let r = farm.apply(vec![bad]).await;
    assert_eq!(r.rolled_back, vec![d1.clone()], "{r:?}");
    assert_eq!(r.failed.len(), 1, "{r:?}");
    assert!(r.failed[0].1.contains("no-such-tls-persona"), "{r:?}");
    // The previous version keeps serving, on the same listeners.
    assert_eq!(farm.http_addr(), http);
    assert_eq!(farm.https_addr(), https);
    assert_eq!(
        http_once(http, &get_request("/favicon.ico")).await,
        golden("favicon.http")
    );

    // A profile the catalogue does not hold: same.
    let mut bad = farm.fleet.decoy();
    bad.profiles[0].profile = "illustrative-unknown@1.0.0"
        .parse()
        .unwrap_or_else(|e| panic!("{e:?}"));
    let r = farm.apply(vec![bad]).await;
    assert_eq!(r.rolled_back, vec![d1.clone()], "{r:?}");
    assert_eq!(
        http_once(http, &get_request("/favicon.ico")).await,
        golden("favicon.http")
    );
    let metrics = farm.node().metrics_text();
    assert!(
        metrics.contains("rsh_farm_reconcile_failures 2"),
        "{metrics}"
    );
    farm.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bad_signature_is_refused_and_the_last_good_state_kept() {
    let mut farm = Farm::start(FarmOpts::default()).await;
    let http = farm.http_addr();
    assert_eq!(farm.node().generation(), Some(1));

    // Signed with a key the node does not trust.
    let other = Fleet::new();
    let state = farm.fleet.state(2, vec![]);
    other.write(&farm.state_file, &state);
    let err = farm.node().poll_now().await;
    assert!(err.is_err(), "{err:?}");
    assert_eq!(farm.node().generation(), Some(1));
    assert_eq!(
        http_once(http, &get_request("/favicon.ico")).await,
        golden("favicon.http")
    );

    // A trusted signature over altered bytes.
    let mut doc: serde_json::Value =
        serde_json::from_slice(&farm.fleet.signed(&state)).unwrap_or_else(|e| panic!("{e}"));
    let payload = doc["payload"].as_str().unwrap_or_default().to_owned();
    let altered = payload.replace("\"generation\":2", "\"generation\":3");
    assert_ne!(altered, payload, "payload layout changed");
    doc["payload"] = serde_json::Value::String(altered);
    std::fs::write(&farm.state_file, doc.to_string()).unwrap_or_else(|e| panic!("{e}"));
    assert!(farm.node().poll_now().await.is_err());
    assert_eq!(farm.node().generation(), Some(1));

    // An older generation, properly signed, is not applied either.
    farm.fleet
        .write(&farm.state_file, &farm.fleet.state(1, vec![]));
    let r = farm.node().poll_now().await;
    assert!(matches!(r, Ok(None) | Err(_)), "{r:?}");
    assert_eq!(
        http_once(http, &get_request("/favicon.ico")).await,
        golden("favicon.http")
    );
    farm.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_last_good_state_survives_a_restart() {
    let mut farm = Farm::start(FarmOpts::default()).await;
    let state_dir = farm.dir.path().join("state");
    farm.stop().await;
    // The desired-state file is now unusable; the node starts from its last good state.
    std::fs::write(&farm.state_file, b"not a signed document").unwrap_or_else(|e| panic!("{e}"));
    let mut config = base_config(farm.dir.path(), &farm.fleet);
    config.node.state_dir = Some(state_dir);
    let env: std::sync::Arc<dyn rsh_base::Env> = std::sync::Arc::new(rsh_base::SystemEnv::new());
    let mut options = rsh_farm::node::NodeOptions::new(env);
    options.publisher = Some(farm.publisher.clone());
    options.object_sink = Some(farm.sink.clone());
    let node = rsh_farm::node::Node::start(config, options)
        .await
        .unwrap_or_else(|e| panic!("restart: {e}"));
    assert_eq!(node.generation(), Some(1));
    let addr = node
        .bound(&Endpoint::tcp(decoy_addr(DECOY_IP, 80)))
        .unwrap_or_else(|| panic!("not bound after restart"));
    assert_eq!(
        http_once(addr, &get_request("/favicon.ico")).await,
        golden("favicon.http")
    );
    node.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_desired_state_that_drains_this_node_stops_every_decoy() {
    let mut farm = Farm::start(FarmOpts::default()).await;
    let http = farm.http_addr();
    let mut state = farm.fleet.state(2, vec![farm.fleet.decoy()]);
    state.farm_nodes[0].state = NodeState::Draining;
    farm.fleet.write(&farm.state_file, &state);
    let r = farm
        .node()
        .poll_now()
        .await
        .unwrap_or_else(|e| panic!("{e}"))
        .unwrap_or_else(|| panic!("not applied"));
    assert!(r.node_stopped, "{r:?}");
    assert_eq!(r.removed.len(), 1, "{r:?}");
    assert!(no_answer(http).await);
    assert!(farm.node().safety().node_killed().is_some());

    // Back to active: served again.
    farm.generation = 2;
    let r = farm.apply(vec![farm.fleet.decoy()]).await;
    assert!(!r.node_stopped);
    assert_eq!(r.added.len(), 1, "{r:?}");
    assert!(farm.node().safety().node_killed().is_none());
    let http = farm.http_addr();
    assert_eq!(
        http_once(http, &get_request("/favicon.ico")).await,
        golden("favicon.http")
    );
    farm.stop().await;
}

/// `egress.controlled_callback` is not something the farm provides: a decoy that asks for it,
/// properly approved, is refused rather than served with the exception silently dropped.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_controlled_callback_is_refused_not_ignored() {
    let mut farm = Farm::start(FarmOpts::default()).await;
    let d1 = farm.fleet.decoy.to_string();
    let http = farm.http_addr();

    let mut asking = farm.fleet.decoy();
    asking.egress.controlled_callback = Some(rsh_core::fleet::ControlledCallback {
        destination: "198.51.100.7:4444"
            .parse()
            .unwrap_or_else(|e| panic!("{e}")),
        expires_at: rsh_core::Timestamp::from_unix_seconds(4_000_000_000)
            .unwrap_or_else(|| panic!("time")),
        max_bytes: 4096,
    });
    for who in ["alice", "bob"] {
        asking.approvals.push(rsh_core::fleet::Approval {
            approver: who.into(),
            scope: rsh_core::fleet::ApprovalScope::Egress,
            at: rsh_core::Timestamp::from_unix_seconds(1_700_000_000)
                .unwrap_or_else(|| panic!("time")),
            comment: None,
        });
    }
    let r = farm.apply(vec![asking]).await;
    assert_eq!(r.failed.len(), 1, "{r:?}");
    assert!(r.failed[0].1.contains("controlled_callback"), "{r:?}");
    assert_eq!(r.rolled_back, vec![d1], "{r:?}");
    // The version without the exception keeps serving.
    assert_eq!(
        http_once(http, &get_request("/favicon.ico")).await,
        golden("favicon.http")
    );
    farm.stop().await;
}
