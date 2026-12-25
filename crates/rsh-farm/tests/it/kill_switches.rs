//! Kill switches end to end (FR-51): every scope of the signed list, what a list that cannot
//! be used does, and the races (a kill during a decoy rebuild, between a connection's
//! arrival and its registration, during twin acquisition, and while a build is running).

use crate::common;
use crate::core_datagram::{TickService, peer, udp};
use crate::safety::{closed, no_answer};
use crate::twin::{pool_spec, twin_decoy, twin_server, twins_section};

use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use common::*;
use parking_lot::{Condvar, Mutex};
use rsh_base::{BoxFuture, BoxedIo, SystemEnv, Transport};
use rsh_core::Timestamp;
use rsh_core::fleet::kill::{KillEntry, KillList, KillScope};
use rsh_core::fleet::{Approval, ApprovalScope, Decoy, EgressMode, LifecycleState, Surface};
use rsh_farm::config::{KillListSection, NodeConfig};
use rsh_farm::error::FarmError;
use rsh_farm::frontend::Endpoint;
use rsh_farm::frontend::channel::ChannelFrontend;
use rsh_farm::kill_list::{KillListSource, KillReport, KillStatus, STORED_LIST_UNUSABLE};
use rsh_farm::node::{Node, NodeHandle, NodeOptions};
use rsh_farm::services::DatagramOut;
use rsh_farm::services::{DecoyContext, Service, ServiceInstance, SessionCtx, SessionEnd};
use rsh_twin::{
    DriverCapabilities, MemoryDriver, ServiceEndpoint, TwinDriver, TwinError, TwinHealth, TwinId,
    TwinNetworkIdentity, TwinSpec,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::net::TcpStream;

// ---------------------------------------------------------------------------------------------
// The control plane's list
// ---------------------------------------------------------------------------------------------

/// A kill-list source the test publishes into.
#[derive(Default)]
pub(crate) struct Feed {
    doc: Mutex<Option<Vec<u8>>>,
    down: AtomicBool,
    generation: AtomicU64,
}

impl Feed {
    pub(crate) fn publish(&self, fleet: &Fleet, engaged: Vec<KillEntry>) -> u64 {
        let generation = self.generation.fetch_add(1, Ordering::SeqCst) + 1;
        let list = KillList {
            generation,
            issued_at: Timestamp::now(&SystemEnv::new()),
            engaged,
        };
        let doc = list
            .sign(&fleet.key, &fleet.key_id)
            .unwrap_or_else(|e| panic!("sign: {e}"));
        *self.doc.lock() = Some(serde_json::to_vec(&doc).unwrap_or_else(|e| panic!("{e}")));
        generation
    }
}

impl KillListSource for Feed {
    fn describe(&self) -> String {
        "test kill list".into()
    }

    fn fetch(&self, _report: KillReport) -> BoxFuture<'_, Result<Vec<u8>, FarmError>> {
        Box::pin(async move {
            if self.down.load(Ordering::SeqCst) {
                return Err(FarmError::Pull("control plane down (test)".into()));
            }
            self.doc
                .lock()
                .clone()
                .ok_or_else(|| FarmError::Pull("no list yet (test)".into()))
        })
    }
}

pub(crate) fn entry(scope: KillScope, target: Option<&str>) -> KillEntry {
    KillEntry {
        id: format!("kill-{scope:?}"),
        scope,
        target: target.map(str::to_owned),
    }
}

pub(crate) async fn apply_list(farm: &Farm, feed: &Feed, engaged: Vec<KillEntry>) {
    let generation = feed.publish(&farm.fleet, engaged);
    farm.node().poll_kills_now().await;
    assert_eq!(
        farm.node().kill_report(),
        Some(KillReport {
            generation,
            status: KillStatus::Applied,
        })
    );
}

// ---------------------------------------------------------------------------------------------
// A service whose builds and sessions the test controls
// ---------------------------------------------------------------------------------------------

#[derive(Default)]
struct Hold {
    /// Set: the next builds wait until it is cleared.
    armed: Mutex<bool>,
    changed: Condvar,
    building: AtomicBool,
    served: AtomicU64,
}

impl Hold {
    fn arm(&self) {
        *self.armed.lock() = true;
    }

    fn release(&self) {
        *self.armed.lock() = false;
        self.changed.notify_all();
    }

    /// Waits, without tokio's clock, until a build is being held.
    async fn until_building(&self) {
        let start = std::time::Instant::now();
        while !self.building.load(Ordering::SeqCst) {
            assert!(start.elapsed() < Duration::from_secs(20), "no build");
            tokio::task::yield_now().await;
        }
    }
}

struct HoldService(Arc<Hold>);
struct HoldInstance(Arc<Hold>);

impl Service for HoldService {
    fn name(&self) -> &'static str {
        "illustrative-hold"
    }
    fn protocols(&self) -> &'static [&'static str] {
        &["illustrative-hold"]
    }
    fn transports(&self) -> &'static [Transport] {
        &[Transport::Tcp]
    }
    fn build(&self, _ctx: &DecoyContext<'_>) -> Result<Arc<dyn ServiceInstance>, String> {
        let mut armed = self.0.armed.lock();
        while *armed {
            self.0.building.store(true, Ordering::SeqCst);
            // Bounded, so that a failing test ends instead of hanging the runtime.
            if self
                .0
                .changed
                .wait_for(&mut armed, Duration::from_secs(30))
                .timed_out()
            {
                return Err("held too long".into());
            }
        }
        Ok(Arc::new(HoldInstance(self.0.clone())))
    }
}

impl ServiceInstance for HoldInstance {
    fn profile(&self) -> Option<String> {
        None
    }
    fn serve(self: Arc<Self>, mut io: BoxedIo, _ctx: SessionCtx) -> BoxFuture<'static, SessionEnd> {
        Box::pin(async move {
            self.0.served.fetch_add(1, Ordering::SeqCst);
            let _ = io.write_all(b"hello\n").await;
            let mut b = [0u8; 64];
            // Ignores the session's cancel token on purpose: the node must end it anyway.
            while matches!(io.read(&mut b).await, Ok(n) if n > 0) {}
            SessionEnd::reason("client_closed")
        })
    }
}

fn hold_surface() -> Surface {
    Surface {
        port: 9000,
        transport: Transport::Tcp,
        protocol: "illustrative-hold".into(),
        tls: None,
    }
}

fn hold_decoy(fleet: &Fleet) -> Decoy {
    fleet.decoy_with(
        &fleet.decoy,
        DECOY_IP,
        vec![Fleet::surface_http(), hold_surface()],
    )
}

/// Opens a session on the hold service and reads its greeting.
async fn held_session(addr: SocketAddr) -> TcpStream {
    let mut s = TcpStream::connect(addr)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let mut b = [0u8; 6];
    tokio::time::timeout(Duration::from_secs(10), s.read_exact(&mut b))
        .await
        .unwrap_or_else(|_| panic!("no greeting"))
        .unwrap_or_else(|e| panic!("greeting: {e}"));
    assert_eq!(&b, b"hello\n");
    s
}

/// An HTTP session that has had one answer and stays open.
async fn http_session(addr: SocketAddr) -> TcpStream {
    let mut s = TcpStream::connect(addr)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(ask(&mut s).await, golden("favicon.http"));
    s
}

async fn ask(s: &mut TcpStream) -> Vec<u8> {
    s.write_all(&get_request("/favicon.ico"))
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    read_response(s).await
}

async fn answers(addr: SocketAddr) -> bool {
    !no_answer(addr).await
}

// ---------------------------------------------------------------------------------------------
// Scopes
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_scope_of_the_signed_list_is_applied_and_released() {
    let feed = Arc::new(Feed::default());
    let mut farm = Farm::start(FarmOpts {
        kill_source: Some(feed.clone()),
        decoys_from: Some(Box::new(|f: &Fleet| {
            vec![
                f.decoy(),
                f.decoy_with(&f.decoy2, DECOY2_IP, vec![Fleet::surface_http()]),
            ]
        })),
        ..FarmOpts::default()
    })
    .await;
    let one = farm.http_addr();
    let two = farm.addr(DECOY2_IP, 80);
    let decoy = farm.fleet.decoy.to_string();
    let sensor = farm.fleet.sensor.to_string();

    // Session: that one only.
    let mut a = http_session(one).await;
    let mut b = http_session(one).await;
    let port = a.local_addr().map(|x| x.port()).unwrap_or_default();
    let events = farm
        .wait_for("both sessions", |v| {
            of_dataset(v, "rshoney.connection").len() >= 2
        })
        .await;
    let session = of_dataset(&events, "rshoney.connection")
        .into_iter()
        .find(|e| e.pointer("/source/port").and_then(|p| p.as_u64()) == Some(u64::from(port)))
        .map(|e| session_of(e).to_owned())
        .unwrap_or_else(|| panic!("no event for the session"));
    apply_list(
        &farm,
        &feed,
        vec![entry(KillScope::Session, Some(&session))],
    )
    .await;
    assert!(closed(&mut a).await, "the killed session survived");
    assert_eq!(ask(&mut b).await, golden("favicon.http"));
    assert!(answers(one).await);

    // Decoy.
    apply_list(&farm, &feed, vec![entry(KillScope::Decoy, Some(&decoy))]).await;
    assert!(closed(&mut b).await);
    assert!(no_answer(one).await);
    assert!(answers(two).await);
    apply_list(&farm, &feed, Vec::new()).await;
    assert!(answers(one).await, "release did not restore the decoy");

    // Sensor, then its group: both decoys are behind it.
    for kill in [
        entry(KillScope::Sensor, Some(&sensor)),
        entry(KillScope::SensorGroup, Some("lab")),
    ] {
        let mut a = http_session(one).await;
        apply_list(&farm, &feed, vec![kill]).await;
        assert!(closed(&mut a).await);
        assert!(no_answer(one).await);
        assert!(no_answer(two).await);
        assert!(farm.node().safety().gate().is_open());
        apply_list(&farm, &feed, Vec::new()).await;
        assert!(answers(one).await && answers(two).await);
    }

    // Twin farm: the replicas go on.
    let mut a = http_session(one).await;
    apply_list(&farm, &feed, vec![entry(KillScope::TwinFarm, None)]).await;
    assert!(!farm.node().safety().gate().is_open());
    assert_eq!(ask(&mut a).await, golden("favicon.http"));
    assert!(answers(two).await);

    // Everything.
    apply_list(&farm, &feed, vec![entry(KillScope::Global, None)]).await;
    assert!(closed(&mut a).await);
    assert!(no_answer(one).await);
    assert!(no_answer(two).await);
    assert!(!farm.node().safety().gate().is_open());
    apply_list(&farm, &feed, Vec::new()).await;
    assert!(answers(one).await && answers(two).await);
    assert!(farm.node().safety().gate().is_open());
    farm.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unusable_list_releases_nothing_and_kills_do_not_need_the_desired_state() {
    let feed = Arc::new(Feed::default());
    let mut farm = Farm::start(FarmOpts {
        kill_source: Some(feed.clone()),
        ..FarmOpts::default()
    })
    .await;
    let addr = farm.http_addr();
    let decoy = farm.fleet.decoy.to_string();
    apply_list(&farm, &feed, vec![entry(KillScope::Decoy, Some(&decoy))]).await;
    assert!(no_answer(addr).await);

    // Unreachable.
    feed.down.store(true, Ordering::SeqCst);
    assert!(!farm.node().poll_kills_now().await);
    assert!(no_answer(addr).await);
    let status = farm.node().kill_report().map(|r| r.status);
    assert_eq!(status, Some(KillStatus::Unreachable));
    let ready = farm.node().readiness();
    assert!(
        ready.as_ref().is_err_and(|e| e.contains("kill list")),
        "{ready:?}"
    );
    feed.down.store(false, Ordering::SeqCst);

    // Signed by somebody else: an empty list that would release everything.
    let other = Fleet::new();
    feed.publish(&other, Vec::new());
    assert!(!farm.node().poll_kills_now().await);
    assert!(no_answer(addr).await);
    let status = farm.node().kill_report().map(|r| r.status);
    assert_eq!(status, Some(KillStatus::Refused));
    *feed.doc.lock() = Some(b"not a signed document".to_vec());
    assert!(!farm.node().poll_kills_now().await);
    assert!(no_answer(addr).await);
    apply_list(&farm, &feed, Vec::new()).await;
    assert!(answers(addr).await);

    // The desired state cannot be read at all: the kill still arrives.
    std::fs::write(&farm.state_file, b"{").unwrap_or_else(|e| panic!("{e}"));
    assert!(farm.node().poll_now().await.is_err());
    apply_list(&farm, &feed, vec![entry(KillScope::Global, None)]).await;
    assert!(no_answer(addr).await);
    farm.stop().await;
}

// ---------------------------------------------------------------------------------------------
// Restarts: what cannot be read or written keeps things stopped
// ---------------------------------------------------------------------------------------------

/// With an age bound on the list, a node serves nothing until it has heard one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_that_has_heard_no_list_serves_nothing_until_it_does() {
    let feed = Arc::new(Feed::default());
    let farm = Farm::start(FarmOpts {
        kill_source: Some(feed.clone()),
        configure: Some(Box::new(|c: &mut NodeConfig, _| {
            c.safety.kill_list = Some(KillListSection {
                max_age_ms: Some(60_000),
                ..KillListSection::default()
            });
        })),
        ..FarmOpts::default()
    })
    .await;
    assert!(!serves(farm.node()).await);
    let ready = farm.node().readiness().err().unwrap_or_default();
    assert!(ready.contains("control-plane-silent"), "{ready}");
    apply_list(&farm, &feed, Vec::new()).await;
    assert!(serves(farm.node()).await, "{:?}", farm.node().readiness());
}

/// Starts another node on the directory of `farm` (stopped before).
async fn again(farm: &Farm, feed: Arc<Feed>, edit: impl FnOnce(&mut NodeConfig)) -> NodeHandle {
    let mut config = base_config(farm.dir.path(), &farm.fleet);
    edit(&mut config);
    let mut options = NodeOptions::new(Arc::new(SystemEnv::new()));
    options.publisher = Some(farm.publisher.clone());
    options.object_sink = Some(farm.sink.clone());
    options.kill_source = Some(feed);
    Node::start(config, options)
        .await
        .unwrap_or_else(|e| panic!("{e}"))
}

/// Whether the HTTP decoy of `node` answers.
async fn serves(node: &NodeHandle) -> bool {
    match node.bound(&Endpoint::tcp(decoy_addr(DECOY_IP, 80))) {
        Some(addr) => answers(addr).await,
        None => false,
    }
}

/// A farm whose decoy is killed by the list, stopped again.
async fn stopped_farm_with_a_kill() -> (Farm, Arc<Feed>) {
    let feed = Arc::new(Feed::default());
    let mut farm = Farm::start(FarmOpts {
        kill_source: Some(feed.clone()),
        ..FarmOpts::default()
    })
    .await;
    let decoy = farm.fleet.decoy.to_string();
    apply_list(&farm, &feed, vec![entry(KillScope::Decoy, Some(&decoy))]).await;
    assert!(no_answer(farm.http_addr()).await);
    farm.stop().await;
    (farm, feed)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restart_with_an_unusable_stored_list_stops_everything() {
    for case in ["empty", "key rotated"] {
        let (farm, feed) = stopped_farm_with_a_kill().await;
        feed.down.store(true, Ordering::SeqCst);
        let stored = farm.dir.path().join("state/kill-switches.last.json");
        let next = Fleet::new();
        if case == "empty" {
            std::fs::write(&stored, b"").unwrap_or_else(|e| panic!("{e}"));
        } else {
            // The desired state is already signed with the new key; the stored list is not.
            next.write(
                &farm.state_file,
                &farm.fleet.state(2, vec![farm.fleet.decoy()]),
            );
        }
        let node = again(&farm, feed.clone(), |c| {
            if case == "key rotated" {
                c.desired_state.trusted_keys.clear();
                c.desired_state
                    .trusted_keys
                    .insert(next.key_id.clone(), next.public_hex());
            }
        })
        .await;
        assert!(!serves(&node).await, "{case}: the killed decoy is served");
        let ready = node.readiness().err().unwrap_or_default();
        assert!(
            ready.contains(STORED_LIST_UNUSABLE) && ready.contains("stored kill list"),
            "{case}: {ready}"
        );
        // Polls that bring nothing release nothing.
        node.poll_kills_now().await;
        assert!(!serves(&node).await, "{case}");
        // A fresh list that says what is engaged does.
        feed.down.store(false, Ordering::SeqCst);
        let signer = if case == "empty" { &farm.fleet } else { &next };
        feed.publish(signer, Vec::new());
        node.poll_kills_now().await;
        assert!(serves(&node).await, "{case}: {:?}", node.readiness());
        node.shutdown().await;
    }
}

fn set_mode(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .unwrap_or_else(|e| panic!("{e}"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restart_that_may_not_read_the_local_switches_stops_everything() {
    // (what is locked, the switch inside it)
    for (locked, switch) in [("kill", "kill/dcy_x"), ("run", "run/KILL")] {
        let (farm, feed) = stopped_farm_with_a_kill().await;
        feed.publish(&farm.fleet, Vec::new());
        let dir: PathBuf = farm.dir.path().to_path_buf();
        for sub in ["kill", "run"] {
            std::fs::create_dir_all(dir.join(sub)).unwrap_or_else(|e| panic!("{e}"));
        }
        std::fs::write(dir.join(switch), b"").unwrap_or_else(|e| panic!("{e}"));
        set_mode(&dir.join(locked), 0o000);
        if std::fs::read_dir(dir.join(locked)).is_ok() {
            eprintln!("skipping: permissions are not enforced for this user");
            set_mode(&dir.join(locked), 0o700);
            return;
        }
        let node = again(&farm, feed, |c| {
            c.safety.kill_file = Some(dir.join("run/KILL"));
            c.safety.decoy_kill_dir = Some(dir.join("kill"));
        })
        .await;
        let up = serves(&node).await;
        let ready = node.readiness().err().unwrap_or_default();
        set_mode(&dir.join(locked), 0o700);
        node.shutdown().await;
        assert!(!up, "{locked}: served although its switches cannot be read");
        assert!(ready.contains("never read"), "{locked}: {ready}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_kill_that_could_not_be_stored_is_written_later_and_survives_a_restart() {
    let feed = Arc::new(Feed::default());
    let mut farm = Farm::start(FarmOpts {
        kill_source: Some(feed.clone()),
        ..FarmOpts::default()
    })
    .await;
    apply_list(&farm, &feed, Vec::new()).await;
    assert_eq!(farm.node().readiness(), Ok(()));
    let state = farm.dir.path().join("state");
    set_mode(&state, 0o500);
    if std::fs::write(state.join("probe"), b"").is_ok() {
        eprintln!("skipping: permissions are not enforced for this user");
        set_mode(&state, 0o700);
        farm.stop().await;
        return;
    }
    let decoy = farm.fleet.decoy.to_string();
    let stored = farm.node().kill_report().expect("a report").generation;
    let killed = feed.publish(&farm.fleet, vec![entry(KillScope::Decoy, Some(&decoy))]);
    farm.node().poll_kills_now().await;
    // It applies and is not confirmed: a restart would not know it.
    assert_eq!(
        farm.node().kill_report(),
        Some(KillReport {
            generation: stored,
            status: KillStatus::Unsaved,
        })
    );
    assert!(no_answer(farm.http_addr()).await, "the kill itself applies");
    for _ in 0..3 {
        farm.node().poll_kills_now().await;
        let ready = farm.node().readiness().err().unwrap_or_default();
        assert!(ready.contains("not stored"), "{ready}");
    }
    assert!(
        farm.node()
            .metrics_text()
            .contains("rsh_farm_kill_list_ok 0")
    );
    set_mode(&state, 0o700);
    farm.node().poll_kills_now().await;
    assert_eq!(farm.node().readiness(), Ok(()));
    assert_eq!(
        farm.node().kill_report(),
        Some(KillReport {
            generation: killed,
            status: KillStatus::Applied,
        })
    );
    farm.stop().await;
    feed.down.store(true, Ordering::SeqCst);
    let node = again(&farm, feed, |_| {}).await;
    assert!(!serves(&node).await, "the restart does not know the kill");
    node.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restart_in_the_middle_of_an_engaged_switch_keeps_it() {
    let feed = Arc::new(Feed::default());
    let mut farm = Farm::start(FarmOpts {
        kill_source: Some(feed.clone()),
        ..FarmOpts::default()
    })
    .await;
    apply_list(&farm, &feed, Vec::new()).await;
    let decoy = farm.fleet.decoy.to_string();
    // A session is open when the switches are engaged, and they name, with the decoy, a
    // sensor and a group this node has never heard of.
    let mut open = http_session(farm.http_addr()).await;
    let engaged = vec![
        entry(KillScope::Decoy, Some(&decoy)),
        entry(KillScope::Sensor, Some("wg-elsewhere")),
        entry(KillScope::SensorGroup, Some("elsewhere")),
    ];
    apply_list(&farm, &feed, engaged).await;
    let _ = open.write_all(&get_request("/favicon.ico")).await;
    assert!(
        read_response(&mut open).await.is_empty(),
        "the open session was kept"
    );
    assert!(
        farm.node()
            .metrics_text()
            .contains("rsh_farm_kill_switch_unknown_targets 2"),
        "{}",
        farm.node().metrics_text()
    );
    farm.stop().await;

    // The control plane is away when the node starts again: what it stored holds from the
    // first connection, before and after a poll.
    feed.down.store(true, Ordering::SeqCst);
    let node = again(&farm, feed.clone(), |_| {}).await;
    assert!(!serves(&node).await, "served before the first poll");
    assert_eq!(
        node.kill_report().map(|r| r.generation),
        Some(2),
        "the stored list is the one applied"
    );
    node.poll_kills_now().await;
    assert!(!serves(&node).await, "served after a failed poll");
    assert_eq!(
        node.kill_report().map(|r| r.status),
        Some(KillStatus::Unreachable)
    );
    assert!(
        node.metrics_text()
            .contains("rsh_farm_kill_switch_unknown_targets 2")
    );
    // Restarted once more, with the control plane back and the switch still engaged.
    node.shutdown().await;
    feed.down.store(false, Ordering::SeqCst);
    let node = again(&farm, feed.clone(), |_| {}).await;
    node.poll_kills_now().await;
    assert!(
        !serves(&node).await,
        "an engaged switch was released by a restart"
    );
    // Only a newer list that says so releases.
    feed.publish(&farm.fleet, Vec::new());
    node.poll_kills_now().await;
    assert!(serves(&node).await, "{:?}", node.readiness());
    assert!(
        node.metrics_text()
            .contains("rsh_farm_kill_switch_unknown_targets 0")
    );
    node.shutdown().await;
}

// ---------------------------------------------------------------------------------------------
// Versions and races
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_kill_reaches_the_sessions_of_replaced_decoy_versions() {
    let feed = Arc::new(Feed::default());
    let mut farm = Farm::start(FarmOpts {
        kill_source: Some(feed.clone()),
        ..FarmOpts::default()
    })
    .await;
    let addr = farm.http_addr();
    let id = farm.fleet.decoy.to_string();

    let mut old = http_session(addr).await;
    let mut edited = farm.fleet.decoy();
    edited.name = Some("gw-edge-02".into());
    let report = farm.apply(vec![edited.clone()]).await;
    assert_eq!(report.changed, std::slice::from_ref(&id));
    assert_eq!(
        ask(&mut old).await,
        golden("favicon.http"),
        "an edit drains"
    );
    apply_list(&farm, &feed, vec![entry(KillScope::Decoy, Some(&id))]).await;
    assert!(
        closed(&mut old).await,
        "the replaced version's session lived on"
    );
    apply_list(&farm, &feed, Vec::new()).await;

    // Removal reaches them too.
    let mut old = http_session(addr).await;
    edited.name = Some("gw-edge-03".into());
    farm.apply(vec![edited]).await;
    assert_eq!(ask(&mut old).await, golden("favicon.http"));
    let report = farm.apply(Vec::new()).await;
    assert_eq!(report.removed, [id]);
    assert!(
        closed(&mut old).await,
        "a session outlived its removed decoy"
    );
    farm.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_kill_during_a_rebuild_applies_at_once_and_to_the_new_version() {
    let feed = Arc::new(Feed::default());
    let hold = Arc::new(Hold::default());
    let mut farm = Farm::start(FarmOpts {
        kill_source: Some(feed.clone()),
        services: vec![Arc::new(HoldService(hold.clone()))],
        decoys_from: Some(Box::new(|f: &Fleet| vec![hold_decoy(f)])),
        ..FarmOpts::default()
    })
    .await;
    let http = farm.http_addr();
    let port = farm.addr(DECOY_IP, 9000);
    let id = farm.fleet.decoy.to_string();
    let mut session = held_session(port).await;

    let mut edited = hold_decoy(&farm.fleet);
    edited.name = Some("gw-edge-02".into());
    hold.arm();
    farm.generation += 1;
    farm.fleet.write(
        &farm.state_file,
        &farm.fleet.state(farm.generation, vec![edited]),
    );
    let node = farm.node();
    let rebuild = node.poll_now();
    let kill = async {
        hold.until_building().await;
        apply_list(&farm, &feed, vec![entry(KillScope::Decoy, Some(&id))]).await;
        assert!(closed(&mut session).await, "the kill waited for the build");
        assert!(no_answer(http).await);
        assert!(no_answer(port).await);
        hold.release();
    };
    let (report, ()) = tokio::join!(rebuild, kill);
    let report = report
        .unwrap_or_else(|e| panic!("{e}"))
        .unwrap_or_else(|| panic!("nothing applied"));
    assert_eq!(report.changed, [id]);

    // The version that was being built starts killed.
    assert!(no_answer(http).await);
    assert!(no_answer(port).await);
    assert_eq!(hold.served.load(Ordering::SeqCst), 1);
    apply_list(&farm, &feed, Vec::new()).await;
    assert!(answers(http).await);
    drop(held_session(port).await);
    farm.stop().await;
}

/// A connection that has passed the first check and waits for a session slot when the
/// switch is engaged: it must be refused at registration, before a service sees it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_waiting_to_start_is_not_served_after_a_kill() {
    let feed = Arc::new(Feed::default());
    let hold = Arc::new(Hold::default());
    let mut farm = Farm::start(FarmOpts {
        kill_source: Some(feed.clone()),
        services: vec![Arc::new(HoldService(hold.clone()))],
        configure: Some(Box::new(|c: &mut NodeConfig, _| c.limits.max_sessions = 1)),
        decoys_from: Some(Box::new(|f: &Fleet| vec![hold_decoy(f)])),
        ..FarmOpts::default()
    })
    .await;
    let port = farm.addr(DECOY_IP, 9000);
    let id = farm.fleet.decoy.to_string();

    let mut first = held_session(port).await;
    let mut waiting = TcpStream::connect(port)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(hold.served.load(Ordering::SeqCst), 1, "no slot is free");

    apply_list(&farm, &feed, vec![entry(KillScope::Decoy, Some(&id))]).await;
    assert!(closed(&mut first).await);
    let mut got = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), waiting.read_to_end(&mut got))
        .await
        .unwrap_or_else(|_| panic!("the waiting connection stayed open"));
    assert!(got.is_empty(), "{}", String::from_utf8_lossy(&got));
    assert_eq!(hold.served.load(Ordering::SeqCst), 1);
    farm.stop().await;
}

/// The in-memory twin driver, which can hold a lease in the middle of being set up.
#[derive(Default)]
struct HeldDriver {
    inner: MemoryDriver,
    held: AtomicBool,
    entered: AtomicBool,
    release: tokio::sync::Notify,
}

impl TwinDriver for HeldDriver {
    fn name(&self) -> &'static str {
        "memory"
    }
    fn capabilities(&self, spec: &TwinSpec) -> DriverCapabilities {
        self.inner.capabilities(spec)
    }
    fn prepare<'a>(
        &'a self,
        id: &'a TwinId,
        spec: &'a TwinSpec,
    ) -> BoxFuture<'a, Result<(), TwinError>> {
        self.inner.prepare(id, spec)
    }
    fn start<'a>(&'a self, id: &'a TwinId) -> BoxFuture<'a, Result<(), TwinError>> {
        self.inner.start(id)
    }
    fn health<'a>(&'a self, id: &'a TwinId) -> BoxFuture<'a, Result<TwinHealth, TwinError>> {
        self.inner.health(id)
    }
    fn endpoints<'a>(
        &'a self,
        id: &'a TwinId,
    ) -> BoxFuture<'a, Result<Vec<ServiceEndpoint>, TwinError>> {
        self.inner.endpoints(id)
    }
    fn pause<'a>(&'a self, id: &'a TwinId) -> BoxFuture<'a, Result<(), TwinError>> {
        self.inner.pause(id)
    }
    fn resume<'a>(&'a self, id: &'a TwinId) -> BoxFuture<'a, Result<(), TwinError>> {
        self.inner.resume(id)
    }
    fn destroy<'a>(&'a self, id: &'a TwinId) -> BoxFuture<'a, Result<(), TwinError>> {
        self.inner.destroy(id)
    }
    fn sweep(&self) -> BoxFuture<'_, Result<usize, TwinError>> {
        self.inner.sweep()
    }
    fn network_identity<'a>(
        &'a self,
        id: &'a TwinId,
    ) -> BoxFuture<'a, Option<TwinNetworkIdentity>> {
        Box::pin(async move {
            if self.held.load(Ordering::SeqCst) {
                self.entered.store(true, Ordering::SeqCst);
                self.release.notified().await;
            }
            self.inner.network_identity(id).await
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_kill_during_twin_acquisition_discards_the_twin() {
    let twin = twin_server().await;
    let driver = Arc::new(HeldDriver::default());
    driver.inner.set_service_target("http", twin.addr);
    let feed = Arc::new(Feed::default());
    let section = twins_section(twin.addr);
    let mut farm = Farm::start(FarmOpts {
        kill_source: Some(feed.clone()),
        twin_driver: Some(driver.clone()),
        configure: Some(Box::new(move |c: &mut NodeConfig, _| {
            c.twins = Some(section)
        })),
        twin_pools: vec![pool_spec()],
        decoys_from: Some(Box::new(|f: &Fleet| vec![twin_decoy(f)])),
        ..FarmOpts::default()
    })
    .await;
    let addr = farm.http_addr();
    let id = farm.fleet.decoy.to_string();
    let mut s = http_session(addr).await;

    driver.held.store(true, Ordering::SeqCst);
    s.write_all(&get_request("/api/nope"))
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    eventually("the acquisition is under way", || {
        driver.entered.load(Ordering::SeqCst)
    })
    .await;
    let destroyed = driver.inner.counts().1;
    apply_list(&farm, &feed, vec![entry(KillScope::Decoy, Some(&id))]).await;
    // The service is waiting for the twin and does not watch the cancel token: the node
    // aborts it, and nothing of a twin reaches the attacker.
    let mut got = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), s.read_to_end(&mut got))
        .await
        .unwrap_or_else(|_| panic!("the session stayed open"));
    assert!(
        !got.windows(5).any(|w| w == b"twin:"),
        "{}",
        String::from_utf8_lossy(&got)
    );
    driver.held.store(false, Ordering::SeqCst);
    driver.release.notify_waiters();
    eventually("the twin is destroyed", || {
        driver.inner.counts().1 > destroyed
    })
    .await;
    assert_eq!(twin.connections.load(Ordering::SeqCst), 0);

    // The counts came back: after the release the decoy (cap 1) gets a twin again.
    apply_list(&farm, &feed, Vec::new()).await;
    let mut s = http_session(addr).await;
    s.write_all(&get_request("/api/nope"))
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let r = read_response(&mut s).await;
    assert!(
        r.ends_with(b"twin:/api/nope"),
        "{}",
        String::from_utf8_lossy(&r)
    );
    farm.stop().await;
}

// ---------------------------------------------------------------------------------------------
// The desired state's own switches
// ---------------------------------------------------------------------------------------------

/// Docs/07 section 2.4: the twin-farm switch stops twins; the replicas continue.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn twins_disabled_in_the_desired_state_stops_twins_only() {
    let twin = twin_server().await;
    let section = twins_section(twin.addr);
    let mut farm = Farm::start(FarmOpts {
        configure: Some(Box::new(move |c: &mut NodeConfig, _| {
            c.twins = Some(section)
        })),
        twin_pools: vec![pool_spec()],
        decoys_from: Some(Box::new(|f: &Fleet| vec![twin_decoy(f)])),
        ..FarmOpts::default()
    })
    .await;
    let addr = farm.http_addr();
    let miss = get_request("/api/nope");
    let set = |farm: &mut Farm, disabled: bool| {
        farm.generation += 1;
        let mut state = farm
            .fleet
            .state(farm.generation, vec![twin_decoy(&farm.fleet)]);
        state.twins_disabled = disabled;
        farm.fleet.write(&farm.state_file, &state);
    };

    set(&mut farm, true);
    farm.node()
        .poll_now()
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(!farm.node().safety().gate().is_open());
    assert_eq!(
        http_once(addr, &get_request("/favicon.ico")).await,
        golden("favicon.http")
    );
    assert_eq!(http_once(addr, &miss).await, golden("miss-api.http"));
    assert_eq!(twin.connections.load(Ordering::SeqCst), 0);

    // Released: the pool thaws by itself, no operator re-arm.
    set(&mut farm, false);
    farm.node()
        .poll_now()
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let mut answer = Vec::new();
    for _ in 0..200 {
        answer = http_once(addr, &miss).await;
        if answer.ends_with(b"twin:/api/nope") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        answer.ends_with(b"twin:/api/nope"),
        "{}",
        String::from_utf8_lossy(&answer)
    );
    farm.stop().await;
}

/// The node checks the two approvals of a loosened egress policy itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn loosened_egress_without_its_approvals_is_not_served() {
    let mut farm = Farm::start(FarmOpts::default()).await;
    let addr = farm.http_addr();
    let id = farm.fleet.decoy.to_string();
    let mut open = http_session(addr).await;

    let mut loose = farm.fleet.decoy();
    loose.egress.mode = EgressMode::FakeInternet;
    let report = farm.apply(vec![loose.clone()]).await;
    assert!(
        report
            .skipped
            .iter()
            .any(|(d, why)| *d == id && why.starts_with("egress_not_approved")),
        "{report:?}"
    );
    assert!(closed(&mut open).await);
    assert!(no_answer(addr).await);

    loose.approvals = ["first", "second"]
        .map(|who| Approval {
            approver: who.into(),
            scope: ApprovalScope::Egress,
            at: Timestamp::now(&SystemEnv::new()),
            comment: None,
        })
        .to_vec();
    let report = farm.apply(vec![loose]).await;
    assert!(report.skipped.is_empty(), "{report:?}");
    // Served again, on a listener (and ephemeral port) of its own.
    assert!(answers(farm.http_addr()).await);
    farm.stop().await;
}

// ---------------------------------------------------------------------------------------------
// The bound, on a manual clock
// ---------------------------------------------------------------------------------------------

/// Turns the runtime until `ready`, without advancing tokio's clock: what is left is work
/// (and file I/O on blocking threads), not waiting.
async fn settle(what: &str, mut ready: impl FnMut() -> bool) {
    let start = std::time::Instant::now();
    while !ready() {
        assert!(start.elapsed() < Duration::from_secs(20), "{what}");
        tokio::task::yield_now().await;
    }
}

/// Advances tokio's clock in half seconds until `s` ends; returns the clock time that took
/// since `engaged`. Work, and file I/O on blocking threads, gets real time between steps.
async fn ends_after(s: &mut DuplexStream, engaged: tokio::time::Instant) -> Duration {
    let mut b = [0u8; 64];
    while engaged.elapsed() <= Duration::from_secs(60) {
        let start = std::time::Instant::now();
        while start.elapsed() < Duration::from_millis(20) {
            tokio::select! {
                biased;
                r = s.read(&mut b) => {
                    if matches!(r, Ok(0) | Err(_)) {
                        return engaged.elapsed();
                    }
                }
                () = tokio::task::yield_now() => {}
            }
        }
        tokio::time::advance(Duration::from_millis(500)).await;
    }
    panic!("the session was still open after 60 s");
}

/// Docs/07 section 2.4: a switch takes effect within 60 seconds. Both ways a kill reaches a
/// node are timed on tokio's clock while a decoy build hangs: the kill list (its own 5 s
/// poll) and a stop in the desired state (the 10 s desired-state poll of this test).
#[tokio::test(start_paused = true)]
async fn kills_apply_within_the_poll_interval_while_a_build_hangs() {
    let feed = Arc::new(Feed::default());
    let hold = Arc::new(Hold::default());
    let front = Arc::new(ChannelFrontend::new(64));
    let mut farm = Farm::start(FarmOpts {
        kill_source: Some(feed.clone()),
        services: vec![Arc::new(HoldService(hold.clone()))],
        frontend: Some(front.clone()),
        configure: Some(Box::new(|c: &mut NodeConfig, _| {
            c.desired_state.poll_interval_ms = 10_000;
            c.safety.kill_list = Some(KillListSection {
                poll_interval_ms: Some(5_000),
                ..KillListSection::default()
            });
        })),
        decoys_from: Some(Box::new(|f: &Fleet| {
            vec![
                hold_decoy(f),
                f.decoy_with(&f.decoy2, DECOY2_IP, vec![hold_surface()]),
            ]
        })),
        ..FarmOpts::default()
    })
    .await;
    let peer: SocketAddr = "198.51.100.7:40000"
        .parse()
        .unwrap_or_else(|e| panic!("{e}"));
    let one = Endpoint::tcp(decoy_addr(DECOY_IP, 9000));
    let two = Endpoint::tcp(decoy_addr(DECOY2_IP, 9000));
    let mut sessions = Vec::new();
    for to in [one, two] {
        let mut s = front
            .connect(peer, to, 1024)
            .await
            .unwrap_or_else(|| panic!("{to:?} not served"));
        let mut b = [0u8; 6];
        s.read_exact(&mut b).await.unwrap_or_else(|e| panic!("{e}"));
        sessions.push(s);
    }
    let mut second = sessions.pop().unwrap_or_else(|| panic!("two sessions"));
    let mut first = sessions.pop().unwrap_or_else(|| panic!("two sessions"));

    // Generation 2 rebuilds both decoys and its build never ends by itself.
    let mut edited = vec![
        hold_decoy(&farm.fleet),
        farm.fleet
            .decoy_with(&farm.fleet.decoy2, DECOY2_IP, vec![hold_surface()]),
    ];
    for d in &mut edited {
        d.name = Some(format!("{}-v2", d.id));
    }
    hold.arm();
    farm.fleet
        .write(&farm.state_file, &farm.fleet.state(2, edited.clone()));
    tokio::time::advance(Duration::from_millis(10_001)).await;
    hold.until_building().await;

    // The kill list, one poll interval.
    let id = farm.fleet.decoy.to_string();
    feed.publish(&farm.fleet, vec![entry(KillScope::Decoy, Some(&id))]);
    // The hold service ignores the cancel token: the poll interval, then the 2 s grace.
    let took = ends_after(&mut first, tokio::time::Instant::now()).await;
    assert!(took <= Duration::from_secs(10), "{took:?}");

    // A stop in the next desired state (the second decoy retired), one poll interval, while
    // generation 2 is still building.
    edited[1].lifecycle = LifecycleState::Retired;
    farm.fleet
        .write(&farm.state_file, &farm.fleet.state(3, edited));
    let took = ends_after(&mut second, tokio::time::Instant::now()).await;
    assert!(took <= Duration::from_secs(15), "{took:?}");
    assert!(*hold.armed.lock(), "the build was still held");

    hold.release();
    let node = farm.node();
    settle("generation 3 applied", || node.generation() == Some(3)).await;
    farm.stop().await;
}

/// Whether the datagram decoy answers `probe` now: what it sends back within the time.
async fn replies_to(front: &ChannelFrontend, probe: SocketAddr, endpoint: Endpoint) -> usize {
    front.replies().take();
    let _ = front
        .datagram(probe, endpoint, Bytes::from_static(b"ping"))
        .await;
    let mut n = 0;
    for _ in 0..20 {
        n += front
            .replies()
            .take()
            .iter()
            .filter(|(p, _)| *p == probe)
            .count();
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    n
}

/// Datagrams stop with every switch that covers the decoy, replies and timer sends alike.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_kill_stops_datagrams_and_timer_sends_until_it_is_released() {
    let feed = Arc::new(Feed::default());
    let front = Arc::new(ChannelFrontend::new(64));
    let svc = Arc::new(TickService::default());
    let mut farm = Farm::start(FarmOpts {
        kill_source: Some(feed.clone()),
        frontend: Some(front.clone()),
        services: vec![svc.clone()],
        configure: Some(Box::new(|c: &mut NodeConfig, _| {
            c.limits.datagram.tick_interval_ms = 20;
        })),
        decoys_from: Some(Box::new(|f: &Fleet| {
            vec![f.decoy_with(&f.decoy, DECOY_IP, vec![udp(7001)])]
        })),
        ..FarmOpts::default()
    })
    .await;
    let endpoint = Endpoint::udp(decoy_addr(DECOY_IP, 7001));
    let probe = peer(100, 9, 4000);
    let timer_send = || DatagramOut {
        peer: probe,
        local: endpoint.addr,
        bytes: Bytes::from_static(b"late"),
    };
    let decoy = farm.fleet.decoy.to_string();
    let sensor = farm.fleet.sensor.to_string();
    // Both ways out work before any switch.
    assert_eq!(replies_to(&front, probe, endpoint).await, 1);
    svc.instance(7001).queued.lock().push(timer_send());
    let mut sent = 0;
    for _ in 0..100 {
        sent += front.replies().take().len();
        if sent > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(sent, 1, "no timer send");

    for (scope, target) in [
        (KillScope::Decoy, Some(decoy.as_str())),
        (KillScope::Sensor, Some(sensor.as_str())),
        (KillScope::SensorGroup, Some("lab")),
        (KillScope::Global, None),
    ] {
        apply_list(&farm, &feed, vec![entry(scope, target)]).await;
        front.replies().take();
        svc.instance(7001).queued.lock().push(timer_send());
        assert_eq!(
            replies_to(&front, probe, endpoint).await,
            0,
            "{scope:?} answered"
        );
        svc.instance(7001).queued.lock().clear();

        apply_list(&farm, &feed, Vec::new()).await;
        assert_eq!(
            replies_to(&front, probe, endpoint).await,
            1,
            "{scope:?} not released"
        );
    }
    farm.stop().await;
}
