//! The twin agent in process: its server over the in-memory driver, its client, and the pool
//! run through both.
#![cfg(unix)]

mod common;

use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use common::{docker_spec, kind, kind_config, pool_config};
use parking_lot::Mutex;
use proptest::prelude::*;
use rsh_base::{BoxFuture, TestEnv};
use rsh_twin::agent::protocol::{
    Description, ErrorKind, Reply, Request, WireError, decode_reply, decode_request, encode_reply,
    encode_request, read_frame, write_frame,
};
use rsh_twin::agent::{Server, ServerOptions, SocketConfig};
use rsh_twin::driver::agent::{AgentBackend, AgentDriver, AgentDriverConfig};
use rsh_twin::{
    ContainmentProbe, DestroyReason, DriverCapabilities, MemoryDriver, PoolConfig, PoolMode,
    ProbeStatus, ServiceEndpoint, StaticProbe, TwinDriver, TwinError, TwinHealth, TwinId,
    TwinNetworkIdentity, TwinPool, TwinSpec,
};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::UnixStream;
use tokio::runtime::Runtime;
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

const MAX: usize = 256 * 1024;

/// The memory driver: counted, and made to wait, fail or say more for a test.
#[derive(Default)]
struct TestDriver {
    memory: MemoryDriver,
    /// Calls that would act on the host.
    calls: AtomicUsize,
    /// While set, a `prepare` waits for a permit.
    gate: Mutex<Option<Arc<Semaphore>>>,
    preparing: AtomicUsize,
    /// While set, a `destroy` waits for a permit.
    destroy_gate: Mutex<Option<Arc<Semaphore>>>,
    /// The `destroy`s that reached the driver.
    destroys: AtomicUsize,
    /// While set, a `sweep` waits for a permit.
    sweep_gate: Mutex<Option<Arc<Semaphore>>>,
    /// The `sweep`s that reached the driver.
    sweeps: AtomicUsize,
    identity: Mutex<Option<TwinNetworkIdentity>>,
    /// The spec of the last `prepare`.
    given: Mutex<Option<TwinSpec>>,
    health_panics: AtomicBool,
    sweep_fails: AtomicBool,
    /// What the driver lists as its own, when a test says so.
    owned: Mutex<Option<Vec<TwinId>>>,
}

impl TestDriver {
    fn called(&self) {
        self.calls.fetch_add(1, Ordering::SeqCst);
    }

    fn hold_prepares(&self) -> Arc<Semaphore> {
        let gate = Arc::new(Semaphore::new(0));
        *self.gate.lock() = Some(gate.clone());
        gate
    }
}

impl TwinDriver for TestDriver {
    fn name(&self) -> &'static str {
        "memory"
    }

    fn capabilities(&self, spec: &TwinSpec) -> DriverCapabilities {
        self.memory.capabilities(spec)
    }

    fn prepare<'a>(
        &'a self,
        id: &'a TwinId,
        spec: &'a TwinSpec,
    ) -> BoxFuture<'a, Result<(), TwinError>> {
        Box::pin(async move {
            self.called();
            *self.given.lock() = Some(spec.clone());
            let gate = self.gate.lock().clone();
            if let Some(gate) = gate {
                self.preparing.fetch_add(1, Ordering::SeqCst);
                gate.acquire().await.expect("gate").forget();
            }
            self.memory.prepare(id, spec).await
        })
    }

    fn start<'a>(&'a self, id: &'a TwinId) -> BoxFuture<'a, Result<(), TwinError>> {
        self.called();
        self.memory.start(id)
    }

    fn health<'a>(&'a self, id: &'a TwinId) -> BoxFuture<'a, Result<TwinHealth, TwinError>> {
        self.called();
        if self.health_panics.load(Ordering::SeqCst) {
            return Box::pin(async { panic!("the test driver panics") });
        }
        self.memory.health(id)
    }

    fn endpoints<'a>(
        &'a self,
        id: &'a TwinId,
    ) -> BoxFuture<'a, Result<Vec<ServiceEndpoint>, TwinError>> {
        self.called();
        self.memory.endpoints(id)
    }

    fn pause<'a>(&'a self, id: &'a TwinId) -> BoxFuture<'a, Result<(), TwinError>> {
        self.called();
        self.memory.pause(id)
    }

    fn resume<'a>(&'a self, id: &'a TwinId) -> BoxFuture<'a, Result<(), TwinError>> {
        self.called();
        self.memory.resume(id)
    }

    fn destroy<'a>(&'a self, id: &'a TwinId) -> BoxFuture<'a, Result<(), TwinError>> {
        Box::pin(async move {
            self.called();
            self.destroys.fetch_add(1, Ordering::SeqCst);
            let gate = self.destroy_gate.lock().clone();
            if let Some(gate) = gate {
                gate.acquire().await.expect("gate").forget();
            }
            self.memory.destroy(id).await
        })
    }

    fn sweep(&self) -> BoxFuture<'_, Result<usize, TwinError>> {
        self.called();
        if self.sweep_fails.load(Ordering::SeqCst) {
            return Box::pin(async {
                Err(TwinError::Driver {
                    driver: "memory",
                    op: "sweep",
                    detail: "cannot read /srv/jail/x".into(),
                })
            });
        }
        let gate = self.sweep_gate.lock().clone();
        match gate {
            Some(gate) => Box::pin(async move {
                self.sweeps.fetch_add(1, Ordering::SeqCst);
                gate.acquire().await.expect("gate").forget();
                self.memory.sweep().await
            }),
            None => self.memory.sweep(),
        }
    }

    fn owned_twins(&self) -> BoxFuture<'_, Result<Option<Vec<TwinId>>, TwinError>> {
        let owned = self.owned.lock().clone();
        Box::pin(async move { Ok(owned) })
    }

    fn sweep_unattributed(&self) -> BoxFuture<'_, Result<usize, TwinError>> {
        self.called();
        Box::pin(async { Ok(3) })
    }

    fn watch<'a>(&'a self, id: &'a TwinId) -> BoxFuture<'a, String> {
        self.called();
        self.memory.watch(id)
    }

    fn network_identity<'a>(&'a self, _: &'a TwinId) -> BoxFuture<'a, Option<TwinNetworkIdentity>> {
        self.called();
        let identity = self.identity.lock().clone();
        Box::pin(async move { identity })
    }
}

fn id(n: u32) -> TwinId {
    TwinId::parse(&format!("twn{n:016x}")).expect("id")
}

fn dir() -> tempfile::TempDir {
    tempfile::tempdir().expect("temporary directory")
}

fn my_uid(of: &Path) -> u32 {
    std::fs::metadata(of).expect("metadata").uid()
}

fn options(socket: &Path) -> ServerOptions {
    let socket = SocketConfig {
        path: socket.to_path_buf(),
        group: None,
        mode: 0o660,
        allow_uids: vec![my_uid(socket.parent().expect("parent"))],
    };
    ServerOptions::new(socket, Duration::from_secs(120), 8)
}

/// A running agent, in a runtime of its own so that it can be ended as a crash ends it.
struct Agent {
    server: Server,
    stop: CancellationToken,
    task: Option<tokio::task::JoinHandle<Result<(), TwinError>>>,
    runtime: Option<Runtime>,
}

impl Agent {
    fn start(options: ServerOptions, driver: Arc<dyn TwinDriver>) -> Self {
        let server = Server::new(
            options,
            driver,
            vec![docker_spec("web")],
            vec!["10.99.0.2".parse().expect("address")],
        )
        .expect("server");
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("runtime");
        let stop = CancellationToken::new();
        let listener = {
            let _in = runtime.enter();
            // The one before may still be going away.
            let mut tries = 0;
            loop {
                match server.bind() {
                    Ok(listener) => break listener,
                    Err(e) if tries < 100 => {
                        tries += 1;
                        std::thread::sleep(Duration::from_millis(20));
                        let _ = e;
                    }
                    Err(e) => panic!("bind: {e}"),
                }
            }
        };
        let task = runtime.spawn({
            let (server, stop) = (server.clone(), stop.clone());
            async move { server.serve(listener, stop).await }
        });
        Self {
            server,
            stop,
            task: Some(task),
            runtime: Some(runtime),
        }
    }

    /// Ends the agent as SIGTERM does.
    async fn stop(mut self) -> Result<(), TwinError> {
        self.stop.cancel();
        let task = self.task.take().expect("task");
        timeout(Duration::from_secs(20), task)
            .await
            .expect("the agent stops")
            .expect("no panic")
    }
}

impl Drop for Agent {
    /// As `kill -9` does: nothing is tidied.
    fn drop(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
    }
}

fn client_config(socket: &Path) -> AgentDriverConfig {
    let mut config = AgentDriverConfig::new(socket);
    config.driver = AgentBackend::Memory;
    config.retry_ms = 500;
    config.timeouts.prepare_ms = 10_000;
    config.timeouts.destroy_ms = 10_000;
    config
}

fn client(socket: &Path) -> AgentDriver {
    AgentDriver::new(client_config(socket)).expect("client")
}

/// One request on a connection of its own, as any program could send it.
async fn ask(socket: &Path, request: &Request) -> Reply {
    let mut io = UnixStream::connect(socket).await.expect("connect");
    let body = encode_request(request).expect("request");
    write_frame(&mut io, &body, MAX).await.expect("sent");
    let reply = timeout(Duration::from_secs(10), read_frame(&mut io, MAX))
        .await
        .expect("in time")
        .expect("a reply");
    decode_reply(&reply).expect("decodes")
}

fn refused(reply: Reply) -> (ErrorKind, String) {
    match reply {
        Reply::Error(e) => (e.kind, e.detail),
        other => panic!("not refused: {other:?}"),
    }
}

async fn until(what: &str, mut ready: impl FnMut() -> bool) {
    timeout(Duration::from_secs(20), async {
        while !ready() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("never: {what}"));
}

async fn instance_of(socket: &Path) -> String {
    match ask(socket, &Request::Describe).await {
        Reply::Description(d) => d.instance,
        other => panic!("not a description: {other:?}"),
    }
}

/// A `prepare` for the agent that answers on `socket` now.
async fn prepare_of(socket: &Path, n: u32) -> Request {
    Request::Prepare {
        id: id(n),
        spec: Box::new(docker_spec("web")),
        instance: instance_of(socket).await,
    }
}

#[tokio::test]
async fn every_operation_goes_both_ways() {
    let d = dir();
    let socket = d.path().join("a.sock");
    let driver = Arc::new(TestDriver::default());
    let agent = Agent::start(options(&socket), driver.clone());
    let client = Arc::new(client(&socket));
    let spec = docker_spec("web");
    assert_eq!(client.name(), "memory");
    // Before the agent has spoken, nothing is claimed that the driver would have to do.
    assert!(!client.capabilities(&spec).snapshot_restore);

    let said = client.describe().await.expect("describe");
    assert_eq!(said.driver, "memory");
    assert_eq!(said.kinds.len(), 1);
    assert_eq!(said.slots, [std::net::IpAddr::from([10, 99, 0, 2])]);
    assert_eq!(said.abandon_after_ms, 120_000);
    assert_eq!(
        client.capabilities(&spec),
        MemoryDriver::new().capabilities(&spec)
    );

    let one = id(1);
    client.prepare(&one, &spec).await.expect("prepare");
    assert_eq!(agent.server.twins(), std::slice::from_ref(&one));
    assert_eq!(driver.memory.live_twins(), std::slice::from_ref(&one));
    assert!(matches!(
        client.health(&one).await.expect("health"),
        TwinHealth::Unhealthy { reason } if reason == "not started"
    ));
    client.start(&one).await.expect("start");
    assert_eq!(
        client.health(&one).await.expect("health"),
        TwinHealth::Healthy
    );
    assert_eq!(
        client.endpoints(&one).await.expect("endpoints"),
        driver.memory.endpoints(&one).await.expect("endpoints")
    );
    client.pause(&one).await.expect("pause");
    assert!(driver.memory.is_paused(&one));
    client.resume(&one).await.expect("resume");
    assert!(!driver.memory.is_paused(&one));
    assert_eq!(client.owned_twins().await.expect("owned"), None);
    assert_eq!(client.sweep_unattributed().await.expect("sweep"), 3);

    assert_eq!(client.network_identity(&one).await, None);
    let identity = TwinNetworkIdentity {
        twin_address: Some([10, 20, 0, 2].into()),
        source_addresses: vec![[10, 99, 0, 2].into()],
        ..TwinNetworkIdentity::default()
    };
    *driver.identity.lock() = Some(identity.clone());
    assert_eq!(client.network_identity(&one).await, Some(identity.clone()));
    // An identity that is no slot's would attribute a twin's traffic to nothing.
    for sources in [vec![[10, 99, 9, 2].into()], vec![]] {
        *driver.identity.lock() = Some(TwinNetworkIdentity {
            source_addresses: sources,
            ..identity.clone()
        });
        assert_eq!(client.network_identity(&one).await, None);
    }

    let watching = tokio::spawn({
        let (client, one) = (client.clone(), one.clone());
        async move { client.watch(&one).await }
    });
    driver.memory.end_twin(&one, "the machine stopped");
    assert_eq!(watching.await.expect("watch"), "the machine stopped");

    client.destroy(&one).await.expect("destroy");
    client.destroy(&one).await.expect("destroy again");
    assert!(agent.server.twins().is_empty());
    assert!(driver.memory.live_twins().is_empty());
    assert!(matches!(
        client.endpoints(&one).await,
        Err(TwinError::UnknownTwin(_))
    ));
    assert_eq!(
        client.watch(&one).await,
        "the twin agent has no twin of this id"
    );

    // A watch hears of a destroy.
    let two = id(2);
    client.prepare(&two, &spec).await.expect("prepare");
    let watching = tokio::spawn({
        let (client, two) = (client.clone(), two.clone());
        async move { client.watch(&two).await }
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    client.destroy(&two).await.expect("destroy");
    let reason = watching.await.expect("watch");
    assert!(
        reason.contains("destroyed") || reason.contains("no twin"),
        "{reason}"
    );

    client.prepare(&id(3), &spec).await.expect("prepare");
    client.prepare(&id(4), &spec).await.expect("prepare");
    assert_eq!(client.sweep().await.expect("sweep"), 2);
    assert!(agent.server.twins().is_empty());
    assert!(driver.memory.live_twins().is_empty());
    agent.stop().await.expect("stopped");
    assert!(!socket.exists(), "the socket is removed");
}

#[tokio::test]
async fn a_user_that_is_not_allowed_gets_nothing() {
    let d = dir();
    let socket = d.path().join("a.sock");
    let driver = Arc::new(TestDriver::default());
    let mut o = options(&socket);
    o.socket.allow_uids = vec![my_uid(d.path()).wrapping_add(1)];
    let _agent = Agent::start(o, driver.clone());
    let client = client(&socket);
    assert!(client.describe().await.is_err());
    assert!(client.prepare(&id(1), &docker_spec("web")).await.is_err());
    assert!(client.sweep().await.is_err());
    assert_eq!(driver.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn only_the_agents_own_twins_are_made() {
    let d = dir();
    let socket = d.path().join("a.sock");
    let driver = Arc::new(TestDriver::default());
    let mut o = options(&socket);
    o.max_twins = 2;
    let agent = Agent::start(o, driver.clone());
    let client = client(&socket);

    let mut more = docker_spec("web");
    more.limits.memory_mib += 1;
    let e = client.prepare(&id(10), &more).await.expect_err("refused");
    assert!(
        matches!(&e, TwinError::Config(why) if why.contains("differs") && why.contains("(limits)")),
        "{e}"
    );
    let mut other = docker_spec("mail");
    other.kind = kind("mail");
    let e = client.prepare(&id(10), &other).await.expect_err("refused");
    assert!(matches!(e, TwinError::UnknownKind(_)), "{e}");
    assert_eq!(driver.calls.load(Ordering::SeqCst), 0);

    let spec = docker_spec("web");
    client.prepare(&id(10), &spec).await.expect("prepare");
    let e = client.prepare(&id(10), &spec).await.expect_err("twice");
    assert!(e.to_string().contains("live"), "{e}");
    client.prepare(&id(11), &spec).await.expect("prepare");
    let e = client.prepare(&id(12), &spec).await.expect_err("full");
    assert!(
        matches!(&e, TwinError::NoCapacity { kind: k, .. } if k == "web"),
        "{e}"
    );
    assert_eq!(agent.server.twins(), [id(10), id(11)]);

    // An id that is not one does not even parse.
    let mut io = UnixStream::connect(&socket).await.expect("connect");
    let body = br#"{"v":1,"request":{"destroy":{"id":"../etc"}}}"#;
    write_frame(&mut io, body, MAX).await.expect("sent");
    let reply = read_frame(&mut io, MAX).await.expect("reply");
    let (why, _) = refused(decode_reply(&reply).expect("decodes"));
    assert_eq!(why, ErrorKind::Protocol);
}

/// The farm lowers a kind's limits to those of the pool the control plane gave it.
#[tokio::test]
async fn limits_may_be_lower_than_the_agents_and_never_higher() {
    let d = dir();
    let socket = d.path().join("a.sock");
    let driver = Arc::new(TestDriver::default());
    let _agent = Agent::start(options(&socket), driver.clone());
    let client = client(&socket);

    type Limit = fn(&mut TwinSpec) -> &mut u32;
    let limits: [Limit; 5] = [
        |s| &mut s.limits.cpu_millis,
        |s| &mut s.limits.memory_mib,
        |s| &mut s.limits.disk_mib,
        |s| &mut s.limits.bandwidth_kbit,
        |s| &mut s.limits.max_pids,
    ];
    let mut lower = docker_spec("web");
    for limit in limits {
        // Below the agent's in every other limit: one above it is enough.
        let mut one_over = docker_spec("web");
        limits.iter().for_each(|l| *l(&mut one_over) -= 1);
        *limit(&mut one_over) += 2;
        let e = client.prepare(&id(1), &one_over).await.expect_err("over");
        assert!(e.to_string().contains("(limits)"), "{e}");
        let mut none = docker_spec("web");
        *limit(&mut none) = 0;
        let e = client.prepare(&id(1), &none).await.expect_err("none");
        assert!(matches!(e, TwinError::Config(_)), "{e}");
        *limit(&mut lower) -= 1;
    }
    assert_eq!(driver.calls.load(Ordering::SeqCst), 0);
    client.prepare(&id(1), &lower).await.expect("lower limits");
    assert_eq!(driver.given.lock().as_ref(), Some(&lower));
}

#[tokio::test]
async fn frames_too_large_truncated_or_unreadable_are_refused() {
    let d = dir();
    let socket = d.path().join("a.sock");
    let driver = Arc::new(TestDriver::default());
    let _agent = Agent::start(options(&socket), driver.clone());

    // Larger than allowed: refused on its length, without being read.
    let mut io = UnixStream::connect(&socket).await.expect("connect");
    io.write_all(&(MAX as u32 + 1).to_be_bytes())
        .await
        .expect("sent");
    let reply = read_frame(&mut io, MAX).await.expect("a reply");
    let (why, detail) = refused(decode_reply(&reply).expect("decodes"));
    assert_eq!(why, ErrorKind::Protocol, "{detail}");

    // Cut short: nothing to answer.
    let mut io = UnixStream::connect(&socket).await.expect("connect");
    io.write_all(&100u32.to_be_bytes()).await.expect("sent");
    io.write_all(b"{\"v\":1").await.expect("sent");
    io.shutdown().await.expect("closed");
    let mut rest = Vec::new();
    timeout(Duration::from_secs(5), io.read_to_end(&mut rest))
        .await
        .expect("closed by the agent")
        .expect("read");
    assert!(rest.is_empty());

    for body in [
        &b"{}"[..],
        b"not json",
        br#"{"v":2,"request":"describe"}"#,
        br#"{"v":1,"request":"reboot"}"#,
        br#"{"v":1,"request":{"start":{"id":"a","more":1}}}"#,
        br#"{"v":1,"request":"describe","more":1}"#,
    ] {
        let mut io = UnixStream::connect(&socket).await.expect("connect");
        write_frame(&mut io, body, MAX).await.expect("sent");
        let reply = read_frame(&mut io, MAX).await.expect("a reply");
        let (why, _) = refused(decode_reply(&reply).expect("decodes"));
        assert_eq!(why, ErrorKind::Protocol, "{body:?}");
    }
    assert_eq!(driver.calls.load(Ordering::SeqCst), 0);
    assert!(matches!(
        ask(&socket, &Request::Describe).await,
        Reply::Description(_)
    ));
}

#[test]
fn arbitrary_bytes_never_reach_the_driver() {
    let d = dir();
    let socket = d.path().join("a.sock");
    let driver = Arc::new(TestDriver::default());
    let agent = Agent::start(options(&socket), driver.clone());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let send = |bytes: Vec<u8>| {
        runtime.block_on(async {
            let mut io = UnixStream::connect(&socket).await.expect("connect");
            // The agent may refuse and close before the last byte is taken.
            let _ = io.write_all(&bytes).await;
            let _ = io.shutdown().await;
            let mut rest = Vec::new();
            let _ = timeout(Duration::from_secs(20), io.read_to_end(&mut rest))
                .await
                .expect("the agent lets go");
        });
    };
    let mut proptest = proptest::test_runner::TestRunner::new(ProptestConfig::with_cases(128));
    let raw = prop::collection::vec(any::<u8>(), 0..2048);
    let framed = prop_oneof![
        prop::collection::vec(any::<u8>(), 0..2048),
        // Close to a request: the right envelope around anything.
        "[ -~]{0,200}".prop_map(|s| format!("{{\"v\":1,\"request\":{s}}}").into_bytes()),
    ]
    .prop_map(|body| {
        let mut bytes = (body.len() as u32).to_be_bytes().to_vec();
        bytes.extend(body);
        bytes
    });
    proptest
        .run(&prop_oneof![raw, framed], |bytes| {
            send(bytes);
            prop_assert_eq!(driver.calls.load(Ordering::SeqCst), 0);
            Ok(())
        })
        .expect("no case fails");
    assert!(agent.server.twins().is_empty());
    runtime.block_on(async {
        assert!(matches!(
            ask(&socket, &Request::Describe).await,
            Reply::Description(_)
        ));
    });
}

proptest! {
    #[test]
    fn decoding_never_panics(bytes in prop::collection::vec(any::<u8>(), 0..512)) {
        let _ = decode_request(&bytes);
        let _ = decode_reply(&bytes);
    }
}

#[tokio::test]
async fn callers_that_stall_or_leave_hold_nothing_up() {
    let d = dir();
    let socket = d.path().join("a.sock");
    let driver = Arc::new(TestDriver::default());
    let mut o = options(&socket);
    o.limits.max_connections = 4;
    o.limits.request_timeout_ms = 500;
    let _agent = Agent::start(o, driver.clone());

    let mut stalled = Vec::new();
    for half in [&b""[..], b"\0\0", b"\0\0\0\x08{\"v\"", b""] {
        let mut io = UnixStream::connect(&socket).await.expect("connect");
        io.write_all(half).await.expect("sent");
        stalled.push(io);
    }
    // Every place is taken: the next caller is turned away, not kept waiting.
    let turned_away = client(&socket).describe().await;
    assert!(turned_away.is_err());
    // The stalled ones are dropped after their time.
    for io in &mut stalled {
        let mut rest = Vec::new();
        timeout(Duration::from_secs(5), io.read_to_end(&mut rest))
            .await
            .expect("dropped")
            .expect("read");
        assert!(rest.is_empty());
    }
    client(&socket).describe().await.expect("places are free");

    // Callers that leave before the answer.
    for _ in 0..16 {
        let mut io = UnixStream::connect(&socket).await.expect("connect");
        let body = encode_request(&Request::Health { id: id(9) }).expect("request");
        let _ = write_frame(&mut io, &body, MAX).await;
        drop(io);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    client(&socket).describe().await.expect("still there");
}

#[tokio::test]
async fn a_twin_made_for_a_caller_that_left_is_destroyed() {
    let d = dir();
    let socket = d.path().join("a.sock");
    let driver = Arc::new(TestDriver::default());
    let gate = driver.hold_prepares();
    let agent = Agent::start(options(&socket), driver.clone());

    let mut io = UnixStream::connect(&socket).await.expect("connect");
    let body = encode_request(&prepare_of(&socket, 1).await).expect("request");
    write_frame(&mut io, &body, MAX).await.expect("sent");
    until("the prepare runs", || {
        driver.preparing.load(Ordering::SeqCst) == 1
    })
    .await;
    drop(io);
    tokio::time::sleep(Duration::from_millis(100)).await;
    // The prepare is not cut short: it ends, and what it made is destroyed.
    gate.add_permits(1);
    until("destroyed", || {
        driver.memory.counts() == (1, 1) && agent.server.twins().is_empty()
    })
    .await;
}

#[tokio::test]
async fn a_destroy_during_a_prepare_undoes_it() {
    let d = dir();
    let socket = d.path().join("a.sock");
    let driver = Arc::new(TestDriver::default());
    let gate = driver.hold_prepares();
    let agent = Agent::start(options(&socket), driver.clone());
    let client = Arc::new(client(&socket));
    let preparing = tokio::spawn({
        let client = client.clone();
        async move { client.prepare(&id(1), &docker_spec("web")).await }
    });
    until("the prepare runs", || {
        driver.preparing.load(Ordering::SeqCst) == 1
    })
    .await;
    client.destroy(&id(1)).await.expect("destroy");
    // The id stays taken until the prepare has ended.
    assert_eq!(agent.server.twins(), [id(1)]);
    gate.add_permits(1);
    assert!(preparing.await.expect("task").is_err());
    assert!(agent.server.twins().is_empty());
    assert!(driver.memory.live_twins().is_empty());
}

#[tokio::test]
async fn without_requests_every_twin_is_destroyed() {
    let d = dir();
    let socket = d.path().join("a.sock");
    let driver = Arc::new(TestDriver::default());
    let mut o = options(&socket);
    o.abandon_after = Duration::from_millis(400);
    let agent = Agent::start(o, driver.clone());
    // No client that says it is there.
    let before = instance_of(&socket).await;
    assert_eq!(
        ask(&socket, &prepare_of(&socket, 1).await).await,
        Reply::Done
    );
    assert_eq!(driver.memory.live_twins(), [id(1)]);
    until("abandoned", || {
        driver.memory.live_twins().is_empty() && agent.server.twins().is_empty()
    })
    .await;

    // Its slots are free again, so it is another instance: who counted on the one before is
    // told so.
    assert_ne!(instance_of(&socket).await, before);

    // A farm that holds a twin and asks nothing about it still says it is there.
    let farm = client(&socket);
    farm.prepare(&id(2), &docker_spec("web"))
        .await
        .expect("prepare");
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(driver.memory.live_twins(), [id(2)]);
    // Gone, it is noticed.
    drop(farm);
    until("abandoned", || driver.memory.live_twins().is_empty()).await;
}

#[tokio::test]
async fn stopping_destroys_every_twin_and_tells_the_watchers() {
    let d = dir();
    let socket = d.path().join("a.sock");
    let driver = Arc::new(TestDriver::default());
    let agent = Agent::start(options(&socket), driver.clone());
    let client = Arc::new(client(&socket));
    let spec = docker_spec("web");
    client.prepare(&id(1), &spec).await.expect("prepare");
    client.prepare(&id(2), &spec).await.expect("prepare");
    let watching = tokio::spawn({
        let client = client.clone();
        async move { client.watch(&id(1)).await }
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    agent.stop().await.expect("every twin destroyed");
    assert!(driver.memory.live_twins().is_empty());
    assert!(!socket.exists());
    let reason = watching.await.expect("watch");
    assert!(reason.contains("destroyed"), "{reason}");
}

#[tokio::test]
async fn a_stop_that_cannot_destroy_says_so() {
    let d = dir();
    let socket = d.path().join("a.sock");
    let driver = Arc::new(TestDriver::default());
    let agent = Agent::start(options(&socket), driver.clone());
    let client = client(&socket);
    client
        .prepare(&id(1), &docker_spec("web"))
        .await
        .expect("prepare");
    driver.sweep_fails.store(true, Ordering::SeqCst);
    // The sweep fails: the twins are destroyed one by one, and here none can be.
    let e = client.sweep().await;
    assert_eq!(e.expect("by one"), 1);
    client
        .prepare(&id(2), &docker_spec("web"))
        .await
        .expect("prepare");
    driver.memory.set_destroy_failure(true);
    let e = client.destroy(&id(2)).await.expect_err("cannot");
    assert!(e.to_string().contains("injected"), "{e}");
    let e = agent.stop().await.expect_err("one is left");
    assert!(e.to_string().contains("could not be destroyed"), "{e}");
}

#[tokio::test]
async fn a_driver_that_panics_fails_one_call() {
    let d = dir();
    let socket = d.path().join("a.sock");
    let driver = Arc::new(TestDriver::default());
    let _agent = Agent::start(options(&socket), driver.clone());
    let client = client(&socket);
    client
        .prepare(&id(1), &docker_spec("web"))
        .await
        .expect("prepare");
    driver.health_panics.store(true, Ordering::SeqCst);
    let e = client.health(&id(1)).await.expect_err("panicked");
    assert!(e.to_string().contains("panicked"), "{e}");
    client.destroy(&id(1)).await.expect("destroy");
}

#[tokio::test]
async fn what_an_earlier_run_left_is_swept() {
    let d = dir();
    let driver = Arc::new(TestDriver::default());
    driver
        .memory
        .prepare(&id(8), &docker_spec("web"))
        .await
        .expect("left over");
    let server = Server::new(
        options(&d.path().join("a.sock")),
        driver.clone(),
        vec![docker_spec("web")],
        vec![],
    )
    .expect("server");
    assert_eq!(server.sweep_leftovers().await.expect("sweep"), 1);
    assert!(driver.memory.live_twins().is_empty());
}

#[tokio::test]
async fn the_socket_replaces_only_a_dead_socket() {
    let d = dir();
    let socket = d.path().join("run/a.sock");
    let driver = Arc::new(TestDriver::default());
    let server = |socket: &Path| {
        let mut o = options(&d.path().join("x"));
        o.socket.path = socket.to_path_buf();
        Server::new(o, driver.clone(), vec![docker_spec("web")], vec![]).expect("server")
    };

    let file = d.path().join("file");
    std::fs::write(&file, b"keep").expect("write");
    assert!(server(&file).bind().is_err());
    assert_eq!(std::fs::read(&file).expect("read"), b"keep");
    let folder = d.path().join("folder");
    std::fs::create_dir(&folder).expect("mkdir");
    assert!(server(&folder).bind().is_err());

    let listening = server(&socket).bind().expect("bind");
    let meta = std::fs::metadata(&socket).expect("metadata");
    assert_eq!(meta.permissions().mode() & 0o777, 0o660);
    let e = server(&socket).bind().expect_err("answered");
    assert!(e.to_string().contains("answers"), "{e}");
    drop(listening);
    server(&socket).bind().expect("a dead socket is replaced");
}

#[tokio::test]
async fn a_client_rides_through_a_restart_of_the_agent() {
    let d = dir();
    let socket = d.path().join("a.sock");
    let driver = Arc::new(TestDriver::default());
    let agent = Agent::start(options(&socket), driver.clone());
    let client = Arc::new(client(&socket));
    let spec = docker_spec("web");
    client.prepare(&id(1), &spec).await.expect("prepare");
    client.prepare(&id(2), &spec).await.expect("prepare");
    let watching = tokio::spawn({
        let client = client.clone();
        async move { client.watch(&id(1)).await }
    });
    tokio::time::sleep(Duration::from_millis(100)).await;

    drop(agent);
    until("the socket is dead", || {
        std::os::unix::net::UnixStream::connect(&socket).is_err()
    })
    .await;
    assert!(client.health(&id(1)).await.is_err());
    // A destroy waits for the agent that is coming back.
    let destroying = tokio::spawn({
        let client = client.clone();
        async move { client.destroy(&id(2)).await }
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    // The new agent has swept what the old one left, and knows none of it.
    let fresh = Arc::new(TestDriver::default());
    let _agent = Agent::start(options(&socket), fresh.clone());
    destroying.await.expect("task").expect("destroyed");
    assert!(matches!(
        client.health(&id(1)).await,
        Err(TwinError::UnknownTwin(_))
    ));
    assert_eq!(
        watching.await.expect("watch"),
        "the twin agent was restarted"
    );
    client.destroy(&id(1)).await.expect("nothing to destroy");
    client.prepare(&id(3), &spec).await.expect("prepare");
    assert_eq!(fresh.memory.live_twins(), [id(3)]);
}

#[tokio::test]
async fn a_prepare_that_never_arrived_needs_no_destroy() {
    let d = dir();
    let socket = d.path().join("a.sock");
    let client = client(&socket);
    let spec = docker_spec("web");
    let e = client.prepare(&id(1), &spec).await.expect_err("away");
    assert!(e.to_string().contains("does not answer"), "{e}");
    // Nothing was made: the destroy that follows succeeds, at once.
    client.destroy(&id(1)).await.expect("nothing to destroy");
    // Any other id may be a twin: that is not claimed.
    assert!(client.destroy(&id(1)).await.is_err());
    assert!(client.destroy(&id(7)).await.is_err());
    assert!(client.start(&id(7)).await.is_err());
    assert!(client.owned_twins().await.is_err());
    assert_eq!(client.network_identity(&id(7)).await, None);
}

#[tokio::test]
async fn an_id_whose_prepare_did_arrive_is_destroyed_for_real() {
    let d = dir();
    let socket = d.path().join("a.sock");
    let client = client(&socket);
    let spec = docker_spec("web");
    assert!(client.prepare(&id(1), &spec).await.is_err());
    let driver = Arc::new(TestDriver::default());
    let agent = Agent::start(options(&socket), driver.clone());
    // The same id again, and this time it arrives: there is a twin now.
    client.prepare(&id(1), &spec).await.expect("prepare");
    client.destroy(&id(1)).await.expect("destroyed");
    assert!(driver.memory.live_twins().is_empty());

    // The other way round: one that does not arrive does not undo one that did.
    client.prepare(&id(2), &spec).await.expect("prepare");
    drop(agent);
    until("the socket is dead", || {
        std::os::unix::net::UnixStream::connect(&socket).is_err()
    })
    .await;
    assert!(client.prepare(&id(2), &spec).await.is_err());
    assert!(client.destroy(&id(2)).await.is_err(), "it may be running");
}

#[tokio::test]
async fn an_agent_of_another_driver_is_not_used() {
    let d = dir();
    let socket = d.path().join("a.sock");
    let driver = Arc::new(TestDriver::default());
    let _agent = Agent::start(options(&socket), driver.clone());
    let mut config = client_config(&socket);
    config.driver = AgentBackend::Firecracker;
    let client = AgentDriver::new(config).expect("client");
    let e = client
        .prepare(&id(1), &docker_spec("web"))
        .await
        .expect_err("refused");
    assert!(matches!(e, TwinError::Config(_)), "{e}");
    client.destroy(&id(1)).await.expect("nothing to destroy");
    assert_eq!(driver.calls.load(Ordering::SeqCst), 0);
}

struct PoolRig {
    pool: TwinPool,
    probe: Arc<StaticProbe>,
}

/// The pool as `common::harness` makes it, over the client.
fn pool_over(socket: &Path, config: PoolConfig) -> PoolRig {
    let probe = Arc::new(StaticProbe::healthy("containment"));
    let pool = TwinPool::new(
        config,
        Arc::new(client(socket)),
        Arc::new(TestEnv::default()),
        Arc::new(rsh_twin::RecordingObserver::default()),
        vec![probe.clone() as Arc<dyn ContainmentProbe>],
    )
    .expect("pool");
    PoolRig { pool, probe }
}

#[tokio::test]
async fn the_pool_runs_over_the_client() {
    let d = dir();
    let socket = d.path().join("a.sock");
    let driver = Arc::new(TestDriver::default());
    let _agent = Agent::start(options(&socket), driver.clone());
    let rig = pool_over(&socket, pool_config(vec![kind_config("web", 2, 3)], 4));
    let web = kind("web");

    // Nothing before containment is confirmed.
    assert!(rig.pool.acquire(&web, "s1").await.is_err());
    assert!(driver.memory.live_twins().is_empty());

    let report = rig.pool.maintain().await;
    assert!(report.probes_ok);
    assert_eq!(report.created, 2);
    let lease = rig.pool.acquire(&web, "s1").await.expect("lease");
    assert!(lease.endpoint("http").is_some());
    let again = rig.pool.acquire(&web, "s1").await.expect("pinned");
    assert_eq!(lease.twin_id(), again.twin_id());

    // A session that ends takes its twin; the warm pool refills.
    assert_eq!(
        rig.pool
            .end_session("s1", DestroyReason::SessionEnded)
            .await,
        1
    );
    assert!(lease.is_revoked());
    assert!(!driver.memory.live_twins().contains(lease.twin_id()));
    assert_eq!(rig.pool.maintain().await.created, 1);

    // A twin that ends by itself is seen, through `watch`, and replaced.
    let lease = rig.pool.acquire(&web, "s2").await.expect("lease");
    driver.memory.end_twin(lease.twin_id(), "it died");
    until("the dead twin's lease is revoked", || lease.is_revoked()).await;

    // Unhealthy twins go.
    rig.pool.maintain().await;
    let sick = driver.memory.live_twins()[0].clone();
    driver.memory.set_unhealthy(&sick, true);
    let report = rig.pool.maintain().await;
    assert_eq!(report.unhealthy, 1, "{report:?}");
    assert!(!driver.memory.live_twins().contains(&sick));

    // A failed creation is cleaned up and tried again.
    driver.memory.fail_next_prepares(1);
    rig.pool.maintain().await;
    rig.pool.maintain().await;
    assert_eq!(rig.pool.metrics().kinds[&web].warm, 2);
    assert_eq!(driver.memory.live_twins().len(), 2);

    // A freeze pauses every twin; an operator unfreezes.
    let lease = rig.pool.acquire(&web, "s3").await.expect("lease");
    rig.probe.fail("leak");
    rig.pool.maintain().await;
    assert!(matches!(rig.pool.mode(), PoolMode::Frozen { .. }));
    assert!(driver.memory.is_paused(lease.twin_id()));
    assert!(rig.pool.acquire(&web, "s4").await.is_err());
    rig.probe.set(ProbeStatus::Healthy);
    rig.pool.unfreeze().await.expect("unfrozen");

    rig.pool.shutdown().await;
    assert!(driver.memory.live_twins().is_empty());
}

#[tokio::test]
async fn a_pool_without_its_agent_waits_and_does_not_freeze() {
    let d = dir();
    let socket = d.path().join("a.sock");
    let rig = pool_over(&socket, pool_config(vec![kind_config("web", 1, 2)], 4));
    let web = kind("web");
    for _ in 0..3 {
        let report = rig.pool.maintain().await;
        assert_eq!(report.created, 0);
        assert!(!report.frozen);
    }
    assert!(rig.pool.acquire(&web, "s1").await.is_err());
    assert_eq!(rig.pool.mode(), PoolMode::Running);

    let driver = Arc::new(TestDriver::default());
    let _agent = Agent::start(options(&socket), driver.clone());
    assert_eq!(rig.pool.maintain().await.created, 1);
    rig.pool.acquire(&web, "s1").await.expect("lease");
}

#[tokio::test]
async fn an_agent_lost_for_good_freezes_the_pool_until_it_is_back() {
    let d = dir();
    let socket = d.path().join("a.sock");
    let driver = Arc::new(TestDriver::default());
    let agent = Agent::start(options(&socket), driver.clone());
    let rig = pool_over(&socket, pool_config(vec![kind_config("web", 1, 2)], 4));
    assert_eq!(rig.pool.maintain().await.created, 1);
    drop(agent);
    until("the socket is dead", || {
        std::os::unix::net::UnixStream::connect(&socket).is_err()
    })
    .await;
    // The twin may still be running: that it is gone is not claimed.
    rig.pool.maintain().await;
    assert!(matches!(rig.pool.mode(), PoolMode::Frozen { .. }));

    let _agent = Agent::start(options(&socket), Arc::new(TestDriver::default()));
    rig.pool
        .unfreeze()
        .await
        .expect("the new agent has no such twin");
    assert_eq!(rig.pool.maintain().await.created, 1);
}

#[tokio::test]
async fn a_dropped_pool_lets_go_of_its_client_and_its_watches() {
    let d = dir();
    let socket = d.path().join("a.sock");
    let driver = Arc::new(TestDriver::default());
    let mut o = options(&socket);
    o.limits.max_connections = 4;
    let _agent = Agent::start(o, driver);
    let rig = pool_over(&socket, pool_config(vec![kind_config("web", 2, 2)], 2));
    assert_eq!(rig.pool.maintain().await.created, 2);
    let used = rig.pool.driver().clone();
    drop(rig);
    until("the watches of the twins end", || {
        Arc::strong_count(&used) == 1
    })
    .await;
    // Their connections are free again: the agent takes four more.
    let mut open = Vec::new();
    for _ in 0..3 {
        open.push(UnixStream::connect(&socket).await.expect("connect"));
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    client(&socket).describe().await.expect("a place is free");
}

/// The reviewer's case: the agent restarts and gives its slots out from the first again,
/// while the pool still holds a lease on a twin that was in one.
#[tokio::test]
async fn after_a_restart_no_slot_is_given_again_while_its_lease_lives() {
    // Every twin of this agent is in its only slot.
    let slot_driver = || {
        let driver = Arc::new(TestDriver::default());
        *driver.identity.lock() = Some(TwinNetworkIdentity {
            source_addresses: vec!["10.99.0.2".parse().expect("address")],
            ..Default::default()
        });
        driver
    };
    let d = dir();
    let socket = d.path().join("a.sock");
    let agent = Agent::start(options(&socket), slot_driver());
    let mut on_demand = kind_config("web", 0, 4);
    on_demand.on_demand = true;
    let rig = pool_over(&socket, pool_config(vec![on_demand], 4));
    let web = kind("web");
    rig.pool.maintain().await;
    let x = rig.pool.acquire(&web, "intruder-x").await.expect("x");
    let address = rig.pool.driver().network_identity(x.twin_id()).await;
    assert!(address.is_some());

    drop(agent);
    until("the socket is dead", || {
        std::os::unix::net::UnixStream::connect(&socket).is_err()
    })
    .await;
    // Long enough for the watch of x to be asking the agent only now and then.
    tokio::time::sleep(Duration::from_millis(2300)).await;
    let _agent = Agent::start(options(&socket), slot_driver());

    let y = timeout(Duration::from_secs(20), async {
        loop {
            match rig.pool.acquire(&web, "intruder-y").await {
                Ok(y) => break y,
                Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
            }
        }
    })
    .await
    .expect("the pool serves again");
    assert_eq!(
        rig.pool.driver().network_identity(y.twin_id()).await,
        address
    );
    assert!(x.is_revoked(), "y is in the slot of a lease that lives");
    assert_eq!(rig.pool.mode(), PoolMode::Running);
}

#[tokio::test]
async fn a_prepare_that_counts_on_another_instance_is_refused() {
    let d = dir();
    let socket = d.path().join("a.sock");
    let driver = Arc::new(TestDriver::default());
    let agent = Agent::start(options(&socket), driver.clone());
    let stale = prepare_of(&socket, 1).await;
    let first = instance_of(&socket).await;
    assert_eq!(first.len(), 32);

    agent.stop().await.expect("stops");
    let fresh = Arc::new(TestDriver::default());
    let _agent = Agent::start(options(&socket), fresh.clone());
    assert_ne!(instance_of(&socket).await, first);
    let (why, _) = refused(ask(&socket, &stale).await);
    assert_eq!(why, ErrorKind::Restarted);
    assert_eq!(fresh.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn one_destroy_of_an_id_runs_at_a_time_and_the_id_is_not_given_out_meanwhile() {
    let d = dir();
    let socket = d.path().join("a.sock");
    let driver = Arc::new(TestDriver::default());
    let gate = Arc::new(Semaphore::new(0));
    *driver.destroy_gate.lock() = Some(gate.clone());
    let _agent = Agent::start(options(&socket), driver.clone());
    let destroy = |n: u32| {
        let socket = socket.clone();
        tokio::spawn(async move { ask(&socket, &Request::Destroy { id: id(n) }).await })
    };
    let reached = || driver.destroys.load(Ordering::SeqCst);

    // A twin the agent does not know: the driver still looks for what is left of it.
    let first = destroy(1);
    until("the driver destroys", || reached() == 1).await;
    let second = destroy(1);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(reached(), 1, "the second waits for the first");
    // Another id is not held up.
    let other = destroy(2);
    until("the other is destroyed beside it", || reached() == 2).await;
    // What is still being removed must not be the new twin's.
    let (why, detail) = refused(ask(&socket, &prepare_of(&socket, 1).await).await);
    assert_eq!(why, ErrorKind::Busy, "{detail}");

    gate.add_permits(8);
    for done in [first, second, other] {
        assert_eq!(done.await.expect("task"), Reply::Done);
    }
    assert_eq!(reached(), 3);
    assert_eq!(
        ask(&socket, &prepare_of(&socket, 1).await).await,
        Reply::Done
    );
}

#[tokio::test]
async fn a_sweep_that_leaves_something_is_not_a_success() {
    let d = dir();
    let socket = d.path().join("a.sock");
    let driver = Arc::new(TestDriver::default());
    let agent = Agent::start(options(&socket), driver.clone());
    let client = client(&socket);
    client
        .prepare(&id(1), &docker_spec("web"))
        .await
        .expect("prepare");
    driver.sweep_fails.store(true, Ordering::SeqCst);
    driver.memory.set_destroy_failure(true);
    let e = client.sweep().await.expect_err("nothing was destroyed");
    assert!(e.to_string().contains("something is left"), "{e}");
    assert_eq!(agent.server.twins(), [id(1)]);
    // The agent's own twins go, and the driver still has one the agent does not know.
    driver.memory.set_destroy_failure(false);
    *driver.owned.lock() = Some(vec![id(9)]);
    let e = client.sweep().await.expect_err("one is left");
    assert!(e.to_string().contains("something is left"), "{e}");
    *driver.owned.lock() = Some(Vec::new());
    assert_eq!(client.sweep().await.expect("nothing is left"), 0);
}

/// An agent whose answers the test chooses. It never answers a watch.
fn scripted_agent(socket: &Path, instance: Arc<Mutex<String>>) {
    let listener = tokio::net::UnixListener::bind(socket).expect("bind");
    tokio::spawn(async move {
        let mut watched = Vec::new();
        loop {
            let (mut io, _) = listener.accept().await.expect("accept");
            let body = read_frame(&mut io, MAX).await.expect("a request");
            let reply = match decode_request(&body).expect("decodes") {
                Request::Describe => Reply::Description(Description {
                    instance: instance.lock().clone(),
                    driver: "memory".into(),
                    abandon_after_ms: 600_000,
                    ..Default::default()
                }),
                Request::Prepare { .. } => Reply::Done,
                Request::Destroy { .. } => {
                    Reply::Error(WireError::new(ErrorKind::UnknownTwin, "no such twin"))
                }
                _ => {
                    watched.push(io);
                    continue;
                }
            };
            let body = encode_reply(&reply).expect("reply");
            write_frame(&mut io, &body, MAX).await.expect("sent");
        }
    });
}

#[tokio::test]
async fn a_new_instance_ends_the_watches_and_is_given_nothing_until_the_old_twins_are_destroyed() {
    let d = dir();
    let socket = d.path().join("a.sock");
    let instance = Arc::new(Mutex::new("first".to_owned()));
    scripted_agent(&socket, instance.clone());
    let client = Arc::new(client(&socket));
    let spec = docker_spec("web");
    let mut watches = Vec::new();
    for n in 1..=2 {
        client.prepare(&id(n), &spec).await.expect("prepare");
        let client = client.clone();
        watches.push(tokio::spawn(async move { client.watch(&id(n)).await }));
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(watches.iter().all(|w| !w.is_finished()));

    // The agent's watch connections are still open: the new name alone ends the watches.
    *instance.lock() = "second".to_owned();
    client.describe().await.expect("describe");
    for watch in watches {
        let reason = timeout(Duration::from_secs(5), watch)
            .await
            .expect("ends at once")
            .expect("watch");
        assert_eq!(reason, "the twin agent was restarted");
    }

    let e = client.prepare(&id(3), &spec).await.expect_err("held");
    assert!(e.to_string().contains("destroyed first"), "{e}");
    client.destroy(&id(3)).await.expect("nothing was made");
    // An agent that does not know a twin holds nothing of it.
    client.destroy(&id(1)).await.expect("destroyed");
    assert!(client.prepare(&id(4), &spec).await.is_err());
    client.destroy(&id(2)).await.expect("destroyed");
    client.prepare(&id(5), &spec).await.expect("prepare");
}

#[test]
fn a_socket_path_that_cannot_be_one_is_refused() {
    for path in [
        PathBuf::from("relative.sock"),
        PathBuf::from("/a/../b.sock"),
        PathBuf::from(format!("/{}", "a".repeat(200))),
    ] {
        assert!(AgentDriver::new(AgentDriverConfig::new(path)).is_err());
    }
}

/// Drives a real agent, one step a run, for a twin host (see `deploy/twinhost/README.md`):
///
/// ```text
/// RSH_TWIN_AGENT_SOCKET=/run/rsh-twin-agent/agent.sock RSH_TWIN_AGENT_KINDS=kind.yaml \
/// RSH_TWIN_AGENT_STEP=up|health|pause|resume|destroy|watch|owned|sweep \
/// RSH_TWIN_AGENT_ID=twn0000000000000001 <test binary> a_real_agent --exact --nocapture
/// ```
///
/// `up` makes and starts a twin of the first kind, waits until it is healthy and prints where
/// its services are. Without the variables there is nothing to drive.
#[tokio::test]
async fn a_real_agent() {
    let var = |name: &str| std::env::var(name).ok();
    let (Some(socket), Some(step)) = (var("RSH_TWIN_AGENT_SOCKET"), var("RSH_TWIN_AGENT_STEP"))
    else {
        eprintln!(
            "SKIPPED a_real_agent: RSH_TWIN_AGENT_SOCKET and RSH_TWIN_AGENT_STEP are not set"
        );
        return;
    };
    let client = AgentDriver::new(AgentDriverConfig::new(socket)).expect("client");
    let twin = var("RSH_TWIN_AGENT_ID").map(|i| TwinId::parse(&i).expect("twin id"));
    let twin = || twin.clone().expect("RSH_TWIN_AGENT_ID");
    match step.as_str() {
        "up" => {
            let kinds = var("RSH_TWIN_AGENT_KINDS").expect("RSH_TWIN_AGENT_KINDS");
            let text = std::fs::read_to_string(kinds).expect("kinds file");
            let kinds: Vec<rsh_twin::KindConfig> =
                serde_yaml_ng::from_str(&text).expect("kinds file");
            let spec = &kinds[0].spec;
            let id = twin();
            client.prepare(&id, spec).await.expect("prepare");
            client.start(&id).await.expect("start");
            let ready = timeout(Duration::from_secs(120), async {
                loop {
                    match client.health(&id).await.expect("health") {
                        TwinHealth::Healthy => break,
                        TwinHealth::Unhealthy { reason } => println!("not yet: {reason}"),
                    }
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            });
            ready.await.expect("healthy in time");
            println!("capabilities: {:?}", client.capabilities(spec));
            for e in client.endpoints(&id).await.expect("endpoints") {
                println!("endpoint {} {}", e.name, e.addr);
            }
            println!("identity: {:?}", client.network_identity(&id).await);
        }
        "health" => println!("health: {:?}", client.health(&twin()).await),
        "pause" => println!("pause: {:?}", client.pause(&twin()).await),
        "resume" => println!("resume: {:?}", client.resume(&twin()).await),
        "destroy" => println!("destroy: {:?}", client.destroy(&twin()).await),
        "watch" => println!("ended: {}", client.watch(&twin()).await),
        "owned" => println!("owned: {:?}", client.owned_twins().await),
        "sweep" => println!("sweep: {:?}", client.sweep().await),
        other => panic!("unknown step {other}"),
    }
}

#[tokio::test]
async fn reads_wait_for_a_turn_and_a_destroy_never_does() {
    let d = dir();
    let socket = d.path().join("a.sock");
    let driver = Arc::new(TestDriver::default());
    let mut options = options(&socket);
    options.limits.max_requests = 1;
    options.limits.request_timeout_ms = 200;
    let _agent = Agent::start(options, driver.clone());
    // A driver call that does not return holds the only turn.
    let gate = driver.hold_prepares();
    let request = prepare_of(&socket, 1).await;
    let held = tokio::spawn({
        let socket = socket.clone();
        async move { ask(&socket, &request).await }
    });
    until("the driver prepares", || {
        driver.preparing.load(Ordering::SeqCst) == 1
    })
    .await;

    for request in [
        Request::Endpoints { id: id(2) },
        Request::NetworkIdentity { id: id(2) },
        Request::OwnedTwins,
    ] {
        let (kind, why) = refused(ask(&socket, &request).await);
        assert_eq!(kind, ErrorKind::Busy, "{request:?}: {why}");
    }
    let reply = ask(&socket, &Request::Destroy { id: id(3) }).await;
    assert!(matches!(reply, Reply::Done), "{reply:?}");

    gate.add_permits(1);
    assert!(matches!(held.await.expect("task"), Reply::Done));
    let reply = ask(&socket, &Request::Endpoints { id: id(1) }).await;
    assert!(matches!(reply, Reply::Endpoints(_)), "{reply:?}");
}

#[tokio::test]
async fn one_sweep_runs_at_a_time() {
    let d = dir();
    let socket = d.path().join("a.sock");
    let driver = Arc::new(TestDriver::default());
    let gate = Arc::new(Semaphore::new(0));
    *driver.sweep_gate.lock() = Some(gate.clone());
    let agent = Agent::start(options(&socket), driver.clone());
    let sweep = || {
        let socket = socket.clone();
        tokio::spawn(async move { ask(&socket, &Request::Sweep).await })
    };
    let reached = || driver.sweeps.load(Ordering::SeqCst);

    let first = sweep();
    until("the driver sweeps", || reached() == 1).await;
    let second = sweep();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(reached(), 1, "the second waits for the first");

    // One for each of the two, and one for the agent's own as it stops.
    gate.add_permits(3);
    for reply in [first, second] {
        let reply = reply.await.expect("task");
        assert!(matches!(reply, Reply::Count(_)), "{reply:?}");
    }
    assert_eq!(reached(), 2);
    drop(agent);
}
