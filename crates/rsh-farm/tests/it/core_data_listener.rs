//! The data-listener hook (`frontend::data`): a session asks the node for a second listener
//! on its decoy address. Accept from the control peer only, refusal of other addresses, the
//! time limit, the per-session and per-node bounds, recording in the session, cancellation,
//! and the hook reached through `SessionCtx` in a running node.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rsh_base::{BoxFuture, BoxedIo, ConnInfo, Env, SystemEnv, Transport};
use rsh_core::fleet::Surface;
use rsh_farm::config::FrontendConfig;
use rsh_farm::frontend::data::{
    DataListenError, DataListenRequest, DataListenerConfig, DataListenerHub, DataListeners,
    SocketDataBinder,
};
use rsh_farm::metrics::Metrics;
use rsh_farm::services::{DecoyContext, Service, ServiceInstance, SessionCtx, SessionEnd};
use rsh_recorder::{
    FinishedSession, ManifestSigner, MemorySink, NullObserver, Recorder, RecorderConfig,
    SessionRecorder,
};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;

use crate::common::*;

// ---------------------------------------------------------------------------------------------
// The hub, on loopback sockets
// ---------------------------------------------------------------------------------------------

struct Rig {
    hub: Arc<DataListenerHub>,
    metrics: Arc<Metrics>,
    recorder: Recorder,
}

fn rig(cfg: DataListenerConfig) -> Rig {
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let fc = FrontendConfig {
        ephemeral_ports: true,
        ..FrontendConfig::default()
    };
    let metrics = Arc::new(Metrics::default());
    let hub = DataListenerHub::new(
        Arc::new(SocketDataBinder::new(fc)),
        cfg,
        env.clone(),
        metrics.clone(),
    )
    .unwrap_or_else(|| panic!("enabled by default"));
    let recorder = Recorder::new(
        RecorderConfig::default(),
        Arc::new(MemorySink::new()),
        Arc::new(NullObserver),
        env.clone(),
        ManifestSigner::generate(env.as_ref(), "core-dl-test"),
    );
    Rig {
        hub,
        metrics,
        recorder,
    }
}

/// A control connection from `peer` to the decoy address 127.0.0.1:2121.
fn control(peer: &str) -> ConnInfo {
    ConnInfo {
        peer: peer.parse().unwrap_or_else(|e| panic!("{e}")),
        local: SocketAddr::from(([127, 0, 0, 1], 2121)),
        transport: Transport::Tcp,
        decoy_id: "core-dl-decoy".into(),
        session_id: "core-dl-session".into(),
        tls: None,
    }
}

fn session(rig: &Rig, peer: &str) -> (Arc<dyn DataListeners>, SessionRecorder, CancellationToken) {
    let conn = control(peer);
    let rec = rig.recorder.start_session(conn.clone());
    let cancel = CancellationToken::new();
    let dl = rig.hub.session(&conn, rec.handle(), cancel.clone());
    (dl, rec, cancel)
}

fn labelled(label: &str) -> DataListenRequest {
    DataListenRequest {
        label: Some(label.into()),
        ..DataListenRequest::default()
    }
}

async fn finish(rec: SessionRecorder) -> FinishedSession {
    rec.finish().await.unwrap_or_else(|e| panic!("finish: {e}"))
}

/// Whether a fresh connection to `addr` is refused (nothing listens any more).
async fn refused(addr: SocketAddr) -> bool {
    match TcpStream::connect(addr).await {
        Err(_) => true,
        Ok(mut s) => {
            // A backlog connection of a listener being dropped: it reads EOF or a reset.
            let mut b = [0u8; 1];
            matches!(
                tokio::time::timeout(Duration::from_millis(200), s.read(&mut b)).await,
                Ok(Ok(0) | Err(_))
            )
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn accepts_the_control_peer_once_and_records_the_stream() {
    let rig = rig(DataListenerConfig::default());
    let (dl, rec, _cancel) = session(&rig, "127.0.0.1:40001");
    let mut listener = dl
        .listen(labelled("core-dl-data"))
        .await
        .unwrap_or_else(|e| panic!("listen: {e}"));
    // The announced address is the decoy's; the bound one is where the frontend listens.
    assert_eq!(
        listener.local_addr().ip(),
        control("127.0.0.1:1").local.ip()
    );
    assert_eq!(listener.local_addr().port(), listener.bound_addr().port());
    let bound = listener.bound_addr();
    let mut client = TcpStream::connect(bound)
        .await
        .unwrap_or_else(|e| panic!("connect: {e}"));
    client
        .write_all(b"abc")
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let mut conn = listener
        .accept()
        .await
        .unwrap_or_else(|e| panic!("accept: {e}"));
    assert!(!conn.foreign);
    assert_eq!(conn.local, listener.local_addr());
    assert!(conn.stream.is_some());
    let mut got = [0u8; 3];
    conn.io
        .read_exact(&mut got)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(&got, b"abc");
    conn.io
        .write_all(b"xyzw")
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    conn.io.flush().await.unwrap_or_else(|e| panic!("{e}"));
    let mut back = [0u8; 4];
    client
        .read_exact(&mut back)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(&back, b"xyzw");
    // One connection per listener: it is closed now.
    assert_eq!(listener.accept().await.err(), Some(DataListenError::Closed));
    let mut closed = false;
    for _ in 0..40 {
        if refused(bound).await {
            closed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(closed, "the listener still accepts after its connection");
    assert_eq!(Metrics::get(&rig.metrics.data_listeners_opened), 1);
    assert_eq!(Metrics::get(&rig.metrics.data_connections_accepted), 1);
    assert_eq!(rig.hub.open(), 1, "the open connection holds its slot");
    drop(conn);
    drop(client);
    eventually("slot released", || rig.hub.open() == 0).await;
    // Recorded in the session, as a wire stream of its own with the bytes both ways.
    let done = finish(rec).await;
    let data = done
        .manifest
        .streams
        .iter()
        .find(|s| s.label.as_deref() == Some("core-dl-data"))
        .unwrap_or_else(|| panic!("no data stream in {:?}", done.manifest.streams));
    assert_eq!(data.bytes_seen.inbound, 3);
    assert_eq!(data.bytes_seen.outbound, 4);
    assert_eq!(data.local, listener.local_addr());
    assert_eq!(data.peer.ip(), bound.ip());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refuses_other_addresses_and_keeps_waiting() {
    let rig = rig(DataListenerConfig {
        max_foreign_per_listener: 2,
        ..DataListenerConfig::default()
    });
    // The control peer is 192.0.2.99: loopback connections are foreign.
    let (dl, rec, _cancel) = session(&rig, "192.0.2.99:40002");
    let mut listener = dl
        .listen(labelled("core-dl-data"))
        .await
        .unwrap_or_else(|e| panic!("listen: {e}"));
    let bound = listener.bound_addr();
    let mut first = TcpStream::connect(bound)
        .await
        .unwrap_or_else(|e| panic!("connect: {e}"));
    let mut b = [0u8; 1];
    let r = tokio::time::timeout(Duration::from_secs(5), first.read(&mut b)).await;
    assert!(
        matches!(r, Ok(Ok(0) | Err(_))),
        "a foreign connection is closed at once: {r:?}"
    );
    // The listener still waits for the control peer.
    let pending = tokio::time::timeout(Duration::from_millis(200), listener.accept()).await;
    assert!(pending.is_err(), "nothing handed over: {pending:?}");
    assert_eq!(
        Metrics::get(&rig.metrics.data_connections_foreign_refused),
        1
    );
    // The second foreign connection reaches the bound: the listener gives up.
    let _second = TcpStream::connect(bound)
        .await
        .unwrap_or_else(|e| panic!("connect: {e}"));
    let r = tokio::time::timeout(Duration::from_secs(5), listener.accept()).await;
    assert_eq!(
        r.ok().and_then(Result::err),
        Some(DataListenError::TooManyForeign)
    );
    assert_eq!(Metrics::get(&rig.metrics.data_connections_accepted), 0);
    eventually("slot released", || rig.hub.open() == 0).await;
    // The refusals are noted in the recording; no stream was handed over.
    let done = finish(rec).await;
    assert!(
        done.manifest
            .streams
            .iter()
            .all(|s| s.label.as_deref() != Some("core-dl-data")),
        "{:?}",
        done.manifest.streams
    );
    assert!(
        done.manifest
            .artifacts
            .iter()
            .any(|a| a.name.contains("notes")),
        "{:?}",
        done.manifest.artifacts
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn any_peer_hands_other_addresses_over_flagged() {
    let rig = rig(DataListenerConfig::default());
    let (dl, _rec, _cancel) = session(&rig, "192.0.2.99:40003");
    let mut listener = dl
        .listen(DataListenRequest {
            any_peer: true,
            ..labelled("core-dl-data")
        })
        .await
        .unwrap_or_else(|e| panic!("listen: {e}"));
    let _client = TcpStream::connect(listener.bound_addr())
        .await
        .unwrap_or_else(|e| panic!("connect: {e}"));
    let conn = tokio::time::timeout(Duration::from_secs(5), listener.accept())
        .await
        .unwrap_or_else(|_| panic!("accept timed out"))
        .unwrap_or_else(|e| panic!("accept: {e}"));
    assert!(conn.foreign);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closes_at_its_time_limit_even_unawaited() {
    let rig = rig(DataListenerConfig::default());
    let (dl, _rec, _cancel) = session(&rig, "127.0.0.1:40004");
    let mut listener = dl
        .listen(DataListenRequest {
            wait: Some(Duration::from_millis(150)),
            ..labelled("core-dl-data")
        })
        .await
        .unwrap_or_else(|e| panic!("listen: {e}"));
    let bound = listener.bound_addr();
    // Nobody awaits the listener: it still closes at its limit.
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(refused(bound).await, "still listening after the time limit");
    assert_eq!(
        listener.accept().await.err(),
        Some(DataListenError::TimedOut)
    );
    assert_eq!(Metrics::get(&rig.metrics.data_listener_timeouts), 1);
    assert_eq!(rig.hub.open(), 0);
    // The node maximum caps what a request asks for.
    let rig = rig_capped(100);
    let (dl, _rec, _cancel) = session(&rig, "127.0.0.1:40005");
    let mut listener = dl
        .listen(DataListenRequest {
            wait: Some(Duration::from_secs(3600)),
            ..labelled("core-dl-data")
        })
        .await
        .unwrap_or_else(|e| panic!("listen: {e}"));
    let r = tokio::time::timeout(Duration::from_secs(5), listener.accept()).await;
    assert_eq!(
        r.ok().and_then(Result::err),
        Some(DataListenError::TimedOut)
    );
}

fn rig_capped(max_wait_ms: u64) -> Rig {
    rig(DataListenerConfig {
        max_wait_ms,
        ..DataListenerConfig::default()
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bounds_per_session_and_per_node() {
    let rig = rig(DataListenerConfig {
        max_open_per_session: 2,
        max_per_session: 3,
        max_open_per_node: 3,
        ..DataListenerConfig::default()
    });
    let (a, _ra, _ca) = session(&rig, "127.0.0.1:40006");
    let a1 = a
        .listen(labelled("a"))
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let a2 = a
        .listen(labelled("a"))
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        a.listen(labelled("a")).await.err(),
        Some(DataListenError::SessionLimit),
        "two open at once per session"
    );
    // Another session takes the node's last slot; then the node is full.
    let (b, _rb, _cb) = session(&rig, "127.0.0.1:40007");
    let b1 = b
        .listen(labelled("b"))
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(rig.hub.open(), 3);
    assert_eq!(
        b.listen(labelled("b")).await.err(),
        Some(DataListenError::NodeLimit)
    );
    // Closing listeners frees their slots.
    drop(a1);
    drop(b1);
    eventually("slots released", || rig.hub.open() == 1).await;
    let a3 = a
        .listen(labelled("a"))
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    drop(a3);
    drop(a2);
    eventually("slots released", || rig.hub.open() == 0).await;
    // Three opened over the session's life: no fourth.
    assert_eq!(
        a.listen(labelled("a")).await.err(),
        Some(DataListenError::SessionLimit),
        "lifetime bound"
    );
    assert!(Metrics::get(&rig.metrics.data_listeners_refused) >= 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancel_closes_listeners_and_connections() {
    let rig = rig(DataListenerConfig::default());
    let (dl, _rec, cancel) = session(&rig, "127.0.0.1:40008");
    let mut waiting = dl
        .listen(labelled("w"))
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let mut used = dl
        .listen(labelled("u"))
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let mut client = TcpStream::connect(used.bound_addr())
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let mut conn = used.accept().await.unwrap_or_else(|e| panic!("{e}"));
    let reader = tokio::spawn(async move {
        let mut b = [0u8; 16];
        conn.io.read(&mut b).await
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    cancel.cancel();
    let r = tokio::time::timeout(Duration::from_secs(2), reader)
        .await
        .unwrap_or_else(|_| panic!("a blocked data read did not end on cancel"))
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(r.is_err(), "{r:?}");
    let w = tokio::time::timeout(Duration::from_secs(2), waiting.accept())
        .await
        .unwrap_or_else(|_| panic!("a pending listener did not end on cancel"));
    assert_eq!(w.err(), Some(DataListenError::Cancelled));
    assert_eq!(
        dl.listen(labelled("late")).await.err(),
        Some(DataListenError::Cancelled)
    );
    let mut b = [0u8; 1];
    let _ = tokio::time::timeout(Duration::from_secs(2), client.read(&mut b)).await;
    eventually("slots released", || rig.hub.open() == 0).await;
}

// ---------------------------------------------------------------------------------------------
// Through a running node
// ---------------------------------------------------------------------------------------------

const PORT: u16 = 2121;
const LABEL: &str = "core-dl-data";

/// A service that opens one data listener, says where, and echoes what arrives on it.
struct DlService;
struct DlInstance;

impl Service for DlService {
    fn name(&self) -> &'static str {
        "core-dl"
    }
    fn protocols(&self) -> &'static [&'static str] {
        &["core-dl"]
    }
    fn transports(&self) -> &'static [Transport] {
        &[Transport::Tcp]
    }
    fn build(&self, _ctx: &DecoyContext<'_>) -> Result<Arc<dyn ServiceInstance>, String> {
        Ok(Arc::new(DlInstance))
    }
}

impl ServiceInstance for DlInstance {
    fn profile(&self) -> Option<String> {
        None
    }

    fn serve(self: Arc<Self>, io: BoxedIo, ctx: SessionCtx) -> BoxFuture<'static, SessionEnd> {
        Box::pin(async move {
            let (_r, mut w) = tokio::io::split(io);
            let Some(dl) = ctx.data_listeners.clone() else {
                let _ = w.write_all(b"NONE\n").await;
                return SessionEnd::reason("done");
            };
            let mut l = match dl.listen(labelled(LABEL)).await {
                Ok(l) => l,
                Err(e) => {
                    let _ = w.write_all(format!("ERR {e}\n").as_bytes()).await;
                    return SessionEnd::reason("done");
                }
            };
            let _ = w
                .write_all(format!("PORT {}\n", l.bound_addr().port()).as_bytes())
                .await;
            let accepted = tokio::select! {
                r = l.accept() => r,
                () = ctx.cancel.cancelled() => return SessionEnd::reason("cancelled"),
            };
            match accepted {
                Ok(mut c) => {
                    let mut data = Vec::new();
                    let _ = (&mut c.io).take(64).read_to_end(&mut data).await;
                    let line = format!(
                        "GOT {} foreign={}\n",
                        String::from_utf8_lossy(&data),
                        c.foreign
                    );
                    let _ = w.write_all(line.as_bytes()).await;
                }
                Err(e) => {
                    let _ = w.write_all(format!("ERR {e}\n").as_bytes()).await;
                }
            }
            SessionEnd::reason("done")
        })
    }
}

fn dl_farm(enabled: bool) -> FarmOpts {
    FarmOpts {
        services: vec![Arc::new(DlService)],
        decoys_from: Some(Box::new(|f: &Fleet| {
            vec![f.decoy_with(
                &f.decoy,
                DECOY_IP,
                vec![Surface {
                    port: PORT,
                    transport: Transport::Tcp,
                    protocol: "core-dl".into(),
                    tls: None,
                }],
            )]
        })),
        configure: Some(Box::new(move |c, _| {
            c.frontend.data_listeners.enabled = enabled;
        })),
        ..FarmOpts::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_reaches_the_hook_and_the_data_stream_is_in_its_recording() {
    let mut farm = Farm::start(dl_farm(true)).await;
    let ctl = TcpStream::connect(farm.addr(DECOY_IP, PORT))
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let mut lines = BufReader::new(ctl).lines();
    let first = lines
        .next_line()
        .await
        .unwrap_or_else(|e| panic!("{e}"))
        .unwrap_or_default();
    let port: u16 = first
        .strip_prefix("PORT ")
        .and_then(|p| p.parse().ok())
        .unwrap_or_else(|| panic!("{first}"));
    let mut data = TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], port)))
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    data.write_all(b"hello-data")
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    data.shutdown().await.unwrap_or_else(|e| panic!("{e}"));
    let got = lines
        .next_line()
        .await
        .unwrap_or_else(|e| panic!("{e}"))
        .unwrap_or_default();
    assert_eq!(got, "GOT hello-data foreign=false");
    drop(lines);
    let summaries = farm.wait_summaries(1).await;
    let summary = summaries
        .iter()
        .find(|s| s.pointer("/rshoney/capture/manifest_sha256").is_some())
        .unwrap_or_else(|| panic!("{summaries:?}"));
    let digest = summary
        .pointer("/rshoney/capture/manifest_sha256")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_owned();
    let bytes = farm
        .object(&digest)
        .unwrap_or_else(|| panic!("manifest not stored"));
    let key = farm.node().manifest_key();
    let m = rsh_recorder::verify_manifest_json(&bytes, std::slice::from_ref(&key))
        .unwrap_or_else(|e| panic!("manifest: {e}"));
    let stream = m
        .streams
        .iter()
        .find(|s| s.label.as_deref() == Some(LABEL))
        .unwrap_or_else(|| panic!("no data stream: {:?}", m.streams));
    assert_eq!(stream.bytes_seen.inbound, 10);
    assert_eq!(stream.local, decoy_addr(DECOY_IP, port));
    let text = farm.node().metrics_text();
    assert_eq!(metric_value(&text, "data_listeners_opened"), 1);
    assert_eq!(metric_value(&text, "data_connections_accepted"), 1);
    let report = farm.stop().await;
    assert!(report.drained, "{report:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn disabled_in_the_configuration_the_hook_is_absent() {
    let mut farm = Farm::start(dl_farm(false)).await;
    let ctl = TcpStream::connect(farm.addr(DECOY_IP, PORT))
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let mut lines = BufReader::new(ctl).lines();
    let first = lines
        .next_line()
        .await
        .unwrap_or_else(|e| panic!("{e}"))
        .unwrap_or_default();
    assert_eq!(first, "NONE");
    let _ = farm.stop().await;
}
