//! QMP client against a mock QMP endpoint, and the QEMU driver with a fake process launcher
//! that serves the mock QMP socket and the `hostfwd` ports.
#![cfg(unix)]

mod common;

use std::ffi::OsString;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use common::kind;
use parking_lot::Mutex;
use proptest::prelude::*;
use rsh_base::{BoxFuture, BoxedIo, TestEnv};
use rsh_twin::driver::qemu::{
    DiskFormat, QemuAccel, QemuDriver, QemuDriverConfig, QemuNetworkMode, QemuRestore, QemuSpec,
    QmpClient, QmpError,
};
use rsh_twin::driver::vmm::{VmmLauncher, VmmProcess};
use rsh_twin::{
    BackendSpec, ContainmentProbe, DestroyReason, DriverTimeouts, KindConfig, NetworkAttachment,
    PoolConfig, RecordingObserver, ResourceLimits, ServicePort, StaticProbe, TwinDriver, TwinPool,
    TwinSpec,
};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};

#[derive(Clone)]
struct MockState {
    log: Arc<Mutex<Vec<Value>>>,
    running: Arc<AtomicBool>,
    polls: Arc<AtomicUsize>,
    polls_until_done: usize,
    job_error: Option<String>,
    events: bool,
    migrate_status: String,
}

impl MockState {
    fn new() -> Self {
        Self {
            log: Arc::new(Mutex::new(Vec::new())),
            running: Arc::new(AtomicBool::new(false)),
            polls: Arc::new(AtomicUsize::new(0)),
            polls_until_done: 2,
            job_error: None,
            events: false,
            migrate_status: "completed".into(),
        }
    }

    fn commands(&self) -> Vec<String> {
        self.log
            .lock()
            .iter()
            .filter_map(|v| v.get("execute").and_then(Value::as_str).map(str::to_owned))
            .collect()
    }
}

async fn serve_qmp<S: AsyncRead + AsyncWrite + Unpin>(io: S, st: MockState) {
    let (r, mut w) = tokio::io::split(io);
    let greeting = json!({"QMP": {"version": {"qemu": {"micro": 1, "minor": 2, "major": 9}, "package": ""}, "capabilities": ["oob"]}});
    if w.write_all(format!("{greeting}\r\n").as_bytes())
        .await
        .is_err()
    {
        return;
    }
    let mut lines = BufReader::new(r).lines();
    let mut job: Option<String> = None;
    while let Ok(Some(line)) = lines.next_line().await {
        let Ok(msg) = serde_json::from_str::<Value>(&line) else {
            break;
        };
        st.log.lock().push(msg.clone());
        let id = msg.get("id").cloned().unwrap_or(Value::Null);
        let cmd = msg
            .get("execute")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let args = msg.get("arguments").cloned().unwrap_or(Value::Null);
        if st.events {
            let ev = json!({"event": "RTC_CHANGE", "data": {"offset": 1}, "timestamp": {"seconds": 1, "microseconds": 2}});
            let _ = w.write_all(format!("{ev}\r\n").as_bytes()).await;
        }
        let ret = |v: Value| json!({"return": v, "id": id.clone()});
        let reply = match cmd {
            "qmp_capabilities" | "job-dismiss" | "system_reset" => ret(json!({})),
            "query-status" => {
                let running = st.running.load(Ordering::SeqCst);
                ret(
                    json!({"status": if running { "running" } else { "paused" }, "singlestep": false, "running": running}),
                )
            }
            "stop" => {
                st.running.store(false, Ordering::SeqCst);
                ret(json!({}))
            }
            "cont" => {
                st.running.store(true, Ordering::SeqCst);
                ret(json!({}))
            }
            "snapshot-load" | "snapshot-save" => {
                job = args
                    .get("job-id")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                st.polls.store(0, Ordering::SeqCst);
                ret(json!({}))
            }
            "query-jobs" => {
                let n = st.polls.fetch_add(1, Ordering::SeqCst) + 1;
                match &job {
                    None => ret(json!([])),
                    Some(j) if n < st.polls_until_done => ret(
                        json!([{"id": j, "type": "snapshot-load", "status": "running", "current-progress": 0, "total-progress": 1}]),
                    ),
                    Some(j) => {
                        let mut v = json!({"id": j, "type": "snapshot-load", "status": "concluded", "current-progress": 1, "total-progress": 1});
                        if let (Some(e), Some(o)) = (&st.job_error, v.as_object_mut()) {
                            o.insert("error".into(), json!(e));
                        }
                        ret(json!([v]))
                    }
                }
            }
            "human-monitor-command" => {
                let line = args
                    .get("command-line")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                if line == "loadvm clean" {
                    ret(json!(""))
                } else {
                    ret(json!("Error: Snapshot 'other' does not exist\r\n"))
                }
            }
            "query-migrate" => ret(json!({"status": st.migrate_status})),
            "quit" => {
                let _ = w
                    .write_all(format!("{}\r\n", ret(json!({}))).as_bytes())
                    .await;
                return;
            }
            other => {
                json!({"error": {"class": "CommandNotFound", "desc": format!("The command {other} has not been found")}, "id": id})
            }
        };
        if w.write_all(format!("{reply}\r\n").as_bytes())
            .await
            .is_err()
        {
            return;
        }
    }
}

async fn client(st: MockState) -> QmpClient {
    let (ours, theirs) = tokio::io::duplex(1 << 16);
    tokio::spawn(serve_qmp(theirs, st));
    QmpClient::connect(Box::new(ours), Duration::from_secs(2))
        .await
        .expect("connect")
}

#[tokio::test]
async fn negotiates_and_queries_status() {
    let st = MockState::new();
    let mut c = client(st.clone()).await;
    assert_eq!(c.greeting().version, "9.2.1");
    assert_eq!(c.greeting().capabilities, vec!["oob".to_owned()]);
    assert!(!c.query_status().await.expect("status").running);
    c.cont().await.expect("cont");
    let s = c.query_status().await.expect("status");
    assert_eq!((s.status.as_str(), s.running), ("running", true));
    c.stop().await.expect("stop");
    assert_eq!(
        st.commands(),
        vec![
            "qmp_capabilities",
            "query-status",
            "cont",
            "query-status",
            "stop"
        ]
    );
    // Every command carries an id.
    assert!(st.log.lock().iter().all(|m| m.get("id").is_some()));
}

#[tokio::test]
async fn events_are_buffered_and_responses_matched() {
    let mut st = MockState::new();
    st.events = true;
    let mut c = client(st).await;
    c.cont().await.expect("cont");
    c.system_reset().await.expect("reset");
    let events = c.take_events();
    assert!(events.len() >= 2);
    assert!(events.iter().all(|e| e["event"] == "RTC_CHANGE"));
}

#[tokio::test]
async fn snapshot_load_job_and_revert() {
    let st = MockState::new();
    let mut c = client(st.clone()).await;
    c.revert(
        "clean",
        "disk0",
        &["disk0".to_owned()],
        Duration::from_millis(5),
        Duration::from_secs(2),
    )
    .await
    .expect("revert");
    let cmds = st.commands();
    assert_eq!(cmds[1], "stop");
    assert_eq!(cmds[2], "snapshot-load");
    assert!(cmds.iter().filter(|c| *c == "query-jobs").count() >= 2);
    assert!(cmds.contains(&"job-dismiss".to_owned()));
    assert_eq!(cmds.last().map(String::as_str), Some("cont"));
    let load = st
        .log
        .lock()
        .iter()
        .find(|m| m["execute"] == "snapshot-load")
        .cloned()
        .expect("load");
    assert_eq!(
        load["arguments"],
        json!({"job-id": "rsh-revert", "tag": "clean", "vmstate": "disk0", "devices": ["disk0"]})
    );
}

#[tokio::test]
async fn failed_and_slow_jobs() {
    let mut st = MockState::new();
    st.job_error = Some("Snapshot 'clean' not found".into());
    let mut c = client(st).await;
    let err = c
        .snapshot_load(
            "j1",
            "clean",
            "disk0",
            &[],
            Duration::from_millis(5),
            Duration::from_secs(2),
        )
        .await
        .expect_err("job error");
    assert!(matches!(err, QmpError::Job { .. }), "{err}");

    let mut st = MockState::new();
    st.polls_until_done = usize::MAX;
    let mut c = client(st).await;
    let err = c
        .snapshot_load(
            "j2",
            "clean",
            "disk0",
            &[],
            Duration::from_millis(5),
            Duration::from_millis(50),
        )
        .await
        .expect_err("timeout");
    assert!(matches!(err, QmpError::Timeout), "{err}");
}

#[tokio::test]
async fn hmp_loadvm_and_command_errors() {
    let st = MockState::new();
    let mut c = client(st.clone()).await;
    c.loadvm_hmp("clean").await.expect("loadvm");
    assert!(matches!(
        c.loadvm_hmp("other").await,
        Err(QmpError::Command { .. })
    ));
    let err = c.execute("bogus-command", None).await.expect_err("unknown");
    match err {
        QmpError::Command { class, .. } => assert_eq!(class, "CommandNotFound"),
        other => panic!("{other}"),
    }
    // Tags that would inject HMP syntax never reach the wire.
    let before = st.log.lock().len();
    assert!(matches!(
        c.loadvm_hmp("x; quit").await,
        Err(QmpError::Argument(_))
    ));
    assert!(matches!(
        c.snapshot_load(
            "j",
            "a b",
            "disk0",
            &[],
            Duration::from_millis(5),
            Duration::from_secs(1)
        )
        .await,
        Err(QmpError::Argument(_))
    ));
    assert_eq!(st.log.lock().len(), before);
    c.quit().await.expect("quit");
}

async fn connect_to(bytes: Vec<u8>) -> Result<QmpClient, QmpError> {
    let (ours, mut theirs) = tokio::io::duplex(1 << 21);
    tokio::spawn(async move {
        let _ = theirs.write_all(&bytes).await;
        let _ = theirs.shutdown().await;
        let mut sink = Vec::new();
        let _ = theirs.read_to_end(&mut sink).await;
    });
    QmpClient::connect(Box::new(ours) as BoxedIo, Duration::from_secs(1)).await
}

#[tokio::test]
async fn malformed_endpoints_are_errors() {
    assert!(matches!(
        connect_to(b"".to_vec()).await,
        Err(QmpError::Closed)
    ));
    assert!(matches!(
        connect_to(b"not json\n".to_vec()).await,
        Err(QmpError::Malformed(_))
    ));
    assert!(matches!(
        connect_to(b"[1,2]\n".to_vec()).await,
        Err(QmpError::Malformed(_))
    ));
    assert!(matches!(
        connect_to(b"{\"x\":1}\n".to_vec()).await,
        Err(QmpError::Malformed(_))
    ));
    let long = vec![b'a'; (1 << 20) + 10];
    assert!(matches!(
        connect_to(long).await,
        Err(QmpError::Malformed(_))
    ));
    // Greeting then garbage instead of a response.
    let mut b = b"{\"QMP\":{\"version\":{},\"capabilities\":[]}}\n".to_vec();
    b.extend_from_slice(b"{\"neither\":true}\n");
    assert!(matches!(connect_to(b).await, Err(QmpError::Malformed(_))));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    /// Arbitrary bytes from a QMP endpoint never panic the client.
    #[test]
    fn arbitrary_qmp_bytes_do_not_panic(bytes in proptest::collection::vec(any::<u8>(), 0..2048)) {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
        rt.block_on(async move {
            let mut greeting = b"{\"QMP\":{\"version\":{},\"capabilities\":[]}}\n{\"return\":{}}\n".to_vec();
            greeting.extend_from_slice(&bytes);
            if let Ok(mut c) = connect_to(greeting).await {
                let _ = c.query_status().await;
            }
            let _ = connect_to(bytes.clone()).await;
        });
    }
}

// ---------------------------------------------------------------------------------------------
// Driver with a fake launcher
// ---------------------------------------------------------------------------------------------

struct FakeProcess {
    alive: Arc<AtomicBool>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl VmmProcess for FakeProcess {
    fn is_running(&mut self) -> bool {
        self.alive.load(Ordering::SeqCst)
    }
    fn kill(&mut self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            for t in self.tasks.drain(..) {
                t.abort();
            }
            self.alive.store(false, Ordering::SeqCst);
        })
    }
}

struct FakeQemu {
    state: MockState,
    launches: Arc<Mutex<Vec<Vec<String>>>>,
}

impl VmmLauncher for FakeQemu {
    fn launch(&self, _program: &Path, args: &[OsString]) -> std::io::Result<Box<dyn VmmProcess>> {
        let args: Vec<String> = args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        self.launches.lock().push(args.clone());
        let qmp = args
            .iter()
            .find_map(|a| {
                a.strip_prefix("unix:")
                    .and_then(|r| r.strip_suffix(",server=on,wait=off"))
            })
            .ok_or_else(|| std::io::Error::other("no -qmp"))?
            .to_owned();
        let std_listener = std::os::unix::net::UnixListener::bind(&qmp)?;
        std_listener.set_nonblocking(true)?;
        let listener = tokio::net::UnixListener::from_std(std_listener)?;
        let st = self.state.clone();
        let mut tasks = vec![tokio::spawn(async move {
            while let Ok((s, _)) = listener.accept().await {
                tokio::spawn(serve_qmp(s, st.clone()));
            }
        })];
        // hostfwd=tcp:127.0.0.1:<port>-:<guest>: accept and hold connections like a guest
        // service would.
        for part in args.iter().flat_map(|a| a.split(',')) {
            if let Some(rest) = part.strip_prefix("hostfwd=tcp:") {
                let host = rest.split('-').next().unwrap_or_default().to_owned();
                let l = std::net::TcpListener::bind(&host)?;
                l.set_nonblocking(true)?;
                let l = tokio::net::TcpListener::from_std(l)?;
                tasks.push(tokio::spawn(async move {
                    while let Ok((mut s, _)) = l.accept().await {
                        tokio::spawn(async move {
                            let mut b = [0u8; 64];
                            while matches!(s.read(&mut b).await, Ok(1..)) {}
                        });
                    }
                }));
            }
        }
        Ok(Box::new(FakeProcess {
            alive: Arc::new(AtomicBool::new(true)),
            tasks,
        }))
    }
}

fn qemu_kind() -> KindConfig {
    KindConfig {
        spec: TwinSpec {
            kind: kind("iis10"),
            services: vec![ServicePort {
                name: "http".into(),
                port: 80,
            }],
            limits: ResourceLimits {
                cpu_millis: 2000,
                memory_mib: 4096,
                disk_mib: 4096,
                bandwidth_kbit: 8000,
                max_pids: 1,
            },
            network: NetworkAttachment {
                subnet: Some("10.0.2.0/24".parse().expect("cidr")),
                twin_address: Some(std::net::Ipv4Addr::new(10, 0, 2, 15)),
                gateway: Some(std::net::Ipv4Addr::new(10, 0, 2, 2)),
                dns_servers: vec!["10.0.2.3".parse().expect("ip")],
            },
            backend: BackendSpec::Qemu(QemuSpec {
                machine: "q35".into(),
                accel: QemuAccel::Kvm,
                cpu_model: None,
                disk_format: DiskFormat::Qcow2,
                nic_model: "e1000e".into(),
                mac: None,
                restore: QemuRestore::InternalSnapshot {
                    slots: vec!["/srv/slots/a.qcow2".into(), "/srv/slots/b.qcow2".into()],
                    tag: "clean".into(),
                    vmstate_node: "disk0".into(),
                },
            }),
        },
        warm: 1,
        max_twins: 2,
        session_time_limit_ms: 600_000,
        session_idle_limit_ms: 120_000,
        max_warm_age_ms: None,
        on_demand: false,
    }
}

#[tokio::test]
async fn qemu_driver_restores_from_snapshot_and_destroys() {
    let dir = tempfile::tempdir().expect("tempdir");
    let runtime = dir.path().canonicalize().expect("canonical");
    let state = MockState::new();
    let launches = Arc::new(Mutex::new(Vec::new()));
    let driver = Arc::new(
        QemuDriver::with_launcher(
            QemuDriverConfig {
                qemu_binary: "/usr/bin/qemu-system-x86_64".into(),
                runtime_dir: runtime.clone(),
                network: QemuNetworkMode::UserRestricted {
                    bind: "127.0.0.1".parse().expect("ip"),
                },
                qmp_timeout_ms: 2_000,
                job_poll_ms: 5,
                restore_timeout_ms: 5_000,
                health_hold_ms: 100,
                qemu_img_binary: "/usr/bin/qemu-img".into(),
                bounded_overlays: false,
                tc_binary: None,
            },
            Arc::new(FakeQemu {
                state: state.clone(),
                launches: launches.clone(),
            }),
        )
        .expect("driver"),
    );
    let obs = Arc::new(RecordingObserver::default());
    let pool = TwinPool::new(
        PoolConfig {
            kinds: vec![qemu_kind()],
            max_total_twins: 2,
            probe_max_age_ms: 30_000,
            probe_timeout_ms: 1_000,
            allow_without_probes: false,
            destroy_attempts: 2,
            timeouts: DriverTimeouts {
                ready_poll_ms: 20,
                ready_ms: 5_000,
                ..DriverTimeouts::default()
            },
            quotas: Default::default(),
            replenish_parallelism: 2,
            state_file: None,
        },
        driver.clone(),
        Arc::new(TestEnv::default()),
        obs.clone(),
        vec![Arc::new(StaticProbe::healthy("c")) as Arc<dyn ContainmentProbe>],
    )
    .expect("pool");

    let report = pool.maintain().await;
    assert_eq!(report.created, 1, "{:?}", obs.events());
    let cmds = state.commands();
    let pos = |c: &str| cmds.iter().position(|x| x == c).unwrap_or(usize::MAX);
    assert!(pos("snapshot-load") < pos("cont"), "{cmds:?}");
    assert!(cmds.contains(&"query-status".to_owned()));

    let args = launches.lock()[0].join(" ");
    assert!(args.contains("-S"));
    assert!(args.contains("spawn=deny"));
    assert!(args.contains("filename=/srv/slots/a.qcow2"));
    assert!(args.contains("restrict=on"));

    let lease = pool.acquire(&kind("iis10"), "s1").await.expect("lease");
    let addr = lease.endpoint("http").expect("endpoint");
    assert!(addr.ip().is_loopback());
    let twin_dir = runtime.join(lease.twin_id().as_str());
    assert!(twin_dir.exists());

    // Pause/resume map to stop/cont.
    driver.pause(lease.twin_id()).await.expect("pause");
    driver.resume(lease.twin_id()).await.expect("resume");

    pool.end_session("s1", DestroyReason::SessionEnded).await;
    assert!(state.commands().contains(&"quit".to_owned()));
    assert!(!twin_dir.exists(), "runtime directory removed");
    // The pool refilled, so the first slot was released and reused or the second was used.
    pool.maintain().await;
    assert_eq!(pool.metrics().kinds[&kind("iis10")].warm, 1);
    pool.shutdown().await;
    assert_eq!(std::fs::read_dir(&runtime).expect("dir").count(), 0);
}
