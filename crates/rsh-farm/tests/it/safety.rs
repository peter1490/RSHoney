//! Kill switches, budgets and caps, panic isolation, drain, no outbound connection from
//! attacker input, and `--check`.

use crate::common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use common::*;
use rsh_base::{BoxFuture, BoxedIo, Transport};
use rsh_core::fleet::Surface;
use rsh_farm::NodeConfig;
use rsh_farm::services::{DecoyContext, Service, ServiceInstance, SessionCtx, SessionEnd};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Whether a connection to `addr` gets no answer (refused, reset or closed).
pub(crate) async fn no_answer(addr: SocketAddr) -> bool {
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

/// Waits until `addr` stops answering. The watcher applies a switch to the listeners a moment
/// after it reads the kill file, so one fixed pause is not enough on a busy machine.
async fn until_no_answer(addr: SocketAddr) {
    for _ in 0..200 {
        if no_answer(addr).await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("{addr} still answers");
}

/// Waits until `addr` answers again, and returns the answer.
async fn until_answer(addr: SocketAddr) -> Vec<u8> {
    for _ in 0..200 {
        if !no_answer(addr).await {
            return http_once(addr, &get_request("/favicon.ico")).await;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("{addr} never answered again");
}

/// Waits until the peer closes `s` (EOF or error).
pub(crate) async fn closed(s: &mut TcpStream) -> bool {
    let mut buf = [0u8; 256];
    loop {
        match tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf)).await {
            Ok(Ok(0)) | Ok(Err(_)) => return true,
            Ok(Ok(_)) => continue,
            Err(_) => return false,
        }
    }
}

fn metric(text: &str, name: &str) -> u64 {
    text.lines()
        .find_map(|l| l.strip_prefix(&format!("rsh_farm_{name} ")))
        .and_then(|v| v.trim().parse::<f64>().ok())
        .map_or(0, |v| v as u64)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn decoy_and_node_kill_switches() {
    let mut farm = Farm::start(FarmOpts {
        configure: Some(Box::new(|c: &mut NodeConfig, dir| {
            c.safety.kill_file = Some(dir.join("KILL"));
            c.safety.decoy_kill_dir = Some(dir.join("kill.d"));
            c.safety.check_interval_ms = Some(50);
        })),
        ..FarmOpts::default()
    })
    .await;
    let http = farm.http_addr();
    let decoy = farm.fleet.decoy.to_string();

    // Decoy switch (operator): the open session is cancelled, new ones are refused.
    let mut s = TcpStream::connect(http)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    s.write_all(&get_request("/favicon.ico"))
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(read_response(&mut s).await, golden("favicon.http"));
    farm.node().safety().kill_decoy(&decoy, "test");
    farm.node().sync_safety();
    assert!(closed(&mut s).await, "session survived the kill switch");
    assert!(no_answer(http).await);
    farm.node().safety().release_decoy(&decoy);
    farm.node().sync_safety();
    assert_eq!(
        http_once(http, &get_request("/favicon.ico")).await,
        golden("favicon.http")
    );

    // Decoy switch (file in the kill directory).
    let kill_dir = farm.dir.path().join("kill.d");
    std::fs::create_dir_all(&kill_dir).unwrap_or_else(|e| panic!("{e}"));
    std::fs::write(kill_dir.join(&decoy), b"").unwrap_or_else(|e| panic!("{e}"));
    let node = farm.node();
    eventually("decoy kill file seen", || {
        node.safety().decoy_killed(&decoy).is_some()
    })
    .await;
    until_no_answer(http).await;
    std::fs::remove_file(kill_dir.join(&decoy)).unwrap_or_else(|e| panic!("{e}"));
    eventually("decoy kill file removed", || {
        node.safety().decoy_killed(&decoy).is_none()
    })
    .await;
    assert_eq!(until_answer(http).await, golden("favicon.http"));

    // Node switch (kill file): every decoy refuses and the twin gate closes.
    std::fs::write(farm.dir.path().join("KILL"), b"").unwrap_or_else(|e| panic!("{e}"));
    eventually("node kill file seen", || {
        node.safety().node_killed().is_some()
    })
    .await;
    // The gate closes in the same step as the switch: no wait here.
    assert!(!node.safety().gate().is_open());
    until_no_answer(http).await;
    until_no_answer(farm.https_addr()).await;
    let refused = metric(&farm.node().metrics_text(), "refused_killed");
    assert!(refused >= 3, "{refused}");
    std::fs::remove_file(farm.dir.path().join("KILL")).unwrap_or_else(|e| panic!("{e}"));
    eventually("node kill file removed", || {
        node.safety().node_killed().is_none()
    })
    .await;
    assert_eq!(until_answer(http).await, golden("favicon.http"));
    farm.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn per_source_budget_and_per_decoy_cap() {
    let mut farm = Farm::start(FarmOpts {
        configure: Some(Box::new(|c: &mut NodeConfig, _| {
            c.limits.max_sessions_per_source = 2;
            c.limits.max_sessions_per_decoy = 3;
        })),
        decoys_from: Some(Box::new(|f: &Fleet| {
            vec![
                f.decoy_with(&f.decoy, DECOY_IP, vec![Fleet::surface_http()]),
                f.decoy_with(&f.decoy2, DECOY2_IP, vec![Fleet::surface_http()]),
            ]
        })),
        ..FarmOpts::default()
    })
    .await;
    let a1 = farm.addr(DECOY_IP, 80);
    let a2 = farm.addr(DECOY2_IP, 80);

    // Two sessions held open from this source: a third is refused.
    let mut held = Vec::new();
    for _ in 0..2 {
        let mut s = TcpStream::connect(a1)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        s.write_all(&get_request("/favicon.ico"))
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(read_response(&mut s).await, golden("favicon.http"));
        held.push(s);
    }
    assert!(no_answer(a1).await, "per-source budget not applied");
    assert!(no_answer(a2).await, "the per-source budget spans decoys");
    let m = farm.node().metrics_text();
    assert!(metric(&m, "refused_per_source") >= 2, "{m}");
    held.clear();
    let node = farm.node();
    eventually("sessions released", || node.active_sessions() == 0).await;
    assert_eq!(
        http_once(a1, &get_request("/favicon.ico")).await,
        golden("favicon.http")
    );
    farm.stop().await;

    // The per-decoy cap, with a generous per-source budget.
    let mut farm = Farm::start(FarmOpts {
        configure: Some(Box::new(|c: &mut NodeConfig, _| {
            c.limits.max_sessions_per_source = 100;
            c.limits.max_sessions_per_decoy = 2;
        })),
        decoys_from: Some(Box::new(|f: &Fleet| {
            vec![
                f.decoy_with(&f.decoy, DECOY_IP, vec![Fleet::surface_http()]),
                f.decoy_with(&f.decoy2, DECOY2_IP, vec![Fleet::surface_http()]),
            ]
        })),
        ..FarmOpts::default()
    })
    .await;
    let a1 = farm.addr(DECOY_IP, 80);
    let a2 = farm.addr(DECOY2_IP, 80);
    let mut held = Vec::new();
    for _ in 0..2 {
        let mut s = TcpStream::connect(a1)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        s.write_all(&get_request("/favicon.ico"))
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(read_response(&mut s).await, golden("favicon.http"));
        held.push(s);
    }
    assert!(no_answer(a1).await, "per-decoy cap not applied");
    // The other decoy is not affected.
    assert_eq!(
        http_once(a2, &get_request("/favicon.ico")).await,
        golden("favicon.http")
    );
    let m = farm.node().metrics_text();
    assert!(metric(&m, "refused_per_decoy") >= 1, "{m}");
    drop(held);
    farm.stop().await;
}

/// A service whose sessions panic.
struct PanicService;
struct PanicInstance;

impl Service for PanicService {
    fn name(&self) -> &'static str {
        "panic-test"
    }
    fn protocols(&self) -> &'static [&'static str] {
        &["panic-test"]
    }
    fn transports(&self) -> &'static [Transport] {
        &[Transport::Tcp]
    }
    fn build(&self, _ctx: &DecoyContext<'_>) -> Result<Arc<dyn ServiceInstance>, String> {
        Ok(Arc::new(PanicInstance))
    }
}

impl ServiceInstance for PanicInstance {
    fn profile(&self) -> Option<String> {
        None
    }
    fn serve(self: Arc<Self>, mut io: BoxedIo, _ctx: SessionCtx) -> BoxFuture<'static, SessionEnd> {
        Box::pin(async move {
            let mut b = [0u8; 1];
            let _ = io.read(&mut b).await;
            panic!("service bug (test)");
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_panicking_service_is_isolated() {
    let mut farm = Farm::start(FarmOpts {
        services: vec![Arc::new(PanicService)],
        decoys_from: Some(Box::new(|f: &Fleet| {
            vec![f.decoy_with(
                &f.decoy,
                DECOY_IP,
                vec![
                    Fleet::surface_http(),
                    Surface {
                        port: 7,
                        transport: Transport::Tcp,
                        protocol: "panic-test".into(),
                        tls: None,
                    },
                ],
            )]
        })),
        ..FarmOpts::default()
    })
    .await;
    let http = farm.http_addr();
    let bad = farm.addr(DECOY_IP, 7);
    // A session open on the healthy service while the other one panics.
    let mut s = TcpStream::connect(http)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    for _ in 0..3 {
        let mut p = TcpStream::connect(bad)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        p.write_all(b"x").await.unwrap_or_else(|e| panic!("{e}"));
        assert!(closed(&mut p).await);
    }
    s.write_all(&get_request("/favicon.ico"))
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(read_response(&mut s).await, golden("favicon.http"));
    drop(s);

    let events = farm.wait_summaries(4).await;
    assert_events_valid(&events);
    let panics: Vec<_> = summaries(&events)
        .into_iter()
        .filter(|e| {
            e.pointer("/rshoney/connection/close_reason")
                .and_then(|v| v.as_str())
                == Some("panic")
        })
        .collect();
    assert_eq!(panics.len(), 3, "{events:?}");
    // Each panicked session still has its recording finished.
    for p in panics {
        assert!(
            p.pointer("/rshoney/capture/manifest_sha256").is_some(),
            "{p}"
        );
    }
    let m = farm.node().metrics_text();
    assert_eq!(metric(&m, "sessions_panicked"), 3, "{m}");
    farm.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn drain_lets_sessions_finish_then_cancels_at_the_deadline() {
    // Sessions that end before the deadline: drained.
    let mut farm = Farm::start(FarmOpts::default()).await;
    let http = farm.http_addr();
    let mut s = TcpStream::connect(http)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    s.write_all(&get_request("/favicon.ico"))
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(read_response(&mut s).await, golden("favicon.http"));
    let node = farm.node.take().unwrap_or_else(|| panic!("node"));
    let stopping = tokio::spawn(node.shutdown());
    tokio::time::sleep(Duration::from_millis(200)).await;
    // No new sessions, but the open one is still served.
    assert!(TcpStream::connect(http).await.is_err() || no_answer(http).await);
    s.write_all(&get_request("/static/app%2Dmain.js"))
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(read_response(&mut s).await, golden("static-script.http"));
    drop(s);
    let report = stopping.await.unwrap_or_else(|e| panic!("{e}"));
    assert!(report.drained, "{report:?}");
    assert_eq!(report.cancelled, 0);
    let events = farm.event_values();
    assert_eq!(summaries(&events).len(), 1, "the summary was flushed");

    // A session idle past the deadline: cancelled, and its summary still published.
    let mut farm = Farm::start(FarmOpts {
        configure: Some(Box::new(|c: &mut NodeConfig, _| {
            c.limits.drain_deadline_ms = 300
        })),
        ..FarmOpts::default()
    })
    .await;
    let mut s = TcpStream::connect(farm.http_addr())
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    s.write_all(b"GET /favicon.ico HTTP/1.1\r\nHost: gw")
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let node = farm.node();
    eventually("session started", || node.active_sessions() == 1).await;
    let report = farm.stop().await;
    assert!(!report.drained, "{report:?}");
    assert_eq!(report.cancelled, 1);
    assert!(closed(&mut s).await);
    let events = farm.event_values();
    assert_eq!(summaries(&events).len(), 1, "{events:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http_cannot_be_made_to_dial_out() {
    // A canary listener the requests point at.
    let canary = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let target = canary.local_addr().unwrap_or_else(|e| panic!("{e}"));
    let hits = Arc::new(AtomicU64::new(0));
    let h = hits.clone();
    tokio::spawn(async move {
        while let Ok((_s, _)) = canary.accept().await {
            h.fetch_add(1, Ordering::SeqCst);
        }
    });
    let mut farm = Farm::start(FarmOpts::default()).await;
    let http = farm.http_addr();
    let requests = [
        format!("GET http://{target}/ HTTP/1.1\r\nHost: {target}\r\n\r\n"),
        format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n"),
        format!("GET / HTTP/1.1\r\nHost: {target}\r\nX-Forwarded-Host: {target}\r\n\r\n"),
        format!(
            "GET /api/download?file=http://{target}/x HTTP/1.1\r\nHost: {HOST}\r\nReferer: http://{target}/\r\n\r\n"
        ),
        format!(
            "POST /api/diagnostics HTTP/1.1\r\nHost: {HOST}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\nhost={target}",
            format!("host={target}").len()
        ),
        format!(
            "GET /favicon.ico HTTP/1.1\r\nHost: {HOST}\r\nUpgrade: h2c\r\nConnection: Upgrade\r\nForwarded: for={target}\r\n\r\n"
        ),
    ];
    for r in &requests {
        let _ = http_once(http, r.as_bytes()).await;
    }
    // The same over HTTP/2, with the canary as :authority.
    let tls = tls_connect(farm.https_addr(), &[b"h2"]).await;
    if let Ok((client, conn)) = h2::client::handshake(tls).await {
        tokio::spawn(conn);
        if let Ok(mut client) = client.ready().await {
            let req = http::Request::builder()
                .method("GET")
                .uri(format!("http://{target}/"))
                .body(())
                .unwrap_or_else(|e| panic!("{e}"));
            if let Ok((resp, _)) = client.send_request(req, true) {
                let _ = tokio::time::timeout(Duration::from_secs(5), resp).await;
            }
        }
    }
    farm.wait_summaries(requests.len()).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "a request made the node connect out"
    );
    farm.stop().await;
}

/// Outbound connections in the source: only the reviewed places may open one.
#[test]
fn outbound_connections_only_from_reviewed_modules() {
    let allowed: &[(&str, &[&str])] = &[
        // Twin relay: the address comes from the twin lease, never from the request.
        ("src/services/http/relay.rs", &["TcpStream::connect"]),
        // Fake-internet probe: a configured loopback address.
        ("src/twin.rs", &["TcpStream::connect"]),
        // Control-plane pull (configured URL, rustls).
        ("src/desired.rs", &["reqwest::"]),
        // Bus (configured NATS servers).
        (
            "src/node.rs",
            &["JetStreamPublisher::connect", "JetStreamBus::connect"],
        ),
    ];
    let needles = [
        "TcpStream::connect",
        "UdpSocket::connect",
        "reqwest::",
        "JetStreamPublisher::connect",
        "JetStreamBus::connect",
        "TcpSocket::",
    ];
    let mut found = Vec::new();
    let root = crate_dir();
    let mut stack = vec![root.join("src")];
    while let Some(dir) = stack.pop() {
        for e in std::fs::read_dir(&dir)
            .unwrap_or_else(|e| panic!("{e}"))
            .flatten()
        {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
                continue;
            }
            if p.extension().and_then(|x| x.to_str()) != Some("rs") {
                continue;
            }
            let rel = p
                .strip_prefix(&root)
                .unwrap_or(&p)
                .to_string_lossy()
                .replace('\\', "/");
            let text = std::fs::read_to_string(&p).unwrap_or_default();
            for n in needles {
                if text.contains(n) {
                    let ok = allowed
                        .iter()
                        .any(|(f, list)| *f == rel && list.contains(&n));
                    if !ok {
                        found.push(format!("{rel}: {n}"));
                    }
                }
            }
        }
    }
    assert!(
        found.is_empty(),
        "unreviewed outbound connections: {found:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn check_mode_reports_usable_and_unusable_configurations() {
    let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let fleet = Fleet::new();
    let config = base_config(dir.path(), &fleet);
    fleet.write(
        &dir.path().join("desired.json"),
        &fleet.state(1, vec![fleet.decoy()]),
    );
    let env: Arc<dyn rsh_base::Env> = Arc::new(rsh_base::SystemEnv::new());

    let report = rsh_farm::check::check(&config, env.clone()).await;
    assert!(report.ok, "{report:?}");
    assert_eq!(report.generation, Some(1));
    assert_eq!(report.decoys.len(), 1);
    assert_eq!(report.decoys[0].status, "ok", "{report:?}");
    assert_eq!(report.decoys[0].endpoints.len(), 2);
    // `--check` never binds, writes state or opens the bus.
    assert!(!dir.path().join("state").join("spool").exists());

    // A decoy whose persona file is missing fails the check.
    let mut broken = config.clone();
    broken
        .catalog
        .personas
        .insert(fleet.persona.to_string(), dir.path().join("missing.yaml"));
    let report = rsh_farm::check::check(&broken, env.clone()).await;
    assert!(!report.ok, "{report:?}");
    assert_eq!(report.decoys[0].status, "failed", "{report:?}");

    // The binary: exit status and JSON report.
    let path = dir.path().join("farm.yaml");
    std::fs::write(
        &path,
        serde_yaml_ng::to_string(&config).unwrap_or_else(|e| panic!("{e}")),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let bin = env!("CARGO_BIN_EXE_rsh-farm");
    let out = std::process::Command::new(bin)
        .args(["--check", "--config"])
        .arg(&path)
        .env("RUST_LOG", "off")
        .output()
        .unwrap_or_else(|e| panic!("{e}"));
    let report: serde_json::Value =
        serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("{e}: {:?}", out));
    assert!(out.status.success(), "{report}");
    assert_eq!(report["ok"], true);

    let bad = dir.path().join("bad.yaml");
    std::fs::write(&bad, "node: { name: farm-01, colour: blue }\n")
        .unwrap_or_else(|e| panic!("{e}"));
    let out = std::process::Command::new(bin)
        .args(["--check", "--config"])
        .arg(&bad)
        .env("RUST_LOG", "off")
        .output()
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(!out.status.success());
    let report: serde_json::Value =
        serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("{e}: {:?}", out));
    assert_eq!(report["ok"], false);
    assert!(report["errors"].as_array().is_some_and(|e| !e.is_empty()));
}
