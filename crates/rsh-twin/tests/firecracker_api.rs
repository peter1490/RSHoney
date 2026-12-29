//! Firecracker API client against a mock API server on a Unix socket.
#![cfg(unix)]

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use proptest::prelude::*;
use rsh_base::{BoxFuture, BoxedIo};
use rsh_twin::driver::firecracker::{
    BootSource, Drive, FirecrackerApi, FirecrackerError, MachineConfig, MemBackend,
    NetworkInterface, NetworkInterfaceUpdate, NetworkOverride, RateLimiter, SnapshotLoad,
};
use rsh_twin::driver::vmm::{ControlConnector, UnixSocketConnector};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixListener;

#[derive(Debug, Clone, PartialEq)]
struct Recorded {
    method: String,
    path: String,
    body: Value,
}

type Responder = Arc<dyn Fn(&str, &str) -> Option<(u16, String)> + Send + Sync>;

struct Mock {
    _dir: tempfile::TempDir,
    socket: PathBuf,
    log: Arc<Mutex<Vec<Recorded>>>,
}

async fn read_request(s: &mut tokio::net::UnixStream) -> Option<Recorded> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    let head_end = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i;
        }
        let n = s.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let mut lines = head.split("\r\n");
    let mut first = lines.next()?.split(' ');
    let method = first.next()?.to_owned();
    let path = first.next()?.to_owned();
    let len = lines
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.trim().parse::<usize>().ok())
        .unwrap_or(0);
    let mut body = buf[head_end + 4..].to_vec();
    while body.len() < len {
        let n = s.read(&mut chunk).await.ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    let body = if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&body).unwrap_or(Value::Null)
    };
    Some(Recorded { method, path, body })
}

/// `respond` returns `None` to never answer (timeout tests).
async fn mock(respond: Responder) -> Mock {
    let dir = tempfile::tempdir().expect("tempdir");
    let socket = dir.path().join("api.sock");
    let listener = UnixListener::bind(&socket).expect("bind");
    let log = Arc::new(Mutex::new(Vec::new()));
    let l2 = log.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            let log = l2.clone();
            let respond = respond.clone();
            tokio::spawn(async move {
                let Some(req) = read_request(&mut s).await else {
                    return;
                };
                let answer = respond(&req.method, &req.path);
                log.lock().push(req);
                match answer {
                    Some((status, body)) => {
                        let reason = if status < 300 { "OK" } else { "Bad Request" };
                        let resp = if body.is_empty() {
                            format!(
                                "HTTP/1.1 {status} {reason}\r\nServer: Firecracker API\r\nConnection: keep-alive\r\n\r\n"
                            )
                        } else {
                            format!(
                                "HTTP/1.1 {status} {reason}\r\nServer: Firecracker API\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                                body.len()
                            )
                        };
                        let _ = s.write_all(resp.as_bytes()).await;
                        // Keep-alive like the real server: do not close first.
                        tokio::time::sleep(Duration::from_millis(200)).await;
                    }
                    None => tokio::time::sleep(Duration::from_secs(3600)).await,
                }
            });
        }
    });
    Mock {
        _dir: dir,
        socket,
        log,
    }
}

fn api(m: &Mock) -> FirecrackerApi {
    FirecrackerApi::new(
        Arc::new(UnixSocketConnector::new(&m.socket)),
        Duration::from_secs(2),
    )
}

fn ok_204() -> Responder {
    Arc::new(|_, _| Some((204, String::new())))
}

#[tokio::test]
async fn snapshot_restore_sequence() {
    let m = mock(ok_204()).await;
    let api = api(&m);
    api.load_snapshot(&SnapshotLoad {
        snapshot_path: "/srv/snap/vm.state".into(),
        mem_backend: MemBackend {
            backend_type: "File".into(),
            backend_path: "/srv/snap/vm.mem".into(),
        },
        enable_diff_snapshots: false,
        resume_vm: false,
        network_overrides: vec![NetworkOverride {
            iface_id: "eth0".into(),
            host_dev_name: "rshtap3".into(),
        }],
    })
    .await
    .expect("load");
    api.patch_network_interface(&NetworkInterfaceUpdate {
        iface_id: "eth0".into(),
        rx_rate_limiter: Some(RateLimiter::bandwidth(512_000)),
        tx_rate_limiter: Some(RateLimiter::bandwidth(512_000)),
    })
    .await
    .expect("rate limit");
    api.resume().await.expect("resume");
    api.pause().await.expect("pause");

    let log = m.log.lock().clone();
    assert_eq!(log.len(), 4);
    assert_eq!(
        (log[0].method.as_str(), log[0].path.as_str()),
        ("PUT", "/snapshot/load")
    );
    assert_eq!(
        log[0].body,
        json!({
            "snapshot_path": "/srv/snap/vm.state",
            "mem_backend": { "backend_type": "File", "backend_path": "/srv/snap/vm.mem" },
            "enable_diff_snapshots": false,
            "resume_vm": false,
            "network_overrides": [{ "iface_id": "eth0", "host_dev_name": "rshtap3" }]
        })
    );
    assert_eq!(
        (log[1].method.as_str(), log[1].path.as_str()),
        ("PATCH", "/network-interfaces/eth0")
    );
    assert_eq!(
        log[1].body["rx_rate_limiter"],
        json!({ "bandwidth": { "size": 512000, "refill_time": 1000 } })
    );
    assert_eq!(
        (log[2].method.as_str(), log[2].path.as_str(), &log[2].body),
        ("PATCH", "/vm", &json!({ "state": "Resumed" }))
    );
    assert_eq!(log[3].body, json!({ "state": "Paused" }));
}

#[tokio::test]
async fn cold_boot_sequence() {
    let m = mock(ok_204()).await;
    let api = api(&m);
    api.put_machine_config(&MachineConfig {
        vcpu_count: 1,
        mem_size_mib: 256,
        smt: false,
        track_dirty_pages: false,
    })
    .await
    .expect("machine");
    api.put_boot_source(&BootSource {
        kernel_image_path: "/srv/vmlinux".into(),
        initrd_path: None,
        boot_args: "console=ttyS0 ip=10.77.0.10::10.77.0.1:255.255.255.0::eth0:off".into(),
    })
    .await
    .expect("boot");
    api.put_drive(&Drive {
        drive_id: "rootfs".into(),
        path_on_host: "/srv/rootfs.ext4".into(),
        is_root_device: true,
        is_read_only: true,
        rate_limiter: None,
    })
    .await
    .expect("drive");
    api.put_network_interface(&NetworkInterface {
        iface_id: "eth0".into(),
        host_dev_name: "rshtap0".into(),
        guest_mac: Some("06:00:ac:10:00:02".into()),
        rx_rate_limiter: None,
        tx_rate_limiter: None,
    })
    .await
    .expect("net");
    api.start_instance().await.expect("start");
    let paths: Vec<(String, String)> = m
        .log
        .lock()
        .iter()
        .map(|r| (r.method.clone(), r.path.clone()))
        .collect();
    assert_eq!(
        paths,
        vec![
            ("PUT".into(), "/machine-config".into()),
            ("PUT".into(), "/boot-source".into()),
            ("PUT".into(), "/drives/rootfs".into()),
            ("PUT".into(), "/network-interfaces/eth0".into()),
            ("PUT".into(), "/actions".into()),
        ]
    );
    assert_eq!(
        m.log.lock()[4].body,
        json!({ "action_type": "InstanceStart" })
    );
    assert!(m.log.lock()[2].body.get("rate_limiter").is_none());
}

#[tokio::test]
async fn instance_info_and_api_errors() {
    let m = mock(Arc::new(|method, path| match (method, path) {
        ("GET", "/") => Some((
            200,
            r#"{"id":"twn1","state":"Running","vmm_version":"1.10.1","app_name":"Firecracker"}"#
                .into(),
        )),
        _ => Some((
            400,
            r#"{"fault_message":"Cannot load snapshot: bad file"}"#.into(),
        )),
    }))
    .await;
    let api = api(&m);
    let info = api.instance_info().await.expect("info");
    assert_eq!(info.state, "Running");
    assert_eq!(info.vmm_version, "1.10.1");
    let err = api.resume().await.expect_err("400");
    match err {
        FirecrackerError::Api { status, fault } => {
            assert_eq!(status, 400);
            assert_eq!(fault, "Cannot load snapshot: bad file");
        }
        other => panic!("unexpected {other}"),
    }
    // Identifiers that would change the request path are refused locally.
    let err = api
        .put_drive(&Drive {
            drive_id: "../vm".into(),
            path_on_host: "/x".into(),
            is_root_device: false,
            is_read_only: true,
            rate_limiter: None,
        })
        .await
        .expect_err("bad id");
    assert!(matches!(err, FirecrackerError::Malformed(_)));
}

#[tokio::test]
async fn silent_server_times_out() {
    let m = mock(Arc::new(|_, _| None)).await;
    let api = FirecrackerApi::new(
        Arc::new(UnixSocketConnector::new(&m.socket)),
        Duration::from_millis(200),
    );
    assert!(matches!(api.resume().await, Err(FirecrackerError::Timeout)));
}

/// A connector whose server writes fixed bytes, closes its write side, and drains.
struct Scripted(Vec<u8>);

impl ControlConnector for Scripted {
    fn connect(&self) -> BoxFuture<'_, std::io::Result<BoxedIo>> {
        let bytes = self.0.clone();
        Box::pin(async move {
            let (ours, mut theirs) = tokio::io::duplex(1 << 20);
            tokio::spawn(async move {
                let _ = theirs.write_all(&bytes).await;
                let _ = theirs.shutdown().await;
                let mut sink = Vec::new();
                let _ = theirs.read_to_end(&mut sink).await;
            });
            Ok(Box::new(ours) as BoxedIo)
        })
    }
}

#[tokio::test]
async fn malformed_responses_are_errors() {
    for bytes in [
        &b""[..],
        b"garbage\r\n\r\n",
        b"HTTP/1.1 204",
        b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc",
        b"HTTP/1.1 200 OK\r\nContent-Length: x\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nnull",
    ] {
        let api = FirecrackerApi::new(Arc::new(Scripted(bytes.to_vec())), Duration::from_secs(2));
        assert!(
            api.instance_info().await.is_err(),
            "{:?}",
            String::from_utf8_lossy(bytes)
        );
    }
    let huge = [b"HTTP/1.1 200 OK\r\nX: ".to_vec(), vec![b'a'; 64 * 1024]].concat();
    let api = FirecrackerApi::new(Arc::new(Scripted(huge)), Duration::from_secs(2));
    assert!(matches!(
        api.resume().await,
        Err(FirecrackerError::Malformed(_))
    ));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    /// Arbitrary bytes from the API socket never panic the client.
    #[test]
    fn arbitrary_responses_do_not_panic(bytes in proptest::collection::vec(any::<u8>(), 0..2048)) {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
        rt.block_on(async move {
            let api = FirecrackerApi::new(Arc::new(Scripted(bytes)), Duration::from_secs(1));
            let _ = api.instance_info().await;
            let _ = api.pause().await;
        });
    }

    /// Valid heads with arbitrary bodies.
    #[test]
    fn arbitrary_bodies_do_not_panic(status in 100u16..600, body in proptest::collection::vec(any::<u8>(), 0..512)) {
        let mut bytes = format!("HTTP/1.1 {status} X\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
        bytes.extend_from_slice(&body);
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
        rt.block_on(async move {
            let api = FirecrackerApi::new(Arc::new(Scripted(bytes)), Duration::from_secs(1));
            let _ = api.instance_info().await;
        });
    }
}
