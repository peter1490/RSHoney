//! Shared helpers for the integration tests. Everything binds 127.0.0.1 on ephemeral ports.
#![allow(dead_code)]

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use rsh_base::{BoxFuture, BoxedIo, Env, SystemEnv};
use rsh_fakenet::{
    Dialer, FakeNet, FakeNetConfig, FakeNetDeps, FakeNetEvent, FakeNetHandle, ListenSpec,
    MemoryArtifacts, MemoryObserver, PortRange, SessionTag, SinkAddressing, StaticResolver,
    StaticSessions,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

pub const LOCALHOST: IpAddr = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);

/// Everything a test needs to inspect.
pub struct Harness {
    pub handle: FakeNetHandle,
    pub observer: Arc<MemoryObserver>,
    pub artifacts: Arc<MemoryArtifacts>,
    pub sessions: Arc<StaticSessions>,
    pub dialer: Arc<MapDialer>,
}

/// A configuration listening on ephemeral localhost ports with fast timeouts.
pub fn base_config() -> FakeNetConfig {
    let mut cfg = FakeNetConfig::default();
    cfg.listen.dns_udp = vec![SocketAddr::new(LOCALHOST, 0)];
    cfg.listen.dns_tcp = vec![SocketAddr::new(LOCALHOST, 0)];
    cfg.listen.ntp = vec![SocketAddr::new(LOCALHOST, 0)];
    cfg.listen.tcp = vec![ListenSpec {
        address: LOCALHOST,
        ports: vec![PortRange::single(0)],
        original_destination: Default::default(),
    }];
    cfg.listen.udp = vec![ListenSpec {
        address: LOCALHOST,
        ports: vec![PortRange::single(0)],
        original_destination: Default::default(),
    }];
    cfg.dns.sink = SinkAddressing::Fixed {
        v4: vec!["10.66.0.1".parse().unwrap()],
        v6: vec!["fd66::1".parse().unwrap()],
    };
    cfg.tcp.sniff_timeout_ms = 200;
    cfg.limits.idle_timeout_ms = 2_000;
    cfg.limits.shutdown_grace_ms = 2_000;
    cfg.tls.handshake_timeout_ms = 3_000;
    cfg
}

pub async fn start(
    cfg: FakeNetConfig,
    resolver: StaticResolver,
    dialer: Arc<MapDialer>,
) -> Harness {
    let observer = Arc::new(MemoryObserver::default());
    let artifacts = Arc::new(MemoryArtifacts::default());
    let sessions = Arc::new(StaticSessions::new());
    let deps = FakeNetDeps {
        observer: observer.clone(),
        artifacts: artifacts.clone(),
        sessions: sessions.clone(),
        resolver: Arc::new(resolver),
        dialer: dialer.clone(),
    };
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let handle = FakeNet::start(cfg, deps, env).await.expect("start");
    Harness {
        handle,
        observer,
        artifacts,
        sessions,
        dialer,
    }
}

pub fn tag(decoy: &str, session: &str) -> SessionTag {
    SessionTag {
        twin_id: None,
        decoy_id: decoy.into(),
        session_id: session.into(),
    }
}

/// Waits until `pred` holds over the recorded events (events are emitted after replies).
pub async fn wait_for(
    observer: &MemoryObserver,
    pred: impl Fn(&[FakeNetEvent]) -> bool,
) -> Vec<FakeNetEvent> {
    for _ in 0..200 {
        let events = observer.events();
        if pred(&events) {
            return events;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let events = observer.events();
    panic!("condition not met; events: {events:#?}");
}

/// A dialer that never touches the network beyond localhost: it records every address the
/// fetch proxy asked for, and connects instead to a local test origin.
#[derive(Default)]
pub struct MapDialer {
    pub origin: Mutex<Option<SocketAddr>>,
    pub dialed: Mutex<Vec<SocketAddr>>,
}

impl MapDialer {
    pub fn to(origin: SocketAddr) -> Arc<Self> {
        Arc::new(Self {
            origin: Mutex::new(Some(origin)),
            dialed: Mutex::new(Vec::new()),
        })
    }

    pub fn dialed(&self) -> Vec<SocketAddr> {
        self.dialed.lock().clone()
    }
}

impl Dialer for MapDialer {
    fn dial<'a>(
        &'a self,
        target: SocketAddr,
        _bind: Option<IpAddr>,
        _timeout: Duration,
    ) -> BoxFuture<'a, std::io::Result<BoxedIo>> {
        self.dialed.lock().push(target);
        let origin = *self.origin.lock();
        Box::pin(async move {
            let origin = origin.ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "no origin")
            })?;
            let s = tokio::net::TcpStream::connect(origin).await?;
            Ok(Box::new(s) as BoxedIo)
        })
    }
}

/// A canned HTTP origin standing in for "the real internet". Routes by request path.
pub struct Origin {
    pub addr: SocketAddr,
    pub requests: Arc<Mutex<Vec<String>>>,
}

pub type Routes = HashMap<String, Vec<u8>>;

pub async fn origin(routes: Routes) -> Origin {
    let listener = TcpListener::bind((LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let reqs = requests.clone();
    let routes = Arc::new(routes);
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                return;
            };
            let routes = routes.clone();
            let reqs = reqs.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 1024];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                let head = String::from_utf8_lossy(&buf).into_owned();
                let path = head.split_whitespace().nth(1).unwrap_or("/").to_owned();
                reqs.lock().push(head);
                let resp = routes.get(&path).cloned().unwrap_or_else(|| {
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec()
                });
                let _ = s.write_all(&resp).await;
                let _ = s.shutdown().await;
            });
        }
    });
    Origin { addr, requests }
}

pub fn ok_response(content_type: &str, body: &[u8]) -> Vec<u8> {
    let mut r = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nSet-Cookie: x=1\r\n\r\n",
        body.len()
    )
    .into_bytes();
    r.extend_from_slice(body);
    r
}

pub fn redirect(location: &str) -> Vec<u8> {
    format!("HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\n\r\n").into_bytes()
}

/// Reads an HTTP/1.1 response with a Content-Length from `s`.
pub async fn read_http_response<R: AsyncReadExt + Unpin>(s: &mut R) -> (String, Vec<u8>) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..pos + 4]).into_owned();
            let len: usize = head
                .lines()
                .find_map(|l| {
                    let (n, v) = l.split_once(':')?;
                    n.eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse().ok())
                        .flatten()
                })
                .unwrap_or(0);
            while buf.len() < pos + 4 + len {
                let n = s.read(&mut chunk).await.unwrap();
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            let body = buf[pos + 4..(pos + 4 + len).min(buf.len())].to_vec();
            return (head, body);
        }
        let n = s.read(&mut chunk).await.unwrap();
        assert!(n > 0, "connection closed before response head");
        buf.extend_from_slice(&chunk[..n]);
    }
}
