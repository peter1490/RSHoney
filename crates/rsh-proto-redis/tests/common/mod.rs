//! Shared test helpers: fixtures, a scripted credential policy, an in-memory connection and a
//! small RESP client.
#![allow(dead_code)]

use std::sync::Arc;
use std::time::Duration;

use bytes::BytesMut;
use rsh_base::{
    AuthDecision, AuthPolicy, BoxFuture, CapturedCredential, CapturedSecret, ConnInfo, Env, TestEnv,
};
use rsh_proto_redis::keyspace::{Store, StoreLimits};
use rsh_proto_redis::resp::{self, Value};
use rsh_proto_redis::{
    EventLog, MemorySink, RedisError, RedisEvent, RedisEventKind, RedisPersona, RedisServices,
    RedisSummary, serve_connection,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::task::JoinHandle;

pub const HEADER: &str = "# UNVERIFIED — not captured from a reference system";

pub fn fixture(name: &str) -> String {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).expect("fixture");
    assert!(
        text.starts_with(HEADER),
        "{name} must start with the UNVERIFIED header"
    );
    text
}

pub fn alpha() -> Arc<RedisPersona> {
    Arc::new(RedisPersona::from_yaml(&fixture("illustrative-alpha.yaml")).expect("alpha persona"))
}

pub fn beta() -> Arc<RedisPersona> {
    Arc::new(RedisPersona::from_yaml(&fixture("illustrative-beta.yaml")).expect("beta persona"))
}

/// Accepts `default`/`alpha-pass` and `ops`/`ops-pass`.
#[derive(Debug, Default)]
pub struct TestAuth;

pub const ACCOUNTS: &[(&str, &str, &str)] = &[
    ("default", "alpha-pass", "honey-default"),
    ("ops", "ops-pass", "honey-ops"),
];

impl AuthPolicy for TestAuth {
    fn check<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        service: &'a str,
        cred: &'a CapturedCredential,
    ) -> BoxFuture<'a, AuthDecision> {
        let ok = ACCOUNTS.iter().filter(|_| service == rsh_proto_redis::SERVICE).find(|(u, p, _)| {
            cred.username.as_deref() == Some(*u)
                && matches!(&cred.secret, CapturedSecret::Plaintext { password } if password == p)
        });
        let d = match ok {
            Some((_, _, principal)) => AuthDecision::Accept {
                principal: (*principal).to_owned(),
            },
            None => AuthDecision::Reject,
        };
        Box::pin(async move { d })
    }

    fn known_password(
        &self,
        _service: &str,
        username: &str,
        _domain: Option<&str>,
    ) -> Option<String> {
        ACCOUNTS
            .iter()
            .find(|(u, _, _)| *u == username)
            .map(|(_, p, _)| (*p).to_owned())
    }
}

pub struct Harness {
    pub env: Arc<TestEnv>,
    pub store: Arc<Store>,
    pub log: EventLog,
    pub sink: MemorySink,
    pub services: Arc<RedisServices>,
}

pub const START: u64 = 1_700_000_000;

pub fn harness() -> Harness {
    harness_with(StoreLimits::default())
}

pub fn harness_with(limits: StoreLimits) -> Harness {
    let env = Arc::new(TestEnv::new(START, 7));
    let store = Arc::new(
        Store::from_yaml(&fixture("illustrative-seed.yaml"), limits, env.now()).expect("seed"),
    );
    let log = EventLog::new(100_000);
    let sink = MemorySink::new(16);
    let services = Arc::new(
        RedisServices::new(Arc::clone(&store))
            .with_observer(Arc::new(log.clone()))
            .with_auth_policy(Arc::new(TestAuth))
            .with_sink(Arc::new(sink.clone())),
    );
    Harness {
        env,
        store,
        log,
        sink,
        services,
    }
}

pub fn remote() -> ConnInfo {
    ConnInfo::for_test()
}

pub fn local() -> ConnInfo {
    let mut c = ConnInfo::for_test();
    c.peer = "127.0.0.1:50000".parse().expect("addr");
    c
}

pub fn peer(ip: &str) -> ConnInfo {
    let mut c = ConnInfo::for_test();
    c.peer = std::net::SocketAddr::new(ip.parse().expect("ip"), 40000);
    c
}

pub type Server = JoinHandle<Result<RedisSummary, RedisError>>;

pub fn connect(h: &Harness, persona: Arc<RedisPersona>, conn: ConnInfo) -> (Client, Server) {
    let (a, b) = tokio::io::duplex(1 << 20);
    let services: Arc<dyn rsh_proto_redis::RedisHandler> = h.services.clone();
    let env: Arc<dyn Env> = h.env.clone();
    let task = tokio::spawn(serve_connection(b, conn, persona, services, env));
    (Client::new(a), task)
}

pub fn client_limits() -> resp::Limits {
    resp::Limits {
        max_bulk_len: 64 << 20,
        max_multibulk_len: 1 << 20,
        max_inline_len: 1 << 20,
        max_depth: 32,
    }
}

pub struct Client {
    pub io: DuplexStream,
    buf: BytesMut,
}

pub fn encode(args: &[&[u8]]) -> Vec<u8> {
    let mut out = format!("*{}\r\n", args.len()).into_bytes();
    for a in args {
        out.extend_from_slice(format!("${}\r\n", a.len()).as_bytes());
        out.extend_from_slice(a);
        out.extend_from_slice(b"\r\n");
    }
    out
}

impl Client {
    pub fn new(io: DuplexStream) -> Self {
        Self {
            io,
            buf: BytesMut::new(),
        }
    }

    pub async fn send(&mut self, bytes: &[u8]) {
        self.io.write_all(bytes).await.expect("write");
    }

    /// Sends a command (multibulk) without reading.
    pub async fn put(&mut self, args: &[&str]) {
        let a: Vec<&[u8]> = args.iter().map(|s| s.as_bytes()).collect();
        self.send(&encode(&a)).await;
    }

    /// Reads exactly one reply and returns its bytes.
    pub async fn raw(&mut self) -> Vec<u8> {
        self.try_raw().await.expect("reply before close")
    }

    /// One reply, or `None` if the server closed first.
    pub async fn try_raw(&mut self) -> Option<Vec<u8>> {
        loop {
            if let Some((_, n)) =
                resp::parse_value(&self.buf, &client_limits()).expect("server sent valid RESP")
            {
                return Some(self.buf.split_to(n).to_vec());
            }
            let mut chunk = vec![0u8; 65536];
            let n = tokio::time::timeout(Duration::from_secs(3600), self.io.read(&mut chunk))
                .await
                .expect("reply in time")
                .unwrap_or(0);
            if n == 0 {
                return None;
            }
            self.buf.extend_from_slice(&chunk[..n]);
        }
    }

    pub async fn value(&mut self) -> Value {
        let raw = self.raw().await;
        resp::parse_value(&raw, &client_limits())
            .expect("valid")
            .expect("complete")
            .0
    }

    /// Sends a command and returns the raw reply.
    pub async fn call(&mut self, args: &[&str]) -> Vec<u8> {
        self.put(args).await;
        self.raw().await
    }

    /// Sends a command and returns the parsed reply.
    pub async fn val(&mut self, args: &[&str]) -> Value {
        self.put(args).await;
        self.value().await
    }

    /// True when the server closed the connection (after any pending bytes).
    pub async fn closed(&mut self) -> bool {
        let mut rest = Vec::new();
        let _ =
            tokio::time::timeout(Duration::from_secs(3600), self.io.read_to_end(&mut rest)).await;
        true
    }

    /// Everything until the server closes.
    pub async fn drain(&mut self) -> Vec<u8> {
        let mut rest = self.buf.split().to_vec();
        let _ =
            tokio::time::timeout(Duration::from_secs(3600), self.io.read_to_end(&mut rest)).await;
        rest
    }
}

pub fn s(raw: &[u8]) -> String {
    String::from_utf8_lossy(raw).into_owned()
}

pub fn events(h: &Harness) -> Vec<RedisEvent> {
    h.log.events()
}

pub fn kinds(h: &Harness) -> Vec<RedisEventKind> {
    h.log.events().into_iter().map(|e| e.kind).collect()
}

/// Authenticates on an alpha connection as `user`.
pub async fn login(c: &mut Client, user: &str, pass: &str) {
    assert_eq!(c.call(&["AUTH", user, pass]).await, b"+OK\r\n");
}
