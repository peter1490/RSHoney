//! Shared test helpers: a tokio-clock `Env`, a recording handler and an exact-bytes client.
#![allow(dead_code)]

use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rsh_base::{ConnInfo, Env};
use rsh_http::{
    Anomaly, BodyAction, BodyInfo, ConnPolicy, ExchangeInput, HttpEvent, HttpHandler, HttpSummary,
    RequestHead, ResponsePlan, TakenStream, async_trait, serve_connection,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::task::JoinHandle;
use tokio::time::Instant;

/// An `Env` whose clocks follow tokio's (pausable) clock, so event timings match the virtual
/// time tests advance.
pub struct TokioEnv {
    origin: Instant,
}

impl TokioEnv {
    pub fn shared() -> Arc<dyn Env> {
        Arc::new(Self {
            origin: Instant::now(),
        })
    }
}

impl Env for TokioEnv {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_767_225_600) + self.monotonic()
    }
    fn monotonic(&self) -> Duration {
        Instant::now().saturating_duration_since(self.origin)
    }
    fn fill_random(&self, buf: &mut [u8]) {
        buf.fill(0x42);
    }
}

type RespondFn = dyn Fn(&ExchangeInput) -> ResponsePlan + Send + Sync;
type BeforeBodyFn = dyn Fn(&RequestHead, &[Anomaly], &BodyInfo) -> BodyAction + Send + Sync;

/// A handler driven by closures that records every input and event.
pub struct TestHandler {
    respond: Box<RespondFn>,
    before_body: Option<Box<BeforeBodyFn>>,
    echo_on_take_over: bool,
    pub inputs: Mutex<Vec<ExchangeInput>>,
    pub events: Mutex<Vec<HttpEvent>>,
}

impl TestHandler {
    pub fn new(f: impl Fn(&ExchangeInput) -> ResponsePlan + Send + Sync + 'static) -> Arc<Self> {
        Arc::new(Self {
            respond: Box::new(f),
            before_body: None,
            echo_on_take_over: false,
            inputs: Mutex::new(Vec::new()),
            events: Mutex::new(Vec::new()),
        })
    }

    pub fn with_before_body(
        f: impl Fn(&ExchangeInput) -> ResponsePlan + Send + Sync + 'static,
        b: impl Fn(&RequestHead, &[Anomaly], &BodyInfo) -> BodyAction + Send + Sync + 'static,
    ) -> Arc<Self> {
        Arc::new(Self {
            respond: Box::new(f),
            before_body: Some(Box::new(b)),
            echo_on_take_over: false,
            inputs: Mutex::new(Vec::new()),
            events: Mutex::new(Vec::new()),
        })
    }

    pub fn echoing(
        f: impl Fn(&ExchangeInput) -> ResponsePlan + Send + Sync + 'static,
    ) -> Arc<Self> {
        Arc::new(Self {
            respond: Box::new(f),
            before_body: None,
            echo_on_take_over: true,
            inputs: Mutex::new(Vec::new()),
            events: Mutex::new(Vec::new()),
        })
    }

    pub fn inputs(&self) -> Vec<ExchangeInput> {
        self.inputs.lock().unwrap().clone()
    }

    pub fn events(&self) -> Vec<HttpEvent> {
        self.events.lock().unwrap().clone()
    }
}

#[async_trait]
impl HttpHandler for TestHandler {
    async fn respond(&self, _conn: &ConnInfo, input: &ExchangeInput) -> ResponsePlan {
        self.inputs.lock().unwrap().push(input.clone());
        (self.respond)(input)
    }

    async fn before_body(
        &self,
        _conn: &ConnInfo,
        head: &RequestHead,
        anomalies: &[Anomaly],
        info: &BodyInfo,
    ) -> BodyAction {
        match &self.before_body {
            Some(f) => f(head, anomalies, info),
            None => BodyAction::read(),
        }
    }

    async fn take_over(&self, _conn: &ConnInfo, _input: &ExchangeInput, stream: TakenStream) {
        if !self.echo_on_take_over {
            return;
        }
        let TakenStream { mut io, leftover } = stream;
        let _ = io.write_all(b"LEFTOVER:").await;
        let _ = io.write_all(&leftover).await;
        let _ = io.write_all(b"\n").await;
        let mut buf = [0u8; 256];
        loop {
            match io.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let _ = io.write_all(&buf[..n]).await;
                }
            }
        }
    }

    fn on_event(&self, _conn: &ConnInfo, event: &HttpEvent) {
        self.events.lock().unwrap().push(event.clone());
    }
}

/// Starts the engine on one end of an in-memory duplex; returns the client end.
pub fn start(
    policy: ConnPolicy,
    handler: Arc<TestHandler>,
) -> (DuplexStream, JoinHandle<HttpSummary>) {
    start_with_buffer(policy, handler, 64 * 1024)
}

pub fn start_with_buffer(
    policy: ConnPolicy,
    handler: Arc<TestHandler>,
    buffer: usize,
) -> (DuplexStream, JoinHandle<HttpSummary>) {
    let (client, server) = tokio::io::duplex(buffer);
    let task = tokio::spawn(async move {
        serve_connection(
            server,
            ConnInfo::for_test(),
            Arc::new(policy),
            handler,
            TokioEnv::shared(),
        )
        .await
        .expect("valid policy")
    });
    (client, task)
}

/// Reads until the server closes its sending side.
pub async fn read_to_close(client: &mut DuplexStream) -> Vec<u8> {
    let mut out = Vec::new();
    client.read_to_end(&mut out).await.unwrap();
    out
}

/// Reads exactly `n` bytes.
pub async fn read_n(client: &mut DuplexStream, n: usize) -> Vec<u8> {
    let mut out = vec![0u8; n];
    client.read_exact(&mut out).await.unwrap();
    out
}

/// A fixed response with a body and the matching length.
pub fn ok(body: &'static str) -> ResponsePlan {
    ResponsePlan::raw(format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    ))
}

pub fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}
