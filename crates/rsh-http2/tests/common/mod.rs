//! Shared test helpers: fixtures, a scripted handler, and a raw frame-level client.
#![allow(dead_code)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use rsh_base::{BoxFuture, ConnInfo, Env, TestEnv};
use rsh_http2::frame::{self, FRAME_HEADER_LEN, Frame, FrameHeader, PREFACE};
use rsh_http2::hpack::{
    Decoder, EncField, Encoder, HpackEncoderPolicy, HuffmanPolicy, LiteralKind, SizeUpdatePolicy,
    TablePreference,
};
use rsh_http2::{
    H2Event, H2Handler, H2Persona, H2Request, H2Summary, Response, ResponseField, ResponsePlan,
    serve_connection,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::task::JoinHandle;

pub const ALPHA: &str = include_str!("../fixtures/illustrative-alpha.yaml");
pub const BETA: &str = include_str!("../fixtures/illustrative-beta.yaml");

pub fn persona(src: &str) -> H2Persona {
    serde_yaml_ng::from_str(src).expect("fixture parses")
}

pub fn alpha() -> H2Persona {
    persona(ALPHA)
}

pub fn beta() -> H2Persona {
    persona(BETA)
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn unhex(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

type Responder = dyn Fn(&H2Request) -> ResponsePlan + Send + Sync;

/// Records requests and events; answers with a scripted responder.
pub struct TestHandler {
    pub requests: Mutex<Vec<H2Request>>,
    pub events: Mutex<Vec<H2Event>>,
    respond: Box<Responder>,
}

impl TestHandler {
    pub fn new(respond: impl Fn(&H2Request) -> ResponsePlan + Send + Sync + 'static) -> Arc<Self> {
        Arc::new(Self {
            requests: Mutex::new(Vec::new()),
            events: Mutex::new(Vec::new()),
            respond: Box::new(respond),
        })
    }

    /// Answers 200 with `hello` and echoes the request body length.
    pub fn hello() -> Arc<Self> {
        Self::new(|r| {
            ResponsePlan::Respond(
                Response::new(200)
                    .header("content-type", "text/plain")
                    .header("x-body-len", r.body.len().to_string())
                    .body("hello"),
            )
        })
    }

    pub fn events(&self) -> Vec<H2Event> {
        self.events.lock().expect("lock").clone()
    }

    pub fn requests(&self) -> Vec<H2Request> {
        self.requests.lock().expect("lock").clone()
    }
}

impl H2Handler for TestHandler {
    fn handle<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        request: H2Request,
    ) -> BoxFuture<'a, ResponsePlan> {
        let plan = (self.respond)(&request);
        self.requests.lock().expect("lock").push(request);
        Box::pin(async move { plan })
    }

    fn on_event(&self, _conn: &ConnInfo, event: &H2Event) {
        self.events.lock().expect("lock").push(event.clone());
    }
}

pub fn test_env() -> Arc<dyn Env> {
    Arc::new(TestEnv::default())
}

/// Starts the engine on one end of an in-memory duplex and returns the other end.
pub fn start(persona: H2Persona, handler: Arc<TestHandler>) -> (RawClient, JoinHandle<H2Summary>) {
    start_with_conn(persona, handler, ConnInfo::for_test())
}

pub fn start_with_conn(
    persona: H2Persona,
    handler: Arc<TestHandler>,
    conn: ConnInfo,
) -> (RawClient, JoinHandle<H2Summary>) {
    let (client, server) = tokio::io::duplex(1 << 20);
    let task = tokio::spawn(async move {
        serve_connection(server, conn, Arc::new(persona), handler, test_env())
            .await
            .expect("valid persona")
    });
    (RawClient::new(client), task)
}

/// One frame as read by the raw client.
#[derive(Clone, Debug)]
pub struct RawFrame {
    pub header: FrameHeader,
    pub payload: Bytes,
}

impl RawFrame {
    pub fn decode(&self) -> Frame {
        frame::decode_payload(&self.header, self.payload.clone()).expect("server frame decodes")
    }
}

/// A frame-level HTTP/2 client for tests.
pub struct RawClient {
    pub io: DuplexStream,
    pub buf: BytesMut,
    pub encoder: Encoder,
    pub decoder: Decoder,
}

pub fn client_policy() -> HpackEncoderPolicy {
    HpackEncoderPolicy {
        max_table_size: 4096,
        size_update: SizeUpdatePolicy::OnChange,
        huffman: HuffmanPolicy::Shorter,
        default_literal: LiteralKind::IncrementalIndexing,
        static_exact: true,
        static_name: true,
        dynamic_exact: true,
        dynamic_name: true,
        prefer: TablePreference::Static,
        max_entry_size: 4096,
        unindexed_when_too_large: false,
        max_entry_percent: None,
        rules: vec![],
    }
}

impl RawClient {
    pub fn new(io: DuplexStream) -> Self {
        Self {
            io,
            buf: BytesMut::new(),
            encoder: Encoder::new(client_policy()),
            decoder: Decoder::for_connection(4096),
        }
    }

    pub async fn send(&mut self, bytes: &[u8]) {
        let _ = self.io.write_all(bytes).await;
    }

    /// Client preface plus an empty SETTINGS frame.
    pub async fn handshake(&mut self) {
        let mut b = BytesMut::from(&PREFACE[..]);
        frame::encode_settings(&mut b, false, &[]);
        self.send(&b).await;
    }

    /// Reads exactly `n` bytes (or fewer on EOF/timeout).
    pub async fn read_exact_bytes(&mut self, n: usize) -> Vec<u8> {
        while self.buf.len() < n {
            if !self.fill().await {
                break;
            }
        }
        let k = n.min(self.buf.len());
        self.buf.split_to(k).to_vec()
    }

    async fn fill(&mut self) -> bool {
        let mut tmp = [0u8; 8192];
        match tokio::time::timeout(Duration::from_secs(5), self.io.read(&mut tmp)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => false,
            Ok(Ok(n)) => {
                self.buf.extend_from_slice(&tmp[..n]);
                true
            }
        }
    }

    /// Next frame, or `None` on EOF or timeout.
    pub async fn frame(&mut self) -> Option<RawFrame> {
        loop {
            if let Some(h) = FrameHeader::parse(&self.buf) {
                let total = FRAME_HEADER_LEN + h.length as usize;
                if self.buf.len() >= total {
                    let mut b = self.buf.split_to(total);
                    let payload = b.split_off(FRAME_HEADER_LEN).freeze();
                    return Some(RawFrame { header: h, payload });
                }
            }
            if !self.fill().await {
                return None;
            }
        }
    }

    /// Frames until EOF.
    pub async fn frames_until_close(&mut self) -> Vec<RawFrame> {
        let mut v = Vec::new();
        while let Some(f) = self.frame().await {
            v.push(f);
        }
        v
    }

    /// Frames until one satisfies `pred` (included) or EOF.
    pub async fn frames_until(&mut self, pred: impl Fn(&RawFrame) -> bool) -> Vec<RawFrame> {
        let mut v = Vec::new();
        while let Some(f) = self.frame().await {
            let stop = pred(&f);
            v.push(f);
            if stop {
                break;
            }
        }
        v
    }

    /// Encodes a request header block with the client's encoder.
    pub fn block(&mut self, fields: &[(&str, &str)]) -> Bytes {
        let enc: Vec<EncField<'_>> = fields
            .iter()
            .map(|(n, v)| EncField {
                name: n.as_bytes(),
                value: v.as_bytes(),
                sensitive: false,
            })
            .collect();
        let mut b = BytesMut::new();
        self.encoder.encode(&enc, &mut b);
        b.freeze()
    }

    /// Sends a GET on `sid`.
    pub async fn get(&mut self, sid: u32, path: &str) {
        let block = self.block(&[
            (":method", "GET"),
            (":scheme", "http"),
            (":authority", "decoy.test"),
            (":path", path),
        ]);
        let mut b = BytesMut::new();
        frame::encode_header_block(&mut b, sid, &block, true, 16_384);
        self.send(&b).await;
    }
}

/// `(name, value)` pairs of a decoded header block.
pub fn decode_fields(decoder: &mut Decoder, block: &[u8]) -> Vec<(String, String)> {
    decoder
        .decode(block, 1 << 20)
        .expect("server header block decodes")
        .fields
        .iter()
        .map(|f| {
            (
                String::from_utf8_lossy(&f.name).into_owned(),
                String::from_utf8_lossy(&f.value).into_owned(),
            )
        })
        .collect()
}

/// Kind codes of a frame list.
pub fn kinds(frames: &[RawFrame]) -> Vec<u8> {
    frames.iter().map(|f| f.header.kind).collect()
}

pub fn rf(name: &str, value: &str) -> ResponseField {
    ResponseField::new(name.to_owned(), value.to_owned())
}
