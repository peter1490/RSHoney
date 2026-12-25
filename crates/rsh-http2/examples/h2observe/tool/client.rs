//! A frame-level HTTP/2 client over TLS (ALPN `h2`) that runs one probe script and records
//! what the server does, using the crate's own frame codec and HPACK.
//!
//! TLS records are read one at a time, so that which frames share a record is observed too
//! (how the server groups its writes).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::{Read as _, Write as _};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use bytes::{Bytes, BytesMut};
use futures::FutureExt as _;
use rsh_base::BoxedIo;
use rsh_http2::frame::{self, ErrorCode, FrameHeader, PREFACE};
use rsh_http2::hpack::{
    DecodedField, Decoder, EncField, Encoder, FieldRepresentation, HpackEncoderPolicy,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
use tokio::time::Instant;

use super::model::{Act, Event, FieldRec, FloodKind, FrameRec, Until, unpack_hex};

/// DATA payloads up to this size are kept in the observation.
const KEEP_BODY: usize = 8192;
/// Hard caps on what one probe may collect.
const MAX_EVENTS: usize = 4000;
const MAX_PLAINTEXT: usize = 8 << 20;
/// Pause after a condition holds, for trailing frames.
const SETTLE: Duration = Duration::from_millis(300);

/// Accepts any certificate: the tool observes lab servers with self-signed certificates and
/// sends them nothing that matters.
#[derive(Debug)]
struct AnyCert(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for AnyCert {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// The TLS configuration of the client: ALPN `h2`, no certificate checks.
// `ring::default_provider` is deprecated for lacking post-quantum groups; a probe client
// needs none.
#[allow(deprecated)]
pub fn client_config() -> Arc<ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .expect("ring supports the default versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCert(provider)))
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec()];
    Arc::new(config)
}

/// The HPACK encoder of the client: static table only, no dynamic table, no Huffman, so the
/// client's bytes depend on nothing the server says.
fn client_encoder() -> Encoder {
    use rsh_http2::hpack::{HuffmanPolicy, LiteralKind, SizeUpdatePolicy, TablePreference};
    Encoder::new(HpackEncoderPolicy {
        max_table_size: 4096,
        size_update: SizeUpdatePolicy::Never,
        huffman: HuffmanPolicy::Never,
        default_literal: LiteralKind::WithoutIndexing,
        static_exact: true,
        static_name: true,
        dynamic_exact: false,
        dynamic_name: false,
        prefer: TablePreference::Static,
        max_entry_size: 0,
        unindexed_when_too_large: false,
        max_entry_percent: None,
        rules: Vec::new(),
    })
}

/// Encodes a header block as the client does.
pub fn encode_block(fields: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut block = BytesMut::new();
    let enc: Vec<EncField<'_>> = fields
        .iter()
        .map(|&(name, value)| EncField {
            name,
            value,
            sensitive: false,
        })
        .collect();
    client_encoder().encode(&enc, &mut block);
    block.to_vec()
}

struct Tls {
    sock: BoxedIo,
    tls: ClientConnection,
    raw: Vec<u8>,
    /// Plaintext of records already decrypted and not yet taken.
    queue: VecDeque<Vec<u8>>,
    close_notify: bool,
    closed: Option<&'static str>,
}

impl Tls {
    async fn connect(sock: BoxedIo, sni: &str) -> Result<Tls, String> {
        let name = ServerName::try_from(sni.to_string()).map_err(|e| e.to_string())?;
        let mut tls = ClientConnection::new(client_config(), name).map_err(|e| e.to_string())?;
        tls.set_buffer_limit(None);
        let mut t = Tls {
            sock,
            tls,
            raw: Vec::new(),
            queue: VecDeque::new(),
            close_notify: false,
            closed: None,
        };
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            t.flush().await?;
            if !t.tls.is_handshaking() {
                break;
            }
            if let Some(record) = t.take_record() {
                t.process(&record)?;
                continue;
            }
            if !t.read_socket(deadline).await || t.closed.is_some() {
                return Err("closed or timed out during the handshake".into());
            }
        }
        t.flush().await?;
        match t.tls.alpn_protocol() {
            Some(b"h2") => Ok(t),
            other => Err(format!("ALPN {other:?}")),
        }
    }

    /// Writes what rustls has to say; a failed write is remembered, not an error.
    async fn flush(&mut self) -> Result<(), String> {
        while self.tls.wants_write() {
            let mut buf = Vec::new();
            self.tls.write_tls(&mut buf).map_err(|e| e.to_string())?;
            if self.sock.write_all(&buf).await.is_err() {
                // The peer has gone; what it sent is still to be read.
                break;
            }
        }
        Ok(())
    }

    fn take_record(&mut self) -> Option<Vec<u8>> {
        let header = self.raw.get(..5)?;
        let len = usize::from(header[3]) << 8 | usize::from(header[4]);
        if self.raw.len() < 5 + len {
            return None;
        }
        Some(self.raw.drain(..5 + len).collect())
    }

    /// Feeds one record to rustls and queues its plaintext.
    fn process(&mut self, record: &[u8]) -> Result<(), String> {
        let mut rest = record;
        while !rest.is_empty() {
            self.tls.read_tls(&mut rest).map_err(|e| e.to_string())?;
            let state = self
                .tls
                .process_new_packets()
                .map_err(|e| format!("TLS: {e}"))?;
            if state.peer_has_closed() {
                self.close_notify = true;
            }
        }
        let mut plain = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match self.tls.reader().read(&mut buf) {
                Ok(0) => break,
                Ok(n) => plain.extend_from_slice(&buf[..n]),
                Err(_) => break,
            }
        }
        if !plain.is_empty() {
            self.queue.push_back(plain);
        }
        Ok(())
    }

    /// Reads from the socket until `deadline`. False when the time is up.
    async fn read_socket(&mut self, deadline: Instant) -> bool {
        let mut buf = [0u8; 65536];
        match tokio::time::timeout_at(deadline, self.sock.read(&mut buf)).await {
            Err(_) => false,
            Ok(Ok(0)) => {
                self.closed = Some("fin");
                true
            }
            Ok(Ok(n)) => {
                self.raw.extend_from_slice(&buf[..n]);
                true
            }
            Ok(Err(e)) => {
                self.closed = Some(if e.kind() == std::io::ErrorKind::ConnectionReset {
                    "rst"
                } else {
                    "error"
                });
                true
            }
        }
    }

    /// The next record's plaintext, or `None` on close or at `deadline`.
    async fn next_record(&mut self, deadline: Instant) -> Result<Option<Vec<u8>>, String> {
        loop {
            if let Some(p) = self.queue.pop_front() {
                return Ok(Some(p));
            }
            if let Some(record) = self.take_record() {
                self.process(&record)?;
                let _ = self.flush().await;
                continue;
            }
            if self.closed.is_some() {
                return Ok(None);
            }
            if !self.read_socket(deadline).await {
                return Ok(None);
            }
        }
    }

    /// Takes in what has already arrived without waiting (used between flood writes).
    fn drain_socket(&mut self) {
        let mut buf = [0u8; 65536];
        for _ in 0..64 {
            if self.closed.is_some() {
                return;
            }
            let Some(read) = self.sock.read(&mut buf).now_or_never() else {
                return;
            };
            match read {
                Ok(0) => self.closed = Some("fin"),
                Ok(n) => self.raw.extend_from_slice(&buf[..n]),
                Err(e) => {
                    self.closed = Some(if e.kind() == std::io::ErrorKind::ConnectionReset {
                        "rst"
                    } else {
                        "error"
                    });
                }
            }
        }
    }

    async fn write(&mut self, data: &[u8]) {
        if self.tls.writer().write_all(data).is_ok() {
            let _ = self.flush().await;
        }
    }
}

struct Session {
    tls: Tls,
    started: Instant,
    events: Vec<Event>,
    counts: BTreeMap<(String, u8, Option<String>), u32>,
    compact: bool,
    /// The script stalls: see [`Act::Stall`].
    ordered: bool,
    slow: bool,
    plain: BytesMut,
    /// (record index, bytes of it still in `plain`).
    records: VecDeque<(u32, usize)>,
    next_record: u32,
    total_plain: usize,
    decoder: Decoder,
    block: BytesMut,
    settings_sent: u32,
    acks: u32,
    server_settings: bool,
    ended: BTreeSet<u32>,
    /// Streams whose response HEADERS have come.
    answered: BTreeSet<u32>,
    pongs: BTreeSet<String>,
    /// PING answers are not recorded ([`Act::Pinged`]).
    hide_pongs: bool,
    /// Response fields by stream, for conditional requests.
    responses: BTreeMap<u32, Vec<FieldRec>>,
}

fn hex_of(b: &[u8]) -> String {
    hex::encode(b)
}

fn field_rec(f: &DecodedField) -> FieldRec {
    FieldRec {
        name: String::from_utf8_lossy(&f.name).into_owned(),
        value: String::from_utf8_lossy(&f.value).into_owned(),
        repr: match f.representation {
            FieldRepresentation::Indexed => "indexed",
            FieldRepresentation::IncrementalIndexing => "incremental_indexing",
            FieldRepresentation::WithoutIndexing => "without_indexing",
            FieldRepresentation::NeverIndexed => "never_indexed",
        }
        .into(),
        index: f.index,
        huff_name: f.huffman_name,
        huff_value: f.huffman_value,
    }
}

impl Session {
    fn push(&mut self, e: Event) {
        if self.events.len() < MAX_EVENTS {
            self.events.push(e);
        }
    }

    /// Records the server frames held in one record's plaintext.
    fn feed(&mut self, plain: &[u8]) {
        if self.total_plain > MAX_PLAINTEXT {
            return;
        }
        self.total_plain += plain.len();
        self.records.push_back((self.next_record, plain.len()));
        self.next_record += 1;
        self.plain.extend_from_slice(plain);
        loop {
            let Some(h) = FrameHeader::parse(&self.plain) else {
                return;
            };
            let total = 9 + h.length as usize;
            if self.plain.len() < total {
                return;
            }
            let record = self.records.front().map_or(0, |r| r.0);
            let bytes = self.plain.split_to(total).freeze();
            let mut consumed = total;
            while consumed > 0 {
                let Some(front) = self.records.front_mut() else {
                    break;
                };
                let n = front.1.min(consumed);
                front.1 -= n;
                consumed -= n;
                if front.1 == 0 {
                    self.records.pop_front();
                }
            }
            self.on_frame(record, h, bytes.slice(9..));
        }
    }

    fn on_frame(&mut self, record: u32, h: FrameHeader, payload: Bytes) {
        let mut rec = FrameRec {
            record,
            kind: frame::kind_name(h.kind).to_string(),
            flags: h.flags,
            stream: h.stream_id,
            length: h.length,
            after_s: self
                .slow
                .then(|| self.started.elapsed().as_secs_f64().round() as u64),
            ..FrameRec::default()
        };
        if h.kind > 9 {
            rec.kind = format!("0x{:02x}", h.kind);
        }
        if h.reserved {
            rec.note = Some("reserved bit set".into());
        }
        let end_stream = h.flags & 0x1 != 0;
        let end_headers = h.flags & 0x4 != 0;
        match frame::decode_payload(&h, payload.clone()) {
            Err(e) => rec.note = Some(format!("undecodable: {e:?}")),
            Ok(frame::Frame::Settings { ack, params }) => {
                if ack {
                    self.acks += 1;
                } else {
                    self.server_settings = true;
                    rec.settings =
                        Some(params.iter().map(|p| (p.id.to_string(), p.value)).collect());
                }
            }
            Ok(frame::Frame::WindowUpdate { increment, .. }) => rec.increment = Some(increment),
            Ok(frame::Frame::RstStream { code, .. }) => {
                rec.code = Some(code.to_string());
                self.ended.insert(h.stream_id);
            }
            Ok(frame::Frame::Goaway {
                last_stream_id,
                code,
                debug,
            }) => {
                rec.code = Some(code.to_string());
                rec.last_stream = Some(last_stream_id);
                rec.debug = Some(String::from_utf8_lossy(&debug).into_owned());
            }
            Ok(frame::Frame::Ping { ack, opaque }) => {
                rec.opaque = Some(hex_of(&opaque));
                if ack {
                    self.pongs.insert(hex_of(&opaque));
                    if self.hide_pongs {
                        return;
                    }
                }
            }
            Ok(frame::Frame::Data { data, .. }) => {
                rec.sha256 = Some(hex_of(&Sha256::digest(&data)));
                if data.len() <= KEEP_BODY && !self.compact {
                    rec.body = Some(base64::engine::general_purpose::STANDARD.encode(&data));
                }
                if end_stream {
                    self.ended.insert(h.stream_id);
                }
            }
            Ok(frame::Frame::Headers { fragment, .. }) => {
                self.answered.insert(h.stream_id);
                self.block = BytesMut::from(&fragment[..]);
                if end_headers {
                    self.finish_block(&mut rec);
                }
                if end_stream {
                    self.ended.insert(h.stream_id);
                }
            }
            Ok(frame::Frame::PushPromise {
                promised_stream_id,
                fragment,
                ..
            }) => {
                rec.promised = Some(promised_stream_id);
                self.block = BytesMut::from(&fragment[..]);
                if end_headers {
                    self.finish_block(&mut rec);
                }
            }
            Ok(frame::Frame::Continuation { fragment, .. }) => {
                self.block.extend_from_slice(&fragment);
                if end_headers {
                    self.finish_block(&mut rec);
                }
            }
            Ok(_) => {}
        }
        let ordered = self.ordered
            && (matches!(rec.kind.as_str(), "HEADERS" | "PING" | "RST_STREAM")
                || (rec.kind == "DATA" && end_stream));
        if self.compact
            && !ordered
            && matches!(
                rec.kind.as_str(),
                "HEADERS" | "DATA" | "RST_STREAM" | "CONTINUATION" | "PING" | "SETTINGS"
            )
            && rec.settings.is_none()
        {
            *self
                .counts
                .entry((rec.kind.clone(), rec.flags, rec.code.clone()))
                .or_default() += 1;
            return;
        }
        self.push(Event::Frame(Box::new(rec)));
    }

    fn finish_block(&mut self, rec: &mut FrameRec) {
        let block = std::mem::take(&mut self.block).freeze();
        rec.block = Some(hex_of(&block));
        match self.decoder.decode(&block, 1 << 20) {
            Ok(d) => {
                let fields: Vec<FieldRec> = d.fields.iter().map(field_rec).collect();
                self.responses.insert(rec.stream, fields.clone());
                rec.fields = Some(fields);
                if !d.size_updates.is_empty() {
                    rec.size_updates = Some(d.size_updates);
                }
            }
            Err(e) => rec.note = Some(format!("HPACK: {e}")),
        }
    }

    fn satisfied(&self, until: &Until) -> bool {
        match until {
            Until::Quiet { .. } | Until::Closed => false,
            Until::Acked => self.server_settings && self.acks >= self.settings_sent,
            Until::Ended { streams } => streams.iter().all(|s| self.ended.contains(s)),
            Until::Pong { opaque } => self.pongs.contains(opaque),
        }
    }

    async fn wait(&mut self, until: &Until, timeout: Duration) -> Result<(), String> {
        let deadline = Instant::now() + timeout;
        let mut last = Instant::now();
        loop {
            let limit = if self.satisfied(until) {
                (last + SETTLE).min(deadline)
            } else if let Until::Quiet { ms } = until {
                (last + Duration::from_millis(*ms)).min(deadline)
            } else {
                deadline
            };
            match self.tls.next_record(limit).await? {
                Some(p) => {
                    self.feed(&p);
                    last = Instant::now();
                }
                None => return Ok(()),
            }
        }
    }

    /// Reads until `stream` has response HEADERS or has ended. False when the connection
    /// closed or nothing came in time.
    async fn answered(&mut self, stream: u32, timeout: Duration) -> Result<bool, String> {
        let deadline = Instant::now() + timeout;
        loop {
            if self.answered.contains(&stream) || self.ended.contains(&stream) {
                return Ok(true);
            }
            match self.tls.next_record(deadline).await? {
                Some(p) => self.feed(&p),
                None => return Ok(false),
            }
        }
    }

    async fn cancel_each(
        &mut self,
        authority: &str,
        path: &str,
        first_stream: u32,
        count: u32,
        gap: Duration,
    ) -> Result<(), String> {
        for i in 0..count {
            let stream = first_stream + 2 * i;
            let block = encode_block(&[
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", authority.as_bytes()),
                (b":path", path.as_bytes()),
            ]);
            let mut out = BytesMut::new();
            frame::encode_header_block(&mut out, stream, &block, true, 16_384);
            self.tls.write(&out).await;
            if !self.answered(stream, Duration::from_secs(5)).await? {
                break;
            }
            out.clear();
            frame::encode_rst_stream(&mut out, stream, ErrorCode::CANCEL);
            self.tls.write(&out).await;
            if !gap.is_zero() {
                self.wait(&Until::Closed, gap).await?;
            }
        }
        Ok(())
    }

    async fn pinged(&mut self, every: Duration, timeout: Duration) -> Result<(), String> {
        let deadline = Instant::now() + timeout;
        self.hide_pongs = true;
        let mut n = 0u64;
        while Instant::now() < deadline && self.tls.closed.is_none() {
            n += 1;
            let mut out = BytesMut::new();
            frame::encode_ping(&mut out, false, n.to_be_bytes());
            self.tls.write(&out).await;
            let left = deadline.saturating_duration_since(Instant::now());
            self.wait(&Until::Closed, every.min(left)).await?;
        }
        self.hide_pongs = false;
        Ok(())
    }

    async fn flood(&mut self, kind: &FloodKind, count: u32, per_record: u32) {
        let per_record = per_record.max(1);
        let mut out = BytesMut::new();
        for i in 0..count {
            flood_frame(&mut out, kind, i);
            if (i + 1) % per_record == 0 || i + 1 == count {
                let data = out.split();
                self.tls.write(&data).await;
                self.tls.drain_socket();
                while let Some(record) = self.tls.take_record() {
                    if self.tls.process(&record).is_err() {
                        break;
                    }
                }
                while let Some(p) = self.tls.queue.pop_front() {
                    self.feed(&p);
                }
                if self.tls.closed.is_some() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        }
    }

    async fn run(&mut self, script: &[Act], authority: &str) -> Result<(), String> {
        for act in script {
            match act {
                Act::Send { label, hex } => {
                    let data = unpack_hex(hex)?;
                    self.settings_sent += settings_frames(&data);
                    self.push(Event::Sent {
                        label: label.clone(),
                    });
                    self.tls.write(&data).await;
                }
                Act::Flood {
                    label,
                    kind,
                    count,
                    per_record,
                } => {
                    if matches!(kind, FloodKind::Settings) {
                        self.settings_sent += count;
                    }
                    self.push(Event::Sent {
                        label: label.clone(),
                    });
                    self.flood(kind, *count, *per_record).await;
                }
                Act::Stall { ms } => tokio::time::sleep(Duration::from_millis(*ms)).await,
                Act::Conditional {
                    label,
                    stream,
                    path,
                    header,
                    from_stream,
                    from_field,
                } => {
                    let value = self
                        .responses
                        .get(from_stream)
                        .and_then(|f| f.iter().find(|f| &f.name == from_field))
                        .map_or_else(|| "\"missing\"".to_string(), |f| f.value.clone());
                    let block = encode_block(&[
                        (b":method", b"GET"),
                        (b":scheme", b"https"),
                        (b":authority", authority.as_bytes()),
                        (b":path", path.as_bytes()),
                        (header.as_bytes(), value.as_bytes()),
                    ]);
                    let mut out = BytesMut::new();
                    frame::encode_header_block(&mut out, *stream, &block, true, 16_384);
                    self.push(Event::Sent {
                        label: label.clone(),
                    });
                    self.tls.write(&out).await;
                }
                Act::CancelEach {
                    label,
                    path,
                    first_stream,
                    count,
                    gap_ms,
                } => {
                    self.push(Event::Sent {
                        label: label.clone(),
                    });
                    let gap = Duration::from_millis(*gap_ms);
                    self.cancel_each(authority, path, *first_stream, *count, gap)
                        .await?;
                }
                Act::Pinged {
                    label,
                    every_ms,
                    timeout_ms,
                } => {
                    self.push(Event::Sent {
                        label: label.clone(),
                    });
                    self.pinged(
                        Duration::from_millis(*every_ms),
                        Duration::from_millis(*timeout_ms),
                    )
                    .await?;
                }
                Act::Wait { until, timeout_ms } => {
                    self.wait(until, Duration::from_millis(*timeout_ms)).await?;
                }
                Act::CloseWrite => {
                    self.push(Event::Sent {
                        label: "close_write".into(),
                    });
                    self.tls.tls.send_close_notify();
                    let _ = self.tls.flush().await;
                    let _ = self.tls.sock.shutdown().await;
                }
            }
        }
        Ok(())
    }
}

/// SETTINGS frames without ACK in client bytes (to know how many ACKs to expect).
fn settings_frames(data: &[u8]) -> u32 {
    let mut rest = data.strip_prefix(PREFACE.as_slice()).unwrap_or(data);
    let mut n = 0;
    while let Some(h) = FrameHeader::parse(rest) {
        let total = 9 + h.length as usize;
        if h.kind == 4 && h.flags & 1 == 0 && h.stream_id == 0 && h.length % 6 == 0 {
            n += 1;
        }
        rest = rest.get(total..).unwrap_or_default();
    }
    n
}

fn flood_frame(out: &mut BytesMut, kind: &FloodKind, i: u32) {
    let raw = |out: &mut BytesMut, kind: u8, flags: u8, stream: u32, payload: &[u8]| {
        FrameHeader {
            length: payload.len() as u32,
            kind,
            flags,
            stream_id: stream,
            reserved: false,
        }
        .encode(out);
        out.extend_from_slice(payload);
    };
    let get = |path: &str| {
        encode_block(&[
            (b":method", b"GET"),
            (b":scheme", b"https"),
            (b":authority", b"www.northwind-trading.example"),
            (b":path", path.as_bytes()),
        ])
    };
    match kind {
        FloodKind::Ping => frame::encode_ping(out, false, u64::from(i).to_be_bytes()),
        FloodKind::Settings => frame::encode_settings(out, false, &[]),
        FloodKind::Priority { first_stream } => {
            raw(out, 2, 0, first_stream + 2 * i, &[0, 0, 0, 0, 15]);
        }
        FloodKind::WindowUpdate => frame::encode_window_update(out, 0, 1),
        FloodKind::EmptyData { stream } => raw(out, 0, 0, *stream, &[]),
        FloodKind::EmptyContinuation { stream } => raw(out, 9, 0, *stream, &[]),
        FloodKind::Unknown => raw(out, 0xfa, 0, 0, &[0; 8]),
        FloodKind::RapidReset { first_stream } => {
            let sid = first_stream + 2 * i;
            frame::encode_header_block(out, sid, &get("/robots.txt"), true, 16_384);
            frame::encode_rst_stream(out, sid, ErrorCode::CANCEL);
        }
        FloodKind::Requests { first_stream, path } => {
            frame::encode_header_block(out, first_stream + 2 * i, &get(path), true, 16_384);
        }
        FloodKind::OpenStreams { first_stream } => {
            frame::encode_header_block(out, first_stream + 2 * i, &get("/"), false, 16_384);
        }
    }
}

/// The receive buffer of a client whose script stalls.
const STALL_BUFFER: u32 = 64 * 1024;

/// Whether the script stops reading at some point ([`Act::Stall`]).
pub fn stalls(script: &[Act]) -> bool {
    script.iter().any(|a| matches!(a, Act::Stall { .. }))
}

async fn connect(addr: SocketAddr, small_buffer: bool) -> std::io::Result<TcpStream> {
    let socket = if addr.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    if small_buffer {
        socket.set_recv_buffer_size(STALL_BUFFER)?;
    }
    socket.connect(addr).await
}

/// Runs `script` on a new connection to `addr` and returns what happened.
pub async fn run_script(
    addr: SocketAddr,
    authority: &str,
    script: &[Act],
    compact: bool,
    slow: bool,
) -> Vec<Event> {
    let connect = tokio::time::timeout(Duration::from_secs(10), connect(addr, stalls(script)));
    let failed = |detail: String| vec![Event::HandshakeFailed { detail }];
    let sock = match connect.await {
        Ok(Ok(sock)) => sock,
        Ok(Err(e)) => return failed(format!("connect: {e}")),
        Err(_) => return failed("connect timed out".into()),
    };
    if let Err(e) = sock.set_nodelay(true) {
        return failed(e.to_string());
    }
    run_script_on(Box::new(sock), authority, script, compact, slow).await
}

/// Runs `script` over an established transport and returns what happened.
pub async fn run_script_on(
    sock: BoxedIo,
    authority: &str,
    script: &[Act],
    compact: bool,
    slow: bool,
) -> Vec<Event> {
    let started = Instant::now();
    let tls = match Tls::connect(sock, authority).await {
        Ok(t) => t,
        Err(detail) => return vec![Event::HandshakeFailed { detail }],
    };
    let mut s = Session {
        tls,
        started,
        events: Vec::new(),
        counts: BTreeMap::new(),
        compact,
        ordered: stalls(script),
        slow,
        plain: BytesMut::new(),
        records: VecDeque::new(),
        next_record: 0,
        total_plain: 0,
        decoder: Decoder::for_connection(1 << 17),
        block: BytesMut::new(),
        settings_sent: 0,
        acks: 0,
        server_settings: false,
        ended: BTreeSet::new(),
        answered: BTreeSet::new(),
        pongs: BTreeSet::new(),
        hide_pongs: false,
        responses: BTreeMap::new(),
    };
    // The handshake may have brought the first records with it.
    while let Some(p) = s.tls.queue.pop_front() {
        s.feed(&p);
    }
    let failed = s.run(script, authority).await.err();
    // A final read so that a close that is already on its way is seen.
    if failed.is_none() && s.tls.closed.is_none() {
        let _ = s
            .wait(&Until::Quiet { ms: 200 }, Duration::from_millis(400))
            .await;
    }
    let counts = std::mem::take(&mut s.counts);
    for ((frame, flags, code), count) in counts {
        s.push(Event::Count {
            frame,
            flags,
            code,
            count,
        });
    }
    if let Some(detail) = failed {
        s.push(Event::HandshakeFailed { detail });
    }
    match s.tls.closed {
        Some(how) => {
            let after_s = slow.then(|| s.started.elapsed().as_secs_f64().round() as u64);
            let close_notify = s.tls.close_notify;
            s.push(Event::Closed {
                how: how.into(),
                close_notify,
                after_s,
            });
        }
        None => s.push(Event::Open),
    }
    s.events
}
