//! A scripted SSH client for differential testing (lab use).
//!
//! The lab's raw-byte corpus stops at KEXINIT because everything after the key exchange is
//! encrypted. [`Probe`] goes further: it performs a real `curve25519-sha256` key exchange
//! (verifying the host-key signature), then sends scripted messages and records every
//! message the server sends, decrypted, with its padding length and arrival time. The same
//! [`Scenario`]s run against a reference server (over TCP) and against this engine (in
//! process), and the two [`Transcript`]s are compared after [`normalise`] has replaced the
//! values that legitimately differ between two servers or two runs: the KEXINIT cookie,
//! host-key blobs, ephemeral keys and signatures, and an assigned forwarding port.
//!
//! The probe is a test instrument. It sends exactly what the scenario says, never acts on
//! what the server sends beyond the key exchange, and bounds every read.

use std::sync::Arc;
use std::time::Duration;

use bytes::BytesMut;
use rsh_base::{AuthDecision, AuthPolicy, BoxFuture, BoxedIo, CapturedCredential, CapturedSecret};
use rsh_base::{ConnInfo, Env};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::Instant;
use zeroize::Zeroizing;

use crate::algorithms::{self, KexInit};
use crate::backend::SessionRequest;
use crate::backend::{
    BackendRefusal, ChannelWriter, ExitStatus, SessionBackend, SessionIo, SessionKind,
    SessionSignal,
};
use crate::cipher::{Direction, Protection, cipher_spec, mac_spec};
use crate::hostkey::HostKey;
use crate::kex::{self, HashAlg, SharedSecret};
use crate::persona::PaddingFill;
use crate::transport::{Decoder, Encoder};
use crate::userkey::{self, SignatureCheck};
use crate::wire::{Reader, Writer};

/// Schema tag of a serialised [`Transcript`].
pub const TRANSCRIPT_SCHEMA: &str = "rsh-proto-ssh/transcript@1";

/// Message numbers used by the scenarios.
pub mod msg {
    /// SSH_MSG_DISCONNECT.
    pub const DISCONNECT: u8 = 1;
    /// SSH_MSG_IGNORE.
    pub const IGNORE: u8 = 2;
    /// SSH_MSG_UNIMPLEMENTED.
    pub const UNIMPLEMENTED: u8 = 3;
    /// SSH_MSG_DEBUG.
    pub const DEBUG: u8 = 4;
    /// SSH_MSG_SERVICE_REQUEST.
    pub const SERVICE_REQUEST: u8 = 5;
    /// SSH_MSG_SERVICE_ACCEPT.
    pub const SERVICE_ACCEPT: u8 = 6;
    /// SSH_MSG_EXT_INFO.
    pub const EXT_INFO: u8 = 7;
    /// SSH_MSG_KEXINIT.
    pub const KEXINIT: u8 = 20;
    /// SSH_MSG_NEWKEYS.
    pub const NEWKEYS: u8 = 21;
    /// SSH_MSG_KEX_ECDH_INIT.
    pub const KEX_ECDH_INIT: u8 = 30;
    /// SSH_MSG_KEX_ECDH_REPLY.
    pub const KEX_ECDH_REPLY: u8 = 31;
    /// SSH_MSG_USERAUTH_REQUEST.
    pub const USERAUTH_REQUEST: u8 = 50;
    /// SSH_MSG_USERAUTH_FAILURE.
    pub const USERAUTH_FAILURE: u8 = 51;
    /// SSH_MSG_USERAUTH_SUCCESS.
    pub const USERAUTH_SUCCESS: u8 = 52;
    /// SSH_MSG_USERAUTH_BANNER.
    pub const USERAUTH_BANNER: u8 = 53;
    /// SSH_MSG_USERAUTH_PK_OK / INFO_REQUEST.
    pub const USERAUTH_60: u8 = 60;
    /// SSH_MSG_USERAUTH_INFO_RESPONSE.
    pub const USERAUTH_INFO_RESPONSE: u8 = 61;
    /// SSH_MSG_GLOBAL_REQUEST.
    pub const GLOBAL_REQUEST: u8 = 80;
    /// SSH_MSG_REQUEST_SUCCESS.
    pub const REQUEST_SUCCESS: u8 = 81;
    /// SSH_MSG_REQUEST_FAILURE.
    pub const REQUEST_FAILURE: u8 = 82;
    /// SSH_MSG_CHANNEL_OPEN.
    pub const CHANNEL_OPEN: u8 = 90;
    /// SSH_MSG_CHANNEL_OPEN_CONFIRMATION.
    pub const CHANNEL_OPEN_CONFIRMATION: u8 = 91;
    /// SSH_MSG_CHANNEL_OPEN_FAILURE.
    pub const CHANNEL_OPEN_FAILURE: u8 = 92;
    /// SSH_MSG_CHANNEL_WINDOW_ADJUST.
    pub const CHANNEL_WINDOW_ADJUST: u8 = 93;
    /// SSH_MSG_CHANNEL_DATA.
    pub const CHANNEL_DATA: u8 = 94;
    /// SSH_MSG_CHANNEL_EXTENDED_DATA.
    pub const CHANNEL_EXTENDED_DATA: u8 = 95;
    /// SSH_MSG_CHANNEL_EOF.
    pub const CHANNEL_EOF: u8 = 96;
    /// SSH_MSG_CHANNEL_CLOSE.
    pub const CHANNEL_CLOSE: u8 = 97;
    /// SSH_MSG_CHANNEL_REQUEST.
    pub const CHANNEL_REQUEST: u8 = 98;
    /// SSH_MSG_CHANNEL_SUCCESS.
    pub const CHANNEL_SUCCESS: u8 = 99;
    /// SSH_MSG_CHANNEL_FAILURE.
    pub const CHANNEL_FAILURE: u8 = 100;
    /// `SSH2_MSG_PING` (OpenSSH `ping@openssh.com`).
    pub const PING: u8 = 192;
    /// `SSH2_MSG_PONG` (OpenSSH `ping@openssh.com`).
    pub const PONG: u8 = 193;
}

/// Direction of a transcript entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Dir {
    /// Sent by the probe.
    #[serde(rename = "c")]
    Client,
    /// Sent by the server.
    #[serde(rename = "s")]
    Server,
}

/// How long the end of a connection is waited for after a write to it has failed.
const CLOSE_WAIT: Duration = Duration::from_secs(5);

/// What happened.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Item {
    /// A text line before the binary protocol (terminator included), hexadecimal.
    Line {
        /// The bytes, hexadecimal.
        hex: String,
        /// The bytes, lossy text (informative).
        text: String,
    },
    /// One binary packet.
    Packet {
        /// Message number.
        msg: u8,
        /// `padding_length` (server packets only; 0 for the probe's own).
        pad: u8,
        /// Normalised payload, hexadecimal.
        payload: String,
        /// Human-readable decoding (informative, not compared).
        summary: String,
    },
    /// The server closed the connection (FIN).
    Eof,
    /// Bytes that do not frame as a packet, or a packet that fails authentication.
    Garbage {
        /// What was wrong.
        detail: String,
    },
    /// The probe gave up waiting for something the scenario needed.
    Stalled {
        /// What it waited for.
        detail: String,
    },
    /// A verdict the probe computed about what the server sent (e.g. a signature checks
    /// out). Recorded on the server side so that it is compared.
    Check {
        /// Label and verdict.
        detail: String,
    },
}

/// One transcript entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    /// Microseconds since the connection was established.
    pub t_us: u64,
    /// Direction.
    pub dir: Dir,
    /// Content.
    #[serde(flatten)]
    pub item: Item,
}

impl Entry {
    /// The part of a server entry that two equivalent servers must reproduce exactly:
    /// everything except the timing and the informative text.
    pub fn comparable(&self) -> Option<String> {
        if self.dir != Dir::Server {
            return None;
        }
        Some(match &self.item {
            Item::Line { hex, .. } => format!("line {hex}"),
            Item::Packet {
                msg, pad, payload, ..
            } => {
                // ECDSA signatures vary in length, and so does the padding around them.
                if payload.contains(VARIABLE_LENGTH_MARKER_HEX) {
                    format!("packet {msg} pad=* {payload}")
                } else {
                    format!("packet {msg} pad={pad} {payload}")
                }
            }
            Item::Eof => "eof".to_owned(),
            Item::Garbage { .. } => "garbage".to_owned(),
            Item::Stalled { detail } => format!("stalled {detail}"),
            Item::Check { detail } => format!("check {detail}"),
        })
    }
}

/// Hex of `<signature ecdsa`, the marker of a variable-length signature.
const VARIABLE_LENGTH_MARKER_HEX: &str = "3c7369676e61747572652065636473";

/// The record of one scenario run.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Transcript {
    /// Scenario name.
    pub scenario: String,
    /// Entries in order.
    pub entries: Vec<Entry>,
}

impl Transcript {
    /// The comparable server entries ([`Entry::comparable`]).
    pub fn server_view(&self) -> Vec<String> {
        self.entries.iter().filter_map(Entry::comparable).collect()
    }

    /// Microseconds between the last probe packet of type `sent` before a server packet of
    /// type `answer`, and that packet; one value per answer.
    pub fn latencies(&self, sent: u8, answer: &[u8]) -> Vec<u64> {
        let mut out = Vec::new();
        let mut last: Option<u64> = None;
        for e in &self.entries {
            match (&e.dir, &e.item) {
                (Dir::Client, Item::Packet { msg, .. }) if *msg == sent => last = Some(e.t_us),
                (Dir::Server, Item::Packet { msg, .. }) if answer.contains(msg) => {
                    if let Some(t) = last.take() {
                        out.push(e.t_us.saturating_sub(t));
                    }
                }
                (Dir::Server, Item::Eof) if answer.is_empty() => {
                    if let Some(t) = last.take() {
                        out.push(e.t_us.saturating_sub(t));
                    }
                }
                _ => {}
            }
        }
        out
    }
}

/// The probe's KEXINIT and identification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeConfig {
    /// Identification line without terminator.
    pub client_id: String,
    /// `kex_algorithms` (must lead to `curve25519-sha256` or its libssh alias).
    pub kex_algorithms: Vec<String>,
    /// `server_host_key_algorithms`.
    pub host_key_algorithms: Vec<String>,
    /// Ciphers, both directions.
    pub ciphers: Vec<String>,
    /// MACs, both directions.
    pub macs: Vec<String>,
    /// Compression, both directions (only `none` is supported by the probe).
    pub compression: Vec<String>,
}

impl Default for ProbeConfig {
    fn default() -> Self {
        let v = |s: &[&str]| s.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
        Self {
            client_id: "SSH-2.0-OpenSSH_10.0".to_owned(),
            kex_algorithms: v(&[
                "curve25519-sha256",
                "ext-info-c",
                "kex-strict-c-v00@openssh.com",
            ]),
            host_key_algorithms: v(&["ssh-ed25519"]),
            ciphers: v(&["chacha20-poly1305@openssh.com"]),
            macs: v(&["hmac-sha2-256-etm@openssh.com"]),
            compression: v(&["none"]),
        }
    }
}

/// Why a probe step could not continue.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProbeError {
    /// The server closed the connection.
    Closed,
    /// Nothing usable arrived in time.
    Timeout(String),
    /// The server sent something the key exchange cannot use.
    Protocol(String),
    /// I/O failure.
    Io(String),
}

impl std::fmt::Display for ProbeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProbeError::Closed => write!(f, "connection closed"),
            ProbeError::Timeout(w) => write!(f, "timeout waiting for {w}"),
            ProbeError::Protocol(w) => write!(f, "protocol: {w}"),
            ProbeError::Io(w) => write!(f, "i/o: {w}"),
        }
    }
}

/// Result of a probe step.
pub type ProbeResult<T> = Result<T, ProbeError>;

/// Longest server line or packet the probe accepts.
const MAX_INPUT: usize = 1 << 20;

/// A scripted client on one connection.
pub struct Probe {
    io: BoxedIo,
    inbuf: BytesMut,
    dec: Decoder,
    enc: Encoder,
    env: Arc<dyn Env>,
    start: Instant,
    config: ProbeConfig,
    transcript: Transcript,
    v_c: Vec<u8>,
    v_s: Vec<u8>,
    session_id: Option<Vec<u8>>,
    strict: bool,
    kex_done: bool,
    closed: bool,
    /// A server KEXINIT received outside a key exchange we started.
    pending_server_kexinit: Option<Vec<u8>>,
    last_global_request: Option<String>,
    /// Host-key algorithm negotiated in the last key exchange.
    pub negotiated_host_key: Option<String>,
    /// Messages sent once, right after the server's KEXINIT of the next key exchange and
    /// before the probe's key-exchange message (strict-KEX probing).
    pub during_kex: Vec<Vec<u8>>,
}

impl std::fmt::Debug for Probe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Probe")
            .field("scenario", &self.transcript.scenario)
            .field("entries", &self.transcript.entries.len())
            .finish_non_exhaustive()
    }
}

fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len().saturating_mul(2));
    for x in b {
        s.push_str(&format!("{x:02x}"));
    }
    s
}

impl Probe {
    /// A probe on an established connection.
    pub fn new(io: BoxedIo, scenario: &str, config: ProbeConfig, env: Arc<dyn Env>) -> Self {
        Self {
            io,
            inbuf: BytesMut::with_capacity(16_384),
            dec: Decoder::new(u32::try_from(MAX_INPUT).unwrap_or(u32::MAX)),
            enc: Encoder::new(PaddingFill::Random, 0),
            env,
            start: Instant::now(),
            config,
            transcript: Transcript {
                scenario: scenario.to_owned(),
                entries: Vec::new(),
            },
            v_c: Vec::new(),
            v_s: Vec::new(),
            session_id: None,
            strict: false,
            kex_done: false,
            closed: false,
            pending_server_kexinit: None,
            last_global_request: None,
            negotiated_host_key: None,
            during_kex: Vec::new(),
        }
    }

    /// The transcript so far.
    pub fn transcript(&self) -> &Transcript {
        &self.transcript
    }

    /// Ends the probe and returns its transcript.
    pub fn into_transcript(self) -> Transcript {
        self.transcript
    }

    /// The session identifier, once the first key exchange is complete.
    pub fn session_id(&self) -> Option<&[u8]> {
        self.session_id.as_deref()
    }

    /// Whether the server has closed the connection.
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    fn now_us(&self) -> u64 {
        u64::try_from(self.start.elapsed().as_micros()).unwrap_or(u64::MAX)
    }

    fn record(&mut self, dir: Dir, item: Item) {
        let t_us = self.now_us();
        if self.transcript.entries.len() < 100_000 {
            self.transcript.entries.push(Entry { t_us, dir, item });
        }
    }

    fn record_packet(&mut self, dir: Dir, payload: &[u8], pad: u8) {
        let msg = payload.first().copied().unwrap_or(0);
        if dir == Dir::Client && msg == msg::GLOBAL_REQUEST {
            let mut r = Reader::new(payload.get(1..).unwrap_or(&[]));
            self.last_global_request = r.string_lossy().ok();
        }
        let mut normalised = normalise(payload, self.last_global_request.as_deref());
        let summary = describe(payload);
        if dir == Dir::Client && normalised.len() > 1024 {
            // Bulk client data: keep the transcript small (only server entries are compared).
            normalised.truncate(64);
        }
        self.record(
            dir,
            Item::Packet {
                msg,
                pad,
                payload: hex(&normalised),
                summary,
            },
        );
    }

    /// Records a stall and returns the matching error.
    fn stalled(&mut self, what: &str) -> ProbeError {
        self.record(
            Dir::Server,
            Item::Stalled {
                detail: what.to_owned(),
            },
        );
        ProbeError::Timeout(what.to_owned())
    }

    async fn fill(&mut self, deadline: Instant) -> ProbeResult<bool> {
        if self.closed {
            return Err(ProbeError::Closed);
        }
        if self.inbuf.len() > MAX_INPUT.saturating_mul(2) {
            return Err(ProbeError::Protocol("input overflow".into()));
        }
        self.inbuf.reserve(16_384);
        match tokio::time::timeout_at(deadline, self.io.read_buf(&mut self.inbuf)).await {
            Err(_) => Ok(false),
            Ok(Ok(0)) => {
                self.closed = true;
                if !self.inbuf.is_empty() {
                    let rest = self.inbuf.split().to_vec();
                    self.record(
                        Dir::Server,
                        Item::Garbage {
                            detail: format!("{} unframed bytes: {}", rest.len(), hex(&rest)),
                        },
                    );
                }
                self.record(Dir::Server, Item::Eof);
                Err(ProbeError::Closed)
            }
            Ok(Ok(_)) => Ok(true),
            Ok(Err(e)) => {
                self.closed = true;
                self.record(Dir::Server, Item::Eof);
                Err(ProbeError::Io(e.to_string()))
            }
        }
    }

    /// Records a verdict about what the server sent.
    pub fn check(&mut self, label: &str, ok: bool) {
        self.record(
            Dir::Server,
            Item::Check {
                detail: format!("{label}: {}", if ok { "ok" } else { "FAILED" }),
            },
        );
    }

    /// Writes raw bytes. When the server has closed meanwhile, what it sent before that and
    /// the close are recorded all the same: whether a write or a read notices first is chance.
    pub async fn send_raw(&mut self, bytes: &[u8]) -> ProbeResult<()> {
        let written = match self.io.write_all(bytes).await {
            Ok(()) => self.io.flush().await,
            Err(e) => Err(e),
        };
        let Err(e) = written else { return Ok(()) };
        if !self.v_s.is_empty() {
            let deadline = Instant::now() + CLOSE_WAIT;
            while let Ok(Some(_)) = self.next_packet(deadline).await {}
        }
        Err(ProbeError::Io(e.to_string()))
    }

    /// Sends one message as a packet (encrypted once keys are in place).
    pub async fn send(&mut self, payload: &[u8]) -> ProbeResult<()> {
        let mut out = Vec::new();
        self.enc
            .encode(payload, self.env.as_ref(), &mut out)
            .ok_or_else(|| ProbeError::Protocol("encode".into()))?;
        self.record_packet(Dir::Client, payload, 0);
        self.send_raw(&out).await
    }

    /// Sends several messages in one write, so that the server finds them together.
    pub async fn send_together(&mut self, payloads: &[Vec<u8>]) -> ProbeResult<()> {
        let mut out = Vec::new();
        for payload in payloads {
            self.enc
                .encode(payload, self.env.as_ref(), &mut out)
                .ok_or_else(|| ProbeError::Protocol("encode".into()))?;
            self.record_packet(Dir::Client, payload, 0);
        }
        self.send_raw(&out).await
    }

    /// Half-closes the connection.
    pub async fn shutdown(&mut self) {
        let _ = self.io.shutdown().await;
    }

    /// Receives the next packet before `deadline`; `Ok(None)` on timeout.
    async fn next_packet(&mut self, deadline: Instant) -> ProbeResult<Option<Vec<u8>>> {
        loop {
            match self.dec.decode(&mut self.inbuf) {
                Ok(Some(p)) => {
                    self.record_packet(Dir::Server, &p.payload, p.padding);
                    if p.payload.first() == Some(&msg::KEXINIT) && self.kex_done {
                        // A server-initiated re-key: remembered for `rekey`.
                        self.pending_server_kexinit = Some(p.payload.clone());
                    }
                    return Ok(Some(p.payload));
                }
                Ok(None) => {
                    if !self.fill(deadline).await? {
                        return Ok(None);
                    }
                }
                Err(e) => {
                    let rest = self.inbuf.split().to_vec();
                    self.record(
                        Dir::Server,
                        Item::Garbage {
                            detail: format!("{e:?}; {} bytes: {}", rest.len(), hex(&rest)),
                        },
                    );
                    return Err(ProbeError::Protocol(format!("{e:?}")));
                }
            }
        }
    }

    /// Receives packets until none arrives for `idle` (or `max` has passed, or the server
    /// closes). Returns them.
    pub async fn recv_idle(&mut self, idle: Duration, max: Duration) -> Vec<Vec<u8>> {
        let end = Instant::now() + max;
        let mut got = Vec::new();
        loop {
            let deadline = (Instant::now() + idle).min(end);
            match self.next_packet(deadline).await {
                Ok(Some(p)) => got.push(p),
                Ok(None) | Err(_) => return got,
            }
            if Instant::now() >= end {
                return got;
            }
        }
    }

    /// Receives until a packet whose type is in `types` arrives (returned), recording
    /// everything; `None` on timeout or close.
    pub async fn recv_until(&mut self, types: &[u8], timeout: Duration) -> Option<Vec<u8>> {
        let deadline = Instant::now() + timeout;
        loop {
            match self.next_packet(deadline).await {
                Ok(Some(p)) if p.first().is_some_and(|t| types.contains(t)) => return Some(p),
                Ok(Some(_)) => {}
                Ok(None) => {
                    let _ = self.stalled(&format!("message {types:?}"));
                    return None;
                }
                Err(_) => return None,
            }
        }
    }

    /// Waits for the server to close, recording what it sends meanwhile.
    pub async fn expect_close(&mut self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            match self.next_packet(deadline).await {
                Ok(Some(_)) => {}
                Ok(None) => {
                    let _ = self.stalled("close");
                    return false;
                }
                Err(_) => return self.closed,
            }
        }
    }

    /// Reads server lines up to and including the identification line.
    async fn read_identification(&mut self, timeout: Duration) -> ProbeResult<()> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(pos) = self.inbuf.iter().position(|b| *b == b'\n') {
                let line = self.inbuf.split_to(pos.saturating_add(1)).to_vec();
                self.record(
                    Dir::Server,
                    Item::Line {
                        hex: hex(&line),
                        text: String::from_utf8_lossy(&line).into_owned(),
                    },
                );
                if line.starts_with(b"SSH-") {
                    let mut id = line;
                    while matches!(id.last(), Some(b'\n' | b'\r')) {
                        id.pop();
                    }
                    self.v_s = id;
                    return Ok(());
                }
                continue;
            }
            if self.inbuf.len() > 8192 {
                return Err(ProbeError::Protocol("identification too long".into()));
            }
            if !self.fill(deadline).await? {
                return Err(self.stalled("server identification"));
            }
        }
    }

    /// Sends the identification line and reads the server's.
    pub async fn identify(&mut self) -> ProbeResult<()> {
        let mut line = self.config.client_id.clone().into_bytes();
        self.v_c = line.clone();
        line.extend_from_slice(b"\r\n");
        self.record(
            Dir::Client,
            Item::Line {
                hex: hex(&line),
                text: String::from_utf8_lossy(&line).into_owned(),
            },
        );
        self.send_raw(&line).await?;
        self.read_identification(Duration::from_secs(10)).await
    }

    fn client_kexinit(&self, initial: bool) -> Vec<u8> {
        let mut cookie = [0u8; 16];
        self.env.fill_random(&mut cookie);
        let kex: Vec<String> = self
            .config
            .kex_algorithms
            .iter()
            .filter(|k| initial || !algorithms::is_kex_marker(k))
            .cloned()
            .collect();
        let c = &self.config;
        KexInit {
            cookie,
            kex_algorithms: kex,
            server_host_key_algorithms: c.host_key_algorithms.clone(),
            encryption_client_to_server: c.ciphers.clone(),
            encryption_server_to_client: c.ciphers.clone(),
            mac_client_to_server: c.macs.clone(),
            mac_server_to_client: c.macs.clone(),
            compression_client_to_server: c.compression.clone(),
            compression_server_to_client: c.compression.clone(),
            languages_client_to_server: Vec::new(),
            languages_server_to_client: Vec::new(),
            first_kex_packet_follows: false,
            reserved: 0,
        }
        .encode()
    }

    /// Identification and the initial key exchange. `before_kexinit` messages are sent as
    /// plain packets ahead of the probe's KEXINIT.
    pub async fn handshake_with(&mut self, before_kexinit: &[Vec<u8>]) -> ProbeResult<()> {
        self.identify().await?;
        for m in before_kexinit {
            self.send(m).await?;
        }
        self.key_exchange(true).await
    }

    /// Identification and the initial key exchange.
    pub async fn handshake(&mut self) -> ProbeResult<()> {
        self.handshake_with(&[]).await
    }

    /// A client-initiated re-key.
    pub async fn rekey(&mut self) -> ProbeResult<()> {
        self.key_exchange(false).await
    }

    async fn key_exchange(&mut self, initial: bool) -> ProbeResult<()> {
        let timeout = Duration::from_secs(10);
        let i_c = self.client_kexinit(initial);
        self.send(&i_c).await?;
        let i_s = match self.pending_server_kexinit.take() {
            Some(k) => k,
            None => self
                .recv_until(&[msg::KEXINIT], timeout)
                .await
                .ok_or_else(|| ProbeError::Timeout("server KEXINIT".into()))?,
        };
        self.pending_server_kexinit = None;
        let (client, _) =
            KexInit::parse(&i_c, 4096).map_err(|_| ProbeError::Protocol("own KEXINIT".into()))?;
        let (server, _) = KexInit::parse(&i_s, 4096)
            .map_err(|_| ProbeError::Protocol("server KEXINIT unparsable".into()))?;
        let n = algorithms::negotiate(&client, &server)
            .map_err(|e| ProbeError::Protocol(format!("no common {}", e.0)))?;
        if n.kex != "curve25519-sha256" && n.kex != "curve25519-sha256@libssh.org" {
            return Err(ProbeError::Protocol(format!("probe cannot run {}", n.kex)));
        }
        if initial {
            self.strict = client
                .kex_algorithms
                .iter()
                .any(|k| k == algorithms::STRICT_C)
                && server
                    .kex_algorithms
                    .iter()
                    .any(|k| k == algorithms::STRICT_S);
        }
        for m in std::mem::take(&mut self.during_kex) {
            self.send(&m).await?;
        }
        let mut secret = Zeroizing::new([0u8; 32]);
        self.env.fill_random(secret.as_mut());
        let q_c = x25519_dalek::x25519(*secret, x25519_dalek::X25519_BASEPOINT_BYTES);
        let mut w = Writer::message(msg::KEX_ECDH_INIT);
        w.string(&q_c);
        self.send(&w.into_vec()).await?;
        let reply = self
            .recv_until(&[msg::KEX_ECDH_REPLY], timeout)
            .await
            .ok_or_else(|| ProbeError::Timeout("KEX_ECDH_REPLY".into()))?;
        let mut r = Reader::new(reply.get(1..).unwrap_or(&[]));
        let (Ok(k_s), Ok(q_s), Ok(sig)) = (r.string(), r.string(), r.string()) else {
            return Err(ProbeError::Protocol("malformed KEX_ECDH_REPLY".into()));
        };
        let q_s: [u8; 32] = q_s
            .try_into()
            .map_err(|_| ProbeError::Protocol("Q_S length".into()))?;
        let shared = Zeroizing::new(x25519_dalek::x25519(*secret, q_s));
        let shared = SharedSecret::Mpint(Zeroizing::new(shared.to_vec()));
        let mut h_in = kex::hash_prefix(&self.v_c, &self.v_s, &i_c, &i_s, k_s);
        h_in.string(&q_c).string(&q_s);
        shared.encode_into(&mut h_in);
        let h = HashAlg::Sha256.digest(h_in.as_slice());
        if userkey::verify_signature(k_s, &n.host_key, sig, &h) != SignatureCheck::Valid {
            return Err(ProbeError::Protocol(
                "host-key signature does not verify".into(),
            ));
        }
        self.negotiated_host_key = Some(n.host_key.clone());
        let session_id = self.session_id.get_or_insert_with(|| h.clone()).clone();
        self.send(&[msg::NEWKEYS]).await?;
        let derive = |letter: u8, len: usize| {
            kex::derive_key(HashAlg::Sha256, &shared, &h, letter, &session_id, len)
        };
        let key_len = |c: &str| cipher_spec(c).map_or(0, |s| s.key_len);
        let iv_len = |c: &str| cipher_spec(c).map_or(0, |s| s.iv_len);
        let mac_len = |m: &str| mac_spec(m).map_or(0, |s| s.key_len);
        let seal = Protection::new(
            &n.cipher_client_to_server,
            &n.mac_client_to_server,
            Direction::Seal,
            &derive(b'C', key_len(&n.cipher_client_to_server)),
            &derive(b'A', iv_len(&n.cipher_client_to_server)),
            &derive(b'E', mac_len(&n.mac_client_to_server)),
        )
        .ok_or_else(|| ProbeError::Protocol("client-to-server keys".into()))?;
        let open = Protection::new(
            &n.cipher_server_to_client,
            &n.mac_server_to_client,
            Direction::Open,
            &derive(b'D', key_len(&n.cipher_server_to_client)),
            &derive(b'B', iv_len(&n.cipher_server_to_client)),
            &derive(b'F', mac_len(&n.mac_server_to_client)),
        )
        .ok_or_else(|| ProbeError::Protocol("server-to-client keys".into()))?;
        self.enc.set_protection(seal);
        if self.strict {
            self.enc.seq = 0;
        }
        self.recv_until(&[msg::NEWKEYS], timeout)
            .await
            .ok_or_else(|| ProbeError::Timeout("NEWKEYS".into()))?;
        self.dec.set_protection(open);
        if self.strict {
            self.dec.seq = 0;
        }
        self.kex_done = true;
        Ok(())
    }

    /// `ssh-userauth` service request; returns whether it was accepted.
    pub async fn userauth_service(&mut self) -> bool {
        let mut w = Writer::message(msg::SERVICE_REQUEST);
        w.str("ssh-userauth");
        if self.send(&w.into_vec()).await.is_err() {
            return false;
        }
        self.recv_until(&[msg::SERVICE_ACCEPT], Duration::from_secs(10))
            .await
            .is_some()
    }

    /// One USERAUTH_REQUEST; returns the answer (FAILURE, SUCCESS, PK_OK/INFO_REQUEST) or
    /// `None` when the server closed or stalled.
    pub async fn userauth(&mut self, request: &[u8]) -> Option<Vec<u8>> {
        self.send(request).await.ok()?;
        self.recv_until(
            &[
                msg::USERAUTH_FAILURE,
                msg::USERAUTH_SUCCESS,
                msg::USERAUTH_60,
            ],
            Duration::from_secs(20),
        )
        .await
    }

    /// Signs a publickey USERAUTH_REQUEST for `user` with `key` (RFC 4252 §7).
    pub fn signed_publickey_request(&self, user: &str, key: &HostKey, alg: &str) -> Vec<u8> {
        let sid = self.session_id.clone().unwrap_or_default();
        let mut data = Writer::new();
        data.string(&sid)
            .u8(msg::USERAUTH_REQUEST)
            .str(user)
            .str("ssh-connection")
            .str("publickey")
            .bool(true)
            .str(alg)
            .string(key.public_blob());
        let sig = key
            .sign(alg, data.as_slice(), self.env.as_ref())
            .unwrap_or_default();
        let mut w = Writer::message(msg::USERAUTH_REQUEST);
        w.str(user)
            .str("ssh-connection")
            .str("publickey")
            .bool(true)
            .str(alg)
            .string(key.public_blob())
            .string(&sig);
        w.into_vec()
    }
}

// ---------------------------------------------------------------------------------------
// Message builders
// ---------------------------------------------------------------------------------------

/// Builders for the messages the scenarios send.
pub mod build {
    use super::msg;
    use crate::wire::Writer;

    /// SERVICE_REQUEST.
    pub fn service_request(name: &str) -> Vec<u8> {
        let mut w = Writer::message(msg::SERVICE_REQUEST);
        w.str(name);
        w.into_vec()
    }

    /// USERAUTH_REQUEST `none`.
    pub fn auth_none(user: &str, service: &str) -> Vec<u8> {
        let mut w = Writer::message(msg::USERAUTH_REQUEST);
        w.str(user).str(service).str("none");
        w.into_vec()
    }

    /// USERAUTH_REQUEST `password`.
    pub fn auth_password(user: &str, service: &str, password: &str) -> Vec<u8> {
        let mut w = Writer::message(msg::USERAUTH_REQUEST);
        w.str(user)
            .str(service)
            .str("password")
            .bool(false)
            .str(password);
        w.into_vec()
    }

    /// USERAUTH_REQUEST `password` with a new password (change request).
    pub fn auth_password_change(user: &str, old: &str, new: &str) -> Vec<u8> {
        let mut w = Writer::message(msg::USERAUTH_REQUEST);
        w.str(user)
            .str("ssh-connection")
            .str("password")
            .bool(true)
            .str(old)
            .str(new);
        w.into_vec()
    }

    /// USERAUTH_REQUEST `publickey` without a signature (a query).
    pub fn auth_publickey_query(user: &str, alg: &str, blob: &[u8]) -> Vec<u8> {
        let mut w = Writer::message(msg::USERAUTH_REQUEST);
        w.str(user)
            .str("ssh-connection")
            .str("publickey")
            .bool(false)
            .str(alg)
            .string(blob);
        w.into_vec()
    }

    /// USERAUTH_REQUEST `keyboard-interactive`.
    pub fn auth_kbdint(user: &str) -> Vec<u8> {
        let mut w = Writer::message(msg::USERAUTH_REQUEST);
        w.str(user)
            .str("ssh-connection")
            .str("keyboard-interactive")
            .str("")
            .str("");
        w.into_vec()
    }

    /// USERAUTH_REQUEST with an arbitrary method and no method fields.
    pub fn auth_method(user: &str, method: &str) -> Vec<u8> {
        let mut w = Writer::message(msg::USERAUTH_REQUEST);
        w.str(user).str("ssh-connection").str(method);
        w.into_vec()
    }

    /// CHANNEL_OPEN `session`.
    pub fn open_session(id: u32, window: u32, max_packet: u32) -> Vec<u8> {
        let mut w = Writer::message(msg::CHANNEL_OPEN);
        w.str("session").u32(id).u32(window).u32(max_packet);
        w.into_vec()
    }

    /// CHANNEL_OPEN of an arbitrary type with no extra fields.
    pub fn open_channel(kind: &str, id: u32) -> Vec<u8> {
        let mut w = Writer::message(msg::CHANNEL_OPEN);
        w.str(kind).u32(id).u32(2_097_152).u32(32_768);
        w.into_vec()
    }

    /// CHANNEL_OPEN `direct-tcpip`.
    pub fn open_direct_tcpip(id: u32, host: &str, port: u32) -> Vec<u8> {
        let mut w = Writer::message(msg::CHANNEL_OPEN);
        w.str("direct-tcpip")
            .u32(id)
            .u32(2_097_152)
            .u32(32_768)
            .str(host)
            .u32(port)
            .str("127.0.0.1")
            .u32(40_000);
        w.into_vec()
    }

    /// CHANNEL_REQUEST with raw request-specific bytes.
    pub fn channel_request(peer: u32, name: &str, want_reply: bool, rest: &[u8]) -> Vec<u8> {
        let mut w = Writer::message(msg::CHANNEL_REQUEST);
        w.u32(peer).str(name).bool(want_reply).raw(rest);
        w.into_vec()
    }

    /// `exec` request.
    pub fn exec(peer: u32, command: &str) -> Vec<u8> {
        let mut rest = Writer::new();
        rest.str(command);
        channel_request(peer, "exec", true, rest.as_slice())
    }

    /// `pty-req` request.
    pub fn pty_req(peer: u32) -> Vec<u8> {
        let mut rest = Writer::new();
        rest.str("xterm-256color")
            .u32(80)
            .u32(24)
            .u32(0)
            .u32(0)
            .string(&[0]);
        channel_request(peer, "pty-req", true, rest.as_slice())
    }

    /// `env` request.
    pub fn env(peer: u32, name: &str, value: &str, want_reply: bool) -> Vec<u8> {
        let mut rest = Writer::new();
        rest.str(name).str(value);
        channel_request(peer, "env", want_reply, rest.as_slice())
    }

    /// `subsystem` request.
    pub fn subsystem(peer: u32, name: &str) -> Vec<u8> {
        let mut rest = Writer::new();
        rest.str(name);
        channel_request(peer, "subsystem", true, rest.as_slice())
    }

    /// `x11-req` request.
    pub fn x11_req(peer: u32) -> Vec<u8> {
        let mut rest = Writer::new();
        rest.bool(false)
            .str("MIT-MAGIC-COOKIE-1")
            .str("00112233445566778899aabbccddeeff")
            .u32(0);
        channel_request(peer, "x11-req", true, rest.as_slice())
    }

    /// CHANNEL_DATA.
    pub fn data(peer: u32, bytes: &[u8]) -> Vec<u8> {
        let mut w = Writer::message(msg::CHANNEL_DATA);
        w.u32(peer).string(bytes);
        w.into_vec()
    }

    /// CHANNEL_EOF.
    pub fn eof(peer: u32) -> Vec<u8> {
        let mut w = Writer::message(msg::CHANNEL_EOF);
        w.u32(peer);
        w.into_vec()
    }

    /// CHANNEL_CLOSE.
    pub fn close(peer: u32) -> Vec<u8> {
        let mut w = Writer::message(msg::CHANNEL_CLOSE);
        w.u32(peer);
        w.into_vec()
    }

    /// GLOBAL_REQUEST with raw request-specific bytes.
    pub fn global_request(name: &str, want_reply: bool, rest: &[u8]) -> Vec<u8> {
        let mut w = Writer::message(msg::GLOBAL_REQUEST);
        w.str(name).bool(want_reply).raw(rest);
        w.into_vec()
    }

    /// `tcpip-forward` / `cancel-tcpip-forward`.
    pub fn tcpip_forward(name: &str, address: &str, port: u32) -> Vec<u8> {
        let mut rest = Writer::new();
        rest.str(address).u32(port);
        global_request(name, true, rest.as_slice())
    }

    /// DISCONNECT.
    pub fn disconnect(code: u32, text: &str) -> Vec<u8> {
        let mut w = Writer::message(msg::DISCONNECT);
        w.u32(code).str(text).str("");
        w.into_vec()
    }

    /// A message of type `t` with a string payload (IGNORE, DEBUG-like, PING…).
    pub fn with_string(t: u8, data: &[u8]) -> Vec<u8> {
        let mut w = Writer::message(t);
        w.string(data);
        w.into_vec()
    }

    /// DEBUG.
    pub fn debug(text: &str) -> Vec<u8> {
        let mut w = Writer::message(msg::DEBUG);
        w.bool(false).str(text).str("");
        w.into_vec()
    }

    /// EXT_INFO.
    pub fn ext_info(exts: &[(&str, &str)]) -> Vec<u8> {
        let mut w = Writer::message(msg::EXT_INFO);
        w.u32(u32::try_from(exts.len()).unwrap_or(0));
        for (n, v) in exts {
            w.str(n).str(v);
        }
        w.into_vec()
    }
}

// ---------------------------------------------------------------------------------------
// Normalisation and description
// ---------------------------------------------------------------------------------------

/// Marker for a host-key blob: key type and, for RSA, the modulus size.
fn key_marker(blob: &[u8]) -> Vec<u8> {
    let kind = userkey::blob_key_type(blob).unwrap_or_else(|| "?".into());
    let bits = if kind == "ssh-rsa" {
        let mut r = Reader::new(blob);
        let _ = r.string();
        let _ = r.mpint();
        r.mpint()
            .ok()
            .and_then(crate::wire::mpint_magnitude)
            .map(|n| {
                let lead = n
                    .first()
                    .map_or(0, |b| 8u32.saturating_sub(b.leading_zeros()));
                format!(
                    " {}",
                    u32::try_from(n.len().saturating_sub(1))
                        .unwrap_or(0)
                        .saturating_mul(8)
                        .saturating_add(lead)
                )
            })
            .unwrap_or_default()
    } else {
        String::new()
    };
    format!("<hostkey {kind}{bits}>").into_bytes()
}

fn sig_marker(sig: &[u8]) -> Vec<u8> {
    let mut r = Reader::new(sig);
    let alg = r.string_lossy().unwrap_or_else(|_| "?".into());
    format!("<signature {alg}>").into_bytes()
}

/// Replaces the values that legitimately differ between two runs or two servers of the
/// same build: the KEXINIT cookie, host-key blobs (kept: type and RSA size), ephemeral
/// public values (kept: length), signatures (kept: algorithm), and the port assigned to a
/// `tcpip-forward` for port 0. `last_global_request` is the name of the last GLOBAL_REQUEST
/// the probe sent (REQUEST_SUCCESS is interpreted against it).
pub fn normalise(payload: &[u8], last_global_request: Option<&str>) -> Vec<u8> {
    let Some(&t) = payload.first() else {
        return Vec::new();
    };
    match t {
        msg::KEXINIT if payload.len() >= 17 => {
            let mut out = payload.to_vec();
            if let Some(c) = out.get_mut(1..17) {
                c.fill(0);
            }
            out
        }
        msg::KEX_ECDH_REPLY => {
            let mut r = Reader::new(payload.get(1..).unwrap_or(&[]));
            match (r.string(), r.string(), r.string()) {
                (Ok(k), Ok(q), Ok(s)) => {
                    let mut w = Writer::message(t);
                    w.string(&key_marker(k))
                        .string(format!("<ephemeral {}>", q.len()).as_bytes())
                        .string(&sig_marker(s))
                        .raw(r.rest());
                    w.into_vec()
                }
                _ => payload.to_vec(),
            }
        }
        msg::KEX_ECDH_INIT => {
            let mut r = Reader::new(payload.get(1..).unwrap_or(&[]));
            match r.string() {
                Ok(q) => {
                    let mut w = Writer::message(t);
                    w.string(format!("<ephemeral {}>", q.len()).as_bytes());
                    w.into_vec()
                }
                Err(_) => payload.to_vec(),
            }
        }
        msg::GLOBAL_REQUEST => {
            let mut r = Reader::new(payload.get(1..).unwrap_or(&[]));
            match (r.string_lossy(), r.bool()) {
                (Ok(name), Ok(want)) if name.starts_with("hostkeys-") => {
                    let mut w = Writer::message(t);
                    w.str(&name).bool(want);
                    while let Ok(k) = r.string() {
                        w.string(&key_marker(k));
                    }
                    w.raw(r.rest());
                    w.into_vec()
                }
                _ => payload.to_vec(),
            }
        }
        msg::REQUEST_SUCCESS => match last_global_request {
            Some("tcpip-forward") if payload.len() == 5 => {
                let mut w = Writer::message(t);
                w.u32(0);
                w.into_vec()
            }
            Some(name) if name.starts_with("hostkeys-prove") => {
                let mut r = Reader::new(payload.get(1..).unwrap_or(&[]));
                let mut w = Writer::message(t);
                while let Ok(s) = r.string() {
                    w.string(&sig_marker(s));
                }
                w.raw(r.rest());
                w.into_vec()
            }
            _ => payload.to_vec(),
        },
        msg::USERAUTH_REQUEST => {
            // The probe's signed requests: the signature is random for ECDSA.
            let mut r = Reader::new(payload.get(1..).unwrap_or(&[]));
            let parts = (r.string(), r.string(), r.string_lossy(), r.bool());
            match parts {
                (Ok(u), Ok(s), Ok(m), Ok(true)) if m.starts_with("publickey") => {
                    match (r.string(), r.string(), r.string()) {
                        (Ok(a), Ok(b), Ok(sig)) => {
                            let mut w = Writer::message(t);
                            w.string(u)
                                .string(s)
                                .str(&m)
                                .bool(true)
                                .string(a)
                                .string(b)
                                .string(&sig_marker(sig));
                            w.into_vec()
                        }
                        _ => payload.to_vec(),
                    }
                }
                _ => payload.to_vec(),
            }
        }
        _ => payload.to_vec(),
    }
}

fn name_of(t: u8) -> &'static str {
    match t {
        1 => "DISCONNECT",
        2 => "IGNORE",
        3 => "UNIMPLEMENTED",
        4 => "DEBUG",
        5 => "SERVICE_REQUEST",
        6 => "SERVICE_ACCEPT",
        7 => "EXT_INFO",
        20 => "KEXINIT",
        21 => "NEWKEYS",
        30 => "KEX_ECDH_INIT",
        31 => "KEX_ECDH_REPLY",
        50 => "USERAUTH_REQUEST",
        51 => "USERAUTH_FAILURE",
        52 => "USERAUTH_SUCCESS",
        53 => "USERAUTH_BANNER",
        60 => "USERAUTH_PK_OK/INFO_REQUEST",
        61 => "USERAUTH_INFO_RESPONSE",
        80 => "GLOBAL_REQUEST",
        81 => "REQUEST_SUCCESS",
        82 => "REQUEST_FAILURE",
        90 => "CHANNEL_OPEN",
        91 => "CHANNEL_OPEN_CONFIRMATION",
        92 => "CHANNEL_OPEN_FAILURE",
        93 => "CHANNEL_WINDOW_ADJUST",
        94 => "CHANNEL_DATA",
        95 => "CHANNEL_EXTENDED_DATA",
        96 => "CHANNEL_EOF",
        97 => "CHANNEL_CLOSE",
        98 => "CHANNEL_REQUEST",
        99 => "CHANNEL_SUCCESS",
        100 => "CHANNEL_FAILURE",
        192 => "PING",
        193 => "PONG",
        _ => "?",
    }
}

/// A one-line human-readable decoding of a message (informative).
pub fn describe(payload: &[u8]) -> String {
    let Some(&t) = payload.first() else {
        return "empty".into();
    };
    let mut r = Reader::new(payload.get(1..).unwrap_or(&[]));
    let name = name_of(t);
    let s = |r: &mut Reader<'_>| r.string_lossy().unwrap_or_default();
    let detail = match t {
        msg::DISCONNECT => format!("code={} text={:?}", r.u32().unwrap_or(0), s(&mut r)),
        msg::UNIMPLEMENTED => format!("seq={}", r.u32().unwrap_or(0)),
        msg::DEBUG => {
            let always = r.bool().unwrap_or(false);
            format!("always={always} text={:?}", s(&mut r))
        }
        msg::SERVICE_REQUEST | msg::SERVICE_ACCEPT => s(&mut r),
        msg::EXT_INFO => {
            let n = r.u32().unwrap_or(0);
            let mut parts = Vec::new();
            for _ in 0..n.min(32) {
                let k = s(&mut r);
                let v = s(&mut r);
                parts.push(format!("{k}={v}"));
            }
            parts.join(" ")
        }
        msg::KEXINIT => {
            let _ = r.bytes(16);
            let mut lists = Vec::new();
            for _ in 0..10 {
                lists.push(s(&mut r));
            }
            lists.join(" | ")
        }
        msg::USERAUTH_REQUEST => {
            let u = s(&mut r);
            let sv = s(&mut r);
            let m = s(&mut r);
            format!("user={u} service={sv} method={m}")
        }
        msg::USERAUTH_FAILURE => {
            let m = s(&mut r);
            format!("methods={m} partial={}", r.bool().unwrap_or(false))
        }
        msg::USERAUTH_BANNER => format!("{:?}", s(&mut r)),
        msg::GLOBAL_REQUEST => {
            let n = s(&mut r);
            format!("{n} want_reply={}", r.bool().unwrap_or(false))
        }
        msg::CHANNEL_OPEN => {
            let k = s(&mut r);
            format!(
                "{k} sender={} window={} max={}",
                r.u32().unwrap_or(0),
                r.u32().unwrap_or(0),
                r.u32().unwrap_or(0)
            )
        }
        msg::CHANNEL_OPEN_CONFIRMATION => format!(
            "recipient={} sender={} window={} max={}",
            r.u32().unwrap_or(0),
            r.u32().unwrap_or(0),
            r.u32().unwrap_or(0),
            r.u32().unwrap_or(0)
        ),
        msg::CHANNEL_OPEN_FAILURE => {
            let ch = r.u32().unwrap_or(0);
            let code = r.u32().unwrap_or(0);
            format!("recipient={ch} code={code} text={:?}", s(&mut r))
        }
        msg::CHANNEL_WINDOW_ADJUST => format!(
            "recipient={} bytes={}",
            r.u32().unwrap_or(0),
            r.u32().unwrap_or(0)
        ),
        msg::CHANNEL_DATA => {
            let ch = r.u32().unwrap_or(0);
            format!("recipient={ch} {:?}", s(&mut r))
        }
        msg::CHANNEL_EXTENDED_DATA => {
            let ch = r.u32().unwrap_or(0);
            let code = r.u32().unwrap_or(0);
            format!("recipient={ch} type={code} {:?}", s(&mut r))
        }
        msg::CHANNEL_REQUEST => {
            let ch = r.u32().unwrap_or(0);
            let n = s(&mut r);
            format!(
                "recipient={ch} {n} want_reply={}",
                r.bool().unwrap_or(false)
            )
        }
        msg::CHANNEL_EOF | msg::CHANNEL_CLOSE | msg::CHANNEL_SUCCESS | msg::CHANNEL_FAILURE => {
            format!("recipient={}", r.u32().unwrap_or(0))
        }
        _ => format!("{} bytes", payload.len()),
    };
    format!("{name} {detail}")
}

// ---------------------------------------------------------------------------------------
// Scenarios
// ---------------------------------------------------------------------------------------

/// What a scenario needs to know about the target.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScenarioParams {
    /// An account that exists, and its password.
    pub user: String,
    /// The account's password.
    pub password: String,
    /// A second existing account (user-change scenarios).
    pub other_user: String,
    /// A user name that does not exist.
    pub unknown_user: String,
    /// An address the target cannot reach (direct-tcpip).
    pub unreachable_host: String,
}

impl Default for ScenarioParams {
    fn default() -> Self {
        Self {
            user: "jsmith".into(),
            password: "Northwind2026!".into(),
            other_user: "mlopez".into(),
            unknown_user: "rshprobe".into(),
            unreachable_host: "127.0.0.1".into(),
        }
    }
}

/// A scenario body.
pub type ScenarioFn = for<'a> fn(&'a mut Probe, &'a ScenarioParams) -> BoxFuture<'a, ()>;

/// A named scripted conversation.
#[derive(Clone, Copy)]
pub struct Scenario {
    /// Name (kebab-case).
    pub name: &'static str,
    /// What it exercises.
    pub description: &'static str,
    /// Probe configuration override (`None`: [`ProbeConfig::default`]).
    pub config: Option<fn() -> ProbeConfig>,
    /// The body.
    pub run: ScenarioFn,
}

impl std::fmt::Debug for Scenario {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Scenario")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

const SHORT: Duration = Duration::from_millis(600);
const LONG: Duration = Duration::from_secs(15);

/// A deterministic Ed25519 key for public-key scenarios (not secret: test material).
pub fn probe_user_key() -> HostKey {
    HostKey::ed25519_from_seed(&[0x5a; 32])
}

/// A 2048-bit RSA public key blob whose private half was thrown away: the second line of the
/// reference's `authorized_keys` for the scenarios that only query with it.
pub fn probe_rsa_public_blob() -> Vec<u8> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD
        .decode(PROBE_RSA_PUBLIC_BLOB)
        .unwrap_or_default()
}

const PROBE_RSA_PUBLIC_BLOB: &str = "\
    AAAAB3NzaC1yc2EAAAADAQABAAABAQCNn0I8DlrXXbL6yrIqAuiyB6hApTEZ/fo7wcD9/rrWWO9K\
    bIVuzzyBGaihmqKEPkn3cvQ2wJD0FnwYka6mVslSTK9IZ0GTYzS7LDf8Mksi0MvsgTs7mLMs0zMJ\
    YOXdREsNoz1bELinNethDSnv3Tp14RuRcrUCVfIm4xVHT0zFFAvtaTUTkj7g7mnmrIgvVVMqwLU9\
    SLBI29vB2f21ewUvgEYCHOuBvB2FLS2XIDvM0DBQnD0GXVOq/1H0XXpmv4P8RciNSNpEtr8ZzDoo\
    dUnYkSLjjEuc2wna57+XEb1l3l/WLur3kjk74b9lsuUs5MKkzB0wFfRWwpsOgblpdWzv";

async fn authed(p: &mut Probe, a: &ScenarioParams) -> bool {
    if p.handshake().await.is_err() || !p.userauth_service().await {
        return false;
    }
    let reply = p
        .userauth(&build::auth_password(
            &a.user,
            "ssh-connection",
            &a.password,
        ))
        .await;
    if reply.as_ref().and_then(|r| r.first()) != Some(&msg::USERAUTH_SUCCESS) {
        return false;
    }
    // Whatever the server sends right after authentication (host-key announcement…).
    p.recv_idle(SHORT, LONG).await;
    true
}

async fn open_session(p: &mut Probe) -> Option<u32> {
    p.send(&build::open_session(7, 2_097_152, 32_768))
        .await
        .ok()?;
    let conf = p
        .recv_until(
            &[msg::CHANNEL_OPEN_CONFIRMATION, msg::CHANNEL_OPEN_FAILURE],
            LONG,
        )
        .await?;
    if conf.first() != Some(&msg::CHANNEL_OPEN_CONFIRMATION) {
        return None;
    }
    let mut r = Reader::new(conf.get(1..).unwrap_or(&[]));
    let _ = r.u32();
    r.u32().ok()
}

/// Opens a session channel numbered `peer` on the probe's side; the server's number is in
/// the confirmation, which the transcript keeps.
async fn open_numbered(p: &mut Probe, peer: u32) -> Option<u32> {
    let open = build::open_session(peer, 2_097_152, 32_768);
    p.send(&open).await.ok()?;
    let conf = p
        .recv_until(
            &[msg::CHANNEL_OPEN_CONFIRMATION, msg::CHANNEL_OPEN_FAILURE],
            LONG,
        )
        .await?;
    if conf.first() != Some(&msg::CHANNEL_OPEN_CONFIRMATION) {
        return None;
    }
    let mut r = Reader::new(conf.get(1..).unwrap_or(&[]));
    let _ = r.u32();
    r.u32().ok()
}

/// Sends a GLOBAL_REQUEST that wants a reply and returns the reply.
async fn ask_global(p: &mut Probe, m: &[u8]) -> Option<Vec<u8>> {
    p.send(m).await.ok()?;
    p.recv_until(&[msg::REQUEST_SUCCESS, msg::REQUEST_FAILURE], LONG)
        .await
}

/// The port a `tcpip-forward` reply assigned.
fn assigned_port(reply: Option<Vec<u8>>) -> Option<u32> {
    let reply = reply?;
    let mut r = Reader::new(reply.get(1..).unwrap_or(&[]));
    r.u32().ok()
}

/// A global request with these bytes, a reply wanted, then a session to see whether the
/// connection is still there and which number it gets.
async fn global_then_session(p: &mut Probe, a: &ScenarioParams, name: &str, rest: &[u8]) {
    if !authed(p, a).await {
        return;
    }
    ask_global(p, &build::global_request(name, true, rest)).await;
    open_numbered(p, 7).await;
    p.recv_idle(SHORT, LONG).await;
}

/// A message with one byte after its last field.
fn overlong(mut m: Vec<u8>) -> Vec<u8> {
    m.push(0);
    m
}

/// After authentication, a message the server may answer or close on.
async fn after_login(p: &mut Probe, a: &ScenarioParams, m: Vec<u8>) {
    if authed(p, a).await {
        let _ = p.send(&m).await;
        p.recv_idle(SHORT, LONG).await;
    }
}

/// A channel request on a new session channel; `rest` follows the want-reply flag.
async fn on_session(p: &mut Probe, a: &ScenarioParams, name: &str, rest: &[u8]) {
    if authed(p, a).await
        && let Some(c) = open_session(p).await
    {
        let _ = p.send(&build::channel_request(c, name, true, rest)).await;
        p.recv_idle(SHORT, LONG).await;
    }
}

/// A message on a session channel that is running `cat`.
async fn while_running(p: &mut Probe, a: &ScenarioParams, make: fn(u32) -> Vec<u8>) {
    if !authed(p, a).await {
        return;
    }
    let Some(c) = open_session(p).await else {
        return;
    };
    let _ = p.send(&build::exec(c, "cat")).await;
    let _ = p
        .recv_until(&[msg::CHANNEL_SUCCESS, msg::CHANNEL_FAILURE], LONG)
        .await;
    let _ = p.send(&make(c)).await;
    p.recv_idle(SHORT, LONG).await;
}

/// The fields of a `pty-req` with these encoded terminal modes.
fn pty_fields(modes: &[u8]) -> Vec<u8> {
    let mut w = Writer::new();
    w.str("xterm").u32(80).u32(24).u32(0).u32(0).string(modes);
    w.into_vec()
}

/// A CHANNEL_WINDOW_ADJUST.
fn window_adjust(peer: u32, bytes: u32) -> Vec<u8> {
    let mut w = Writer::message(msg::CHANNEL_WINDOW_ADJUST);
    w.u32(peer).u32(bytes);
    w.into_vec()
}

/// An EXT_INFO that announces `count` extensions and holds `held` of them.
fn counted_ext_info(count: u32, held: u32) -> Vec<u8> {
    let mut w = Writer::message(msg::EXT_INFO);
    w.u32(count);
    for _ in 0..held {
        w.str("a").str("b");
    }
    w.into_vec()
}

/// After authentication, one channel message for a channel that does not exist.
async fn unknown_channel(p: &mut Probe, a: &ScenarioParams, m: Vec<u8>) {
    if authed(p, a).await {
        let _ = p.send(&m).await;
        p.expect_close(Duration::from_secs(3)).await;
    }
}

/// Runs a session request sequence to its end: everything until the server's CLOSE, then
/// the probe's CLOSE and a short idle.
async fn finish_channel(p: &mut Probe, peer: u32) {
    let _ = p.recv_until(&[msg::CHANNEL_CLOSE], LONG).await;
    let _ = p.send(&build::close(peer)).await;
    p.recv_idle(SHORT, LONG).await;
}

macro_rules! scenario {
    ($name:literal, $desc:literal, |$p:ident, $a:ident| $body:block) => {
        Scenario {
            name: $name,
            description: $desc,
            config: None,
            run: |$p, $a| Box::pin(async move { $body }),
        }
    };
}

mod conversations;

/// The scenario catalogue (order is stable).
pub fn scenarios() -> Vec<Scenario> {
    let mut all = vec![
        scenario!(
            "kex-curve25519",
            "Identification, curve25519 key exchange with ext-info-c and strict KEX, what follows NEWKEYS",
            |p, _a| {
                if p.handshake().await.is_ok() {
                    p.recv_idle(SHORT, LONG).await;
                    let _ = p.send(&build::disconnect(11, "bye")).await;
                    p.expect_close(LONG).await;
                }
            }
        ),
        scenario!(
            "service-unknown",
            "SERVICE_REQUEST for ssh-connection before authentication",
            |p, _a| {
                if p.handshake().await.is_ok() {
                    let _ = p.send(&build::service_request("ssh-connection")).await;
                    p.expect_close(LONG).await;
                }
            }
        ),
        scenario!(
            "auth-before-service",
            "USERAUTH_REQUEST without SERVICE_REQUEST",
            |p, a| {
                if p.handshake().await.is_ok() {
                    let _ = p.send(&build::auth_none(&a.user, "ssh-connection")).await;
                    p.recv_idle(Duration::from_millis(1500), LONG).await;
                }
            }
        ),
        scenario!(
            "auth-none",
            "SERVICE_REQUEST ssh-userauth then a none request for an existing user",
            |p, a| {
                if p.handshake().await.is_ok() && p.userauth_service().await {
                    p.userauth(&build::auth_none(&a.user, "ssh-connection"))
                        .await;
                    p.recv_idle(SHORT, LONG).await;
                }
            }
        ),
        scenario!(
            "auth-password-wrong",
            "Wrong password for an existing user",
            |p, a| {
                if p.handshake().await.is_ok() && p.userauth_service().await {
                    p.userauth(&build::auth_password(
                        &a.user,
                        "ssh-connection",
                        "wrong-Pass-1",
                    ))
                    .await;
                    p.recv_idle(SHORT, LONG).await;
                }
            }
        ),
        scenario!(
            "auth-password-unknown-user",
            "Password for a user that does not exist",
            |p, a| {
                if p.handshake().await.is_ok() && p.userauth_service().await {
                    p.userauth(&build::auth_password(
                        &a.unknown_user,
                        "ssh-connection",
                        "wrong-Pass-1",
                    ))
                    .await;
                    p.recv_idle(SHORT, LONG).await;
                }
            }
        ),
        scenario!(
            "auth-max-tries",
            "none, then wrong passwords until the server stops answering",
            |p, a| {
                if p.handshake().await.is_ok() && p.userauth_service().await {
                    p.userauth(&build::auth_none(&a.user, "ssh-connection"))
                        .await;
                    for i in 0..8 {
                        let pw = format!("wrong-Pass-{i}");
                        if p.userauth(&build::auth_password(&a.user, "ssh-connection", &pw))
                            .await
                            .is_none()
                        {
                            break;
                        }
                    }
                    p.expect_close(LONG).await;
                }
            }
        ),
        scenario!(
            "auth-none-repeated",
            "Repeated none requests: which count as failures",
            |p, a| {
                if p.handshake().await.is_ok() && p.userauth_service().await {
                    for _ in 0..8 {
                        if p.userauth(&build::auth_none(&a.user, "ssh-connection"))
                            .await
                            .is_none()
                        {
                            break;
                        }
                    }
                    p.expect_close(Duration::from_secs(3)).await;
                }
            }
        ),
        scenario!(
            "auth-publickey",
            "Public-key query, then a signed request, for a key the server does not know",
            |p, a| {
                if p.handshake().await.is_ok() && p.userauth_service().await {
                    let key = probe_user_key();
                    p.userauth(&build::auth_publickey_query(
                        &a.user,
                        "ssh-ed25519",
                        key.public_blob(),
                    ))
                    .await;
                    let signed = p.signed_publickey_request(&a.user, &key, "ssh-ed25519");
                    p.userauth(&signed).await;
                    p.userauth(&build::auth_publickey_query(
                        &a.user,
                        "ssh-dss",
                        key.public_blob(),
                    ))
                    .await;
                    p.recv_idle(SHORT, LONG).await;
                }
            }
        ),
        scenario!(
            "auth-other-methods",
            "keyboard-interactive, hostbased, an unknown method and a password change request (right old password)",
            |p, a| {
                if p.handshake().await.is_ok() && p.userauth_service().await {
                    p.userauth(&build::auth_kbdint(&a.user)).await;
                    p.userauth(&build::auth_method(&a.user, "hostbased")).await;
                    p.userauth(&build::auth_method(&a.user, "rsh-unknown@example.com"))
                        .await;
                    p.userauth(&build::auth_password_change(
                        &a.user,
                        &a.password,
                        "New-Pass-2",
                    ))
                    .await;
                    p.recv_idle(SHORT, LONG).await;
                }
            }
        ),
        scenario!(
            "auth-user-change",
            "A second request for another user",
            |p, a| {
                if p.handshake().await.is_ok() && p.userauth_service().await {
                    p.userauth(&build::auth_none(&a.user, "ssh-connection"))
                        .await;
                    let _ = p
                        .send(&build::auth_none(&a.other_user, "ssh-connection"))
                        .await;
                    p.expect_close(LONG).await;
                }
            }
        ),
        scenario!(
            "auth-service-change",
            "A request for another service name",
            |p, a| {
                if p.handshake().await.is_ok() && p.userauth_service().await {
                    p.userauth(&build::auth_none(&a.user, "ssh-connection"))
                        .await;
                    let _ = p
                        .send(&build::auth_none(&a.user, "rsh-service@example.com"))
                        .await;
                    p.expect_close(LONG).await;
                }
            }
        ),
        scenario!(
            "auth-unknown-service",
            "First request already names another service",
            |p, a| {
                if p.handshake().await.is_ok() && p.userauth_service().await {
                    let _ = p
                        .send(&build::auth_password(
                            &a.user,
                            "rsh-service@example.com",
                            &a.password,
                        ))
                        .await;
                    p.expect_close(Duration::from_secs(5)).await;
                }
            }
        ),
        scenario!(
            "auth-unknown-service-wrong",
            "First request names another service, with a wrong password",
            |p, a| {
                if p.handshake().await.is_ok() && p.userauth_service().await {
                    p.userauth(&build::auth_password(
                        &a.user,
                        "rsh-service@example.com",
                        "wrong-Pass-1",
                    ))
                    .await;
                    p.recv_idle(SHORT, LONG).await;
                }
            }
        ),
        scenario!(
            "auth-unknown-service-none",
            "First request names another service, method none",
            |p, a| {
                if p.handshake().await.is_ok() && p.userauth_service().await {
                    p.userauth(&build::auth_none(&a.user, "rsh-service@example.com"))
                        .await;
                    p.recv_idle(SHORT, LONG).await;
                }
            }
        ),
        scenario!(
            "service-twice",
            "SERVICE_REQUEST ssh-userauth twice, then a none request",
            |p, a| {
                if p.handshake().await.is_ok() && p.userauth_service().await {
                    p.userauth_service().await;
                    p.userauth(&build::auth_none(&a.user, "ssh-connection"))
                        .await;
                    p.recv_idle(SHORT, LONG).await;
                }
            }
        ),
        scenario!(
            "auth-success",
            "Correct password: what precedes and follows USERAUTH_SUCCESS; userauth messages afterwards",
            |p, a| {
                if p.handshake().await.is_ok() && p.userauth_service().await {
                    p.userauth(&build::auth_password(
                        &a.user,
                        "ssh-connection",
                        &a.password,
                    ))
                    .await;
                    p.recv_idle(Duration::from_millis(1500), LONG).await;
                    let _ = p.send(&build::auth_none(&a.user, "ssh-connection")).await;
                    p.recv_idle(SHORT, LONG).await;
                    let _ = p.send(&build::service_request("ssh-userauth")).await;
                    p.recv_idle(SHORT, LONG).await;
                }
            }
        ),
        Scenario {
            name: "auth-success-ext-info-in-auth",
            description: "Client EXT_INFO with ext-info-in-auth@openssh.com, then none and a correct password",
            config: None,
            run: |p, a| {
                Box::pin(async move {
                    if p.handshake().await.is_ok() {
                        let _ = p
                            .send(&build::ext_info(&[
                                ("ext-info-in-auth@openssh.com", "0"),
                                ("publickey-hostbound@openssh.com", "0"),
                            ]))
                            .await;
                        if p.userauth_service().await {
                            p.userauth(&build::auth_none(&a.user, "ssh-connection"))
                                .await;
                            p.userauth(&build::auth_password(
                                &a.user,
                                "ssh-connection",
                                &a.password,
                            ))
                            .await;
                            p.recv_idle(Duration::from_millis(1500), LONG).await;
                        }
                    }
                })
            },
        },
        scenario!(
            "exec",
            "Session channel, exec with output and exit status 0",
            |p, a| {
                if authed(p, a).await
                    && let Some(peer) = open_session(p).await
                {
                    let _ = p.send(&build::exec(peer, "echo rsh-probe")).await;
                    finish_channel(p, peer).await;
                }
            }
        ),
        scenario!(
            "exec-exit-code",
            "exec of a command that writes to stderr and exits 3",
            |p, a| {
                if authed(p, a).await
                    && let Some(peer) = open_session(p).await
                {
                    let _ = p.send(&build::exec(peer, "echo rsh-err >&2; exit 3")).await;
                    finish_channel(p, peer).await;
                }
            }
        ),
        scenario!(
            "exec-stdin",
            "exec cat: data, EOF from the client, echo and the closing sequence",
            |p, a| {
                if authed(p, a).await
                    && let Some(peer) = open_session(p).await
                {
                    let _ = p.send(&build::exec(peer, "cat")).await;
                    let _ = p
                        .recv_until(&[msg::CHANNEL_SUCCESS, msg::CHANNEL_FAILURE], LONG)
                        .await;
                    p.recv_idle(Duration::from_millis(300), LONG).await;
                    let _ = p.send(&build::data(peer, b"rsh-stdin\n")).await;
                    let _ = p.recv_until(&[msg::CHANNEL_DATA], LONG).await;
                    let _ = p.send(&build::eof(peer)).await;
                    finish_channel(p, peer).await;
                }
            }
        ),
        scenario!(
            "session-requests",
            "pty-req, env accepted and refused, x11-req, agent, unknown request, then exec",
            |p, a| {
                if authed(p, a).await
                    && let Some(peer) = open_session(p).await
                {
                    for m in [
                        build::pty_req(peer),
                        build::env(peer, "LANG", "C.UTF-8", true),
                        build::env(peer, "LC_ALL", "C", true),
                        build::env(peer, "RSH_PROBE", "1", true),
                        build::env(peer, "TERM", "dumb", true),
                        build::x11_req(peer),
                        build::channel_request(peer, "auth-agent-req@openssh.com", true, &[]),
                        build::channel_request(peer, "rsh-unknown@example.com", true, &[]),
                    ] {
                        let _ = p.send(&m).await;
                        p.recv_until(&[msg::CHANNEL_SUCCESS, msg::CHANNEL_FAILURE], LONG)
                            .await;
                    }
                    let _ = p.send(&build::exec(peer, "echo rsh-probe")).await;
                    finish_channel(p, peer).await;
                }
            }
        ),
        scenario!("subsystem-unknown", "Unknown subsystem request", |p, a| {
            if authed(p, a).await
                && let Some(peer) = open_session(p).await
            {
                let _ = p.send(&build::subsystem(peer, "rsh-nonexistent")).await;
                p.recv_until(&[msg::CHANNEL_SUCCESS, msg::CHANNEL_FAILURE], LONG)
                    .await;
                p.recv_idle(SHORT, LONG).await;
                let _ = p.send(&build::close(peer)).await;
                p.recv_idle(SHORT, LONG).await;
            }
        }),
        scenario!(
            "global-requests",
            "Unknown global request, keepalive, tcpip-forward (port 0, 2222, 80) and cancels",
            |p, a| {
                if authed(p, a).await {
                    for m in [
                        build::global_request("rsh-unknown@example.com", true, &[]),
                        build::global_request("keepalive@openssh.com", true, &[]),
                        build::tcpip_forward("tcpip-forward", "127.0.0.1", 0),
                        build::tcpip_forward("tcpip-forward", "127.0.0.1", 2222),
                        build::tcpip_forward("cancel-tcpip-forward", "127.0.0.1", 2222),
                        build::tcpip_forward("cancel-tcpip-forward", "127.0.0.1", 2223),
                        build::tcpip_forward("tcpip-forward", "127.0.0.1", 80),
                    ] {
                        let _ = p.send(&m).await;
                        p.recv_until(&[msg::REQUEST_SUCCESS, msg::REQUEST_FAILURE], LONG)
                            .await;
                    }
                    p.recv_idle(SHORT, LONG).await;
                }
            }
        ),
        scenario!(
            "hostkeys-prove",
            "hostkeys-prove-00@openssh.com for every key announced after authentication; signatures checked",
            |p, a| {
                if p.handshake().await.is_ok() && p.userauth_service().await {
                    let ok = p
                        .userauth(&build::auth_password(
                            &a.user,
                            "ssh-connection",
                            &a.password,
                        ))
                        .await;
                    if ok.as_ref().and_then(|r| r.first()) != Some(&msg::USERAUTH_SUCCESS) {
                        return;
                    }
                    let mut blobs = Vec::new();
                    for pkt in p.recv_idle(SHORT, LONG).await {
                        let mut r = Reader::new(pkt.get(1..).unwrap_or(&[]));
                        if pkt.first() == Some(&msg::GLOBAL_REQUEST)
                            && r.string_lossy().is_ok_and(|n| n.starts_with("hostkeys-"))
                            && r.bool().is_ok()
                        {
                            while let Ok(b) = r.string() {
                                blobs.push(b.to_vec());
                            }
                        }
                    }
                    let mut data = Vec::new();
                    for b in &blobs {
                        let mut w = Writer::new();
                        w.string(b);
                        data.extend_from_slice(w.as_slice());
                    }
                    let request = "hostkeys-prove-00@openssh.com";
                    let _ = p.send(&build::global_request(request, true, &data)).await;
                    let reply = p
                        .recv_until(&[msg::REQUEST_SUCCESS, msg::REQUEST_FAILURE], LONG)
                        .await;
                    if let (Some(reply), Some(sid)) = (reply, p.session_id().map(<[u8]>::to_vec)) {
                        let mut r = Reader::new(reply.get(1..).unwrap_or(&[]));
                        for b in &blobs {
                            let Ok(sig) = r.string() else { break };
                            let alg = Reader::new(sig).string_lossy().unwrap_or_default();
                            let mut signed = Writer::new();
                            signed.str(request).string(&sid).string(b);
                            let valid = userkey::verify_signature(b, &alg, sig, signed.as_slice())
                                == SignatureCheck::Valid;
                            p.check(&format!("proof {alg}"), valid);
                        }
                    }
                    p.recv_idle(SHORT, LONG).await;
                }
            }
        ),
        scenario!(
            "channel-unknown-id",
            "CHANNEL_DATA for a channel that was never opened",
            |p, a| { unknown_channel(p, a, build::data(99, b"rsh")).await }
        ),
        scenario!(
            "channel-unknown-extended",
            "CHANNEL_EXTENDED_DATA for a channel that was never opened",
            |p, a| {
                let mut w = Writer::message(msg::CHANNEL_EXTENDED_DATA);
                w.u32(99).u32(1).string(b"rsh");
                unknown_channel(p, a, w.into_vec()).await
            }
        ),
        scenario!(
            "channel-unknown-window",
            "CHANNEL_WINDOW_ADJUST for a channel that was never opened",
            |p, a| {
                let mut w = Writer::message(msg::CHANNEL_WINDOW_ADJUST);
                w.u32(99).u32(1024);
                unknown_channel(p, a, w.into_vec()).await
            }
        ),
        scenario!(
            "channel-unknown-eof",
            "CHANNEL_EOF for a channel that was never opened",
            |p, a| { unknown_channel(p, a, build::eof(99)).await }
        ),
        scenario!(
            "channel-unknown-close",
            "CHANNEL_CLOSE for a channel that was never opened",
            |p, a| { unknown_channel(p, a, build::close(99)).await }
        ),
        scenario!(
            "channel-unknown-request",
            "CHANNEL_REQUEST for a channel that was never opened",
            |p, a| { unknown_channel(p, a, build::exec(99, "id")).await }
        ),
        scenario!(
            "channel-unknown-success",
            "CHANNEL_SUCCESS and CHANNEL_FAILURE for a channel that was never opened",
            |p, a| {
                if authed(p, a).await {
                    let mut w = Writer::message(msg::CHANNEL_SUCCESS);
                    w.u32(99);
                    let _ = p.send(&w.into_vec()).await;
                    let mut w = Writer::message(msg::CHANNEL_FAILURE);
                    w.u32(99);
                    let _ = p.send(&w.into_vec()).await;
                    p.recv_idle(SHORT, LONG).await;
                    let _ = p
                        .send(&build::global_request("rsh-unknown@example.com", true, &[]))
                        .await;
                    p.recv_idle(SHORT, LONG).await;
                }
            }
        ),
        scenario!(
            "channel-open-refusals",
            "Unknown channel type, direct-tcpip to a closed port, then a session after no-more-sessions",
            |p, a| {
                if authed(p, a).await {
                    let _ = p
                        .send(&build::open_channel("rsh-unknown@example.com", 3))
                        .await;
                    p.recv_until(
                        &[msg::CHANNEL_OPEN_CONFIRMATION, msg::CHANNEL_OPEN_FAILURE],
                        LONG,
                    )
                    .await;
                    let _ = p
                        .send(&build::open_direct_tcpip(4, &a.unreachable_host, 1))
                        .await;
                    p.recv_until(
                        &[msg::CHANNEL_OPEN_CONFIRMATION, msg::CHANNEL_OPEN_FAILURE],
                        LONG,
                    )
                    .await;
                    let _ = p
                        .send(&build::global_request(
                            "no-more-sessions@openssh.com",
                            false,
                            &[],
                        ))
                        .await;
                    let _ = p.send(&build::open_session(5, 2_097_152, 32_768)).await;
                    p.recv_until(
                        &[msg::CHANNEL_OPEN_CONFIRMATION, msg::CHANNEL_OPEN_FAILURE],
                        LONG,
                    )
                    .await;
                    p.recv_idle(SHORT, LONG).await;
                }
            }
        ),
        scenario!(
            "transport-messages",
            "IGNORE, DEBUG, PING, an unknown message number and UNIMPLEMENTED after authentication",
            |p, a| {
                if authed(p, a).await {
                    for m in [
                        build::with_string(msg::IGNORE, b"rsh"),
                        build::debug("rsh-probe"),
                        build::with_string(msg::PING, b"rsh-ping"),
                        build::with_string(150, b"rsh"),
                        build::with_string(msg::UNIMPLEMENTED, b""),
                    ] {
                        let _ = p.send(&m).await;
                        p.recv_idle(Duration::from_millis(400), LONG).await;
                    }
                }
            }
        ),
        scenario!(
            "transport-before-auth",
            "PING and an unknown message number after the key exchange, before authentication",
            |p, _a| {
                if p.handshake().await.is_ok() {
                    p.recv_idle(Duration::from_millis(300), LONG).await;
                    for m in [
                        build::with_string(msg::PING, b"rsh-ping"),
                        build::with_string(150, b"rsh"),
                        build::open_session(1, 2_097_152, 32_768),
                    ] {
                        let _ = p.send(&m).await;
                        p.recv_idle(Duration::from_millis(400), LONG).await;
                    }
                }
            }
        ),
        scenario!(
            "strict-kex-ignore-first",
            "IGNORE before the client KEXINIT while offering strict KEX",
            |p, _a| {
                let pre = vec![build::with_string(msg::IGNORE, b"rsh")];
                let _ = p.handshake_with(&pre).await;
                p.expect_close(Duration::from_secs(5)).await;
            }
        ),
        scenario!(
            "strict-kex-ignore-during",
            "IGNORE between the KEXINITs and ECDH_INIT while strict KEX is in force",
            |p, _a| {
                p.during_kex = vec![build::with_string(msg::IGNORE, b"rsh")];
                let _ = p.handshake().await;
                p.expect_close(Duration::from_secs(5)).await;
            }
        ),
        Scenario {
            name: "before-kex-messages",
            description: "Without strict KEX: an unknown message, PING and SERVICE_REQUEST before KEXINIT, then the key exchange",
            config: Some(|| ProbeConfig {
                kex_algorithms: vec!["curve25519-sha256".into(), "ext-info-c".into()],
                ..ProbeConfig::default()
            }),
            run: |p, _a| {
                Box::pin(async move {
                    let pre = vec![
                        build::with_string(150, b"rsh"),
                        build::with_string(msg::PING, b"rsh-ping"),
                        build::service_request("ssh-userauth"),
                    ];
                    if p.handshake_with(&pre).await.is_ok() {
                        p.recv_idle(SHORT, LONG).await;
                    }
                })
            },
        },
        Scenario {
            name: "kex-no-ext-info",
            description: "Client without ext-info-c or strict KEX: what follows NEWKEYS and SERVICE_ACCEPT",
            config: Some(|| ProbeConfig {
                kex_algorithms: vec!["curve25519-sha256".into()],
                ..ProbeConfig::default()
            }),
            run: |p, a| {
                Box::pin(async move {
                    if p.handshake().await.is_ok() && p.userauth_service().await {
                        p.userauth(&build::auth_none(&a.user, "ssh-connection"))
                            .await;
                        p.recv_idle(SHORT, LONG).await;
                    }
                })
            },
        },
        scenario!(
            "exec-window",
            "exec cat >/dev/null, 160 KiB of input: window adjustments, then EOF and the closing sequence",
            |p, a| {
                if authed(p, a).await
                    && let Some(peer) = open_session(p).await
                {
                    let _ = p.send(&build::exec(peer, "cat >/dev/null")).await;
                    let _ = p
                        .recv_until(&[msg::CHANNEL_SUCCESS, msg::CHANNEL_FAILURE], LONG)
                        .await;
                    let chunk = vec![b'r'; 4096];
                    for _ in 0..40 {
                        let _ = p.send(&build::data(peer, &chunk)).await;
                        p.recv_idle(Duration::from_millis(30), LONG).await;
                    }
                    p.recv_idle(Duration::from_millis(300), LONG).await;
                    let _ = p.send(&build::eof(peer)).await;
                    finish_channel(p, peer).await;
                }
            }
        ),
        scenario!(
            "rekey",
            "Client-initiated re-key after authentication, then a request on the new keys",
            |p, a| {
                if authed(p, a).await && p.rekey().await.is_ok() {
                    p.recv_idle(SHORT, LONG).await;
                    let _ = p
                        .send(&build::global_request("rsh-unknown@example.com", true, &[]))
                        .await;
                    p.recv_idle(SHORT, LONG).await;
                }
            }
        ),
        scenario!(
            "max-sessions",
            "Session channels until the server refuses one",
            |p, a| {
                if authed(p, a).await {
                    for i in 0..12u32 {
                        let _ = p
                            .send(&build::open_session(100 + i, 2_097_152, 32_768))
                            .await;
                        let r = p
                            .recv_until(
                                &[msg::CHANNEL_OPEN_CONFIRMATION, msg::CHANNEL_OPEN_FAILURE],
                                LONG,
                            )
                            .await;
                        if r.as_ref().and_then(|r| r.first())
                            != Some(&msg::CHANNEL_OPEN_CONFIRMATION)
                        {
                            break;
                        }
                    }
                    p.recv_idle(SHORT, LONG).await;
                }
            }
        ),
        scenario!(
            "channel-numbers",
            "Which number the server gives each channel: reuse after CLOSE, and the numbers \
             taken by agent forwarding, remote forwards and a refused direct-tcpip",
            |p, a| {
                if !authed(p, a).await {
                    return;
                }
                let first = open_numbered(p, 7).await;
                open_numbered(p, 8).await;
                if let Some(first) = first {
                    let _ = p.send(&build::close(first)).await;
                    let _ = p.recv_until(&[msg::CHANNEL_CLOSE], LONG).await;
                }
                if let Some(c) = open_numbered(p, 9).await {
                    let agent = "auth-agent-req@openssh.com";
                    let _ = p.send(&build::channel_request(c, agent, true, &[])).await;
                    let _ = p
                        .recv_until(&[msg::CHANNEL_SUCCESS, msg::CHANNEL_FAILURE], LONG)
                        .await;
                }
                open_numbered(p, 10).await;
                let one = build::tcpip_forward("tcpip-forward", "127.0.0.1", 0);
                let port = assigned_port(ask_global(p, &one).await);
                open_numbered(p, 11).await;
                let both = build::tcpip_forward("tcpip-forward", "localhost", 0);
                ask_global(p, &both).await;
                open_numbered(p, 12).await;
                if let Some(port) = port {
                    let cancel = build::tcpip_forward("cancel-tcpip-forward", "127.0.0.1", port);
                    ask_global(p, &cancel).await;
                }
                open_numbered(p, 13).await;
                let _ = p.send(&build::open_direct_tcpip(14, "127.0.0.1", 9)).await;
                let _ = p
                    .recv_until(
                        &[msg::CHANNEL_OPEN_CONFIRMATION, msg::CHANNEL_OPEN_FAILURE],
                        LONG,
                    )
                    .await;
                if let Some(c) = open_numbered(p, 15).await {
                    let _ = p.send(&build::exec(c, "echo rsh-probe")).await;
                    finish_channel(p, c).await;
                }
                open_numbered(p, 16).await;
                p.recv_idle(SHORT, LONG).await;
            }
        ),
        scenario!(
            "forward-listeners",
            "How many channel numbers a remote forward takes, by the address asked for",
            |p, a| {
                if !authed(p, a).await {
                    return;
                }
                for (i, address) in ["::1", "", "0.0.0.0", "*", "10.99.99.99"]
                    .into_iter()
                    .enumerate()
                {
                    let request = build::tcpip_forward("tcpip-forward", address, 0);
                    ask_global(p, &request).await;
                    let peer = 20u32.saturating_add(u32::try_from(i).unwrap_or(0));
                    open_numbered(p, peer).await;
                }
                p.recv_idle(SHORT, LONG).await;
            }
        ),
        scenario!(
            "agent-listener",
            "Whether the number agent forwarding takes is given back with its session",
            |p, a| {
                if !authed(p, a).await {
                    return;
                }
                if let Some(c) = open_numbered(p, 7).await {
                    let agent = "auth-agent-req@openssh.com";
                    let _ = p.send(&build::channel_request(c, agent, true, &[])).await;
                    let _ = p
                        .recv_until(&[msg::CHANNEL_SUCCESS, msg::CHANNEL_FAILURE], LONG)
                        .await;
                    let _ = p.send(&build::close(c)).await;
                    let _ = p.recv_until(&[msg::CHANNEL_CLOSE], LONG).await;
                }
                open_numbered(p, 8).await;
                open_numbered(p, 9).await;
                p.recv_idle(SHORT, LONG).await;
            }
        ),
        scenario!(
            "sessions-and-forwards",
            "A direct-tcpip open beside ten sessions, and a session beside direct-tcpip opens",
            |p, a| {
                if !authed(p, a).await {
                    return;
                }
                for peer in 30..41u32 {
                    open_numbered(p, peer).await;
                }
                let _ = p.send(&build::open_direct_tcpip(41, "127.0.0.1", 9)).await;
                let _ = p
                    .recv_until(
                        &[msg::CHANNEL_OPEN_CONFIRMATION, msg::CHANNEL_OPEN_FAILURE],
                        LONG,
                    )
                    .await;
                p.recv_idle(SHORT, LONG).await;
            }
        ),
        scenario!(
            "trailing-open",
            "A session CHANNEL_OPEN with a byte too many",
            |p, a| {
                after_login(p, a, overlong(build::open_session(7, 2_097_152, 32_768))).await;
            }
        ),
        scenario!(
            "trailing-direct-tcpip",
            "A direct-tcpip open with a byte too many",
            |p, a| {
                after_login(p, a, overlong(build::open_direct_tcpip(9, "127.0.0.1", 9))).await;
            }
        ),
        scenario!(
            "trailing-shell",
            "A shell request with a byte too many",
            |p, a| {
                let mut w = Writer::new();
                w.u8(0);
                on_session(p, a, "shell", w.as_slice()).await;
            }
        ),
        scenario!(
            "trailing-exec",
            "An exec request with a byte too many",
            |p, a| {
                let mut w = Writer::new();
                w.str("echo hi").u8(0);
                on_session(p, a, "exec", w.as_slice()).await;
            }
        ),
        scenario!(
            "trailing-subsystem",
            "A subsystem request with a byte too many",
            |p, a| {
                let mut w = Writer::new();
                w.str("sftp").u8(0);
                on_session(p, a, "subsystem", w.as_slice()).await;
            }
        ),
        scenario!(
            "trailing-env",
            "An env request with a byte too many",
            |p, a| {
                let mut w = Writer::new();
                w.str("LANG").str("C").u8(0);
                on_session(p, a, "env", w.as_slice()).await;
            }
        ),
        scenario!(
            "trailing-window-change",
            "A window-change request with a byte too many",
            |p, a| {
                let mut w = Writer::new();
                w.u32(80).u32(24).u32(0).u32(0).u8(0);
                on_session(p, a, "window-change", w.as_slice()).await;
            }
        ),
        scenario!(
            "trailing-agent",
            "An agent forwarding request with a byte too many",
            |p, a| {
                let mut w = Writer::new();
                w.u8(0);
                on_session(p, a, "auth-agent-req@openssh.com", w.as_slice()).await;
            }
        ),
        scenario!("trailing-x11", "An x11-req with a byte too many", |p, a| {
            let mut w = Writer::new();
            w.bool(false)
                .str("MIT-MAGIC-COOKIE-1")
                .str("00")
                .u32(0)
                .u8(0);
            on_session(p, a, "x11-req", w.as_slice()).await;
        }),
        scenario!("trailing-pty", "A pty-req with a byte too many", |p, a| {
            on_session(p, a, "pty-req", &overlong(pty_fields(&[0]))).await;
        }),
        scenario!(
            "malformed-x11",
            "An x11-req cut after its first field",
            |p, a| {
                on_session(p, a, "x11-req", &[0]).await;
            }
        ),
        scenario!(
            "pty-modes-cut",
            "Terminal modes cut inside an argument",
            |p, a| {
                on_session(p, a, "pty-req", &pty_fields(&[1, 0, 0])).await;
            }
        ),
        scenario!(
            "pty-modes-unended",
            "Terminal modes without TTY_OP_END",
            |p, a| {
                on_session(p, a, "pty-req", &pty_fields(&[1, 0, 0, 0, 3])).await;
            }
        ),
        scenario!(
            "trailing-data",
            "CHANNEL_DATA with a byte too many, to a running program",
            |p, a| {
                while_running(p, a, |c| overlong(build::data(c, b"x"))).await;
            }
        ),
        scenario!(
            "trailing-signal",
            "A signal request with a byte too many",
            |p, a| {
                while_running(p, a, |c| {
                    let mut w = Writer::new();
                    w.str("INT").u8(0);
                    build::channel_request(c, "signal", true, w.as_slice())
                })
                .await;
            }
        ),
        scenario!(
            "trailing-break",
            "A break request with a byte too many",
            |p, a| {
                while_running(p, a, |c| {
                    let mut w = Writer::new();
                    w.u32(1).u8(0);
                    build::channel_request(c, "break", true, w.as_slice())
                })
                .await;
            }
        ),
        scenario!(
            "trailing-window-adjust",
            "A WINDOW_ADJUST with a byte too many",
            |p, a| {
                while_running(p, a, |c| overlong(window_adjust(c, 1))).await;
            }
        ),
        scenario!(
            "trailing-eof",
            "A CHANNEL_EOF with a byte too many",
            |p, a| {
                while_running(p, a, |c| overlong(build::eof(c))).await;
            }
        ),
        scenario!(
            "trailing-close",
            "A CHANNEL_CLOSE with a byte too many",
            |p, a| {
                while_running(p, a, |c| overlong(build::close(c))).await;
            }
        ),
        scenario!(
            "window-overflow",
            "A WINDOW_ADJUST that takes the window beyond 2^32 - 1",
            |p, a| {
                while_running(p, a, |c| window_adjust(c, u32::MAX)).await;
            }
        ),
        scenario!(
            "unknown-channel-confirmation",
            "CHANNEL_OPEN_CONFIRMATION for a channel nobody opened",
            |p, a| {
                let mut w = Writer::message(msg::CHANNEL_OPEN_CONFIRMATION);
                w.u32(5).u32(5).u32(0).u32(1024);
                after_login(p, a, w.into_vec()).await;
            }
        ),
        scenario!(
            "unknown-channel-refusal",
            "CHANNEL_OPEN_FAILURE for a channel nobody opened",
            |p, a| {
                let mut w = Writer::message(msg::CHANNEL_OPEN_FAILURE);
                w.u32(5).u32(2).str("x").str("");
                after_login(p, a, w.into_vec()).await;
            }
        ),
        scenario!(
            "forward-twice",
            "The same port forwarded again, by the same and by another address",
            |p, a| {
                if !authed(p, a).await {
                    return;
                }
                for address in ["localhost", "127.0.0.1", "localhost"] {
                    let ask = build::tcpip_forward("tcpip-forward", address, 23_457);
                    ask_global(p, &ask).await;
                }
            }
        ),
        scenario!(
            "openssh-global-requests",
            "streamlocal-forward and no-more-sessions, a reply wanted",
            |p, a| {
                if !authed(p, a).await {
                    return;
                }
                let mut path = Writer::new();
                path.str("/tmp/probe.sock");
                let forward = "streamlocal-forward@openssh.com";
                ask_global(p, &build::global_request(forward, true, path.as_slice())).await;
                let last = "no-more-sessions@openssh.com";
                ask_global(p, &build::global_request(last, true, &[])).await;
            }
        ),
        scenario!(
            "forward-cut-port",
            "A tcpip-forward that stops before its port",
            |p, a| {
                let mut address = Writer::new();
                address.str("127.0.0.1");
                global_then_session(p, a, "tcpip-forward", address.as_slice()).await;
            }
        ),
        scenario!(
            "forward-cut-empty",
            "A tcpip-forward with neither address nor port",
            |p, a| {
                global_then_session(p, a, "tcpip-forward", &[]).await;
            }
        ),
        scenario!(
            "forward-cancel-cut",
            "A cancel-tcpip-forward that stops before its port",
            |p, a| {
                let mut address = Writer::new();
                address.str("127.0.0.1");
                global_then_session(p, a, "cancel-tcpip-forward", address.as_slice()).await;
            }
        ),
        scenario!(
            "forward-trailing",
            "A tcpip-forward with a byte too many",
            |p, a| {
                let mut w = Writer::new();
                w.str("127.0.0.1").u32(0).u8(0);
                global_then_session(p, a, "tcpip-forward", w.as_slice()).await;
            }
        ),
        scenario!(
            "forward-privileged-edge",
            "tcpip-forward for the last privileged port and the first other one",
            |p, a| {
                if !authed(p, a).await {
                    return;
                }
                for port in [1023, 1024] {
                    let ask = build::tcpip_forward("tcpip-forward", "127.0.0.1", port);
                    ask_global(p, &ask).await;
                }
            }
        ),
        scenario!(
            "streamlocal-numbers",
            "Whether a socket forward takes a channel number, the same path again, and its \
             cancel",
            |p, a| {
                if !authed(p, a).await {
                    return;
                }
                // A path of its own each time: a socket file stays behind.
                let mut unique = [0u8; 8];
                p.env.fill_random(&mut unique);
                let path = format!("/tmp/rsh-probe-{:016x}.sock", u64::from_le_bytes(unique));
                let socket = |name: &str, path: &str| {
                    let mut w = Writer::new();
                    w.str(path);
                    build::global_request(name, true, w.as_slice())
                };
                let forward = socket("streamlocal-forward@openssh.com", &path);
                let cancel = "cancel-streamlocal-forward@openssh.com";
                open_numbered(p, 7).await;
                ask_global(p, &forward).await;
                open_numbered(p, 8).await;
                ask_global(p, &forward).await;
                open_numbered(p, 9).await;
                ask_global(p, &socket(cancel, &path)).await;
                open_numbered(p, 10).await;
                ask_global(p, &socket(cancel, &path)).await;
                ask_global(p, &socket(cancel, "/tmp/rsh-probe-none.sock")).await;
                ask_global(p, &forward).await;
                open_numbered(p, 11).await;
                p.recv_idle(SHORT, LONG).await;
            }
        ),
        scenario!(
            "streamlocal-cut",
            "A streamlocal-forward without its path",
            |p, a| {
                global_then_session(p, a, "streamlocal-forward@openssh.com", &[]).await;
            }
        ),
        scenario!(
            "streamlocal-cancel-cut",
            "A cancel-streamlocal-forward without its path",
            |p, a| {
                let cancel = "cancel-streamlocal-forward@openssh.com";
                global_then_session(p, a, cancel, &[]).await;
            }
        ),
        scenario!(
            "streamlocal-long-path",
            "A socket forward on the longest path a Unix socket takes, and on one byte more",
            |p, a| {
                if !authed(p, a).await {
                    return;
                }
                let mut unique = [0u8; 8];
                p.env.fill_random(&mut unique);
                let start = format!("/tmp/rsh-probe-{:016x}-", u64::from_le_bytes(unique));
                for length in [107, 108, 200] {
                    let path = format!("{start}{}", "p".repeat(length - start.len()));
                    let mut w = Writer::new();
                    w.str(&path);
                    let forward = "streamlocal-forward@openssh.com";
                    ask_global(p, &build::global_request(forward, true, w.as_slice())).await;
                }
                open_numbered(p, 7).await;
                p.recv_idle(SHORT, LONG).await;
            }
        ),
        scenario!(
            "direct-cut",
            "A direct-tcpip open that stops after its host",
            |p, a| {
                if !authed(p, a).await {
                    return;
                }
                let mut w = Writer::message(msg::CHANNEL_OPEN);
                w.str("direct-tcpip").u32(7).u32(2_097_152).u32(32_768);
                w.str("127.0.0.1");
                let _ = p.send(&w.into_vec()).await;
                p.recv_idle(SHORT, LONG).await;
                open_numbered(p, 8).await;
                p.recv_idle(SHORT, LONG).await;
            }
        ),
        scenario!(
            "ext-info-cut",
            "A client EXT_INFO with fewer entries than it announces",
            |p, _a| {
                if p.handshake().await.is_ok() {
                    p.recv_idle(SHORT, LONG).await;
                    let _ = p.send(&counted_ext_info(2, 1)).await;
                    p.recv_idle(SHORT, LONG).await;
                    let _ = p.send(&build::service_request("ssh-userauth")).await;
                    p.recv_idle(SHORT, LONG).await;
                }
            }
        ),
        scenario!(
            "ext-info-1023",
            "A client EXT_INFO announcing 1023 extensions and holding none",
            |p, _a| {
                if p.handshake().await.is_ok() {
                    p.recv_idle(SHORT, LONG).await;
                    let _ = p.send(&counted_ext_info(1023, 0)).await;
                    p.recv_idle(SHORT, LONG).await;
                    let _ = p.send(&build::service_request("ssh-userauth")).await;
                    p.recv_idle(SHORT, LONG).await;
                }
            }
        ),
        scenario!(
            "ext-info-1024",
            "A client EXT_INFO announcing 1024 extensions and holding none",
            |p, _a| {
                if p.handshake().await.is_ok() {
                    p.recv_idle(SHORT, LONG).await;
                    let _ = p.send(&counted_ext_info(1024, 0)).await;
                    p.recv_idle(SHORT, LONG).await;
                    let _ = p.send(&build::service_request("ssh-userauth")).await;
                    p.recv_idle(SHORT, LONG).await;
                }
            }
        ),
        scenario!(
            "ext-info-late",
            "A client EXT_INFO after SERVICE_ACCEPT and after authentication",
            |p, a| {
                if p.handshake().await.is_ok() && p.userauth_service().await {
                    let _ = p.send(&build::ext_info(&[("a", "b")])).await;
                    p.recv_idle(SHORT, LONG).await;
                    let password = build::auth_password(&a.user, "ssh-connection", &a.password);
                    p.userauth(&password).await;
                    p.recv_idle(SHORT, LONG).await;
                    let _ = p.send(&build::ext_info(&[("a", "b")])).await;
                    p.recv_idle(SHORT, LONG).await;
                }
            }
        ),
        scenario!(
            "auth-password-change-cut",
            "A password change request without the new password",
            |p, a| {
                if p.handshake().await.is_ok() && p.userauth_service().await {
                    let mut w = Writer::message(msg::USERAUTH_REQUEST);
                    w.str(&a.user)
                        .str("ssh-connection")
                        .str("password")
                        .bool(true)
                        .str(&a.password);
                    let _ = p.send(&w.into_vec()).await;
                    p.recv_idle(SHORT, LONG).await;
                }
            }
        ),
        scenario!(
            "auth-hostbound-other-host",
            "A publickey-hostbound query naming another host key",
            |p, a| {
                if p.handshake().await.is_ok() && p.userauth_service().await {
                    let key = probe_user_key();
                    let mut w = Writer::message(msg::USERAUTH_REQUEST);
                    w.str(&a.user)
                        .str("ssh-connection")
                        .str("publickey-hostbound-v00@openssh.com")
                        .bool(false)
                        .str("ssh-ed25519")
                        .string(key.public_blob())
                        .string(b"not the host key");
                    let _ = p.send(&w.into_vec()).await;
                    p.recv_idle(SHORT, LONG).await;
                }
            }
        ),
    ];
    all.extend(conversations::scenarios());
    all
}

/// Runs `scenario` on `io` and returns the transcript.
pub async fn run_scenario(
    scenario: &Scenario,
    params: &ScenarioParams,
    io: BoxedIo,
    env: Arc<dyn Env>,
) -> Transcript {
    let config = scenario.config.map_or_else(ProbeConfig::default, |f| f());
    let mut probe = Probe::new(io, scenario.name, config, env);
    (scenario.run)(&mut probe, params).await;
    probe.shutdown().await;
    probe.into_transcript()
}

// ---------------------------------------------------------------------------------------
// Harness pieces shared by the lab candidate and the regression test
// ---------------------------------------------------------------------------------------

/// Accepts exactly the listed `user:password` pairs (lab accounts); rejects every other
/// credential.
#[derive(Clone, Debug, Default)]
pub struct AccountPolicy {
    accounts: Vec<(String, String)>,
}

impl AccountPolicy {
    /// From `(user, password)` pairs.
    pub fn new(accounts: Vec<(String, String)>) -> Self {
        Self { accounts }
    }
}

impl AuthPolicy for AccountPolicy {
    fn check<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        _service: &'a str,
        c: &'a CapturedCredential,
    ) -> BoxFuture<'a, AuthDecision> {
        let ok = match (&c.username, &c.secret) {
            (Some(u), CapturedSecret::Plaintext { password }) => self
                .accounts
                .iter()
                .any(|(au, ap)| au == u && ap == password),
            _ => false,
        };
        let principal = c.username.clone().unwrap_or_default();
        Box::pin(async move {
            if ok {
                AuthDecision::Accept { principal }
            } else {
                AuthDecision::Reject
            }
        })
    }

    fn known_password(&self, _s: &str, user: &str, _d: Option<&str>) -> Option<String> {
        self.accounts
            .iter()
            .find(|(u, _)| u == user)
            .map(|(_, p)| p.clone())
    }
}

/// Answers the scenario commands the way the reference's shell did (lab harness only; a
/// production decoy uses a twin or an emulator): `echo X` prints `X`, `echo X >&2` prints it
/// on stderr, `cat` echoes stdin, `sleep N` waits, `yes` writes until it cannot; `a; b` runs
/// those one after the other, `exit N` ends with `N`; a signal the client sends ends a
/// waiting program, as it does a process; everything else exits 127 with bash's message.
/// Subsystems are refused.
#[derive(Clone, Copy, Debug, Default)]
pub struct ScriptedBackend;

/// Waits `seconds`, or until the client sends a signal: the status it ended the program with.
async fn nap(
    signals: &mut tokio::sync::mpsc::Receiver<SessionSignal>,
    seconds: f64,
) -> Option<ExitStatus> {
    let end = Instant::now() + Duration::from_secs_f64(seconds.clamp(0.0, 60.0));
    let mut open = true;
    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(end) => return None,
            signal = signals.recv(), if open => match signal {
                Some(SessionSignal::Signal { name }) => {
                    return Some(ExitStatus::Signal {
                        name,
                        core_dumped: false,
                        message: String::new(),
                    });
                }
                Some(_) => {}
                None => open = false,
            },
        }
    }
}

/// `text` and a line end to `out`; whether it was taken.
async fn say(out: &mut ChannelWriter, text: &str, nl: &[u8]) -> bool {
    let mut line = text.as_bytes().to_vec();
    line.extend_from_slice(nl);
    out.write_all(&line).await.is_ok()
}

impl SessionBackend for ScriptedBackend {
    fn start(
        &self,
        request: SessionRequest,
        io: SessionIo,
    ) -> Result<BoxFuture<'static, ExitStatus>, BackendRefusal> {
        let SessionIo {
            mut stdin,
            mut stdout,
            mut stderr,
            signals,
            ..
        } = io;
        let pty = request.pty.is_some();
        let nl: &'static [u8] = if pty { b"\r\n" } else { b"\n" };
        match request.kind {
            SessionKind::Exec { command } => {
                let cmd = String::from_utf8_lossy(&command).into_owned();
                let mut signals = signals;
                Ok(Box::pin(async move {
                    if cmd == "cat >/dev/null" {
                        let mut buf = [0u8; 4096];
                        while let Ok(n) = stdin.read(&mut buf).await {
                            if n == 0 {
                                break;
                            }
                        }
                        return ExitStatus::Code { code: 0 };
                    }
                    if cmd == "cat" {
                        let mut buf = [0u8; 4096];
                        loop {
                            match stdin.read(&mut buf).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    if stdout.write_all(buf.get(..n).unwrap_or(&[])).await.is_err()
                                    {
                                        break;
                                    }
                                }
                            }
                        }
                        return ExitStatus::Code { code: 0 };
                    }
                    if cmd == "yes" {
                        // A block at a time, as `yes` writes.
                        let block = b"y\n".repeat(2048);
                        while stdout.write_all(&block).await.is_ok() {}
                        return ExitStatus::Code { code: 1 };
                    }
                    for step in cmd.split("; ") {
                        let step = step.trim();
                        if let Some(text) = step.strip_prefix("echo ") {
                            let written = match text.strip_suffix(" >&2") {
                                Some(text) => say(&mut stderr, text, nl).await,
                                None => say(&mut stdout, text, nl).await,
                            };
                            if !written {
                                return ExitStatus::Code { code: 1 };
                            }
                        } else if let Some(seconds) = step.strip_prefix("sleep ")
                            && let Ok(seconds) = seconds.trim().parse::<f64>()
                        {
                            if let Some(status) = nap(&mut signals, seconds).await {
                                return status;
                            }
                        } else if let Some(code) = step.strip_prefix("exit ")
                            && let Ok(code) = code.trim().parse::<u32>()
                        {
                            return ExitStatus::Code { code };
                        } else {
                            let first = step.split_whitespace().next().unwrap_or("").to_owned();
                            let msg = format!("bash: line 1: {first}: command not found");
                            say(&mut stderr, &msg, nl).await;
                            return ExitStatus::Code { code: 127 };
                        }
                    }
                    ExitStatus::Code { code: 0 }
                }))
            }
            SessionKind::Shell => Ok(Box::pin(async move {
                let mut buf = [0u8; 1024];
                loop {
                    match stdin.read(&mut buf).await {
                        Ok(0) | Err(_) => return ExitStatus::Code { code: 0 },
                        Ok(_) => {}
                    }
                }
            })),
            SessionKind::Subsystem { name } => Err(BackendRefusal(format!("no subsystem {name}"))),
        }
    }
}
