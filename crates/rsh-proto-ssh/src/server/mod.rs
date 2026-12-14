//! The per-connection engine: one [`Session`] drives one client from the identification
//! exchange to the end of the connection.

mod auth;
mod channels;
mod kexflow;

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

use bytes::BytesMut;
use futures::StreamExt;
use futures::stream::FuturesUnordered;
use rsh_base::{BoxFuture, BoxedIo, ConnInfo, Env};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Notify, mpsc};
use tokio::time::{Duration, Instant};

use crate::backend::{ExitStatus, Output};
use crate::events::{AnomalyKind, EndReason, SshEvent};
use crate::persona::{IdentificationTiming, KexInitTiming, Reaction, SshPersona};
use crate::transport::{DecodeError, Decoder, Encoder, Packet};
use crate::wire::{Reader, Writer};
use crate::{SshHandler, SshSummary};

pub(crate) use channels::Channel;
pub(crate) use kexflow::KexState;

/// Message numbers (RFC 4250 §4.1).
pub(crate) mod msg {
    pub const DISCONNECT: u8 = 1;
    pub const IGNORE: u8 = 2;
    pub const UNIMPLEMENTED: u8 = 3;
    pub const DEBUG: u8 = 4;
    pub const SERVICE_REQUEST: u8 = 5;
    pub const SERVICE_ACCEPT: u8 = 6;
    pub const EXT_INFO: u8 = 7;
    pub const KEXINIT: u8 = 20;
    pub const NEWKEYS: u8 = 21;
    pub const USERAUTH_REQUEST: u8 = 50;
    pub const USERAUTH_FAILURE: u8 = 51;
    pub const USERAUTH_SUCCESS: u8 = 52;
    pub const USERAUTH_BANNER: u8 = 53;
    pub const USERAUTH_PK_OK: u8 = 60;
    pub const USERAUTH_INFO_REQUEST: u8 = 60;
    pub const USERAUTH_INFO_RESPONSE: u8 = 61;
    pub const GLOBAL_REQUEST: u8 = 80;
    pub const REQUEST_SUCCESS: u8 = 81;
    pub const REQUEST_FAILURE: u8 = 82;
    pub const CHANNEL_OPEN: u8 = 90;
    pub const CHANNEL_OPEN_CONFIRMATION: u8 = 91;
    pub const CHANNEL_OPEN_FAILURE: u8 = 92;
    pub const CHANNEL_WINDOW_ADJUST: u8 = 93;
    pub const CHANNEL_DATA: u8 = 94;
    pub const CHANNEL_EXTENDED_DATA: u8 = 95;
    pub const CHANNEL_EOF: u8 = 96;
    pub const CHANNEL_CLOSE: u8 = 97;
    pub const CHANNEL_REQUEST: u8 = 98;
    pub const CHANNEL_SUCCESS: u8 = 99;
    pub const CHANNEL_FAILURE: u8 = 100;
}

/// Why the session stops.
#[derive(Debug)]
pub(crate) struct Stop(pub EndReason);

pub(crate) type Flow = Result<(), Stop>;

/// Phase of the connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// Identification lines.
    Identification,
    /// Binary packets.
    Binary,
}

/// Authentication state.
#[derive(Default)]
pub(crate) struct AuthState {
    pub service_accepted: bool,
    pub banner_sent: bool,
    pub requests: u32,
    pub failures: u32,
    pub first: Option<(Vec<u8>, Vec<u8>)>,
    pub kbd_pending: Option<auth::KbdPending>,
    /// `(username, principal)` once authenticated.
    pub authenticated: Option<(String, String)>,
    pub last_user: Option<String>,
}

/// Keep-alive bookkeeping.
#[derive(Default)]
struct KeepAliveState {
    unanswered: u32,
    next: Option<Instant>,
}

type BackendFuture = BoxFuture<'static, (u32, Option<ExitStatus>)>;

/// One connection.
pub(crate) struct Session {
    io: BoxedIo,
    pub(crate) conn: ConnInfo,
    pub(crate) persona: Arc<SshPersona>,
    pub(crate) handler: Arc<dyn SshHandler>,
    pub(crate) env: Arc<dyn Env>,
    phase: Phase,
    inbuf: BytesMut,
    out: Vec<u8>,
    pub(crate) dec: Decoder,
    pub(crate) enc: Encoder,
    pub(crate) server_id: Vec<u8>,
    pub(crate) client_id: Vec<u8>,
    current_seq: u32,
    // Key exchange.
    pub(crate) kex: KexState,
    pub(crate) our_kexinit: Option<Vec<u8>>,
    pub(crate) session_id: Option<Vec<u8>>,
    pub(crate) kex_count: u32,
    pub(crate) strict: bool,
    pub(crate) first_kex_done: bool,
    pub(crate) client_ext_info: bool,
    pub(crate) seen_first_kexinit: bool,
    pub(crate) packets_before_kexinit: u32,
    /// Our KEXINIT is out and our NEWKEYS is not: only transport messages may be sent.
    pub(crate) out_kex_active: bool,
    pub(crate) deferred: VecDeque<Vec<u8>>,
    pub(crate) last_kex_at: Instant,
    pub(crate) rekey_mark_bytes: u64,
    pub(crate) rekey_mark_packets: u64,
    // Authentication.
    pub(crate) auth: AuthState,
    // Connection protocol.
    pub(crate) channels: BTreeMap<u32, Channel>,
    pub(crate) next_channel: u32,
    pub(crate) channels_total: u32,
    pub(crate) no_more_sessions: bool,
    pub(crate) backends: FuturesUnordered<BackendFuture>,
    pub(crate) out_tx: mpsc::Sender<Output>,
    out_rx: mpsc::Receiver<Output>,
    pub(crate) notify: Arc<Notify>,
    // Timers.
    started: Instant,
    last_rx: Instant,
    grace_disarmed: bool,
    keepalive: KeepAliveState,
    pub(crate) summary: SshSummary,
}

impl Session {
    pub(crate) fn new(
        io: BoxedIo,
        conn: ConnInfo,
        persona: Arc<SshPersona>,
        handler: Arc<dyn SshHandler>,
        env: Arc<dyn Env>,
    ) -> Self {
        let now = Instant::now();
        let (out_tx, out_rx) = mpsc::channel(64);
        let dec = Decoder::new(persona.packet.max_incoming_packet_length);
        let enc = Encoder::new(
            persona.packet.padding_fill,
            persona.packet.extra_padding_blocks,
        );
        Self {
            io,
            conn,
            persona,
            handler,
            env,
            phase: Phase::Identification,
            inbuf: BytesMut::with_capacity(8192),
            out: Vec::new(),
            dec,
            enc,
            server_id: Vec::new(),
            client_id: Vec::new(),
            current_seq: 0,
            kex: KexState::Idle,
            our_kexinit: None,
            session_id: None,
            kex_count: 0,
            strict: false,
            first_kex_done: false,
            client_ext_info: false,
            seen_first_kexinit: false,
            packets_before_kexinit: 0,
            out_kex_active: false,
            deferred: VecDeque::new(),
            last_kex_at: now,
            rekey_mark_bytes: 0,
            rekey_mark_packets: 0,
            auth: AuthState::default(),
            channels: BTreeMap::new(),
            next_channel: 0,
            channels_total: 0,
            no_more_sessions: false,
            backends: FuturesUnordered::new(),
            out_tx,
            out_rx,
            notify: Arc::new(Notify::new()),
            started: now,
            last_rx: now,
            grace_disarmed: false,
            keepalive: KeepAliveState::default(),
            summary: SshSummary::default(),
        }
    }

    pub(crate) fn out_rx_try_recv(&mut self) -> Result<Output, mpsc::error::TryRecvError> {
        self.out_rx.try_recv()
    }

    pub(crate) fn emit(&self, event: SshEvent) {
        self.handler.event(&self.conn, event);
    }

    /// Runs the connection to its end.
    pub(crate) async fn run(mut self) -> SshSummary {
        let reason = match self.run_inner().await {
            Ok(()) => EndReason::ClientClosed,
            Err(Stop(r)) => r,
        };
        // Best effort: whatever is queued (a DISCONNECT, a line) goes out before closing.
        let _ = self.flush().await;
        let stall = Duration::from_millis(self.persona.limits.write_stall_ms.min(5_000));
        let _ = tokio::time::timeout(stall, self.io.shutdown()).await;
        for ch in self.channels.values_mut() {
            ch.abort_backend();
        }
        self.summary.bytes_in = self.dec.bytes;
        self.summary.bytes_out = self.enc.bytes;
        self.summary.end = Some(reason.clone());
        self.emit(SshEvent::Disconnected { reason });
        self.summary
    }

    async fn run_inner(&mut self) -> Flow {
        self.identification().await?;
        self.phase = Phase::Binary;
        self.main_loop().await
    }

    // -----------------------------------------------------------------------------------
    // Output
    // -----------------------------------------------------------------------------------

    /// Queues a payload as a packet (or defers it while our key exchange is in progress).
    pub(crate) fn send(&mut self, payload: Vec<u8>) -> Flow {
        let msg = payload.first().copied().unwrap_or(0);
        if self.out_kex_active && msg >= msg::USERAUTH_REQUEST {
            if self.deferred.len() >= 4096 {
                return Err(Stop(EndReason::ServerClosed {
                    reason: "deferred output overflow during key exchange".into(),
                }));
            }
            self.deferred.push_back(payload);
            return Ok(());
        }
        self.enc
            .encode(&payload, self.env.as_ref(), &mut self.out)
            .ok_or_else(|| {
                Stop(EndReason::ServerClosed {
                    reason: "packet encoding failed".into(),
                })
            })
    }

    /// Sends what was deferred during our key exchange.
    pub(crate) fn release_deferred(&mut self) -> Flow {
        while let Some(p) = self.deferred.pop_front() {
            self.send(p)?;
        }
        Ok(())
    }

    /// Writes queued bytes to the stream.
    pub(crate) async fn flush(&mut self) -> Flow {
        if self.out.is_empty() {
            return Ok(());
        }
        let data = std::mem::take(&mut self.out);
        let stall = Duration::from_millis(self.persona.limits.write_stall_ms);
        let write = async {
            self.io.write_all(&data).await?;
            self.io.flush().await
        };
        match tokio::time::timeout(stall, write).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(Stop(EndReason::Io {
                error: e.to_string(),
            })),
            Err(_) => Err(Stop(EndReason::ServerClosed {
                reason: "write stalled".into(),
            })),
        }
    }

    fn line_ending(&self) -> &'static [u8] {
        self.persona.identification.line_ending.bytes()
    }

    fn queue_identification(&mut self) {
        let le = self.line_ending();
        let mut bytes = Vec::new();
        for line in &self.persona.identification.pre_banner_lines {
            bytes.extend_from_slice(line.as_bytes());
            bytes.extend_from_slice(le);
        }
        let id = self.persona.identification.version.as_bytes().to_vec();
        bytes.extend_from_slice(&id);
        bytes.extend_from_slice(le);
        self.server_id = id;
        self.out.extend_from_slice(&bytes);
    }

    /// Expands placeholders in a persona text.
    pub(crate) fn render(&self, text: &str, detail: &str) -> String {
        let user = self.auth.last_user.clone().unwrap_or_default();
        text.replace("{user}", &user)
            .replace("{peer_ip}", &self.conn.peer.ip().to_string())
            .replace("{peer_port}", &self.conn.peer.port().to_string())
            .replace("{local_ip}", &self.conn.local.ip().to_string())
            .replace("{local_port}", &self.conn.local.port().to_string())
            .replace("{detail}", detail)
    }

    /// Records an anomaly and applies the persona's reaction.
    pub(crate) async fn react(
        &mut self,
        kind: AnomalyKind,
        reaction: Reaction,
        detail: String,
    ) -> Flow {
        self.emit(SshEvent::Anomaly {
            kind,
            detail: detail.clone(),
        });
        match reaction {
            Reaction::Disconnect {
                code,
                description,
                language,
            } => {
                let text = self.render(&description, &detail);
                if !self.server_id.is_empty() {
                    let mut w = Writer::message(msg::DISCONNECT);
                    w.u32(code).str(&text).str(&language);
                    // Disconnect is a transport message: never deferred.
                    let _ = self
                        .enc
                        .encode(w.as_slice(), self.env.as_ref(), &mut self.out);
                    self.flush().await?;
                }
                Err(Stop(EndReason::ServerDisconnect {
                    code,
                    description: text,
                }))
            }
            Reaction::Line { text } => {
                if self.phase == Phase::Identification {
                    let mut line = self.render(&text, &detail).into_bytes();
                    line.extend_from_slice(self.line_ending());
                    self.out.extend_from_slice(&line);
                    self.flush().await?;
                }
                Err(Stop(EndReason::ServerClosed {
                    reason: format!("{kind:?}"),
                }))
            }
            Reaction::Close => Err(Stop(EndReason::ServerClosed {
                reason: format!("{kind:?}"),
            })),
            Reaction::Ignore => Ok(()),
            Reaction::Unimplemented => {
                if self.phase == Phase::Binary {
                    let mut w = Writer::message(msg::UNIMPLEMENTED);
                    w.u32(self.current_seq);
                    self.send(w.into_vec())?;
                }
                Ok(())
            }
        }
    }

    /// Shorthand for `react` with a reaction from `persona.violations`.
    pub(crate) async fn violation(
        &mut self,
        kind: AnomalyKind,
        pick: fn(&crate::persona::ViolationPolicy) -> &Reaction,
        detail: impl Into<String>,
    ) -> Flow {
        let reaction = pick(&self.persona.violations).clone();
        self.react(kind, reaction, detail.into()).await
    }

    // -----------------------------------------------------------------------------------
    // Identification exchange
    // -----------------------------------------------------------------------------------

    async fn identification(&mut self) -> Flow {
        let timing = self.persona.identification.timing;
        let kexinit_timing = self.persona.identification.kexinit_timing;
        if timing == IdentificationTiming::Immediately {
            self.queue_identification();
            if kexinit_timing == KexInitTiming::WithIdentification {
                self.send_kexinit()?;
            }
            self.flush().await?;
        }
        let limit = self.persona.limits.max_identification_line;
        let deadline = self
            .persona
            .timeouts
            .identification_ms
            .or(self.persona.timeouts.login_grace_ms)
            .and_then(|ms| after(self.started, ms));
        let mut pre_lines: Vec<Vec<u8>> = Vec::new();
        loop {
            let newline = self.inbuf.iter().take(limit).position(|b| *b == b'\n');
            let Some(pos) = newline else {
                if self.inbuf.len() >= limit {
                    return self
                        .violation(
                            AnomalyKind::IdentificationTooLong,
                            |v| &v.identification_too_long,
                            "identification line too long",
                        )
                        .await
                        .and(Err(Stop(EndReason::ServerClosed {
                            reason: "identification too long".into(),
                        })));
                }
                self.read_some(deadline).await?;
                continue;
            };
            let line = self.inbuf.split_to(pos.saturating_add(1));
            let mut text = line.get(..pos).unwrap_or(&[]).to_vec();
            let crlf = text.last() == Some(&b'\r');
            if crlf {
                text.pop();
            }
            if !text.starts_with(b"SSH-") {
                if pre_lines.len() < self.persona.limits.max_pre_identification_lines {
                    pre_lines.push(text);
                    continue;
                }
                let detail = String::from_utf8_lossy(&text).into_owned();
                return self
                    .violation(
                        AnomalyKind::BadIdentification,
                        |v| &v.bad_identification,
                        detail,
                    )
                    .await
                    .and(Err(Stop(EndReason::ServerClosed {
                        reason: "bad identification".into(),
                    })));
            }
            let lossy = String::from_utf8_lossy(&text).into_owned();
            let (proto, software, comments) = split_identification(&lossy);
            self.emit(SshEvent::ClientIdentification {
                raw: text.clone(),
                text: lossy.clone(),
                proto_version: proto.clone(),
                software_version: software,
                comments,
                pre_lines,
                crlf,
            });
            self.summary.client_identification = Some(lossy.clone());
            if !self
                .persona
                .identification
                .accepted_client_versions
                .contains(&proto)
            {
                return self
                    .violation(
                        AnomalyKind::UnsupportedVersion,
                        |v| &v.unsupported_version,
                        lossy,
                    )
                    .await
                    .and(Err(Stop(EndReason::ServerClosed {
                        reason: "unsupported version".into(),
                    })));
            }
            self.client_id = text;
            break;
        }
        if timing == IdentificationTiming::AfterClientIdentification {
            self.queue_identification();
            if kexinit_timing == KexInitTiming::WithIdentification {
                self.send_kexinit()?;
            }
        }
        if kexinit_timing == KexInitTiming::AfterClientIdentification {
            self.send_kexinit()?;
        }
        self.flush().await
    }

    /// Reads more bytes into the input buffer, honouring a deadline.
    async fn read_some(&mut self, deadline: Option<Instant>) -> Flow {
        self.inbuf.reserve(16_384);
        let read = self.io.read_buf(&mut self.inbuf);
        let n = match deadline {
            Some(d) => match tokio::time::timeout_at(d, read).await {
                Ok(r) => r,
                Err(_) => {
                    let reaction = self.persona.timeouts.on_identification_timeout.clone();
                    self.react(
                        AnomalyKind::IdentificationTimeout,
                        reaction,
                        "no identification".into(),
                    )
                    .await?;
                    return Err(Stop(EndReason::ServerClosed {
                        reason: "identification timeout".into(),
                    }));
                }
            },
            None => read.await,
        };
        match n {
            Ok(0) => Err(Stop(EndReason::ClientClosed)),
            Ok(_) => Ok(()),
            Err(e) => Err(Stop(EndReason::Io {
                error: e.to_string(),
            })),
        }
    }

    // -----------------------------------------------------------------------------------
    // Main loop
    // -----------------------------------------------------------------------------------

    fn read_cap(&self) -> usize {
        usize::try_from(self.persona.packet.max_incoming_packet_length)
            .unwrap_or(usize::MAX)
            .saturating_add(65_536)
    }

    fn output_stalled(&self) -> bool {
        let limit = self.persona.limits.max_pending_output;
        self.out_kex_active || self.channels.values().any(|c| c.pending_bytes > limit)
    }

    fn next_deadline(&self) -> Option<Instant> {
        let mut best: Option<Instant> = None;
        let mut consider = |t: Option<Instant>| {
            if let Some(t) = t {
                best = Some(best.map_or(t, |b| b.min(t)));
            }
        };
        let t = &self.persona.timeouts;
        if self.auth.authenticated.is_none() && !self.grace_disarmed {
            consider(t.login_grace_ms.and_then(|ms| after(self.started, ms)));
        }
        if self.auth.authenticated.is_some() {
            consider(t.idle_ms.and_then(|ms| after(self.last_rx, ms)));
            consider(self.keepalive.next);
        }
        if self.rekey_possible() {
            consider(
                self.persona
                    .rekey
                    .after_ms
                    .and_then(|ms| after(self.last_kex_at, ms)),
            );
        }
        best
    }

    async fn main_loop(&mut self) -> Flow {
        loop {
            self.process_input().await?;
            self.check_rekey_volume()?;
            self.flush().await?;
            let deadline = self.next_deadline();
            let can_read = self.inbuf.len() < self.read_cap();
            let can_output = !self.output_stalled();
            if self.inbuf.capacity().saturating_sub(self.inbuf.len()) < 4096 {
                self.inbuf.reserve(16_384);
            }
            enum Ev {
                Read(std::io::Result<usize>),
                Output(Option<Output>),
                Consumed,
                Backend(Option<(u32, Option<ExitStatus>)>),
                Timer,
            }
            let sleep = async {
                match deadline {
                    Some(d) => tokio::time::sleep_until(d).await,
                    None => std::future::pending::<()>().await,
                }
            };
            let ev = tokio::select! {
                r = self.io.read_buf(&mut self.inbuf), if can_read => Ev::Read(r),
                o = self.out_rx.recv(), if can_output => Ev::Output(o),
                _ = self.notify.notified() => Ev::Consumed,
                b = self.backends.next(), if !self.backends.is_empty() => Ev::Backend(b),
                _ = sleep => Ev::Timer,
            };
            match ev {
                Ev::Read(Ok(0)) => return Err(Stop(EndReason::ClientClosed)),
                Ev::Read(Ok(_)) => {}
                Ev::Read(Err(e)) => {
                    return Err(Stop(EndReason::Io {
                        error: e.to_string(),
                    }));
                }
                Ev::Output(Some(o)) => self.queue_output(o)?,
                Ev::Output(None) => {}
                Ev::Consumed => self.send_window_adjusts()?,
                Ev::Backend(Some((channel, status))) => self.backend_finished(channel, status)?,
                Ev::Backend(None) => {}
                Ev::Timer => self.on_timer().await?,
            }
        }
    }

    /// Decodes and handles every complete packet in the input buffer.
    async fn process_input(&mut self) -> Flow {
        loop {
            let decoded = self.dec.decode(&mut self.inbuf);
            match decoded {
                Ok(Some(packet)) => {
                    self.last_rx = Instant::now();
                    self.handle_packet(packet).await?;
                    self.flush().await?;
                }
                Ok(None) => return Ok(()),
                Err(e) => {
                    let (kind, pick, detail): (
                        AnomalyKind,
                        fn(&crate::persona::ViolationPolicy) -> &Reaction,
                        String,
                    ) = match e {
                        DecodeError::BadLength(l) => (
                            AnomalyKind::BadPacketLength,
                            |v| &v.bad_packet_length,
                            format!("packet length {l}"),
                        ),
                        DecodeError::BadPadding => (
                            AnomalyKind::BadPadding,
                            |v| &v.bad_padding,
                            "padding".into(),
                        ),
                        DecodeError::Mac => (AnomalyKind::MacError, |v| &v.mac_error, "MAC".into()),
                        DecodeError::Compression => (
                            AnomalyKind::CompressionError,
                            |v| &v.compression_error,
                            "decompression".into(),
                        ),
                    };
                    self.violation(kind, pick, detail).await?;
                    // The stream cannot be resynchronised after a framing error.
                    return Err(Stop(EndReason::ServerClosed {
                        reason: format!("{kind:?}"),
                    }));
                }
            }
        }
    }

    async fn handle_packet(&mut self, packet: Packet) -> Flow {
        self.current_seq = packet.seq;
        let payload = packet.payload;
        let Some(&m) = payload.first() else {
            return self
                .violation(
                    AnomalyKind::MalformedMessage,
                    |v| &v.malformed_message,
                    "empty payload",
                )
                .await;
        };
        let is_kex_msg = m == msg::KEXINIT || m == msg::NEWKEYS || (30..=49).contains(&m);
        if !self.seen_first_kexinit && m != msg::KEXINIT {
            self.packets_before_kexinit = self.packets_before_kexinit.saturating_add(1);
        }
        if self.strict && !self.first_kex_done && !is_kex_msg && m != msg::DISCONNECT {
            return self
                .violation(
                    AnomalyKind::StrictKex,
                    |v| &v.strict_kex,
                    format!("message {m} during initial key exchange"),
                )
                .await
                .and(Err(Stop(EndReason::ServerClosed {
                    reason: "strict kex".into(),
                })));
        }
        match m {
            msg::DISCONNECT => {
                let mut r = Reader::new(&payload);
                let _ = r.u8();
                let code = r.u32().unwrap_or(0);
                let description = r.string_lossy().unwrap_or_default();
                Err(Stop(EndReason::ClientDisconnect { code, description }))
            }
            msg::IGNORE | msg::UNIMPLEMENTED => Ok(()),
            msg::DEBUG => {
                let mut r = Reader::new(&payload);
                let _ = r.u8();
                let _ = r.bool();
                let message = r.string_lossy().unwrap_or_default();
                self.emit(SshEvent::ClientDebug { message });
                Ok(())
            }
            msg::KEXINIT => self.on_kexinit(payload).await,
            msg::NEWKEYS => self.on_newkeys().await,
            30..=49 => self.on_kex_message(m, payload).await,
            _ if self.kex.client_in_kex() => {
                self.violation(
                    AnomalyKind::KexUnexpectedMessage,
                    |v| &v.kex_unexpected_message,
                    format!("message {m} during key exchange"),
                )
                .await
            }
            _ if !self.first_kex_done => {
                self.violation(
                    AnomalyKind::UnexpectedMessage,
                    |v| &v.unexpected_message,
                    format!("message {m} before key exchange"),
                )
                .await
            }
            msg::SERVICE_REQUEST => self.on_service_request(payload).await,
            msg::EXT_INFO => {
                self.on_client_ext_info(&payload);
                Ok(())
            }
            msg::USERAUTH_REQUEST => self.on_userauth_request(payload).await,
            msg::USERAUTH_INFO_RESPONSE => self.on_info_response(payload).await,
            msg::GLOBAL_REQUEST..=msg::CHANNEL_FAILURE => {
                if self.auth.authenticated.is_none() {
                    return self
                        .violation(
                            AnomalyKind::UnexpectedMessage,
                            |v| &v.unexpected_message,
                            format!("message {m} before authentication"),
                        )
                        .await;
                }
                self.on_connection_message(m, payload).await
            }
            msg::SERVICE_ACCEPT | 51..=60 | 62..=79 => {
                self.violation(
                    AnomalyKind::UnexpectedMessage,
                    |v| &v.unexpected_message,
                    format!("server-only message {m}"),
                )
                .await
            }
            _ => {
                self.violation(
                    AnomalyKind::UnknownMessage,
                    |v| &v.unknown_message,
                    format!("unknown message {m}"),
                )
                .await
            }
        }
    }

    fn on_client_ext_info(&self, payload: &[u8]) {
        let mut r = Reader::new(payload);
        let _ = r.u8();
        let count = r.u32().unwrap_or(0);
        let mut extensions = Vec::new();
        for _ in 0..count.min(64) {
            let (Ok(n), Ok(v)) = (r.string_lossy(), r.string_lossy()) else {
                break;
            };
            extensions.push((n, v));
        }
        self.emit(SshEvent::ClientExtInfo { extensions });
    }

    // -----------------------------------------------------------------------------------
    // Timers
    // -----------------------------------------------------------------------------------

    async fn on_timer(&mut self) -> Flow {
        let now = Instant::now();
        let t = self.persona.timeouts.clone();
        if self.auth.authenticated.is_none()
            && !self.grace_disarmed
            && let Some(at) = t.login_grace_ms.and_then(|ms| after(self.started, ms))
            && now >= at
        {
            self.grace_disarmed = true;
            self.react(
                AnomalyKind::LoginGraceTimeout,
                t.on_login_grace.clone(),
                "login grace".into(),
            )
            .await?;
        }
        if self.auth.authenticated.is_some() {
            if let Some(at) = t.idle_ms.and_then(|ms| after(self.last_rx, ms))
                && now >= at
            {
                self.last_rx = now;
                self.react(AnomalyKind::IdleTimeout, t.on_idle.clone(), "idle".into())
                    .await?;
            }
            if let (Some(next), Some(ka)) = (self.keepalive.next, self.persona.keepalive.clone())
                && now >= next
            {
                if self.keepalive.unanswered >= ka.max_unanswered {
                    self.keepalive.next = None;
                    self.react(
                        AnomalyKind::KeepAliveTimeout,
                        ka.on_unanswered.clone(),
                        "keep-alive".into(),
                    )
                    .await?;
                } else {
                    self.send_keepalive(&ka)?;
                    self.keepalive.unanswered = self.keepalive.unanswered.saturating_add(1);
                    self.keepalive.next = after(now, ka.interval_ms);
                }
            }
        }
        if self.rekey_possible()
            && let Some(at) = self
                .persona
                .rekey
                .after_ms
                .and_then(|ms| after(self.last_kex_at, ms))
            && now >= at
        {
            self.start_rekey()?;
        }
        Ok(())
    }

    fn send_keepalive(&mut self, ka: &crate::persona::KeepAlive) -> Flow {
        let target = if ka.prefer_channel {
            self.channels
                .values()
                .find(|c| !c.close_sent)
                .map(|c| c.peer)
        } else {
            None
        };
        let mut w = match target {
            Some(peer) => {
                let mut w = Writer::message(msg::CHANNEL_REQUEST);
                w.u32(peer);
                w
            }
            None => Writer::message(msg::GLOBAL_REQUEST),
        };
        w.str(&ka.request).bool(true);
        self.send(w.into_vec())
    }

    /// Arms keep-alive after authentication.
    pub(crate) fn arm_keepalive(&mut self) {
        if let Some(ka) = &self.persona.keepalive {
            self.keepalive.next = after(Instant::now(), ka.interval_ms);
        }
    }

    /// A reply to a keep-alive probe (or any request we sent) arrived.
    pub(crate) fn keepalive_answered(&mut self) {
        self.keepalive.unanswered = 0;
        if let Some(ka) = &self.persona.keepalive
            && self.keepalive.next.is_some()
        {
            self.keepalive.next = after(Instant::now(), ka.interval_ms);
        }
    }
}

/// `base + ms`, or `None` (never) if that overflows the clock.
fn after(base: Instant, ms: u64) -> Option<Instant> {
    base.checked_add(Duration::from_millis(ms))
}

/// Splits `SSH-proto-software comments`.
fn split_identification(line: &str) -> (String, String, Option<String>) {
    let rest = line.strip_prefix("SSH-").unwrap_or(line);
    let (main, comments) = match rest.split_once(' ') {
        Some((m, c)) => (m, Some(c.to_owned())),
        None => (rest, None),
    };
    let (proto, software) = match main.split_once('-') {
        Some((p, s)) => (p.to_owned(), s.to_owned()),
        None => (main.to_owned(), String::new()),
    };
    (proto, software, comments)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identification_split() {
        assert_eq!(
            split_identification("SSH-2.0-Foo_1.2 bar baz"),
            ("2.0".into(), "Foo_1.2".into(), Some("bar baz".into()))
        );
        assert_eq!(
            split_identification("SSH-1.99-x"),
            ("1.99".into(), "x".into(), None)
        );
        assert_eq!(
            split_identification("SSH-"),
            (String::new(), String::new(), None)
        );
    }
}
