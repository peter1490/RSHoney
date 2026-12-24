//! The per-connection engine: one [`Session`] drives one client from the identification
//! exchange to the end of the connection.

mod activity;
mod auth;
mod channels;
mod kexflow;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

use bytes::BytesMut;
use futures::StreamExt;
use futures::stream::FuturesUnordered;
use rsh_base::{BoxFuture, BoxedIo, ConnInfo, Env};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Notify, mpsc};
use tokio::time::{Duration, Instant};

use crate::admission::Outcome;
use crate::backend::{ChannelTag, ExitStatus, Output};
use crate::budget::Allowance;
use crate::events::{AnomalyKind, EndReason, SshEvent};
use crate::persona::{
    ClientLinePolicy, DelayRange, DelayShape, IdentificationTiming, IdleDelay, KexInitTiming,
    Reaction, SshPersona, wildcard_match,
};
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
    pub const USERAUTH_GSSAPI_RESPONSE: u8 = 60;
    pub const USERAUTH_GSSAPI_ERRTOK: u8 = 65;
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
#[derive(Clone, Debug)]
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
    /// Account and service of the first USERAUTH_REQUEST.
    pub first: Option<(Vec<u8>, Vec<u8>)>,
    /// The style that request's user name carried (`auth.user_name_suffixes`).
    pub first_style: Option<Vec<u8>>,
    /// A credential was put to the test (see [`crate::admission::Outcome::AuthFailed`]).
    pub attempted: bool,
    /// Debug messages owed for accepted keys (`publickey.accepted_key_debug`).
    pub key_debugs: u32,
    pub kbd_pending: Option<auth::KbdPending>,
    pub gss_pending: Option<auth::GssPending>,
    /// `(username, principal)` once authenticated.
    pub authenticated: Option<(String, String)>,
    /// The `force-command` of a certificate that authenticated, when the persona applies it.
    pub forced_command: Option<Vec<u8>>,
    /// What the certificate that logged in permits, when the persona holds sessions to it.
    pub permits: Option<crate::userkey::CertificatePermits>,
    /// Agent forwarding has been granted on a channel of this connection.
    pub agent_granted: bool,
    pub last_user: Option<String>,
    pub last_service: Option<String>,
}

/// Keep-alive bookkeeping.
#[derive(Default)]
struct KeepAliveState {
    unanswered: u32,
    next: Option<Instant>,
}

type BackendFuture = BoxFuture<'static, (ChannelTag, Option<ExitStatus>)>;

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
    /// Message number of the packet being handled.
    current_msg: u8,
    /// Channel number named by the packet being handled.
    pub(crate) current_channel: Option<u32>,
    /// Host-key algorithms of the client's first KEXINIT.
    pub(crate) client_host_key_algorithms: Vec<String>,
    /// Client software version (identification text after `SSH-x.y-`).
    pub(crate) client_software: String,
    /// Extension names from the client's EXT_INFO.
    pub(crate) client_extensions: Vec<String>,
    /// Remote forwards granted on this connection.
    pub(crate) forwards: Vec<channels::GrantedForward>,
    /// Socket paths forwards were granted for.
    pub(crate) sockets: Vec<channels::GrantedSocket>,
    /// Channel numbers held by listeners (remote forwards, agent forwarding).
    pub(crate) held_numbers: BTreeSet<u32>,
    /// Remote forwards granted with a supply of connections from the caller.
    pub(crate) listeners: Vec<channels::RemoteListener>,
    /// What the connection's uploads may hold in memory, all together.
    pub(crate) uploads: crate::UploadBudget,
    /// The same kind of budget, for directory listings not yet sent.
    pub(crate) listings: crate::UploadBudget,
    /// Bytes of refused channel data recorded (`limits.max_refused_capture`).
    pub(crate) refused_captured: usize,
    /// Targets of refused `direct-tcpip` opens recorded, and those past
    /// `limits.max_refused_targets`.
    pub(crate) refused_targets: u32,
    pub(crate) unrecorded_targets: u32,
    /// Socket paths recorded (`limits.max_recorded_sockets`), and those past it.
    pub(crate) recorded_sockets: u32,
    pub(crate) unrecorded_sockets: u32,
    /// What the connection may still have filled or copied unsent
    /// (`limits.max_generated_bytes`).
    pub(crate) allowance: Allowance,
    /// Why the client can no longer be written to, once it cannot.
    broken: Option<Stop>,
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
    /// Persona-wide clock of the last connection start or first KEXINIT (only when the
    /// persona has idle-dependent delays).
    activity: Option<Arc<activity::Activity>>,
    /// Idle time of the server before the connection arrived (`None`: never active).
    idle_at_start: Option<Duration>,
    grace_disarmed: bool,
    /// The login grace time ran out before the client had authenticated.
    grace_expired: bool,
    /// Drawn for this connection within `timeouts.login_grace_jitter_ms`.
    grace_extra_ms: u64,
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
        let grace_extra_ms = match persona.timeouts.login_grace_jitter_ms {
            0 => 0,
            jitter => crate::rng::uniform(env.as_ref(), 0, jitter.saturating_sub(1)),
        };
        let id = &persona.identification;
        let activity = (id.delay_after_idle.is_some() || id.kexinit_delay_after_idle.is_some())
            .then(|| activity::Activity::for_persona(&persona));
        let idle_at_start = activity.as_ref().and_then(|a| a.touch(now));
        let (out_tx, out_rx) = mpsc::channel(64);
        let uploads = crate::UploadBudget::new(persona.limits.max_buffered_uploads);
        let listings = crate::UploadBudget::new(persona.limits.max_buffered_listings);
        let allowance = Allowance::new(persona.limits.max_generated_bytes);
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
            current_msg: 0,
            current_channel: None,
            client_host_key_algorithms: Vec::new(),
            client_software: String::new(),
            client_extensions: Vec::new(),
            forwards: Vec::new(),
            sockets: Vec::new(),
            refused_captured: 0,
            refused_targets: 0,
            unrecorded_targets: 0,
            recorded_sockets: 0,
            unrecorded_sockets: 0,
            allowance,
            broken: None,
            held_numbers: BTreeSet::new(),
            listeners: Vec::new(),
            uploads,
            listings,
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
            activity,
            idle_at_start,
            grace_disarmed: false,
            grace_expired: false,
            grace_extra_ms,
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
        self.report_unfinished_auth();
        let targets = "direct-tcpip targets refused at a channel limit";
        for (count, what) in [
            (self.unrecorded_targets, targets),
            (self.unrecorded_sockets, "socket paths"),
        ] {
            if count > 0 {
                self.emit(SshEvent::Anomaly {
                    kind: AnomalyKind::ResourceLimit,
                    detail: format!("{count} more {what} were not recorded"),
                });
            }
        }
        // Best effort: whatever is queued (a DISCONNECT, a line) goes out before closing.
        let _ = self.flush().await;
        let stall = Duration::from_millis(self.persona.limits.write_stall_ms.min(5_000));
        let _ = tokio::time::timeout(stall, self.io.shutdown()).await;
        self.end_programs().await;
        self.summary.bytes_in = self.dec.bytes;
        self.summary.bytes_out = self.enc.bytes;
        self.summary.admission = if self.auth.authenticated.is_some() {
            Outcome::Authenticated
        } else if self.grace_expired {
            Outcome::GraceExceeded
        } else if self.auth.attempted {
            Outcome::AuthFailed
        } else {
            Outcome::NoAuth
        };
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

    /// Writes queued bytes to the stream. Once the connection is set up, a failure does not
    /// stop what is being handled: it is noted in `broken`, further output is thrown away
    /// and the main loop ends the connection when it has handled what was received.
    pub(crate) async fn flush(&mut self) -> Flow {
        if self.broken.is_some() {
            self.out.clear();
            return Ok(());
        }
        match self.write_out().await {
            Err(stop) if self.phase == Phase::Binary => {
                self.broken = Some(stop);
                Ok(())
            }
            other => other,
        }
    }

    async fn write_out(&mut self) -> Flow {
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

    /// Expands placeholders in a persona text, in one pass (values are never re-expanded).
    pub(crate) fn render(&self, text: &str, detail: &str) -> String {
        let lossy = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
        let value = |name: &str| -> Option<String> {
            Some(match name {
                "user" => self.auth.last_user.clone().unwrap_or_default(),
                "service" => self.auth.last_service.clone().unwrap_or_default(),
                "old_user" => self.auth.first.as_ref().map(|(u, _)| lossy(u))?,
                "old_service" => self.auth.first.as_ref().map(|(_, s)| lossy(s))?,
                "peer_ip" => self.conn.peer.ip().to_string(),
                "peer_port" => self.conn.peer.port().to_string(),
                "local_ip" => self.conn.local.ip().to_string(),
                "local_port" => self.conn.local.port().to_string(),
                "detail" => detail.to_owned(),
                "msg_type" => self.current_msg.to_string(),
                "seqnr" => self.current_seq.to_string(),
                "channel_id" => self.current_channel.map(|c| c.to_string())?,
                _ => return None,
            })
        };
        let mut out = String::with_capacity(text.len());
        let mut rest = text;
        while let Some(open) = rest.find('{') {
            let (head, tail) = rest.split_at(open);
            out.push_str(head);
            let name_end = tail.find('}');
            match name_end.and_then(|e| tail.get(1..e).map(|n| (e, n))) {
                Some((e, name)) if value(name).is_some() => {
                    out.push_str(&value(name).unwrap_or_default());
                    rest = tail.get(e.saturating_add(1)..).unwrap_or("");
                }
                _ => {
                    out.push('{');
                    rest = tail.get(1..).unwrap_or("");
                }
            }
        }
        out.push_str(rest);
        out
    }

    /// A delay drawn from `range` (microsecond resolution).
    /// `usual`, or the idle delay when the server had been idle for `idle` (`None`: never
    /// active) — certainly from `to_ms`, with a linearly rising probability from `from_ms`.
    fn after_idle(
        &self,
        usual: DelayRange,
        idle_delay: Option<IdleDelay>,
        idle: Option<Duration>,
    ) -> DelayRange {
        let Some(d) = idle_delay else {
            return usual;
        };
        let Some(idle) = idle else {
            return d.delay;
        };
        let idle_us = u64::try_from(idle.as_micros()).unwrap_or(u64::MAX);
        let from = d.from_ms.saturating_mul(1000);
        let to = d.to_ms.saturating_mul(1000);
        if idle_us < from {
            return usual;
        }
        if idle_us >= to {
            return d.delay;
        }
        // from <= idle < to: idle wins with probability (idle - from) / (to - from).
        let draw = crate::rng::uniform(self.env.as_ref(), from, to.saturating_sub(1));
        if draw < idle_us { d.delay } else { usual }
    }

    pub(crate) fn pick_duration(&self, range: DelayRange) -> Duration {
        let lo = range.min_ms.saturating_mul(1000);
        let hi = range.max_ms.saturating_mul(1000).max(lo);
        let env = self.env.as_ref();
        let us = match range.shape {
            DelayShape::Uniform => crate::rng::uniform(env, lo, hi),
            DelayShape::MeanOfThree => {
                let a = u128::from(crate::rng::uniform(env, lo, hi));
                let b = u128::from(crate::rng::uniform(env, lo, hi));
                let c = u128::from(crate::rng::uniform(env, lo, hi));
                u64::try_from((a + b + c) / 3).unwrap_or(hi)
            }
        };
        Duration::from_micros(us)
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

    /// A string as the reference reads it (`violations.embedded_nul`): one NUL at the end is
    /// not part of it, and a NUL anywhere else makes it unreadable, which `bad` remembers
    /// (the bytes then come back whole). `what` names the string in the anomaly that records a
    /// dropped NUL.
    pub(crate) fn c_string<'a>(&self, what: &str, raw: &'a [u8], bad: &mut bool) -> &'a [u8] {
        if self.persona.violations.embedded_nul.is_none() {
            return raw;
        }
        let text = raw.strip_suffix(&[0]).unwrap_or(raw);
        if text.contains(&0) {
            *bad = true;
            return raw;
        }
        if text.len() < raw.len() {
            self.emit(SshEvent::Anomaly {
                kind: AnomalyKind::MalformedMessage,
                detail: format!("NUL at the end of {what}"),
            });
        }
        text
    }

    /// Applies `violations.embedded_nul` after [`Session::c_string`] found one.
    pub(crate) async fn no_embedded_nul(&mut self, bad: bool, what: &str) -> Flow {
        match self.persona.violations.embedded_nul.clone() {
            Some(reaction) if bad => {
                let detail = format!("NUL inside {what}");
                self.react(AnomalyKind::MalformedMessage, reaction, detail)
                    .await
            }
            _ => Ok(()),
        }
    }

    /// Applies `violations.trailing_bytes` when a message goes on after its last field.
    pub(crate) async fn no_trailing_bytes(&mut self, what: &str, left: usize) -> Flow {
        match self.persona.violations.trailing_bytes.clone() {
            Some(reaction) if left > 0 => {
                let detail = format!("{left} bytes after {what}");
                self.react(AnomalyKind::MalformedMessage, reaction, detail)
                    .await
            }
            _ => Ok(()),
        }
    }

    /// Whether a NUL inside a string (`bad_nul`), or `left` bytes after the last field,
    /// will end the connection. What the message carried is then recorded before the
    /// reaction is applied.
    pub(crate) fn fault_ends(&self, bad_nul: bool, left: usize) -> bool {
        let v = &self.persona.violations;
        let ends = |r: &Option<Reaction>| r.as_ref().is_some_and(Reaction::ends_connection);
        (bad_nul && ends(&v.embedded_nul)) || (left > 0 && ends(&v.trailing_bytes))
    }

    /// The reaction to bytes after the last field of message number `m`.
    pub(crate) fn trailing_reaction(&self, m: u8) -> Option<&Reaction> {
        let v = &self.persona.violations;
        v.trailing_bytes_by_message
            .get(&m)
            .or(v.trailing_bytes.as_ref())
    }

    /// As [`Self::no_trailing_bytes`], for a message whose number may have its own
    /// reaction.
    pub(crate) async fn no_trailing_bytes_after(&mut self, m: u8, left: usize) -> Flow {
        match self.trailing_reaction(m).cloned() {
            Some(reaction) if left > 0 => {
                let detail = format!("{left} bytes after message {m}");
                self.react(AnomalyKind::MalformedMessage, reaction, detail)
                    .await
            }
            _ => Ok(()),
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
            let id = &self.persona.identification;
            let range = self.after_idle(id.delay, id.delay_after_idle, self.idle_at_start);
            pause(self.pick_duration(range)).await;
            self.queue_identification();
            if kexinit_timing == KexInitTiming::WithIdentification {
                self.send_kexinit()?;
            }
            self.flush().await?;
        }
        let limit = self.persona.limits.max_identification_line;
        let deadline = match self.persona.timeouts.identification_ms {
            Some(ms) => after(self.started, ms),
            None => self.login_grace(),
        };
        let policy = self.persona.identification.client_line.clone();
        let mut pre_lines: Vec<Vec<u8>> = Vec::new();
        loop {
            if let Some((too_long, detail)) = line_problem(&self.inbuf, &policy) {
                let (kind, pick): (
                    AnomalyKind,
                    fn(&crate::persona::ViolationPolicy) -> &Reaction,
                ) = if too_long {
                    (AnomalyKind::IdentificationTooLong, |v| {
                        &v.identification_too_long
                    })
                } else {
                    (AnomalyKind::BadIdentification, |v| &v.bad_identification)
                };
                return self.violation(kind, pick, detail).await.and(Err(Stop(
                    EndReason::ServerClosed {
                        reason: "bad identification".into(),
                    },
                )));
            }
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
            let (mut proto, software, comments) = split_identification(&lossy);
            self.client_software = lossy
                .strip_prefix("SSH-")
                .and_then(|r| r.split_once('-'))
                .map(|(_, s)| s.to_owned())
                .unwrap_or_default();
            self.emit(SshEvent::ClientIdentification {
                raw: text.clone(),
                text: lossy.clone(),
                proto_version: proto.clone(),
                software_version: software.clone(),
                comments,
                pre_lines,
                crlf,
            });
            self.summary.client_identification = Some(lossy.clone());
            let parsed = if policy.numeric_version {
                parse_numeric_identification(&text).map(|(major, minor)| format!("{major}.{minor}"))
            } else {
                Some(proto.clone())
            };
            let malformed = parsed.is_none() || (policy.require_software && software.is_empty());
            if malformed {
                return self
                    .violation(
                        AnomalyKind::BadIdentification,
                        |v| &v.bad_identification,
                        lossy,
                    )
                    .await
                    .and(Err(Stop(EndReason::ServerClosed {
                        reason: "bad identification".into(),
                    })));
            }
            if let Some(p) = parsed {
                proto = p;
            }
            if !self
                .persona
                .identification
                .accepted_client_versions
                .iter()
                .any(|v| wildcard_match(v, &proto))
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
            if self
                .persona
                .identification
                .refused_client_software
                .iter()
                .any(|p| wildcard_match(p, &self.client_software))
            {
                return self
                    .react(
                        AnomalyKind::BadIdentification,
                        Reaction::Close,
                        format!("refused client software {}", self.client_software),
                    )
                    .await;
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
            let idle = self.activity.as_ref().and_then(|a| a.touch(Instant::now()));
            let id = &self.persona.identification;
            let range = self.after_idle(id.kexinit_delay, id.kexinit_delay_after_idle, idle);
            let wait = self.pick_duration(range);
            if !wait.is_zero() {
                self.flush().await?;
                pause(wait).await;
            }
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
                    self.grace_expired |= self.login_grace().is_some_and(|at| Instant::now() >= at);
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

    /// When authentication must have succeeded by.
    fn login_grace(&self) -> Option<Instant> {
        let ms = self.persona.timeouts.login_grace_ms?;
        after(self.started, ms.saturating_add(self.grace_extra_ms))
    }

    /// Whether message `m`, which nothing waits for, ends the connection
    /// (`auth.close_on_stray_messages`).
    fn closes_as_stray(&self, m: u8) -> bool {
        self.auth.authenticated.is_none()
            && self.auth.requests > 0
            && self.persona.auth.close_on_stray_messages.contains(&m)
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
            consider(self.login_grace());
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
            if let Some(stop) = self.broken.clone() {
                self.take_the_rest().await?;
                return Err(stop);
            }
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
                Backend(Option<(ChannelTag, Option<ExitStatus>)>),
                Forwarded(usize, Option<crate::forward::ForwardedConnection>),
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
                (i, c) = channels::next_forwarded(&mut self.listeners),
                    if !self.listeners.is_empty() && can_output => Ev::Forwarded(i, c),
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
                Ev::Consumed => {
                    self.send_window_adjusts()?;
                    self.end_broken_programs().await?;
                }
                Ev::Backend(Some((channel, status))) => self.backend_finished(channel, status)?,
                Ev::Backend(None) => {}
                Ev::Forwarded(i, Some(c)) => self.open_forwarded(i, c)?,
                Ev::Forwarded(i, None) => {
                    if i < self.listeners.len() {
                        self.listeners.remove(i);
                    }
                }
                Ev::Timer => self.on_timer().await?,
            }
        }
    }

    /// Handles what the client had sent when it stopped taking anything: what has arrived
    /// and what arrives at once, up to [`REST_BYTES`] and `limits.close_grace_ms`.
    async fn take_the_rest(&mut self) -> Flow {
        let deadline = after(Instant::now(), self.persona.limits.close_grace_ms);
        let mut left = REST_BYTES;
        loop {
            self.process_input().await?;
            let Some(deadline) = deadline.filter(|_| left > 0) else {
                return Ok(());
            };
            self.inbuf.reserve(16_384);
            let read = self.io.read_buf(&mut self.inbuf);
            match tokio::time::timeout_at(deadline, read).await {
                Ok(Ok(n)) if n > 0 => left = left.saturating_sub(n),
                _ => return Ok(()),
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
                        DecodeError::BadPadding(n) if n < 4 => (
                            AnomalyKind::BadPadding,
                            |v| v.short_padding.as_ref().unwrap_or(&v.bad_padding),
                            n.to_string(),
                        ),
                        DecodeError::BadPadding(n) => {
                            (AnomalyKind::BadPadding, |v| &v.bad_padding, n.to_string())
                        }
                        DecodeError::Mac => (AnomalyKind::MacError, |v| &v.mac_error, "MAC".into()),
                        DecodeError::Compression => (
                            AnomalyKind::CompressionError,
                            |v| &v.compression_error,
                            "decompression".into(),
                        ),
                    };
                    let read_on = match kind {
                        AnomalyKind::MacError => self.persona.violations.read_on_mac_error,
                        AnomalyKind::BadPacketLength => self.persona.violations.read_on_bad_length,
                        _ => None,
                    };
                    if let Some(ro) = read_on {
                        self.read_on(ro).await;
                    }
                    self.violation(kind, pick, detail).await?;
                    // The stream cannot be resynchronised after a framing error.
                    return Err(Stop(EndReason::ServerClosed {
                        reason: format!("{kind:?}"),
                    }));
                }
            }
        }
    }

    /// Reads and discards client bytes until `ro.bytes` have arrived since the start of the
    /// offending packet (what is buffered counts), the client closes, or `ro.max_ms` passes.
    async fn read_on(&mut self, ro: crate::persona::ReadOn) {
        let mut seen = u64::try_from(self.inbuf.len()).unwrap_or(u64::MAX);
        self.inbuf.clear();
        let deadline = after(Instant::now(), ro.max_ms);
        while seen < ro.bytes {
            self.inbuf.reserve(16_384);
            let read = self.io.read_buf(&mut self.inbuf);
            let n = match deadline {
                Some(d) => match tokio::time::timeout_at(d, read).await {
                    Ok(Ok(n)) => n,
                    _ => break,
                },
                None => match read.await {
                    Ok(n) => n,
                    Err(_) => break,
                },
            };
            if n == 0 {
                break;
            }
            seen = seen.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
            self.inbuf.clear();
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
        self.current_msg = m;
        if let Some(reaction) = self.persona.violations.refused_messages.get(&m).cloned() {
            return self
                .react(
                    AnomalyKind::UnknownMessage,
                    reaction,
                    format!("message {m}"),
                )
                .await;
        }
        let is_kex_msg = m == msg::KEXINIT || m == msg::NEWKEYS || (30..=49).contains(&m);
        if !self.seen_first_kexinit && m != msg::KEXINIT {
            self.packets_before_kexinit = self.packets_before_kexinit.saturating_add(1);
        }
        let strict_initial = self.strict && !self.first_kex_done;
        // During a re-key the reference answers no ping.
        let serving_kex = self.persona.rekey.serve_during_kex && self.first_kex_done;
        let in_kex = self.out_kex_active || self.kex.client_in_kex();
        if let Some(ping) = self.persona.transport.ping.clone()
            && (m == ping.request || m == ping.reply)
            && !strict_initial
        {
            if serving_kex && in_kex {
                return Ok(());
            }
            return self.on_ping(&ping, &payload).await;
        }
        if !self.first_kex_done
            && !(1..=49).contains(&m)
            && let Some(reaction) = self.persona.violations.non_transport_before_kex.clone()
        {
            return self
                .react(
                    AnomalyKind::UnexpectedMessage,
                    reaction,
                    format!("message {m} before key exchange"),
                )
                .await;
        }
        // The client's wrong guess (RFC 4253 §7). DISCONNECT, IGNORE, UNIMPLEMENTED and DEBUG may
        // come at any time and are not the guess, except where strict key exchange forbids them.
        let any_time = if strict_initial {
            msg::DISCONNECT..=msg::DISCONNECT
        } else {
            msg::DISCONNECT..=msg::DEBUG
        };
        if !any_time.contains(&m)
            && let KexState::Negotiated(ctx) = &mut self.kex
            && ctx.take_ignore_next()
        {
            return Ok(());
        }
        if strict_initial && !is_kex_msg && m != msg::DISCONNECT {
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
            _ if self.kex.client_in_kex() && !serving_kex => {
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
            msg::EXT_INFO => self.on_client_ext_info(&payload).await,
            msg::USERAUTH_REQUEST => self.on_userauth_request(payload).await,
            msg::USERAUTH_INFO_RESPONSE
                if self.auth.kbd_pending.is_some()
                    || self.auth.gss_pending.is_some()
                    || !self.closes_as_stray(m) =>
            {
                self.on_info_response(payload).await
            }
            msg::USERAUTH_GSSAPI_ERRTOK if self.auth.gss_pending.is_some() => {
                // RFC 4462 §3.9: the client's last word on the attempt, never answered.
                self.on_gssapi_error_token(&payload);
                Ok(())
            }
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
            _ if self.closes_as_stray(m) => {
                self.react(
                    AnomalyKind::UnexpectedMessage,
                    Reaction::Close,
                    format!("message {m} that no authentication exchange asked for"),
                )
                .await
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

    async fn on_client_ext_info(&mut self, payload: &[u8]) -> Flow {
        let policy = &self.persona.ext_info;
        let max = policy.client_max_extensions;
        let past = policy.client_only_before_service
            && (self.auth.service_accepted || self.auth.authenticated.is_some());
        let mut r = Reader::new(payload);
        let _ = r.u8();
        let count = r.u32();
        let too_many = max.is_some_and(|max| count.as_ref().is_ok_and(|n| *n > max));
        let mut extensions = Vec::new();
        let mut readable = count.is_ok();
        // Every announced entry is read, as far as the payload goes; 64 are kept.
        for _ in 0..count.unwrap_or(0) {
            let (Ok(n), Ok(v)) = (r.string(), r.string()) else {
                readable = false;
                break;
            };
            if extensions.len() < 64 {
                let text = |b| String::from_utf8_lossy(b).into_owned();
                extensions.push((text(n), text(v)));
            }
        }
        // Names that are not to be taken up are recorded all the same.
        if !(past || too_many) {
            self.client_extensions = extensions.iter().map(|(n, _)| n.clone()).collect();
        }
        self.emit(SshEvent::ClientExtInfo { extensions });
        if past || too_many {
            return self
                .violation(
                    AnomalyKind::UnexpectedMessage,
                    |v| &v.unexpected_message,
                    "EXT_INFO not read",
                )
                .await;
        }
        if !readable {
            return self
                .violation(
                    AnomalyKind::MalformedMessage,
                    |v| &v.malformed_message,
                    "EXT_INFO",
                )
                .await;
        }
        self.no_trailing_bytes_after(msg::EXT_INFO, r.remaining())
            .await
    }

    /// `ping@openssh.com`: PONG echoes the PING's string when the persona allows it now.
    async fn on_ping(&mut self, ping: &crate::persona::PingPolicy, payload: &[u8]) -> Flow {
        if payload.first() != Some(&ping.request) {
            return Ok(()); // A PONG from the client.
        }
        let mut r = Reader::new(payload);
        let _ = r.u8();
        let Ok(data) = r.string() else {
            return self
                .violation(
                    AnomalyKind::MalformedMessage,
                    |v| &v.malformed_message,
                    "PING",
                )
                .await;
        };
        let in_kex = !matches!(self.kex, KexState::Idle) || self.out_kex_active;
        let authenticated = self.auth.authenticated.is_some();
        if (authenticated || ping.before_auth) && (!in_kex || ping.during_kex) {
            let mut w = Writer::message(ping.reply);
            w.string(data);
            self.send(w.into_vec())?;
        }
        Ok(())
    }

    // -----------------------------------------------------------------------------------
    // Timers
    // -----------------------------------------------------------------------------------

    async fn on_timer(&mut self) -> Flow {
        let now = Instant::now();
        let t = self.persona.timeouts.clone();
        if self.auth.authenticated.is_none()
            && !self.grace_disarmed
            && let Some(at) = self.login_grace()
            && now >= at
        {
            self.grace_disarmed = true;
            self.grace_expired = true;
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

/// What is still read from a client that no longer takes anything.
const REST_BYTES: usize = 8 << 20;

/// How long before a deadline [`pause`] stops trusting the timer and finishes by yielding.
const TIMER_LEAD: Duration = Duration::from_millis(2);

/// Sleeps for `d` (a free function so that no borrow of the session spans the await).
///
/// The tokio timer rounds deadlines up to the next millisecond and the driver wakes late, so
/// a plain sleep of a few milliseconds lands 1–3 ms after the deadline: enough to separate the
/// engine from the product it imitates. The timer is used up to [`TIMER_LEAD`] before the
/// deadline; the rest is spent yielding to other tasks until the real clock reaches it (at most
/// `TIMER_LEAD` of busy time per call). Under paused test time the final sleep advances the
/// virtual clock to the exact deadline.
pub(crate) async fn pause(d: Duration) {
    if d.is_zero() {
        return;
    }
    let Some(deadline) = Instant::now().checked_add(d) else {
        tokio::time::sleep(d).await;
        return;
    };
    if let Some(early) = deadline.checked_sub(TIMER_LEAD).filter(|_| d > TIMER_LEAD) {
        tokio::time::sleep_until(early).await;
    }
    let remaining = deadline.saturating_duration_since(Instant::now());
    let now = std::time::Instant::now();
    let until = now.checked_add(remaining).unwrap_or(now);
    while std::time::Instant::now() < until {
        tokio::task::yield_now().await;
    }
    if Instant::now() < deadline {
        tokio::time::sleep_until(deadline).await;
    }
}

/// Checks what has arrived of the current client line against `policy`, byte by byte as a
/// reader that consumes one byte at a time would: `Some((too_long, detail))` at the first
/// problem.
fn line_problem(buf: &[u8], policy: &ClientLinePolicy) -> Option<(bool, String)> {
    let mut content = 0usize;
    let mut bytes = buf.iter().enumerate().peekable();
    while let Some((i, &b)) = bytes.next() {
        match b {
            b'\n' => return None,
            b'\r' => match bytes.peek() {
                Some((_, b'\n')) | None => {}
                Some(_) if policy.reject_bare_cr => {
                    return Some((false, format!("CR not followed by LF at byte {i}")));
                }
                Some(_) => content = content.saturating_add(1),
            },
            0 if policy.reject_nul => return Some((false, format!("NUL at byte {i}"))),
            _ => content = content.saturating_add(1),
        }
        if policy.max_content_length.is_some_and(|max| content > max) {
            return Some((true, format!("line longer than {content} bytes")));
        }
    }
    None
}

/// `sscanf(line, "SSH-%d.%d-%[^\n]")`: protocol major and minor when the line parses.
fn parse_numeric_identification(line: &[u8]) -> Option<(i64, i64)> {
    fn int(b: &[u8], i: &mut usize) -> Option<i64> {
        while b
            .get(*i)
            .is_some_and(|c| matches!(c, b' ' | b'\t' | 0x0b | 0x0c | b'\r'))
        {
            *i = i.saturating_add(1);
        }
        let negative = match b.get(*i) {
            Some(b'-') => {
                *i = i.saturating_add(1);
                true
            }
            Some(b'+') => {
                *i = i.saturating_add(1);
                false
            }
            _ => false,
        };
        let start = *i;
        let mut v: i64 = 0;
        while let Some(d) = b.get(*i).filter(|c| c.is_ascii_digit()) {
            v = v.saturating_mul(10).saturating_add(i64::from(d - b'0'));
            *i = i.saturating_add(1);
        }
        (*i > start).then_some(if negative { v.saturating_neg() } else { v })
    }
    let rest = line.strip_prefix(b"SSH-")?;
    let mut i = 0usize;
    let major = int(rest, &mut i)?;
    (rest.get(i) == Some(&b'.')).then_some(())?;
    i = i.saturating_add(1);
    let minor = int(rest, &mut i)?;
    (rest.get(i) == Some(&b'-')).then_some(())?;
    let software = rest.get(i.saturating_add(1)..)?;
    (!software.is_empty() && software.first() != Some(&b'\n')).then_some((major, minor))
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

    #[test]
    fn numeric_identification() {
        let p = |s: &str| parse_numeric_identification(s.as_bytes());
        assert_eq!(p("SSH-2.0-OpenSSH_10.0"), Some((2, 0)));
        assert_eq!(p("SSH-1.99-x y"), Some((1, 99)));
        assert_eq!(p("SSH- +2.5-x"), Some((2, 5)));
        assert_eq!(p("SSH-02.0-x"), Some((2, 0)));
        assert_eq!(p("SSH-2.0-"), None);
        assert_eq!(p("SSH-2.0"), None);
        assert_eq!(p("SSH-2-x"), None);
        assert_eq!(p("SSH-a.b-x"), None);
        assert_eq!(p("SSH-"), None);
        assert_eq!(p("SSH-99999999999999999999999.0-x"), Some((i64::MAX, 0)));
    }

    #[test]
    fn line_problems() {
        let strict = ClientLinePolicy {
            reject_nul: true,
            reject_bare_cr: true,
            numeric_version: true,
            require_software: true,
            max_content_length: Some(8),
        };
        assert_eq!(line_problem(b"SSH-2.0\r\n", &strict), None);
        assert_eq!(line_problem(b"SSH-2.0\r", &strict), None);
        assert!(matches!(line_problem(b"SSH\0", &strict), Some((false, _))));
        assert!(matches!(line_problem(b"SSH\rX", &strict), Some((false, _))));
        assert!(matches!(
            line_problem(b"123456789", &strict),
            Some((true, _))
        ));
        assert_eq!(line_problem(b"12345678\r\n", &strict), None);
        assert_eq!(
            line_problem(b"SSH\0\rX", &ClientLinePolicy::default()),
            None
        );
    }
}
