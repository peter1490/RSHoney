//! The established connection: application data over the persona's record layer, and the
//! post-handshake messages the persona answers (KeyUpdate, heartbeat, renegotiation).

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker, ready};
use std::time::{Duration, SystemTime};

use bytes::{Buf, BytesMut};
use rsh_base::{ConnInfo, Env, TlsSummary};
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::codes::{CipherSuite, alert, content, hs, level};
use crate::conn::{Conn, Fail, Msg};
use crate::crypto::{Drbg, hkdf_expand_label};
use crate::hello::ClientHelloInfo;
use crate::hexser;
use crate::identity::ServerIdentity;
use crate::negotiate as neg;
use crate::persona::{
    HeartbeatRule, KeyUpdateReply, PostHandshakeRules, Reaction, Reactions, RenegotiationPolicy,
    TlsPersona,
};
use crate::record::{DirState, RecordError};
use crate::server::{Established, Tls13Keys};
use crate::session::SessionCache;
use crate::tls12::{Ctx, Out, RenegBinding, Server12};
use crate::tls13::traffic_state;
use crate::upgrader::TlsObserver;

/// How a client-initiated renegotiation ended.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum RenegotiationOutcome {
    /// The persona refused it (`post_handshake.renegotiation` was applied).
    Refused {
        /// Why: `policy`, `insecure` (no RFC 5746 binding) or `limit`.
        reason: String,
    },
    /// The new handshake completed.
    Completed {
        /// Cipher suite of the new handshake.
        cipher_suite: CipherSuite,
        /// It resumed a cached session.
        resumed: bool,
        /// RFC 5746 secure renegotiation holds after it.
        secure: bool,
    },
    /// It failed; the connection was closed after the persona's reaction.
    Failed {
        /// What went wrong.
        reason: String,
    },
}

/// One renegotiation attempt, for telemetry.
#[derive(Clone, Debug, Serialize)]
pub struct RenegotiationEvent {
    /// The renegotiation ClientHello as a handshake message (header included). The observer
    /// gets all of it; the copy a stream keeps is cut where the connection's
    /// [`MAX_EVENT_BYTES`] end.
    #[serde(with = "hexser::bytes")]
    pub client_hello_raw: Vec<u8>,
    /// Its parsed fields, when it parsed (and, on a stream's copy, was not cut).
    pub client_hello: Option<Box<ClientHelloInfo>>,
    /// The hello answers a `HelloRequest` of ours (`post_handshake.hello_request`).
    pub server_requested: bool,
    /// How it ended (a completed one is reported when its Finished verified).
    #[serde(flatten)]
    pub outcome: RenegotiationOutcome,
}

/// Renegotiation events kept on a stream (later ones are still reported to the observer).
const MAX_EVENTS: usize = 32;

/// ClientHello bytes a stream keeps, those of all its events together. The client chooses how
/// long a hello is and may send one refused hello after another on one connection.
pub const MAX_EVENT_BYTES: usize = 16 * 1024;

/// Time and randomness for a renegotiation when the handshake only had a borrowed
/// [`Env`]: a generator seeded from that environment, and its clock at the end of the
/// handshake advanced by the elapsed (tokio) monotonic time.
pub(crate) struct DerivedEnv {
    drbg: Mutex<Drbg>,
    wall: SystemTime,
    mono: Duration,
    origin: tokio::time::Instant,
}

impl DerivedEnv {
    pub(crate) fn from_env(env: &dyn Env) -> Self {
        Self {
            drbg: Mutex::new(Drbg::from_env(env)),
            wall: env.now(),
            mono: env.monotonic(),
            origin: tokio::time::Instant::now(),
        }
    }
}

impl Env for DerivedEnv {
    fn now(&self) -> SystemTime {
        let elapsed = self.origin.elapsed();
        self.wall.checked_add(elapsed).unwrap_or(self.wall)
    }

    fn monotonic(&self) -> Duration {
        self.mono.saturating_add(self.origin.elapsed())
    }

    fn fill_random(&self, buf: &mut [u8]) {
        self.drbg
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .fill(buf);
    }
}

/// What a stream needs to perform a renegotiation.
pub(crate) struct RenegCtx {
    pub persona: Arc<TlsPersona>,
    pub identity: Arc<ServerIdentity>,
    pub env: Arc<dyn Env>,
    pub cache: Option<Arc<SessionCache>>,
}

/// Post-handshake context handed to a stream.
pub(crate) struct StreamCtx {
    /// Present when the persona may accept client renegotiation (TLS ≤ 1.2).
    pub reneg: Option<RenegCtx>,
    /// Receiver of post-handshake events.
    pub observer: Option<(Arc<dyn TlsObserver>, ConnInfo)>,
}

/// Renegotiation state of a TLS ≤ 1.2 stream.
struct Reneg {
    ctx: Option<RenegCtx>,
    binding: RenegBinding,
    count: u32,
    machine: Option<Server12>,
    /// The ClientHello of the renegotiation in progress.
    hello: Option<(Vec<u8>, Box<ClientHelloInfo>)>,
    /// Our `HelloRequest` is yet to be sent, after this many client bytes.
    request_after: Option<u64>,
    /// It was sent and not yet answered.
    requested: bool,
    /// Application bytes received so far.
    client_bytes: u64,
}

/// Limits carried over from the persona.
#[derive(Clone, Copy, Debug)]
struct StreamLimits {
    max_record_len: usize,
    max_handshake_message: usize,
    max_warnings: u32,
    max_empty: u32,
    max_queued: usize,
}

/// Which half of the stream is polling the transport's write side.
#[derive(Clone, Copy, Debug)]
enum Side {
    Read,
    Write,
}

/// Both halves of a stream write to the transport (post-handshake replies come from the
/// reading half), but a transport remembers only the last task that asked to be woken. It is
/// given this instead, which wakes every half that is waiting.
#[derive(Default)]
struct WriteWakers(Mutex<[Option<Waker>; 2]>);

impl WriteWakers {
    fn register(&self, side: Side, waker: &Waker) {
        let mut slots = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let [read, write] = &mut *slots;
        let slot = match side {
            Side::Read => read,
            Side::Write => write,
        };
        *slot = Some(waker.clone());
    }
}

impl Wake for WriteWakers {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        // Taken out first: a waker may poll the stream at once.
        let waiting = std::mem::take(&mut *self.0.lock().unwrap_or_else(|e| e.into_inner()));
        waiting.into_iter().flatten().for_each(Waker::wake);
    }
}

/// A TLS connection after the handshake. Reads return decrypted application data; writes are
/// fragmented and protected as the persona dictates.
pub struct TlsStream<S> {
    io: S,
    rbuf: BytesMut,
    plain: BytesMut,
    out: BytesMut,
    hs_buf: Vec<u8>,
    read: DirState,
    write: DirState,
    version: u16,
    tls13: Option<Tls13Keys>,
    max_fragment: usize,
    rules: PostHandshakeRules,
    reactions: Reactions,
    limits: StreamLimits,
    drbg: Drbg,
    read_closed: bool,
    write_closed: bool,
    /// The peer has ended its side, by `close_notify` or by the end of its stream.
    peer_ended: bool,
    /// The peer asked for new keys: the `KeyUpdate` goes before the next data written.
    key_update_due: bool,
    failed: Option<String>,
    warnings: u32,
    empty: u32,
    summary: TlsSummary,
    reneg: Reneg,
    events: Vec<RenegotiationEvent>,
    /// The `client_hello_raw` bytes `events` holds.
    event_bytes: usize,
    observer: Option<(Arc<dyn TlsObserver>, ConnInfo)>,
    max_renegotiations: u32,
    hs_fragment: usize,
    coalesce: bool,
    pending_hs: Vec<Vec<u8>>,
    /// The read path queued a reply that the transport has not yet taken and flushed.
    reply_pending: bool,
    /// Who waits for the transport to accept output.
    writers: Arc<WriteWakers>,
}

impl<S> std::fmt::Debug for TlsStream<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsStream")
            .field("summary", &self.summary)
            .finish_non_exhaustive()
    }
}

/// An error raised while processing incoming records.
struct StreamFail {
    message: String,
    /// Alert to send, if any.
    alert: Option<(u8, u8)>,
}

impl<S: rsh_base::Io> TlsStream<S> {
    pub(crate) fn new(
        conn: Conn<'_, S>,
        est: Established,
        summary: TlsSummary,
        ctx: StreamCtx,
    ) -> Self {
        let persona = conn.persona;
        let drbg = Drbg::from_env(conn.env);
        let limits = StreamLimits {
            max_record_len: usize::from(persona.limits.max_record_len),
            max_handshake_message: usize::try_from(persona.limits.max_handshake_message)
                .unwrap_or(usize::MAX),
            max_warnings: persona.limits.max_warning_alerts,
            max_empty: persona.limits.max_empty_records,
            max_queued: usize::try_from(persona.limits.max_queued_output).unwrap_or(usize::MAX),
        };
        let mut rbuf = BytesMut::new();
        rbuf.extend_from_slice(&conn.rbuf);
        let reneg = Reneg {
            ctx: ctx.reneg,
            binding: RenegBinding {
                secure: est.secure_renegotiation,
                client_verify: est.client_verify,
                server_verify: est.server_verify,
            },
            count: 0,
            machine: None,
            hello: None,
            request_after: persona
                .post_handshake
                .hello_request
                .map(|r| r.after_client_bytes),
            requested: false,
            client_bytes: 0,
        };
        Self {
            reneg,
            events: Vec::new(),
            event_bytes: 0,
            observer: ctx.observer,
            max_renegotiations: persona.limits.max_renegotiations,
            hs_fragment: conn.handshake_fragment(true),
            coalesce: persona.records.coalesce_handshake,
            pending_hs: Vec::new(),
            rules: persona.post_handshake.clone(),
            reactions: persona.reactions.clone(),
            io: conn.io,
            rbuf,
            plain: BytesMut::new(),
            out: BytesMut::new(),
            hs_buf: conn.hs_buf,
            read: conn.read,
            write: conn.write,
            version: est.version,
            tls13: est.tls13,
            max_fragment: est.max_fragment.clamp(1, crate::record::MAX_PLAINTEXT),
            limits,
            drbg,
            read_closed: false,
            write_closed: false,
            peer_ended: false,
            key_update_due: false,
            failed: None,
            warnings: 0,
            empty: 0,
            summary,
            reply_pending: false,
            writers: Arc::default(),
        }
    }
}

impl<S> Drop for TlsStream<S> {
    /// An application may give a connection up without reading to its end.
    fn drop(&mut self) {
        self.abandon_renegotiation("connection dropped during the renegotiation");
    }
}

impl<S> TlsStream<S> {
    /// Negotiated parameters.
    pub fn summary(&self) -> &TlsSummary {
        &self.summary
    }

    /// The underlying transport.
    pub fn get_ref(&self) -> &S {
        &self.io
    }

    /// The underlying transport, mutably. Writing to it directly corrupts the TLS stream.
    pub fn get_mut(&mut self) -> &mut S {
        &mut self.io
    }

    /// Client-initiated renegotiation attempts seen so far. At most 32 are kept, with
    /// [`MAX_EVENT_BYTES`] of hello between them.
    pub fn renegotiations(&self) -> &[RenegotiationEvent] {
        &self.events
    }

    /// Number of renegotiations that completed on this connection.
    pub fn renegotiation_count(&self) -> u32 {
        self.reneg.count
    }

    fn seal(&mut self, ctype: u8, data: &[u8]) -> Result<(), RecordError> {
        let drbg = &mut self.drbg;
        let rec = self
            .write
            .seal_record(ctype, self.version, data, &mut |b| drbg.fill(b))?;
        self.out.extend_from_slice(&rec);
        Ok(())
    }

    fn reaction_fail(&self, reaction: &Reaction, message: &str) -> StreamFail {
        let alert = match reaction {
            Reaction::Alert {
                level: l,
                description,
                ..
            } => Some((*l, description.0)),
            _ => None,
        };
        StreamFail {
            message: message.to_owned(),
            alert,
        }
    }

    /// Fails as `rule` says, when the persona has one that does not say to carry on.
    fn rule(&self, rule: &Option<Reaction>, message: &str) -> Result<(), StreamFail> {
        match rule {
            Some(r) if *r != Reaction::Continue => Err(self.reaction_fail(r, message)),
            _ => Ok(()),
        }
    }

    /// Processes one complete buffered record, if there is one. `Ok(false)`: need more bytes.
    fn process_record(&mut self) -> Result<bool, StreamFail> {
        let Some(&[ctype, vmaj, vmin, l0, l1]) = self.rbuf.get(..5) else {
            return Ok(false);
        };
        let len = usize::from(u16::from_be_bytes([l0, l1]));
        let known = (content::CHANGE_CIPHER_SPEC..=content::HEARTBEAT).contains(&ctype);
        // Judged by the header, before the type and before the record is opened.
        let version = u16::from_be_bytes([vmaj, vmin]);
        if self.version <= 0x0303 && version != self.version {
            self.rule(
                &self.reactions.established_record_version,
                "record version changed",
            )?;
        }
        if !known || vmaj != 3 {
            if vmaj == 3 {
                self.rule(&self.reactions.unknown_record_type, "unknown record type")?;
            }
            return Err(self.reaction_fail(&self.reactions.bad_record.clone(), "bad record header"));
        }
        if len > self.limits.max_record_len {
            return Err(
                self.reaction_fail(&self.reactions.record_overflow.clone(), "record too long")
            );
        }
        let total = len.saturating_add(5);
        if self.rbuf.len() < total {
            return Ok(false);
        }
        let record = self.rbuf.split_to(total);
        let body = record.get(5..).unwrap_or(&[]);
        let renegotiating = self.reneg.machine.is_some();
        if ctype == content::CHANGE_CIPHER_SPEC && !renegotiating {
            return Err(self.reaction_fail(
                &self.reactions.unexpected_message.clone(),
                "ChangeCipherSpec after handshake",
            ));
        }
        if self.version >= 0x0304 && ctype != content::APPLICATION_DATA {
            self.rule(&self.reactions.tls13_plaintext_record, "unprotected record")?;
        }
        let (inner, data) = match self.read.open_record(ctype, version, body) {
            Ok(v) => v,
            Err(RecordError::BadMac) => {
                return Err(
                    self.reaction_fail(&self.reactions.bad_record_mac.clone(), "bad record MAC")
                );
            }
            Err(RecordError::Overflow) => {
                return Err(self.reaction_fail(
                    &self.reactions.record_overflow.clone(),
                    "plaintext overflow",
                ));
            }
            Err(_) => {
                return Err(self.reaction_fail(&self.reactions.bad_record.clone(), "bad record"));
            }
        };
        // RFC 8446 §5.1: no other record type between the fragments of a message (RFC 5246
        // allows it in earlier versions).
        if self.version >= 0x0304 && !self.hs_buf.is_empty() && inner != content::HANDSHAKE {
            return Err(self.reaction_fail(
                &self.reactions.unexpected_message.clone(),
                "record inside a fragmented handshake message",
            ));
        }
        if data.is_empty() {
            if self.version >= 0x0304 && inner == content::HANDSHAKE {
                self.rule(
                    &self.reactions.tls13_empty_handshake_record,
                    "empty handshake record",
                )?;
            }
            self.empty = self.empty.saturating_add(1);
            if self.empty > self.limits.max_empty {
                return Err(self
                    .reaction_fail(&self.reactions.bad_record.clone(), "too many empty records"));
            }
            return Ok(true);
        }
        self.empty = 0;
        match inner {
            content::APPLICATION_DATA => {
                self.plain.extend_from_slice(&data);
                let len = u64::try_from(data.len()).unwrap_or(u64::MAX);
                self.reneg.client_bytes = self.reneg.client_bytes.saturating_add(len);
            }
            content::ALERT => self.on_alert(&data)?,
            content::HANDSHAKE => {
                if self.hs_buf.len().saturating_add(data.len())
                    > self.limits.max_handshake_message.saturating_add(4)
                {
                    return Err(self.reaction_fail(
                        &self.reactions.bad_record.clone(),
                        "handshake message too long",
                    ));
                }
                self.hs_buf.extend_from_slice(&data);
                self.drain_handshake()?;
            }
            content::HEARTBEAT => self.on_heartbeat(&data)?,
            content::CHANGE_CIPHER_SPEC => {
                // Only reached during a renegotiation (protected under the current keys).
                if data != [1] || !self.hs_buf.is_empty() {
                    return Err(self.reaction_fail(
                        &self.reactions.unexpected_message.clone(),
                        "malformed ChangeCipherSpec",
                    ));
                }
                self.reneg_message(Msg::Ccs)?;
            }
            _ => {
                return Err(self.reaction_fail(
                    &self.reactions.unexpected_message.clone(),
                    "unexpected content type",
                ));
            }
        }
        Ok(true)
    }

    fn on_alert(&mut self, data: &[u8]) -> Result<(), StreamFail> {
        let [lvl, desc] = data else {
            return Err(self.reaction_fail(&self.reactions.bad_record.clone(), "malformed alert"));
        };
        if *desc == 0 {
            self.abandon_renegotiation("close_notify during the renegotiation");
            self.read_closed = true;
            self.peer_ended = true;
            if self.rules.reply_close_notify && !self.write_closed {
                self.write_closed = true;
                let _ = self.seal(content::ALERT, &[level::WARNING, 0]);
            }
            return Ok(());
        }
        // no_renegotiation: the client declines our HelloRequest, or says so unasked.
        if *lvl == level::WARNING && *desc == 100 {
            if self.version < 0x0304 && !self.reneg.requested {
                self.rule(
                    &self.reactions.warning_no_renegotiation,
                    "unsolicited no_renegotiation",
                )?;
            }
            self.reneg.requested = false;
        }
        let mut ignored = *lvl == level::WARNING && self.version < 0x0304;
        if self.version >= 0x0304
            && *desc == alert::USER_CANCELED
            && let Some(reaction) = &self.reactions.tls13_user_canceled
        {
            if *reaction != Reaction::Continue {
                return Err(self.reaction_fail(reaction, "user_canceled"));
            }
            ignored = true;
        }
        if ignored {
            self.warnings = self.warnings.saturating_add(1);
            if self.warnings > self.limits.max_warnings {
                return Err(self.reaction_fail(
                    &self.reactions.bad_record.clone(),
                    "too many warning alerts",
                ));
            }
            return Ok(());
        }
        Err(StreamFail {
            message: format!("peer sent alert {desc} (level {lvl})"),
            alert: None,
        })
    }

    fn on_heartbeat(&mut self, data: &[u8]) -> Result<(), StreamFail> {
        if self.rules.heartbeat == HeartbeatRule::Ignore {
            return self.rule(
                &self.reactions.unanswered_heartbeat,
                "heartbeat after the handshake",
            );
        }
        // RFC 6520: type(1) payload_length(2) payload padding(>=16). Silently discard requests
        // whose declared length does not fit (the Heartbleed check).
        let (Some(&1), Some(&[a, b])) = (data.first(), data.get(1..3)) else {
            return Ok(());
        };
        let plen = usize::from(u16::from_be_bytes([a, b]));
        if plen.saturating_add(3).saturating_add(16) > data.len() {
            return Ok(());
        }
        let Some(payload) = data.get(3..plen.saturating_add(3)) else {
            return Ok(());
        };
        let mut resp = vec![2, a, b];
        resp.extend_from_slice(payload);
        let mut pad = [0u8; 16];
        self.drbg.fill(&mut pad);
        resp.extend_from_slice(&pad);
        if resp.len() <= crate::record::MAX_PLAINTEXT {
            let _ = self.seal(content::HEARTBEAT, &resp);
        }
        Ok(())
    }

    fn drain_handshake(&mut self) -> Result<(), StreamFail> {
        loop {
            let (typ, len) = match self.hs_buf.get(..4) {
                Some(&[t, a, b, c]) => (
                    t,
                    usize::try_from(u32::from_be_bytes([0, a, b, c])).unwrap_or(usize::MAX),
                ),
                _ => return Ok(()),
            };
            if len > self.limits.max_handshake_message {
                return Err(self.reaction_fail(
                    &self.reactions.bad_record.clone(),
                    "handshake message too long",
                ));
            }
            let total = len.saturating_add(4);
            if self.hs_buf.len() < total {
                return Ok(());
            }
            let msg: Vec<u8> = self.hs_buf.drain(..total).collect();
            self.on_handshake(typ, msg)?;
        }
    }

    /// Sends a due `KeyUpdate` and moves the write keys on.
    fn send_key_update(&mut self) -> Result<(), StreamFail> {
        if !std::mem::take(&mut self.key_update_due) {
            return Ok(());
        }
        let failed = || StreamFail {
            message: "key update failed".to_owned(),
            alert: Some((level::FATAL, 80)),
        };
        self.seal(content::HANDSHAKE, &[hs::KEY_UPDATE, 0, 0, 1, 0])
            .map_err(|_| failed())?;
        let keys = self.tls13.as_mut().ok_or_else(failed)?;
        let len = keys.hash.output_len();
        keys.server_secret =
            hkdf_expand_label(keys.hash, &keys.server_secret, b"traffic upd", &[], len);
        self.write = traffic_state(keys.hash, keys.bulk, &keys.server_secret).ok_or_else(failed)?;
        Ok(())
    }

    fn on_handshake(&mut self, typ: u8, msg: Vec<u8>) -> Result<(), StreamFail> {
        let unexpected = self.reactions.unexpected_message.clone();
        let body = msg.get(4..).unwrap_or(&[]);
        if self.version >= 0x0304 {
            if typ != hs::KEY_UPDATE {
                return Err(self.reaction_fail(&unexpected, "unexpected post-handshake message"));
            }
            // RFC 8446 §5.1: nothing may follow a message that changes the keys in the same
            // record.
            if !self.hs_buf.is_empty() {
                return Err(self.reaction_fail(&unexpected, "data after KeyUpdate"));
            }
            let request = match body {
                [0] => false,
                [1] => true,
                _ => {
                    return Err(self
                        .reaction_fail(&self.reactions.bad_record.clone(), "malformed KeyUpdate"));
                }
            };
            let Some(keys) = self.tls13.as_mut() else {
                return Err(self.reaction_fail(&unexpected, "KeyUpdate without TLS 1.3 keys"));
            };
            let len = keys.hash.output_len();
            keys.client_secret =
                hkdf_expand_label(keys.hash, &keys.client_secret, b"traffic upd", &[], len);
            let (hash, bulk) = (keys.hash, keys.bulk);
            let next_read = traffic_state(hash, bulk, &keys.client_secret);
            match next_read {
                Some(s) => self.read = s,
                None => {
                    return Err(StreamFail {
                        message: "key update failed".to_owned(),
                        alert: Some((2, 80)),
                    });
                }
            }
            if request && !self.write_closed {
                self.key_update_due = true;
                if self.rules.key_update_reply == KeyUpdateReply::AtOnce {
                    self.send_key_update()?;
                }
            }
            return Ok(());
        }
        if self.reneg.machine.is_some() {
            return self.reneg_message(Msg::Handshake { typ, raw: msg });
        }
        if typ == hs::CLIENT_HELLO {
            return self.on_client_hello(msg);
        }
        Err(self.reaction_fail(&unexpected, "unexpected post-handshake message"))
    }

    /// Reports a renegotiation attempt to the observer and keeps it, bounded in number and
    /// in bytes.
    fn record_event(
        &mut self,
        raw: &[u8],
        hello: Option<Box<ClientHelloInfo>>,
        outcome: RenegotiationOutcome,
    ) {
        let mut event = RenegotiationEvent {
            client_hello_raw: raw.to_vec(),
            client_hello: hello,
            server_requested: std::mem::take(&mut self.reneg.requested),
            outcome,
        };
        if let Some((observer, conn)) = &self.observer {
            observer.renegotiation(conn, &event);
        }
        if self.events.len() < MAX_EVENTS {
            let room = MAX_EVENT_BYTES.saturating_sub(self.event_bytes);
            if event.client_hello_raw.len() > room {
                event.client_hello_raw.truncate(room);
                event.client_hello_raw.shrink_to_fit();
                event.client_hello = None;
            }
            self.event_bytes = self
                .event_bytes
                .saturating_add(event.client_hello_raw.len());
            self.events.push(event);
        }
    }

    /// Applies `post_handshake.renegotiation` to a refused renegotiation.
    fn refuse_renegotiation(
        &mut self,
        raw: &[u8],
        hello: Option<Box<ClientHelloInfo>>,
        reason: &str,
    ) -> Result<(), StreamFail> {
        self.record_event(
            raw,
            hello,
            RenegotiationOutcome::Refused {
                reason: reason.to_owned(),
            },
        );
        match self.rules.renegotiation.clone() {
            Reaction::Continue => Ok(()),
            Reaction::Alert {
                level: l,
                description,
                ..
            } if l == level::WARNING => {
                let _ = self.seal(content::ALERT, &[l, description.0]);
                Ok(())
            }
            other => Err(self.reaction_fail(&other, "client-initiated renegotiation refused")),
        }
    }

    /// Reports a renegotiation that the end of the connection cut short: its ClientHello, whole
    /// or as far as it came, would otherwise never be seen.
    fn abandon_renegotiation(&mut self, reason: &str) {
        let (raw, hello) = match self.reneg.hello.take() {
            Some((raw, hello)) => {
                // The start of a further hello is not another attempt to report on drop.
                self.hs_buf.clear();
                (raw, Some(hello))
            }
            None if self.version < 0x0304 && self.hs_buf.first() == Some(&hs::CLIENT_HELLO) => {
                (std::mem::take(&mut self.hs_buf), None)
            }
            None => return,
        };
        self.reneg.machine = None;
        let outcome = RenegotiationOutcome::Failed {
            reason: reason.to_owned(),
        };
        self.record_event(&raw, hello, outcome);
    }

    /// The persona's reaction to a failed renegotiation, as a stream failure.
    fn fail_from(
        &mut self,
        raw: &[u8],
        hello: Option<Box<ClientHelloInfo>>,
        f: Fail,
    ) -> StreamFail {
        let reason = f.kind.to_string();
        self.record_event(
            raw,
            hello,
            RenegotiationOutcome::Failed {
                reason: reason.clone(),
            },
        );
        match f.reaction {
            Some(r) => self.reaction_fail(&r, &reason),
            None => StreamFail {
                message: reason,
                alert: None,
            },
        }
    }

    /// Queues the persona's HelloRequest if it is due. Called when the stream is about to
    /// wait for the client, so that what the application already answered is ahead of it:
    /// OpenSSL's client stalls when data comes between a HelloRequest and the renegotiation.
    fn request_renegotiation(&mut self) -> Result<(), StreamFail> {
        let due = self
            .reneg
            .request_after
            .is_some_and(|after| self.reneg.client_bytes >= after);
        if !due || self.reneg.machine.is_some() || self.write_closed {
            return Ok(());
        }
        self.reneg.request_after = None;
        let allowed = self.reneg.ctx.is_some()
            && (self.reneg.binding.secure
                || self.rules.client_renegotiation == RenegotiationPolicy::Any)
            && self.reneg.count < self.max_renegotiations;
        if allowed {
            // Not part of any handshake hash (RFC 5246 §7.4.1.1).
            self.seal_or_fail(content::HANDSHAKE, &[hs::HELLO_REQUEST, 0, 0, 0])?;
            self.reneg.requested = true;
        }
        Ok(())
    }

    /// A ClientHello on an established TLS ≤ 1.2 connection.
    fn on_client_hello(&mut self, raw: Vec<u8>) -> Result<(), StreamFail> {
        let body = raw.get(4..).unwrap_or(&[]);
        let parsed = ClientHelloInfo::parse(body, self.version);
        let policy = self.rules.client_renegotiation;
        let Some(ctx) = self.reneg.ctx.take() else {
            return self.refuse_renegotiation(&raw, parsed.ok().map(Box::new), "policy");
        };
        let result = self.start_renegotiation(&ctx, policy, &raw, parsed);
        self.reneg.ctx = Some(ctx);
        result
    }

    fn start_renegotiation(
        &mut self,
        ctx: &RenegCtx,
        policy: RenegotiationPolicy,
        raw: &[u8],
        parsed: Result<ClientHelloInfo, crate::hello::HelloError>,
    ) -> Result<(), StreamFail> {
        let persona: &TlsPersona = &ctx.persona;
        if policy == RenegotiationPolicy::Refuse && !self.reneg.requested {
            return self.refuse_renegotiation(raw, parsed.ok().map(Box::new), "policy");
        }
        if self.reneg.count >= self.max_renegotiations {
            return self.refuse_renegotiation(raw, parsed.ok().map(Box::new), "limit");
        }
        let ch = match parsed {
            Ok(ch) => ch,
            Err(reason) => {
                let f = Fail::react(
                    crate::error::TlsErrorKind::MalformedHello { reason },
                    &persona.reactions.malformed_hello,
                );
                return Err(self.fail_from(raw, None, f));
            }
        };
        if policy != RenegotiationPolicy::Any && !self.reneg.binding.secure {
            return self.refuse_renegotiation(raw, Some(Box::new(ch)), "insecure");
        }
        // The version cannot change in a renegotiation (RFC 8446 §4.1.2): a hello that now
        // offers a higher one keeps the old, one that no longer reaches it is refused.
        if !neg::offers_version(persona, &ch, self.version) {
            let f = Fail::react(
                crate::error::TlsErrorKind::UnsupportedVersion,
                &persona.reactions.unsupported_version,
            );
            return Err(self.fail_from(raw, Some(Box::new(ch)), f));
        }
        if !ch.compression_methods.contains(&0) {
            let f = Fail::react(
                crate::error::TlsErrorKind::NoNullCompression,
                &persona.reactions.no_null_compression,
            );
            return Err(self.fail_from(raw, Some(Box::new(ch)), f));
        }
        let started = {
            let hctx = Ctx {
                persona,
                identity: &ctx.identity,
                env: ctx.env.as_ref(),
                cache: ctx.cache.as_deref(),
                reneg: Some(&self.reneg.binding),
            };
            Server12::start(&hctx, &ch, raw, self.version)
        };
        match started {
            Ok((machine, outs)) => {
                self.reneg.machine = Some(machine);
                self.reneg.hello = Some((raw.to_vec(), Box::new(ch)));
                self.apply_outs(outs)
            }
            Err(f) => Err(self.fail_from(raw, Some(Box::new(ch)), f)),
        }
    }

    /// Feeds a message of the renegotiation in progress.
    fn reneg_message(&mut self, msg: Msg) -> Result<(), StreamFail> {
        let Some(mut machine) = self.reneg.machine.take() else {
            return Err(self.reaction_fail(
                &self.reactions.unexpected_message.clone(),
                "renegotiation message without a renegotiation",
            ));
        };
        let Some(ctx) = self.reneg.ctx.take() else {
            return Err(self.reaction_fail(
                &self.reactions.unexpected_message.clone(),
                "renegotiation message without a renegotiation context",
            ));
        };
        let result = {
            let hctx = Ctx {
                persona: &ctx.persona,
                identity: &ctx.identity,
                env: ctx.env.as_ref(),
                cache: ctx.cache.as_deref(),
                reneg: Some(&self.reneg.binding),
            };
            machine.on_message(&hctx, msg)
        };
        self.reneg.ctx = Some(ctx);
        match result {
            Ok(step) => {
                match step.done {
                    Some(est) => {
                        let est = *est;
                        self.reneg.binding = RenegBinding {
                            secure: est.secure_renegotiation,
                            client_verify: est.client_verify,
                            server_verify: est.server_verify,
                        };
                        self.reneg.count = self.reneg.count.saturating_add(1);
                        let (raw, hello) = match self.reneg.hello.take() {
                            Some((r, h)) => (r, Some(h)),
                            None => (Vec::new(), None),
                        };
                        self.record_event(
                            &raw,
                            hello,
                            RenegotiationOutcome::Completed {
                                cipher_suite: CipherSuite(est.suite),
                                resumed: est.resumed,
                                secure: est.secure_renegotiation,
                            },
                        );
                    }
                    None => self.reneg.machine = Some(machine),
                }
                self.apply_outs(step.outs)
            }
            Err(f) => {
                let (raw, hello) = match self.reneg.hello.take() {
                    Some((r, h)) => (r, Some(h)),
                    None => (Vec::new(), None),
                };
                Err(self.fail_from(&raw, hello, f))
            }
        }
    }

    /// Seals the steps of a renegotiation into the output buffer.
    fn apply_outs(&mut self, outs: Vec<Out>) -> Result<(), StreamFail> {
        for o in outs {
            match o {
                Out::Handshake(m) => self.pending_hs.push(m),
                Out::Ccs => {
                    self.pack_pending()?;
                    self.seal_or_fail(content::CHANGE_CIPHER_SPEC, &[1])?;
                }
                Out::Warning(d) => {
                    self.pack_pending()?;
                    self.seal_or_fail(content::ALERT, &[level::WARNING, d])?;
                }
                Out::SetWrite(s) => {
                    self.pack_pending()?;
                    self.write = s;
                }
                Out::SetRead(s) => self.read = s,
                Out::Flush => self.pack_pending()?,
                Out::FragmentLength(code) => {
                    if let Some(limit) = code.map(crate::negotiate::max_fragment_size) {
                        self.hs_fragment = self.hs_fragment.min(limit);
                        self.max_fragment = self.max_fragment.min(limit);
                    }
                }
            }
        }
        self.pack_pending()
    }

    fn seal_or_fail(&mut self, ctype: u8, data: &[u8]) -> Result<(), StreamFail> {
        self.seal(ctype, data).map_err(|_| StreamFail {
            message: "record sealing failed".to_owned(),
            alert: Some((level::FATAL, 80)),
        })
    }

    /// Packs queued handshake messages into records as the persona frames them.
    fn pack_pending(&mut self) -> Result<(), StreamFail> {
        if self.pending_hs.is_empty() {
            return Ok(());
        }
        let msgs = std::mem::take(&mut self.pending_hs);
        let groups: Vec<Vec<u8>> = if self.coalesce {
            vec![msgs.concat()]
        } else {
            msgs
        };
        let frag = self.hs_fragment.clamp(1, crate::record::MAX_PLAINTEXT);
        for g in groups {
            for chunk in g.chunks(frag) {
                self.seal_or_fail(content::HANDSHAKE, chunk)?;
            }
        }
        Ok(())
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> TlsStream<S> {
    /// Writes queued records. `Ready(Ok)` once `out` is empty.
    fn poll_flush_out(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.out.is_empty() {
            let n = ready!(Pin::new(&mut self.io).poll_write(cx, &self.out))?;
            if n == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "transport closed",
                )));
            }
            self.out.advance(n.min(self.out.len()));
        }
        Poll::Ready(Ok(()))
    }

    /// [`Self::poll_flush_out`], then the transport's own flush when `flush` is set, on
    /// behalf of the `side` half.
    fn poll_drain(
        &mut self,
        cx: &mut Context<'_>,
        side: Side,
        flush: bool,
    ) -> Poll<io::Result<()>> {
        self.writers.register(side, cx.waker());
        let waker = Waker::from(self.writers.clone());
        let cx = &mut Context::from_waker(&waker);
        match self.poll_flush_out(cx) {
            Poll::Ready(Ok(())) if flush => Pin::new(&mut self.io).poll_flush(cx),
            other => other,
        }
    }

    fn fail(&mut self, f: StreamFail, cx: &mut Context<'_>) -> io::Error {
        self.abandon_renegotiation(&f.message);
        if let Some((l, d)) = f.alert
            && !self.write_closed
        {
            let _ = self.seal(content::ALERT, &[l, d]);
            self.write_closed = true;
            let _ = self.poll_drain(cx, Side::Read, true);
        }
        self.write_closed = true;
        self.failed = Some(f.message.clone());
        io::Error::new(io::ErrorKind::InvalidData, f.message)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for TlsStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            if !this.plain.is_empty() {
                let n = buf.remaining().min(this.plain.len());
                buf.put_slice(this.plain.get(..n).unwrap_or(&[]));
                this.plain.advance(n);
                return Poll::Ready(Ok(()));
            }
            if let Some(msg) = &this.failed {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, msg.clone())));
            }
            if this.read_closed {
                let _ = this.poll_drain(cx, Side::Read, true);
                return Poll::Ready(Ok(()));
            }
            // A peer that does not take our replies is not read any further.
            if this.out.len() > this.limits.max_queued {
                ready!(this.poll_drain(cx, Side::Read, false))?;
            }
            let queued = this.out.len();
            match this.process_record() {
                Ok(true) => {
                    // Send any response (KeyUpdate, alert, heartbeat) opportunistically.
                    if this.out.len() > queued {
                        this.reply_pending = true;
                        if let Poll::Ready(Err(e)) = this.poll_drain(cx, Side::Read, false) {
                            return Poll::Ready(Err(e));
                        }
                    }
                    continue;
                }
                Ok(false) => {}
                Err(f) => return Poll::Ready(Err(this.fail(f, cx))),
            }
            let queued = this.out.len();
            if let Err(f) = this.request_renegotiation() {
                return Poll::Ready(Err(this.fail(f, cx)));
            }
            this.reply_pending |= this.out.len() > queued;
            // The peer may be waiting for a reply before it sends more.
            if this.reply_pending {
                match this.poll_drain(cx, Side::Read, true) {
                    Poll::Ready(Ok(())) => this.reply_pending = false,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => {}
                }
            }
            let mut tmp = [0u8; 8192];
            let mut rb = ReadBuf::new(&mut tmp);
            if let Err(e) = ready!(Pin::new(&mut this.io).poll_read(cx, &mut rb)) {
                this.abandon_renegotiation("transport error during the renegotiation");
                return Poll::Ready(Err(e));
            }
            if rb.filled().is_empty() {
                // EOF without close_notify (truncation); report end of stream.
                this.abandon_renegotiation("connection closed during the renegotiation");
                this.read_closed = true;
                this.peer_ended = true;
                return Poll::Ready(Ok(()));
            }
            this.rbuf.extend_from_slice(rb.filled());
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for TlsStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if let Some(msg) = &this.failed {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, msg.clone())));
        }
        if this.write_closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "TLS stream closed",
            )));
        }
        ready!(this.poll_drain(cx, Side::Write, false))?;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = buf.len().min(this.max_fragment);
        if let Err(f) = this.send_key_update() {
            return Poll::Ready(Err(this.fail(f, cx)));
        }
        if this
            .seal(content::APPLICATION_DATA, buf.get(..n).unwrap_or(&[]))
            .is_err()
        {
            return Poll::Ready(Err(io::Error::other("record sealing failed")));
        }
        if let Poll::Ready(Err(e)) = this.poll_drain(cx, Side::Write, false) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_drain(cx, Side::Write, true)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if !this.write_closed {
            this.abandon_renegotiation("closed by the server during the renegotiation");
            this.write_closed = true;
            // A server that does not answer a close_notify sends none afterwards either.
            if this.rules.reply_close_notify || !this.peer_ended {
                let _ = this.seal(content::ALERT, &[level::WARNING, 0]);
            }
        }
        ready!(this.poll_drain(cx, Side::Write, false))?;
        this.writers.register(Side::Write, cx.waker());
        let waker = Waker::from(this.writers.clone());
        Pin::new(&mut this.io).poll_shutdown(&mut Context::from_waker(&waker))
    }
}
