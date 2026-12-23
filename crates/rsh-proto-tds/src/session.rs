//! The connection state machine.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use rsh_base::{
    AuthDecision, BoxFuture, CapturedCredential, CapturedSecret, ConnInfo, Env, Mechanism,
    TlsSummary, TokenStep,
};
use tokio::time::Instant;

use crate::SERVICE;
use crate::TdsSummary;
use crate::codec::bulk::{self, BulkLimits};
use crate::codec::login7::{self, FedAuthRequest, Login7, LoginLimits, fedauth_library};
use crate::codec::packet::{
    Assembler, HEADER_LEN, Message, PacketHeader, frame, ptype, set_packet_ids, status,
};
use crate::codec::prelogin;
use crate::codec::request::{
    ProcRef, RpcCall, RpcLimits, parse_fed_auth_token, parse_rpc, parse_sql_batch,
    parse_transaction_manager, proc_name_for_id, tm,
};
use crate::codec::smp::{self, flags as smp_flags};
use crate::codec::token::{TokenWriter, is_wide};
use crate::codec::types::code;
use crate::codec::ucs2;
use crate::events::{
    AnomalyKind, AnswerInfo, CallSummary, EndReason, FailureReason, MissRequest, ParamSummary,
    ResponseSource, TdsEvent, TdsEventKind, TlsOutcome,
};
use crate::handler::{RelayAnswer, RelayRequest, TdsHandler};
use crate::persona::{
    EncMode, Failure, HeaderSpid, MarsConfig, OptionOrder, OptionWhen, PacketIdMode, PreloginValue,
    Reaction, RelayMode, StrictMode, TdsPersona, Then, TypeReaction, Unlisted,
};
use crate::responder::{Answer, Request, RequestContext, SessionView, statement_of};
use crate::spec::{LoginAckData, RenderCtx, TokenSpec, render};
use crate::sql::classify::{CallArg, Fact, Input, ProcCall, classify};
use crate::sql::lexer::{lex, normalize};
use crate::sql::statements::{Builtin, builtin, set_statement_count};
use crate::template::Vars;
use crate::tls::{PacketTlsIo, PrefixedIo, SharedIo, TlsControl};
use crate::wire::{Wire, WireError};

/// Control flow: `Err` ends the connection with that reason.
type Flow<T> = Result<T, EndReason>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    Prelogin,
    Login,
    Session,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Login,
    Idle,
}

/// The client can no longer be answered.
struct Gone {
    /// Why, which ends the connection.
    end: EndReason,
    /// Until when what it had sent is still read.
    until: Instant,
    /// Whether the events have said so.
    announced: bool,
}

/// Most `SET` options remembered.
const MAX_OPTIONS: usize = 64;
/// Bytes of raw material kept in events.
const MAX_EVENT_BYTES: usize = 8 * 1024;

pub(crate) struct Session {
    conn: ConnInfo,
    persona: Arc<TdsPersona>,
    handler: Arc<dyn TdsHandler>,
    env: Arc<dyn Env>,
    wire: Wire,
    shared: SharedIo,
    assembler: Assembler,
    started: Duration,
    session_deadline: Instant,
    login_deadline: Instant,
    seq: u64,
    spid: u16,
    next_packet_id: u8,
    tds_version: u32,
    client_tds_version: Option<u32>,
    packet_size: u32,
    logged_in: bool,
    enc_mode: Option<EncMode>,
    in_band_tls: bool,
    tls: Option<TlsSummary>,
    vars: Vars,
    login_ack: Option<LoginAckData>,
    feature_acks: Vec<(u8, Vec<u8>)>,
    login_database: String,
    language: String,
    options: Vec<(String, String)>,
    transaction: Option<u64>,
    principal: Option<String>,
    user: Option<String>,
    credentials: u32,
    /// Final integrated-authentication token, sent before the success tokens.
    sspi_final: Option<Vec<u8>>,
    batches: u32,
    rpcs: u32,
    misses: u32,
    messages: u64,
    /// The pre-login answer offered MARS.
    mars_offered: bool,
    /// SMP state once the client multiplexes (MARS).
    mars: Option<Mars>,
    /// SMP session of the message being answered.
    mars_sid: Option<u16>,
    /// A reaction left the connection open without anything more being said
    /// ([`Then::Swallow`], [`Then::CloseOnNext`]).
    deaf: Option<Then>,
    /// Open transactions (`BEGIN` minus `COMMIT`; a `ROLLBACK` ends them all).
    tran_depth: u32,
    /// Prepared statements: handle and text, oldest first.
    prepared: VecDeque<(u32, String)>,
    /// The handle the next prepared statement gets.
    next_handle: u32,
    /// The descriptor the next counted transaction gets.
    next_transaction: Option<u64>,
    gone: Option<Gone>,
}

/// One SMP session.
struct SmpSession {
    assembler: Assembler,
    /// TDS bytes received that do not yet form a packet.
    pending: Vec<u8>,
    /// Last DATA sequence number received.
    recv_seq: u32,
    /// Highest sequence number the client may send (as last told).
    granted: u32,
    /// Last DATA sequence number sent.
    send_seq: u32,
    /// Highest sequence number the client accepts.
    peer_window: u32,
}

#[derive(Default)]
struct Mars {
    sessions: BTreeMap<u16, SmpSession>,
    ready: VecDeque<(u16, Message)>,
}

/// What handling one SMP packet produced.
#[derive(Default)]
struct SmpOutcome {
    anomalies: Vec<String>,
    send: Vec<u8>,
    end: Option<EndReason>,
}

/// `a` is at most `b` in sequence-number arithmetic.
fn seq_le(a: u32, b: u32) -> bool {
    b.wrapping_sub(a) < (1 << 31)
}

impl Mars {
    /// Handles one SMP packet.
    fn handle(
        &mut self,
        cfg: &MarsConfig,
        h: smp::SmpHeader,
        payload: Vec<u8>,
        max_packet: usize,
        max_message: usize,
    ) -> SmpOutcome {
        let mut o = SmpOutcome::default();
        match h.flags {
            smp_flags::SYN => {
                if self.sessions.contains_key(&h.sid) {
                    o.anomalies
                        .push(format!("SYN for open SMP session {}", h.sid));
                } else if self.sessions.len() >= cfg.max_sessions {
                    o.anomalies
                        .push(format!("more than {} SMP sessions", cfg.max_sessions));
                    o.end = Some(EndReason::PolicyClose);
                } else {
                    self.sessions.insert(
                        h.sid,
                        SmpSession {
                            assembler: Assembler::new(max_message),
                            pending: Vec::new(),
                            recv_seq: 0,
                            granted: cfg.window,
                            send_seq: 0,
                            peer_window: h.window,
                        },
                    );
                }
            }
            smp_flags::ACK => match self.sessions.get_mut(&h.sid) {
                Some(s) => s.peer_window = h.window,
                None => o
                    .anomalies
                    .push(format!("ACK for unknown SMP session {}", h.sid)),
            },
            smp_flags::FIN => match self.sessions.remove(&h.sid) {
                Some(s) => {
                    self.ready.retain(|(sid, _)| *sid != h.sid);
                    if cfg.answer_fin {
                        let window = s.recv_seq.wrapping_add(cfg.window);
                        o.send = smp::encode(smp_flags::FIN, h.sid, s.send_seq, window, &[]);
                    }
                }
                None => o
                    .anomalies
                    .push(format!("FIN for unknown SMP session {}", h.sid)),
            },
            smp_flags::DATA => {
                let Some(s) = self.sessions.get_mut(&h.sid) else {
                    o.anomalies
                        .push(format!("DATA for unknown SMP session {}", h.sid));
                    o.end = Some(EndReason::PolicyClose);
                    return o;
                };
                if h.seq != s.recv_seq.wrapping_add(1) {
                    o.anomalies.push(format!(
                        "SMP session {} sequence {} after {}",
                        h.sid, h.seq, s.recv_seq
                    ));
                }
                if !seq_le(h.seq, s.granted) {
                    o.anomalies.push(format!(
                        "SMP session {} sequence {} beyond the window {}",
                        h.sid, h.seq, s.granted
                    ));
                }
                s.recv_seq = h.seq;
                s.peer_window = h.window;
                if s.pending.len().saturating_add(payload.len()) > max_packet.saturating_mul(2) {
                    o.end = Some(EndReason::InputLimit);
                    return o;
                }
                s.pending.extend_from_slice(&payload);
                let mut completed = false;
                while let Some(ph) = PacketHeader::parse(&s.pending) {
                    let len = usize::from(ph.length);
                    if len < HEADER_LEN || len > max_packet {
                        o.anomalies.push(format!(
                            "TDS packet length {} in SMP session {}",
                            ph.length, h.sid
                        ));
                        o.end = Some(EndReason::PolicyClose);
                        return o;
                    }
                    if s.pending.len() < len {
                        break;
                    }
                    let pkt: Vec<u8> = s.pending.drain(..len).collect();
                    match s
                        .assembler
                        .push(ph, pkt.get(HEADER_LEN..).unwrap_or_default())
                    {
                        Ok(Some(m)) => {
                            completed = true;
                            if self.ready.len() >= cfg.max_backlog {
                                o.anomalies
                                    .push(format!("more than {} queued messages", cfg.max_backlog));
                                o.end = Some(EndReason::InputLimit);
                                return o;
                            }
                            self.ready.push_back((h.sid, m));
                        }
                        Ok(None) => {}
                        Err(fe) => {
                            o.anomalies.push(fe.to_string());
                            o.end = Some(EndReason::PolicyClose);
                            return o;
                        }
                    }
                }
                // The client has used its window and no answer will move it: grant more.
                if !completed && seq_le(s.granted, s.recv_seq) {
                    s.granted = s.recv_seq.wrapping_add(cfg.window);
                    o.send = smp::encode(smp_flags::ACK, h.sid, s.send_seq, s.granted, &[]);
                }
            }
            other => o
                .anomalies
                .push(format!("SMP flags {other:#04x} on session {}", h.sid)),
        }
        o
    }
}

fn cap_chars(s: &str, n: usize) -> (String, bool) {
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i >= n {
            return (out, true);
        }
        out.push(c);
    }
    (out, false)
}

fn cap_bytes(b: &[u8]) -> Vec<u8> {
    b.get(..b.len().min(MAX_EVENT_BYTES))
        .unwrap_or(&[])
        .to_vec()
}

/// The credential a login record with a password presents.
fn password_credential(login: &Login7) -> CapturedCredential {
    CapturedCredential {
        mechanism: "sql-login".into(),
        username: non_empty(&login.username),
        domain: non_empty(&login.database),
        workstation: non_empty(&login.hostname),
        secret: secret_of(&login.password),
    }
}

/// A payload's first byte as C prints a signed `char` with `%02x`.
fn c_char_hex(b: Option<u8>) -> String {
    match b {
        Some(b) if b >= 0x80 => format!("ffffff{b:02x}"),
        Some(b) => format!("{b:02x}"),
        None => "00".into(),
    }
}

fn mechanism_of(token: &[u8]) -> Mechanism {
    if token.starts_with(b"NTLMSSP\0") {
        Mechanism::Ntlm
    } else if matches!(token.first(), Some(0x60 | 0xA0 | 0xA1)) {
        Mechanism::Spnego
    } else {
        Mechanism::Other("unknown".into())
    }
}

fn mechanism_name(m: &Mechanism) -> String {
    match m {
        Mechanism::Ntlm => "ntlm".into(),
        Mechanism::Spnego => "spnego".into(),
        Mechanism::Other(s) => s.clone(),
    }
}

fn redact_login(payload: &[u8], l: &Login7) -> Vec<u8> {
    let mut raw = payload.to_vec();
    let mut zero = |ref_at: usize| {
        let Some(r) = raw.get(ref_at..ref_at + 4) else {
            return;
        };
        let off = usize::from(u16::from_le_bytes([r[0], r[1]]));
        let len = usize::from(u16::from_le_bytes([r[2], r[3]])) * 2;
        if let Some(s) = raw.get_mut(off..off + len) {
            s.fill(0);
        }
    };
    zero(44);
    if l.fixed_len == login7::FIXED_LEN_72 {
        zero(86);
    }
    cap_bytes(&raw)
}

fn secret_of(bytes: &[u8]) -> CapturedSecret {
    match ucs2::decode_strict(bytes) {
        Some(password) => CapturedSecret::Plaintext { password },
        None => CapturedSecret::PlaintextBytes {
            password: bytes.to_vec(),
        },
    }
}

/// The credential a federated token is.
fn fed_auth_credential(login: &Login7, token: &[u8], scheme: &str) -> CapturedCredential {
    let value = token_text(token);
    // A bearer token (an Entra ID access token) names its account in its claims.
    let (username, domain) = jwt_identity(&value);
    CapturedCredential {
        mechanism: "fedauth".into(),
        username,
        domain,
        workstation: non_empty(&login.hostname),
        secret: CapturedSecret::Hash {
            scheme: scheme.into(),
            value,
        },
    }
}

fn token_text(token: &[u8]) -> String {
    match ucs2::decode_strict(token) {
        Some(s) if s.chars().all(|c| c.is_ascii_graphic()) && !s.is_empty() => s,
        _ => match std::str::from_utf8(token) {
            Ok(s) if s.chars().all(|c| c.is_ascii_graphic()) => s.to_owned(),
            _ => hex::encode(token),
        },
    }
}

/// Claims of a JSON Web Token used to name the account (unverified: the signature is not
/// checked). Returns (account, tenant).
fn jwt_identity(token: &str) -> (Option<String>, Option<String>) {
    use base64::Engine as _;
    let claims = token
        .split('.')
        .nth(1)
        .filter(|p| p.len() <= 64 * 1024)
        .and_then(|p| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(p.trim_end_matches('='))
                .ok()
        })
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok());
    let Some(serde_json::Value::Object(c)) = claims else {
        return (None, None);
    };
    let text = |k: &str| {
        c.get(k)
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty())
            .map(|s| cap_chars(s, 256).0)
    };
    let account = [
        "upn",
        "unique_name",
        "preferred_username",
        "email",
        "appid",
        "oid",
        "sub",
    ]
    .iter()
    .find_map(|k| text(k));
    (account, text("tid"))
}

async fn pause(d: Duration) {
    if !d.is_zero() {
        tokio::time::sleep(d).await;
    }
}

fn non_empty(s: &str) -> Option<String> {
    (!s.is_empty()).then(|| s.to_owned())
}

impl Session {
    pub(crate) fn new(
        io: rsh_base::BoxedIo,
        conn: ConnInfo,
        persona: Arc<TdsPersona>,
        handler: Arc<dyn TdsHandler>,
        env: Arc<dyn Env>,
    ) -> Self {
        let shared = SharedIo::new(io);
        let to = &persona.timeouts;
        let now = Instant::now();
        let wire = Wire::new(
            Box::new(shared.clone()),
            Duration::from_secs(to.write_secs),
            persona.limits.max_input_bytes,
        );
        let f = &persona.framing;
        let span = u64::from(f.spid_max - f.spid_min) + 1;
        let r = u64::from_le_bytes(rsh_base::random_array::<8>(env.as_ref()));
        let spid = f.spid_min + u16::try_from(r % span).unwrap_or(0);
        let vars = Vars {
            server: persona.identity.server_name.clone(),
            instance: persona.identity.instance.clone(),
            machine: persona.identity.machine_name.clone(),
            database: persona.login.default_database.clone(),
            old_database: persona.login.default_database.clone(),
            language: persona.login.language.clone(),
            client_ip: conn.peer.ip().to_string(),
            client_port: conn.peer.port().to_string(),
            local_ip: conn.local.ip().to_string(),
            local_port: conn.local.port().to_string(),
            packet_size: f.initial_packet_size.to_string(),
            old_packet_size: f.initial_packet_size.to_string(),
            spid: spid.to_string(),
            ..Vars::default()
        };
        let first_version = persona
            .login
            .versions
            .first()
            .map_or(0x7400_0004, |v| v.answer);
        Self {
            tls: conn.tls.clone(),
            conn,
            assembler: Assembler::new(persona.limits.max_message_bytes),
            started: env.monotonic(),
            session_deadline: now + Duration::from_secs(to.session_secs),
            login_deadline: now + Duration::from_secs(to.login_secs),
            seq: 0,
            spid,
            next_packet_id: f.first_packet_id,
            tds_version: first_version,
            client_tds_version: None,
            packet_size: f.initial_packet_size,
            logged_in: false,
            enc_mode: None,
            in_band_tls: false,
            vars,
            login_ack: None,
            feature_acks: Vec::new(),
            login_database: persona.login.default_database.clone(),
            language: persona.login.language.clone(),
            options: Vec::new(),
            transaction: None,
            principal: None,
            user: None,
            credentials: 0,
            sspi_final: None,
            batches: 0,
            rpcs: 0,
            misses: 0,
            messages: 0,
            mars_offered: false,
            mars: None,
            mars_sid: None,
            deaf: None,
            tran_depth: 0,
            prepared: VecDeque::new(),
            next_handle: 1,
            next_transaction: None,
            gone: None,
            wire,
            shared,
            persona,
            handler,
            env,
        }
    }

    fn emit(&mut self, kind: TdsEventKind) {
        // The first record of something sent by a client that is gone says so first.
        if matches!(
            kind,
            TdsEventKind::PreLogin { .. }
                | TdsEventKind::Login { .. }
                | TdsEventKind::Credential { .. }
                | TdsEventKind::Batch { .. }
                | TdsEventKind::Rpc { .. }
                | TdsEventKind::TransactionManager { .. }
                | TdsEventKind::Attention
        ) && let Some(g) = &mut self.gone
            && !g.announced
        {
            g.announced = true;
            let reason = g.end.clone();
            self.emit(TdsEventKind::Unanswered { reason });
        }
        let elapsed = self.env.monotonic().saturating_sub(self.started);
        let ev = TdsEvent {
            seq: self.seq,
            elapsed_ms: u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
            kind,
        };
        self.seq += 1;
        self.handler.on_event(&self.conn, &ev);
    }

    fn anomaly(&mut self, kind: AnomalyKind, detail: impl Into<String>) {
        self.emit(TdsEventKind::Anomaly {
            kind,
            detail: detail.into(),
        });
    }

    /// From now on nothing is answered or executed; what was sent is still read and
    /// recorded, within the grace.
    fn lose(&mut self, end: EndReason) {
        if self.gone.is_some() {
            return;
        }
        let l = &self.persona.limits;
        let more = if l.close_grace_ms == 0 {
            0
        } else {
            l.close_grace_bytes
        };
        self.wire.allow_only(more);
        let now = Instant::now();
        let grace = Duration::from_millis(l.close_grace_ms);
        self.gone = Some(Gone {
            end,
            until: now.checked_add(grace).unwrap_or(now),
            announced: false,
        });
    }

    /// A delay a client would see: none for a client that is gone.
    fn wait(&self, d: Duration) -> impl Future<Output = ()> + use<> {
        let gone = self.gone.is_some();
        async move {
            if !gone {
                pause(d).await;
            }
        }
    }

    /// Writes to the client. A failed write means it is gone.
    async fn transmit(&mut self, bytes: &[u8]) {
        if self.gone.is_some() {
            return;
        }
        if let Err(e) = self.wire.write_all(bytes).await {
            let end = self.wire_end(e, "write");
            self.lose(end);
        }
    }

    fn shutdown_fn(&self) -> impl Fn() -> BoxFuture<'static, ()> + use<> {
        let h = self.handler.clone();
        move || {
            let h = h.clone();
            Box::pin(async move { h.shutdown_signal().await })
        }
    }

    pub(crate) async fn run(mut self) -> TdsSummary {
        let tls = self.conn.tls.is_some();
        let spid = self.spid;
        self.emit(TdsEventKind::SessionStart { tls, spid });
        let reason = match self.serve().await {
            Ok(()) => EndReason::ClientClosed,
            Err(r) => r,
        };
        if matches!(reason, EndReason::LoginFailed | EndReason::PolicyClose) && self.gone.is_none()
        {
            self.record_buffered(reason.clone()).await;
        }
        if !matches!(reason, EndReason::Shutdown) {
            self.record_partial(&reason);
        }
        // What the client was lost to is why the connection ends.
        let reason = match self.gone.as_ref() {
            Some(g) if !matches!(reason, EndReason::Shutdown) => g.end.clone(),
            _ => reason,
        };
        self.emit(TdsEventKind::SessionEnd {
            reason: reason.clone(),
        });
        self.wire.close().await;
        let elapsed = self.env.monotonic().saturating_sub(self.started);
        TdsSummary {
            end_reason: reason,
            spid: self.spid,
            client_tds_version: self.client_tds_version,
            tds_version: self.logged_in.then_some(self.tds_version),
            encryption: self.enc_mode,
            tls: self.tls.clone(),
            user: self.user.clone(),
            principal: self.principal.clone(),
            authenticated: self.logged_in,
            credentials: self.credentials,
            batches: self.batches,
            rpcs: self.rpcs,
            misses: self.misses,
            messages: self.messages,
            bytes_in: self.wire.bytes_in,
            bytes_out: self.wire.bytes_out,
            peak_buffered: self.wire.peak,
            duration_ms: u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
        }
    }

    /// Records what has arrived from a client the server closes on: nothing is waited for,
    /// answered or run.
    async fn record_buffered(&mut self, end: EndReason) {
        let refused = end == EndReason::LoginFailed;
        self.lose(end);
        // A read that would wait ends it; `close_grace_bytes` still bounds what is read.
        if let Some(g) = &mut self.gone {
            g.until = Instant::now();
        }
        let _ = if refused || self.logged_in {
            self.command_loop().await
        } else {
            self.login_phase(None).await
        };
    }

    /// What the client had begun to send when its stream ended: said, and for a SQL batch
    /// recorded as far as it goes.
    fn record_partial(&mut self, end: &EndReason) {
        if !matches!(
            end,
            EndReason::ClientClosed | EndReason::Io { .. } | EndReason::Timeout { .. }
        ) && self.gone.is_none()
        {
            return;
        }
        let buffered = self.wire.take_buffered();
        let partial = self.assembler.take_partial();
        // A packet cut short: its header says what it belongs to.
        let cut = PacketHeader::parse(&buffered)
            .map(|h| (h.ptype, buffered.get(HEADER_LEN..).unwrap_or_default()));
        let (ptype, mut payload) = match (partial, cut) {
            (Some(m), Some((_, rest))) => (m.ptype, [&m.payload, rest].concat()),
            (Some(m), None) => (m.ptype, m.payload),
            (None, Some((t, rest))) => (t, rest.to_vec()),
            (None, None) => return,
        };
        self.anomaly(
            AnomalyKind::Framing,
            format!(
                "the stream ended inside a message of type {ptype:#04x}, {} bytes of it read",
                payload.len()
            ),
        );
        if ptype != ptype::SQL_BATCH || !self.logged_in {
            return;
        }
        payload.truncate(self.persona.limits.max_message_bytes);
        let lim = self.persona.limits.max_headers;
        let Ok(batch) = parse_sql_batch(&payload, is_wide(self.tds_version), lim) else {
            return;
        };
        if batch.text.is_empty() {
            return;
        }
        let max = self.persona.limits.max_event_text;
        let lexed = lex(&batch.text, self.handler.classifier().max_tokens);
        let facts = classify(
            self.handler.classifier(),
            &Input {
                text: Some(&batch.text),
                calls: Vec::new(),
            },
        );
        let (text, _) = cap_chars(&batch.text, max);
        let (normalized, _) = cap_chars(&normalize(&lexed.tokens), max);
        self.emit(TdsEventKind::Batch {
            text,
            truncated: true,
            normalized,
            raw_len: batch.text_raw.len(),
            headers: batch.headers,
            facts,
            answer: unanswered(),
            reset_connection: false,
        });
    }

    // ---------------------------------------------------------------------------------------
    // I/O helpers

    fn deadline(&self, phase: Phase) -> (Instant, &'static str) {
        if let Some(g) = &self.gone {
            return (g.until.min(self.session_deadline), "grace");
        }
        let (d, what) = match phase {
            Phase::Login => (self.login_deadline, "login"),
            Phase::Idle => {
                let idle = self.persona.timeouts.idle_secs;
                if idle == 0 {
                    (self.session_deadline, "session")
                } else {
                    (Instant::now() + Duration::from_secs(idle), "idle")
                }
            }
        };
        if self.session_deadline < d {
            (self.session_deadline, "session")
        } else {
            (d, what)
        }
    }

    fn wire_end(&self, e: WireError, what: &str) -> EndReason {
        match e {
            WireError::Closed => EndReason::ClientClosed,
            WireError::Timeout => EndReason::Timeout { state: what.into() },
            WireError::WriteTimeout => EndReason::Timeout {
                state: "write".into(),
            },
            WireError::Io(error) => EndReason::Io { error },
            WireError::Framing(_) | WireError::Smp(_) => EndReason::PolicyClose,
            WireError::InputLimit => EndReason::InputLimit,
            WireError::Shutdown => EndReason::Shutdown,
        }
    }

    async fn read_message(&mut self, phase: Phase) -> Flow<Message> {
        if self.logged_in && self.mars_offered && self.persona.mars.is_some() {
            if self.mars.is_none() {
                let (deadline, what) = self.deadline(phase);
                let sd = self.shutdown_fn();
                let first = self
                    .wire
                    .peek(deadline, sd)
                    .await
                    .map_err(|e| self.wire_end(e, what))?;
                if first == smp::SMID {
                    self.mars = Some(Mars::default());
                }
            }
            if self.mars.is_some() {
                return self.read_mars_message(phase).await;
            }
        }
        self.mars_sid = None;
        loop {
            let (deadline, what) = self.deadline(phase);
            let lim = &self.persona.limits;
            let max = if lim.packet_len_is_packet_size {
                usize::try_from(self.packet_size).unwrap_or(lim.max_packet_len)
            } else {
                lim.max_packet_len
            };
            let sd = self.shutdown_fn();
            let pkt = self.wire.read_packet(deadline, max, sd).await;
            let (h, payload) = match pkt {
                Ok(p) => p,
                Err(WireError::Framing(fe)) => {
                    self.anomaly(AnomalyKind::Framing, fe.to_string());
                    self.framing_violation().await?;
                    return Err(EndReason::PolicyClose);
                }
                Err(e) => return Err(self.wire_end(e, what)),
            };
            match self.assembler.push(h, &payload) {
                Ok(Some(m)) => return Ok(m),
                Ok(None) => {}
                Err(fe) => {
                    self.anomaly(AnomalyKind::Framing, fe.to_string());
                    self.framing_violation().await?;
                    return Err(EndReason::PolicyClose);
                }
            }
        }
    }

    /// The next message of any SMP session.
    async fn read_mars_message(&mut self, phase: Phase) -> Flow<Message> {
        loop {
            if let Some((sid, m)) = self.mars.as_mut().and_then(|m| m.ready.pop_front()) {
                self.mars_sid = Some(sid);
                return Ok(m);
            }
            let (deadline, what) = self.deadline(phase);
            self.mars_step(deadline, what).await?;
        }
    }

    /// Reads and handles one SMP packet.
    async fn mars_step(&mut self, deadline: Instant, what: &str) -> Flow<()> {
        let Some(cfg) = self.persona.mars.clone() else {
            return Err(EndReason::PolicyClose);
        };
        let lim = &self.persona.limits;
        let (max_packet, max_message) = (lim.max_packet_len, lim.max_message_bytes);
        let sd = self.shutdown_fn();
        let read = self
            .wire
            .read_smp(deadline, max_packet.saturating_add(smp::HEADER_LEN), sd)
            .await;
        let (h, payload) = match read {
            Ok(p) => p,
            Err(WireError::Smp(e)) => {
                self.anomaly(AnomalyKind::Framing, e);
                return Err(EndReason::PolicyClose);
            }
            Err(e) => return Err(self.wire_end(e, what)),
        };
        let o = self.mars.get_or_insert_with(Mars::default).handle(
            &cfg,
            h,
            payload,
            max_packet,
            max_message,
        );
        for a in o.anomalies {
            self.anomaly(AnomalyKind::Framing, a);
        }
        if !o.send.is_empty() {
            self.transmit(&o.send).await;
        }
        match o.end {
            Some(r) => Err(r),
            None => Ok(()),
        }
    }

    /// Sends framed TDS packets on SMP session `sid`, one DATA packet each, within the
    /// client's window (waiting for its ACKs when the window is used up).
    async fn send_smp(&mut self, sid: u16, mut rest: &[u8]) -> Flow<()> {
        let Some(cfg) = self.persona.mars.clone() else {
            return Ok(());
        };
        let mut out = Vec::new();
        while !rest.is_empty() {
            let len = PacketHeader::parse(rest)
                .map(|h| usize::from(h.length))
                .filter(|l| *l >= HEADER_LEN)
                .unwrap_or(rest.len())
                .min(rest.len());
            let (pkt, tail) = rest.split_at(len);
            rest = tail;
            let wait_until = Instant::now() + Duration::from_secs(self.persona.timeouts.write_secs);
            loop {
                let Some(s) = self.mars.as_mut().and_then(|m| m.sessions.get_mut(&sid)) else {
                    // The client closed the session: the rest of the answer is dropped.
                    return Ok(());
                };
                if seq_le(s.send_seq.wrapping_add(1), s.peer_window) {
                    s.send_seq = s.send_seq.wrapping_add(1);
                    s.granted = s.recv_seq.wrapping_add(cfg.window);
                    out.extend(smp::encode(
                        smp_flags::DATA,
                        sid,
                        s.send_seq,
                        s.granted,
                        pkt,
                    ));
                    break;
                }
                if !out.is_empty() {
                    let b = std::mem::take(&mut out);
                    self.transmit(&b).await;
                }
                if self.gone.is_some() {
                    return Ok(());
                }
                match self.mars_step(wait_until, "write").await {
                    Ok(()) => {}
                    // No window will come from a client that is gone.
                    Err(
                        end @ (EndReason::ClientClosed
                        | EndReason::Io { .. }
                        | EndReason::Timeout { .. }),
                    ) => {
                        self.lose(end);
                        return Ok(());
                    }
                    Err(end) => return Err(end),
                }
            }
        }
        self.transmit(&out).await;
        Ok(())
    }

    async fn framing_violation(&mut self) -> Flow<()> {
        let r = if self.logged_in {
            self.persona.session.malformed.clone()
        } else {
            self.persona.prelogin.unexpected.clone()
        };
        let stage = if self.logged_in {
            Stage::Session
        } else {
            Stage::Prelogin
        };
        // The stream is desynchronised: whatever the persona says, close afterwards.
        let _ = self.react(&r, stage).await;
        Ok(())
    }

    fn header_spid(&self, stage: Stage) -> u16 {
        let f = &self.persona.framing;
        let mode = match stage {
            Stage::Prelogin => f.prelogin_spid,
            Stage::Login => f.login_spid,
            Stage::Session => f.session_spid,
        };
        match mode {
            HeaderSpid::Zero => 0,
            HeaderSpid::Session => self.spid,
        }
    }

    async fn send(&mut self, payload: &[u8], stage: Stage) -> Flow<()> {
        let f = &self.persona.framing;
        let first = match f.packet_id {
            PacketIdMode::PerMessage | PacketIdMode::Constant => f.first_packet_id,
            PacketIdMode::PerConnection => self.next_packet_id,
        };
        let constant = f.packet_id == PacketIdMode::Constant;
        let size = usize::try_from(self.packet_size).unwrap_or(4096);
        let (mut bytes, next) = frame(
            ptype::TABULAR_RESULT,
            0,
            payload,
            size,
            self.header_spid(stage),
            first,
        );
        if constant {
            set_packet_ids(&mut bytes, first);
        }
        self.next_packet_id = next;
        if self.gone.is_some() {
            return Ok(());
        }
        if let Some(sid) = self.mars_sid
            && self.mars.is_some()
        {
            return self.send_smp(sid, &bytes).await;
        }
        self.transmit(&bytes).await;
        Ok(())
    }

    fn render(&mut self, specs: &[TokenSpec]) -> Flow<Vec<u8>> {
        let fed = self
            .persona
            .login
            .fedauth
            .as_ref()
            .map(|f| (f.sts_url.clone(), f.spn.clone()));
        let ctx = RenderCtx {
            vars: &self.vars,
            env: self.env.as_ref(),
            tds_version: self.tds_version,
            login_ack: self.login_ack.as_ref(),
            feature_acks: &self.feature_acks,
            fed_auth_info: fed.as_ref().map(|(a, b)| (a.as_str(), b.as_str())),
            transaction: self.transaction,
        };
        match render(specs, &ctx) {
            Ok(b) => Ok(b),
            Err(e) => {
                self.anomaly(AnomalyKind::RenderFailure, e.to_string());
                Err(EndReason::Internal {
                    error: e.to_string(),
                })
            }
        }
    }

    /// Applies a reaction; `Err(PolicyClose)` when it closes.
    async fn react(&mut self, r: &Reaction, stage: Stage) -> Flow<()> {
        let d = r.delay.draw(self.env.as_ref());
        self.wait(d).await;
        if !r.tokens.is_empty() {
            let b = self.render(&r.tokens)?;
            self.send(&b, stage).await?;
        }
        // What a client that is gone had sent is recorded to the end.
        if r.close && self.gone.is_none() {
            Err(EndReason::PolicyClose)
        } else {
            if !r.then.is_continue() {
                self.deaf = Some(r.then);
            }
            Ok(())
        }
    }

    /// The reaction to a packet type that has no business before the login.
    fn unexpected_reaction(&self, list: &[TypeReaction], ptype: u8) -> Reaction {
        list.iter()
            .find(|t| t.types.is_empty() || t.types.contains(&ptype))
            .map_or_else(
                || self.persona.prelogin.unexpected.clone(),
                |t| t.reaction.clone(),
            )
    }

    /// A message on a connection that nothing more is said to. A login record is still
    /// recorded, as a credential nobody decided on.
    async fn unheard(&mut self, msg: &Message) -> Flow<()> {
        if msg.ptype == ptype::LOGIN7 {
            let limits = LoginLimits {
                max_features: self.persona.limits.max_features,
            };
            if let Ok(login) = login7::parse(&msg.payload, limits) {
                let mut shown = login.clone();
                shown.password.clear();
                shown.change_password.clear();
                self.emit(TdsEventKind::Login {
                    raw_redacted: redact_login(&msg.payload, &login),
                    login: Box::new(shown),
                });
                self.user = non_empty(&login.username);
                if !login.integrated_security() && login.fed_auth().is_none() {
                    self.decide(password_credential(&login), true).await;
                }
            }
        }
        if self.deaf == Some(Then::CloseOnNext) && self.gone.is_none() {
            return Err(EndReason::PolicyClose);
        }
        Ok(())
    }

    // ---------------------------------------------------------------------------------------
    // Connection phases

    async fn serve(&mut self) -> Flow<()> {
        if self.persona.tls.strict != StrictMode::Disabled && self.tls.is_none() {
            let (deadline, what) = self.deadline(Phase::Login);
            let sd = self.shutdown_fn();
            let first = self
                .wire
                .peek(deadline, sd)
                .await
                .map_err(|e| self.wire_end(e, what))?;
            if first == 0x16 {
                self.strict_upgrade().await?;
            } else if self.persona.tls.strict == StrictMode::Require {
                self.anomaly(
                    AnomalyKind::StrictTlsExpected,
                    format!("first byte {first:#04x}"),
                );
                let r = self.persona.tls.strict_violation.clone();
                self.react(&r, Stage::Prelogin).await?;
            }
        }

        // Pre-login.
        let mut pending_login: Option<Message> = None;
        loop {
            let msg = self.read_message(Phase::Login).await?;
            if self.deaf.is_some() {
                self.unheard(&msg).await?;
                continue;
            }
            match msg.ptype {
                ptype::PRELOGIN => {
                    if self.handle_prelogin(&msg).await? {
                        break;
                    }
                }
                ptype::LOGIN7 => {
                    self.anomaly(AnomalyKind::LoginWithoutPrelogin, "login record first");
                    if let Some(r) = self.persona.prelogin.without_prelogin.clone() {
                        self.react(&r, Stage::Prelogin).await?;
                        continue;
                    }
                    pending_login = Some(msg);
                    break;
                }
                ptype::PRE_TDS7_LOGIN => {
                    self.anomaly(
                        AnomalyKind::LegacyLogin,
                        format!("{} bytes", msg.payload.len()),
                    );
                    let r = self.persona.prelogin.legacy_login.clone();
                    self.react(&r, Stage::Prelogin).await?;
                }
                other => {
                    self.anomaly(
                        AnomalyKind::UnexpectedPacket,
                        format!("type {other:#04x} before login"),
                    );
                    let list = &self.persona.prelogin.before_prelogin;
                    let r = self.unexpected_reaction(list, other);
                    self.react(&r, Stage::Prelogin).await?;
                }
            }
        }

        // In-protocol TLS.
        if matches!(self.enc_mode, Some(EncMode::LoginOnly | EncMode::Full)) && self.tls.is_none() {
            if let Some(g) = &self.gone {
                return Err(g.end.clone());
            }
            self.in_band_upgrade().await?;
        }

        self.login_phase(pending_login).await
    }

    /// The login, then the requests of the session.
    async fn login_phase(&mut self, mut pending_login: Option<Message>) -> Flow<()> {
        // Login.
        loop {
            let msg = match pending_login.take() {
                Some(m) => m,
                None => self.read_message(Phase::Login).await?,
            };
            if self.deaf.is_some() {
                self.unheard(&msg).await?;
                continue;
            }
            match msg.ptype {
                ptype::LOGIN7 => {
                    // After a refused login a client that is gone has no second try: the
                    // rest of what it sent is recorded as it is.
                    if self.handle_login(&msg).await? || self.gone.is_some() {
                        break;
                    }
                }
                ptype::PRELOGIN => {
                    let r = self.persona.prelogin.on_repeat.clone();
                    self.react(&r, Stage::Prelogin).await?;
                }
                other => {
                    self.anomaly(
                        AnomalyKind::UnexpectedPacket,
                        format!("type {other:#04x} before login"),
                    );
                    let list = &self.persona.prelogin.before_login;
                    let r = self.unexpected_reaction(list, other);
                    self.react(&r, Stage::Login).await?;
                }
            }
        }

        self.command_loop().await
    }

    async fn strict_upgrade(&mut self) -> Flow<()> {
        let leftover = self.wire.take_buffered();
        let io: rsh_base::BoxedIo = Box::new(PrefixedIo::new(leftover, self.shared.clone()));
        let summary = self.do_upgrade(io, true).await?;
        self.emit(TdsEventKind::Tls(TlsOutcome::Upgraded {
            tls: summary,
            stage: "strict".into(),
        }));
        Ok(())
    }

    async fn do_upgrade(&mut self, io: rsh_base::BoxedIo, strict: bool) -> Flow<TlsSummary> {
        let handler = self.handler.clone();
        let upgrader = if strict {
            handler.strict_tls_upgrader()
        } else {
            handler.tls_upgrader()
        };
        let Some(up) = upgrader else {
            self.emit(TdsEventKind::Tls(TlsOutcome::Unavailable));
            return Err(EndReason::TlsFailed {
                error: "no TLS upgrader".into(),
            });
        };
        let secs = self.persona.timeouts.tls_handshake_secs;
        let conn = self.conn.clone();
        let sd = self.shutdown_fn();
        let res = tokio::select! {
            biased;
            () = sd() => return Err(EndReason::Shutdown),
            r = tokio::time::timeout(Duration::from_secs(secs), up.upgrade(io, &conn)) => r,
        };
        match res {
            Err(_) => Err(EndReason::Timeout {
                state: "tls".into(),
            }),
            Ok(Err(e)) => {
                self.emit(TdsEventKind::Tls(TlsOutcome::Failed { error: e.0.clone() }));
                Err(EndReason::TlsFailed { error: e.0 })
            }
            Ok(Ok((tls_io, summary))) => {
                self.wire.set_io(tls_io);
                self.tls = Some(summary.clone());
                self.conn.tls = Some(summary.clone());
                Ok(summary)
            }
        }
    }

    async fn in_band_upgrade(&mut self) -> Flow<()> {
        let leftover = self.wire.take_buffered();
        let ctl = Arc::new(TlsControl::default());
        let t = &self.persona.tls;
        let adapter = PacketTlsIo::new(
            PrefixedIo::new(leftover, self.shared.clone()),
            ctl.clone(),
            t.handshake_packet_type,
            t.handshake_packet_size,
            self.persona.framing.first_packet_id,
            self.persona.limits.max_packet_len,
            t.accept_raw_records,
        )
        .constant_packet_id(self.persona.framing.packet_id == PacketIdMode::Constant);
        let summary = self.do_upgrade(Box::new(adapter), false).await?;
        ctl.finish_handshake();
        self.in_band_tls = true;
        self.emit(TdsEventKind::Tls(TlsOutcome::Upgraded {
            tls: summary,
            stage: "prelogin".into(),
        }));
        Ok(())
    }

    /// Returns `true` when the pre-login exchange is complete.
    async fn handle_prelogin(&mut self, msg: &Message) -> Flow<bool> {
        if self.enc_mode.is_some() {
            let r = self.persona.prelogin.on_repeat.clone();
            self.react(&r, Stage::Prelogin).await?;
            return Ok(false);
        }
        let p = match prelogin::parse(&msg.payload, self.persona.prelogin.max_options) {
            Ok(p) => p,
            Err(e) => {
                self.anomaly(AnomalyKind::MalformedPrelogin, e.to_string());
                let cfg = &self.persona.prelogin;
                let r = match (&cfg.on_empty_payload, &cfg.on_unterminated) {
                    (Some(r), _) if msg.payload.is_empty() => r,
                    (_, Some(r)) if !prelogin::is_terminated(&msg.payload) => r,
                    _ => &cfg.on_malformed,
                }
                .clone();
                self.react(&r, Stage::Prelogin).await?;
                return Ok(false);
            }
        };
        if !p.issues.is_empty() {
            self.anomaly(AnomalyKind::PreloginIrregular, p.issues.join("; "));
        }
        if p.options.is_empty()
            && let Some(r) = self.persona.prelogin.on_empty.clone()
        {
            self.react(&r, Stage::Prelogin).await?;
            return Ok(false);
        }
        let client_enc = p.encryption();
        self.emit(TdsEventKind::PreLogin {
            version: p.version(),
            encryption: client_enc,
            instance: p.instance(),
            thread_id: p.thread_id(),
            mars: p.mars(),
            fed_auth_required: p.fed_auth_required(),
            prelogin: p.clone(),
        });
        let encryption = &self.persona.encryption;
        let (answer, mode, reply) = match client_enc {
            None if p.has(prelogin::option::ENCRYPTION) => encryption.unreadable(),
            value => encryption.decide(value),
        };
        self.emit(TdsEventKind::EncryptionNegotiated {
            client: client_enc,
            answer,
            mode,
        });
        if !reply {
            self.enc_mode = Some(mode);
            return Err(EndReason::PolicyClose);
        }
        let cfg = &self.persona.prelogin;
        let value_of = |value: &PreloginValue| match value {
            PreloginValue::Hex(h) => Some(h.0.clone()),
            PreloginValue::Encryption => Some(vec![answer]),
            PreloginValue::Random { len } => {
                let mut v = vec![0u8; usize::from(*len)];
                self.env.fill_random(&mut v);
                Some(v)
            }
            PreloginValue::Omit => None,
        };
        let options: Vec<(u8, Vec<u8>)> = match cfg.order {
            OptionOrder::Persona => cfg
                .response
                .iter()
                .filter(|item| item.when != OptionWhen::ClientSent || p.has(item.token))
                .filter_map(|item| Some((item.token, value_of(&item.value)?)))
                .collect(),
            OptionOrder::Client => p
                .options
                .iter()
                .filter_map(
                    |o| match cfg.response.iter().find(|item| item.token == o.token) {
                        Some(item) => Some((o.token, value_of(&item.value)?)),
                        None => (cfg.unlisted == Unlisted::Empty).then(|| (o.token, Vec::new())),
                    },
                )
                .collect(),
        };
        self.mars_offered = options
            .iter()
            .any(|(token, value)| *token == prelogin::option::MARS && value.first() == Some(&1));
        let payload = prelogin::encode(&options).map_err(|e| EndReason::Internal {
            error: e.to_string(),
        })?;
        let d = self.persona.pacing.prelogin.draw(self.env.as_ref());
        pause(d).await;
        self.send(&payload, Stage::Prelogin).await?;
        self.enc_mode = Some(mode);
        if mode == EncMode::Close {
            return Err(EndReason::PolicyClose);
        }
        Ok(true)
    }

    /// Returns `true` when the login succeeded.
    async fn handle_login(&mut self, msg: &Message) -> Flow<bool> {
        let limits = LoginLimits {
            max_features: self.persona.limits.max_features,
        };
        let login = match login7::parse(&msg.payload, limits) {
            Ok(l) => l,
            Err(e) => {
                self.anomaly(AnomalyKind::MalformedLogin, e.to_string());
                let cfg = &self.persona.login;
                let r = match (&cfg.malformed_empty, &cfg.malformed_short) {
                    (Some(r), _) if msg.payload.is_empty() => r,
                    (_, Some(r)) if msg.payload.len() < login7::FIXED_LEN_70 => r,
                    _ => &cfg.malformed,
                }
                .clone();
                self.react(&r, Stage::Login).await?;
                return Ok(false);
            }
        };
        let mut shown = login.clone();
        shown.password.clear();
        shown.change_password.clear();
        self.emit(TdsEventKind::Login {
            raw_redacted: redact_login(&msg.payload, &login),
            login: Box::new(shown),
        });
        if !login.issues.is_empty() {
            let detail = serde_json_lite(&login.issues);
            self.anomaly(AnomalyKind::LoginIrregular, detail);
        }
        if self.in_band_tls && self.enc_mode == Some(EncMode::LoginOnly) {
            // Encryption covered the login record only: continue in clear on the socket.
            self.wire.set_io(Box::new(self.shared.clone()));
            self.in_band_tls = false;
            self.conn.tls = None;
            self.emit(TdsEventKind::Tls(TlsOutcome::LoginOnlyEnded));
        }
        self.client_tds_version = Some(login.tds_version);
        self.vars.user = login.username.clone();
        self.vars.app = login.app_name.clone();
        self.vars.client_host = login.hostname.clone();
        self.vars.requested_database = login.database.clone();
        self.vars.requested_language = login.language.clone();
        self.vars.requested_packet_size = login.packet_size.to_string();
        self.user = non_empty(&login.username);

        let Some(version) = self.persona.login.version_for(login.tds_version) else {
            self.tds_version = login.tds_version;
            return self.fail(FailureReason::UnsupportedVersion).await;
        };
        self.tds_version = version;

        let ps = self.persona.login.packet_size;
        let requested = if login.packet_size == 0 {
            ps.zero_means
        } else {
            login.packet_size
        };
        let negotiated = if (ps.min..=ps.max).contains(&requested) {
            requested
        } else if ps.clamp {
            requested.clamp(ps.min, ps.max)
        } else {
            return self.fail(FailureReason::BadPacketSize).await;
        };
        let negotiated = (negotiated - negotiated % ps.multiple_of.max(1)).max(ps.min);
        self.vars.packet_size = negotiated.to_string();

        let integrated = login.integrated_security()
            && !(self.persona.login.sspi.ignore_empty && login.sspi.is_empty());
        let outcome = if integrated {
            self.sspi_auth(&login).await?
        } else if let Some(fa) = login
            .fed_auth()
            .filter(|_| !self.persona.login.ignore_fedauth)
        {
            self.fed_auth(&login, fa).await?
        } else {
            self.sql_auth(&login).await?
        };
        let principal = match outcome {
            Ok(p) => p,
            Err(reason) => {
                if !login.username.is_empty() {
                    let now = self.env.now();
                    self.handler
                        .login_tracker()
                        .record_failure(&login.username.to_lowercase(), now);
                }
                return self.fail(reason).await;
            }
        };
        if !login.username.is_empty() {
            self.handler
                .login_tracker()
                .record_success(&login.username.to_lowercase());
        }

        let db = if login.database.is_empty() {
            Some(self.persona.login.default_database.clone())
        } else {
            self.persona
                .login
                .find_database(&login.database)
                .map(str::to_owned)
        };
        let Some(db) = db else {
            return self.fail(FailureReason::UnknownDatabase).await;
        };
        self.vars.database = db.clone();
        self.vars.principal = principal.clone();
        self.login_database = db.clone();
        self.principal = Some(principal.clone());
        self.feature_acks = self
            .persona
            .login
            .feature_acks
            .iter()
            .filter(|a| login.features.iter().any(|f| f.id == a.id))
            .map(|a| (a.id, a.data.0.clone()))
            .collect();
        let la = &self.persona.login.login_ack;
        let mut pv = [0u8; 4];
        pv.copy_from_slice(la.prog_version.0.get(..4).unwrap_or(&[0; 4]));
        self.login_ack = Some(LoginAckData {
            interface: la.interface,
            tds_version: version,
            prog_name: la.prog_name.clone(),
            prog_version: pv,
        });
        let success = self.persona.login.success.clone();
        let mut bytes = Vec::new();
        if let Some(t) = self.sspi_final.take() {
            let mut w = TokenWriter::new(self.tds_version);
            w.sspi(&t).map_err(|e| EndReason::Internal {
                error: e.to_string(),
            })?;
            bytes = w.into_bytes();
        }
        bytes.extend(self.render(&success)?);
        let d = self.persona.pacing.login.draw(self.env.as_ref());
        self.wait(d).await;
        self.send(&bytes, Stage::Login).await?;
        self.packet_size = negotiated;
        self.logged_in = true;
        self.emit(TdsEventKind::LoginResult {
            accepted: true,
            principal: Some(principal),
            reason: None,
            logged_state: None,
            tds_version: version,
            packet_size: negotiated,
            database: db,
        });
        Ok(true)
    }

    async fn fail(&mut self, reason: FailureReason) -> Flow<bool> {
        let fl = &self.persona.login.failures;
        let f: Failure = match reason {
            FailureReason::UnknownUser => fl.unknown_user.clone(),
            FailureReason::WrongPassword => fl.wrong_password.clone(),
            FailureReason::EmptyUser => fl.empty_user.clone(),
            FailureReason::IntegratedRejected => fl.integrated_rejected.clone(),
            FailureReason::IntegratedUnavailable => fl.integrated_unavailable.clone(),
            FailureReason::FedAuthRejected => fl.fedauth_rejected.clone(),
            FailureReason::FedAuthUnavailable => fl.fedauth_unavailable.clone(),
            FailureReason::UnknownDatabase => fl.unknown_database.clone(),
            FailureReason::UnsupportedVersion => fl.unsupported_version.clone(),
            FailureReason::BadPacketSize => fl.bad_packet_size.clone(),
            FailureReason::EmptyPassword => fl
                .empty_password
                .clone()
                .unwrap_or_else(|| fl.wrong_password.clone()),
            FailureReason::PasswordChangeRefused => fl
                .password_change
                .clone()
                .unwrap_or_else(|| fl.wrong_password.clone()),
            FailureReason::LockedOut => match &self.persona.login.lockout {
                Some(l) => l.failure.clone(),
                None => fl.wrong_password.clone(),
            },
        };
        let packet_size = self.packet_size;
        let tds_version = self.tds_version;
        let database = self.vars.requested_database.clone();
        self.emit(TdsEventKind::LoginResult {
            accepted: false,
            principal: None,
            reason: Some(reason),
            logged_state: f.logged_state,
            tds_version,
            packet_size,
            database,
        });
        let d = f.delay.draw(self.env.as_ref());
        self.wait(d).await;
        if !f.tokens.is_empty() {
            let b = self.render(&f.tokens)?;
            self.send(&b, Stage::Login).await?;
        }
        if f.close && self.gone.is_none() {
            Err(EndReason::LoginFailed)
        } else {
            Ok(false)
        }
    }

    fn locked_out(&self, user: &str) -> bool {
        let Some(l) = &self.persona.login.lockout else {
            return false;
        };
        let n = self.handler.login_tracker().failures(
            &user.to_lowercase(),
            self.env.now(),
            Duration::from_secs(l.window_secs),
        );
        n >= l.threshold
    }

    async fn decide(&mut self, cred: CapturedCredential, locked: bool) -> AuthDecision {
        let decision = if locked {
            AuthDecision::Reject
        } else {
            let handler = self.handler.clone();
            let conn = self.conn.clone();
            handler.auth_policy().check(&conn, SERVICE, &cred).await
        };
        self.credentials = self.credentials.saturating_add(1);
        self.emit(TdsEventKind::Credential {
            credential: cred,
            decision: decision.clone(),
        });
        decision
    }

    async fn sql_auth(&mut self, login: &Login7) -> Flow<Result<String, FailureReason>> {
        let cred = password_credential(login);
        if login.username.is_empty() {
            self.decide(cred, true).await;
            return Ok(Err(FailureReason::EmptyUser));
        }
        // Logins the server refuses whatever the policy would say.
        let failures = &self.persona.login.failures;
        let refused = if !login.change_password.is_empty() && failures.password_change.is_some() {
            Some(FailureReason::PasswordChangeRefused)
        } else if login.password.is_empty() && failures.empty_password.is_some() {
            Some(FailureReason::EmptyPassword)
        } else {
            None
        };
        let locked = self.locked_out(&login.username);
        let decision = self.decide(cred, locked || refused.is_some()).await;
        if !login.change_password.is_empty() {
            let new_cred = CapturedCredential {
                mechanism: "sql-login-new-password".into(),
                username: non_empty(&login.username),
                domain: non_empty(&login.database),
                workstation: non_empty(&login.hostname),
                secret: secret_of(&login.change_password),
            };
            self.credentials = self.credentials.saturating_add(1);
            self.emit(TdsEventKind::Credential {
                credential: new_cred,
                decision: decision.clone(),
            });
        }
        if locked {
            return Ok(Err(FailureReason::LockedOut));
        }
        if let Some(reason) = refused {
            return Ok(Err(reason));
        }
        Ok(match decision {
            AuthDecision::Accept { principal } => Ok(principal),
            AuthDecision::Reject => {
                let known = self
                    .handler
                    .auth_policy()
                    .known_password(SERVICE, &login.username, None)
                    .is_some();
                Err(if known {
                    FailureReason::WrongPassword
                } else {
                    FailureReason::UnknownUser
                })
            }
        })
    }

    async fn sspi_auth(&mut self, login: &Login7) -> Flow<Result<String, FailureReason>> {
        let cfg = self.persona.login.sspi;
        let handler = self.handler.clone();
        let factory = match handler.token_exchange() {
            Some(f) if cfg.enabled => f,
            _ => return Ok(Err(FailureReason::IntegratedUnavailable)),
        };
        let mech = mechanism_of(&login.sspi);
        let mech_name = mechanism_name(&mech);
        let conn = self.conn.clone();
        let mut ex = factory.start(mech, SERVICE, &conn);
        let mut token = login.sspi.clone();
        let mut leg = 1u32;
        loop {
            if leg > cfg.max_legs {
                self.anomaly(
                    AnomalyKind::TokenExchangeFailed,
                    format!("more than {} legs", cfg.max_legs),
                );
                return Ok(Err(FailureReason::IntegratedRejected));
            }
            match ex.step(&token) {
                TokenStep::Continue(out) => {
                    self.emit(TdsEventKind::SspiLeg {
                        leg,
                        mechanism: mech_name.clone(),
                        client_token: cap_bytes(&token),
                        server_token_len: out.len(),
                    });
                    let mut w = TokenWriter::new(self.tds_version);
                    w.sspi(&out).map_err(|e| EndReason::Internal {
                        error: e.to_string(),
                    })?;
                    self.send(&w.into_bytes(), Stage::Login).await?;
                    let msg = self.read_message(Phase::Login).await?;
                    if msg.ptype != ptype::SSPI {
                        self.anomaly(
                            AnomalyKind::UnexpectedPacket,
                            format!("type {:#04x} during integrated authentication", msg.ptype),
                        );
                        return Ok(Err(FailureReason::IntegratedRejected));
                    }
                    token = msg.payload;
                    leg += 1;
                }
                TokenStep::Complete {
                    output,
                    credential,
                    decision,
                    ..
                } => {
                    self.emit(TdsEventKind::SspiLeg {
                        leg,
                        mechanism: mech_name.clone(),
                        client_token: cap_bytes(&token),
                        server_token_len: output.as_ref().map_or(0, Vec::len),
                    });
                    if let Some(u) = &credential.username {
                        self.user = Some(u.clone());
                        self.vars.user = u.clone();
                    }
                    self.credentials = self.credentials.saturating_add(1);
                    self.emit(TdsEventKind::Credential {
                        credential,
                        decision: decision.clone(),
                    });
                    if matches!(decision, AuthDecision::Accept { .. }) {
                        self.sspi_final = output.filter(|o| !o.is_empty());
                    }
                    return Ok(match decision {
                        AuthDecision::Accept { principal } => Ok(principal),
                        AuthDecision::Reject => Err(FailureReason::IntegratedRejected),
                    });
                }
                TokenStep::Failed { reason, .. } => {
                    self.anomaly(AnomalyKind::TokenExchangeFailed, reason);
                    return Ok(Err(FailureReason::IntegratedRejected));
                }
            }
        }
    }

    async fn fed_auth(
        &mut self,
        login: &Login7,
        fa: FedAuthRequest,
    ) -> Flow<Result<String, FailureReason>> {
        let Some(cfg) = self.persona.login.fedauth.clone() else {
            self.emit(TdsEventKind::FedAuth {
                request: fa.clone(),
                token_len: 0,
            });
            // A token sent to a server that offers no federated authentication is a
            // credential all the same: it is reported, and no policy is asked about it.
            if fa.library == fedauth_library::SECURITY_TOKEN && !fa.token.is_empty() {
                let cred = fed_auth_credential(login, &fa.token, "fedauth-security-token");
                self.decide(cred, true).await;
            }
            return Ok(Err(FailureReason::FedAuthUnavailable));
        };
        let (token, scheme) = match fa.library {
            fedauth_library::SECURITY_TOKEN => (fa.token.clone(), "fedauth-security-token"),
            fedauth_library::MSAL => {
                let b = self.render(&cfg.info_response)?;
                self.send(&b, Stage::Login).await?;
                let msg = self.read_message(Phase::Login).await?;
                if msg.ptype != ptype::FEDAUTH_TOKEN {
                    self.anomaly(
                        AnomalyKind::UnexpectedPacket,
                        format!("type {:#04x} instead of a federated token", msg.ptype),
                    );
                    return Ok(Err(FailureReason::FedAuthRejected));
                }
                match parse_fed_auth_token(&msg.payload) {
                    Ok(t) => (t.token, "fedauth-msal"),
                    Err(e) => {
                        self.anomaly(AnomalyKind::MalformedLogin, e.to_string());
                        (msg.payload.clone(), "fedauth-msal")
                    }
                }
            }
            _ => {
                self.emit(TdsEventKind::FedAuth {
                    request: fa,
                    token_len: 0,
                });
                return Ok(Err(FailureReason::FedAuthUnavailable));
            }
        };
        self.emit(TdsEventKind::FedAuth {
            request: fa,
            token_len: token.len(),
        });
        let cred = fed_auth_credential(login, &token, scheme);
        Ok(match self.decide(cred, false).await {
            AuthDecision::Accept { principal } => Ok(principal),
            AuthDecision::Reject => Err(FailureReason::FedAuthRejected),
        })
    }

    // ---------------------------------------------------------------------------------------
    // After login

    fn view(&self) -> SessionView {
        SessionView {
            spid: self.spid,
            user: self.user.clone().unwrap_or_default(),
            principal: self.principal.clone().unwrap_or_default(),
            database: self.vars.database.clone(),
            language: self.language.clone(),
            packet_size: self.packet_size,
            tds_version: self.tds_version,
            options: self.options.clone(),
            transaction: self.transaction,
        }
    }

    fn new_transaction(&mut self) {
        let d = match self.persona.session.transaction_ids {
            Some(ids) => {
                let d = self.next_transaction.unwrap_or(ids.first);
                self.next_transaction = Some(d.saturating_add(ids.step));
                d
            }
            None => u64::from_le_bytes(rsh_base::random_array::<8>(self.env.as_ref())).max(1),
        };
        self.transaction = Some(d);
    }

    async fn command_loop(&mut self) -> Flow<()> {
        loop {
            let msg = self.read_message(Phase::Idle).await?;
            self.messages = self.messages.saturating_add(1);
            if self.messages > self.persona.limits.max_messages {
                return Err(EndReason::MessageLimit);
            }
            if msg.ignored && self.persona.session.honour_ignore_status {
                self.anomaly(
                    AnomalyKind::IgnoredMessage,
                    format!("type {:#04x}", msg.ptype),
                );
                continue;
            }
            let reset = msg.first_status
                & (status::RESET_CONNECTION | status::RESET_CONNECTION_SKIP_TRAN)
                != 0;
            let mut prefix = Vec::new();
            if reset {
                self.vars.old_database = self.vars.database.clone();
                self.vars.database = self.login_database.clone();
                self.options.clear();
                self.language = self.persona.login.language.clone();
                self.vars.language = self.language.clone();
                if msg.first_status & status::RESET_CONNECTION_SKIP_TRAN == 0 {
                    self.transaction = None;
                    self.tran_depth = 0;
                }
                let specs = self.persona.session.reset_ack.clone();
                prefix = self.render(&specs)?;
            }
            match msg.ptype {
                // A further try sent behind a refused one: a credential like the first.
                ptype::LOGIN7 if !self.logged_in && self.gone.is_some() => {
                    self.handle_login(&msg).await?;
                }
                ptype::SQL_BATCH => self.handle_batch(&msg, prefix, reset).await?,
                ptype::RPC => self.handle_rpc(&msg, prefix, reset).await?,
                ptype::ATTENTION => {
                    self.emit(TdsEventKind::Attention);
                    let specs = self.persona.session.attention.clone();
                    let mut b = prefix;
                    b.extend(self.render(&specs)?);
                    self.send(&b, Stage::Session).await?;
                }
                ptype::TRANSACTION_MANAGER => self.handle_tm(&msg, prefix).await?,
                ptype::BULK_LOAD => self.handle_bulk_load(&msg, prefix).await?,
                other => {
                    self.anomaly(
                        AnomalyKind::UnexpectedPacket,
                        format!("type {other:#04x} after login"),
                    );
                    self.vars.request_first_byte = c_char_hex(msg.payload.first().copied());
                    let r = self.persona.session.unexpected.clone();
                    self.react(&r, Stage::Session).await?;
                }
            }
        }
    }

    /// A bulk load: the data is decoded for the handler, then answered by the persona's
    /// `bulk_load` (with `{rows}`) or as a miss.
    async fn handle_bulk_load(&mut self, msg: &Message, prefix: Vec<u8>) -> Flow<()> {
        let cfg = self.persona.bulk_load.clone();
        let limits = BulkLimits {
            max_rows: cfg.as_ref().map_or(1000, |c| c.max_rows),
            max_value_chars: cfg.as_ref().map_or(1024, |c| c.max_value_chars),
            max_value_bytes: self.persona.limits.max_value_bytes,
        };
        let load = bulk::decode(&msg.payload, self.tds_version, limits);
        if let Some(e) = &load.error {
            self.anomaly(AnomalyKind::MalformedRequest, format!("bulk load: {e}"));
        }
        self.handler.on_bulk_load(&self.conn, &load);
        if self.gone.is_some() {
            return Ok(());
        }
        let mut b = prefix;
        match cfg {
            Some(c) => {
                self.vars.rows = load.row_count.to_string();
                let specs = match (&load.error, &c.malformed) {
                    (Some(_), Some(m)) => m.clone(),
                    _ => c.response.clone(),
                };
                let r = self.render(&specs);
                self.vars.rows.clear();
                b.extend(r?);
                let d = self.pace(false);
                self.wait(d).await;
            }
            None => {
                self.misses = self.misses.saturating_add(1);
                self.emit(TdsEventKind::Miss(MissRequest::BulkLoad {
                    len: msg.payload.len(),
                }));
                let specs = self.persona.session.miss.clone();
                b.extend(self.render(&specs)?);
            }
        }
        self.send(&b, Stage::Session).await
    }

    /// Passes the message to the handler's relay; `None` when there is none or it declines.
    async fn relay(&mut self, msg: &Message) -> Option<(Vec<u8>, AnswerInfo)> {
        let handler = self.handler.clone();
        let relay = handler.relay()?;
        let view = self.view();
        let req = RelayRequest {
            conn: &self.conn,
            session: &view,
            packet_type: msg.ptype,
            status: msg.first_status,
            payload: &msg.payload,
            tds_version: self.tds_version,
            mars_session: self.mars_sid,
        };
        match relay.relay(&req).await {
            RelayAnswer::Respond { tokens, rule } => Some((
                tokens,
                AnswerInfo {
                    source: ResponseSource::Real,
                    rule,
                },
            )),
            RelayAnswer::Decline => None,
        }
    }

    fn check_descriptor(&mut self, headers: Option<&crate::codec::request::AllHeaders>) {
        if let Some((d, _)) = headers.and_then(|h| h.transaction())
            && d != self.transaction.unwrap_or(0)
        {
            self.anomaly(
                AnomalyKind::TransactionDescriptorMismatch,
                format!(
                    "client {d:#018x}, session {:#018x}",
                    self.transaction.unwrap_or(0)
                ),
            );
        }
    }

    fn pace(&self, miss: bool) -> Duration {
        let mut d = self.persona.pacing.batch.draw(self.env.as_ref());
        if miss {
            d += self.persona.pacing.miss.draw(self.env.as_ref());
        }
        d
    }

    /// The builtin answer for state statements, if the batch is one (`statements`: how many
    /// `SET` statements it holds).
    fn builtin_answer(&mut self, b: Builtin, statements: usize) -> Flow<(Vec<u8>, &'static str)> {
        let s = self.persona.session.clone();
        Ok(match b {
            Builtin::Use(db) => match self.persona.login.find_database(&db).map(str::to_owned) {
                Some(canon) => {
                    self.vars.old_database = self.vars.database.clone();
                    self.vars.database = canon;
                    (self.render(&s.use_database)?, "builtin:use")
                }
                None => {
                    self.vars.requested_database = db;
                    (self.render(&s.use_unknown_database)?, "builtin:use-unknown")
                }
            },
            Builtin::SetOptions(opts) => {
                let own_language = statements == 1
                    && matches!(opts.as_slice(), [(k, v)] if k == "LANGUAGE"
                        && v.eq_ignore_ascii_case(&self.persona.login.language));
                for (k, v) in opts {
                    if k == "LANGUAGE" {
                        self.language = v.clone();
                        self.vars.language = v.clone();
                    }
                    if let Some(slot) = self.options.iter_mut().find(|(n, _)| *n == k) {
                        slot.1 = v;
                    } else if self.options.len() < MAX_OPTIONS {
                        self.options.push((k, v));
                    }
                }
                if let Some(specs) = s.set_language.as_deref().filter(|_| own_language) {
                    (self.render(specs)?, "builtin:set-language")
                } else {
                    let mut out = Vec::new();
                    if let Some(more) = &s.set_batch_more {
                        for _ in 1..statements {
                            if out.len() >= self.persona.limits.max_answer_bytes {
                                break;
                            }
                            out.extend(self.render(more)?);
                        }
                    }
                    out.extend(self.render(&s.set_batch)?);
                    (out, "builtin:set")
                }
            }
            Builtin::BeginTransaction => {
                self.new_transaction();
                self.tran_depth = self.tran_depth.saturating_add(1);
                (self.render(&s.begin_transaction)?, "builtin:begin")
            }
            Builtin::Commit => {
                let specs = match &s.commit_without_transaction {
                    Some(without) if self.tran_depth == 0 => without,
                    _ => &s.commit_transaction,
                };
                let b = self.render(specs)?;
                self.tran_depth = self.tran_depth.saturating_sub(1);
                if self.tran_depth == 0 {
                    self.transaction = None;
                }
                (b, "builtin:commit")
            }
            Builtin::Rollback => {
                let specs = match &s.rollback_without_transaction {
                    Some(without) if self.tran_depth == 0 => without,
                    _ => &s.rollback_transaction,
                };
                let b = self.render(specs)?;
                self.tran_depth = 0;
                self.transaction = None;
                (b, "builtin:rollback")
            }
        })
    }

    async fn ask_responder(&mut self, request: Request<'_>) -> Answer {
        self.vars.trancount = self.tran_depth.to_string();
        let view = self.view();
        let handler = self.handler.clone();
        let ctx = RequestContext {
            conn: &self.conn,
            session: &view,
            request,
            vars: &self.vars,
            env: self.env.as_ref(),
            login_ack: self.login_ack.as_ref(),
        };
        handler.responder().respond(&ctx).await
    }

    async fn handle_batch(&mut self, msg: &Message, prefix: Vec<u8>, reset: bool) -> Flow<()> {
        let lim = &self.persona.limits;
        let batch = match parse_sql_batch(&msg.payload, is_wide(self.tds_version), lim.max_headers)
        {
            Ok(b) => b,
            Err(e) => {
                self.anomaly(AnomalyKind::MalformedRequest, e.to_string());
                let r = self.persona.session.malformed.clone();
                return self.react(&r, Stage::Session).await;
            }
        };
        self.batches = self.batches.saturating_add(1);
        self.check_descriptor(batch.headers.as_ref());
        let classifier_tokens = self.handler.classifier().max_tokens;
        let lexed = lex(&batch.text, classifier_tokens);
        if lexed.unterminated {
            self.anomaly(
                AnomalyKind::UnterminatedSql,
                "unterminated literal or comment",
            );
        }
        let normalized = normalize(&lexed.tokens);
        let facts = classify(
            self.handler.classifier(),
            &Input {
                text: Some(&batch.text),
                calls: Vec::new(),
            },
        );
        let odd_length = self
            .persona
            .session
            .batch_odd_length
            .clone()
            .filter(|_| batch.text_raw.len() % 2 == 1);
        let (bytes, answer) = match builtin(&lexed.tokens) {
            // Nothing is run or looked up for a client that is gone.
            _ if self.gone.is_some() => (Vec::new(), unanswered()),
            _ if let Some(specs) = &odd_length => (
                self.render(specs)?,
                AnswerInfo {
                    source: ResponseSource::Exact,
                    rule: Some("builtin:odd-length".into()),
                },
            ),
            Some(b) => {
                let (bytes, rule) = self.builtin_answer(b, set_statement_count(&lexed.tokens))?;
                (
                    bytes,
                    AnswerInfo {
                        source: ResponseSource::Exact,
                        rule: Some(rule.into()),
                    },
                )
            }
            None => {
                let mode = self.persona.relay;
                let first = if mode == RelayMode::First {
                    self.relay(msg).await
                } else {
                    None
                };
                let ans = match first {
                    Some((tokens, info)) => Answer::Respond {
                        tokens,
                        source: info.source,
                        rule: info.rule,
                    },
                    None => {
                        self.ask_responder(Request::Batch {
                            text: &batch.text,
                            normalized: &normalized,
                        })
                        .await
                    }
                };
                let ans = match ans {
                    Answer::Miss if mode != RelayMode::Never => match self.relay(msg).await {
                        Some((tokens, info)) => Answer::Respond {
                            tokens,
                            source: info.source,
                            rule: info.rule,
                        },
                        None => Answer::Miss,
                    },
                    other => other,
                };
                match ans {
                    Answer::Respond {
                        tokens,
                        source,
                        rule,
                    } => (tokens, AnswerInfo { source, rule }),
                    Answer::Miss => {
                        let specs = self.persona.session.miss.clone();
                        (
                            self.render(&specs)?,
                            AnswerInfo {
                                source: ResponseSource::Miss,
                                rule: None,
                            },
                        )
                    }
                }
            }
        };
        let max = self.persona.limits.max_event_text;
        let (text, truncated) = cap_chars(&batch.text, max);
        let (norm_cap, _) = cap_chars(&normalized, max);
        let is_miss = answer.source == ResponseSource::Miss;
        self.emit(TdsEventKind::Batch {
            text: text.clone(),
            truncated,
            normalized: norm_cap.clone(),
            raw_len: batch.text_raw.len(),
            headers: batch.headers.clone(),
            facts,
            answer,
            reset_connection: reset,
        });
        if is_miss {
            self.misses = self.misses.saturating_add(1);
            self.emit(TdsEventKind::Miss(MissRequest::Batch {
                text,
                normalized: norm_cap,
                raw: cap_bytes(&batch.text_raw),
            }));
        }
        let d = self.pace(is_miss);
        self.wait(d).await;
        let mut out = prefix;
        out.extend(bytes);
        self.send(&out, Stage::Session).await
    }

    async fn handle_rpc(&mut self, msg: &Message, prefix: Vec<u8>, reset: bool) -> Flow<()> {
        let lim = &self.persona.limits;
        let limits = RpcLimits {
            max_calls: lim.max_rpc_calls,
            max_params: lim.max_rpc_params,
            max_value: lim.max_value_bytes,
            max_headers: lim.max_headers,
        };
        let req = match parse_rpc(&msg.payload, is_wide(self.tds_version), limits) {
            Ok(r) if !r.calls.is_empty() => r,
            Ok(_) => {
                self.anomaly(AnomalyKind::MalformedRequest, "RPC without a call");
                let r = self.persona.session.malformed.clone();
                return self.react(&r, Stage::Session).await;
            }
            Err(e) => {
                self.anomaly(AnomalyKind::MalformedRequest, e.to_string());
                let r = self.persona.session.malformed.clone();
                return self.react(&r, Stage::Session).await;
            }
        };
        self.rpcs = self.rpcs.saturating_add(1);
        self.check_descriptor(req.headers.as_ref());
        if !req.unparsed.is_empty() {
            self.anomaly(
                AnomalyKind::UnparsedRpc,
                req.stop_reason.clone().unwrap_or_default(),
            );
        }
        let max_text = self.persona.limits.max_event_text;
        let mut facts: Vec<Fact> = Vec::new();
        let prefix_len = prefix.len();
        let mut out = prefix;
        let mut answer = AnswerInfo {
            source: ResponseSource::Exact,
            rule: None,
        };
        let mut summaries = Vec::new();
        let mode = self.persona.relay;
        let gone = self.gone.is_some();
        if gone {
            answer = unanswered();
        }
        let relayed_first = if mode == RelayMode::First && !gone {
            self.relay(msg).await
        } else {
            None
        };
        let mut misses: Vec<MissRequest> = Vec::new();
        let mut full = false;
        for call in &req.calls {
            let proc = call.proc.display_name();
            let prepared = if gone || relayed_first.is_some() {
                PreparedCall::Plain
            } else {
                self.prepared_call(call, &proc)
            };
            let statement = match &prepared {
                PreparedCall::Execute(text) => Some(text.clone()),
                _ => statement_of(call),
            };
            let normalized = statement
                .as_deref()
                .map(|s| normalize(&lex(s, self.handler.classifier().max_tokens).tokens));
            let pcall = ProcCall {
                name: proc.rsplit('.').next().unwrap_or(&proc).to_uppercase(),
                full_name: proc.clone(),
                args: call
                    .params
                    .iter()
                    .map(|p| CallArg {
                        name: non_empty(&p.name.to_uppercase()),
                        value: p.rendered().unwrap_or_default(),
                        is_string: matches!(
                            p.type_info.code(),
                            code::NVARCHAR
                                | code::NCHAR
                                | code::NTEXT
                                | code::BIGVARCHAR
                                | code::BIGCHAR
                                | code::TEXT
                        ),
                    })
                    .collect(),
            };
            for f in classify(
                self.handler.classifier(),
                &Input {
                    text: statement.as_deref(),
                    calls: vec![pcall],
                },
            ) {
                if !facts.contains(&f) {
                    facts.push(f);
                }
            }
            summaries.push(CallSummary {
                proc: proc.clone(),
                option_flags: call.option_flags,
                params: call
                    .params
                    .iter()
                    .map(|p| ParamSummary {
                        name: p.name.clone(),
                        type_code: p.type_info.code(),
                        value: p.rendered().map(|v| cap_chars(&v, max_text).0),
                        len: p.value.data.len(),
                    })
                    .collect(),
                complete: call.complete,
            });
            if relayed_first.is_some() || full || gone {
                continue;
            }
            if out.len() >= self.persona.limits.max_answer_bytes {
                full = true;
                self.anomaly(
                    AnomalyKind::LimitReached,
                    "RPC answer over the limit: further calls are not answered",
                );
                continue;
            }
            self.vars.procedure.clone_from(&proc);
            // What the engine answers itself.
            let own = match (&prepared, &call.proc) {
                _ if !call.complete && req.unknown_type.is_some() => {
                    if let Some(u) = &req.unknown_type {
                        self.vars.param_number = u.parameter.to_string();
                        self.vars.param_name.clone_from(&u.name);
                        self.vars.param_type = format!("{:02x}", u.data_type);
                    }
                    self.persona.session.rpc_unknown_type.clone()
                }
                (PreparedCall::UnknownHandle, _) => self
                    .persona
                    .session
                    .prepared
                    .as_ref()
                    .map(|c| c.unknown_handle.clone()),
                (_, ProcRef::Id { id }) if proc_name_for_id(*id).is_none() => {
                    self.persona.session.unknown_proc_id.clone()
                }
                _ => None,
            };
            if let Some(specs) = own {
                out.extend(self.render(&specs)?);
                continue;
            }
            let ans = self
                .ask_responder(Request::Rpc {
                    call,
                    statement: statement.as_deref(),
                    normalized: normalized.as_deref(),
                })
                .await;
            match ans {
                Answer::Respond {
                    tokens,
                    source,
                    rule,
                } => {
                    out.extend(tokens);
                    if answer.source != ResponseSource::Miss {
                        answer = AnswerInfo { source, rule };
                    }
                }
                Answer::Miss => {
                    let session = &self.persona.session;
                    let specs = session.rpc_miss.as_ref().unwrap_or(&session.miss).clone();
                    out.extend(self.render(&specs)?);
                    answer = AnswerInfo {
                        source: ResponseSource::Miss,
                        rule: None,
                    };
                    let st = statement.as_deref().map(|s| cap_chars(s, max_text).0);
                    let nm = normalized.as_deref().map(|s| cap_chars(s, max_text).0);
                    misses.push(MissRequest::Rpc {
                        proc,
                        statement: st,
                        normalized: nm,
                        raw: cap_bytes(&msg.payload),
                    });
                }
            }
        }
        let relayed = match relayed_first {
            Some(r) => Some(r),
            None if !misses.is_empty() && mode != RelayMode::Never => self.relay(msg).await,
            None => None,
        };
        match relayed {
            Some((tokens, info)) => {
                // The twin answered the whole message: what the responder gave is dropped.
                out.truncate(prefix_len);
                out.extend(tokens);
                answer = info;
            }
            None => {
                for m in misses {
                    self.misses = self.misses.saturating_add(1);
                    self.emit(TdsEventKind::Miss(m));
                }
            }
        }
        let is_miss = answer.source == ResponseSource::Miss;
        self.emit(TdsEventKind::Rpc {
            calls: summaries,
            unparsed_len: req.unparsed.len(),
            facts,
            answer,
            reset_connection: reset,
        });
        let d = self.pace(is_miss);
        self.wait(d).await;
        self.send(&out, Stage::Session).await
    }

    /// Keeps the handle table for `sp_prepare` and friends; sets `{handle}`.
    fn prepared_call(&mut self, call: &RpcCall, proc: &str) -> PreparedCall {
        let Some(cfg) = &self.persona.session.prepared else {
            return PreparedCall::Plain;
        };
        let max = cfg.max_statements;
        let name = proc.rsplit('.').next().unwrap_or(proc).to_lowercase();
        let first_int = || {
            call.params
                .first()
                .and_then(|p| p.rendered())
                .and_then(|v| v.parse::<u32>().ok())
        };
        match name.as_str() {
            "sp_prepare" | "sp_prepexec" => {
                let Some(text) = statement_of(call) else {
                    return PreparedCall::Plain;
                };
                let handle = self.next_handle;
                self.next_handle = self.next_handle.saturating_add(1);
                while self.prepared.len() >= max {
                    self.prepared.pop_front();
                }
                // Bounded by the message limit for each of at most `max` statements; the
                // oldest go first.
                let kept: usize = self.prepared.iter().map(|(_, t)| t.len()).sum();
                if kept.saturating_add(text.len()) > self.persona.limits.max_message_bytes {
                    self.prepared.clear();
                }
                self.prepared.push_back((handle, text));
                self.vars.handle = handle.to_string();
                PreparedCall::Plain
            }
            "sp_execute" => {
                let handle = first_int().unwrap_or(0);
                self.vars.handle = handle.to_string();
                self.prepared
                    .iter()
                    .find(|(h, _)| *h == handle)
                    .map_or(PreparedCall::UnknownHandle, |(_, t)| {
                        PreparedCall::Execute(t.clone())
                    })
            }
            "sp_unprepare" => {
                let handle = first_int().unwrap_or(0);
                self.vars.handle = handle.to_string();
                self.prepared.retain(|(h, _)| *h != handle);
                PreparedCall::Plain
            }
            _ => PreparedCall::Plain,
        }
    }

    async fn handle_tm(&mut self, msg: &Message, prefix: Vec<u8>) -> Flow<()> {
        let lim = self.persona.limits.max_headers;
        let req = match parse_transaction_manager(&msg.payload, is_wide(self.tds_version), lim) {
            Ok(r) => r,
            Err(e) => {
                self.anomaly(AnomalyKind::MalformedRequest, e.to_string());
                let r = self.persona.session.malformed.clone();
                return self.react(&r, Stage::Session).await;
            }
        };
        self.check_descriptor(req.headers.as_ref());
        if self.gone.is_some() {
            self.emit(TdsEventKind::TransactionManager {
                request_type: req.request_type,
                answer: unanswered(),
            });
            return Ok(());
        }
        let s = self.persona.session.clone();
        let (bytes, answer) = match req.request_type {
            tm::BEGIN_XACT => {
                self.new_transaction();
                self.tran_depth = self.tran_depth.saturating_add(1);
                // The request starts with the isolation level (0: unchanged).
                let isolation = req.data.first().copied().unwrap_or(0);
                let specs = match &s.tm_begin_isolation {
                    Some(with) if isolation != 0 => with,
                    _ => &s.tm_begin,
                };
                (self.render(specs)?, Some("builtin:tm-begin"))
            }
            tm::COMMIT_XACT => {
                let b = self.render(&s.tm_commit)?;
                self.tran_depth = self.tran_depth.saturating_sub(1);
                if self.tran_depth == 0 {
                    self.transaction = None;
                }
                (b, Some("builtin:tm-commit"))
            }
            tm::ROLLBACK_XACT => {
                let b = self.render(&s.tm_rollback)?;
                self.tran_depth = 0;
                self.transaction = None;
                (b, Some("builtin:tm-rollback"))
            }
            other => {
                let own = match other {
                    tm::SAVE_XACT => &s.tm_save,
                    tm::GET_DTC_ADDRESS | tm::PROPAGATE_XACT | tm::PROMOTE_XACT => &None,
                    _ => &s.tm_unknown,
                };
                self.vars.request_type = other.to_string();
                if let Some(specs) = own {
                    (self.render(specs)?, Some("builtin:tm"))
                } else {
                    self.misses = self.misses.saturating_add(1);
                    self.emit(TdsEventKind::Miss(MissRequest::TransactionManager {
                        request_type: other,
                    }));
                    (self.render(&s.miss)?, None)
                }
            }
        };
        self.emit(TdsEventKind::TransactionManager {
            request_type: req.request_type,
            answer: AnswerInfo {
                source: if answer.is_some() {
                    ResponseSource::Exact
                } else {
                    ResponseSource::Miss
                },
                rule: answer.map(str::to_owned),
            },
        });
        let mut out = prefix;
        out.extend(bytes);
        self.send(&out, Stage::Session).await
    }
}

/// What the handle table says about one procedure call.
enum PreparedCall {
    /// Nothing to add.
    Plain,
    /// `sp_execute` of this statement.
    Execute(String),
    /// `sp_execute` of a handle nothing was prepared under.
    UnknownHandle,
}

/// The answer of a request nothing was done for.
fn unanswered() -> AnswerInfo {
    AnswerInfo {
        source: ResponseSource::Unanswered,
        rule: None,
    }
}

fn serde_json_lite(issues: &[login7::LoginIssue]) -> String {
    issues
        .iter()
        .map(|i| format!("{i:?}"))
        .collect::<Vec<_>>()
        .join("; ")
}
