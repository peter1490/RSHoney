//! The connection state machine.

use std::collections::{BTreeMap, HashMap};
use std::io::Write as _;
use std::ops::Range;
use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use rsa::traits::PublicKeyParts;
use rsh_base::{AuthDecision, BoxedIo, CapturedCredential, CapturedSecret, ConnInfo, Env};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::Instant;

use crate::auth::{
    ED25519_NONCE_LEN, ED25519_SIGNATURE_LEN, PARSEC_NONCE_LEN, caching_sha2_response, ct_eq,
    ed25519_verify, native_crackable, native_response, parsec_salt, parsec_verify, rsa_password,
};
use crate::budget::Charge;
use crate::catalog::{MAX_BYTES, MAX_NOTES, MAX_VALUE, Note, NoteLevel, SessionTable};
use crate::classify::{Classification, truncate_str};
use crate::codec::{
    BinParam, ChangeUser, ClientHello, CodecError, ColumnDef, Command, HandshakeResponse,
    MAX_PACKET_PAYLOAD, bulk_flags, caps, column_flags, enc, ext_caps, parse_bulk_execute,
    parse_client_hello_with, parse_command, parse_execute, put_lenenc, put_lenenc_bytes, status,
    text_to_binary,
};
use crate::events::{
    AnomalyKind, Attribute, EndReason, FileRequestKind, InitialResponse, MyEvent, MyEventKind,
    PasswordPath, StatementOutcome, TlsOutcome,
};
use crate::handler::{Admission, MyHandler};
use crate::io::PrefixedIo;
use crate::persona::{
    AccountMatch, AdmissionPoint, BulkConfig, BulkInsertId, ChangeUserAuth, CommandReply, ConnType,
    EarlyData, FactorAnswer, FastAuth, Field, Item, LimitAction, MalformedScramble, MyPersona,
    OutOfOrderSeq, Plugin, PrepareMiss, SetOptionReply, SwitchScramble, TlsResponseCaps, UnitValue,
    ValueCheck, Variable,
};
use crate::responder::{
    Answer, Cell, Effect, ErrorOut, PreparedInfo, QueryPath, QueryRequest, SessionState, Statement,
    StatementResult,
};
use crate::secrets::{self, Reports as _};
use crate::sqltok::{Dialect, TokenKind, Tokens, normalize, split_statements, tokenize_for_server};
use crate::upload::{UploadMeta, UploadOrigin, UploadStream};
use crate::{MySummary, SERVICE};

const D: Dialect = Dialect::MYSQL;

/// Nothing but white space, control characters and statement separators.
fn is_blank(text: &[u8]) -> bool {
    text.iter().all(|&b| b <= b' ' || b == b';')
}

type Flow<T = ()> = Result<T, EndReason>;

/// Longest identifier (user, database) kept from the handshake.
const MAX_IDENTIFIER: usize = 1024;
/// Tracking entry types (protocol constants).
const TRACK_SYSTEM_VARIABLES: u8 = 0;
const TRACK_SCHEMA: u8 = 1;
const TRACK_STATE_CHANGE: u8 = 2;
const TRACK_TRANSACTION_STATE: u8 = 5;
/// Bytes of user variables, and of prepared statement texts, a miss event carries.
const SNAPSHOT_BYTES: usize = 64 * 1024;
/// The state of a transaction begun by a statement and nothing done in it, and of none.
const IN_TRANSACTION: &str = "T_______";
const NO_TRANSACTION: &str = "________";
/// Auth-more-data markers (protocol constants).
const MORE_DATA: u8 = 0x01;
const FAST_AUTH_SUCCESS: u8 = 0x03;
const PERFORM_FULL_AUTH: u8 = 0x04;
const AUTH_SWITCH: u8 = 0xfe;
/// Public-key request bytes per plugin (protocol constants).
const CACHING_SHA2_KEY_REQUEST: u8 = 0x02;
const SHA256_KEY_REQUEST: u8 = 0x01;
/// MariaDB `COM_STMT_BULK_EXECUTE` (protocol constant).
const COM_STMT_BULK_EXECUTE: u8 = 0xfa;
/// First byte of a TLS handshake record (RFC 8446 content type 22).
const TLS_HANDSHAKE_RECORD: u8 = 0x16;

#[derive(Default)]
struct Stats {
    bytes_in: u64,
    bytes_out: u64,
    peak_buffered: usize,
    statements: u32,
    misses: u32,
    credentials: u32,
    uploads: u32,
}

struct LongData {
    stream: UploadStream,
    meta: UploadMeta,
    preview: Vec<u8>,
}

struct Prepared {
    stmt: Arc<Statement>,
    params: usize,
    types: Option<Vec<(u8, bool)>>,
    long_data: BTreeMap<u16, LongData>,
    /// Rows of the open cursor, encoded.
    cursor: Option<Cursor>,
    /// Result columns the client last received for this statement (MariaDB metadata
    /// caching).
    meta_sent: Option<Vec<ColumnDef>>,
}

struct Cursor {
    rows: std::collections::VecDeque<Vec<u8>>,
    bytes: usize,
}

/// Which deadline a wait is bounded by.
#[derive(Clone, Copy)]
enum Wait {
    Auth,
    Command,
}

/// The client takes no more replies: what it had sent is still read and recorded.
struct Gone {
    /// What it was lost to.
    end: EndReason,
    /// Nothing is read after this.
    until: Instant,
    /// Bytes still read at most.
    left: u64,
    /// The `Unanswered` event was sent.
    announced: bool,
}

enum ReadOutcome {
    Read(std::io::Result<usize>),
    Timeout,
    Shutdown,
}

#[derive(Default)]
struct Track {
    /// One entry per variable, in the order they changed.
    variables: Vec<(String, String)>,
    schema: Option<String>,
    state: bool,
    /// The transaction state: `Some(None)` marks a change with nothing to report (`BEGIN`
    /// inside a transaction).
    transaction: Option<Option<&'static str>>,
}

pub(crate) struct Session {
    /// Packet bytes held before login, against the shared budget.
    pre_auth: Charge,
    io: Option<BoxedIo>,
    rbuf: BytesMut,
    plain: BytesMut,
    out: Vec<u8>,
    seq: u8,
    cseq: u8,
    compressed: bool,
    /// The compressed protocol carries zstd frames (else zlib).
    zstd: bool,
    conn: ConnInfo,
    persona: Arc<MyPersona>,
    handler: Arc<dyn MyHandler>,
    env: Arc<dyn Env>,
    start_mono: Duration,
    session_deadline: Instant,
    auth_deadline: Instant,
    ev_seq: u64,
    stats: Stats,
    state: SessionState,
    initial_vars: BTreeMap<String, (String, String)>,
    /// The client was told a statement began a transaction, and not yet that it ended.
    begun: bool,
    /// Collation number and bytes per character results are sent in, and the default the
    /// persona's columns are written for (`None`: no conversion).
    results: Option<(u16, u32)>,
    default_results: Option<(u16, u32)>,
    server_caps: u32,
    client_caps: u32,
    caps: u32,
    hello_seen: bool,
    conn_id: u32,
    scramble: Vec<u8>,
    attrs: Vec<(String, String)>,
    driver: Option<String>,
    interactive: bool,
    prepared: HashMap<u32, Prepared>,
    next_stmt: u32,
    upload_index: u32,
    auth_rounds: usize,
    rsa: Option<(rsa::PrivateKey, rsa::PublicKey)>,
    logged_in: bool,
    /// The passwords credential events reported: the only ones cut out of other events.
    passwords: secrets::Reported,
    track: Track,
    /// Conditions in the diagnostics area (see `persona.session.diagnostics`).
    diag: u16,
    /// A fatal error was sent in the command phase: end after flushing.
    pending_end: Option<String>,
    gone: Option<Gone>,
    /// A login request was read: what follows can be read as commands.
    responded: bool,
    /// The statement being answered names tables (with autocommit off it opens a
    /// transaction).
    touches_tables: bool,
    /// The statement being answered commits implicitly.
    commits_now: bool,
    /// The statement being answered uses up the access mode given to the next transaction.
    used_by_now: bool,
    /// MariaDB extended capabilities in effect (client ∧ acted upon).
    ext_caps: u32,
    /// Last statement prepared, unless a prepare failed since (MariaDB statement id -1).
    last_prepared: Option<u32>,
    /// Prepared statement whose execution is being answered (metadata caching).
    current_stmt: Option<u32>,
    /// The session's tables before the open transaction first changed them.
    tables_before: Option<Vec<SessionTable>>,
    /// The response sent before an authentication switch, until the attempt's event takes it.
    pending_initial: Option<Box<InitialResponse>>,
    /// The persona's facts, and `auth_public_key` from its key pair.
    facts: Arc<BTreeMap<String, String>>,
}

fn lossy(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

fn cut(b: &[u8], max: usize) -> String {
    lossy(b.get(..b.len().min(max)).unwrap_or_default())
}

fn until_nul(b: &[u8]) -> Vec<u8> {
    b.split(|&x| x == 0).next().unwrap_or_default().to_vec()
}

fn trim_ascii(b: &[u8]) -> &[u8] {
    let start = b
        .iter()
        .position(|c| !c.is_ascii_whitespace())
        .unwrap_or(b.len());
    let end = b
        .iter()
        .rposition(|c| !c.is_ascii_whitespace())
        .map_or(start, |e| e + 1);
    b.get(start..end.max(start)).unwrap_or_default()
}

/// Inflates one zstd frame that must give exactly `ulen` bytes. The window the frame may ask
/// for is bounded by its declared length, so a hostile header cannot make it allocate more.
fn zstd_inflate(body: &[u8], ulen: usize) -> Option<Vec<u8>> {
    let mut d = ruzstd::decoding::FrameDecoder::new();
    let window = u64::try_from(ulen)
        .ok()?
        .checked_next_power_of_two()?
        .max(1 << 20);
    d.set_max_window_size(window);
    let mut out = Vec::with_capacity(ulen);
    d.decode_all_to_vec(body, &mut out).ok()?;
    (out.len() == ulen).then_some(out)
}

fn u24(b: &[u8]) -> usize {
    let g = |i: usize| usize::from(b.get(i).copied().unwrap_or(0));
    g(0) | (g(1) << 8) | (g(2) << 16)
}

/// Whether the statement begins with one of these word sequences.
fn leading(st: &Statement, sequences: &[Vec<String>]) -> bool {
    sequences.iter().any(|words| {
        st.tokens.len() >= words.len()
            && words
                .iter()
                .zip(&st.tokens)
                .all(|(w, t)| t.kind == TokenKind::Word && t.ident_eq(w))
    })
}

/// Whether one of these word sequences stands somewhere in the statement.
fn holds(st: &Statement, sequences: &[Vec<String>]) -> bool {
    sequences.iter().any(|words| {
        !words.is_empty()
            && st.tokens.windows(words.len()).any(|at| {
                words
                    .iter()
                    .zip(at)
                    .all(|(w, t)| t.kind == TokenKind::Word && t.ident_eq(w))
            })
    })
}

fn parse_bool(v: &str) -> Option<bool> {
    match v.trim().to_ascii_lowercase().as_str() {
        "1" | "on" | "true" => Some(true),
        "0" | "off" | "false" => Some(false),
        _ => None,
    }
}

/// What the check of a variable makes of a value.
enum Judged {
    Refused(ErrorOut),
    /// The value the server keeps, and its warnings.
    Store(String, Vec<Note>),
    AsWritten,
}

/// `+h:mm` or `-h:mm` as the server writes it, from -13:59 to +14:00.
fn zone_offset(text: &str) -> Option<String> {
    let sign = text.get(..1)?;
    let (hours, minutes) = text.get(1..)?.split_once(':')?;
    let digits = |s: &str, max: usize| {
        (!s.is_empty() && s.len() <= max && s.bytes().all(|b| b.is_ascii_digit()))
            .then(|| s.parse::<u32>().ok())
            .flatten()
    };
    let (h, m) = (digits(hours, 2)?, digits(minutes, 2)?);
    let total = h.checked_mul(60)?.checked_add(m)?;
    let limit = if sign == "+" { 14 * 60 } else { 14 * 60 - 1 };
    (m < 60 && total <= limit).then(|| format!("{sign}{h:02}:{m:02}"))
}

/// Passwords reported from one statement; all of them are cut out of its events.
const MAX_STATEMENT_SECRETS: usize = 256;

/// Databases a session may create or drop in its own view.
const MAX_SESSION_DATABASES: usize = 32;
/// Tables a session is remembered to have created.
const MAX_SESSION_TABLES: usize = 64;

/// Longest wait before one result, whatever a descriptor asks for.
const MAX_DELAY_MS: u64 = 30_000;

/// A statement as events show it.
struct Shown {
    raw: String,
    normalized: String,
    normalized_literals: String,
    params: Vec<BinParam>,
    found: secrets::Found,
}

/// A command body as events show it: a replica's registration carries its password.
fn shown_body(code: u8, body: &[u8]) -> Vec<u8> {
    let password = crate::codec::parse_replication(code, body)
        .and_then(|c| c.password)
        .filter(|p| !p.is_empty());
    let Some(password) = password else {
        return body.to_vec();
    };
    match body.windows(password.len()).rposition(|w| w == password) {
        Some(at) => {
            let mut out = body.get(..at).unwrap_or_default().to_vec();
            out.extend_from_slice(secrets::REDACTED.as_bytes());
            out.extend_from_slice(body.get(at + password.len()..).unwrap_or_default());
            out
        }
        None => body.to_vec(),
    }
}

fn secret_of(pw: Vec<u8>) -> CapturedSecret {
    match String::from_utf8(pw) {
        Ok(password) => CapturedSecret::Plaintext { password },
        Err(e) => CapturedSecret::PlaintextBytes {
            password: e.into_bytes(),
        },
    }
}

/// Path of a `LOAD DATA|XML … LOCAL INFILE '<path>'` statement.
fn local_infile(st: &Statement) -> Option<String> {
    let t = &st.tokens;
    if !t.first()?.is_word("load") {
        return None;
    }
    let kind = t.get(1)?;
    if !(kind.is_word("data") || kind.is_word("xml")) {
        return None;
    }
    let mut i = 2;
    while t
        .get(i)
        .is_some_and(|x| x.is_word("low_priority") || x.is_word("concurrent"))
    {
        i += 1;
    }
    if !t.get(i)?.is_word("local") || !t.get(i + 1)?.is_word("infile") {
        return None;
    }
    Some(match t.get(i + 2) {
        Some(p) if p.kind == TokenKind::String => p.value.clone(),
        Some(p) => st.text_of(p).to_owned(),
        None => String::new(),
    })
}

impl Session {
    pub(crate) fn new(
        io: BoxedIo,
        conn: ConnInfo,
        persona: Arc<MyPersona>,
        handler: Arc<dyn MyHandler>,
        env: Arc<dyn Env>,
    ) -> Self {
        let now = Instant::now();
        let session_deadline = now + Duration::from_millis(persona.timeouts.session_ms);
        let auth_deadline = now + Duration::from_millis(persona.timeouts.connect.ms);
        let start_mono = env.monotonic();
        let rsa = persona
            .auth
            .key_pair
            .as_ref()
            .and_then(|kp| crate::auth::load_key_pair(kp).ok());
        let mut facts = persona.facts.clone();
        if let Some(kp) = &persona.auth.key_pair {
            facts
                .entry("auth_public_key".to_owned())
                .or_insert_with(|| kp.public_key_pem.clone());
        }
        Self {
            io: Some(io),
            facts: Arc::new(facts),
            rbuf: BytesMut::with_capacity(8192),
            plain: BytesMut::with_capacity(8192),
            out: Vec::new(),
            seq: 0,
            cseq: 0,
            compressed: false,
            zstd: false,
            conn,
            persona,
            pre_auth: Charge::new(handler.pre_auth_budget()),
            handler,
            env,
            start_mono,
            session_deadline,
            auth_deadline,
            ev_seq: 0,
            stats: Stats::default(),
            state: SessionState::default(),
            initial_vars: BTreeMap::new(),
            begun: false,
            results: None,
            default_results: None,
            server_caps: 0,
            client_caps: 0,
            caps: 0,
            hello_seen: false,
            conn_id: 0,
            scramble: Vec::new(),
            attrs: Vec::new(),
            driver: None,
            interactive: false,
            prepared: HashMap::new(),
            next_stmt: 1,
            upload_index: 0,
            auth_rounds: 0,
            tables_before: None,
            pending_initial: None,
            rsa,
            logged_in: false,
            passwords: secrets::Reported::default(),
            track: Track::default(),
            diag: 0,
            pending_end: None,
            gone: None,
            responded: false,
            touches_tables: true,
            commits_now: false,
            used_by_now: false,
            ext_caps: 0,
            last_prepared: None,
            current_stmt: None,
        }
    }

    // -----------------------------------------------------------------------------------------
    // Plumbing
    // -----------------------------------------------------------------------------------------

    fn elapsed_ms(&self) -> u64 {
        let d = self.env.monotonic().saturating_sub(self.start_mono);
        u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
    }

    fn event(&mut self, kind: MyEventKind) -> MyEvent {
        let ev = MyEvent {
            seq: self.ev_seq,
            elapsed_ms: self.elapsed_ms(),
            kind,
        };
        self.ev_seq += 1;
        ev
    }

    fn emit(&mut self, kind: MyEventKind) {
        // The first record of something sent by a client that is gone says so first.
        let sent = matches!(
            kind,
            MyEventKind::Command { .. }
                | MyEventKind::Statement { .. }
                | MyEventKind::Credential { .. }
                | MyEventKind::ChangeUser { .. }
                | MyEventKind::Prepared { .. }
                | MyEventKind::UploadStart { .. }
        );
        if sent
            && let Some(g) = &mut self.gone
            && !std::mem::replace(&mut g.announced, true)
        {
            let reason = g.end.clone();
            let ev = self.event(MyEventKind::Unanswered { reason });
            self.handler.on_event(&self.conn, &ev);
        }
        let ev = self.event(kind);
        self.handler.on_event(&self.conn, &ev);
    }

    fn anomaly(&mut self, kind: AnomalyKind) {
        tracing::debug!(?kind, "mysql anomaly");
        self.emit(MyEventKind::Anomaly { kind });
    }

    fn truncate(&self, b: &[u8]) -> Vec<u8> {
        b.get(..b.len().min(self.persona.limits.max_event_bytes))
            .unwrap_or_default()
            .to_vec()
    }

    fn truncate_text(&self, s: &str) -> String {
        truncate_str(s, self.persona.limits.max_event_bytes).to_owned()
    }

    fn random_u64(&self) -> u64 {
        u64::from_le_bytes(rsh_base::random_array::<8>(self.env.as_ref()))
    }

    fn random_in(&self, lo: u64, hi: u64) -> u64 {
        if hi <= lo {
            return lo;
        }
        let span = (hi - lo).saturating_add(1);
        lo + self.random_u64() % span
    }

    fn new_scramble(&self) -> Vec<u8> {
        let rule = &self.persona.greeting.scramble;
        let allowed: Vec<u8> = (rule.min..=rule.max)
            .filter(|b| !rule.exclude.contains(b))
            .collect();
        let mut raw = vec![0u8; rule.len];
        self.env.fill_random(&mut raw);
        raw.iter()
            .map(|&r| {
                allowed
                    .get(usize::from(r) % allowed.len().max(1))
                    .copied()
                    .unwrap_or(rule.min)
            })
            .collect()
    }

    fn put(&mut self, payload: &[u8]) {
        crate::codec::frame(&mut self.out, &mut self.seq, payload);
    }

    fn compress(&mut self, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len() + 16);
        let min = self.persona.compression.min_length;
        let level = flate2::Compression::new(self.persona.compression.level);
        for chunk in data.chunks(MAX_PACKET_PAYLOAD) {
            let mut body = chunk.to_vec();
            let mut ulen = 0usize;
            if chunk.len() >= min && self.zstd {
                let c = ruzstd::encoding::compress_to_vec(
                    chunk,
                    ruzstd::encoding::CompressionLevel::Fastest,
                );
                if c.len() <= MAX_PACKET_PAYLOAD {
                    body = c;
                    ulen = chunk.len();
                }
            } else if chunk.len() >= min {
                let mut e = flate2::write::ZlibEncoder::new(Vec::new(), level);
                if e.write_all(chunk).is_ok()
                    && let Ok(c) = e.finish()
                    && c.len() <= MAX_PACKET_PAYLOAD
                {
                    body = c;
                    ulen = chunk.len();
                }
            }
            out.extend_from_slice(&(body.len() as u32).to_le_bytes()[..3]);
            out.push(self.cseq);
            self.cseq = self.cseq.wrapping_add(1);
            out.extend_from_slice(&(ulen as u32).to_le_bytes()[..3]);
            out.extend_from_slice(&body);
        }
        out
    }

    /// Writes what is queued. A failed write does not end the session here: the client is then
    /// gone, and what it had sent is still recorded.
    async fn flush(&mut self) -> Flow {
        if self.gone.is_some() {
            self.out.clear();
            return Ok(());
        }
        if self.out.is_empty() {
            return Ok(());
        }
        let data = std::mem::take(&mut self.out);
        let data = if self.compressed {
            self.compress(&data)
        } else {
            data
        };
        let Some(io) = self.io.as_mut() else {
            return Ok(());
        };
        let deadline = self.session_deadline;
        let res = tokio::time::timeout_at(deadline, async {
            io.write_all(&data).await?;
            io.flush().await
        })
        .await;
        match res {
            Ok(Ok(())) => {
                self.stats.bytes_out = self.stats.bytes_out.saturating_add(data.len() as u64);
            }
            Ok(Err(e)) => self.lose(EndReason::Io {
                error: e.to_string(),
            }),
            Err(_) => self.lose(EndReason::Timeout {
                state: "session".into(),
            }),
        }
        Ok(())
    }

    /// The client is gone for `end`: from now on nothing is written or run, and reading stops
    /// after the grace of the persona.
    fn lose(&mut self, end: EndReason) {
        if self.gone.is_some() {
            return;
        }
        let l = &self.persona.limits;
        self.gone = Some(Gone {
            end,
            until: Instant::now() + Duration::from_millis(l.close_grace_ms),
            left: l.close_grace_bytes,
            announced: false,
        });
        self.out.clear();
    }

    async fn sleep_ms(ms: u64) {
        if ms > 0 {
            tokio::time::sleep(Duration::from_millis(ms)).await;
        }
    }

    fn deadline(&self, wait: Wait) -> (Instant, &'static str) {
        let (d, state) = match wait {
            Wait::Auth => (self.auth_deadline, "connect"),
            Wait::Command => {
                let t = &self.persona.timeouts;
                let ms = |x: &crate::persona::Timeout| {
                    x.variable
                        .as_deref()
                        .and_then(|v| self.state.variable(v))
                        .and_then(|v| v.trim().parse::<u64>().ok())
                        .filter(|secs| *secs > 0)
                        .map_or(x.ms, |secs| secs.saturating_mul(1000))
                };
                match (&t.interactive, self.interactive) {
                    (Some(i), true) => {
                        (Instant::now() + Duration::from_millis(ms(i)), "interactive")
                    }
                    _ => (Instant::now() + Duration::from_millis(ms(&t.wait)), "wait"),
                }
            }
        };
        if self.session_deadline < d {
            (self.session_deadline, "session")
        } else {
            (d, state)
        }
    }

    async fn on_timeout(&mut self, state: &str) -> EndReason {
        self.emit(MyEventKind::Timeout {
            state: state.to_owned(),
        });
        let t = &self.persona.timeouts;
        let key = match state {
            "connect" => t.connect.error.clone(),
            "wait" => t.wait.error.clone(),
            "interactive" => t.interactive.as_ref().and_then(|x| x.error.clone()),
            _ => None,
        };
        if let Some(k) = key {
            if self.logged_in {
                // Unsolicited: no command is in progress.
                self.seq = 0;
                self.cseq = 0;
            }
            self.put_error(&k, &[]);
            let _ = self.flush().await;
        }
        EndReason::Timeout {
            state: state.to_owned(),
        }
    }

    /// Reads once into the transport buffer (`plain == false`) or the packet buffer.
    async fn read_some(&mut self, wait: Wait, plain: bool) -> Flow {
        let (deadline, state) = match &self.gone {
            Some(g) => {
                if g.left == 0 || Instant::now() >= g.until {
                    return Err(EndReason::ClientClosed);
                }
                (g.until, "gone")
            }
            None => self.deadline(wait),
        };
        let handler = self.handler.clone();
        let shutdown = handler.shutdown_signal();
        let Some(io) = self.io.as_mut() else {
            return Err(EndReason::ClientClosed);
        };
        let buf = if plain {
            &mut self.plain
        } else {
            &mut self.rbuf
        };
        buf.reserve(8192);
        let res = tokio::select! {
            r = io.read_buf(buf) => ReadOutcome::Read(r),
            _ = tokio::time::sleep_until(deadline) => ReadOutcome::Timeout,
            _ = shutdown => ReadOutcome::Shutdown,
        };
        match res {
            ReadOutcome::Timeout if state == "gone" => Err(EndReason::ClientClosed),
            ReadOutcome::Timeout => Err(self.on_timeout(state).await),
            ReadOutcome::Shutdown => {
                if self.persona.errors.contains_key("shutdown") {
                    if self.logged_in {
                        self.seq = 0;
                        self.cseq = 0;
                    }
                    self.put_error("shutdown", &[]);
                    let _ = self.flush().await;
                }
                Err(EndReason::Shutdown)
            }
            ReadOutcome::Read(Ok(0)) => Err(EndReason::ClientClosed),
            ReadOutcome::Read(Ok(k)) => {
                self.stats.bytes_in = self.stats.bytes_in.saturating_add(k as u64);
                if let Some(g) = &mut self.gone {
                    g.left = g.left.saturating_sub(k as u64);
                }
                self.stats.peak_buffered = self
                    .stats
                    .peak_buffered
                    .max(self.rbuf.len().saturating_add(self.plain.len()));
                if self.stats.bytes_in > self.persona.limits.max_input_bytes {
                    return Err(EndReason::InputLimit);
                }
                Ok(())
            }
            ReadOutcome::Read(Err(e)) => Err(EndReason::Io {
                error: e.to_string(),
            }),
        }
    }

    /// Ensures `n` bytes of the packet stream are buffered (decompressing when needed).
    async fn fill_plain(&mut self, n: usize, wait: Wait) -> Flow {
        while self.plain.len() < n {
            if !self.compressed {
                self.read_some(wait, true).await?;
                continue;
            }
            while self.rbuf.len() < 7 {
                self.read_some(wait, false).await?;
            }
            let clen = u24(self.rbuf.get(0..3).unwrap_or_default());
            let cseq = self.rbuf.get(3).copied().unwrap_or(0);
            let ulen = u24(self.rbuf.get(4..7).unwrap_or_default());
            let max = self.persona.limits.max_payload.saturating_add(64);
            if clen > max || ulen > max {
                self.anomaly(AnomalyKind::Oversized {
                    length: clen.max(ulen) as u64,
                });
                return Err(self.oversized().await);
            }
            if cseq != self.cseq {
                self.anomaly(AnomalyKind::SequenceMismatch {
                    expected: self.cseq,
                    got: cseq,
                });
            }
            self.cseq = cseq.wrapping_add(1);
            while self.rbuf.len() < 7 + clen {
                self.read_some(wait, false).await?;
            }
            let frame = self.rbuf.split_to(7 + clen);
            let body = frame.get(7..).unwrap_or_default();
            if ulen == 0 {
                self.plain.extend_from_slice(body);
                continue;
            }
            let inflated = if self.zstd {
                zstd_inflate(body, ulen)
            } else {
                let mut d = flate2::Decompress::new(true);
                let mut outb = vec![0u8; ulen];
                let ok = matches!(
                    d.decompress(body, &mut outb, flate2::FlushDecompress::Finish),
                    Ok(flate2::Status::StreamEnd)
                ) && d.total_out() as usize == ulen;
                ok.then_some(outb)
            };
            let Some(outb) = inflated else {
                self.anomaly(AnomalyKind::BadCompressedFrame);
                return Err(self
                    .fatal_key(&["malformed_packet", "handshake_error"])
                    .await);
            };
            self.plain.extend_from_slice(&outb);
        }
        Ok(())
    }

    async fn oversized(&mut self) -> EndReason {
        match self.persona.limits.oversized.clone() {
            LimitAction::Close => EndReason::Oversized,
            LimitAction::Error { error } => {
                let max = self.persona.limits.max_payload.to_string();
                self.put_error(&error, &[("max", max)]);
                let _ = self.flush().await;
                EndReason::Oversized
            }
        }
    }

    /// Reads one message (all packets of a payload split at the maximum packet size).
    async fn read_packet(&mut self, wait: Wait) -> Flow<Vec<u8>> {
        let max = self.persona.limits.max_payload;
        let mut payload = Vec::new();
        loop {
            self.fill_plain(4, wait).await?;
            let len = u24(self.plain.get(0..3).unwrap_or_default());
            let got = self.plain.get(3).copied().unwrap_or(0);
            if got != self.seq {
                self.anomaly(AnomalyKind::SequenceMismatch {
                    expected: self.seq,
                    got,
                });
                if self.persona.errors.contains_key("packets_out_of_order") {
                    if self.persona.protocol.out_of_order_seq == OutOfOrderSeq::AfterReceived {
                        self.seq = got.wrapping_add(1);
                    }
                    self.put_error("packets_out_of_order", &[]);
                    let _ = self.flush().await;
                    return Err(EndReason::FatalError {
                        error: "packets_out_of_order".into(),
                    });
                }
            }
            self.seq = got.wrapping_add(1);
            let total = payload.len().saturating_add(len);
            if total > max {
                self.anomaly(AnomalyKind::Oversized {
                    length: total as u64,
                });
                return Err(self.oversized().await);
            }
            if !self.logged_in && !self.pre_auth.hold(total) {
                let limit = self.pre_auth.limit() as u64;
                self.anomaly(AnomalyKind::PreAuthBudget {
                    length: total as u64,
                    limit,
                });
                return Err(self.oversized().await);
            }
            self.fill_plain(4 + len, wait).await?;
            let pkt = self.plain.split_to(4 + len);
            payload.extend_from_slice(pkt.get(4..).unwrap_or_default());
            if len < MAX_PACKET_PAYLOAD {
                self.handler.wait_for_room().await;
                return Ok(payload);
            }
        }
    }

    // -----------------------------------------------------------------------------------------
    // Errors and OK packets
    // -----------------------------------------------------------------------------------------

    fn var(&self, name: &str, arg: Option<&str>, vars: &[(&str, String)]) -> Option<String> {
        if let Some((_, v)) = vars.iter().find(|(k, _)| *k == name) {
            return Some(v.clone());
        }
        match name {
            "user" => Some(self.state.user.clone()),
            "host" => Some(self.conn.peer.ip().to_string()),
            "database" => Some(self.state.database.clone().unwrap_or_default()),
            "conn_id" => Some(self.conn_id.to_string()),
            "using_password" => Some("NO".into()),
            "now" => {
                let nanos = self
                    .env
                    .now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| i128::try_from(d.as_nanos()).unwrap_or(0))
                    .unwrap_or(0);
                crate::template::render_time(nanos, arg?, self.persona.clock.utc_offset_minutes)
            }
            "now_unix" => Some(
                self.env
                    .now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0)
                    .to_string(),
            ),
            // Seconds since the persona's `boot_unix` fact.
            "uptime" => {
                let boot: u64 = self.persona.facts.get("boot_unix")?.trim().parse().ok()?;
                let now = self
                    .env
                    .now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                Some(now.saturating_sub(boot).to_string())
            }
            _ => {
                if let Some(f) = name.strip_prefix("fact.") {
                    return self.facts.get(f).cloned();
                }
                if let Some(v) = name.strip_prefix("var.") {
                    return self.state.variable(v).map(str::to_owned);
                }
                if let Some(a) = name.strip_prefix("attr.") {
                    return self
                        .attrs
                        .iter()
                        .find(|(k, _)| k == a)
                        .map(|(_, v)| v.clone());
                }
                None
            }
        }
    }

    fn protocol41(&self) -> bool {
        if self.hello_seen {
            self.client_caps & caps::PROTOCOL_41 != 0
        } else {
            self.persona.greeting.early_error_sql_state
        }
    }

    /// First key of `keys` that the persona defines (else `miss`).
    fn pick<'k>(&self, keys: &[&'k str]) -> &'k str {
        keys.iter()
            .copied()
            .find(|k| self.persona.errors.contains_key(*k))
            .unwrap_or("miss")
    }

    /// Writes a persona error. Returns whether it is fatal.
    fn put_error(&mut self, key: &str, vars: &[(&str, String)]) -> bool {
        let persona = self.persona.clone();
        let Some(spec) = persona
            .errors
            .get(key)
            .or_else(|| persona.errors.get("miss"))
        else {
            return false;
        };
        let mut msg_text = String::new();
        if let Some(h) = &spec.raw_hex {
            let raw = hex::decode(h).unwrap_or_default();
            self.put(&raw);
        } else {
            msg_text = spec.message.render(&|n, a| self.var(n, a, vars));
            let p = enc::err(
                spec.code,
                &spec.state,
                msg_text.as_bytes(),
                self.protocol41(),
            );
            self.put(&p);
        }
        if self.logged_in {
            self.diag = self.diag.saturating_add(1);
            self.state.last_error = Some((spec.code, self.truncate_text(&msg_text)));
            if spec.fatal && self.pending_end.is_none() {
                self.pending_end = Some(key.to_owned());
            }
        }
        spec.fatal
    }

    /// Sends an error and ends the connection.
    async fn fail(&mut self, key: &str, vars: &[(&str, String)]) -> EndReason {
        self.put_error(key, vars);
        let _ = self.flush().await;
        EndReason::FatalError {
            error: key.to_owned(),
        }
    }

    async fn fatal_key(&mut self, keys: &[&str]) -> EndReason {
        let k = self.pick(keys);
        self.fail(k, &[]).await
    }

    fn put_error_out(&mut self, e: &ErrorOut) -> bool {
        match e {
            ErrorOut::Fields {
                code,
                state,
                message,
            } => {
                let p = enc::err(*code, state, message.as_bytes(), self.protocol41());
                self.put(&p);
                if self.logged_in {
                    self.diag = self.diag.saturating_add(1);
                    self.state.last_error = Some((*code, self.truncate_text(message)));
                }
                false
            }
            ErrorOut::Persona { key, vars } => {
                let v: Vec<(&str, String)> =
                    vars.iter().map(|(k, v)| (k.as_str(), v.clone())).collect();
                self.put_error(key, &v)
            }
        }
    }

    fn status(&self) -> u16 {
        let mut s = 0;
        if self.state.in_transaction && self.state.transaction_read_only == Some(true) {
            s |= status::IN_TRANS_READONLY;
        }
        if self.state.autocommit {
            s |= status::AUTOCOMMIT;
        }
        if self.state.in_transaction {
            s |= status::IN_TRANS;
        }
        s
    }

    fn take_track(&mut self) -> Option<Vec<u8>> {
        let t = std::mem::take(&mut self.track);
        if self.caps & caps::SESSION_TRACK == 0 {
            return None;
        }
        let mut out = Vec::new();
        for (name, value) in &t.variables {
            let mut d = Vec::new();
            put_lenenc_bytes(&mut d, name.as_bytes());
            put_lenenc_bytes(&mut d, value.as_bytes());
            enc::track_entry(&mut out, TRACK_SYSTEM_VARIABLES, &d);
        }
        if let Some(s) = t.schema {
            let mut d = Vec::new();
            put_lenenc_bytes(&mut d, s.as_bytes());
            enc::track_entry(&mut out, TRACK_SCHEMA, &d);
        }
        if t.state {
            let mut d = Vec::new();
            put_lenenc_bytes(&mut d, b"1");
            enc::track_entry(&mut out, TRACK_STATE_CHANGE, &d);
        }
        if let Some(Some(state)) = t.transaction {
            let mut d = Vec::new();
            put_lenenc_bytes(&mut d, state.as_bytes());
            enc::track_entry(&mut out, TRACK_TRANSACTION_STATE, &d);
        }
        (!out.is_empty() || t.transaction.is_some()).then_some(out)
    }

    fn put_ok_full(
        &mut self,
        header: u8,
        r: (u64, u64, &[u8]),
        extra: u16,
        warnings: u16,
        track: Option<Vec<u8>>,
    ) {
        let mut st = self.status() | extra;
        if track.is_some() {
            st |= status::SESSION_STATE_CHANGED;
        }
        let p = enc::ok(
            header,
            r.0,
            r.1,
            st,
            warnings,
            r.2,
            track.as_deref(),
            self.caps,
        );
        self.put(&p);
    }

    fn put_ok(&mut self) {
        let track = self.take_track();
        self.put_ok_full(0x00, (0, 0, b""), 0, 0, track);
    }

    /// Warning count of the answer to a command that is not a statement.
    fn carried_warnings(&self) -> u16 {
        if self.persona.session.diagnostics.carry {
            self.diag
        } else {
            0
        }
    }

    /// OK for a command that is not a statement (ping, `COM_INIT_DB`).
    fn put_command_ok(&mut self) {
        let track = self.take_track();
        let w = self.carried_warnings();
        self.put_ok_full(0x00, (0, 0, b""), 0, w, track);
    }

    fn put_eof(&mut self, warnings: u16, extra: u16) {
        let p = enc::eof(warnings, self.status() | extra, self.caps);
        self.put(&p);
    }

    /// End of a result set: EOF, or an OK with the EOF header when EOF is deprecated.
    fn put_end(&mut self, warnings: u16, extra: u16, track: Option<Vec<u8>>) {
        if self.caps & caps::DEPRECATE_EOF != 0 {
            self.put_ok_full(0xfe, (0, 0, b""), extra, warnings, track);
        } else {
            self.put_eof(warnings, extra);
        }
    }

    /// The `metadata_follows` byte when `optional_resultset_metadata` was negotiated: 0 when
    /// the persona's variable leaves the definitions out, else 1.
    fn metadata_follows(&self) -> Option<u8> {
        if self.caps & caps::OPTIONAL_RESULTSET_METADATA == 0 {
            return None;
        }
        let spec = self.persona.session.optional_metadata.as_ref()?;
        let none = self
            .state
            .variable(&spec.variable)
            .is_some_and(|v| spec.none.iter().any(|n| n.eq_ignore_ascii_case(v.trim())));
        Some(u8::from(!none))
    }

    /// MariaDB metadata caching (`cache_metadata` negotiated): the `metadata follows` byte
    /// for a result with `cols`, and whether the EOF is sent when they are left out. A
    /// binary result of the statement being executed leaves out columns equal to the ones
    /// the client last received for it, when the persona says so; columns that are sent
    /// become the statement's cached ones.
    fn cache_metadata_byte(&mut self, cols: &[ColumnDef], binary: bool) -> (Option<u8>, bool) {
        if self.ext_caps & ext_caps::CACHE_METADATA == 0 {
            return (None, true);
        }
        let Some(spec) = self.persona.mariadb.cache_metadata.clone() else {
            return (None, true);
        };
        let stmt = self.current_stmt.filter(|_| binary);
        let pre = stmt.and_then(|id| self.prepared.get_mut(&id));
        let Some(pre) = pre else {
            return (Some(1), spec.eof_without_metadata);
        };
        if spec.skip_unchanged && pre.meta_sent.as_deref() == Some(cols) {
            return (Some(0), spec.eof_without_metadata);
        }
        pre.meta_sent = Some(cols.to_vec());
        (Some(1), spec.eof_without_metadata)
    }

    /// Whether the EOF after left-out definitions is still sent.
    fn eof_without_metadata(&self) -> bool {
        self.persona
            .session
            .optional_metadata
            .as_ref()
            .is_none_or(|m| m.eof_without_metadata)
    }

    /// Separator after column definitions when EOF is not deprecated.
    fn put_meta_end(&mut self, extra: u16) {
        if self.caps & caps::DEPRECATE_EOF == 0 {
            self.put_eof(0, extra);
        }
    }

    // -----------------------------------------------------------------------------------------
    // Entry
    // -----------------------------------------------------------------------------------------

    pub(crate) async fn run(mut self) -> MySummary {
        let tls = self.conn.tls.is_some();
        self.emit(MyEventKind::SessionStart { tls });
        let reason = match self.handshake().await {
            Ok(()) => match self.command_loop().await {
                Ok(r) | Err(r) => r,
            },
            Err(r) => r,
        };
        let _ = self.flush().await;
        self.record_rest(&reason).await;
        // What the client was lost to, not how reading it ended.
        let reason = self.gone.as_ref().map_or(reason, |g| g.end.clone());
        self.finish_all_long_data().await;
        if let Some(io) = self.io.as_mut() {
            let _ = tokio::time::timeout(Duration::from_millis(100), io.shutdown()).await;
        }
        self.emit(MyEventKind::SessionEnd {
            reason: reason.clone(),
        });
        MySummary {
            end_reason: reason,
            connection_id: self.conn_id,
            user: (!self.state.user.is_empty()).then(|| self.state.user.clone()),
            database: self.state.database.clone(),
            client: self.driver.clone(),
            tls: self.conn.tls.clone(),
            authenticated_as: self.state.principal.clone(),
            compression: self.compressed,
            statements: self.stats.statements,
            misses: self.stats.misses,
            credentials: self.stats.credentials,
            uploads: self.stats.uploads,
            bytes_in: self.stats.bytes_in,
            bytes_out: self.stats.bytes_out,
            peak_buffered: self.stats.peak_buffered,
            duration_ms: self.elapsed_ms(),
        }
    }

    // -----------------------------------------------------------------------------------------
    // Handshake
    // -----------------------------------------------------------------------------------------

    fn greeting(&self) -> Vec<u8> {
        let persona = self.persona.clone();
        let g = &persona.greeting;
        let c = self.server_caps;
        let mut p = Vec::new();
        for it in &g.layout {
            match it {
                Item::Field(f) => match f {
                    Field::ConnId => p.extend_from_slice(&self.conn_id.to_le_bytes()),
                    Field::CapsLow => p.extend_from_slice(&((c & 0xffff) as u16).to_le_bytes()),
                    Field::CapsHigh => p.extend_from_slice(&((c >> 16) as u16).to_le_bytes()),
                    Field::CapsExt => p.extend_from_slice(&g.extended_capabilities.to_le_bytes()),
                    Field::Charset => p.push(g.charset),
                    Field::Status => p.extend_from_slice(&g.status.to_le_bytes()),
                    Field::ScrambleLenPlusOne => {
                        p.push(u8::try_from(self.scramble.len() + 1).unwrap_or(u8::MAX));
                    }
                    Field::DefaultPlugin => {
                        p.extend_from_slice(persona.auth.default_plugin.name().as_bytes());
                        p.push(0);
                    }
                },
                Item::U8 { u8 } => p.push(*u8),
                Item::U16 { u16 } => p.extend_from_slice(&u16.to_le_bytes()),
                Item::U32 { u32 } => p.extend_from_slice(&u32.to_le_bytes()),
                Item::Hex { hex: h } => p.extend_from_slice(&hex::decode(h).unwrap_or_default()),
                Item::Zeros { zeros } => p.resize(p.len() + zeros, 0),
                Item::Cstr { cstr } => {
                    p.extend_from_slice(cstr.render(&|n, a| self.var(n, a, &[])).as_bytes());
                    p.push(0);
                }
                Item::Str { str } => {
                    p.extend_from_slice(str.render(&|n, a| self.var(n, a, &[])).as_bytes());
                }
                Item::Scramble { scramble: [a, b] } => {
                    p.extend_from_slice(self.scramble.get(*a..*b).unwrap_or_default());
                }
            }
        }
        p
    }

    async fn handshake(&mut self) -> Flow {
        let persona = self.persona.clone();
        let mut server_caps = persona.capabilities();
        if self.handler.tls_upgrader().is_none() || self.conn.tls.is_some() {
            server_caps &= !caps::SSL;
        }
        if !persona.compression.zlib {
            server_caps &= !caps::COMPRESS;
        }
        self.server_caps = server_caps;
        let refused = self.handler.admit(&self.conn) == Admission::TooManyConnections;
        if refused && persona.greeting.admission == AdmissionPoint::BeforeGreeting {
            return Err(self.fail("too_many_connections", &[]).await);
        }
        let range = persona.greeting.connection_id;
        self.conn_id = self.handler.connection_id(&self.conn).unwrap_or_else(|| {
            u32::try_from(self.random_in(u64::from(range.min), u64::from(range.max)))
                .unwrap_or(range.min)
        });
        self.scramble = self.new_scramble();
        let g = self.greeting();
        self.seq = 0;
        self.put(&g);
        self.flush().await?;
        self.emit(MyEventKind::Greeting {
            connection_id: self.conn_id,
            capabilities: server_caps,
            scramble: self.scramble.clone(),
        });
        let mut ssl_caps = None;
        loop {
            let p = self.read_packet(Wait::Auth).await?;
            let forced = match persona.protocol.tls_response_caps {
                TlsResponseCaps::SslRequest => ssl_caps,
                TlsResponseCaps::Response => None,
            };
            match parse_client_hello_with(&p, persona.limits.max_attrs, forced) {
                Err(e) => {
                    self.anomaly(AnomalyKind::Malformed {
                        phase: "handshake".into(),
                        error: e,
                    });
                    if let Some(b) = p.get(..4) {
                        self.client_caps = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                        self.hello_seen = true;
                    }
                    return Err(self.fail("handshake_error", &[]).await);
                }
                Ok(ClientHello::Ssl {
                    caps: c,
                    max_packet,
                    charset,
                }) => {
                    let offered = server_caps & caps::SSL != 0;
                    self.emit(MyEventKind::SslRequest {
                        capabilities: c,
                        max_packet,
                        charset,
                        accepted: offered,
                    });
                    self.client_caps = c;
                    self.hello_seen = true;
                    ssl_caps = Some(c);
                    if !offered {
                        self.anomaly(AnomalyKind::SslNotOffered);
                        return Err(self.fail("handshake_error", &[]).await);
                    }
                    // The client sends its TLS ClientHello right after the SSL request
                    // (there is no answer to wait for): bytes that start a TLS handshake
                    // record are carried to the TLS layer; anything else is early data.
                    let mut carry = Bytes::new();
                    let pending = self.plain.len() + self.rbuf.len();
                    if pending > 0 && self.plain.first() == Some(&TLS_HANDSHAKE_RECORD) {
                        carry = self.plain.split().freeze();
                    } else if pending > 0 {
                        self.anomaly(AnomalyKind::EarlyDataAfterSslRequest {
                            bytes: pending as u64,
                        });
                        match persona.tls.early_data.clone() {
                            EarlyData::Reject { error } => {
                                return Err(match error {
                                    Some(k) => self.fail(&k, &[]).await,
                                    None => EndReason::TlsFailed {
                                        error: "early data after SSL request".into(),
                                    },
                                });
                            }
                            EarlyData::Discard => {
                                self.plain.clear();
                                self.rbuf.clear();
                            }
                            EarlyData::Carry => {
                                let mut b = self.plain.split();
                                b.extend_from_slice(&self.rbuf.split());
                                carry = b.freeze();
                            }
                        }
                    }
                    self.upgrade(carry).await?;
                }
                Ok(ClientHello::Response(h)) => {
                    if let (Some(ssl), Some(b)) = (ssl_caps, p.get(..4)) {
                        let response = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                        if response != ssl {
                            self.anomaly(AnomalyKind::TlsCapabilitiesDiffer {
                                ssl_request: ssl,
                                response,
                            });
                        }
                    }
                    return self.login(h, &p).await;
                }
            }
        }
    }

    async fn upgrade(&mut self, carry: Bytes) -> Flow {
        let Some(io) = self.io.take() else {
            return Err(EndReason::ClientClosed);
        };
        let io: BoxedIo = if carry.is_empty() {
            io
        } else {
            Box::new(PrefixedIo::new(carry, io))
        };
        let handler = self.handler.clone();
        let Some(up) = handler.tls_upgrader() else {
            return Err(EndReason::TlsFailed {
                error: "no upgrader".into(),
            });
        };
        let conn = self.conn.clone();
        let res = tokio::time::timeout_at(self.auth_deadline, up.upgrade(io, &conn)).await;
        match res {
            Ok(Ok((io, summary))) => {
                self.io = Some(io);
                self.conn.tls = Some(summary.clone());
                self.emit(MyEventKind::TlsUpgrade {
                    outcome: TlsOutcome::Upgraded { tls: summary },
                });
                Ok(())
            }
            Ok(Err(e)) => {
                self.emit(MyEventKind::TlsUpgrade {
                    outcome: TlsOutcome::Failed { error: e.0.clone() },
                });
                Err(EndReason::TlsFailed { error: e.0 })
            }
            Err(_) => Err(EndReason::Timeout {
                state: "connect".into(),
            }),
        }
    }

    fn attributes(attrs: &[(Vec<u8>, Vec<u8>)]) -> Vec<Attribute> {
        attrs
            .iter()
            .map(|(k, v)| Attribute {
                name: lossy(k),
                value: lossy(v),
            })
            .collect()
    }

    fn set_attrs(&mut self, attrs: &[(Vec<u8>, Vec<u8>)]) {
        self.attrs = attrs.iter().map(|(k, v)| (lossy(k), lossy(v))).collect();
        let get = |n: &str| {
            self.attrs
                .iter()
                .find(|(k, _)| k == n)
                .map(|(_, v)| v.clone())
        };
        self.driver = match (get("_client_name"), get("_client_version")) {
            (Some(n), Some(v)) => Some(format!("{n} {v}")),
            (Some(n), None) => Some(n),
            _ => get("program_name"),
        };
    }

    async fn login(&mut self, h: HandshakeResponse, raw: &[u8]) -> Flow {
        self.responded = true;
        let persona = self.persona.clone();
        self.client_caps = h.caps;
        self.hello_seen = true;
        self.caps = h.caps & self.server_caps & !persona.advertised_only();
        self.ext_caps = h.ext_caps & persona.acted_ext_caps();
        self.set_attrs(&h.attrs);
        self.state.user = cut(&h.user, MAX_IDENTIFIER);
        self.state.database = h
            .database
            .as_ref()
            .filter(|d| !d.is_empty())
            .map(|d| self.canonical_database(&cut(d, MAX_IDENTIFIER)));
        self.interactive = h.caps & caps::INTERACTIVE != 0;
        self.state.multi_statements = self.caps & caps::MULTI_STATEMENTS != 0;
        let names = caps::NAMES
            .iter()
            .filter(|(_, b)| h.caps & b != 0)
            .map(|(n, _)| (*n).to_owned())
            .collect();
        self.emit(MyEventKind::ClientHello {
            capabilities: h.caps,
            capability_names: names,
            unadvertised: h.caps & !self.server_caps,
            max_packet: h.max_packet,
            charset: h.charset,
            user: self.state.user.clone(),
            database: self.state.database.clone(),
            plugin: h.plugin.as_deref().map(lossy),
            attributes: Self::attributes(&h.attrs),
            driver: self.driver.clone(),
            filler_nonzero: h.filler_nonzero,
            zstd_level: h.zstd_level,
            trailing: h.trailing,
            raw: self.truncate(raw),
        });
        if persona.protocol.require_protocol_41 && h.caps & caps::PROTOCOL_41 == 0 {
            self.anomaly(AnomalyKind::Malformed {
                phase: "handshake".into(),
                error: CodecError::InvalidFormat,
            });
            return Err(self.fail("handshake_error", &[]).await);
        }
        if persona.greeting.admission == AdmissionPoint::AfterResponse
            && self.handler.admit(&self.conn) == Admission::TooManyConnections
        {
            return Err(self.fail("too_many_connections", &[]).await);
        }
        if let Some((key, charset)) = self.refused_collation(u16::from(h.charset)) {
            return Err(self.fail(&key, &[("value", charset)]).await);
        }
        let client_plugin = h.plugin.as_deref().map(lossy);
        let Some(principal) = self.authenticate(client_plugin, h.auth, false).await? else {
            return Err(EndReason::AuthFailed);
        };
        if !self.further_factors().await? {
            return Err(EndReason::AuthFailed);
        }
        if let Some(db) = self.state.database.clone()
            && let Some(key) = self.database_refusal(&db)
        {
            return Err(self.fail(key, &[("database", db)]).await);
        }
        self.init_session();
        self.state.client_found_rows = self.caps & caps::FOUND_ROWS != 0;
        self.apply_client_collation(u16::from(h.charset));
        if persona.session.track.login_schema
            && let Some(db) = self.state.database.clone()
        {
            self.track.schema = Some(db);
        }
        self.state.principal = Some(principal.clone());
        Self::sleep_ms(persona.pacing.auth_ok_ms).await;
        self.put_ok();
        self.flush().await?;
        self.logged_in = true;
        self.pre_auth.release();
        if self.caps & caps::COMPRESS != 0 {
            self.compressed = true;
            self.rbuf = self.plain.split();
        } else if self.caps & caps::ZSTD_COMPRESSION_ALGORITHM != 0 && persona.compression.zstd {
            self.compressed = true;
            self.zstd = true;
            self.rbuf = self.plain.split();
        }
        self.emit(MyEventKind::LoginComplete {
            principal,
            database: self.state.database.clone(),
            compression: self.compressed,
            capabilities: self.caps,
        });
        Ok(())
    }

    /// `db` as the server names it: a schema it compares without regard to case
    /// (`information_schema`) is reported under its own name.
    fn canonical_database(&self, db: &str) -> String {
        self.persona
            .session
            .ignore_case_databases
            .iter()
            .find(|d| d.eq_ignore_ascii_case(db))
            .cloned()
            .unwrap_or_else(|| db.to_owned())
    }

    /// Error key refusing `db` to the current user, if any.
    fn database_refusal(&self, db: &str) -> Option<&'static str> {
        let s = &self.persona.session;
        if db.is_empty() && self.persona.errors.contains_key("no_database") {
            return Some("no_database");
        }
        let named = self.canonical_database(db);
        let denied = s
            .database_access
            .iter()
            .find(|a| a.users.contains(&self.state.user))
            .is_some_and(|a| !a.databases.contains(&named));
        if denied {
            return Some("database_access_denied");
        }
        let ignores_case = s
            .ignore_case_databases
            .iter()
            .any(|d| d.eq_ignore_ascii_case(db));
        let exists = ignores_case
            || self.state.created_databases.iter().any(|d| d == db)
            || (s.databases.iter().any(|d| d == db)
                && !self.state.dropped_databases.iter().any(|d| d == db));
        (!exists).then_some("unknown_database")
    }

    /// Error key and character set name refusing the client collation `id`, if any.
    fn refused_collation(&self, id: u16) -> Option<(String, String)> {
        let cs = &self.persona.charsets;
        let c = cs.collation(id)?;
        let key = cs.refused_client.get(&c.charset)?;
        Some((key.clone(), c.charset.clone()))
    }

    /// Character-set variables and result character set for the client collation `id`
    /// (handshake, `COM_CHANGE_USER`); an unknown number keeps the defaults.
    fn apply_client_collation(&mut self, id: u16) {
        let persona = self.persona.clone();
        let cs = &persona.charsets;
        let Some(c) = cs.collation(id) else {
            return;
        };
        for v in &cs.client_charset_variables {
            self.set_variable_quietly(v, &c.charset);
        }
        for v in &cs.client_collation_variables {
            self.set_variable_quietly(v, &c.name);
        }
        if cs.results_variable.is_some()
            && let Some(m) = cs.maxlen_of(id)
        {
            self.results = Some((id, m));
        }
    }

    /// Sets a session variable without effects, tracking or events.
    /// Keeps the `GLOBAL` value of a variable whose session value is about to differ.
    fn keep_global(&mut self, key: &str) {
        if !self.state.global_variables.contains_key(key)
            && let Some(current) = self.state.variables.get(key)
        {
            let current = current.clone();
            self.state.global_variables.insert(key.to_owned(), current);
        }
    }

    fn set_variable_quietly(&mut self, name: &str, value: &str) {
        let persona = self.persona.clone();
        if let Some(v) = persona.variable(name) {
            let key = v.name.to_ascii_lowercase();
            self.keep_global(&key);
            self.state
                .variables
                .insert(key, (v.name.clone(), value.to_owned()));
        }
    }

    /// A column definition as sent in the session's result character set: a string column
    /// written for the default results collation takes the current one, its length
    /// recomputed from characters (`Charsets`).
    fn column_bytes(&self, c: &ColumnDef) -> Vec<u8> {
        if let (Some(cur), Some(def)) = (self.results, self.default_results)
            && cur != def
            && c.charset == def.0
        {
            let mut x = c.clone();
            x.charset = cur.0;
            if c.length != u32::MAX {
                let chars = u64::from(c.length / def.1.max(1));
                x.length =
                    u32::try_from(chars.saturating_mul(u64::from(cur.1))).unwrap_or(u32::MAX);
            }
            return enc::column_ext(&x, None, self.extended_metadata());
        }
        enc::column_ext(c, None, self.extended_metadata())
    }

    /// Column definitions carry MariaDB extended metadata.
    fn extended_metadata(&self) -> bool {
        self.ext_caps & ext_caps::EXTENDED_METADATA != 0
    }

    /// Variables, autocommit and transaction back to the persona's initial state.
    fn init_session(&mut self) {
        let persona = self.persona.clone();
        let mut m = BTreeMap::new();
        for v in &persona.session.variables {
            let val = v.value.render(&|n, a| self.var(n, a, &[]));
            m.insert(v.name.to_ascii_lowercase(), (v.name.clone(), val));
        }
        self.default_results = persona
            .charsets
            .results_variable
            .as_deref()
            .and_then(|r| m.get(&r.to_ascii_lowercase()))
            .and_then(|(_, v)| persona.charsets.default_of(v));
        self.results = self.default_results;
        self.initial_vars = m.clone();
        self.state.session_only = persona
            .session
            .variables
            .iter()
            .filter(|v| v.session_only)
            .map(|v| v.name.to_ascii_lowercase())
            .collect();
        // A session starts from the global values, which this connection may have changed.
        for (key, value) in &self.state.global_variables {
            m.insert(key.clone(), value.clone());
        }
        self.state.variables = m;
        self.state.notes.clear();
        self.state.notes_unknown = false;
        self.state.found_rows = 0;
        self.state.row_count = 0;
        self.state.last_insert_id = 0;
        self.state.user_variables.clear();
        self.state.user_variable_kinds.clear();
        self.state.autocommit = persona.session.autocommit;
        self.state.in_transaction = false;
        self.begun = false;
        // An open transaction is rolled back.
        if let Some(tables) = self.tables_before.take() {
            self.state.catalog.tables = tables;
        }
        self.track = Track::default();
    }

    // -----------------------------------------------------------------------------------------
    // Authentication
    // -----------------------------------------------------------------------------------------

    async fn read_auth(&mut self) -> Flow<Vec<u8>> {
        self.auth_rounds += 1;
        if self.auth_rounds > self.persona.limits.max_auth_rounds {
            self.anomaly(AnomalyKind::TooManyAuthRounds);
            return Err(self.fail("access_denied", &[]).await);
        }
        if self.gone.is_some() {
            // No reply to this round can come: a packet that starts a new exchange is a
            // command sent behind the login, not the answer.
            self.fill_plain(4, Wait::Auth).await?;
            if self.plain.get(3) == Some(&0) {
                return Err(EndReason::ClientClosed);
            }
        }
        self.read_packet(Wait::Auth).await
    }

    fn credential(&self, mechanism: &str, secret: CapturedSecret) -> CapturedCredential {
        CapturedCredential {
            mechanism: mechanism.to_owned(),
            username: Some(self.state.user.clone()),
            domain: self.state.database.clone(),
            workstation: self
                .attrs
                .iter()
                .find(|(k, _)| k == "program_name")
                .map(|(_, v)| v.clone()),
            secret,
        }
    }

    async fn decide(&mut self, cred: &CapturedCredential) -> AuthDecision {
        let h = self.handler.clone();
        h.auth_policy().check(&self.conn, SERVICE, cred).await
    }

    fn known_password(&self) -> Option<String> {
        self.handler.auth_policy().known_password(
            SERVICE,
            &self.state.user,
            self.state.database.as_deref(),
        )
    }

    fn record_credential(
        &mut self,
        credential: CapturedCredential,
        decision: AuthDecision,
        verified: Option<bool>,
        path: Option<PasswordPath>,
    ) {
        let mut initial = self.pending_initial.take();
        let (mut credential, mut verified, mut path) = (credential, verified, path);
        // An attempt that ends without a secret of its own is told by the first response.
        if credential.secret == CapturedSecret::None
            && let Some(first) = initial.take()
        {
            (credential, verified, path) = (first.credential, first.verified, first.path);
        }
        self.stats.credentials += 1;
        let ev = self.event(MyEventKind::Credential {
            credential,
            decision,
            verified,
            path,
            initial,
        });
        // A password whose event was not kept is in no event: it is cut nowhere.
        if !self.handler.on_credential(&self.conn, &ev) {
            return;
        }
        let MyEventKind::Credential {
            credential,
            initial,
            ..
        } = &ev.kind
        else {
            return;
        };
        let first = initial.as_ref().map(|i| &i.credential.secret);
        for secret in std::iter::once(&credential.secret).chain(first) {
            match secret {
                CapturedSecret::Plaintext { password } => self.passwords.note(password.as_bytes()),
                CapturedSecret::PlaintextBytes { password } => self.passwords.note(password),
                CapturedSecret::Hash { value, .. } => self.passwords.note(value.as_bytes()),
                _ => {}
            }
        }
    }

    /// A scramble response, verified against the honey password when one is known.
    fn scramble_capture(
        &self,
        plugin: Plugin,
        scramble: &[u8],
        data: &[u8],
    ) -> (CapturedCredential, Option<bool>) {
        let known = self.known_password();
        let (verified, crackable) = match plugin {
            Plugin::Native => (
                known.map(|pw| ct_eq(&native_response(pw.as_bytes(), scramble), data)),
                native_crackable(scramble, data),
            ),
            Plugin::Ed25519 => (
                known.map(|pw| ed25519_verify(pw.as_bytes(), scramble, data)),
                None,
            ),
            _ => (
                known.map(|pw| ct_eq(&caching_sha2_response(pw.as_bytes(), scramble), data)),
                None,
            ),
        };
        let cred = self.credential(
            plugin.name(),
            CapturedSecret::ChallengeResponse {
                scheme: plugin.name().to_owned(),
                challenge: scramble.to_vec(),
                response: data.to_vec(),
                crackable,
            },
        );
        (cred, verified)
    }

    /// What the client sent for a plugin other than the selected one.
    fn initial_response(&self, client_plugin: Option<&str>, data: &[u8]) -> InitialResponse {
        let scramble = self.scramble.clone();
        let plugin = match client_plugin {
            Some("caching_sha2_password") => Plugin::CachingSha2,
            Some("sha256_password") => Plugin::Sha256,
            Some("mysql_clear_password") => Plugin::Clear,
            Some("client_ed25519") => Plugin::Ed25519,
            _ => Plugin::Native,
        };
        let tls = self.conn.tls.is_some();
        let (cred, verified, path) = match plugin {
            Plugin::Ed25519 if data.len() == ED25519_SIGNATURE_LEN => {
                let (c, v) = self.scramble_capture(plugin, &scramble, data);
                (c, v, None)
            }
            Plugin::Native if data.len() == 20 => {
                let (c, v) = self.scramble_capture(plugin, &scramble, data);
                (c, v, None)
            }
            Plugin::CachingSha2 if data.len() == 32 => {
                let (c, v) = self.scramble_capture(plugin, &scramble, data);
                (c, v, None)
            }
            Plugin::Clear | Plugin::Sha256 if data.len() > 1 && data.last() == Some(&0) => (
                self.credential(plugin.name(), secret_of(until_nul(data))),
                None,
                Some(if tls {
                    PasswordPath::Tls
                } else {
                    PasswordPath::Plain
                }),
            ),
            _ => (
                self.credential(
                    client_plugin.unwrap_or("unknown"),
                    CapturedSecret::PlaintextBytes {
                        password: data.to_vec(),
                    },
                ),
                None,
                None,
            ),
        };
        InitialResponse {
            credential: cred,
            verified,
            path,
        }
    }

    /// Records an initial response that no authentication event will carry.
    fn record_initial(&mut self, first: InitialResponse) {
        self.record_credential(
            first.credential,
            AuthDecision::Reject,
            first.verified,
            first.path,
        );
    }

    /// Runs authentication. `Ok(None)`: failed, the error has been sent.
    async fn authenticate(
        &mut self,
        client_plugin: Option<String>,
        data: Vec<u8>,
        force_switch: bool,
    ) -> Flow<Option<String>> {
        let outcome = self
            .authentication_exchange(client_plugin, data, force_switch)
            .await;
        // The client left, or nothing it sent after the switch was a credential.
        if let Some(first) = self.pending_initial.take() {
            self.record_initial(*first);
        }
        outcome
    }

    async fn authentication_exchange(
        &mut self,
        client_plugin: Option<String>,
        data: Vec<u8>,
        force_switch: bool,
    ) -> Flow<Option<String>> {
        let persona = self.persona.clone();
        let tls = self.conn.tls.is_some();
        let user = self.state.user.clone();
        let known = self.known_password().is_some();
        let rule = persona.auth.rules.iter().enumerate().find(|(_, r)| {
            let conn_ok = match r.connection {
                ConnType::Any => true,
                ConnType::Tls => tls,
                ConnType::Plain => !tls,
            };
            let account_ok = match r.account {
                AccountMatch::Any => true,
                AccountMatch::Known => known,
                AccountMatch::Unknown => !known,
            };
            conn_ok && account_ok && r.users.as_ref().is_none_or(|u| u.contains(&user))
        });
        let (idx, plugin, fail_key, switch_scramble) = match rule {
            Some((i, r)) => (
                Some(i),
                r.plugin,
                r.error.clone().unwrap_or_else(|| "access_denied".into()),
                r.switch_scramble.unwrap_or(persona.auth.switch_scramble),
            ),
            None => (
                None,
                Plugin::Reject,
                "access_denied".to_owned(),
                persona.auth.switch_scramble,
            ),
        };
        let switch_scramble = if force_switch {
            SwitchScramble::New
        } else {
            switch_scramble
        };
        let can_switch = self.client_caps & caps::PLUGIN_AUTH != 0;
        // The ed25519 and parsec plugins write a nonce first, which is always an
        // authentication switch after the greeting (MariaDB sql_acl.cc,
        // server_mpvio_write_packet; captured-mariadb-11.8, parsec-salt-again).
        let mismatch = force_switch
            || matches!(plugin, Plugin::Ed25519 | Plugin::Parsec)
            || client_plugin.as_deref() != Some(plugin.name());
        self.emit(MyEventKind::AuthPlugin {
            plugin,
            rule: idx,
            client_plugin: client_plugin.clone(),
            switched: plugin != Plugin::Reject && mismatch && can_switch,
        });
        if plugin == Plugin::Reject || mismatch {
            if !data.is_empty() || plugin == Plugin::Reject || !can_switch {
                let first = self.initial_response(client_plugin.as_deref(), &data);
                if plugin != Plugin::Reject && can_switch {
                    // The attempt goes on: one event tells it, after the client's answer.
                    self.pending_initial = Some(Box::new(first));
                } else {
                    self.record_initial(first);
                }
            }
            if plugin == Plugin::Reject {
                return self.auth_fail(&fail_key, !data.is_empty()).await;
            }
            if !can_switch {
                let key = persona
                    .auth
                    .no_plugin_auth_error
                    .clone()
                    .unwrap_or(fail_key);
                return self.auth_fail(&key, !data.is_empty()).await;
            }
        }
        let (data, scramble) = if mismatch {
            let scr = match (plugin, switch_scramble) {
                (Plugin::Ed25519 | Plugin::Parsec, _) => {
                    // Both nonces are 32 bytes.
                    let mut n = vec![0u8; ED25519_NONCE_LEN];
                    self.env.fill_random(&mut n);
                    n
                }
                (_, SwitchScramble::Same) => self.scramble.clone(),
                (_, SwitchScramble::New) => {
                    let s = self.new_scramble();
                    self.scramble = s.clone();
                    s
                }
            };
            let mut p = vec![AUTH_SWITCH];
            p.extend_from_slice(plugin.name().as_bytes());
            p.push(0);
            match plugin {
                Plugin::Clear => {}
                // The plugin's data as written: the nonce, without a terminator.
                Plugin::Ed25519 | Plugin::Parsec => p.extend_from_slice(&scr),
                _ => {
                    p.extend_from_slice(&scr);
                    p.push(0);
                }
            }
            self.put(&p);
            self.flush().await?;
            (self.read_auth().await?, scr)
        } else {
            (data, self.scramble.clone())
        };
        // The ed25519 plugin always reports a password as used (`PASSWORD_USED_YES`).
        let using_password = plugin == Plugin::Ed25519 || (!data.is_empty() && data != [0]);
        let outcome = match plugin {
            Plugin::Ed25519 => self.auth_ed25519(&scramble, data).await,
            Plugin::Native => self.auth_native(&scramble, data).await,
            Plugin::CachingSha2 => self.auth_caching_sha2(&scramble, data).await?,
            Plugin::Sha256 => self.auth_sha256(&scramble, data).await?,
            Plugin::Clear => self.auth_clear(data).await,
            Plugin::Parsec => self.auth_parsec(&scramble, data).await?,
            Plugin::Reject => None,
        };
        match outcome {
            Some(p) => Ok(Some(p)),
            None => self.auth_fail(&fail_key, using_password).await,
        }
    }

    /// Multi-factor authentication: each further factor of the persona that applies to the
    /// user, when the client negotiated it. Returns whether every factor passed.
    async fn further_factors(&mut self) -> Flow<bool> {
        if self.caps & caps::MULTI_FACTOR_AUTHENTICATION == 0 {
            return Ok(true);
        }
        let persona = self.persona.clone();
        let user = self.state.user.clone();
        for f in persona.auth.factors.iter().filter(|f| {
            f.users
                .as_ref()
                .is_none_or(|u| u.iter().any(|x| x == &user))
        }) {
            let mut p = vec![0x02];
            p.extend_from_slice(f.plugin.as_bytes());
            p.push(0);
            p.extend_from_slice(&hex::decode(&f.data_hex).unwrap_or_default());
            self.put(&p);
            self.flush().await?;
            let data = self.read_auth().await?;
            let mechanism = format!("mysql_factor:{}", f.plugin);
            let path = if self.conn.tls.is_some() {
                PasswordPath::Tls
            } else {
                PasswordPath::Plain
            };
            let decision = match f.answer {
                FactorAnswer::Password => {
                    let pw = until_nul(&data);
                    let cred = self.credential(&mechanism, secret_of(pw));
                    let d = self.decide(&cred).await;
                    self.record_credential(cred, d.clone(), None, Some(path));
                    d
                }
                FactorAnswer::Token | FactorAnswer::Refuse => {
                    let cred = self.credential(
                        &mechanism,
                        CapturedSecret::PlaintextBytes {
                            password: self.truncate(&data),
                        },
                    );
                    let d = if f.answer == FactorAnswer::Token {
                        AuthDecision::Accept {
                            principal: user.clone(),
                        }
                    } else {
                        AuthDecision::Reject
                    };
                    self.record_credential(cred, d.clone(), None, None);
                    d
                }
            };
            if matches!(decision, AuthDecision::Reject) {
                self.auth_fail(&f.error, true).await?;
                return Ok(false);
            }
        }
        Ok(true)
    }

    async fn auth_fail(&mut self, key: &str, using_password: bool) -> Flow<Option<String>> {
        Self::sleep_ms(self.persona.pacing.auth_failure_ms).await;
        let yn = if using_password { "YES" } else { "NO" };
        self.put_error(key, &[("using_password", yn.to_owned())]);
        let _ = self.flush().await;
        Ok(None)
    }

    /// Empty password: accepted only through the policy and the honey password.
    async fn empty_password(&mut self, plugin: Plugin) -> Option<String> {
        let cred = self.credential(plugin.name(), secret_of(Vec::new()));
        let mut decision = self.decide(&cred).await;
        let verified = self.known_password().map(|pw| pw.is_empty());
        if verified == Some(false) {
            decision = AuthDecision::Reject;
        }
        self.record_credential(cred, decision.clone(), verified, None);
        match decision {
            AuthDecision::Accept { principal } => Some(principal),
            AuthDecision::Reject => None,
        }
    }

    async fn auth_native(&mut self, scramble: &[u8], data: Vec<u8>) -> Option<String> {
        if data.is_empty() {
            return self.empty_password(Plugin::Native).await;
        }
        if data.len() != 20 {
            self.anomaly(AnomalyKind::MalformedAuthResponse {
                plugin: Plugin::Native,
            });
        }
        let (cred, verified) = self.scramble_capture(Plugin::Native, scramble, &data);
        let mut decision = self.decide(&cred).await;
        if verified != Some(true) {
            decision = AuthDecision::Reject;
        }
        self.record_credential(cred, decision.clone(), verified, None);
        match decision {
            AuthDecision::Accept { principal } => Some(principal),
            AuthDecision::Reject => None,
        }
    }

    /// `client_ed25519`: the 64-byte signature of the nonce, verified against the honey
    /// password when one is known. Any other length is refused (the plugin's handshake
    /// error).
    async fn auth_ed25519(&mut self, nonce: &[u8], data: Vec<u8>) -> Option<String> {
        if data.len() != ED25519_SIGNATURE_LEN {
            self.anomaly(AnomalyKind::MalformedAuthResponse {
                plugin: Plugin::Ed25519,
            });
            let cred = self.credential(
                Plugin::Ed25519.name(),
                CapturedSecret::PlaintextBytes {
                    password: self.truncate(&data),
                },
            );
            self.record_credential(cred, AuthDecision::Reject, None, None);
            return None;
        }
        let (cred, verified) = self.scramble_capture(Plugin::Ed25519, nonce, &data);
        let mut decision = self.decide(&cred).await;
        if verified != Some(true) {
            decision = AuthDecision::Reject;
        }
        self.record_credential(cred, decision.clone(), verified, None);
        match decision {
            AuthDecision::Accept { principal } => Some(principal),
            AuthDecision::Reject => None,
        }
    }

    /// `parsec`: `data` is the request for the account's salt (empty); the salt is sent and
    /// the client's nonce and signature are read, verified against the honey password when
    /// one is known. Anything else is refused.
    async fn auth_parsec(&mut self, nonce: &[u8], data: Vec<u8>) -> Flow<Option<String>> {
        let persona = self.persona.clone();
        let Some(cfg) = persona.auth.parsec.as_ref() else {
            return Ok(None);
        };
        if !data.is_empty() {
            self.refuse_parsec(&data);
            return Ok(None);
        }
        let seed = hex::decode(&cfg.salt_seed_hex).unwrap_or_default();
        let salt = parsec_salt(&seed, &self.state.user);
        // 0x01, `P` for PBKDF2-HMAC-SHA512, the iteration factor, the salt.
        let mut p = vec![0x01, b'P', cfg.iteration_factor];
        p.extend_from_slice(&salt);
        self.put(&p);
        self.flush().await?;
        let answer = self.read_auth().await?;
        if answer.len() != PARSEC_NONCE_LEN + ED25519_SIGNATURE_LEN {
            self.refuse_parsec(&answer);
            return Ok(None);
        }
        let (client, signature) = answer.split_at(PARSEC_NONCE_LEN);
        let verified = self
            .known_password()
            .map(|pw| parsec_verify(pw.as_bytes(), &salt, cfg.iteration_factor, nonce, &answer));
        let cred = self.credential(
            Plugin::Parsec.name(),
            CapturedSecret::ChallengeResponse {
                scheme: Plugin::Parsec.name().to_owned(),
                // What was signed.
                challenge: [nonce, client].concat(),
                response: signature.to_vec(),
                crackable: None,
            },
        );
        let mut decision = self.decide(&cred).await;
        if verified != Some(true) {
            decision = AuthDecision::Reject;
        }
        self.record_credential(cred, decision.clone(), verified, None);
        Ok(match decision {
            AuthDecision::Accept { principal } => Some(principal),
            AuthDecision::Reject => None,
        })
    }

    /// Records a `parsec` message of the wrong shape.
    fn refuse_parsec(&mut self, data: &[u8]) {
        self.anomaly(AnomalyKind::MalformedAuthResponse {
            plugin: Plugin::Parsec,
        });
        let cred = self.credential(
            Plugin::Parsec.name(),
            CapturedSecret::PlaintextBytes {
                password: self.truncate(data),
            },
        );
        self.record_credential(cred, AuthDecision::Reject, None, None);
    }

    /// Clear-text password with the policy's verdict; a known honey password must match.
    async fn plaintext_verdict(
        &mut self,
        plugin: Plugin,
        pw: Vec<u8>,
        path: PasswordPath,
    ) -> Option<String> {
        let verified = self.known_password().map(|k| ct_eq(k.as_bytes(), &pw));
        let cred = self.credential(plugin.name(), secret_of(pw.clone()));
        let mut decision = self.decide(&cred).await;
        // A real server would not accept a clear-text password outside TLS for the SHA-256
        // plugins; never be weaker than it.
        let weak = path == PasswordPath::Plain && plugin != Plugin::Clear && !pw.is_empty();
        if verified == Some(false) || weak {
            decision = AuthDecision::Reject;
        }
        self.record_credential(cred, decision.clone(), verified, Some(path));
        match decision {
            AuthDecision::Accept { principal } => Some(principal),
            AuthDecision::Reject => None,
        }
    }

    /// The full-authentication exchange of the SHA-256 plugins: clear text over TLS, RSA with
    /// the persona key, or a public-key request first.
    async fn full_password(
        &mut self,
        plugin: Plugin,
        scramble: &[u8],
        mut data: Vec<u8>,
        key_request: u8,
    ) -> Flow<Option<(Vec<u8>, PasswordPath)>> {
        if self.conn.tls.is_some() {
            return Ok(Some((until_nul(&data), PasswordPath::Tls)));
        }
        if data == [key_request] {
            let pem = self
                .persona
                .auth
                .key_pair
                .as_ref()
                .map(|k| k.public_key_pem.clone());
            self.emit(MyEventKind::PublicKeyRequest {
                plugin,
                sent: pem.is_some(),
            });
            let Some(pem) = pem else {
                if self.persona.errors.contains_key("public_key_unavailable") {
                    return Err(self.fail("public_key_unavailable", &[]).await);
                }
                return Ok(None);
            };
            let mut p = vec![MORE_DATA];
            p.extend_from_slice(pem.as_bytes());
            self.put(&p);
            self.flush().await?;
            data = self.read_auth().await?;
        }
        if let Some((key, _)) = &self.rsa
            && data.len() == key.size()
        {
            return Ok(
                match rsa_password(key, self.env.as_ref(), scramble, &data) {
                    Some((pw, padding)) => Some((pw, PasswordPath::Rsa { padding })),
                    None => {
                        self.anomaly(AnomalyKind::RsaDecryptFailed { length: data.len() });
                        None
                    }
                },
            );
        }
        if data.last() == Some(&0) {
            return Ok(Some((until_nul(&data), PasswordPath::Plain)));
        }
        self.anomaly(AnomalyKind::MalformedAuthResponse { plugin });
        Ok(None)
    }

    async fn auth_caching_sha2(&mut self, scramble: &[u8], data: Vec<u8>) -> Flow<Option<String>> {
        if data.is_empty() {
            return Ok(self.empty_password(Plugin::CachingSha2).await);
        }
        if data.len() != 32 {
            self.anomaly(AnomalyKind::MalformedAuthResponse {
                plugin: Plugin::CachingSha2,
            });
            if self.persona.auth.malformed_scramble == MalformedScramble::Fail {
                let cred = self.credential(
                    Plugin::CachingSha2.name(),
                    CapturedSecret::PlaintextBytes {
                        password: data.clone(),
                    },
                );
                self.record_credential(cred, AuthDecision::Reject, None, None);
                return Ok(None);
            }
        }
        let (cred, verified) = self.scramble_capture(Plugin::CachingSha2, scramble, &data);
        let fast = match self.persona.auth.fast_auth {
            FastAuth::Never => false,
            FastAuth::WhenVerified => verified == Some(true),
            FastAuth::Cached => {
                verified == Some(true) && self.handler.auth_cache_contains(&self.state.user)
            }
        };
        if fast {
            let decision = self.decide(&cred).await;
            self.record_credential(cred, decision.clone(), verified, None);
            return Ok(match decision {
                AuthDecision::Accept { principal } => {
                    self.put(&[MORE_DATA, FAST_AUTH_SUCCESS]);
                    Some(principal)
                }
                AuthDecision::Reject => None,
            });
        }
        self.put(&[MORE_DATA, PERFORM_FULL_AUTH]);
        self.flush().await?;
        let full = match self.read_auth().await {
            Ok(reply) => {
                self.full_password(
                    Plugin::CachingSha2,
                    scramble,
                    reply,
                    CACHING_SHA2_KEY_REQUEST,
                )
                .await
            }
            Err(e) => Err(e),
        };
        let full = match full {
            Ok(full) => full,
            Err(e) => {
                // A client without TLS that may not ask for the public key leaves here: its
                // scramble response is all it gives, and it can be cracked.
                self.record_credential(cred, AuthDecision::Reject, verified, None);
                return Err(e);
            }
        };
        match full {
            Some((pw, path)) => {
                let principal = self.plaintext_verdict(Plugin::CachingSha2, pw, path).await;
                if principal.is_some() && self.persona.auth.fast_auth == FastAuth::Cached {
                    self.handler.auth_cache_insert(&self.state.user);
                }
                Ok(principal)
            }
            None => {
                self.record_credential(cred, AuthDecision::Reject, verified, None);
                Ok(None)
            }
        }
    }

    async fn auth_sha256(&mut self, scramble: &[u8], data: Vec<u8>) -> Flow<Option<String>> {
        if data.is_empty() || data == [0] {
            return Ok(self.empty_password(Plugin::Sha256).await);
        }
        match self
            .full_password(Plugin::Sha256, scramble, data, SHA256_KEY_REQUEST)
            .await?
        {
            Some((pw, path)) => Ok(self.plaintext_verdict(Plugin::Sha256, pw, path).await),
            None => {
                let cred = self.credential(Plugin::Sha256.name(), CapturedSecret::None);
                self.record_credential(cred, AuthDecision::Reject, None, None);
                Ok(None)
            }
        }
    }

    async fn auth_clear(&mut self, data: Vec<u8>) -> Option<String> {
        if data.last() != Some(&0) {
            self.anomaly(AnomalyKind::MalformedAuthResponse {
                plugin: Plugin::Clear,
            });
        }
        let path = if self.conn.tls.is_some() {
            PasswordPath::Tls
        } else {
            PasswordPath::Plain
        };
        self.plaintext_verdict(Plugin::Clear, until_nul(&data), path)
            .await
    }

    // -----------------------------------------------------------------------------------------
    // Commands
    // -----------------------------------------------------------------------------------------

    async fn command_loop(&mut self) -> Flow<EndReason> {
        loop {
            self.seq = 0;
            self.cseq = 0;
            let p = self.read_packet(Wait::Command).await?;
            let persona = self.persona.clone();
            let refused = p.first().copied().and_then(|code| {
                let key = persona.protocol.command_errors.get(&code).or_else(|| {
                    (p.len() == 1)
                        .then(|| persona.protocol.empty_body_errors.get(&code))
                        .flatten()
                });
                key.map(|k| (code, k))
            });
            if let Some(code) = p.first().copied() {
                self.replication_capture(code, p.get(1..).unwrap_or_default())
                    .await;
            }
            if let Some((code, key)) = refused {
                let name = match parse_command(&p, self.caps, persona.limits.max_params) {
                    Ok(c) => c.name(),
                    Err(_) => Command::Other {
                        code,
                        body: Vec::new(),
                    }
                    .name(),
                };
                let raw = self.truncate(&shown_body(code, p.get(1..).unwrap_or_default()));
                self.emit(MyEventKind::Command {
                    command: name.clone(),
                    raw,
                });
                self.put_error(key, &[("command", name)]);
                self.flush().await?;
                if let Some(k) = self.pending_end.take()
                    && self.gone.is_none()
                {
                    return Ok(EndReason::FatalError { error: k });
                }
                continue;
            }
            let cmd = match parse_command(&p, self.caps, persona.limits.max_params) {
                Ok(c) => c,
                Err(e) => {
                    self.anomaly(AnomalyKind::Malformed {
                        phase: "command".into(),
                        error: e,
                    });
                    let code = p.first().copied().unwrap_or(0);
                    let key = match (&persona.protocol.empty_packet_error, p.is_empty()) {
                        (Some(k), true) => k.as_str(),
                        _ => self.pick(&["malformed_packet", "unknown_command"]),
                    };
                    let fatal = self.put_error(key, &[("command", code.to_string())]);
                    self.flush().await?;
                    if fatal && self.gone.is_none() {
                        return Ok(EndReason::FatalError { error: key.into() });
                    }
                    continue;
                }
            };
            if matches!(
                cmd,
                Command::Query { .. }
                    | Command::FieldList { .. }
                    | Command::StmtPrepare(_)
                    | Command::StmtExecute { .. }
                    | Command::StmtReset(_)
                    | Command::StmtFetch { .. }
            ) {
                // A statement starts with an empty diagnostics area.
                self.diag = 0;
            }
            let body = p.get(1..).unwrap_or_default();
            if self.gone.is_some() {
                self.record_unserved(cmd, body).await?;
                continue;
            }
            if let Some(r) = self.dispatch(cmd, body).await? {
                return Ok(r);
            }
            self.flush().await?;
            if let Some(k) = self.pending_end.take()
                && self.gone.is_none()
            {
                return Ok(EndReason::FatalError { error: k });
            }
        }
    }

    /// The session is over. What the client had sent behind its login and the server does not
    /// serve is recorded: the packets already received, and, when the client is gone, those
    /// that arrive within the grace.
    async fn record_rest(&mut self, reason: &EndReason) {
        if !self.responded {
            return;
        }
        match reason {
            // The framing is broken: the rest cannot be told apart.
            EndReason::Oversized | EndReason::InputLimit | EndReason::TlsFailed { .. } => return,
            EndReason::FatalError { error } if error == "packets_out_of_order" => return,
            EndReason::ClientClosed | EndReason::Io { .. } => self.lose(reason.clone()),
            // The server ends the session: nothing more is read, so that the close is the
            // same.
            _ => {
                if self.gone.is_none() {
                    self.gone = Some(Gone {
                        end: reason.clone(),
                        until: Instant::now(),
                        left: 0,
                        announced: false,
                    });
                }
            }
        }
        self.pending_end = None;
        let _ = self.command_loop().await;
        self.record_partial().await;
    }

    /// The message a client that is gone did not finish.
    async fn record_partial(&mut self) {
        let rest = std::mem::take(&mut self.plain);
        let Some(payload) = rest.get(4..).filter(|p| !p.is_empty()) else {
            return;
        };
        self.anomaly(AnomalyKind::Malformed {
            phase: "command".into(),
            error: CodecError::InsufficientData,
        });
        let max = self.persona.limits.max_params;
        if let Ok(Command::Query { text, .. }) = parse_command(payload, self.caps, max)
            && !text.is_empty()
        {
            self.report_secrets(&text);
            let (st, _) = self.statement(&text);
            let c = self.classify(&st);
            self.record_statement(QueryPath::Query, &st, c, &[], StatementOutcome::NotRun);
        }
    }

    /// A command of a client that is gone: recorded as it would have been, and not run.
    async fn record_unserved(&mut self, cmd: Command, body: &[u8]) -> Flow {
        match cmd {
            // A new login cannot be completed: what was sent for it is the credential.
            Command::ChangeUser(c) => {
                let user = cut(&c.user, MAX_IDENTIFIER);
                let database = (!c.database.is_empty()).then(|| cut(&c.database, MAX_IDENTIFIER));
                self.emit(MyEventKind::ChangeUser {
                    user: user.clone(),
                    database: database.clone(),
                    plugin: c.plugin.as_deref().map(lossy),
                    attributes: Self::attributes(&c.attrs),
                });
                if !c.auth.is_empty() {
                    let previous = std::mem::replace(&mut self.state.user, user);
                    let plugin = c.plugin.as_deref().map(lossy);
                    let first = self.initial_response(plugin.as_deref(), &c.auth);
                    self.record_initial(first);
                    self.state.user = previous;
                }
            }
            // An execution of a statement the server never prepared has no text to record.
            Command::StmtExecute { stmt, .. }
                if !self.prepared.contains_key(&self.resolve_stmt(stmt)) =>
            {
                self.emit(MyEventKind::Command {
                    command: "stmt_execute".into(),
                    raw: self.truncate(body),
                });
            }
            // The rest runs as usual: whatever would be asked of the responder or written is
            // left out where it happens.
            cmd => {
                let _ = self.dispatch(cmd, body).await?;
            }
        }
        Ok(())
    }

    /// Reports a replication command (anomaly, and the registration password as a
    /// credential), whatever the persona answers.
    async fn replication_capture(&mut self, code: u8, body: &[u8]) {
        let Some(c) = crate::codec::parse_replication(code, body) else {
            return;
        };
        let text = |s: &Self, b: &Option<Vec<u8>>| b.as_ref().map(|b| s.truncate_text(&lossy(b)));
        let kind = AnomalyKind::ReplicationCommand {
            command: c.command.to_owned(),
            server_id: c.server_id,
            flags: c.flags,
            file: text(self, &c.file),
            position: c.position,
            gtid_bytes: c.gtid_bytes,
            host: text(self, &c.host),
            user: text(self, &c.user),
            port: c.port,
        };
        self.anomaly(kind);
        if let Some(pw) = c.password.filter(|p| !p.is_empty()) {
            let mut cred = self.credential("mysql_register_replica", secret_of(pw));
            cred.username = text(self, &c.user);
            let decision = self.decide(&cred).await;
            let path = if self.conn.tls.is_some() {
                PasswordPath::Tls
            } else {
                PasswordPath::Plain
            };
            self.record_credential(cred, decision, None, Some(path));
        }
    }

    fn command_event(&mut self, cmd: &Command, body: &[u8]) {
        let raw = match cmd {
            Command::Other { code, body: rest } => self.truncate(&shown_body(*code, rest)),
            _ => self.truncate(body),
        };
        self.emit(MyEventKind::Command {
            command: cmd.name(),
            raw,
        });
    }

    async fn dispatch(&mut self, cmd: Command, body: &[u8]) -> Flow<Option<EndReason>> {
        match cmd {
            Command::Quit => {
                self.command_event(&cmd, body);
                return Ok(Some(EndReason::Quit));
            }
            Command::InitDb(ref db) => {
                self.command_event(&cmd, body);
                let mut db = db.as_slice();
                if self.persona.protocol.init_db_until_nul
                    && let Some(end) = db.iter().position(|&b| b == 0)
                {
                    db = db.get(..end).unwrap_or_default();
                }
                let db = cut(db, MAX_IDENTIFIER);
                match self.database_refusal(&db) {
                    None => {
                        // Nothing takes effect for a client that is gone.
                        if self.gone.is_none() {
                            self.apply_effects(&[Effect::Use(db)]);
                        }
                        self.put_command_ok();
                    }
                    Some(key) => {
                        self.put_error(key, &[("database", db)]);
                    }
                }
            }
            Command::Query { attrs, text } => self.query(&text, attrs, QueryPath::Query).await?,
            Command::FieldList { table, wildcard } => self.field_list(&table, &wildcard).await?,
            Command::Statistics => {
                self.command_event(&cmd, body);
                let text = self
                    .persona
                    .session
                    .statistics
                    .render(&|n, a| self.var(n, a, &[]));
                self.put(text.as_bytes());
            }
            Command::ProcessInfo => {
                self.command_event(&cmd, body);
                self.query(b"SHOW PROCESSLIST", Vec::new(), QueryPath::Query)
                    .await?;
            }
            Command::ProcessKill(id) => {
                self.command_event(&cmd, body);
                let text = format!("KILL {id}");
                self.query(text.as_bytes(), Vec::new(), QueryPath::Query)
                    .await?;
            }
            Command::Debug => {
                self.command_event(&cmd, body);
                self.put_error("unsupported_command", &[("command", cmd.name())]);
            }
            Command::Ping => {
                self.command_event(&cmd, body);
                self.put_command_ok();
            }
            Command::ChangeUser(c) => return self.change_user(c).await,
            Command::StmtPrepare(text) => self.prepare(&text).await?,
            Command::StmtExecute { stmt, body } => self.execute(stmt, &body).await?,
            Command::StmtSendLongData { stmt, param, data } => {
                self.long_data(stmt, param, &data).await;
            }
            Command::StmtClose(id) => {
                self.command_event(&cmd, body);
                self.finish_long_data(id, false).await;
                self.prepared.remove(&id);
                self.state.prepared.remove(&id);
            }
            Command::StmtReset(id) => {
                self.command_event(&cmd, body);
                if let Some(p) = self.prepared.get_mut(&id) {
                    p.cursor = None;
                    self.finish_long_data(id, false).await;
                    self.put_ok();
                } else {
                    self.unknown_statement(id, "mysql_stmt_reset");
                }
            }
            Command::SetOption(op) => {
                self.command_event(&cmd, body);
                match op {
                    0 | 1 => {
                        self.state.multi_statements = op == 0;
                        match self.persona.session.set_option_reply {
                            SetOptionReply::Eof => self.put_eof(0, 0),
                            SetOptionReply::Ok => self.put_ok(),
                            SetOptionReply::End => {
                                let w = self.carried_warnings();
                                self.put_end(w, 0, None);
                            }
                        }
                    }
                    _ => {
                        self.put_error("unknown_command", &[("command", cmd.name())]);
                    }
                }
            }
            Command::StmtFetch { stmt, rows } => {
                self.command_event(&cmd, body);
                match self.prepared.get(&stmt).map(|p| p.cursor.is_some()) {
                    Some(true) => self.fetch(stmt, rows),
                    Some(false) => {
                        self.put_error("cursor_unsupported", &[("name", stmt.to_string())]);
                    }
                    None => self.unknown_statement(stmt, "mysql_stmt_fetch"),
                }
            }
            Command::ResetConnection => {
                self.command_event(&cmd, body);
                self.reset_session().await;
                self.put_ok();
            }
            Command::Other {
                code: COM_STMT_BULK_EXECUTE,
                body: ref bulk,
            } if self.ext_caps & ext_caps::STMT_BULK_OPERATIONS != 0 => {
                self.diag = 0;
                self.emit(MyEventKind::Command {
                    command: "stmt_bulk_execute".into(),
                    raw: self.truncate(body),
                });
                self.bulk_execute(bulk).await?;
            }
            Command::Other {
                code: COM_STMT_BULK_EXECUTE,
                ..
            } if self.not_negotiated_bulk().is_some() => {
                self.command_event(&cmd, body);
                if let Some(key) = self.not_negotiated_bulk() {
                    self.put_error(&key, &[("op", "stmt_bulk_execute".into())]);
                }
            }
            Command::Other { code, .. } => {
                self.command_event(&cmd, body);
                let reply = self
                    .persona
                    .protocol
                    .replication
                    .as_ref()
                    .map(|r| match code {
                        0x15 => r.register.clone(),
                        0x12 | 0x1e => r.dump.clone(),
                        _ => CommandReply::Unknown,
                    });
                match reply {
                    Some(CommandReply::Ok) => {
                        self.put_ok();
                        return Ok(None);
                    }
                    Some(CommandReply::Eof) => {
                        self.put_eof(0, 0);
                        return Ok(None);
                    }
                    Some(CommandReply::Error(key)) => {
                        if self.put_error(&key, &[("command", cmd.name())]) {
                            self.flush().await?;
                            return Ok(Some(EndReason::FatalError { error: key }));
                        }
                        return Ok(None);
                    }
                    Some(CommandReply::Unknown) | None => {}
                }
                self.anomaly(AnomalyKind::UnknownCommand { code });
                if self.put_error("unknown_command", &[("command", code.to_string())]) {
                    self.flush().await?;
                    return Ok(Some(EndReason::FatalError {
                        error: "unknown_command".into(),
                    }));
                }
            }
        }
        Ok(None)
    }

    async fn reset_session(&mut self) {
        let ids: Vec<u32> = self.prepared.keys().copied().collect();
        for id in ids {
            self.finish_long_data(id, false).await;
        }
        self.prepared.clear();
        self.state.prepared.clear();
        self.last_prepared = None;
        self.init_session();
        self.diag = 0;
        self.state.last_error = None;
        self.state.multi_statements = self.caps & caps::MULTI_STATEMENTS != 0;
    }

    async fn change_user(&mut self, c: ChangeUser) -> Flow<Option<EndReason>> {
        let user = cut(&c.user, MAX_IDENTIFIER);
        let database = (!c.database.is_empty()).then(|| cut(&c.database, MAX_IDENTIFIER));
        self.emit(MyEventKind::ChangeUser {
            user: user.clone(),
            database: database.clone(),
            plugin: c.plugin.as_deref().map(lossy),
            attributes: Self::attributes(&c.attrs),
        });
        if !c.attrs.is_empty() {
            self.set_attrs(&c.attrs);
        }
        if let Some((key, charset)) = c.charset.and_then(|id| self.refused_collation(id)) {
            return Ok(Some(self.fail(&key, &[("value", charset)]).await));
        }
        self.state.user = user;
        self.state.database = database.map(|d| self.canonical_database(&d));
        self.state.principal = None;
        self.auth_rounds = 0;
        let client_plugin = c.plugin.as_deref().map(lossy);
        let force = self.persona.auth.change_user == ChangeUserAuth::AlwaysSwitchNew;
        let Some(principal) = self.authenticate(client_plugin, c.auth, force).await? else {
            return Ok(Some(EndReason::AuthFailed));
        };
        if !self.further_factors().await? {
            return Ok(Some(EndReason::AuthFailed));
        }
        if let Some(db) = self.state.database.clone()
            && let Some(key) = self.database_refusal(&db)
        {
            return Ok(Some(self.fail(key, &[("database", db)]).await));
        }
        self.reset_session().await;
        if let Some(id) = c.charset {
            self.apply_client_collation(id);
        }
        self.state.principal = Some(principal.clone());
        Self::sleep_ms(self.persona.pacing.auth_ok_ms).await;
        self.put_ok();
        self.emit(MyEventKind::LoginComplete {
            principal,
            database: self.state.database.clone(),
            compression: self.compressed,
            capabilities: self.caps,
        });
        Ok(None)
    }

    fn unknown_statement(&mut self, id: u32, command: &str) {
        // `{op}` is the command without the `mysql_` of its usual name.
        let op = command.strip_prefix("mysql_").unwrap_or(command);
        self.put_error(
            "unknown_statement",
            &[
                ("name", id.to_string()),
                ("command", command.to_owned()),
                ("op", op.to_owned()),
            ],
        );
    }

    /// The error key for a bulk command the client did not negotiate, when the persona has
    /// bulk and names one.
    fn not_negotiated_bulk(&self) -> Option<String> {
        if self.ext_caps & ext_caps::STMT_BULK_OPERATIONS != 0 {
            return None;
        }
        self.persona
            .mariadb
            .bulk
            .as_ref()?
            .not_negotiated_error
            .clone()
    }

    /// The message of a combined bulk OK.
    fn bulk_info(
        &self,
        cfg: &BulkConfig,
        st: &Statement,
        rows: usize,
        affected: u64,
        warnings: u16,
        last: String,
    ) -> String {
        let word = st.normalized.split_whitespace().next().unwrap_or_default();
        let mut mine = cfg
            .info
            .iter()
            .filter(|i| i.statement.eq_ignore_ascii_case(word))
            .peekable();
        if mine.peek().is_none() {
            return last;
        }
        let Some(found) = mine.find(|i| rows >= i.min_rows) else {
            return String::new();
        };
        let vars = [
            ("rows", rows.to_string()),
            ("affected", affected.to_string()),
            ("warnings", warnings.to_string()),
        ];
        found.message.render(&|n, a| self.var(n, a, &vars))
    }

    // -----------------------------------------------------------------------------------------
    // Statements
    // -----------------------------------------------------------------------------------------

    /// `text` in tokens, as the server reads it.
    fn read(&self, text: &[u8]) -> Tokens {
        tokenize_for_server(
            text,
            &D,
            self.persona.limits.max_tokens,
            self.persona.session.comment_version,
        )
    }

    fn statement(&self, text: &[u8]) -> (Statement, bool) {
        let text = trim_ascii(text);
        let toks = self.read(text);
        let partial = toks.truncated || toks.unterminated;
        let normalized = normalize(&toks.tokens, &D, false);
        let normalized_literals = normalize(&toks.tokens, &D, true);
        (
            Statement {
                raw: lossy(text),
                normalized,
                normalized_literals,
                tokens: toks.tokens,
            },
            partial,
        )
    }

    // -----------------------------------------------------------------------------------------
    // Passwords in statements
    // -----------------------------------------------------------------------------------------

    fn secrets_in(&self, text: &[u8]) -> secrets::Found {
        secrets::find(text, &D, self.persona.limits.max_tokens)
    }

    /// `text` as events show it: without the passwords that were reported.
    fn hidden(&self, text: &str) -> String {
        let found = self.secrets_in(text.as_bytes());
        if found.is_empty() {
            return text.to_owned();
        }
        lossy(&found.redact(text.as_bytes(), &self.passwords))
    }

    /// Reports the passwords written in a statement's text.
    fn report_secrets(&mut self, text: &[u8]) {
        let found = self.secrets_in(text);
        let written = found.secrets.iter().filter(|s| s.is_written());
        for s in written.clone().take(MAX_STATEMENT_SECRETS) {
            self.report_secret(s, &s.value);
        }
        self.not_reported(written.count().saturating_sub(MAX_STATEMENT_SECRETS));
    }

    fn not_reported(&mut self, count: usize) {
        if count > 0 {
            let count = u32::try_from(count).unwrap_or(u32::MAX);
            self.anomaly(AnomalyKind::PasswordsNotReported { count });
        }
    }

    /// Reports the passwords bound to a prepared statement's placeholders, and those of the
    /// connection strings bound to any parameter.
    fn report_bound_secrets(&mut self, st: &Statement, params: &[BinParam]) {
        let found = self.secrets_in(st.raw.as_bytes());
        let mut seen = Vec::new();
        for s in &found.secrets {
            if seen.len() < MAX_STATEMENT_SECRETS
                && let Some(i) = s.param
                && !seen.contains(&i)
                && let Some(value) = params.get(i).and_then(|p| p.value.as_deref())
            {
                seen.push(i);
                self.report_secret(s, value);
            }
        }
        let others = params
            .iter()
            .enumerate()
            .filter(|(i, _)| !seen.contains(i))
            .filter_map(|(_, p)| p.value.as_deref());
        let mut left = MAX_STATEMENT_SECRETS.saturating_sub(seen.len());
        for value in others {
            for s in secrets::connection_passwords(value)
                .secrets
                .iter()
                .take(left)
            {
                left -= 1;
                self.report_secret(s, &s.value);
            }
        }
    }

    fn report_secret(&mut self, s: &secrets::Secret, value: &[u8]) {
        let value = self.truncate(value);
        let secret = match &s.scheme {
            Some(scheme) => CapturedSecret::Hash {
                scheme: scheme.clone(),
                value: lossy(&value),
            },
            None => secret_of(value),
        };
        let mut cred = self.credential("mysql_statement", secret);
        if let Some(account) = &s.account {
            cred.username = Some(self.truncate_text(account));
        }
        self.record_credential(
            cred,
            AuthDecision::Reject,
            None,
            Some(PasswordPath::Statement),
        );
    }

    /// A statement's text forms and bound values with passwords cut out, and what was cut.
    fn shown(&self, st: &Statement, params: &[BinParam]) -> Shown {
        let found = self.secrets_in(st.raw.as_bytes());
        let mut params = params.to_vec();
        let passwords = found.bound_params();
        for (i, p) in params.iter_mut().enumerate() {
            let Some(value) = &p.value else { continue };
            let bound = passwords.contains(&i);
            let shown = if bound && self.passwords.reports(value) {
                Some(secrets::REDACTED.as_bytes().to_vec())
            } else {
                let cut = secrets::connection_passwords(value).redact(value, &self.passwords);
                (cut != *value).then_some(cut)
            };
            if let Some(shown) = shown {
                p.display = Some(lossy(&shown));
                p.value = Some(shown);
            }
        }
        let (raw, normalized, normalized_literals) = if found.is_empty() {
            (
                st.raw.clone(),
                st.normalized.clone(),
                st.normalized_literals.clone(),
            )
        } else {
            let (clean, _) = self.statement(&found.redact(st.raw.as_bytes(), &self.passwords));
            (clean.raw, clean.normalized, clean.normalized_literals)
        };
        Shown {
            raw,
            normalized,
            normalized_literals,
            params,
            found,
        }
    }

    fn classify(&self, st: &Statement) -> Classification {
        self.handler
            .classifier()
            .classify(&st.tokens, &st.normalized, &self.state.history)
    }

    async fn upload_bytes(
        &mut self,
        origin: UploadOrigin,
        label: Option<String>,
        statement: Option<&str>,
        data: &[u8],
    ) {
        let meta = self.upload_meta(origin, label, statement);
        self.emit(MyEventKind::UploadStart { meta: meta.clone() });
        let h = self.handler.clone();
        let cap = self.persona.limits.max_upload_bytes;
        let mut s = UploadStream::open(h.upload_sink(), &self.conn, &meta, cap).await;
        s.write(data).await;
        self.end_upload(s, meta, true).await;
    }

    fn upload_meta(
        &mut self,
        origin: UploadOrigin,
        label: Option<String>,
        statement: Option<&str>,
    ) -> UploadMeta {
        let meta = UploadMeta {
            origin,
            index: self.upload_index,
            statement: statement.map(|s| truncate_str(&self.hidden(s), 1024).to_owned()),
            label,
        };
        self.upload_index = self.upload_index.saturating_add(1);
        self.stats.uploads += 1;
        meta
    }

    async fn end_upload(&mut self, mut s: UploadStream, meta: UploadMeta, complete: bool) {
        let sink_error = s.sink_error.take();
        let outcome = s.finish(complete).await;
        self.emit(MyEventKind::Upload {
            meta,
            outcome,
            sink_error,
        });
    }

    async fn embedded_uploads(&mut self, st: &Statement) {
        let bins = self.handler.classifier().embedded_binaries(&st.tokens);
        for b in bins {
            self.upload_bytes(
                UploadOrigin::StatementLiteral,
                Some(b.label),
                Some(&st.raw),
                &b.data,
            )
            .await;
        }
    }

    fn record_statement(
        &mut self,
        path: QueryPath,
        st: &Statement,
        mut c: Classification,
        params: &[BinParam],
        outcome: StatementOutcome,
    ) {
        self.stats.statements += 1;
        self.state.statements += 1;
        for cl in &c.classes {
            self.state.history.insert(*cl);
        }
        let shown = self.shown(st, params);
        let max_tokens = self.persona.limits.max_tokens;
        for value in c.targets.iter_mut().chain(c.paths.iter_mut()) {
            if let Some(cut) = shown
                .found
                .cut_value(value, &D, max_tokens, &self.passwords)
            {
                *value = cut;
            }
        }
        let raw = self.truncate(shown.raw.as_bytes());
        let normalized = self.truncate_text(&shown.normalized);
        self.emit(MyEventKind::Statement {
            path,
            raw,
            normalized,
            classification: c,
            params: shown.params,
            outcome,
        });
    }

    fn record_miss(&mut self, path: QueryPath, st: &Statement, params: &[BinParam]) {
        self.stats.misses += 1;
        let shown = self.shown(st, params);
        let raw = self.truncate(shown.raw.as_bytes());
        let normalized = self.truncate_text(&shown.normalized);
        let normalized_literals = self.truncate_text(&shown.normalized_literals);
        let session = Box::new(self.snapshot());
        self.emit(MyEventKind::Miss {
            path,
            raw,
            normalized,
            normalized_literals,
            params: shown.params,
            session,
        });
    }

    /// The session state as a miss event carries it. A client chooses how many misses it
    /// causes and can grow parts of the state, so what is copied for each is bounded: the
    /// catalog is outlined, and user variables and prepared statements are kept up to
    /// [`SNAPSHOT_BYTES`] each.
    fn snapshot(&mut self) -> SessionState {
        // What grows is taken out while the rest is copied.
        let catalog = std::mem::take(&mut self.state.catalog);
        let user_variables = std::mem::take(&mut self.state.user_variables);
        let kinds = std::mem::take(&mut self.state.user_variable_kinds);
        let prepared = std::mem::take(&mut self.state.prepared);
        let mut s = self.state.clone();
        s.catalog = catalog.outline();
        let mut room = SNAPSHOT_BYTES;
        for (name, value) in &user_variables {
            let size = name.len().saturating_add(value.len()).saturating_add(32);
            let Some(left) = room.checked_sub(size) else {
                break;
            };
            room = left;
            s.user_variables.insert(name.clone(), value.clone());
            if let Some(kind) = kinds.get(name) {
                s.user_variable_kinds.insert(name.clone(), *kind);
            }
        }
        let mut room = SNAPSHOT_BYTES;
        for (id, info) in &prepared {
            let size = info.query.len().saturating_add(32);
            let Some(left) = room.checked_sub(size) else {
                break;
            };
            room = left;
            s.prepared.insert(*id, info.clone());
        }
        self.state.catalog = catalog;
        self.state.user_variables = user_variables;
        self.state.user_variable_kinds = kinds;
        self.state.prepared = prepared;
        s
    }

    fn miss_error(&mut self, st: &Statement) -> bool {
        let text = self.truncate_text(&st.raw);
        self.put_error("miss", &[("statement", text.clone()), ("query", text)])
    }

    async fn ask(
        &mut self,
        path: QueryPath,
        st: &Statement,
        whole: bool,
        params: Option<&[BinParam]>,
    ) -> Answer {
        // Every statement but those that read it starts an empty diagnostics area.
        if !["show warnings", "show errors", "show count"]
            .iter()
            .any(|p| st.normalized.starts_with(p))
        {
            self.state.last_error = None;
            self.state.notes.clear();
            self.state.notes_unknown = false;
        }
        let words = &self.persona.session.implicit_transaction_words;
        self.touches_tables = words.is_empty()
            || st
                .tokens
                .iter()
                .any(|t| t.kind == TokenKind::Word && words.iter().any(|w| t.ident_eq(w)));
        self.commits_now = self.commits(st);
        // Of the `SHOW` statements only the listed ones use the next access mode up.
        let shows = st.tokens.first().is_some_and(|t| t.ident_eq("show"));
        let read_only = self.persona.session.read_only.as_ref();
        self.used_by_now =
            read_only.is_some_and(|r| self.touches_tables && !shows || leading(st, &r.used_by));
        let h = self.handler.clone();
        let persona = self.persona.clone();
        let facts = self.facts.clone();
        let req = QueryRequest {
            conn: &self.conn,
            path,
            statement: st,
            whole_query: whole,
            params,
            session: &self.state,
            facts: &facts,
            now: self.env.now(),
            utc_offset_minutes: persona.clock.utc_offset_minutes,
            conn_id: self.conn_id,
        };
        let mut answer = h.responder().respond(&req).await;
        // A statement the responder answers, and the access mode forbids, is refused in
        // place of its answer: nothing it would have changed is changed.
        if let Answer::Results(rs) = &mut answer
            && let Some(first) = rs.first()
            && let Some(e) = self.read_only_refusal(st, first.error.as_ref())
        {
            let mut refused = StatementResult::named(&first.source);
            refused.error = Some(e);
            *rs = vec![refused];
        }
        answer
    }

    async fn pace(&mut self) {
        let (lo, hi) = self.persona.pacing.query_ms;
        if hi == 0 || self.gone.is_some() {
            return;
        }
        let ms = self.random_in(lo, hi);
        Self::sleep_ms(ms).await;
    }

    /// `COM_QUERY` (and the commands answered as statements).
    async fn query(&mut self, text: &[u8], attrs: Vec<BinParam>, path: QueryPath) -> Flow {
        // Before anything is answered: statements after a failing one are never reached.
        self.report_secrets(text);
        let persona = self.persona.clone();
        let toks = self.read(text);
        let spans = split_statements(text, &toks, &D);
        let commented = spans.is_empty() && persona.session.comment_only_ok && !is_blank(text);
        // A comment left open is a statement to the server's parser: a syntax error.
        let open = commented && toks.unterminated;
        if spans.is_empty() && !open {
            if commented {
                self.state.last_error = None;
                self.diag = 0;
                self.put_ok();
            } else {
                self.put_error("empty_query", &[]);
            }
            return Ok(());
        }
        let split = !open && (self.state.multi_statements || spans.len() == 1);
        // A client that did not ask for several statements: the server reads one, finds more
        // text and refuses the whole query at the start of the second. Nothing runs.
        if !split && let Some(second) = spans.get(1) {
            let (whole, partial) = self.statement(text);
            if partial {
                self.anomaly(AnomalyKind::PartialTokenisation);
            }
            let c = self.classify(&whole);
            self.embedded_uploads(&whole).await;
            let (rest, _) = self.statement(text.get(second.text.start..).unwrap_or_default());
            self.pace().await;
            self.miss_error(&rest);
            let outcome = StatementOutcome::Refused {
                error: "miss".into(),
            };
            self.record_statement(path, &whole, c, &attrs, outcome);
            return Ok(());
        }
        let mut pieces: Vec<Range<usize>> = if split {
            spans.iter().map(|s| s.text.clone()).collect()
        } else {
            std::iter::once(0..text.len()).collect()
        };
        if pieces.len() > persona.limits.max_statements {
            let count = pieces.len();
            self.anomaly(AnomalyKind::TooManyStatements { count });
            pieces.truncate(persona.limits.max_statements);
        }
        if pieces.len() > 1 && self.gone.is_none() {
            let (whole, _) = self.statement(text);
            if let Answer::Results(rs) = self.ask(path, &whole, true, Some(&attrs)).await {
                let c = self.classify(&whole);
                let source = rs.first().map(|r| r.source.clone()).unwrap_or_default();
                self.pace().await;
                let error = self.send_results(rs, false, false).await?;
                self.record_statement(
                    path,
                    &whole,
                    c,
                    &attrs,
                    StatementOutcome::Answered { source, error },
                );
                return Ok(());
            }
        }
        let n = pieces.len();
        let mut pieces = pieces.into_iter().enumerate();
        // Set once a statement stops the query: those behind it are recorded, not run.
        let mut stopped = false;
        for (i, range) in pieces.by_ref() {
            let last = i + 1 == n;
            let (st, partial) = self.statement(text.get(range).unwrap_or_default());
            if partial {
                self.anomaly(AnomalyKind::PartialTokenisation);
            }
            let c = self.classify(&st);
            self.embedded_uploads(&st).await;
            if stopped || self.gone.is_some() {
                self.record_statement(path, &st, c, &attrs, StatementOutcome::NotRun);
                continue;
            }
            if let Some(file) = local_infile(&st) {
                self.emit(MyEventKind::FileRequest {
                    kind: FileRequestKind::LocalInfile,
                    path: self.truncate_text(&file),
                });
                self.pace().await;
                let key = "local_infile_refused";
                self.put_error(key, &[("name", file)]);
                self.record_statement(
                    path,
                    &st,
                    c,
                    &attrs,
                    StatementOutcome::Refused { error: key.into() },
                );
                stopped = true;
                continue;
            }
            self.pace().await;
            match self.ask(path, &st, false, Some(&attrs)).await {
                Answer::Miss => {
                    self.record_miss(path, &st, &attrs);
                    self.record_statement(path, &st, c, &attrs, StatementOutcome::Miss);
                    self.miss_error(&st);
                    stopped = true;
                }
                Answer::Results(rs) => {
                    let source = rs.first().map(|r| r.source.clone()).unwrap_or_default();
                    let error = self.send_results(rs, !last, false).await?;
                    self.record_statement(
                        path,
                        &st,
                        c,
                        &attrs,
                        StatementOutcome::Answered { source, error },
                    );
                    if error {
                        stopped = true;
                    } else if !last {
                        self.flush().await?;
                    }
                }
            }
        }
        Ok(())
    }

    /// Waits as long as the result's `Delay` effects say.
    async fn delay_for(r: &StatementResult) {
        let ms = r.effects.iter().fold(0u64, |a, e| match e {
            Effect::Delay(ms) => a.saturating_add(*ms),
            _ => a,
        });
        if ms > 0 {
            Self::sleep_ms(ms.min(MAX_DELAY_MS)).await;
        }
    }

    /// Sends results; returns whether one was an error (the rest are dropped).
    async fn send_results(
        &mut self,
        rs: Vec<StatementResult>,
        more_after: bool,
        binary: bool,
    ) -> Flow<bool> {
        let n = rs.len();
        for (j, r) in rs.into_iter().enumerate() {
            Self::delay_for(&r).await;
            let more = more_after || j + 1 < n;
            if self.send_result(r, more, binary) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Encodes rows for the columns; `None`: a value has no binary form.
    fn encode_rows(
        &mut self,
        cols: &[ColumnDef],
        rows: &[Vec<Cell>],
        binary: bool,
    ) -> Option<Vec<Vec<u8>>> {
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let mut cells: Vec<Option<Vec<u8>>> = Vec::with_capacity(row.len());
            for (i, cell) in row.iter().enumerate() {
                match cell {
                    Cell::Null => cells.push(None),
                    Cell::Value(v) if !binary => cells.push(Some(v.clone())),
                    Cell::Value(v) => {
                        let col = cols.get(i)?;
                        let unsigned = col.flags & column_flags::UNSIGNED != 0;
                        match text_to_binary(col.type_code, unsigned, v) {
                            Some(b) => cells.push(Some(b)),
                            None => {
                                self.anomaly(AnomalyKind::BinaryConversion {
                                    type_code: col.type_code,
                                });
                                return None;
                            }
                        }
                    }
                }
            }
            out.push(if binary {
                enc::binary_row(&cells)
            } else {
                enc::text_row(&cells)
            });
        }
        Some(out)
    }

    /// Sends one result. Returns whether it was an error.
    fn send_result(&mut self, r: StatementResult, more: bool, binary: bool) -> bool {
        self.send_result_to(r, more, binary, None)
    }

    /// Whether a cursor holding `bytes` more fits the persona's limits; raises the anomaly
    /// when it does not.
    fn cursor_room(&mut self, bytes: usize) -> bool {
        let Some(spec) = self.persona.session.cursors.as_ref() else {
            return false;
        };
        let (max_open, max_bytes) = (spec.max_open, spec.max_bytes);
        let open = self
            .prepared
            .values()
            .filter(|p| p.cursor.is_some())
            .count();
        let held: usize = self
            .prepared
            .values()
            .filter_map(|p| p.cursor.as_ref().map(|c| c.bytes))
            .fold(0usize, usize::saturating_add);
        if open < max_open && held.saturating_add(bytes) <= max_bytes {
            return true;
        }
        self.anomaly(AnomalyKind::CursorLimit { open, bytes: held });
        false
    }

    /// Sends one result; with `cursor`, the rows stay in that statement's cursor when the
    /// limits allow. Returns whether it was an error.
    fn send_result_to(
        &mut self,
        mut r: StatementResult,
        more: bool,
        binary: bool,
        cursor: Option<u32>,
    ) -> bool {
        if let Some(e) = &r.error {
            self.apply_kept(&r.effects);
            self.implicit_commit(Some(e));
            self.put_error_out(e);
            // For an error, `warnings` is the number of conditions it leaves (default one).
            self.diag = self.diag.saturating_add(r.warnings.saturating_sub(1));
            return true;
        }
        if let Some(e) = self.check_effects(&mut r) {
            self.implicit_commit(Some(&e));
            self.put_error_out(&e);
            return true;
        }
        let session_rule = r.source.starts_with("session:")
            || r.source == "write:set_global"
            || self.commits_now
            // Data definition ends a transaction and opens none.
            || r.effects.contains(&Effect::Commit);
        for e in &r.effects {
            if let Effect::SetVariable {
                name,
                global: false,
                ..
            } = e
                && let Some(v) = self.persona.variable(name)
            {
                r.warnings = r.warnings.saturating_add(v.set_warnings);
            }
        }
        let verb_ended = r.source == "session:transaction"
            && r.effects
                .iter()
                .any(|e| matches!(e, Effect::Commit | Effect::Rollback));
        self.apply_effects(&r.effects);
        self.implicit_commit(None);
        if !session_rule
            && !self.state.autocommit
            && !self.state.in_transaction
            && self.touches_tables
        {
            // Assumption: with autocommit off, a statement naming tables opens a
            // transaction.
            self.open_transaction();
        }
        self.use_next_transaction(!session_rule && self.used_by_now, verb_ended);
        // `ROW_COUNT()`: rows changed, or -1 after a result set.
        self.state.row_count = match &r.columns {
            Some(_) => -1,
            None => i64::try_from(r.ok.affected_rows).unwrap_or(i64::MAX),
        };
        if r.columns.is_some() && !r.effects.iter().any(|e| matches!(e, Effect::FoundRows(_))) {
            self.state.found_rows = u64::try_from(r.rows.len()).unwrap_or(u64::MAX);
        }
        if r.warnings > 0 && !r.effects.iter().any(|e| matches!(e, Effect::Notes(_))) {
            self.state.notes_unknown = true;
        }
        let extra = r.status_add | if more { status::MORE_RESULTS_EXISTS } else { 0 };
        match &r.columns {
            None => {
                let track = self.take_track();
                self.put_ok_full(
                    0x00,
                    (
                        r.ok.affected_rows,
                        r.ok.last_insert_id,
                        r.ok.info.as_bytes(),
                    ),
                    extra,
                    r.warnings,
                    track,
                );
            }
            Some(cols) => {
                let Some(rows) = self.encode_rows(cols, &r.rows, binary) else {
                    self.put_error("miss", &[]);
                    return true;
                };
                let bytes = rows
                    .iter()
                    .map(Vec::len)
                    .fold(0usize, usize::saturating_add);
                let open = cursor.filter(|id| self.prepared.contains_key(id));
                let open = open.filter(|_| self.cursor_room(bytes));
                let materialised = open.map(|_| self.materialised(cols));
                let cols = materialised.as_ref().unwrap_or(cols);
                let mut cnt = Vec::new();
                put_lenenc(&mut cnt, cols.len() as u64);
                let (meta, eof_if_skipped) = match self.metadata_follows() {
                    Some(m) => (Some(m), self.eof_without_metadata()),
                    None => self.cache_metadata_byte(cols, binary),
                };
                if let Some(m) = meta {
                    cnt.push(m);
                }
                self.put(&cnt);
                if meta != Some(0) {
                    for c in cols {
                        let p = self.column_bytes(c);
                        self.put(&p);
                    }
                }
                if let Some(id) = open {
                    // The column definitions end with the EOF (or its OK form) that says
                    // a cursor is open; the rows wait for COM_STMT_FETCH.
                    let track = self.take_track();
                    self.put_end(r.warnings, extra | status::CURSOR_EXISTS, track);
                    if let Some(p) = self.prepared.get_mut(&id) {
                        p.cursor = Some(Cursor {
                            rows: rows.into(),
                            bytes,
                        });
                    }
                    self.diag = r.warnings;
                    return false;
                }
                // The metadata EOF already carries MORE_RESULTS_EXISTS (captured-mysql-8.4.13,
                // classic-eof-erp).
                if meta != Some(0) || eof_if_skipped {
                    self.put_meta_end(extra);
                }
                for row in rows {
                    self.put(&row);
                }
                let track = self.take_track();
                self.put_end(r.warnings, extra, track);
            }
        }
        self.diag = r.warnings;
        false
    }

    /// Checks effects; returns the error to send instead of the result, if any. A value the
    /// server would cut or rewrite is rewritten in the effect, with its warning.
    fn check_effects(&self, r: &mut StatementResult) -> Option<ErrorOut> {
        let lenient = r.source == "session:set_names";
        let quoted: Vec<String> = r
            .effects
            .iter()
            .filter_map(|e| match e {
                Effect::Quoted(name) => Some(name.to_ascii_lowercase()),
                _ => None,
            })
            .collect();
        let mut notes = Vec::new();
        // `SET NAMES` names its character set once: the server warns of it once, and of no
        // `SET CHARACTER SET`.
        let names = lenient
            && r.effects.iter().any(|e| {
                matches!(e, Effect::SetVariable { name, .. } if name == "character_set_connection")
            });
        let mut charset = None;
        let mut results = None;
        for e in &mut r.effects {
            match e {
                Effect::NextTransaction(_) if self.state.in_transaction => {
                    return self
                        .persona
                        .session
                        .read_only
                        .as_ref()
                        .map(|r| ErrorOut::Persona {
                            key: r.in_progress_error.clone(),
                            vars: Vec::new(),
                        });
                }
                Effect::Use(db) => {
                    if let Some(key) = self.database_refusal(db) {
                        return Some(ErrorOut::Persona {
                            key: key.into(),
                            vars: vec![("database".into(), db.clone())],
                        });
                    }
                }
                Effect::SetVariable {
                    name,
                    value,
                    global,
                } => match self.persona.variable(name) {
                    None if lenient => {}
                    None => {
                        return Some(ErrorOut::Persona {
                            key: "unknown_variable".into(),
                            vars: vec![("name".into(), name.clone())],
                        });
                    }
                    Some(v) if v.read_only => {
                        return Some(ErrorOut::Persona {
                            key: "read_only_variable".into(),
                            vars: vec![("name".into(), v.name.clone())],
                        });
                    }
                    Some(v) => {
                        let refused = v
                            .set_error
                            .as_ref()
                            .filter(|_| !*global && !v.set_error_exempt.contains(&self.state.user));
                        let no_default = v.default_error.as_ref().filter(|_| value.is_none());
                        let only_session = v.global_error.as_ref().filter(|_| *global);
                        let judged = match (&v.check, value.as_deref()) {
                            (Some(check), Some(written)) => {
                                let text = quoted.contains(&name.to_ascii_lowercase());
                                Some(self.judged(v, check, written, text))
                            }
                            _ => None,
                        };
                        // A value of the wrong type is refused before the server looks at
                        // whether the session may set the variable.
                        if only_session.is_none()
                            && refused.is_some_and(|k| k == "session_read_only")
                            && let Some(Judged::Refused(error)) = &judged
                        {
                            return Some(error.clone());
                        }
                        if let Some(key) = only_session.or(refused).or(no_default) {
                            return Some(ErrorOut::Persona {
                                key: key.clone(),
                                vars: vec![("name".into(), v.name.clone())],
                            });
                        }
                        match judged {
                            Some(Judged::Refused(error)) => return Some(error),
                            Some(Judged::Store(kept, warnings)) => {
                                if !lenient
                                    || names
                                        && matches!(
                                            name.as_str(),
                                            "character_set_client" | "collation_connection"
                                        )
                                {
                                    notes.extend(warnings);
                                }
                                if lenient && name == "character_set_client" {
                                    charset = Some(kept.clone());
                                }
                                if lenient && name == "collation_connection" {
                                    if let Some(error) = self.collation_mismatch(&kept, &charset) {
                                        return Some(error);
                                    }
                                    results = Some(kept.clone());
                                }
                                *value = Some(kept);
                            }
                            Some(Judged::AsWritten) | None => {}
                        }
                        if let Some(value) = value.as_deref()
                            && let Some(error) = self.value_refusal(v, value)
                        {
                            return Some(error);
                        }
                    }
                },
                _ => {}
            }
        }
        if !notes.is_empty() {
            r.warnings = r
                .warnings
                .saturating_add(u16::try_from(notes.len()).unwrap_or(u16::MAX));
            r.effects.push(Effect::Notes(notes));
        }
        r.effects.extend(results.map(Effect::ResultsCollation));
        None
    }

    /// What `check` makes of the value written (`quoted`: as a string).
    fn judged(&self, v: &Variable, check: &ValueCheck, value: &str, quoted: bool) -> Judged {
        let text = value.trim();
        let lower = text.to_ascii_lowercase();
        let null = !quoted && lower == "null";
        let refuse = |key: &str, shown: &str| {
            Judged::Refused(ErrorOut::Persona {
                key: key.to_owned(),
                vars: vec![
                    ("name".into(), v.name.clone()),
                    ("value".into(), self.truncate_text(shown)),
                ],
            })
        };
        let number = match lower.as_str() {
            "true" => "1",
            "false" => "0",
            _ => text,
        };
        let unsigned = number.trim_start_matches(['-', '+']);
        let digits = !unsigned.is_empty() && unsigned.bytes().all(|b| b.is_ascii_digit());
        match check {
            ValueCheck::Integer {
                min,
                max,
                block,
                outside,
            } => {
                let (low, high) = (i128::from(*min), i128::from(*max));
                let Some(n) = number.parse::<i128>().ok().filter(|n| {
                    !quoted && *n >= i128::from(i64::MIN) && *n <= i128::from(u64::MAX)
                }) else {
                    return refuse("wrong_type", text);
                };
                if let Some(key) = outside
                    && (n < low || n > high)
                {
                    return refuse(key, number);
                }
                let mut kept = n.clamp(low, high.max(low));
                let unit = i128::from(*block);
                if unit > 1 && kept > 0 {
                    kept = kept
                        .saturating_sub(kept.checked_rem(unit).unwrap_or(0))
                        .max(low);
                }
                let warnings = (kept != n)
                    .then(|| self.truncated_note(&v.name, number))
                    .flatten();
                Judged::Store(kept.to_string(), warnings.into_iter().collect())
            }
            ValueCheck::Number {
                min,
                max,
                places,
                above,
            } => {
                let plain = digits
                    || unsigned.split_once('.').is_some_and(|(i, f)| {
                        i.bytes().chain(f.bytes()).all(|b| b.is_ascii_digit())
                            && !(i.is_empty() && f.is_empty())
                    })
                    || (unsigned.starts_with(|c: char| c.is_ascii_digit())
                        && unsigned.contains(['e', 'E']));
                let parsed = number.parse::<f64>().ok().filter(|n| n.is_finite());
                let (Some(n), false, true) = (parsed, quoted, plain) else {
                    return refuse("wrong_type", text);
                };
                let low = min.parse::<f64>().unwrap_or(f64::MIN);
                let high = max.parse::<f64>().unwrap_or(f64::MAX);
                if n > high
                    && let Some(key) = above
                {
                    return refuse(key, text);
                }
                let kept = if n < low {
                    low
                } else if n > high {
                    high
                } else {
                    n
                };
                let shown = if n.abs() >= 1e15 {
                    format!("{n:e}")
                } else {
                    number.to_owned()
                };
                let warnings = (kept != n)
                    .then(|| self.truncated_note(&v.name, &shown))
                    .flatten();
                let places = usize::from((*places).min(30));
                Judged::Store(format!("{kept:.places$}"), warnings.into_iter().collect())
            }
            ValueCheck::Enumeration { values } => {
                let named = values.iter().find(|x| x.eq_ignore_ascii_case(text));
                let indexed = (digits && !quoted)
                    .then(|| number.parse::<usize>().ok().and_then(|i| values.get(i)))
                    .flatten();
                match named.or(indexed) {
                    Some(x) if !null => Judged::Store(x.clone(), Vec::new()),
                    _ => refuse("wrong_value", if null { "NULL" } else { text }),
                }
            }
            ValueCheck::Engine { names } => {
                if null {
                    refuse("wrong_value", "NULL")
                } else if digits && !quoted {
                    refuse("wrong_type", text)
                } else if let Some(x) = names.get(&lower) {
                    Judged::Store(x.clone(), Vec::new())
                } else {
                    refuse("unknown_engine", text)
                }
            }
            ValueCheck::TimeZone { zones } => {
                if null {
                    refuse("wrong_value", "NULL")
                } else if digits && !quoted {
                    refuse("wrong_type", text)
                } else if lower == "system" {
                    Judged::Store("SYSTEM".into(), Vec::new())
                } else if text.starts_with(['+', '-']) {
                    match zone_offset(text) {
                        Some(x) => Judged::Store(x, Vec::new()),
                        None => refuse("unknown_time_zone", text),
                    }
                } else if zones.iter().any(|z| z.eq_ignore_ascii_case(text)) {
                    // The server keeps the name as it was written.
                    Judged::AsWritten
                } else {
                    refuse("unknown_time_zone", text)
                }
            }
            ValueCheck::Set {
                members,
                expands,
                empty,
                unsupported,
            } => {
                if null {
                    return refuse("wrong_value", "NULL");
                }
                let bit = |name: &str| {
                    members
                        .iter()
                        .take(64)
                        .position(|m| !m.is_empty() && m.eq_ignore_ascii_case(name))
                        .map_or(0, |i| 1u64 << i)
                };
                let numeric = !quoted
                    && number.starts_with(|c: char| c.is_ascii_digit() || "+-.".contains(c))
                    && number.parse::<f64>().is_ok();
                let mut bits = 0u64;
                if numeric {
                    let Ok(n) = number.parse::<u64>() else {
                        return match number.parse::<i64>() {
                            Ok(_) => refuse("wrong_value", text),
                            Err(_) => refuse("wrong_type", text),
                        };
                    };
                    let known = u32::try_from(members.len()).unwrap_or(u32::MAX);
                    if n.checked_shr(known).unwrap_or(0) != 0 {
                        return refuse("wrong_value", text);
                    }
                    let missing = members
                        .iter()
                        .take(64)
                        .enumerate()
                        .filter(|(_, m)| m.is_empty())
                        .fold(0u64, |all, (i, _)| all | (n & (1u64 << i)));
                    if missing != 0
                        && let Some(key) = unsupported
                    {
                        return refuse(key, &format!("0x{missing:08x}"));
                    }
                    bits = n;
                } else {
                    // The server drops trailing spaces of the list and no others.
                    let written = if quoted { value.trim_end() } else { text };
                    for item in written.split(',').filter(|i| !i.is_empty()) {
                        let found = bit(item);
                        if found == 0 {
                            let shown = if !quoted && lower == "on" { "ON" } else { item };
                            return refuse("wrong_value", shown);
                        }
                        bits |= found;
                    }
                }
                for (name, others) in expands {
                    if bits & bit(name) != 0 {
                        bits |= others.iter().fold(0, |all, o| all | bit(o));
                    }
                }
                if bits == 0 && !empty {
                    return refuse("wrong_value", value);
                }
                let kept: Vec<&str> = members
                    .iter()
                    .take(64)
                    .enumerate()
                    .filter(|(i, _)| bits & (1u64 << i) != 0)
                    .map(|(_, m)| m.as_str())
                    .collect();
                Judged::Store(kept.join(","), Vec::new())
            }
            ValueCheck::CharacterSet { null: allowed } => {
                let sets = &self.persona.charsets.sets;
                if sets.is_empty() {
                    return Judged::AsWritten;
                }
                if null {
                    return if *allowed {
                        // The server keeps it as empty, which reads back as NULL.
                        Judged::Store(String::new(), Vec::new())
                    } else {
                        refuse("wrong_value", "NULL")
                    };
                }
                let found = if digits && !quoted {
                    number
                        .parse::<u16>()
                        .ok()
                        .and_then(|id| self.persona.charsets.collation(id))
                        .map(|c| c.charset.clone())
                } else {
                    let wanted = if lower == "utf8" { "utf8mb3" } else { &lower };
                    sets.keys()
                        .find(|n| n.eq_ignore_ascii_case(wanted))
                        .cloned()
                };
                match found {
                    // A client cannot speak the character sets the greeting refuses.
                    Some(x)
                        if v.name.eq_ignore_ascii_case("character_set_client")
                            && self.persona.charsets.refused_client.contains_key(&x) =>
                    {
                        refuse("wrong_value", &x)
                    }
                    Some(x) => {
                        // `utf8` is warned of as a name, `utf8mb3` however it is written.
                        let key = if lower == "utf8" {
                            Some("utf8_alias")
                        } else {
                            (x == "utf8mb3").then_some("utf8mb3_deprecated")
                        };
                        let notes = key.and_then(|k| self.note(k, &[])).into_iter().collect();
                        Judged::Store(x, notes)
                    }
                    None => refuse("unknown_charset", text),
                }
            }
            ValueCheck::Collation => {
                let all = &self.persona.charsets.collations;
                if all.is_empty() {
                    return Judged::AsWritten;
                }
                if null {
                    return refuse("wrong_value", "NULL");
                }
                let found = if digits && !quoted {
                    number
                        .parse::<u16>()
                        .ok()
                        .and_then(|id| self.persona.charsets.collation(id))
                } else {
                    let wanted = match lower.strip_prefix("utf8_") {
                        Some(rest) => format!("utf8mb3_{rest}"),
                        None => lower.clone(),
                    };
                    all.iter().find(|c| c.name.eq_ignore_ascii_case(&wanted))
                };
                match found {
                    Some(c) => {
                        let notes = c
                            .name
                            .starts_with("utf8mb3_")
                            .then(|| {
                                self.note("utf8mb3_collation", &[("collation", c.name.clone())])
                            })
                            .flatten()
                            .into_iter()
                            .collect();
                        Judged::Store(c.name.clone(), notes)
                    }
                    None => refuse("unknown_collation", text),
                }
            }
        }
    }

    /// `SET NAMES x COLLATE y` with a collation of another character set.
    fn collation_mismatch(&self, collation: &str, charset: &Option<String>) -> Option<ErrorOut> {
        let charset = charset.as_ref()?;
        let of = &self
            .persona
            .charsets
            .collations
            .iter()
            .find(|c| c.name == collation)?
            .charset;
        (of != charset).then(|| ErrorOut::Persona {
            key: "collation_mismatch".into(),
            vars: vec![
                ("collation".into(), collation.to_owned()),
                ("charset".into(), charset.clone()),
            ],
        })
    }

    /// The warning of a value the server cut.
    fn truncated_note(&self, name: &str, value: &str) -> Option<Note> {
        let vars = [
            ("name", name.to_owned()),
            ("value", self.truncate_text(value)),
        ];
        self.note("truncated_value", &vars)
    }

    /// The warning of the persona's error `key`, if it has one.
    fn note(&self, key: &str, vars: &[(&str, String)]) -> Option<Note> {
        let spec = self.persona.errors.get(key)?;
        Some(Note {
            level: NoteLevel::Warning,
            code: spec.code,
            message: spec.message.render(&|n, a| self.var(n, a, vars)),
        })
    }

    /// Why `SET` may not give `v` the value written as `value`: not a value of the
    /// variable, or one the client did not announce it can receive.
    fn value_refusal(&self, v: &Variable, value: &str) -> Option<ErrorOut> {
        let written = value.trim().to_ascii_lowercase();
        let stored = v.values.get(&written);
        let refuse = |key: &str| ErrorOut::Persona {
            key: key.to_owned(),
            vars: vec![
                ("name".into(), v.name.clone()),
                ("value".into(), self.truncate_text(value.trim())),
            ],
        };
        // A file variable has no list of values: its type and its place are judged.
        if v.directories.is_empty()
            && v.check.is_none()
            && let (Some(key), None) = (&v.invalid_error, stored)
        {
            return Some(refuse(key));
        }
        if !v.directories.is_empty() {
            let text = value.trim();
            if let Some(key) = &v.type_error
                && !text.is_empty()
                && text.bytes().all(|b| b.is_ascii_digit())
            {
                return Some(refuse(key));
            }
            if let Some(key) = &v.invalid_error
                && !self.in_directories(&v.directories, text)
            {
                return Some(refuse(key));
            }
        }
        let spec = self.persona.session.optional_metadata.as_ref()?;
        let key = spec.unsupported_error.as_ref()?;
        if self.caps & caps::OPTIONAL_RESULTSET_METADATA != 0
            || !spec.variable.eq_ignore_ascii_case(&v.name)
        {
            return None;
        }
        let new = stored.map_or(value.trim(), String::as_str);
        spec.none
            .iter()
            .any(|n| n.eq_ignore_ascii_case(new))
            .then(|| refuse(key))
    }

    /// Whether the file `path` names would be in one of the directories.
    fn in_directories(&self, directories: &[String], path: &str) -> bool {
        let base = self.state.variable("datadir").unwrap_or("/");
        let mut parts: Vec<&str> = Vec::new();
        let full = [(!path.starts_with('/')).then_some(base), Some(path)];
        for part in full.into_iter().flatten().flat_map(|p| p.split('/')) {
            match part {
                "" | "." => {}
                ".." => {
                    parts.pop();
                }
                p => parts.push(p),
            }
        }
        // The file itself.
        if parts.pop().is_none() || path.ends_with('/') {
            return false;
        }
        let parent = parts.join("/");
        directories.iter().any(|d| d.trim_matches('/') == parent)
    }

    /// The open transaction is over; what it wrote stays.
    fn end_transaction(&mut self) {
        self.tables_before = None;
        self.state.catalog.savepoints.clear();
        self.state.in_transaction = false;
        self.state.transaction_read_only = None;
        if std::mem::take(&mut self.begun) {
            self.track.transaction = Some(Some(NO_TRANSACTION));
        }
    }

    /// What the server keeps of a statement that failed: a change of the session's tables and
    /// the conditions met before the error.
    fn apply_kept(&mut self, effects: &[Effect]) {
        for effect in effects {
            if matches!(effect, Effect::Catalog(_) | Effect::Notes(_)) {
                self.apply_effects(std::slice::from_ref(effect));
            }
        }
    }

    /// The session's own access mode, as its variable says.
    fn session_read_only(&self) -> bool {
        self.persona.session.read_only.as_ref().is_some_and(|r| {
            self.state
                .variables
                .get(&r.variable.to_ascii_lowercase())
                .and_then(|(_, v)| parse_bool(v))
                == Some(true)
        })
    }

    /// A transaction opens: its access mode is the one given to it alone, else the session's.
    fn open_transaction(&mut self) {
        let read_only = self
            .state
            .next_read_only
            .take()
            .unwrap_or_else(|| self.session_read_only());
        self.state.transaction_read_only = read_only.then_some(true);
        self.state.in_transaction = true;
    }

    /// Whether the statement is refused for the access mode it would run in.
    fn read_only_refusal(&self, st: &Statement, error: Option<&ErrorOut>) -> Option<ErrorOut> {
        let spec = self.persona.session.read_only.as_ref()?;
        let code = error.and_then(|e| self.error_code(e));
        let rule = spec.refuses.iter().find(|rule| {
            leading(st, &rule.statements)
                && (rule.containing.is_empty() || holds(st, &rule.containing))
        })?;
        if code.is_some_and(|c| rule.earlier_errors.contains(&c)) {
            return None;
        }
        let read_only = if self.commits(st) {
            // The statement ends the transaction and runs under the session's mode.
            self.session_read_only()
        } else if self.state.in_transaction {
            self.state.transaction_read_only == Some(true)
        } else {
            self.state
                .next_read_only
                .unwrap_or_else(|| self.session_read_only())
        };
        read_only.then(|| ErrorOut::Persona {
            key: spec.error.clone(),
            vars: Vec::new(),
        })
    }

    fn error_code(&self, e: &ErrorOut) -> Option<u16> {
        match e {
            ErrorOut::Fields { code, .. } => Some(*code),
            ErrorOut::Persona { key, .. } => self.persona.errors.get(key).map(|e| e.code),
        }
    }

    /// Whether the statement is one that commits implicitly.
    fn commits(&self, st: &Statement) -> bool {
        self.persona
            .session
            .implicit_commit
            .as_ref()
            .is_some_and(|c| leading(st, &c.statements) && !leading(st, &c.except))
    }

    /// After an answered statement that named tables, ended a transaction or is listed: the
    /// access mode given to one transaction alone is used up.
    fn use_next_transaction(&mut self, used: bool, verb_ended: bool) {
        if (used || verb_ended) && !self.state.in_transaction {
            self.state.next_read_only = None;
        }
    }

    /// Ends the transaction an answered statement commits; a refusal made while the statement
    /// was read ends none.
    fn implicit_commit(&mut self, error: Option<&ErrorOut>) {
        if !self.commits_now {
            return;
        }
        let code = error.and_then(|e| self.error_code(e));
        let read = self
            .persona
            .session
            .implicit_commit
            .as_ref()
            .is_some_and(|c| code.is_some_and(|x| c.unless_errors.contains(&x)));
        if !read {
            self.end_transaction();
            self.state.next_read_only = None;
        }
    }

    fn apply_effects(&mut self, effects: &[Effect]) {
        let persona = self.persona.clone();
        let track = persona.session.track;
        let mut changed = false;
        // Data definition commits what was open and is not undone by a later rollback.
        let definition = effects.contains(&Effect::Commit);
        // Variables whose next value holds for the next transaction only.
        let mut next: Vec<&str> = Vec::new();
        for e in effects {
            match e {
                Effect::Use(db) => {
                    let db = &self.canonical_database(db);
                    self.state.database = Some(db.clone());
                    self.emit(MyEventKind::DatabaseChanged {
                        database: db.clone(),
                    });
                    if track.schema {
                        self.track.schema = Some(db.clone());
                    }
                    changed = true;
                }
                Effect::SetVariable {
                    name,
                    value,
                    global,
                } => {
                    let Some(v) = persona.variable(name) else {
                        continue;
                    };
                    let key = v.name.to_ascii_lowercase();
                    // `DEFAULT` is the global value for the session, the start value for
                    // the global one.
                    let val = match value {
                        Some(x) => x.clone(),
                        None => (!*global)
                            .then(|| self.state.global_variables.get(&key))
                            .flatten()
                            .or_else(|| self.initial_vars.get(&key))
                            .map(|(_, x)| x.clone())
                            .unwrap_or_default(),
                    };
                    let val = v
                        .values
                        .get(&val.trim().to_ascii_lowercase())
                        .cloned()
                        .unwrap_or(val);
                    let val = self.truncate_text(&val);
                    if next.iter().any(|n| n.eq_ignore_ascii_case(&key)) {
                        let read_only = persona.session.read_only.as_ref();
                        if read_only.is_some_and(|r| r.variable.eq_ignore_ascii_case(&key)) {
                            self.state.next_read_only = parse_bool(&val);
                        }
                        continue;
                    }
                    // A `GLOBAL` value of a variable that also has a session value leaves
                    // this session as it is.
                    if *global && v.global_error.is_none() {
                        self.state
                            .global_variables
                            .insert(key.clone(), (v.name.clone(), val.clone()));
                        if !v.global_only {
                            self.emit(MyEventKind::VariableChanged {
                                name: v.name.clone(),
                                value: val,
                            });
                            continue;
                        }
                    } else {
                        self.keep_global(&key);
                    }
                    if key == "autocommit"
                        && let Some(on) = parse_bool(&val)
                    {
                        // Turning it on commits; setting it again does not.
                        if on && !self.state.autocommit {
                            self.end_transaction();
                        }
                        self.state.autocommit = on;
                    }
                    let cs = &persona.charsets;
                    if cs
                        .results_variable
                        .as_deref()
                        .is_some_and(|r| r.eq_ignore_ascii_case(&key))
                    {
                        // NULL or an unknown name: metadata as written (no conversion).
                        self.results = cs.default_of(&val);
                    }
                    for l in &cs.linked {
                        if l.charset.eq_ignore_ascii_case(&key)
                            && let Some((id, _)) = cs.default_of(&val)
                            && let Some(c) = cs.collation(id)
                        {
                            self.set_variable_quietly(&l.collation, &c.name);
                        }
                    }
                    self.state
                        .variables
                        .insert(key, (v.name.clone(), val.clone()));
                    if track.system_variables && v.track {
                        self.track.variables.push((v.name.clone(), val.clone()));
                    }
                    self.emit(MyEventKind::VariableChanged {
                        name: v.name.clone(),
                        value: val,
                    });
                    changed = true;
                }
                Effect::SetUserVariable { name, value } => {
                    let key = name.to_ascii_lowercase();
                    let full = self.state.user_variables.len() >= persona.limits.max_params;
                    // The kind, if the responder knows it, follows as its own effect.
                    self.state.user_variable_kinds.remove(&key);
                    if !full || self.state.user_variables.contains_key(&key) {
                        let held: usize = self
                            .state
                            .user_variables
                            .iter()
                            .filter(|(k, _)| **k != key)
                            .map(|(_, v)| v.len())
                            .sum();
                        // A hexadecimal literal is kept as written: two digits a byte.
                        let fits = value.len() <= MAX_VALUE.saturating_mul(2).saturating_add(2)
                            && held.saturating_add(value.len()) <= MAX_BYTES.saturating_mul(2);
                        let v = if fits {
                            value.clone()
                        } else {
                            self.truncate_text(value)
                        };
                        self.state.user_variables.insert(key, v);
                    }
                    changed = true;
                }
                Effect::UserVariableKind { name, kind } => {
                    let key = name.to_ascii_lowercase();
                    if self.state.user_variables.contains_key(&key) {
                        self.state.user_variable_kinds.insert(key, *kind);
                    }
                }
                Effect::Begin => {
                    // Starting a transaction commits the one that was open.
                    self.tables_before = None;
                    self.state.catalog.savepoints.clear();
                    self.open_transaction();
                    if track.transaction {
                        let told = match self.track.transaction {
                            // The end of the last one was never sent (the statement that
                            // committed it failed): the state is what the client has.
                            Some(Some(NO_TRANSACTION)) => None,
                            _ => (!self.begun).then_some(IN_TRANSACTION),
                        };
                        self.track.transaction = Some(told);
                        self.begun = true;
                    }
                }
                Effect::NextTransaction(name) => next.push(name),
                Effect::TransactionReadOnly(x) => {
                    self.state.transaction_read_only = x.then_some(true);
                }
                Effect::Commit => self.end_transaction(),
                Effect::Rollback => {
                    if let Some(tables) = self.tables_before.take() {
                        self.state.catalog.restore(tables);
                    }
                    self.end_transaction();
                }
                Effect::Catalog(catalog) => {
                    if !definition
                        && (self.state.in_transaction || !self.state.autocommit)
                        && self.tables_before.is_none()
                    {
                        self.tables_before = Some(self.state.catalog.tables.clone());
                    }
                    self.state.catalog = (**catalog).clone();
                }
                Effect::Notes(notes) => {
                    self.state.notes = notes.iter().take(MAX_NOTES).cloned().collect();
                }
                Effect::LastInsertId(id) => self.state.last_insert_id = *id,
                Effect::FoundRows(n) => self.state.found_rows = *n,
                Effect::FlushAuthCache => self.handler.auth_cache_flush(),
                Effect::CreateDatabase(db) => {
                    self.state.dropped_databases.retain(|d| d != db);
                    if self.state.created_databases.len() < MAX_SESSION_DATABASES
                        && !self.state.created_databases.contains(db)
                    {
                        self.state.created_databases.push(db.clone());
                    }
                }
                Effect::DropDatabase(db) => {
                    self.state.created_databases.retain(|d| d != db);
                    if self.state.dropped_databases.len() < MAX_SESSION_DATABASES
                        && !self.state.dropped_databases.contains(db)
                    {
                        self.state.dropped_databases.push(db.clone());
                    }
                    if self.state.database.as_deref() == Some(db.as_str()) {
                        self.state.database = None;
                        // The reference reports the empty schema through session tracking.
                        if track.schema {
                            self.track.schema = Some(String::new());
                        }
                        changed = true;
                    }
                }
                Effect::CreateTable(t) => {
                    if self.state.created_tables.len() < MAX_SESSION_TABLES
                        && !self.state.created_tables.contains(t)
                    {
                        self.state.created_tables.push(t.clone());
                    }
                }
                Effect::DropTable(t) => self.state.created_tables.retain(|c| c != t),
                // Applied before the result is sent (`delay_for`).
                Effect::Delay(_) => {}
                // Read by the value checks.
                Effect::Quoted(_) => {}
                Effect::ResultsCollation(name) => {
                    let cs = &persona.charsets;
                    if let Some(c) = cs.collations.iter().find(|c| &c.name == name)
                        && let Some(m) = cs.maxlen_of(c.id)
                        && cs.results_variable.is_some()
                    {
                        self.results = Some((c.id, m));
                    }
                }
            }
        }
        if changed && track.state_change {
            self.track.state = true;
        }
        // What a definition stores was taken before its commit: the savepoints end with it.
        if definition {
            self.state.catalog.savepoints.clear();
        }
    }

    // -----------------------------------------------------------------------------------------
    // Field list
    // -----------------------------------------------------------------------------------------

    async fn field_list(&mut self, table: &[u8], wildcard: &[u8]) -> Flow {
        let mut text = format!("field_list {}", cut(table, MAX_IDENTIFIER));
        if !wildcard.is_empty() {
            text.push(' ');
            text.push_str(&cut(wildcard, MAX_IDENTIFIER));
        }
        let (st, _) = self.statement(text.as_bytes());
        let c = self.classify(&st);
        let path = QueryPath::FieldList;
        if self.gone.is_some() {
            self.record_statement(path, &st, c, &[], StatementOutcome::NotRun);
            return Ok(());
        }
        match self.ask(path, &st, false, None).await {
            Answer::Miss => {
                self.record_miss(path, &st, &[]);
                self.record_statement(path, &st, c, &[], StatementOutcome::Miss);
                self.miss_error(&st);
            }
            Answer::Results(rs) => {
                let Some(r) = rs.into_iter().next() else {
                    self.put_end(0, 0, None);
                    return Ok(());
                };
                let source = r.source.clone();
                let mut error = false;
                if let Some(e) = &r.error {
                    self.put_error_out(e);
                    self.diag = self.diag.saturating_add(r.warnings.saturating_sub(1));
                    error = true;
                } else {
                    let defaults = r.rows.first();
                    for (i, col) in r.columns.iter().flatten().enumerate() {
                        let mut p = self.column_bytes(col);
                        match defaults.and_then(|row| row.get(i)) {
                            Some(Cell::Value(v)) => put_lenenc_bytes(&mut p, v),
                            _ => p.push(0xfb),
                        }
                        self.put(&p);
                    }
                    self.put_end(r.warnings, 0, None);
                }
                self.record_statement(
                    path,
                    &st,
                    c,
                    &[],
                    StatementOutcome::Answered { source, error },
                );
            }
        }
        Ok(())
    }

    // -----------------------------------------------------------------------------------------
    // Prepared statements
    // -----------------------------------------------------------------------------------------

    async fn prepare(&mut self, text: &[u8]) -> Flow {
        // Before anything may refuse it.
        self.report_secrets(text);
        let persona = self.persona.clone();
        let path = QueryPath::Prepare;
        // Any outcome but success leaves statement id -1 unknown (MariaDB pipelining).
        self.last_prepared = None;
        // A server-wide number is taken whether or not the prepare succeeds.
        let shared = if persona.mariadb.server_statement_ids {
            self.handler.statement_id(&self.conn)
        } else {
            None
        };
        if self.prepared.len() >= persona.limits.max_prepared {
            self.anomaly(AnomalyKind::TooManyPrepared);
            self.put_error(
                "too_many_prepared",
                &[("max", persona.limits.max_prepared.to_string())],
            );
            return Ok(());
        }
        let toks = self.read(text);
        let spans = split_statements(text, &toks, &D);
        let body = match spans.as_slice() {
            [one] => text.get(one.text.clone()).unwrap_or_default(),
            [] => {
                let commented =
                    self.persona.session.comment_only_ok && !is_blank(text) && !toks.unterminated;
                let key = if commented {
                    self.pick(&["unsupported_prepared", "empty_query"])
                } else {
                    "empty_query"
                };
                self.put_error(key, &[]);
                return Ok(());
            }
            _ => text,
        };
        let (st, partial) = self.statement(body);
        if partial {
            self.anomaly(AnomalyKind::PartialTokenisation);
        }
        let c = self.classify(&st);
        self.embedded_uploads(&st).await;
        if self.gone.is_some() {
            self.record_statement(path, &st, c, &[], StatementOutcome::NotRun);
            return Ok(());
        }
        let params = st.param_count();
        if params > persona.limits.max_params {
            self.put_error(
                "statement_param_count",
                &[
                    ("count", params.to_string()),
                    ("max", persona.limits.max_params.to_string()),
                ],
            );
            self.record_statement(
                path,
                &st,
                c,
                &[],
                StatementOutcome::Answered {
                    source: "engine:limit".into(),
                    error: true,
                },
            );
            return Ok(());
        }
        self.pace().await;
        let (columns, source) = match self.ask(path, &st, false, None).await {
            Answer::Miss => match persona.session.prepare_miss {
                PrepareMiss::Error => {
                    self.record_miss(path, &st, &[]);
                    self.record_statement(path, &st, c, &[], StatementOutcome::Miss);
                    self.miss_error(&st);
                    return Ok(());
                }
                PrepareMiss::Accept => (None, "engine:prepare_miss".to_owned()),
            },
            Answer::Results(rs) => {
                let Some(first) = rs.into_iter().next() else {
                    self.miss_error(&st);
                    return Ok(());
                };
                if let Some(e) = &first.error {
                    self.put_error_out(e);
                    self.record_statement(
                        path,
                        &st,
                        c,
                        &[],
                        StatementOutcome::Answered {
                            source: first.source.clone(),
                            error: true,
                        },
                    );
                    return Ok(());
                }
                (first.columns.clone(), first.source.clone())
            }
        };
        // 0 and 0xFFFFFFFF are never ids: the latter names the last one prepared.
        let id = match shared {
            Some(n) if n != 0 && n != u32::MAX && !self.prepared.contains_key(&n) => n,
            _ => {
                let n = self.next_stmt;
                self.next_stmt = self.next_stmt.wrapping_add(1).max(1);
                n
            }
        };
        let ncols = columns.as_ref().map_or(0, Vec::len);
        let (nc, np) = (
            u16::try_from(ncols).unwrap_or(u16::MAX),
            u16::try_from(params).unwrap_or(u16::MAX),
        );
        let meta = self.metadata_follows();
        let p = match meta {
            Some(m) => enc::prepare_ok_metadata(id, nc, np, 0, m),
            None => enc::prepare_ok(id, nc, np, 0),
        };
        self.put(&p);
        let defs = meta != Some(0);
        let ends = defs || self.eof_without_metadata();
        if params > 0 {
            if defs {
                let def = persona.session.param_column.to_def();
                let col = self.column_bytes(&def);
                for _ in 0..params {
                    self.put(&col);
                }
            }
            if ends {
                self.put_meta_end(0);
            }
        }
        if let Some(cols) = &columns
            && !cols.is_empty()
        {
            if defs {
                for col in cols {
                    let p = self.column_bytes(col);
                    self.put(&p);
                }
            }
            if ends {
                self.put_meta_end(0);
            }
        }
        self.state.prepared.insert(
            id,
            PreparedInfo {
                query: self.truncate_text(&self.hidden(&st.raw)),
                params,
                columns: ncols,
            },
        );
        self.emit(MyEventKind::Prepared {
            statement_id: id,
            params,
            columns: ncols,
        });
        self.record_statement(
            path,
            &st,
            c,
            &[],
            StatementOutcome::Answered {
                source,
                error: false,
            },
        );
        let meta_sent = columns.filter(|c| !c.is_empty() && defs);
        self.prepared.insert(
            id,
            Prepared {
                stmt: Arc::new(st),
                params,
                types: None,
                long_data: BTreeMap::new(),
                cursor: None,
                meta_sent,
            },
        );
        self.last_prepared = Some(id);
        Ok(())
    }

    async fn long_data(&mut self, stmt: u32, param: u16, data: &[u8]) {
        let Some(pre) = self.prepared.get_mut(&stmt) else {
            return;
        };
        if usize::from(param) >= pre.params {
            return;
        }
        let existing = pre.long_data.remove(&param);
        let statement = pre.stmt.raw.clone();
        let mut ld = match existing {
            Some(ld) => ld,
            None => {
                let meta = self.upload_meta(
                    UploadOrigin::LongData,
                    Some(format!("statement {stmt} parameter {param}")),
                    Some(&statement),
                );
                self.emit(MyEventKind::UploadStart { meta: meta.clone() });
                let h = self.handler.clone();
                let cap = self.persona.limits.max_upload_bytes;
                let stream = UploadStream::open(h.upload_sink(), &self.conn, &meta, cap).await;
                LongData {
                    stream,
                    meta,
                    preview: Vec::new(),
                }
            }
        };
        ld.stream.write(data).await;
        let room = self
            .persona
            .limits
            .max_event_bytes
            .saturating_sub(ld.preview.len());
        ld.preview
            .extend_from_slice(data.get(..room.min(data.len())).unwrap_or_default());
        if let Some(pre) = self.prepared.get_mut(&stmt) {
            pre.long_data.insert(param, ld);
        }
    }

    /// Ends the long-data uploads of a statement; returns the first bytes of each parameter.
    async fn finish_long_data(&mut self, stmt: u32, complete: bool) -> BTreeMap<u16, Vec<u8>> {
        let mut out = BTreeMap::new();
        let Some(pre) = self.prepared.get_mut(&stmt) else {
            return out;
        };
        let lds = std::mem::take(&mut pre.long_data);
        for (param, ld) in lds {
            let mut stream = ld.stream;
            let sink_error = stream.sink_error.take();
            let outcome = stream.finish(complete).await;
            out.insert(param, ld.preview);
            self.emit(MyEventKind::Upload {
                meta: ld.meta,
                outcome,
                sink_error,
            });
        }
        out
    }

    async fn finish_all_long_data(&mut self) {
        let ids: Vec<u32> = self.prepared.keys().copied().collect();
        for id in ids {
            self.finish_long_data(id, false).await;
        }
    }

    /// The column definitions of a cursor's result, as the persona says a server changes
    /// them when it materialises the rows.
    fn materialised(&self, cols: &[ColumnDef]) -> Vec<ColumnDef> {
        let spec = self.persona.session.cursors.as_ref();
        let clear = spec.map_or(0, |c| c.clear_column_flags);
        let from_alias = spec.is_some_and(|c| c.original_name_from_alias);
        cols.iter()
            .map(|c| {
                let mut c = c.clone();
                c.flags &= !clear;
                if from_alias && !c.org_name.is_empty() {
                    c.org_name.clone_from(&c.name);
                }
                c
            })
            .collect()
    }

    /// `COM_STMT_FETCH` on an open cursor: up to `n` rows, then the end packet. Reading past
    /// the last row closes the cursor and says so (`LAST_ROW_SENT`); a fetch that ends
    /// exactly on the last row does not yet.
    fn fetch(&mut self, stmt: u32, n: u32) {
        let want = usize::try_from(n).unwrap_or(usize::MAX);
        let Some(p) = self.prepared.get_mut(&stmt) else {
            return;
        };
        let Some(c) = p.cursor.as_mut() else {
            return;
        };
        let take = want.min(c.rows.len());
        let rows: Vec<Vec<u8>> = c.rows.drain(..take).collect();
        let sent = rows
            .iter()
            .map(Vec::len)
            .fold(0usize, usize::saturating_add);
        c.bytes = c.bytes.saturating_sub(sent);
        let last = take < want;
        if last {
            p.cursor = None;
        }
        for row in rows {
            self.put(&row);
        }
        // `LAST_ROW_SENT` replaces `CURSOR_EXISTS`: the cursor is closed (captured-mysql-8.4.13,
        // cursor-fetch).
        let extra = if last {
            status::LAST_ROW_SENT
        } else {
            status::CURSOR_EXISTS
        };
        self.put_end(0, extra, None);
    }

    /// A statement id as the client gave it: `0xFFFFFFFF` names the last statement prepared
    /// when the persona enables MariaDB pipelining.
    fn resolve_stmt(&self, stmt: u32) -> u32 {
        if stmt == u32::MAX && self.persona.mariadb.last_statement_id {
            return self.last_prepared.unwrap_or(stmt);
        }
        stmt
    }

    async fn execute(&mut self, stmt: u32, body: &[u8]) -> Flow {
        let persona = self.persona.clone();
        let path = QueryPath::Execute;
        let stmt = self.resolve_stmt(stmt);
        // A new execution closes the statement's cursor.
        if let Some(p) = self.prepared.get_mut(&stmt) {
            p.cursor = None;
        }
        let Some(pre) = self.prepared.get(&stmt) else {
            self.unknown_statement(stmt, "mysql_stmt_execute");
            return Ok(());
        };
        let long: Vec<usize> = pre.long_data.keys().map(|k| usize::from(*k)).collect();
        let parsed = parse_execute(
            body,
            pre.params,
            pre.types.as_deref(),
            self.caps,
            persona.limits.max_params,
            &long,
        );
        let st = pre.stmt.clone();
        let nparams = pre.params;
        let ex = match parsed {
            Ok(ex) => ex,
            Err(e) => {
                self.anomaly(AnomalyKind::Malformed {
                    phase: "execute".into(),
                    error: e,
                });
                self.finish_long_data(stmt, false).await;
                let key = match e {
                    CodecError::TooManyFields => "statement_param_count",
                    _ => self.pick(&["malformed_packet", "statement_param_count"]),
                };
                self.put_error(
                    key,
                    &[
                        ("count", nparams.to_string()),
                        ("expected", nparams.to_string()),
                        ("command", "mysql_stmt_execute".into()),
                    ],
                );
                return Ok(());
            }
        };
        let mut params = ex.params;
        if ex.new_types
            && let Some(pre) = self.prepared.get_mut(&stmt)
        {
            pre.types = Some(params.iter().map(|p| (p.type_code, p.unsigned)).collect());
        }
        for (idx, preview) in self.finish_long_data(stmt, true).await {
            if let Some(p) = params.get_mut(usize::from(idx)) {
                p.display = Some(String::from_utf8_lossy(&preview).into_owned());
                p.value = Some(preview);
            }
        }
        for p in &mut params {
            if let Some(v) = p.value.take() {
                p.value = Some(self.truncate(&v));
            }
            if let Some(d) = p.display.take() {
                p.display = Some(self.truncate_text(&d));
            }
        }
        let c = self.classify(&st);
        for p in &params {
            if let Some(v) = &p.value
                && v.len() >= self.handler.classifier().min_embedded_binary()
                && std::str::from_utf8(v).is_err()
            {
                let label = p.name.clone().or_else(|| Some("parameter".into()));
                self.upload_bytes(UploadOrigin::BoundParameter, label, Some(&st.raw), v)
                    .await;
            }
        }
        self.report_bound_secrets(&st, &params);
        let cursor = ex.flags & 0x07 != 0;
        if cursor {
            self.anomaly(AnomalyKind::CursorRequested { flags: ex.flags });
        }
        if self.gone.is_some() {
            self.record_statement(path, &st, c, &params, StatementOutcome::NotRun);
            return Ok(());
        }
        self.pace().await;
        match self.ask(path, &st, false, Some(&params)).await {
            Answer::Miss => {
                self.record_miss(path, &st, &params);
                self.record_statement(path, &st, c, &params, StatementOutcome::Miss);
                self.miss_error(&st);
            }
            Answer::Results(rs) => {
                let source = rs.first().map(|r| r.source.clone()).unwrap_or_default();
                let has_rows = rs.first().is_some_and(|r| r.columns.is_some());
                // A server that refuses a cursor on a statement without a result set does
                // so before running it: nothing takes effect.
                let refused = cursor
                    && persona.session.cursors.is_some()
                    && persona.errors.contains_key("cursor_without_result")
                    && rs
                        .first()
                        .is_some_and(|r| r.columns.is_none() && r.error.is_none());
                self.current_stmt = Some(stmt);
                let error = match &persona.session.cursors {
                    Some(_) if cursor && has_rows && rs.len() == 1 => {
                        let mut rs = rs;
                        match rs.pop() {
                            Some(r) => {
                                Self::delay_for(&r).await;
                                self.send_result_to(r, false, true, Some(stmt))
                            }
                            None => false,
                        }
                    }
                    None if cursor && has_rows => {
                        self.put_error("cursor_unsupported", &[("name", stmt.to_string())]);
                        true
                    }
                    Some(_) if refused => {
                        self.put_error("cursor_without_result", &[("name", stmt.to_string())]);
                        true
                    }
                    _ => self.send_results(rs, false, true).await?,
                };
                self.current_stmt = None;
                self.record_statement(
                    path,
                    &st,
                    c,
                    &params,
                    StatementOutcome::Answered { source, error },
                );
            }
        }
        Ok(())
    }

    /// Truncates the values and display texts of parameters for events.
    fn truncate_params(&self, params: &mut [BinParam]) {
        for p in params {
            if let Some(v) = p.value.take() {
                p.value = Some(self.truncate(&v));
            }
            if let Some(d) = p.display.take() {
                p.display = Some(self.truncate_text(&d));
            }
        }
    }

    /// MariaDB `COM_STMT_BULK_EXECUTE` (negotiated `stmt_bulk_operations`): each row is
    /// answered as one execution of the prepared statement; the answers are combined into
    /// one OK (affected rows summed, the persona's insert id), or into the per-row result
    /// set of `SEND_UNIT_RESULTS`. The first miss, error or result set ends the command.
    async fn bulk_execute(&mut self, body: &[u8]) -> Flow {
        let persona = self.persona.clone();
        let Some(cfg) = persona.mariadb.bulk.as_ref() else {
            return Ok(());
        };
        let path = QueryPath::Execute;
        let given = crate::codec::Reader::new(body).u32().unwrap_or(0);
        let stmt = self.resolve_stmt(given);
        if let Some(p) = self.prepared.get_mut(&stmt) {
            p.cursor = None;
        }
        let Some(pre) = self.prepared.get(&stmt) else {
            self.unknown_statement(stmt, "mysql_stmt_bulk_execute");
            return Ok(());
        };
        let parsed = parse_bulk_execute(body, pre.params, pre.types.as_deref(), cfg.max_rows);
        let st = pre.stmt.clone();
        let nparams = pre.params;
        // Long data is not part of a bulk row: the uploads end as received.
        self.finish_long_data(stmt, true).await;
        let bulk = match parsed {
            Ok(b) => b,
            Err(e) => {
                self.anomaly(AnomalyKind::Malformed {
                    phase: "bulk_execute".into(),
                    error: e,
                });
                self.put_error(
                    &cfg.error,
                    &[
                        ("count", nparams.to_string()),
                        ("expected", nparams.to_string()),
                        ("max", cfg.max_rows.to_string()),
                        ("command", "mysql_stmt_bulk_execute".into()),
                    ],
                );
                return Ok(());
            }
        };
        if bulk.new_types
            && let Some(pre) = self.prepared.get_mut(&stmt)
        {
            pre.types = Some(bulk.types.clone());
        }
        // The flag counts whether or not `bulk_unit_results` was negotiated
        // (captured-mariadb-11.8, maria-bulk-unit-without-extension).
        let unit = bulk.flags & bulk_flags::SEND_UNIT_RESULTS != 0;
        let row_count = bulk.rows.len();
        let c = self.classify(&st);
        let mut per_row: Vec<(u64, u64)> = Vec::with_capacity(bulk.rows.len());
        let (mut affected, mut warnings) = (0u64, 0u16);
        let mut insert_id = 0u64;
        let mut info = String::new();
        // Set once a row fails: those behind it are recorded, not run.
        let mut stopped = false;
        for mut params in bulk.rows {
            self.truncate_params(&mut params);
            self.report_bound_secrets(&st, &params);
            for p in &params {
                if let Some(v) = &p.value
                    && v.len() >= self.handler.classifier().min_embedded_binary()
                    && std::str::from_utf8(v).is_err()
                {
                    self.upload_bytes(
                        UploadOrigin::BoundParameter,
                        Some("parameter".into()),
                        Some(&st.raw),
                        v,
                    )
                    .await;
                }
            }
            if stopped || self.gone.is_some() {
                self.record_statement(path, &st, c.clone(), &params, StatementOutcome::NotRun);
                continue;
            }
            self.pace().await;
            let rs = match self.ask(path, &st, false, Some(&params)).await {
                Answer::Miss => {
                    self.record_miss(path, &st, &params);
                    self.record_statement(path, &st, c.clone(), &params, StatementOutcome::Miss);
                    self.miss_error(&st);
                    stopped = true;
                    continue;
                }
                Answer::Results(rs) => rs,
            };
            let Some(mut r) = rs.into_iter().next() else {
                self.miss_error(&st);
                stopped = true;
                continue;
            };
            let source = r.source.clone();
            let refusal = if let Some(e) = &r.error {
                Some(e.clone())
            } else if r.columns.is_some() {
                Some(ErrorOut::Persona {
                    key: cfg.result_set_error.clone(),
                    vars: vec![("command".into(), "mysql_stmt_bulk_execute".into())],
                })
            } else {
                self.check_effects(&mut r)
            };
            if let Some(e) = refusal {
                self.apply_kept(&r.effects);
                self.implicit_commit(Some(&e));
                self.put_error_out(&e);
                self.record_statement(
                    path,
                    &st,
                    c.clone(),
                    &params,
                    StatementOutcome::Answered {
                        source,
                        error: true,
                    },
                );
                stopped = true;
                continue;
            }
            self.apply_effects(&r.effects);
            self.implicit_commit(None);
            affected = affected.saturating_add(r.ok.affected_rows);
            warnings = warnings.saturating_add(r.warnings);
            if r.ok.last_insert_id != 0 && (insert_id == 0 || cfg.insert_id == BulkInsertId::Last) {
                insert_id = r.ok.last_insert_id;
            }
            info = r.ok.info.clone();
            per_row.push((r.ok.affected_rows, r.ok.last_insert_id));
            self.record_statement(
                path,
                &st,
                c.clone(),
                &params,
                StatementOutcome::Answered {
                    source,
                    error: false,
                },
            );
        }
        if stopped || self.gone.is_some() {
            return Ok(());
        }
        match cfg.unit_results.as_ref().filter(|_| unit) {
            Some(cols) => {
                let defs: Vec<ColumnDef> = cols.iter().map(|u| u.column.to_def()).collect();
                let rows = per_row
                    .iter()
                    .map(|(a, id)| {
                        cols.iter()
                            .map(|u| {
                                let v = match u.value {
                                    UnitValue::AffectedRows => *a,
                                    UnitValue::InsertId => *id,
                                };
                                Cell::Value(v.to_string().into_bytes())
                            })
                            .collect()
                    })
                    .collect();
                let mut r = StatementResult::with_rows("engine:bulk_unit_results", defs, rows);
                r.warnings = warnings;
                self.send_result_to(r, false, true, None);
            }
            None => {
                let info = self.bulk_info(cfg, &st, row_count, affected, warnings, info);
                let track = self.take_track();
                self.put_ok_full(
                    0x00,
                    (affected, insert_id, info.as_bytes()),
                    0,
                    warnings,
                    track,
                );
                self.diag = warnings;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helpers() {
        assert_eq!(trim_ascii(b"  ab \n"), b"ab");
        assert_eq!(trim_ascii(b"   "), b"");
        assert_eq!(until_nul(b"pw\0x"), b"pw");
        assert_eq!(u24(&[1, 2, 3]), 0x030201);
        assert_eq!(parse_bool("ON"), Some(true));
        assert_eq!(parse_bool("0"), Some(false));
        assert_eq!(parse_bool("maybe"), None);
    }
}
