//! The connection state machine.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use rsh_base::{
    AuthDecision, BoxedIo, CapturedCredential, CapturedSecret, ConnInfo, Env, Mechanism,
    TokenExchange, TokenStep,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::Instant;

use crate::classify::Classification;
use crate::codec::{
    CodecError, FieldDesc, Frontend, Out, StartupPacket, parse_frontend, parse_sasl_initial,
    parse_startup,
};
use crate::copycount::RowCounter;
use crate::cursor::{self, CursorStmt};
use crate::events::{
    AnomalyKind, EncryptionRequest, EndReason, ParamValue, PgEvent, PgEventKind, StartupParam,
    StatementOutcome, TlsOutcome,
};
use crate::handler::{Admission, PgHandler};
use crate::io::PrefixedIo;
use crate::persona::{
    ConnType, EarlyData, ErrorSpec, GssEncAnswer, KeywordError, KeywordValue, LimitAction, Method,
    PgPersona, ResumedPortalTag, Setting, TlsAnswer, UnverifiableBinding,
};
use crate::responder::{
    Answer, BoundParams, Cell, Completion, ConnectionKind, CopyDirective, CursorInfo, Effect,
    ErrorOut, FunctionAnswer, FunctionRequest, QueryPath, QueryRequest, SessionState, Statement,
    StatementResult, TxStatus,
};
use crate::scram::{self, Cbind, ScramError};
use crate::sqltok::{Dialect, normalize, split_statements, tokenize};
use crate::upload::{UploadMeta, UploadOrigin, UploadStream};
use crate::{PgSummary, SERVICE};

const D: Dialect = Dialect::POSTGRES;

type Flow<T = ()> = Result<T, EndReason>;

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

struct Prepared {
    stmt: Arc<Statement>,
    param_types: Vec<u32>,
    columns: Option<Vec<FieldDesc>>,
}

struct Portal {
    stmt: Arc<Statement>,
    statement_name: String,
    params: Vec<Option<Vec<u8>>>,
    param_formats: Vec<i16>,
    result_formats: Vec<i16>,
    /// Rows left after a `PortalSuspended`, with the completion to send at the end.
    pending: Option<(Rows, StatementResult)>,
}

/// An open SQL cursor.
struct Cursor {
    columns: Vec<FieldDesc>,
    rows: Vec<Vec<Cell>>,
    /// 0 before the first row, `rows.len() + 1` after the last.
    pos: usize,
    binary: bool,
    scroll: bool,
    hold: bool,
    /// Declared in the current transaction block.
    in_block: bool,
    query: String,
    /// Tag of the declared query (`SELECT 3`).
    tag: Option<String>,
}

/// Roles before a `SET LOCAL` changed them: (current user, session user, role).
type SavedRoles = (String, String, Option<String>);

/// Which deadline a wait is bounded by.
#[derive(Clone, Copy)]
enum Wait {
    Auth,
    Command,
}

pub(crate) struct Session {
    io: Option<BoxedIo>,
    rbuf: BytesMut,
    out: Out,
    conn: ConnInfo,
    persona: Arc<PgPersona>,
    handler: Arc<dyn PgHandler>,
    env: Arc<dyn Env>,
    start_mono: Duration,
    session_deadline: Instant,
    auth_deadline: Instant,
    seq: u64,
    stats: Stats,
    state: SessionState,
    initial_settings: BTreeMap<String, (String, String)>,
    startup_params: Vec<(String, String)>,
    pid: u32,
    secret: Vec<u8>,
    prepared: HashMap<Vec<u8>, Prepared>,
    portals: HashMap<Vec<u8>, Portal>,
    ignore_till_sync: bool,
    pending_status: Vec<(String, String)>,
    upload_index: u32,
    logged_in: bool,
    /// An `SSLRequest` / `GSSENCRequest` was answered already.
    ssl_done: bool,
    gss_done: bool,
    /// Negotiated protocol minor version.
    minor: u16,
    /// The startup packet asked for a physical replication connection.
    replication_physical: bool,
    /// Relation named by the COPY statement being run (error context).
    copy_table: String,
    /// The COPY statement being run uses CSV.
    copy_csv: bool,
    /// SQL cursors by name.
    cursors: HashMap<String, Cursor>,
    /// The next simple-path result is sent in binary format (a `BINARY` cursor's rows).
    binary_result: bool,
    /// A cancel request arrived while the current statement waited.
    cancel_pending: bool,
    /// Roles to restore at the end of the transaction block (`SET LOCAL ROLE`).
    local_roles: Option<SavedRoles>,
    /// Size limit of authentication messages in place of the persona's (GSSAPI tokens).
    auth_limit: Option<u32>,
}

impl Session {
    pub(crate) fn new(
        io: BoxedIo,
        conn: ConnInfo,
        persona: Arc<PgPersona>,
        handler: Arc<dyn PgHandler>,
        env: Arc<dyn Env>,
    ) -> Self {
        let now = Instant::now();
        let session_deadline = now + Duration::from_millis(persona.timeouts.session_ms);
        let auth_deadline = now + Duration::from_millis(persona.timeouts.authentication.ms);
        let start_mono = env.monotonic();
        Self {
            io: Some(io),
            rbuf: BytesMut::with_capacity(8192),
            out: Out::new(),
            conn,
            persona,
            handler,
            env,
            start_mono,
            session_deadline,
            auth_deadline,
            seq: 0,
            stats: Stats::default(),
            state: SessionState::default(),
            initial_settings: BTreeMap::new(),
            startup_params: Vec::new(),
            pid: 0,
            secret: Vec::new(),
            prepared: HashMap::new(),
            portals: HashMap::new(),
            ignore_till_sync: false,
            pending_status: Vec::new(),
            upload_index: 0,
            logged_in: false,
            ssl_done: false,
            gss_done: false,
            minor: 0,
            replication_physical: false,
            copy_table: String::new(),
            copy_csv: false,
            cursors: HashMap::new(),
            binary_result: false,
            cancel_pending: false,
            local_roles: None,
            auth_limit: None,
        }
    }

    // -----------------------------------------------------------------------------------------
    // Plumbing
    // -----------------------------------------------------------------------------------------

    fn elapsed_ms(&self) -> u64 {
        let d = self.env.monotonic().saturating_sub(self.start_mono);
        u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
    }

    fn emit(&mut self, kind: PgEventKind) {
        let ev = PgEvent {
            seq: self.seq,
            elapsed_ms: self.elapsed_ms(),
            kind,
        };
        self.seq += 1;
        self.handler.on_event(&self.conn, &ev);
    }

    fn anomaly(&mut self, kind: AnomalyKind) {
        tracing::debug!(?kind, "postgres anomaly");
        self.emit(PgEventKind::Anomaly { kind });
    }

    fn truncate(&self, b: &[u8]) -> Vec<u8> {
        b.get(..b.len().min(self.persona.limits.max_event_bytes))
            .unwrap_or_default()
            .to_vec()
    }

    fn random_u64(&self) -> u64 {
        u64::from_le_bytes(rsh_base::random_array::<8>(self.env.as_ref()))
    }

    async fn flush(&mut self) -> Flow {
        if self.out.buf.is_empty() {
            return Ok(());
        }
        let data = self.out.buf.split().freeze();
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
                Ok(())
            }
            Ok(Err(e)) => Err(EndReason::Io {
                error: e.to_string(),
            }),
            Err(_) => Err(EndReason::Timeout {
                state: "session".into(),
            }),
        }
    }

    async fn sleep_ms(ms: u64) {
        if ms > 0 {
            tokio::time::sleep(Duration::from_millis(ms)).await;
        }
    }

    fn deadline(&self, wait: Wait) -> (Instant, &'static str) {
        let (d, state) = match wait {
            Wait::Auth => (self.auth_deadline, "authentication"),
            Wait::Command => {
                let t = &self.persona.timeouts;
                let idle = if self.state.transaction == TxStatus::Idle {
                    t.idle.as_ref().map(|x| (x.ms, "idle"))
                } else {
                    t.idle_in_transaction
                        .as_ref()
                        .map(|x| (x.ms, "idle_in_transaction"))
                };
                match idle {
                    Some((ms, s)) => (Instant::now() + Duration::from_millis(ms), s),
                    None => (self.session_deadline, "session"),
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
        self.emit(PgEventKind::Timeout {
            state: state.to_owned(),
        });
        let t = &self.persona.timeouts;
        let key = match state {
            "authentication" => t.authentication.error.clone(),
            "idle" => t.idle.as_ref().and_then(|x| x.error.clone()),
            "idle_in_transaction" => t.idle_in_transaction.as_ref().and_then(|x| x.error.clone()),
            _ => None,
        };
        if let Some(k) = key {
            self.put_error(&k, &[]);
            let _ = self.flush().await;
        }
        EndReason::Timeout {
            state: state.to_owned(),
        }
    }

    /// Reads until at least `n` bytes are buffered.
    async fn fill(&mut self, n: usize, wait: Wait) -> Flow {
        while self.rbuf.len() < n {
            let (deadline, state) = self.deadline(wait);
            let handler = self.handler.clone();
            let shutdown = handler.shutdown_signal();
            let Some(io) = self.io.as_mut() else {
                return Err(EndReason::ClientClosed);
            };
            let want = (n - self.rbuf.len()).clamp(1, 64 * 1024);
            self.rbuf.reserve(want.max(4096));
            let res = tokio::select! {
                r = io.read_buf(&mut self.rbuf) => Some(r),
                _ = tokio::time::sleep_until(deadline) => None,
                _ = shutdown => {
                    if let Some(k) = self.persona.errors.contains_key("shutdown").then_some("shutdown") {
                        self.put_error(k, &[]);
                        let _ = self.flush().await;
                    }
                    return Err(EndReason::Shutdown);
                }
            };
            match res {
                None => return Err(self.on_timeout(state).await),
                Some(Ok(0)) => return Err(EndReason::ClientClosed),
                Some(Ok(k)) => {
                    self.stats.bytes_in = self.stats.bytes_in.saturating_add(k as u64);
                    self.stats.peak_buffered = self.stats.peak_buffered.max(self.rbuf.len());
                    if self.stats.bytes_in > self.persona.limits.max_input_bytes {
                        return Err(EndReason::InputLimit);
                    }
                }
                Some(Err(e)) => {
                    return Err(EndReason::Io {
                        error: e.to_string(),
                    });
                }
            }
        }
        Ok(())
    }

    // -----------------------------------------------------------------------------------------
    // Errors
    // -----------------------------------------------------------------------------------------

    fn var(&self, name: &str, arg: Option<&str>, vars: &[(&str, String)]) -> Option<String> {
        if let Some((_, v)) = vars.iter().find(|(k, _)| *k == name) {
            return Some(v.clone());
        }
        match name {
            "user" => Some(self.state.user.clone()),
            "current_user" => Some(self.state.effective_user().to_owned()),
            "session_user" => Some(self.state.session_user_name().to_owned()),
            "database" => Some(self.state.database.clone()),
            "host" => Some(self.conn.peer.ip().to_string()),
            "port" => Some(self.conn.peer.port().to_string()),
            "pid" => Some(self.pid.to_string()),
            "tls" => Some(self.conn.tls.is_some().to_string()),
            "now" => {
                let nanos = self
                    .env
                    .now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| i128::try_from(d.as_nanos()).unwrap_or(0))
                    .unwrap_or(0);
                crate::template::render_time(nanos, arg?, self.persona.clock.utc_offset_minutes)
            }
            _ => {
                if let Some(f) = name.strip_prefix("fact.") {
                    return self.persona.facts.get(f).cloned();
                }
                if let Some(s) = name.strip_prefix("startup.") {
                    return self
                        .startup_params
                        .iter()
                        .find(|(k, _)| k == s)
                        .map(|(_, v)| v.clone());
                }
                if let Some(s) = name.strip_prefix("setting.") {
                    return self.state.setting(s).map(str::to_owned);
                }
                None
            }
        }
    }

    fn render_spec(&self, spec: &ErrorSpec, vars: &[(&str, String)]) -> Vec<(u8, String)> {
        spec.fields
            .iter()
            .map(|(c, t)| {
                let code = c.as_bytes().first().copied().unwrap_or(b'M');
                (code, t.render(&|n, a| self.var(n, a, vars)))
            })
            .collect()
    }

    /// First key of `keys` that the persona defines.
    fn pick<'k>(&self, keys: &[&'k str]) -> &'k str {
        keys.iter()
            .copied()
            .find(|k| self.persona.errors.contains_key(*k))
            .unwrap_or("protocol_violation")
    }

    /// Writes a persona error or notice (`tag` `E` or `N`). Returns whether it is fatal.
    fn put_message(&mut self, tag: u8, key: &str, vars: &[(&str, String)]) -> bool {
        let persona = self.persona.clone();
        let Some(spec) = persona.errors.get(key) else {
            return false;
        };
        if let Some(h) = &spec.raw_hex {
            self.out.raw(&hex::decode(h).unwrap_or_default());
        } else if let Some(t) = &spec.legacy {
            let text = t.render(&|n, a| self.var(n, a, vars));
            self.out.raw(&[tag]);
            self.out.raw(text.as_bytes());
            self.out.raw(&[0]);
        } else {
            let fields = self.render_spec(spec, vars);
            self.out.fields(tag, &fields);
        }
        spec.fatal
    }

    fn put_error(&mut self, key: &str, vars: &[(&str, String)]) -> bool {
        self.put_message(b'E', key, vars)
    }

    /// Sends an error during startup and ends the connection.
    async fn fail(&mut self, key: &str, vars: &[(&str, String)]) -> EndReason {
        self.put_error(key, vars);
        let _ = self.flush().await;
        EndReason::FatalError {
            error: key.to_owned(),
        }
    }

    fn put_error_out(&mut self, e: &ErrorOut) -> bool {
        match e {
            ErrorOut::Fields(f) => {
                self.out.fields(b'E', f);
                f.iter()
                    .any(|(c, v)| *c == b'V' && (v == "FATAL" || v == "PANIC"))
            }
            ErrorOut::Persona { key, vars } => {
                let v: Vec<(&str, String)> =
                    vars.iter().map(|(k, v)| (k.as_str(), v.clone())).collect();
                let key = self.resolve_key(key);
                self.put_error(&key, &v)
            }
        }
    }

    /// `key` if the persona defines it, else its documented fallback, else `miss`.
    fn resolve_key(&self, key: &str) -> String {
        let mut k = key;
        loop {
            if self.persona.errors.contains_key(k) {
                return k.to_owned();
            }
            k = match k {
                "setting_unknown_show" => "setting_unknown",
                "portal_missing_execute" => "portal_missing",
                _ => return "miss".to_owned(),
            };
        }
    }

    /// `startup_<key>` when the persona defines it, else `key`.
    fn startup_key(&self, key: &str) -> String {
        let k = format!("startup_{key}");
        if self.persona.errors.contains_key(&k) {
            k
        } else {
            key.to_owned()
        }
    }

    /// Error key that rejects changing `s` (by `SET`, or by the startup packet).
    fn setting_error(&self, s: &Setting, startup: bool) -> Option<String> {
        let allowed_here = startup && s.startup_allowed;
        if let Some(k) = &s.set_error
            && !allowed_here
        {
            return Some(k.clone());
        }
        if s.set_error.is_none() && s.read_only && !allowed_here {
            return Some("setting_read_only".to_owned());
        }
        if let Some(k) = &s.non_superuser_error
            && !self.is_superuser()
        {
            return Some(k.clone());
        }
        None
    }

    /// The current role has the superuser attribute.
    fn is_superuser(&self) -> bool {
        let who = self.state.effective_user();
        self.persona.superusers.iter().any(|u| u == who)
    }

    /// Error key and variables for a rejected keyword value.
    fn keyword_error(
        kw: &KeywordValue,
        e: KeywordError,
        name: &str,
        value: &str,
    ) -> (String, Vec<(String, String)>) {
        let (key, word) = match e {
            KeywordError::Invalid(w) => (kw.invalid_error.clone(), w),
            KeywordError::Syntax => (
                kw.syntax_error
                    .clone()
                    .unwrap_or_else(|| kw.invalid_error.clone()),
                String::new(),
            ),
            KeywordError::Conflict => (
                kw.conflict_error
                    .clone()
                    .unwrap_or_else(|| kw.invalid_error.clone()),
                String::new(),
            ),
        };
        (
            key,
            vec![
                ("name".to_owned(), name.to_owned()),
                ("value".to_owned(), value.to_owned()),
                ("word".to_owned(), word),
            ],
        )
    }

    // -----------------------------------------------------------------------------------------
    // Entry
    // -----------------------------------------------------------------------------------------

    pub(crate) async fn run(mut self) -> PgSummary {
        let tls = self.conn.tls.is_some();
        self.emit(PgEventKind::SessionStart { tls });
        let reason = match self.startup().await {
            Ok(()) => match self.command_loop().await {
                Ok(r) | Err(r) => r,
            },
            Err(r) => r,
        };
        let _ = self.flush().await;
        if let Some(io) = self.io.as_mut() {
            let _ = tokio::time::timeout(Duration::from_millis(100), io.shutdown()).await;
        }
        if self.logged_in {
            self.handler.on_backend_end(&self.conn, self.pid);
        }
        self.emit(PgEventKind::SessionEnd {
            reason: reason.clone(),
        });
        let application_name = self.state.setting("application_name").map(str::to_owned);
        PgSummary {
            end_reason: reason,
            user: (!self.state.user.is_empty()).then(|| self.state.user.clone()),
            database: (!self.state.database.is_empty()).then(|| self.state.database.clone()),
            application_name,
            tls: self.conn.tls.clone(),
            authenticated_as: self.state.principal.clone(),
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
    // Startup
    // -----------------------------------------------------------------------------------------

    async fn startup(&mut self) -> Flow {
        let persona = self.persona.clone();
        loop {
            self.fill(1, Wait::Auth).await?;
            let tls_active = self.conn.tls.is_some();
            if self.rbuf.first() == Some(&0x16)
                && !tls_active
                && persona.tls.direct
                && self.handler.tls_upgrader().is_some()
            {
                self.emit(PgEventKind::EncryptionRequest {
                    request: EncryptionRequest::DirectTls,
                    answer: 0,
                });
                let carry = self.rbuf.split().freeze();
                self.upgrade(carry).await?;
                if let Some(want) = &persona.tls.direct_alpn {
                    let got = self.conn.tls.as_ref().and_then(|t| t.alpn.clone());
                    if got.as_deref() != Some(want.as_str()) {
                        return Err(EndReason::TlsFailed {
                            error: "direct TLS without the required ALPN protocol".into(),
                        });
                    }
                }
                continue;
            }
            self.fill(4, Wait::Auth).await?;
            let mut lenb = [0u8; 4];
            lenb.copy_from_slice(self.rbuf.get(..4).unwrap_or(&[0; 4]));
            let len = u32::from_be_bytes(lenb);
            if len < persona.startup.min_packet_bytes || len > persona.startup.max_packet_bytes {
                self.anomaly(AnomalyKind::InvalidStartupLength { length: len });
                return Err(self.limit_action(&persona.startup.invalid_length).await);
            }
            let len = len as usize;
            self.fill(len, Wait::Auth).await?;
            let packet = self.rbuf.split_to(len);
            let body = packet.get(4..).unwrap_or_default();
            match parse_startup(body, persona.limits.max_startup_params) {
                Err(e) => {
                    self.anomaly(AnomalyKind::Malformed { tag: 0, error: e });
                    // The version is checked before the layout of the options.
                    if matches!(e, CodecError::InvalidStartupLayout)
                        && let Some(&[a, b, c, d]) = body.get(..4)
                    {
                        let code = u32::from_be_bytes([a, b, c, d]);
                        let (major, minor) = ((code >> 16) as u16, (code & 0xffff) as u16);
                        if let Some(end) = self.refuse_version(major, minor).await {
                            return Err(end);
                        }
                    }
                    let key = match e {
                        CodecError::InvalidStartupLayout => {
                            self.pick(&["invalid_startup_layout", "protocol_violation"])
                        }
                        _ => self.pick(&["invalid_startup_packet", "protocol_violation"]),
                    };
                    return Err(self.fail(key, &[]).await);
                }
                Ok(StartupPacket::Ssl) => self.ssl_request(tls_active).await?,
                Ok(StartupPacket::GssEnc) => self.gssenc_request(tls_active).await?,
                Ok(StartupPacket::Cancel { pid, secret }) => {
                    self.handler.on_cancel_request(&self.conn, pid, &secret);
                    self.emit(PgEventKind::CancelRequest { pid, secret });
                    return Err(EndReason::CancelRequest);
                }
                Ok(StartupPacket::Startup {
                    major,
                    minor,
                    params,
                }) => {
                    let raw = self.truncate(body);
                    return self.login(major, minor, params, raw).await;
                }
            }
        }
    }

    async fn limit_action(&mut self, a: &LimitAction) -> EndReason {
        match a {
            LimitAction::Close => EndReason::Oversized,
            LimitAction::Error { error } => {
                self.put_error(error, &[]);
                let _ = self.flush().await;
                EndReason::Oversized
            }
        }
    }

    async fn repeated_request(&mut self, major: &str, minor: &str) -> EndReason {
        let key = self
            .persona
            .tls
            .repeated_request_error
            .clone()
            .unwrap_or_else(|| "unsupported_protocol".into());
        let vars = [
            ("major", major.to_owned()),
            ("minor", minor.to_owned()),
            ("server_major", "3".to_owned()),
            ("server_minor", self.persona.protocol.max_minor.to_string()),
        ];
        self.fail(&key, &vars).await
    }

    async fn gssenc_request(&mut self, tls_active: bool) -> Flow {
        if tls_active || (self.gss_done && self.persona.tls.refuse_repeated_requests) {
            return Err(self.repeated_request("1234", "5680").await);
        }
        self.gss_done = true;
        let g = self.persona.tls.gssenc.clone();
        let answer = match g.answer {
            GssEncAnswer::Refuse => b'N',
            GssEncAnswer::Accept => b'G',
        };
        self.out.raw(&[answer]);
        self.flush().await?;
        self.emit(PgEventKind::EncryptionRequest {
            request: EncryptionRequest::GssEnc,
            answer,
        });
        if g.answer == GssEncAnswer::Refuse {
            return Ok(());
        }
        // No GSSAPI acceptor: read the first token frame, then close as a server that cannot
        // accept it does. The raw token stays in the caller's stream record.
        self.fill(4, Wait::Auth).await?;
        let mut lenb = [0u8; 4];
        lenb.copy_from_slice(self.rbuf.get(..4).unwrap_or(&[0; 4]));
        let len = u32::from_be_bytes(lenb);
        if len == 0 || len > g.max_token_bytes {
            self.anomaly(AnomalyKind::InvalidStartupLength { length: len });
            return Err(EndReason::Oversized);
        }
        let total = 4usize.saturating_add(len as usize);
        self.fill(total, Wait::Auth).await?;
        let frame = self.rbuf.split_to(total);
        let token = frame.get(4..).unwrap_or_default().to_vec();
        // The token is credential material (a Kerberos AP-REQ, usually): captured, refused.
        let cred = CapturedCredential {
            mechanism: "gssapi".into(),
            username: None,
            domain: None,
            workstation: None,
            secret: CapturedSecret::ChallengeResponse {
                scheme: token_scheme(&token).into(),
                challenge: Vec::new(),
                response: self.truncate(&token),
                crackable: None,
            },
        };
        self.record_credential(cred, AuthDecision::Reject, None);
        Err(EndReason::TlsFailed {
            error: "GSSAPI token not accepted (no acceptor)".into(),
        })
    }

    async fn ssl_request(&mut self, tls_active: bool) -> Flow {
        if tls_active || (self.ssl_done && self.persona.tls.refuse_repeated_requests) {
            return Err(self.repeated_request("1234", "5679").await);
        }
        self.ssl_done = true;
        let accept = self.persona.tls.ssl_request == TlsAnswer::Accept
            && self.handler.tls_upgrader().is_some();
        let answer = if accept { b'S' } else { b'N' };
        self.out.raw(&[answer]);
        self.flush().await?;
        self.emit(PgEventKind::EncryptionRequest {
            request: EncryptionRequest::Ssl,
            answer,
        });
        if !accept {
            return Ok(());
        }
        let mut carry = Bytes::new();
        if !self.rbuf.is_empty() {
            let n = self.rbuf.len() as u64;
            self.anomaly(AnomalyKind::EarlyDataAfterEncryptionRequest { bytes: n });
            match self.persona.tls.early_data.clone() {
                EarlyData::Reject { error } => return Err(self.fail(&error, &[]).await),
                EarlyData::Discard => {
                    self.rbuf.clear();
                }
                EarlyData::Carry => carry = self.rbuf.split().freeze(),
            }
        }
        self.upgrade(carry).await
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
                self.emit(PgEventKind::TlsUpgrade {
                    outcome: TlsOutcome::Upgraded { tls: summary },
                });
                Ok(())
            }
            Ok(Err(e)) => {
                self.emit(PgEventKind::TlsUpgrade {
                    outcome: TlsOutcome::Failed { error: e.0.clone() },
                });
                Err(EndReason::TlsFailed { error: e.0 })
            }
            Err(_) => Err(EndReason::Timeout {
                state: "authentication".into(),
            }),
        }
    }

    fn cut_identifier(&self, v: &[u8]) -> String {
        let max = self.persona.startup.identifier_max_bytes;
        let cut = v.get(..v.len().min(max)).unwrap_or_default();
        String::from_utf8_lossy(cut).into_owned()
    }

    /// The `unsupported_protocol` answer to a protocol version the persona does not speak.
    async fn refuse_version(&mut self, major: u16, minor: u16) -> Option<EndReason> {
        let (min_minor, max_minor) = (
            self.persona.protocol.min_minor,
            self.persona.protocol.max_minor,
        );
        if major == 3 && minor >= min_minor {
            return None;
        }
        let vars = [
            ("major", major.to_string()),
            ("minor", minor.to_string()),
            ("server_major", "3".to_owned()),
            ("server_minor", max_minor.to_string()),
        ];
        let key = if major < 3 {
            self.pick(&["unsupported_protocol_legacy", "unsupported_protocol"])
        } else {
            "unsupported_protocol"
        };
        Some(self.fail(key, &vars).await)
    }

    async fn login(
        &mut self,
        major: u16,
        minor: u16,
        params: Vec<(Vec<u8>, Vec<u8>)>,
        raw: Vec<u8>,
    ) -> Flow {
        let persona = self.persona.clone();
        self.startup_params = params
            .iter()
            .map(|(k, v)| {
                (
                    String::from_utf8_lossy(k).into_owned(),
                    String::from_utf8_lossy(v).into_owned(),
                )
            })
            .collect();
        self.emit(PgEventKind::ClientStartup {
            major,
            minor,
            params: self
                .startup_params
                .iter()
                .map(|(n, v)| StartupParam {
                    name: n.clone(),
                    value: v.clone(),
                })
                .collect(),
            raw,
        });
        if let Some(end) = self.refuse_version(major, minor).await {
            return Err(end);
        }
        let pv = &persona.protocol;
        self.minor = minor.min(pv.max_minor);
        if let Some(rc) = &persona.startup.replication
            && let Some((_, v)) = self.startup_params.iter().find(|(k, _)| k == "replication")
        {
            let is = |list: &[String]| list.iter().any(|x| x.eq_ignore_ascii_case(v));
            if is(&rc.physical) {
                self.replication_physical = true;
                self.state.connection = ConnectionKind::Physical;
            } else if rc.logical.contains(v) {
                self.state.connection = ConnectionKind::Logical;
            } else if !is(&rc.off) {
                let vars = [("name", "replication".to_owned()), ("value", v.clone())];
                let key = rc.invalid_error.clone();
                return Err(self.fail(&key, &vars).await);
            }
        }
        let unrecognised: Vec<Vec<u8>> = params
            .iter()
            .filter(|(k, _)| k.starts_with(b"_pq_."))
            .map(|(k, _)| k.clone())
            .collect();
        if minor > pv.max_minor || !unrecognised.is_empty() {
            if !pv.negotiate {
                let vars = [
                    ("major", major.to_string()),
                    ("minor", minor.to_string()),
                    ("server_major", "3".to_owned()),
                    ("server_minor", pv.max_minor.to_string()),
                ];
                return Err(self.fail("unsupported_protocol", &vars).await);
            }
            let offered = minor.min(pv.max_minor);
            let newest = if pv.negotiate_full_version {
                (3u32 << 16) | u32::from(offered)
            } else {
                u32::from(offered)
            };
            self.out.negotiate(newest, &unrecognised);
            self.emit(PgEventKind::ProtocolNegotiated {
                requested_minor: minor,
                offered_minor: offered,
                unrecognised: unrecognised
                    .iter()
                    .map(|o| String::from_utf8_lossy(o).into_owned())
                    .collect(),
            });
        }
        let user = params
            .iter()
            .find(|(k, _)| k == b"user")
            .map(|(_, v)| v.clone())
            .unwrap_or_default();
        if user.is_empty() {
            return Err(self.fail("no_user", &[]).await);
        }
        self.state.user = self.cut_identifier(&user);
        self.state.current_user = self.state.user.clone();
        self.state.session_user = self.state.user.clone();
        let database = params
            .iter()
            .find(|(k, _)| k == b"database")
            .map(|(_, v)| v.clone())
            .filter(|v| !v.is_empty())
            .unwrap_or(user);
        self.state.database = self.cut_identifier(&database);
        self.init_settings();
        // Startup options that set parameters (those of `options` first), and the first one
        // that fails: (error key, variables).
        let mut startup_fail: Option<(String, Vec<(String, String)>)> = None;
        let mut sets: Vec<(String, String)> = Vec::new();
        let mut plain: Vec<(String, String)> = Vec::new();
        for (k, v) in &self.startup_params {
            if k.starts_with("_pq_.") || persona.startup.special_params.iter().any(|s| s == k) {
                if k == "options" {
                    sets.extend(parse_options(v));
                }
                continue;
            }
            plain.push((k.clone(), v.clone()));
        }
        sets.extend(plain);
        for (k, v) in sets {
            if startup_fail.is_some() {
                break;
            }
            match persona.setting(&k) {
                Some(s) => {
                    if let Some(key) = self.setting_error(s, true) {
                        let key = self.startup_key(&key);
                        startup_fail = Some((key, vec![("name".to_owned(), s.name.clone())]));
                        continue;
                    }
                    let v = match &s.keywords {
                        Some(kw) => {
                            let cur = self.state.setting(&s.name).unwrap_or_default().to_owned();
                            match kw.canonical(&v, &cur) {
                                Ok(c) => c,
                                Err(e) => {
                                    let (key, vars) = Self::keyword_error(kw, e, &s.name, &v);
                                    startup_fail = Some((self.startup_key(&key), vars));
                                    continue;
                                }
                            }
                        }
                        None => v,
                    };
                    self.state
                        .settings
                        .insert(s.name.to_ascii_lowercase(), (s.name.clone(), v));
                }
                None if persona.custom_settings && k.contains('.') => {
                    let lower = k.to_ascii_lowercase();
                    self.state.settings.insert(lower.clone(), (lower, v));
                }
                None => {
                    if let Some(key) = persona.startup.unknown_param_error.clone() {
                        startup_fail = Some((key, vec![("name".to_owned(), k)]));
                    }
                }
            }
        }
        if self.handler.admit(&self.conn) == Admission::TooManyConnections {
            return Err(self.fail("too_many_connections", &[]).await);
        }
        // Authentication rule.
        let tls = self.conn.tls.is_some();
        let physical = self.replication_physical;
        let rule = persona.auth.rules.iter().enumerate().find(|(_, r)| {
            let conn_ok = match r.connection {
                ConnType::Any => true,
                ConnType::Tls => tls,
                ConnType::Plain => !tls,
            };
            conn_ok
                && r.replication == physical
                && r.databases
                    .as_ref()
                    .is_none_or(|d| d.contains(&self.state.database))
                && r.users
                    .as_ref()
                    .is_none_or(|u| u.contains(&self.state.user))
        });
        let Some((idx, rule)) = rule else {
            self.emit(PgEventKind::AuthMethod {
                method: Method::Reject,
                rule: None,
            });
            let key = match (physical, tls) {
                (true, true) => self.pick(&[
                    "no_hba_entry_replication_tls",
                    "no_hba_entry_replication",
                    "no_hba_entry",
                ]),
                (true, false) => self.pick(&["no_hba_entry_replication", "no_hba_entry"]),
                (false, true) => self.pick(&["no_hba_entry_tls", "no_hba_entry"]),
                (false, false) => "no_hba_entry",
            };
            return Err(self.fail(key, &[]).await);
        };
        let rule = rule.clone();
        self.emit(PgEventKind::AuthMethod {
            method: rule.method,
            rule: Some(idx),
        });
        let fail_key = rule.error.clone().unwrap_or_else(|| {
            if rule.method == Method::Reject {
                "rejected_by_rule".into()
            } else {
                "auth_failed".into()
            }
        });
        let principal = match self.authenticate(rule.method).await? {
            Some(p) => p,
            None => {
                Self::sleep_ms(persona.pacing.auth_failure_ms).await;
                self.put_error(&fail_key, &[]);
                let _ = self.flush().await;
                return Err(EndReason::AuthFailed);
            }
        };
        Self::sleep_ms(persona.pacing.auth_ok_ms).await;
        self.out.auth(0, &[]);
        // A physical replication connection is not bound to a database.
        if !physical {
            if let Some(k) = persona.database_errors.get(&self.state.database) {
                return Err(self.fail(k, &[]).await);
            }
            if !persona.databases.contains(&self.state.database) {
                return Err(self.fail("unknown_database", &[]).await);
            }
        }
        if let Some((key, vars)) = startup_fail {
            let v: Vec<(&str, String)> =
                vars.iter().map(|(k, v)| (k.as_str(), v.clone())).collect();
            return Err(self.fail(&key, &v).await);
        }
        for e in &persona.startup.parameter_status {
            let v = e.value.render(&|n, a| self.var(n, a, &[]));
            self.out.parameter_status(&e.name, &v);
        }
        self.pid = self.handler.backend_pid(&self.conn).unwrap_or_else(|| {
            let bk = &persona.startup.backend_key;
            let span = u64::from(bk.pid_max - bk.pid_min) + 1;
            bk.pid_min + u32::try_from(self.random_u64() % span).unwrap_or(0)
        });
        let mut secret = vec![0u8; persona.startup.backend_key.secret_len_for(self.minor)];
        self.env.fill_random(&mut secret);
        self.secret = secret;
        let secret = self.secret.clone();
        self.out.backend_key(self.pid, &secret);
        self.out.ready(b'I');
        self.flush().await?;
        self.handler.on_backend_key(&self.conn, self.pid, &secret);
        self.state.principal = Some(principal.clone());
        self.logged_in = true;
        let database = self.state.database.clone();
        self.emit(PgEventKind::LoginComplete {
            principal,
            database,
        });
        Ok(())
    }

    fn init_settings(&mut self) {
        let persona = self.persona.clone();
        let mut m = BTreeMap::new();
        for s in &persona.settings {
            let tpl = s.per_user.get(&self.state.user).unwrap_or(&s.value);
            let v = tpl.render(&|n, a| self.var(n, a, &[]));
            m.insert(s.name.to_ascii_lowercase(), (s.name.clone(), v));
        }
        self.state.settings = m.clone();
        self.initial_settings = m;
    }

    // -----------------------------------------------------------------------------------------
    // Authentication
    // -----------------------------------------------------------------------------------------

    /// Reads one authentication message. Anything but `p` is a protocol violation, reported
    /// with the SASL or password variant of the error.
    async fn read_auth(&mut self, sasl: bool) -> Flow<Vec<u8>> {
        let (tag, body) = self.read_message(Wait::Auth).await?;
        if tag != b'p' {
            self.anomaly(AnomalyKind::UnexpectedMessage {
                tag,
                state: "auth".into(),
            });
            let key = if sasl {
                self.pick(&["sasl_unexpected_message", "protocol_violation"])
            } else {
                self.pick(&["password_unexpected_message", "protocol_violation"])
            };
            return Err(self.fail(key, &[("type", tag.to_string())]).await);
        }
        Ok(body)
    }

    async fn decide(&mut self, cred: &CapturedCredential) -> AuthDecision {
        let h = self.handler.clone();
        h.auth_policy().check(&self.conn, SERVICE, cred).await
    }

    fn record_credential(
        &mut self,
        credential: CapturedCredential,
        decision: AuthDecision,
        verified: Option<bool>,
    ) {
        self.stats.credentials += 1;
        self.emit(PgEventKind::Credential {
            credential,
            decision,
            verified,
        });
    }

    fn credential(&self, mechanism: &str, secret: CapturedSecret) -> CapturedCredential {
        CapturedCredential {
            mechanism: mechanism.to_owned(),
            username: Some(self.state.user.clone()),
            domain: Some(self.state.database.clone()),
            workstation: self
                .startup_params
                .iter()
                .find(|(k, _)| k == "application_name")
                .map(|(_, v)| v.clone()),
            secret,
        }
    }

    /// Runs the method. `Ok(None)`: failed (the caller sends the error).
    async fn authenticate(&mut self, method: Method) -> Flow<Option<String>> {
        match method {
            Method::Trust => {
                let user = self.state.user.clone();
                let cred = self.credential("trust", CapturedSecret::None);
                self.record_credential(
                    cred,
                    AuthDecision::Accept {
                        principal: user.clone(),
                    },
                    None,
                );
                Ok(Some(user))
            }
            Method::Reject => {
                let cred = self.credential("reject", CapturedSecret::None);
                self.record_credential(cred, AuthDecision::Reject, None);
                Ok(None)
            }
            Method::Password => {
                self.out.auth(3, &[]);
                self.flush().await?;
                let body = self.read_auth(false).await?;
                let pw = body.split(|&b| b == 0).next().unwrap_or_default().to_vec();
                if !body.ends_with(&[0]) || body.len() != pw.len() + 1 {
                    self.anomaly(AnomalyKind::MalformedAuthResponse);
                }
                let secret = match String::from_utf8(pw) {
                    Ok(password) => CapturedSecret::Plaintext { password },
                    Err(e) => CapturedSecret::PlaintextBytes {
                        password: e.into_bytes(),
                    },
                };
                let cred = self.credential("password", secret);
                let decision = self.decide(&cred).await;
                self.record_credential(cred, decision.clone(), None);
                Ok(match decision {
                    AuthDecision::Accept { principal } => Some(principal),
                    AuthDecision::Reject => None,
                })
            }
            Method::Md5 => {
                let salt = rsh_base::random_array::<4>(self.env.as_ref());
                self.out.auth(5, &salt);
                self.flush().await?;
                let body = self.read_auth(false).await?;
                let resp = body.split(|&b| b == 0).next().unwrap_or_default().to_vec();
                let crackable = scram::md5_crackable(&self.state.user, &salt, &resp);
                if crackable.is_none() {
                    self.anomaly(AnomalyKind::MalformedAuthResponse);
                }
                let cred = self.credential(
                    "md5",
                    CapturedSecret::ChallengeResponse {
                        scheme: "postgres-md5".into(),
                        challenge: salt.to_vec(),
                        response: resp.clone(),
                        crackable,
                    },
                );
                let mut decision = self.decide(&cred).await;
                let user = self.state.user.clone();
                let known = self.handler.auth_policy().known_password(
                    SERVICE,
                    &user,
                    Some(&self.state.database),
                );
                let verified = known.map(|pw| {
                    scram::md5_response(pw.as_bytes(), user.as_bytes(), &salt).as_bytes()
                        == resp.as_slice()
                });
                if verified != Some(true) {
                    decision = AuthDecision::Reject;
                }
                self.record_credential(cred, decision.clone(), verified);
                Ok(match decision {
                    AuthDecision::Accept { principal } => Some(principal),
                    AuthDecision::Reject => None,
                })
            }
            Method::ScramSha256 => self.scram().await,
            Method::Gss => self.gss(7, "gss").await,
            Method::Sspi => self.gss(9, "sspi").await,
        }
    }

    /// GSSAPI (`code` 7) or SSPI (9): tokens are shuttled through the handler's token
    /// exchange for NTLM and SPNEGO when the persona allows it; otherwise the first token is
    /// captured and the policy decides.
    async fn gss(&mut self, code: u32, method: &str) -> Flow<Option<String>> {
        let persona = self.persona.clone();
        let cfg = &persona.auth.gss;
        self.out.auth(code, &[]);
        self.flush().await?;
        self.auth_limit = cfg.max_token_bytes;
        let mut exchange: Option<Box<dyn TokenExchange>> = None;
        let mut tokens = 0usize;
        loop {
            let (tag, body) = self.read_message(Wait::Auth).await?;
            if tag != b'p' {
                self.anomaly(AnomalyKind::UnexpectedMessage {
                    tag,
                    state: "auth".into(),
                });
                let key = self.pick(&[
                    "gss_unexpected_message",
                    "password_unexpected_message",
                    "protocol_violation",
                ]);
                return Err(self.fail(key, &[("type", tag.to_string())]).await);
            }
            tokens += 1;
            if tokens > cfg.max_tokens {
                self.anomaly(AnomalyKind::MalformedAuthResponse);
                return Ok(None);
            }
            if exchange.is_none() {
                let mech = token_mechanism(&body);
                let handler = self.handler.clone();
                let factory = handler.token_exchange().filter(|_| cfg.exchange);
                match (factory, mech) {
                    (Some(f), Some(m)) => exchange = Some(f.start(m, SERVICE, &self.conn)),
                    _ => {
                        // No acceptor for this token: it is captured as is.
                        let cred = self.credential(
                            method,
                            CapturedSecret::ChallengeResponse {
                                scheme: format!("{method}-{}", token_scheme(&body)),
                                challenge: Vec::new(),
                                response: self.truncate(&body),
                                crackable: None,
                            },
                        );
                        let decision = self.decide(&cred).await;
                        self.record_credential(cred, decision.clone(), None);
                        return Ok(match decision {
                            AuthDecision::Accept { principal } => Some(principal),
                            AuthDecision::Reject => None,
                        });
                    }
                }
            }
            let Some(x) = exchange.as_mut() else {
                return Ok(None);
            };
            match x.step(&body) {
                TokenStep::Continue(out) => {
                    self.out.auth(8, &out);
                    self.flush().await?;
                }
                TokenStep::Complete {
                    output,
                    credential,
                    decision,
                    session_key: _,
                } => {
                    let accepted = matches!(decision, AuthDecision::Accept { .. });
                    if let Some(o) = output.filter(|o| !o.is_empty() && accepted) {
                        self.out.auth(8, &o);
                    }
                    self.record_credential(credential, decision.clone(), None);
                    return Ok(match decision {
                        AuthDecision::Accept { principal } => Some(principal),
                        AuthDecision::Reject => None,
                    });
                }
                TokenStep::Failed { output: _, reason } => {
                    tracing::debug!(%reason, "postgres GSSAPI token exchange failed");
                    self.anomaly(AnomalyKind::MalformedAuthResponse);
                    return Ok(None);
                }
            }
        }
    }

    async fn scram_fail(&mut self, e: ScramError) -> EndReason {
        self.scram_fail_with(e, &[]).await
    }

    async fn scram_fail_with(&mut self, e: ScramError, vars: &[(&str, String)]) -> EndReason {
        self.anomaly(AnomalyKind::ScramViolation { error: e });
        let key = match e {
            ScramError::Malformed => self.pick(&["scram_malformed", "protocol_violation"]),
            ScramError::AuthzidUnsupported => {
                self.pick(&["scram_authzid", "scram_malformed", "protocol_violation"])
            }
            ScramError::BindingNegotiation => self.pick(&[
                "scram_channel_binding_negotiation",
                "scram_malformed",
                "protocol_violation",
            ]),
            ScramError::BindingMismatch => self.pick(&[
                "scram_channel_binding_mismatch",
                "scram_malformed",
                "protocol_violation",
            ]),
            ScramError::NonceMismatch => self.pick(&[
                "scram_nonce_mismatch",
                "scram_malformed",
                "protocol_violation",
            ]),
        };
        self.fail(key, vars).await
    }

    async fn scram(&mut self) -> Flow<Option<String>> {
        let persona = self.persona.clone();
        let sc = &persona.auth.scram;
        let tls = self.conn.tls.is_some();
        let offered: Vec<String> = if tls {
            sc.mechanisms_tls.clone()
        } else {
            sc.mechanisms_plain.clone()
        };
        let names: Vec<&str> = offered.iter().map(String::as_str).collect();
        self.out.auth_sasl(&names);
        self.flush().await?;
        let body = self.read_auth(true).await?;
        // The mechanism is checked before the rest of the message is parsed.
        let named = body
            .iter()
            .position(|&b| b == 0)
            .and_then(|i| body.get(..i))
            .map(|m| String::from_utf8_lossy(m).into_owned());
        if let Some(m) = named
            && !offered.contains(&m)
        {
            self.emit(PgEventKind::SaslNegotiation {
                offered: offered.clone(),
                chosen: m,
                cbind: None,
                binding_data: None,
                scram_username: None,
            });
            return Err(self.fail("scram_invalid_mechanism", &[]).await);
        }
        let (mech, data) = match parse_sasl_initial(&body) {
            Ok(x) => x,
            Err(e) => {
                self.anomaly(AnomalyKind::Malformed {
                    tag: b'p',
                    error: e,
                });
                return Err(self.scram_fail(ScramError::Malformed).await);
            }
        };
        let mech = String::from_utf8_lossy(&mech).into_owned();
        if !offered.contains(&mech) {
            self.emit(PgEventKind::SaslNegotiation {
                offered: offered.clone(),
                chosen: mech,
                cbind: None,
                binding_data: None,
                scram_username: None,
            });
            return Err(self.fail("scram_invalid_mechanism", &[]).await);
        }
        let Some(data) = data else {
            return Err(self.scram_fail(ScramError::Malformed).await);
        };
        let first = match scram::parse_client_first(&data) {
            Ok(f) => f,
            Err(e) => {
                // `flag`: the first byte of the message (the channel-binding flag), as
                // `'c'` when printable and `0x..` otherwise.
                let flag = data
                    .first()
                    .map(|&b| {
                        if b == b' ' || b.is_ascii_graphic() {
                            format!("'{}'", b as char)
                        } else {
                            format!("0x{b:02x}")
                        }
                    })
                    .unwrap_or_default();
                return Err(self.scram_fail_with(e, &[("flag", flag)]).await);
            }
        };
        let plus = mech.ends_with("-PLUS");
        let negotiation_ok = match &first.cbind {
            Cbind::Required { name } => plus && name == "tls-server-end-point",
            Cbind::None => !plus,
            Cbind::ClientSupports => !plus && !offered.iter().any(|m| m.ends_with("-PLUS")),
        };
        if first.authzid.is_some() {
            return Err(self.scram_fail(ScramError::AuthzidUnsupported).await);
        }
        if !negotiation_ok {
            self.emit(PgEventKind::SaslNegotiation {
                offered: offered.clone(),
                chosen: mech.clone(),
                cbind: Some(first.cbind.clone()),
                binding_data: None,
                scram_username: Some(first.username.clone()),
            });
            return Err(self.scram_fail(ScramError::BindingNegotiation).await);
        }
        let seed = hex::decode(&sc.salt_seed).unwrap_or_default();
        let salt = scram::user_salt(&seed, &self.state.user, sc.salt_len);
        let mut raw_nonce = vec![0u8; sc.nonce_len];
        self.env.fill_random(&mut raw_nonce);
        let server_nonce = scram::b64(&raw_nonce);
        let server_first = scram::server_first(&first.nonce, &server_nonce, &salt, sc.iterations);
        self.out.auth(11, server_first.as_bytes());
        self.flush().await?;
        let body = self.read_auth(true).await?;
        let fin = match scram::parse_client_final(&body) {
            Ok(f) => f,
            Err(e) => return Err(self.scram_fail(e).await),
        };
        let binding_data = fin
            .channel_binding
            .strip_prefix(first.gs2_header.as_bytes())
            .map(<[u8]>::to_vec);
        self.emit(PgEventKind::SaslNegotiation {
            offered,
            chosen: mech.clone(),
            cbind: Some(first.cbind.clone()),
            binding_data: binding_data.clone().filter(|d| !d.is_empty()),
            scram_username: Some(first.username.clone()),
        });
        if fin.nonce != format!("{}{}", first.nonce, server_nonce) {
            return Err(self.scram_fail(ScramError::NonceMismatch).await);
        }
        match (&binding_data, plus) {
            (None, _) => return Err(self.scram_fail(ScramError::BindingMismatch).await),
            (Some(d), false) if !d.is_empty() => {
                return Err(self.scram_fail(ScramError::BindingMismatch).await);
            }
            (Some(d), true) => {
                let ok = match &sc.tls_server_end_point {
                    Some(h) => hex::decode(h).ok().as_deref() == Some(d.as_slice()),
                    None => sc.unverifiable_binding == UnverifiableBinding::Accept,
                };
                if !ok {
                    return Err(self.scram_fail(ScramError::BindingMismatch).await);
                }
            }
            _ => {}
        }
        let auth_message = scram::auth_message(&first.bare, &server_first, &fin.without_proof);
        let cred = self.credential(
            &mech.to_ascii_lowercase(),
            CapturedSecret::ChallengeResponse {
                scheme: mech.to_ascii_lowercase(),
                challenge: auth_message.as_bytes().to_vec(),
                response: fin.proof.clone(),
                crackable: None,
            },
        );
        let mut decision = self.decide(&cred).await;
        let user = self.state.user.clone();
        let known =
            self.handler
                .auth_policy()
                .known_password(SERVICE, &user, Some(&self.state.database));
        let signature = known.as_ref().and_then(|pw| {
            let prepared = if sc.saslprep {
                scram::saslprep(pw.as_bytes())
            } else {
                std::borrow::Cow::Borrowed(pw.as_bytes())
            };
            let k = scram::keys(&prepared, &salt, sc.iterations);
            scram::verify_proof(&k, auth_message.as_bytes(), &fin.proof)
        });
        let verified = known.as_ref().map(|_| signature.is_some());
        if signature.is_none() {
            decision = AuthDecision::Reject;
        }
        self.record_credential(cred, decision.clone(), verified);
        match (decision, signature) {
            (AuthDecision::Accept { principal }, Some(sig)) => {
                let fin = format!("v={}", scram::b64(&sig));
                self.out.auth(12, fin.as_bytes());
                Ok(Some(principal))
            }
            _ => Ok(None),
        }
    }

    // -----------------------------------------------------------------------------------------
    // Messages
    // -----------------------------------------------------------------------------------------

    fn product_limit(&self, tag: u8) -> u32 {
        let l = &self.persona.limits;
        if tag == b'p' {
            self.auth_limit.unwrap_or(l.auth_message_max)
        } else if l.large_types.as_bytes().contains(&tag) {
            l.large_message_max
        } else {
            l.small_message_max
        }
    }

    fn limit_for(&self, tag: u8) -> u32 {
        self.product_limit(tag)
            .min(self.persona.limits.engine_message_max)
    }

    /// Reads and discards `remaining` bytes (a message the engine will not buffer), then ends.
    async fn drain(&mut self, mut remaining: usize, wait: Wait) -> EndReason {
        loop {
            let k = remaining.min(self.rbuf.len());
            let _ = self.rbuf.split_to(k);
            remaining -= k;
            if remaining == 0 {
                return EndReason::Oversized;
            }
            if let Err(end) = self.fill(1, wait).await {
                return end;
            }
        }
    }

    /// Reads one typed message: (type, body).
    async fn read_message(&mut self, wait: Wait) -> Flow<(u8, Vec<u8>)> {
        self.fill(5, wait).await?;
        let tag = self.rbuf.first().copied().unwrap_or(0);
        let mut lb = [0u8; 4];
        lb.copy_from_slice(self.rbuf.get(1..5).unwrap_or(&[0; 4]));
        let len = i32::from_be_bytes(lb);
        if len < 4 {
            self.anomaly(AnomalyKind::BadLength { tag, length: len });
            let a = self.persona.limits.oversized.clone();
            return Err(self.limit_action(&a).await);
        }
        let ulen = len as u32;
        if ulen > self.limit_for(tag) {
            self.anomaly(AnomalyKind::Oversized { tag, length: ulen });
            if self.persona.limits.engine_drain && ulen <= self.product_limit(tag) {
                return Err(self.drain(1 + ulen as usize, wait).await);
            }
            let l = &self.persona.limits;
            let a = match (&l.auth_oversized, tag) {
                (Some(a), b'p') => a.clone(),
                _ => l.oversized.clone(),
            };
            return Err(self.limit_action(&a).await);
        }
        let total = 1 + ulen as usize;
        self.fill(total, wait).await?;
        let msg = self.rbuf.split_to(total);
        Ok((tag, msg.get(5..).unwrap_or_default().to_vec()))
    }

    async fn ready(&mut self) -> Flow {
        // The implicit transaction of a query (or of a pipeline up to Sync) ends here: it
        // takes the cursors declared without WITH HOLD along.
        if self.state.transaction == TxStatus::Idle && !self.cursors.is_empty() {
            self.end_block_cursors(true);
        }
        for (n, v) in std::mem::take(&mut self.pending_status) {
            self.out.parameter_status(&n, &v);
        }
        self.out.ready(self.state.transaction.byte());
        self.flush().await
    }

    async fn command_loop(&mut self) -> Flow<EndReason> {
        loop {
            let (tag, body) = self.read_message(Wait::Command).await?;
            if self.ignore_till_sync && !matches!(tag, b'S' | b'X') {
                continue;
            }
            let max_fields = self.persona.limits.max_fields;
            let msg = match parse_frontend(tag, &body, max_fields) {
                Ok(m) => m,
                Err(e) => {
                    self.anomaly(AnomalyKind::Malformed { tag, error: e });
                    let key = match e {
                        CodecError::InsufficientData => self.pick(&[
                            "insufficient_data",
                            "invalid_message_format",
                            "protocol_violation",
                        ]),
                        CodecError::InvalidString => self.pick(&[
                            "invalid_string",
                            "invalid_message_format",
                            "protocol_violation",
                        ]),
                        _ => self.pick(&["invalid_message_format", "protocol_violation"]),
                    };
                    let fatal = self.put_error(key, &[]);
                    if fatal {
                        let _ = self.flush().await;
                        return Ok(EndReason::FatalError { error: key.into() });
                    }
                    if matches!(tag, b'P' | b'B' | b'D' | b'E' | b'C' | b'H') {
                        self.ignore_till_sync = true;
                        self.flush().await?;
                    } else {
                        self.ready().await?;
                    }
                    continue;
                }
            };
            if self.state.connection != ConnectionKind::Normal
                && let Some(rc) = &self.persona.startup.replication
            {
                let key = match tag {
                    b'P' | b'B' | b'D' | b'E' | b'C' => rc.extended_query_error.clone(),
                    b'F' => rc.function_call_error.clone(),
                    _ => None,
                };
                if let Some(k) = key {
                    self.anomaly(AnomalyKind::UnexpectedMessage {
                        tag,
                        state: "replication".into(),
                    });
                    let fatal = self.put_error(&k, &[]);
                    self.on_error();
                    if fatal {
                        let _ = self.flush().await;
                        return Ok(EndReason::FatalError { error: k });
                    }
                    if tag == b'F' {
                        self.ready().await?;
                    } else {
                        self.ignore_till_sync = true;
                        self.flush().await?;
                    }
                    continue;
                }
            }
            match msg {
                Frontend::Query(q) => {
                    self.simple_query(q).await?;
                    self.ready().await?;
                }
                Frontend::Sync => {
                    self.ignore_till_sync = false;
                    self.ready().await?;
                }
                Frontend::Flush => self.flush().await?,
                Frontend::Terminate => return Ok(EndReason::Terminate),
                Frontend::Parse {
                    name,
                    query,
                    param_types,
                } => self.parse(name, query, param_types).await?,
                Frontend::Bind {
                    portal,
                    statement,
                    param_formats,
                    params,
                    result_formats,
                } => {
                    self.bind(portal, statement, param_formats, params, result_formats)
                        .await?
                }
                Frontend::Describe { kind, name } => self.describe(kind, name).await?,
                Frontend::Execute { portal, max_rows } => self.execute(portal, max_rows).await?,
                Frontend::Close { kind, name } => {
                    if kind == b'S' {
                        if let Some(p) = self.prepared.remove(&name) {
                            drop(p);
                        }
                        self.state
                            .prepared
                            .remove(&String::from_utf8_lossy(&name).into_owned());
                    } else {
                        let sname = String::from_utf8_lossy(&name).into_owned();
                        if self.portals.remove(&name).is_some() {
                            self.state.portals.remove(&sname);
                        } else if self.cursors.remove(&sname).is_some() {
                            // A cursor is a portal too.
                            self.state.cursors.remove(&sname);
                        }
                    }
                    self.out.empty(b'3');
                }
                Frontend::FunctionCall {
                    oid,
                    arg_formats,
                    args,
                    result_format: _,
                } => {
                    self.function_call(oid, arg_formats, args).await?;
                    self.ready().await?;
                }
                Frontend::CopyData(_) | Frontend::CopyDone | Frontend::CopyFail(_) => {
                    self.anomaly(AnomalyKind::CopyMessageOutsideCopy);
                }
                Frontend::AuthData(_) | Frontend::Unknown { .. } => {
                    self.anomaly(AnomalyKind::UnexpectedMessage {
                        tag,
                        state: "ready".into(),
                    });
                    self.put_error("protocol_violation", &[("type", tag.to_string())]);
                    let _ = self.flush().await;
                    return Ok(EndReason::FatalError {
                        error: "protocol_violation".into(),
                    });
                }
            }
        }
    }

    // -----------------------------------------------------------------------------------------
    // Statements
    // -----------------------------------------------------------------------------------------

    fn statement(&self, text: &[u8]) -> (Statement, bool) {
        let toks = tokenize(text, &D, self.persona.limits.max_tokens);
        let partial = toks.truncated || toks.unterminated;
        let normalized = normalize(&toks.tokens, &D, false);
        let normalized_literals = normalize(&toks.tokens, &D, true);
        let raw = String::from_utf8_lossy(text).trim().to_owned();
        (
            Statement {
                raw,
                normalized,
                normalized_literals,
                tokens: toks.tokens,
            },
            partial,
        )
    }

    fn classify(&mut self, st: &Statement) -> Classification {
        let h = self.handler.clone();
        h.classifier()
            .classify(&st.tokens, &st.normalized, &self.state.history)
    }

    async fn upload_bytes(
        &mut self,
        origin: UploadOrigin,
        label: Option<String>,
        statement: Option<&str>,
        data: &[u8],
    ) {
        let meta = UploadMeta {
            origin,
            index: self.upload_index,
            statement: statement.map(|s| crate::classify::truncate_str(s, 1024).to_owned()),
            label,
        };
        self.upload_index = self.upload_index.saturating_add(1);
        self.stats.uploads += 1;
        self.emit(PgEventKind::UploadStart { meta: meta.clone() });
        let h = self.handler.clone();
        let cap = self.persona.limits.max_upload_bytes;
        let mut s = UploadStream::open(h.upload_sink(), &self.conn, &meta, cap).await;
        s.write(data).await;
        let sink_error = s.sink_error.clone();
        let outcome = s.finish(true).await;
        self.emit(PgEventKind::Upload {
            meta,
            outcome,
            sink_error,
        });
    }

    async fn embedded_uploads(&mut self, st: &Statement) {
        let h = self.handler.clone();
        let bins = h.classifier().embedded_binaries(&st.tokens);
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
        c: Classification,
        outcome: StatementOutcome,
    ) {
        self.stats.statements += 1;
        self.state.statements += 1;
        for cl in &c.classes {
            self.state.history.insert(*cl);
        }
        let raw = self.truncate(st.raw.as_bytes());
        let normalized =
            crate::classify::truncate_str(&st.normalized, self.persona.limits.max_event_bytes)
                .to_owned();
        self.emit(PgEventKind::Statement {
            path,
            raw,
            normalized,
            classification: c,
            outcome,
        });
    }

    fn record_miss(&mut self, path: QueryPath, st: &Statement, params: Vec<ParamValue>) {
        self.stats.misses += 1;
        let max = self.persona.limits.max_event_bytes;
        self.emit(PgEventKind::Miss {
            path,
            raw: self.truncate(st.raw.as_bytes()),
            normalized: crate::classify::truncate_str(&st.normalized, max).to_owned(),
            normalized_literals: crate::classify::truncate_str(&st.normalized_literals, max)
                .to_owned(),
            params,
            session: Box::new(self.state.clone()),
        });
    }

    async fn ask(
        &mut self,
        path: QueryPath,
        st: &Statement,
        whole: bool,
        params: Option<BoundParams<'_>>,
    ) -> Answer {
        if std::mem::take(&mut self.cancel_pending) {
            return Answer::Results(vec![canceled_result()]);
        }
        if let Some(r) = self.show_denied(st) {
            return Answer::Results(vec![r]);
        }
        if !whole && let Some(a) = self.cursor_answer(path, st, params).await {
            return a;
        }
        let mut answer = match self.respond(path, st, whole, params).await {
            Some(a) => a,
            None => return Answer::Results(vec![canceled_result()]),
        };
        if !whole
            && let Some(effect) = role_switch(&st.tokens)
            && let Answer::Results(rs) = &mut answer
            && let Some(r) = rs.first_mut()
            && r.error.is_none()
            && !r.effects.iter().any(is_role_effect)
        {
            r.effects.push(effect);
        }
        answer
    }

    /// Asks the responder. `None`: a cancel request arrived first (only listened to when the
    /// persona defines `query_canceled`).
    async fn respond(
        &mut self,
        path: QueryPath,
        st: &Statement,
        whole: bool,
        params: Option<BoundParams<'_>>,
    ) -> Option<Answer> {
        let h = self.handler.clone();
        let facts = self.persona.facts.clone();
        let req = QueryRequest {
            conn: &self.conn,
            path,
            statement: st,
            whole_query: whole,
            params,
            session: &self.state,
            facts: &facts,
            now: self.env.now(),
            utc_offset_minutes: self.persona.clock.utc_offset_minutes,
            pid: self.pid,
        };
        if !self.persona.errors.contains_key("query_canceled") {
            return Some(h.responder().respond(&req).await);
        }
        tokio::select! {
            a = h.responder().respond(&req) => Some(a),
            _ = h.cancel_signal(&self.conn) => None,
        }
    }

    // -----------------------------------------------------------------------------------------
    // Cursors
    // -----------------------------------------------------------------------------------------

    /// Answers `DECLARE`, `FETCH`, `MOVE` and `CLOSE` when the persona keeps cursors.
    async fn cursor_answer(
        &mut self,
        path: QueryPath,
        st: &Statement,
        params: Option<BoundParams<'_>>,
    ) -> Option<Answer> {
        let cfg = self.persona.cursors.clone()?;
        // In a failed block every statement but the transaction verbs fails: the responder
        // gives that answer.
        if self.state.transaction == TxStatus::Failed {
            return None;
        }
        let first = st.tokens.first()?;
        if !["declare", "fetch", "move", "close"]
            .iter()
            .any(|w| first.is_word(w))
        {
            return None;
        }
        // Tokens of the raw text, so that spans index it.
        let toks = tokenize(st.raw.as_bytes(), &D, self.persona.limits.max_tokens);
        let stmt = cursor::parse(&toks.tokens)?;
        let error = |key: &str, name: &str| {
            let mut r = cursor_result("session:cursor");
            r.error = Some(ErrorOut::Persona {
                key: key.to_owned(),
                vars: vec![("name".into(), name.to_owned())],
            });
            Answer::Results(vec![r])
        };
        match stmt {
            CursorStmt::Declare(d) => {
                let mut ok = cursor_result("session:declare");
                ok.completion = Completion::Tag(cfg.declare_tag.clone());
                if path == QueryPath::Parse {
                    return Some(Answer::Results(vec![ok]));
                }
                if self.cursors.contains_key(&d.name) {
                    return Some(error(&cfg.exists_error, &d.name));
                }
                if !d.hold
                    && self.state.transaction == TxStatus::Idle
                    && let Some(k) = &cfg.no_transaction_error
                {
                    return Some(error(k, &d.name));
                }
                if self.cursors.len() >= cfg.max_cursors {
                    self.anomaly(AnomalyKind::TooManyPrepared);
                    let key = self.pick(&["too_many_prepared", "protocol_violation"]);
                    return Some(error(key, &d.name));
                }
                let query = st.raw.get(d.query_start..).unwrap_or_default();
                let (inner, _) = self.statement(query.as_bytes());
                let answer = match self.respond(path, &inner, false, params).await {
                    Some(a) => a,
                    None => return Some(Answer::Results(vec![canceled_result()])),
                };
                let mut rs = match answer {
                    Answer::Miss => return Some(Answer::Miss),
                    Answer::Results(rs) => rs,
                };
                if rs.is_empty() {
                    return Some(Answer::Miss);
                }
                let r = rs.swap_remove(0);
                if r.error.is_some() && r.columns.is_none() {
                    return Some(Answer::Results(vec![r]));
                }
                let Some(columns) = r.columns else {
                    return Some(match &cfg.not_query_error {
                        Some(k) => error(k, &d.name),
                        None => Answer::Miss,
                    });
                };
                let tag = match r.completion {
                    Completion::Tag(t) => Some(t),
                    _ => None,
                };
                ok.effects.push(Effect::DeclareCursor {
                    name: d.name,
                    query: crate::classify::truncate_str(
                        &inner.raw,
                        self.persona.limits.max_event_bytes,
                    )
                    .to_owned(),
                    columns,
                    rows: r.rows,
                    tag,
                    binary: d.binary,
                    scroll: d.scroll.unwrap_or(cfg.scroll_by_default),
                    hold: d.hold,
                });
                Some(Answer::Results(vec![ok]))
            }
            CursorStmt::Fetch {
                fetch,
                direction,
                name,
            } => {
                let label = if fetch { &cfg.fetch_tag } else { &cfg.move_tag };
                let Some(c) = self.cursors.get(&name) else {
                    if path == QueryPath::Parse {
                        let mut r = cursor_result("session:fetch");
                        r.completion = Completion::Tag(format!("{label} 0"));
                        return Some(Answer::Results(vec![r]));
                    }
                    return Some(error(&cfg.missing_error, &name));
                };
                let mut r = cursor_result(if fetch {
                    "session:fetch"
                } else {
                    "session:move"
                });
                if fetch {
                    r.columns = Some(c.columns.clone());
                }
                if path == QueryPath::Parse {
                    r.completion = Completion::Tag(format!("{label} 0"));
                    return Some(Answer::Results(vec![r]));
                }
                let m = cursor::motion(direction, c.pos, c.rows.len());
                if m.backward && !c.scroll {
                    return Some(error(&cfg.no_scroll_error, &name));
                }
                if fetch {
                    r.rows = m
                        .rows
                        .iter()
                        .filter_map(|i| c.rows.get(i.wrapping_sub(1)).cloned())
                        .collect();
                    if c.binary && path == QueryPath::Simple {
                        self.binary_result = true;
                    }
                }
                r.completion = Completion::Tag(format!("{label} {}", m.rows.len()));
                r.effects.push(Effect::MoveCursor {
                    name,
                    position: m.position,
                });
                Some(Answer::Results(vec![r]))
            }
            CursorStmt::Close(name) => {
                let mut r = cursor_result("session:close");
                match &name {
                    Some(n) => {
                        if path != QueryPath::Parse && !self.cursors.contains_key(n) {
                            return Some(error(&cfg.missing_error, n));
                        }
                        r.completion = Completion::Tag(cfg.close_tag.clone());
                    }
                    None => r.completion = Completion::Tag(cfg.close_all_tag.clone()),
                }
                r.effects.push(Effect::CloseCursor { name });
                Some(Answer::Results(vec![r]))
            }
        }
    }

    fn sync_cursor_info(&mut self, name: &str) {
        match self.cursors.get(name) {
            Some(c) => {
                self.state.cursors.insert(
                    name.to_owned(),
                    CursorInfo {
                        query: c.query.clone(),
                        rows: c.rows.len(),
                        position: c.pos,
                        binary: c.binary,
                        scroll: c.scroll,
                        hold: c.hold,
                    },
                );
            }
            None => {
                self.state.cursors.remove(name);
            }
        }
    }

    /// Closes the cursors a transaction end closes: those without `WITH HOLD`, and on
    /// rollback also those declared in the block.
    fn end_block_cursors(&mut self, commit: bool) {
        let gone: Vec<String> = self
            .cursors
            .iter()
            .filter(|(_, c)| !c.hold || (!commit && c.in_block))
            .map(|(n, _)| n.clone())
            .collect();
        for n in gone {
            self.cursors.remove(&n);
            self.state.cursors.remove(&n);
        }
        for c in self.cursors.values_mut() {
            c.in_block = false;
        }
    }

    // -----------------------------------------------------------------------------------------
    // Roles
    // -----------------------------------------------------------------------------------------

    fn switch_roles(&mut self, current: String, session: String, role: Option<String>) {
        self.state.current_user = current;
        self.state.session_user = session;
        self.state.role = role;
        let rc = self.persona.roles.clone();
        if let Some(n) = &rc.role_setting {
            let v = self
                .state
                .role
                .clone()
                .unwrap_or_else(|| rc.no_role_value.clone());
            self.set_named_setting(n, v);
        }
        if let Some(n) = &rc.session_setting {
            let v = self.state.session_user_name().to_owned();
            self.set_named_setting(n, v);
        }
        for n in &rc.follow_role {
            let Some(s) = self.persona.setting(n).cloned() else {
                continue;
            };
            let who = self.state.effective_user().to_owned();
            let tpl = s.per_user.get(&who).unwrap_or(&s.value);
            let v = tpl.render(&|n, a| self.var(n, a, &[]));
            self.set_named_setting(&s.name, v);
        }
    }

    fn set_named_setting(&mut self, name: &str, value: String) {
        let (canonical, report) = match self.persona.setting(name) {
            Some(s) => (s.name.clone(), s.report),
            None => (name.to_owned(), false),
        };
        if self.state.setting(&canonical) != Some(value.as_str()) {
            self.set_setting(&canonical, report, value);
        }
    }

    fn apply_role_effect(&mut self, e: &Effect) {
        let (local, current, session, role) = match e {
            Effect::SetRole { role, local } => {
                let current = role
                    .clone()
                    .unwrap_or_else(|| self.state.session_user_name().to_owned());
                let session = self.state.session_user_name().to_owned();
                (*local, current, session, role.clone())
            }
            Effect::SetSessionAuthorization { user, local } => {
                let session = user.clone().unwrap_or_else(|| self.state.user.clone());
                (*local, session.clone(), session, None)
            }
            _ => return,
        };
        if local {
            // Without a block, SET LOCAL changes nothing.
            if self.state.transaction == TxStatus::Idle {
                return;
            }
            if self.local_roles.is_none() {
                self.local_roles = Some((
                    self.state.effective_user().to_owned(),
                    self.state.session_user_name().to_owned(),
                    self.state.role.clone(),
                ));
            }
        } else {
            // A session-level change survives the block's end.
            self.local_roles = None;
        }
        self.switch_roles(current, session, role);
    }

    fn end_block_roles(&mut self) {
        if let Some((current, session, role)) = self.local_roles.take() {
            self.switch_roles(current, session, role);
        }
    }

    /// `SHOW <setting>` of a setting with a `show_error`, by a role not in `superusers`.
    fn show_denied(&self, st: &Statement) -> Option<StatementResult> {
        let toks = &st.tokens;
        if !toks.first()?.is_word("show") {
            return None;
        }
        let name: String = toks.get(1..)?.iter().map(|t| t.value.as_str()).collect();
        let key = self.persona.setting(&name)?.show_error.clone()?;
        if self.is_superuser() {
            return None;
        }
        Some(StatementResult {
            source: "session:show".into(),
            notices: Vec::new(),
            columns: None,
            rows: Vec::new(),
            completion: Completion::None,
            error: Some(ErrorOut::Persona {
                key,
                vars: vec![("name".into(), name.to_ascii_lowercase())],
            }),
            effects: Vec::new(),
            param_types: Some(Vec::new()),
            copy: None,
        })
    }

    async fn pace(&mut self) {
        let (lo, hi) = self.persona.pacing.query_ms;
        if hi == 0 {
            return;
        }
        let span = hi.saturating_sub(lo).saturating_add(1);
        let ms = lo.saturating_add(self.random_u64() % span);
        if ms == 0 {
            return;
        }
        if !self.persona.errors.contains_key("query_canceled") {
            Self::sleep_ms(ms).await;
            return;
        }
        let h = self.handler.clone();
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_millis(ms)) => {}
            _ = h.cancel_signal(&self.conn) => self.cancel_pending = true,
        }
    }

    fn param_values(
        &self,
        params: &[Option<Vec<u8>>],
        formats: &[i16],
        types: &[u32],
    ) -> Vec<ParamValue> {
        params
            .iter()
            .enumerate()
            .map(|(i, v)| {
                let binary = format_at(formats, i) == 1;
                let oid = types.get(i).copied().unwrap_or(0);
                ParamValue {
                    binary,
                    value: v.as_ref().map(|v| self.truncate(v)),
                    display: v.as_ref().map(|v| {
                        let t = crate::types::param_display(v, binary, oid);
                        crate::classify::truncate_str(&t, self.persona.limits.max_event_bytes)
                            .to_owned()
                    }),
                }
            })
            .collect()
    }

    async fn simple_query(&mut self, q: Vec<u8>) -> Flow {
        let toks = tokenize(&q, &D, self.persona.limits.max_tokens);
        let spans = split_statements(&q, &toks, &D);
        if spans.is_empty() {
            self.out.empty(b'I');
            return Ok(());
        }
        let mut spans = spans;
        if spans.len() > self.persona.limits.max_statements {
            let count = spans.len();
            self.anomaly(AnomalyKind::TooManyStatements { count });
            spans.truncate(self.persona.limits.max_statements);
        }
        if spans.len() > 1 {
            let (whole, _) = self.statement(&q);
            if let Answer::Results(rs) = self.ask(QueryPath::Simple, &whole, true, None).await {
                let c = self.classify(&whole);
                let source = rs.first().map(|r| r.source.clone()).unwrap_or_default();
                self.pace().await;
                let (error, fatal) = self.send_results(rs, &whole).await;
                self.record_statement(
                    QueryPath::Simple,
                    &whole,
                    c,
                    StatementOutcome::Answered { source, error },
                );
                return fatal.map_or(Ok(()), Err);
            }
        }
        for span in spans {
            let text = q.get(span.text.clone()).unwrap_or_default();
            let (st, partial) = self.statement(text);
            if partial {
                self.anomaly(AnomalyKind::PartialTokenisation);
            }
            let c = self.classify(&st);
            self.embedded_uploads(&st).await;
            self.pace().await;
            match self.ask(QueryPath::Simple, &st, false, None).await {
                Answer::Miss => {
                    self.record_miss(QueryPath::Simple, &st, Vec::new());
                    self.record_statement(QueryPath::Simple, &st, c, StatementOutcome::Miss);
                    self.miss_error(Some(&st));
                    return Ok(());
                }
                Answer::Results(rs) => {
                    let source = rs.first().map(|r| r.source.clone()).unwrap_or_default();
                    let (error, fatal) = self.send_results(rs, &st).await;
                    // A statement answered with a fatal error is reported like any other.
                    self.record_statement(
                        QueryPath::Simple,
                        &st,
                        c,
                        StatementOutcome::Answered { source, error },
                    );
                    if let Some(e) = fatal {
                        return Err(e);
                    }
                    if error {
                        return Ok(());
                    }
                }
            }
        }
        Ok(())
    }

    /// Sends the results of one statement on the simple path. Returns whether one ended in
    /// an error, and the end of the session when that error was fatal.
    async fn send_results(
        &mut self,
        rs: Vec<StatementResult>,
        st: &Statement,
    ) -> (bool, Option<EndReason>) {
        self.copy_table = copy_relation(&st.tokens);
        self.copy_csv = copy_is_csv(&st.tokens);
        for r in rs {
            match self.send_result(r, None).await {
                Ok(false) => {}
                Ok(true) => return (true, None),
                Err(e) => return (true, Some(e)),
            }
        }
        (false, None)
    }

    /// Variables of the `miss` error: `query` (the statement) and `token` (its first word as
    /// written).
    fn miss_vars(&self, st: Option<&Statement>) -> Vec<(&'static str, String)> {
        let Some(st) = st else {
            return Vec::new();
        };
        let raw = st.raw.as_str();
        let word: String = raw
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        let token = if word.is_empty() {
            raw.chars().next().map(String::from).unwrap_or_default()
        } else {
            word
        };
        vec![
            (
                "query",
                crate::classify::truncate_str(raw, self.persona.limits.max_event_bytes).to_owned(),
            ),
            ("token", token),
        ]
    }

    fn miss_error(&mut self, st: Option<&Statement>) {
        let vars = self.miss_vars(st);
        let key = self.miss_key();
        self.put_error(&key, &vars);
        self.on_error();
    }

    /// The error a miss is answered with: `miss`, or the persona's error for SQL on a
    /// physical replication connection.
    fn miss_key(&self) -> String {
        match &self.persona.startup.replication {
            Some(rc) if self.state.connection == ConnectionKind::Physical => rc
                .physical_sql_error
                .clone()
                .unwrap_or_else(|| "miss".to_owned()),
            _ => "miss".to_owned(),
        }
    }

    fn on_error(&mut self) {
        if self.state.transaction == TxStatus::InBlock {
            self.state.transaction = TxStatus::Failed;
        }
    }

    /// Checks effects; returns the error to send instead of the result, if any.
    fn check_effects(&self, effects: &[Effect]) -> Option<ErrorOut> {
        for e in effects {
            if let Effect::Set { name, value } = e {
                match self.persona.setting(name) {
                    None if self.persona.custom_settings && name.contains('.') => {}
                    None => {
                        return Some(ErrorOut::Persona {
                            key: "setting_unknown".into(),
                            vars: vec![("name".into(), name.clone())],
                        });
                    }
                    Some(s) => {
                        if let Some(key) = self.setting_error(s, false) {
                            return Some(ErrorOut::Persona {
                                key,
                                vars: vec![("name".into(), s.name.clone())],
                            });
                        }
                        if let (Some(kw), Some(v)) = (&s.keywords, value) {
                            let cur = self.state.setting(&s.name).unwrap_or_default();
                            if let Err(e) = kw.canonical(v, cur) {
                                let (key, vars) = Self::keyword_error(kw, e, &s.name, v);
                                return Some(ErrorOut::Persona { key, vars });
                            }
                        }
                    }
                }
            }
        }
        None
    }

    fn apply_effects(&mut self, effects: &[Effect]) {
        for e in effects {
            match e {
                Effect::Begin => self.state.transaction = TxStatus::InBlock,
                Effect::Commit | Effect::Rollback => {
                    self.state.transaction = TxStatus::Idle;
                    self.end_block_cursors(matches!(e, Effect::Commit));
                    self.end_block_roles();
                }
                Effect::DeclareCursor {
                    name,
                    query,
                    columns,
                    rows,
                    tag,
                    binary,
                    scroll,
                    hold,
                } => {
                    let in_block = self.state.transaction != TxStatus::Idle;
                    self.cursors.insert(
                        name.clone(),
                        Cursor {
                            columns: columns.clone(),
                            rows: rows.clone(),
                            pos: 0,
                            binary: *binary,
                            scroll: *scroll,
                            hold: *hold,
                            in_block,
                            query: query.clone(),
                            tag: tag.clone(),
                        },
                    );
                    self.sync_cursor_info(name);
                }
                Effect::MoveCursor { name, position } => {
                    if let Some(c) = self.cursors.get_mut(name) {
                        c.pos = (*position).min(c.rows.len().saturating_add(1));
                    }
                    self.sync_cursor_info(name);
                }
                Effect::CloseCursor { name } => match name {
                    Some(n) => {
                        self.cursors.remove(n);
                        self.state.cursors.remove(n);
                    }
                    None => {
                        self.cursors.clear();
                        self.state.cursors.clear();
                    }
                },
                Effect::SetRole { .. } | Effect::SetSessionAuthorization { .. } => {
                    self.apply_role_effect(e);
                }
                Effect::Set { name, value } => {
                    let Some(s) = self.persona.setting(name).cloned() else {
                        if self.persona.custom_settings && name.contains('.') {
                            let lower = name.to_ascii_lowercase();
                            let v = value.clone().unwrap_or_default();
                            self.set_setting(&lower, false, v);
                        }
                        continue;
                    };
                    let key = s.name.to_ascii_lowercase();
                    let v = match value {
                        Some(v) => match &s.keywords {
                            Some(kw) => {
                                let cur = self.state.setting(&s.name).unwrap_or_default();
                                kw.canonical(v, cur).unwrap_or_else(|_| v.clone())
                            }
                            None => v.clone(),
                        },
                        None => self
                            .initial_settings
                            .get(&key)
                            .map(|(_, v)| v.clone())
                            .unwrap_or_default(),
                    };
                    self.set_setting(&s.name, s.report, v);
                }
                Effect::ResetAll => {
                    let all: Vec<(String, String)> =
                        self.initial_settings.values().cloned().collect();
                    for (n, v) in all {
                        let report = self.persona.setting(&n).is_some_and(|s| s.report);
                        if self.state.setting(&n) != Some(v.as_str()) {
                            self.set_setting(&n, report, v);
                        }
                    }
                }
            }
        }
    }

    fn set_setting(&mut self, name: &str, report: bool, value: String) {
        let changed = self.state.setting(name) != Some(value.as_str());
        self.state
            .settings
            .insert(name.to_ascii_lowercase(), (name.to_owned(), value.clone()));
        if report && (changed || self.persona.protocol.report_unchanged_settings) {
            self.pending_status.retain(|(n, _)| n != name);
            self.pending_status.push((name.to_owned(), value.clone()));
        }
        self.emit(PgEventKind::SettingChanged {
            name: name.to_owned(),
            value,
        });
    }

    /// Encodes rows in the requested formats. `None`: a value has no binary form.
    fn encode_rows(
        &mut self,
        cols: &[FieldDesc],
        rows: &[Vec<Cell>],
        formats: &[i16],
    ) -> Option<Vec<Vec<Option<Vec<u8>>>>> {
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let mut r = Vec::with_capacity(row.len());
            for (i, cell) in row.iter().enumerate() {
                match cell {
                    Cell::Null => r.push(None),
                    Cell::Value { text, binary } => {
                        if format_at(formats, i) == 1 {
                            let oid = cols.get(i).map(|c| c.type_oid).unwrap_or(0);
                            match binary
                                .clone()
                                .or_else(|| crate::types::text_to_binary(oid, text))
                            {
                                Some(b) => r.push(Some(b)),
                                None => {
                                    self.anomaly(AnomalyKind::BinaryFormatUnavailable {
                                        type_oid: oid,
                                    });
                                    return None;
                                }
                            }
                        } else {
                            r.push(Some(text.clone()));
                        }
                    }
                }
            }
            out.push(r);
        }
        Some(out)
    }

    /// Sends one result on the simple path, or on the extended path when `ext` gives the
    /// result formats and row limit. Returns `true` when the result ended in an error.
    async fn send_result(
        &mut self,
        r: StatementResult,
        ext: Option<(&[i16], i32, &[u8])>,
    ) -> Flow<bool> {
        let binary = std::mem::take(&mut self.binary_result);
        for n in &r.notices {
            self.out.fields(b'N', n);
        }
        if let Some(e) = self.check_effects(&r.effects) {
            let fatal = self.put_error_out(&e);
            self.on_error();
            if fatal {
                let _ = self.flush().await;
                return Err(EndReason::FatalError {
                    error: "inline".into(),
                });
            }
            return Ok(true);
        }
        if let Some(copy) = &r.copy {
            return self.copy(copy.clone(), &r).await;
        }
        let formats: Vec<i16> = match ext {
            Some((f, _, _)) => f.to_vec(),
            None if binary => vec![1],
            None => Vec::new(),
        };
        if let Some(cols) = &r.columns {
            let Some(rows) = self.encode_rows(cols, &r.rows, &formats) else {
                self.stats.misses += 1;
                self.miss_error(None);
                return Ok(true);
            };
            let fmt: Vec<i16> = (0..cols.len()).map(|i| format_at(&formats, i)).collect();
            match ext {
                None => self.out.row_description(cols, &fmt),
                Some((_, max_rows, portal)) => {
                    if max_rows > 0 && rows.len() > max_rows as usize {
                        let (now, later) = split_rows(rows, max_rows as usize);
                        for row in &now {
                            self.out.data_row(row);
                        }
                        self.out.empty(b's');
                        if let Some(p) = self.portals.get_mut(portal) {
                            p.pending = Some((later, r));
                        }
                        return Ok(false);
                    }
                }
            }
            for row in &rows {
                self.out.data_row(row);
            }
        }
        self.finish_result(&r).await
    }

    async fn finish_result(&mut self, r: &StatementResult) -> Flow<bool> {
        match &r.completion {
            Completion::Tag(t) => self.out.command_complete(t),
            Completion::EmptyQuery => self.out.empty(b'I'),
            Completion::None => {}
        }
        if let Some(e) = &r.error {
            let fatal = self.put_error_out(e);
            self.on_error();
            if fatal {
                let _ = self.flush().await;
                return Err(EndReason::FatalError {
                    error: "inline".into(),
                });
            }
            return Ok(true);
        }
        self.apply_effects(&r.effects);
        Ok(false)
    }

    async fn copy(&mut self, copy: CopyDirective, r: &StatementResult) -> Flow<bool> {
        match copy {
            CopyDirective::Out {
                format,
                columns,
                data,
                tag,
            } => {
                self.out.copy_response(b'H', format, &columns);
                for d in &data {
                    self.out.copy_data(d);
                }
                self.out.empty(b'c');
                self.out.command_complete(&tag);
                self.apply_effects(&r.effects);
                Ok(false)
            }
            CopyDirective::In {
                format,
                columns,
                tag_prefix,
            } => {
                self.out.copy_response(b'G', format, &columns);
                self.flush().await?;
                let mut counter = RowCounter::new(format != 0, self.copy_csv);
                let outcome = self
                    .copy_stream(UploadOrigin::CopyIn, &r.source, &mut counter)
                    .await?;
                if counter.invalid() {
                    self.anomaly(AnomalyKind::Malformed {
                        tag: b'd',
                        error: CodecError::InvalidFormat,
                    });
                }
                match outcome {
                    Ok(()) => {
                        let rows = counter.finish();
                        self.out.command_complete(&format!("{tag_prefix}{rows}"));
                        self.apply_effects(&r.effects);
                        Ok(false)
                    }
                    Err(reason) => {
                        self.copy_failed(reason, counter.rows());
                        Ok(true)
                    }
                }
            }
            CopyDirective::Both {
                format,
                columns,
                data,
                tag,
            } => {
                self.out.copy_response(b'W', format, &columns);
                for d in &data {
                    self.out.copy_data(d);
                }
                self.flush().await?;
                let mut counter = RowCounter::new(format != 0, false);
                let outcome = self
                    .copy_stream(UploadOrigin::CopyBoth, &r.source, &mut counter)
                    .await?;
                match outcome {
                    Ok(()) => {
                        self.out.empty(b'c');
                        if let Some(t) = &tag {
                            self.out.command_complete(t);
                        }
                        self.apply_effects(&r.effects);
                        Ok(false)
                    }
                    Err(reason) => {
                        self.copy_failed(reason, 0);
                        Ok(true)
                    }
                }
            }
        }
    }

    /// Streams the client's `CopyData` to the upload sink until `CopyDone` (`Ok(Ok)`),
    /// `CopyFail` (`Ok(Err(Some(reason)))`) or another message (`Ok(Err(None))`).
    async fn copy_stream(
        &mut self,
        origin: UploadOrigin,
        source: &str,
        counter: &mut RowCounter,
    ) -> Flow<Result<(), Option<Vec<u8>>>> {
        let meta = UploadMeta {
            origin,
            index: self.upload_index,
            statement: None,
            label: Some(source.to_owned()),
        };
        self.upload_index = self.upload_index.saturating_add(1);
        self.stats.uploads += 1;
        self.emit(PgEventKind::UploadStart { meta: meta.clone() });
        let h = self.handler.clone();
        let cap = self.persona.limits.max_upload_bytes;
        let mut up = UploadStream::open(h.upload_sink(), &self.conn, &meta, cap).await;
        let outcome: Result<(), Option<Vec<u8>>> = loop {
            let (tag, body) = match self.read_message(Wait::Command).await {
                Ok(m) => m,
                Err(e) => {
                    let sink_error = up.sink_error.clone();
                    let o = up.finish(false).await;
                    self.emit(PgEventKind::Upload {
                        meta,
                        outcome: o,
                        sink_error,
                    });
                    return Err(e);
                }
            };
            match tag {
                b'd' => {
                    counter.feed(&body);
                    up.write(&body).await;
                }
                b'c' => break Ok(()),
                b'f' => {
                    let reason = body.split(|&b| b == 0).next().unwrap_or_default().to_vec();
                    break Err(Some(reason));
                }
                b'H' | b'S' => {}
                other => {
                    self.anomaly(AnomalyKind::UnexpectedMessage {
                        tag: other,
                        state: "copy".into(),
                    });
                    break Err(None);
                }
            }
        };
        let sink_error = up.sink_error.clone();
        let o = up.finish(outcome.is_ok()).await;
        self.emit(PgEventKind::Upload {
            meta,
            outcome: o,
            sink_error,
        });
        Ok(outcome)
    }

    /// The error of a COPY the client failed (`reason`) or broke (`None`), after `rows`.
    fn copy_failed(&mut self, reason: Option<Vec<u8>>, rows: u64) {
        let reason = reason
            .map(|r| String::from_utf8_lossy(&r).into_owned())
            .unwrap_or_default();
        let key =
            if reason.is_empty() && self.persona.errors.contains_key("copy_protocol_violation") {
                "copy_protocol_violation"
            } else {
                "copy_fail"
            };
        let line = rows.saturating_add(1).to_string();
        let table = self.copy_table.clone();
        self.put_error(key, &[("reason", reason), ("table", table), ("line", line)]);
        self.on_error();
    }

    // -----------------------------------------------------------------------------------------
    // Extended query
    // -----------------------------------------------------------------------------------------

    async fn ext_error(&mut self, key: &str, vars: &[(&str, String)]) -> Flow {
        let fatal = self.put_error(key, vars);
        self.on_error();
        self.ignore_till_sync = true;
        if fatal {
            let _ = self.flush().await;
            return Err(EndReason::FatalError {
                error: key.to_owned(),
            });
        }
        Ok(())
    }

    async fn parse(&mut self, name: Vec<u8>, query: Vec<u8>, client_types: Vec<u32>) -> Flow {
        let sname = String::from_utf8_lossy(&name).into_owned();
        if !name.is_empty() && self.prepared.contains_key(&name) {
            return self.ext_error("prepared_exists", &[("name", sname)]).await;
        }
        if !name.is_empty() && self.prepared.len() >= self.persona.limits.max_prepared {
            self.anomaly(AnomalyKind::TooManyPrepared);
            let key = self.pick(&["too_many_prepared", "protocol_violation"]);
            return self.ext_error(key, &[("name", sname)]).await;
        }
        let toks = tokenize(&query, &D, self.persona.limits.max_tokens);
        let spans = split_statements(&query, &toks, &D);
        if spans.len() > 1 {
            let key = self.pick(&["multiple_commands_in_prepared", "miss"]);
            return self.ext_error(key, &[]).await;
        }
        let text = spans
            .first()
            .and_then(|s| query.get(s.text.clone()))
            .unwrap_or_default();
        let (st, partial) = self.statement(text);
        if partial {
            self.anomaly(AnomalyKind::PartialTokenisation);
        }
        let c = self.classify(&st);
        self.embedded_uploads(&st).await;
        self.emit(PgEventKind::Prepared {
            name: sname.clone(),
            client_param_types: client_types.clone(),
        });
        let answer = if st.tokens.is_empty() {
            // Empty query: described as no data, executes as EmptyQueryResponse.
            Answer::Results(vec![StatementResult {
                source: "empty".into(),
                notices: Vec::new(),
                columns: None,
                rows: Vec::new(),
                completion: Completion::EmptyQuery,
                error: None,
                effects: Vec::new(),
                param_types: Some(Vec::new()),
                copy: None,
            }])
        } else {
            self.ask(QueryPath::Parse, &st, false, None).await
        };
        let first = match answer {
            Answer::Miss => {
                self.record_miss(QueryPath::Parse, &st, Vec::new());
                self.record_statement(QueryPath::Parse, &st, c, StatementOutcome::Miss);
                let vars = self.miss_vars(Some(&st));
                return self.ext_error("miss", &vars).await;
            }
            Answer::Results(mut rs) => {
                if rs.is_empty() {
                    self.record_statement(QueryPath::Parse, &st, c, StatementOutcome::Miss);
                    let vars = self.miss_vars(Some(&st));
                    return self.ext_error("miss", &vars).await;
                }
                rs.swap_remove(0)
            }
        };
        let parse_error = first.error.is_some()
            && first.columns.is_none()
            && first.rows.is_empty()
            && first.completion == Completion::None
            && first.copy.is_none();
        self.record_statement(
            QueryPath::Parse,
            &st,
            c,
            StatementOutcome::Answered {
                source: first.source.clone(),
                error: parse_error,
            },
        );
        if parse_error {
            for n in &first.notices {
                self.out.fields(b'N', n);
            }
            if let Some(e) = &first.error {
                let fatal = self.put_error_out(e);
                self.on_error();
                self.ignore_till_sync = true;
                if fatal {
                    let _ = self.flush().await;
                    return Err(EndReason::FatalError {
                        error: "inline".into(),
                    });
                }
            }
            return Ok(());
        }
        let n = client_types.len().max(st.param_count());
        let default = self.persona.protocol.default_param_type;
        let recorded = first.param_types.clone().unwrap_or_default();
        let param_types: Vec<u32> = (0..n)
            .map(|i| match client_types.get(i).copied() {
                Some(t) if t != 0 => t,
                _ => recorded.get(i).copied().unwrap_or(default),
            })
            .collect();
        self.state.prepared.insert(
            sname,
            crate::responder::PreparedInfo {
                query: crate::classify::truncate_str(&st.raw, self.persona.limits.max_event_bytes)
                    .to_owned(),
                param_types: param_types.clone(),
            },
        );
        self.prepared.insert(
            name,
            Prepared {
                stmt: Arc::new(st),
                param_types,
                columns: first.columns.clone(),
            },
        );
        self.out.empty(b'1');
        Ok(())
    }

    async fn bind(
        &mut self,
        portal: Vec<u8>,
        statement: Vec<u8>,
        param_formats: Vec<i16>,
        params: Vec<Option<Vec<u8>>>,
        result_formats: Vec<i16>,
    ) -> Flow {
        let sname = String::from_utf8_lossy(&statement).into_owned();
        let pname = String::from_utf8_lossy(&portal).into_owned();
        let Some(p) = self.prepared.get(&statement) else {
            return self.ext_error("prepared_missing", &[("name", sname)]).await;
        };
        let (stmt, types) = (p.stmt.clone(), p.param_types.clone());
        if params.len() != types.len() {
            return self
                .ext_error(
                    "bind_param_count",
                    &[
                        ("count", params.len().to_string()),
                        ("expected", types.len().to_string()),
                        ("name", sname),
                    ],
                )
                .await;
        }
        if param_formats.len() > 1 && param_formats.len() != params.len() {
            let key = self.pick(&["invalid_message_format", "protocol_violation"]);
            return self.ext_error(key, &[]).await;
        }
        if !portal.is_empty() && self.portals.contains_key(&portal) {
            let key = self.pick(&["portal_exists", "protocol_violation"]);
            return self.ext_error(key, &[("name", pname)]).await;
        }
        if !portal.is_empty() && self.portals.len() >= self.persona.limits.max_portals {
            self.anomaly(AnomalyKind::TooManyPrepared);
            let key = self.pick(&["too_many_prepared", "protocol_violation"]);
            return self.ext_error(key, &[("name", pname)]).await;
        }
        let values = self.param_values(&params, &param_formats, &types);
        self.emit(PgEventKind::Bound {
            portal: pname.clone(),
            statement: sname.clone(),
            params: values,
            result_formats: result_formats.clone(),
        });
        let min = self.handler.classifier().min_embedded_binary();
        for (i, v) in params.iter().enumerate() {
            if let Some(v) = v
                && v.len() >= min
            {
                let v = v.clone();
                self.upload_bytes(
                    UploadOrigin::BoundParameter,
                    Some(format!("${}", i + 1)),
                    Some(&stmt.raw),
                    &v,
                )
                .await;
            }
        }
        self.state.portals.insert(
            pname,
            crate::responder::PortalInfo {
                statement: sname.clone(),
                params: params.len(),
            },
        );
        self.portals.insert(
            portal,
            Portal {
                stmt,
                statement_name: sname,
                params,
                param_formats,
                result_formats,
                pending: None,
            },
        );
        self.out.empty(b'2');
        Ok(())
    }

    async fn describe(&mut self, kind: u8, name: Vec<u8>) -> Flow {
        let sname = String::from_utf8_lossy(&name).into_owned();
        match kind {
            b'S' => {
                let Some(p) = self.prepared.get(&name) else {
                    return self.ext_error("prepared_missing", &[("name", sname)]).await;
                };
                let types = p.param_types.clone();
                let cols = p.columns.clone();
                self.out.parameter_description(&types);
                match cols {
                    Some(c) => {
                        let fmt = vec![0i16; c.len()];
                        self.out.row_description(&c, &fmt);
                    }
                    None => self.out.empty(b'n'),
                }
                Ok(())
            }
            b'P' => {
                let Some(p) = self.portals.get(&name) else {
                    if let Some(c) = self.cursors.get(&sname) {
                        let fmt = vec![i16::from(c.binary); c.columns.len()];
                        let cols = c.columns.clone();
                        self.out.row_description(&cols, &fmt);
                        return Ok(());
                    }
                    return self.ext_error("portal_missing", &[("name", sname)]).await;
                };
                let cols = self
                    .prepared
                    .get(p.statement_name.as_bytes())
                    .and_then(|s| s.columns.clone());
                let rf = p.result_formats.clone();
                match cols {
                    Some(c) => {
                        let fmt: Vec<i16> = (0..c.len()).map(|i| format_at(&rf, i)).collect();
                        self.out.row_description(&c, &fmt);
                    }
                    None => self.out.empty(b'n'),
                }
                Ok(())
            }
            _ => {
                let key = self.pick(&["invalid_message_format", "protocol_violation"]);
                self.ext_error(key, &[]).await
            }
        }
    }

    async fn execute(&mut self, portal: Vec<u8>, max_rows: i32) -> Flow {
        let pname = String::from_utf8_lossy(&portal).into_owned();
        let Some(p) = self.portals.get_mut(&portal) else {
            if self.cursors.contains_key(&pname) {
                return self.execute_cursor(pname, max_rows).await;
            }
            let key = self.pick(&["portal_missing_execute", "portal_missing"]);
            return self.ext_error(key, &[("name", pname)]).await;
        };
        if let Some((rows, mut result)) = p.pending.take() {
            let (now, later) = if max_rows > 0 && rows.len() > max_rows as usize {
                split_rows(rows, max_rows as usize)
            } else {
                (rows, Vec::new())
            };
            for row in &now {
                self.out.data_row(row);
            }
            if !later.is_empty() {
                self.out.empty(b's');
                if let Some(p) = self.portals.get_mut(&portal) {
                    p.pending = Some((later, result));
                }
                return Ok(());
            }
            if self.persona.protocol.resumed_portal_tag == ResumedPortalTag::LastBatch
                && let Completion::Tag(t) = &mut result.completion
            {
                *t = retag(t, now.len());
            }
            if self.finish_result(&result).await? {
                self.ignore_till_sync = true;
            }
            return Ok(());
        }
        let stmt = p.stmt.clone();
        let params = p.params.clone();
        let pf = p.param_formats.clone();
        let rf = p.result_formats.clone();
        let types = self
            .prepared
            .get(p.statement_name.as_bytes())
            .map(|s| s.param_types.clone())
            .unwrap_or_default();
        if stmt.tokens.is_empty() {
            self.out.empty(b'I');
            return Ok(());
        }
        self.pace().await;
        let answer = self
            .ask(QueryPath::Execute, &stmt, false, Some((&params, &pf)))
            .await;
        let r = match answer {
            Answer::Results(mut rs) if !rs.is_empty() => rs.swap_remove(0),
            _ => {
                let values = self.param_values(&params, &pf, &types);
                self.record_miss(QueryPath::Execute, &stmt, values);
                self.stats.statements += 1;
                let vars = self.miss_vars(Some(&stmt));
                return self.ext_error("miss", &vars).await;
            }
        };
        self.copy_table = copy_relation(&stmt.tokens);
        self.copy_csv = copy_is_csv(&stmt.tokens);
        if self.send_result(r, Some((&rf, max_rows, &portal))).await? {
            self.ignore_till_sync = true;
        }
        Ok(())
    }

    /// `Execute` of a cursor's portal: up to `max_rows` rows forward (0: all), then
    /// `PortalSuspended` or the declared query's tag with the count.
    async fn execute_cursor(&mut self, name: String, max_rows: i32) -> Flow {
        let Some(c) = self.cursors.get(&name) else {
            return Ok(());
        };
        let count = if max_rows > 0 {
            cursor::Count::N(i64::from(max_rows))
        } else {
            cursor::Count::All
        };
        let n = c.rows.len();
        let m = cursor::motion(cursor::Direction::Forward(count), c.pos, n);
        let cols = c.columns.clone();
        let rows: Vec<Vec<Cell>> = m
            .rows
            .iter()
            .filter_map(|i| c.rows.get(i.wrapping_sub(1)).cloned())
            .collect();
        let formats = vec![i16::from(c.binary)];
        let tag = c.tag.clone();
        let Some(encoded) = self.encode_rows(&cols, &rows, &formats) else {
            self.stats.misses += 1;
            self.miss_error(None);
            self.ignore_till_sync = true;
            return Ok(());
        };
        for row in &encoded {
            self.out.data_row(row);
        }
        if let Some(c) = self.cursors.get_mut(&name) {
            c.pos = m.position;
        }
        self.sync_cursor_info(&name);
        if m.position <= n {
            self.out.empty(b's');
        } else {
            let fallback = self
                .persona
                .cursors
                .as_ref()
                .map(|c| c.fetch_tag.clone())
                .unwrap_or_default();
            let t = match tag {
                Some(t) => retag(&t, encoded.len()),
                None => format!("{fallback} {}", encoded.len()),
            };
            self.out.command_complete(&t);
        }
        Ok(())
    }

    async fn function_call(
        &mut self,
        oid: u32,
        formats: Vec<i16>,
        args: Vec<Option<Vec<u8>>>,
    ) -> Flow {
        let values = self.param_values(&args, &formats, &[]);
        let min = self.handler.classifier().min_embedded_binary();
        for (i, a) in args.iter().enumerate() {
            if let Some(a) = a
                && a.len() >= min
            {
                let a = a.clone();
                self.upload_bytes(
                    UploadOrigin::FunctionCall,
                    Some(format!("oid {oid} arg {}", i + 1)),
                    None,
                    &a,
                )
                .await;
            }
        }
        let h = self.handler.clone();
        let facts = self.persona.facts.clone();
        let req = FunctionRequest {
            conn: &self.conn,
            oid,
            args: &args,
            session: &self.state,
            facts: &facts,
            now: self.env.now(),
            utc_offset_minutes: self.persona.clock.utc_offset_minutes,
            pid: self.pid,
        };
        let ans = h.responder().function_call(&req).await;
        self.emit(PgEventKind::FunctionCall {
            oid,
            args: values,
            answered: !matches!(ans, FunctionAnswer::Miss),
        });
        match ans {
            FunctionAnswer::Value(v) => self.out.function_result(v.as_deref()),
            FunctionAnswer::Error(e) => {
                if self.put_error_out(&e) {
                    let _ = self.flush().await;
                    return Err(EndReason::FatalError {
                        error: "inline".into(),
                    });
                }
                self.on_error();
            }
            FunctionAnswer::Miss => {
                self.stats.misses += 1;
                self.miss_error(None);
            }
        }
        Ok(())
    }
}

fn format_at(formats: &[i16], i: usize) -> i16 {
    match formats.len() {
        0 => 0,
        1 => formats.first().copied().unwrap_or(0),
        _ => formats.get(i).copied().unwrap_or(0),
    }
}

type Rows = Vec<Vec<Option<Vec<u8>>>>;

/// `tag` with its final number replaced by `rows` (`SELECT 4` → `SELECT 2`).
fn retag(tag: &str, rows: usize) -> String {
    match tag.rsplit_once(' ') {
        Some((head, n)) if !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) => {
            format!("{head} {rows}")
        }
        _ => tag.to_owned(),
    }
}

/// Relation a `COPY` statement names (last identifier before `(`, `FROM` or `TO`).
fn copy_relation(tokens: &[crate::sqltok::Token]) -> String {
    use crate::sqltok::TokenKind;
    if !tokens.first().is_some_and(|t| t.is_word("copy")) {
        return String::new();
    }
    let mut name = String::new();
    for t in tokens.iter().skip(1) {
        if t.is_punct("(") || t.is_word("from") || t.is_word("to") {
            break;
        }
        if matches!(t.kind, TokenKind::Word | TokenKind::QuotedIdent) {
            name = t.value.clone();
        }
    }
    name
}

/// The `COPY` statement asks for CSV (`CSV`, `FORMAT csv`, `FORMAT 'csv'`).
fn copy_is_csv(tokens: &[crate::sqltok::Token]) -> bool {
    use crate::sqltok::TokenKind;
    tokens.first().is_some_and(|t| t.is_word("copy"))
        && tokens.iter().any(|t| {
            t.is_word("csv") || (t.kind == TokenKind::String && t.value.eq_ignore_ascii_case("csv"))
        })
}

/// Result skeleton of a cursor statement.
fn cursor_result(source: &str) -> StatementResult {
    StatementResult {
        source: source.to_owned(),
        notices: Vec::new(),
        columns: None,
        rows: Vec::new(),
        completion: Completion::None,
        error: None,
        effects: Vec::new(),
        param_types: Some(Vec::new()),
        copy: None,
    }
}

/// The answer to a statement a cancel request interrupted.
fn canceled_result() -> StatementResult {
    let mut r = cursor_result("session:cancel");
    r.error = Some(ErrorOut::Persona {
        key: "query_canceled".into(),
        vars: Vec::new(),
    });
    r
}

fn is_role_effect(e: &Effect) -> bool {
    matches!(
        e,
        Effect::SetRole { .. } | Effect::SetSessionAuthorization { .. }
    )
}

/// A role name or `DEFAULT`/`NONE` (`None`) at `t`.
fn role_name(t: Option<&crate::sqltok::Token>, none_word: &str) -> Option<Option<String>> {
    use crate::sqltok::TokenKind;
    let t = t?;
    if t.is_word(none_word) {
        return Some(None);
    }
    match t.kind {
        TokenKind::Word | TokenKind::QuotedIdent | TokenKind::String => Some(Some(t.value.clone())),
        _ => None,
    }
}

/// The role change a `SET ROLE`, `SET SESSION AUTHORIZATION`, `SET role/session_authorization
/// TO …` or `RESET …` statement asks for.
fn role_switch(toks: &[crate::sqltok::Token]) -> Option<Effect> {
    let first = toks.first()?;
    if first.is_word("reset") {
        let rest = toks.get(1..)?;
        return match rest {
            [r] if r.is_word("role") => Some(Effect::SetRole {
                role: None,
                local: false,
            }),
            [r] if r.is_word("session_authorization") => Some(Effect::SetSessionAuthorization {
                user: None,
                local: false,
            }),
            [a, b] if a.is_word("session") && b.is_word("authorization") => {
                Some(Effect::SetSessionAuthorization {
                    user: None,
                    local: false,
                })
            }
            _ => None,
        };
    }
    if !first.is_word("set") {
        return None;
    }
    let mut i = 1;
    let mut local = false;
    if toks.get(i).is_some_and(|t| t.is_word("local")) {
        local = true;
        i += 1;
    } else if toks.get(i).is_some_and(|t| t.is_word("session"))
        && !toks.get(i + 1).is_some_and(|t| t.is_word("authorization"))
    {
        i += 1;
    }
    let skip_to = |j: usize| -> usize {
        if toks
            .get(j)
            .is_some_and(|t| t.is_word("to") || t.is_punct("="))
        {
            j + 1
        } else {
            j
        }
    };
    let t = toks.get(i)?;
    let (value_at, session) = if t.is_word("role") {
        (skip_to(i + 1), false)
    } else if t.is_word("session") && toks.get(i + 1).is_some_and(|t| t.is_word("authorization")) {
        (i + 2, true)
    } else if t.is_word("session_authorization") {
        (skip_to(i + 1), true)
    } else {
        return None;
    };
    if toks.len() != value_at + 1 {
        return None;
    }
    if session {
        let user = role_name(toks.get(value_at), "default")?;
        Some(Effect::SetSessionAuthorization { user, local })
    } else {
        let v = toks.get(value_at)?;
        let role = if v.is_word("default") {
            None
        } else {
            role_name(Some(v), "none")?
        };
        Some(Effect::SetRole { role, local })
    }
}

/// The token-exchange mechanism of a GSSAPI or SSPI token (`None`: one the exchange does not
/// handle, such as a bare Kerberos token).
fn token_mechanism(t: &[u8]) -> Option<Mechanism> {
    match token_scheme(t) {
        "ntlmssp" => Some(Mechanism::Ntlm),
        "spnego" => Some(Mechanism::Spnego),
        _ => None,
    }
}

/// The mechanism a GSSAPI token's framing names (RFC 2743 initial context token).
fn token_scheme(t: &[u8]) -> &'static str {
    const SPNEGO: &[u8] = &[0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02];
    const KRB5: &[u8] = &[
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02,
    ];
    if t.starts_with(b"NTLMSSP\0") {
        return "ntlmssp";
    }
    match t.first() {
        Some(0xa1) => return "spnego",
        Some(0x60) => {}
        _ => return "unknown",
    }
    let header = match t.get(1) {
        Some(&l) if l < 0x80 => 2,
        Some(&l) => 2 + usize::from(l & 0x7f),
        None => return "unknown",
    };
    let rest = t.get(header..).unwrap_or_default();
    if rest.starts_with(SPNEGO) {
        "spnego"
    } else if rest.starts_with(KRB5) {
        "kerberos"
    } else {
        "unknown"
    }
}

fn split_rows(mut rows: Rows, n: usize) -> (Rows, Rows) {
    let later = rows.split_off(n.min(rows.len()));
    (rows, later)
}

/// `-c name=value` and `--name=value` pairs of the `options` startup option.
fn parse_options(s: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut words = s.split_ascii_whitespace();
    while let Some(w) = words.next() {
        let pair = if w == "-c" {
            words.next()
        } else if let Some(r) = w.strip_prefix("--") {
            Some(r)
        } else {
            w.strip_prefix("-c")
        };
        if let Some((k, v)) = pair.and_then(|p| p.split_once('=')) {
            out.push((k.replace('-', "_"), v.to_owned()));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options_parsing() {
        assert_eq!(
            parse_options("-c search_path=x --work-mem=64 -cstatement_timeout=5"),
            vec![
                ("search_path".to_owned(), "x".to_owned()),
                ("work_mem".to_owned(), "64".to_owned()),
                ("statement_timeout".to_owned(), "5".to_owned()),
            ]
        );
    }

    #[test]
    fn formats() {
        assert_eq!(format_at(&[], 3), 0);
        assert_eq!(format_at(&[1], 3), 1);
        assert_eq!(format_at(&[0, 1], 1), 1);
    }

    #[test]
    fn retagging() {
        assert_eq!(retag("SELECT 4", 2), "SELECT 2");
        assert_eq!(retag("INSERT 0 4", 1), "INSERT 0 1");
        assert_eq!(retag("SHOW", 1), "SHOW");
    }

    #[test]
    fn copy_relations() {
        let t = |s: &str| tokenize(s.as_bytes(), &D, 100).tokens;
        assert_eq!(copy_relation(&t("COPY public.t(a) FROM STDIN")), "t");
        assert_eq!(
            copy_relation(&t("copy rshlab_copy from stdin")),
            "rshlab_copy"
        );
        assert_eq!(copy_relation(&t("SELECT 1")), "");
    }

    #[test]
    fn codec_names() {
        assert_eq!(Frontend::Sync.name(), "sync");
    }
}
