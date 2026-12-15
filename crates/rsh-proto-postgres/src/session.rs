//! The connection state machine.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use rsh_base::{AuthDecision, BoxedIo, CapturedCredential, CapturedSecret, ConnInfo, Env};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::Instant;

use crate::classify::Classification;
use crate::codec::{
    CodecError, FieldDesc, Frontend, Out, StartupPacket, parse_frontend, parse_sasl_initial,
    parse_startup,
};
use crate::events::{
    AnomalyKind, EncryptionRequest, EndReason, ParamValue, PgEvent, PgEventKind, StartupParam,
    StatementOutcome, TlsOutcome,
};
use crate::handler::{Admission, PgHandler};
use crate::io::PrefixedIo;
use crate::persona::{
    ConnType, EarlyData, ErrorSpec, LimitAction, Method, PgPersona, TlsAnswer, UnverifiableBinding,
};
use crate::responder::{
    Answer, BoundParams, Cell, Completion, CopyDirective, Effect, ErrorOut, FunctionAnswer,
    FunctionRequest, QueryPath, QueryRequest, SessionState, Statement, StatementResult, TxStatus,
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
                let key = if self.persona.errors.contains_key(key) {
                    key.clone()
                } else {
                    "miss".to_owned()
                };
                self.put_error(&key, &v)
            }
        }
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
                    let key = match e {
                        CodecError::InvalidStartupLayout => {
                            self.pick(&["invalid_startup_layout", "protocol_violation"])
                        }
                        _ => self.pick(&["invalid_startup_packet", "protocol_violation"]),
                    };
                    return Err(self.fail(key, &[]).await);
                }
                Ok(StartupPacket::Ssl) => self.ssl_request(tls_active).await?,
                Ok(StartupPacket::GssEnc) => {
                    if tls_active {
                        return Err(self.repeated_request("1234", "5680").await);
                    }
                    self.out.raw(b"N");
                    self.flush().await?;
                    self.emit(PgEventKind::EncryptionRequest {
                        request: EncryptionRequest::GssEnc,
                        answer: b'N',
                    });
                }
                Ok(StartupPacket::Cancel { pid, secret }) => {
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

    async fn ssl_request(&mut self, tls_active: bool) -> Flow {
        if tls_active {
            return Err(self.repeated_request("1234", "5679").await);
        }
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
        let pv = &persona.protocol;
        if major != 3 || minor < pv.min_minor {
            let vars = [
                ("major", major.to_string()),
                ("minor", minor.to_string()),
                ("server_major", "3".to_owned()),
                ("server_minor", pv.max_minor.to_string()),
            ];
            return Err(self.fail("unsupported_protocol", &vars).await);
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
            self.out.negotiate(u32::from(offered), &unrecognised);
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
        let database = params
            .iter()
            .find(|(k, _)| k == b"database")
            .map(|(_, v)| v.clone())
            .filter(|v| !v.is_empty())
            .unwrap_or(user);
        self.state.database = self.cut_identifier(&database);
        self.init_settings();
        // Startup options that set parameters, and those that are unknown.
        let mut unknown: Option<String> = None;
        let mut read_only: Option<String> = None;
        let mut sets: Vec<(String, String)> = Vec::new();
        for (k, v) in &self.startup_params {
            if k.starts_with("_pq_.") || persona.startup.special_params.iter().any(|s| s == k) {
                if k == "options" {
                    sets.extend(parse_options(v));
                }
                continue;
            }
            sets.push((k.clone(), v.clone()));
        }
        for (k, v) in sets {
            match persona.setting(&k) {
                Some(s) if s.read_only => {
                    read_only.get_or_insert(s.name.clone());
                }
                Some(s) => {
                    self.state
                        .settings
                        .insert(s.name.to_ascii_lowercase(), (s.name.clone(), v));
                }
                None => {
                    unknown.get_or_insert(k);
                }
            }
        }
        if self.handler.admit(&self.conn) == Admission::TooManyConnections {
            return Err(self.fail("too_many_connections", &[]).await);
        }
        // Authentication rule.
        let tls = self.conn.tls.is_some();
        let rule = persona.auth.rules.iter().enumerate().find(|(_, r)| {
            let conn_ok = match r.connection {
                ConnType::Any => true,
                ConnType::Tls => tls,
                ConnType::Plain => !tls,
            };
            conn_ok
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
            let key = if tls {
                self.pick(&["no_hba_entry_tls", "no_hba_entry"])
            } else {
                "no_hba_entry"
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
        if !persona.databases.contains(&self.state.database) {
            return Err(self.fail("unknown_database", &[]).await);
        }
        if let Some(name) = unknown
            && let Some(k) = persona.startup.unknown_param_error.clone()
        {
            return Err(self.fail(&k, &[("name", name)]).await);
        }
        if let Some(name) = read_only {
            return Err(self.fail("setting_read_only", &[("name", name)]).await);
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
        let mut secret = vec![0u8; persona.startup.backend_key.secret_len];
        self.env.fill_random(&mut secret);
        self.secret = secret;
        let secret = self.secret.clone();
        self.out.backend_key(self.pid, &secret);
        self.out.ready(b'I');
        self.flush().await?;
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
            let v = s.value.render(&|n, a| self.var(n, a, &[]));
            m.insert(s.name.to_ascii_lowercase(), (s.name.clone(), v));
        }
        self.state.settings = m.clone();
        self.initial_settings = m;
    }

    // -----------------------------------------------------------------------------------------
    // Authentication
    // -----------------------------------------------------------------------------------------

    /// Reads one authentication message. Anything but `p` is a protocol violation.
    async fn read_auth(&mut self) -> Flow<Vec<u8>> {
        let (tag, body) = self.read_message(Wait::Auth).await?;
        if tag != b'p' {
            self.anomaly(AnomalyKind::UnexpectedMessage {
                tag,
                state: "auth".into(),
            });
            return Err(self
                .fail("protocol_violation", &[("type", tag.to_string())])
                .await);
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
                let body = self.read_auth().await?;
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
                let body = self.read_auth().await?;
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
        }
    }

    async fn scram_fail(&mut self, e: ScramError) -> EndReason {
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
        self.fail(key, &[]).await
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
        let body = self.read_auth().await?;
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
            Err(e) => return Err(self.scram_fail(e).await),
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
        let body = self.read_auth().await?;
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
            let k = scram::keys(pw.as_bytes(), &salt, sc.iterations);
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

    fn limit_for(&self, tag: u8) -> u32 {
        let l = &self.persona.limits;
        let product = if tag == b'p' {
            l.auth_message_max
        } else if l.large_types.as_bytes().contains(&tag) {
            l.large_message_max
        } else {
            l.small_message_max
        };
        product.min(l.engine_message_max)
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
            let a = self.persona.limits.oversized.clone();
            return Err(self.limit_action(&a).await);
        }
        let total = 1 + ulen as usize;
        self.fill(total, wait).await?;
        let msg = self.rbuf.split_to(total);
        Ok((tag, msg.get(5..).unwrap_or_default().to_vec()))
    }

    async fn ready(&mut self) -> Flow {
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
                        self.portals.remove(&name);
                        self.state
                            .portals
                            .remove(&String::from_utf8_lossy(&name).into_owned());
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
        h.responder().respond(&req).await
    }

    async fn pace(&mut self) {
        let (lo, hi) = self.persona.pacing.query_ms;
        if hi == 0 {
            return;
        }
        let span = hi - lo + 1;
        let ms = lo + self.random_u64() % span;
        Self::sleep_ms(ms).await;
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
                let mut error = false;
                for r in rs {
                    if self.send_result(r, None).await? {
                        error = true;
                        break;
                    }
                }
                self.record_statement(
                    QueryPath::Simple,
                    &whole,
                    c,
                    StatementOutcome::Answered { source, error },
                );
                return Ok(());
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
                    self.miss_error();
                    return Ok(());
                }
                Answer::Results(rs) => {
                    let source = rs.first().map(|r| r.source.clone()).unwrap_or_default();
                    let mut error = false;
                    for r in rs {
                        if self.send_result(r, None).await? {
                            error = true;
                            break;
                        }
                    }
                    self.record_statement(
                        QueryPath::Simple,
                        &st,
                        c,
                        StatementOutcome::Answered { source, error },
                    );
                    if error {
                        return Ok(());
                    }
                }
            }
        }
        Ok(())
    }

    fn miss_error(&mut self) {
        self.put_error("miss", &[]);
        self.on_error();
    }

    fn on_error(&mut self) {
        if self.state.transaction == TxStatus::InBlock {
            self.state.transaction = TxStatus::Failed;
        }
    }

    /// Checks effects; returns the error to send instead of the result, if any.
    fn check_effects(&self, effects: &[Effect]) -> Option<ErrorOut> {
        for e in effects {
            if let Effect::Set { name, .. } = e {
                match self.persona.setting(name) {
                    None => {
                        return Some(ErrorOut::Persona {
                            key: "setting_unknown".into(),
                            vars: vec![("name".into(), name.clone())],
                        });
                    }
                    Some(s) if s.read_only => {
                        return Some(ErrorOut::Persona {
                            key: "setting_read_only".into(),
                            vars: vec![("name".into(), s.name.clone())],
                        });
                    }
                    Some(_) => {}
                }
            }
        }
        None
    }

    fn apply_effects(&mut self, effects: &[Effect]) {
        for e in effects {
            match e {
                Effect::Begin => self.state.transaction = TxStatus::InBlock,
                Effect::Commit | Effect::Rollback => self.state.transaction = TxStatus::Idle,
                Effect::Set { name, value } => {
                    let Some(s) = self.persona.setting(name).cloned() else {
                        continue;
                    };
                    let key = s.name.to_ascii_lowercase();
                    let v = match value {
                        Some(v) => v.clone(),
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
        self.state
            .settings
            .insert(name.to_ascii_lowercase(), (name.to_owned(), value.clone()));
        if report {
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
        let formats: Vec<i16> = ext.map(|(f, _, _)| f.to_vec()).unwrap_or_default();
        if let Some(cols) = &r.columns {
            let Some(rows) = self.encode_rows(cols, &r.rows, &formats) else {
                self.stats.misses += 1;
                self.miss_error();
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
                let meta = UploadMeta {
                    origin: UploadOrigin::CopyIn,
                    index: self.upload_index,
                    statement: None,
                    label: Some(r.source.clone()),
                };
                self.upload_index = self.upload_index.saturating_add(1);
                self.stats.uploads += 1;
                self.emit(PgEventKind::UploadStart { meta: meta.clone() });
                let h = self.handler.clone();
                let cap = self.persona.limits.max_upload_bytes;
                let mut up = UploadStream::open(h.upload_sink(), &self.conn, &meta, cap).await;
                let mut rows: u64 = 0;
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
                            if format == 0 {
                                rows = rows.saturating_add(
                                    body.iter().filter(|&&b| b == b'\n').count() as u64,
                                );
                            } else {
                                rows = rows.saturating_add(1);
                            }
                            up.write(&body).await;
                        }
                        b'c' => break Ok(()),
                        b'f' => {
                            let reason =
                                body.split(|&b| b == 0).next().unwrap_or_default().to_vec();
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
                match outcome {
                    Ok(()) => {
                        self.out.command_complete(&format!("{tag_prefix}{rows}"));
                        self.apply_effects(&r.effects);
                        Ok(false)
                    }
                    Err(reason) => {
                        let reason = reason
                            .map(|r| String::from_utf8_lossy(&r).into_owned())
                            .unwrap_or_default();
                        let key = if reason.is_empty()
                            && self.persona.errors.contains_key("copy_protocol_violation")
                        {
                            "copy_protocol_violation"
                        } else {
                            "copy_fail"
                        };
                        self.put_error(key, &[("reason", reason)]);
                        self.on_error();
                        Ok(true)
                    }
                }
            }
        }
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
                return self.ext_error("miss", &[]).await;
            }
            Answer::Results(mut rs) => {
                if rs.is_empty() {
                    self.record_statement(QueryPath::Parse, &st, c, StatementOutcome::Miss);
                    return self.ext_error("miss", &[]).await;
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
            return self.ext_error("portal_missing", &[("name", pname)]).await;
        };
        if let Some((rows, result)) = p.pending.take() {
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
                return self.ext_error("miss", &[]).await;
            }
        };
        if self.send_result(r, Some((&rf, max_rows, &portal))).await? {
            self.ignore_till_sync = true;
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
                self.miss_error();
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
    fn codec_names() {
        assert_eq!(Frontend::Sync.name(), "sync");
    }
}
