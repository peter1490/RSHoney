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
    CodecError, FieldDesc, Frontend, Out, StartupPacket, parse_frontend, parse_oauth_initial,
    parse_sasl_initial, parse_startup,
};
use crate::copycount::RowCounter;
use crate::cursor::{self, CursorStmt};
use crate::events::{
    AnomalyKind, EncryptionRequest, EndReason, ParamValue, PgEvent, PgEventKind, StartupParam,
    StatementOutcome, TlsOutcome,
};
use crate::guc::{self, Flattened, boolean};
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
use crate::scan;
use crate::scram::{self, Cbind, ScramError};
use crate::secrets::{self, Reports as _};
use crate::sqltok::{Dialect, join_continued, normalize, split_statements, tokenize};
use crate::upload::{UploadMeta, UploadOrigin, UploadStream};
use crate::{PgSummary, SERVICE};

const D: Dialect = Dialect::POSTGRES;
/// Most passwords reported from one query. Only what is reported is cut out of its events.
const MAX_STATEMENT_SECRETS: usize = 256;

/// A statement as events show it.
struct Shown {
    raw: String,
    normalized: String,
    normalized_literals: String,
    found: secrets::Found,
}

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
    /// The transaction that declared it has ended.
    held: bool,
    query: String,
    /// Tag of the declared query (`SELECT 3`).
    tag: Option<String>,
    /// The `DECLARE` as sent, and when (nanoseconds since 1970): `pg_cursors` shows both.
    statement: String,
    created: i128,
}

/// Roles before a `SET LOCAL` changed them: (current user, session user, role).
type SavedRoles = (String, String, Option<String>);

/// What the end of the current transaction (an explicit block, or the implicit one of a query
/// string or a pipeline) puts back. A setting's value before the transaction, `None` when it
/// did not exist.
#[derive(Default)]
struct TxChanges {
    /// Settings before the transaction changed them: restored on rollback and on error.
    before: BTreeMap<String, Option<(String, String)>>,
    /// Session-level value of settings overridden by `SET LOCAL`: restored on commit.
    local: BTreeMap<String, Option<(String, String)>>,
    /// Roles before the transaction.
    roles_before: Option<SavedRoles>,
    /// Session-level roles overridden by `SET LOCAL`.
    roles_local: Option<SavedRoles>,
    /// Rows deleted `WHERE CURRENT OF` a cursor, by table.
    deleted: Vec<(String, Vec<Cell>)>,
}

/// Most rows remembered as deleted.
const MAX_DELETED_ROWS: usize = 1024;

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

pub(crate) struct Session {
    gone: Option<Gone>,
    /// A startup message was read: what follows can be read as commands.
    responded: bool,
    /// `COPY` data sent by a client that is gone, kept as one upload.
    unserved_copy: Vec<u8>,
    io: Option<BoxedIo>,
    rbuf: BytesMut,
    out: Out,
    conn: ConnInfo,
    persona: Arc<PgPersona>,
    /// The connection slot held, when the persona limits connections.
    slot: Option<crate::slots::Slot>,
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
    /// Statements a client that is gone parsed and has not executed, by address, with the
    /// order they came in: an `Execute` records its statement, the end records the others.
    unexecuted: HashMap<usize, (usize, Arc<Statement>)>,
    parsed_unserved: usize,
    portals: HashMap<Vec<u8>, Portal>,
    ignore_till_sync: bool,
    /// The passwords credential events reported: the only ones cut out of other events.
    passwords: secrets::Reported,
    /// The name and text of the last `Parse`, so that the passwords of a `Bind` for a
    /// statement that was refused are still reported.
    last_parse: Option<(Vec<u8>, Vec<u8>)>,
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
    /// The text of the `DECLARE` being answered.
    declaring: Option<String>,
    /// The next simple-path result is sent in binary format (a `BINARY` cursor's rows).
    binary_result: bool,
    /// A cancel request arrived while the current statement waited.
    cancel_pending: bool,
    /// Settings and roles the end of the transaction puts back.
    tx: TxChanges,
    /// A query ran in the current block: the isolation level and read-write mode are fixed.
    queried: bool,
    /// Notices about startup options, sent after `AuthenticationOk`.
    startup_notices: Vec<Vec<(u8, String)>>,
    /// The values the client was last told (`ParameterStatus`), by setting name.
    reported: HashMap<String, String>,
    /// The query string being run has several statements: they share an implicit block.
    multi_statement: bool,
    /// Error sent for an authentication message over its limit, in place of the persona's.
    auth_oversize_error: Option<String>,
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
            unexecuted: HashMap::new(),
            parsed_unserved: 0,
            portals: HashMap::new(),
            ignore_till_sync: false,
            passwords: secrets::Reported::default(),
            last_parse: None,
            pending_status: Vec::new(),
            upload_index: 0,
            logged_in: false,
            ssl_done: false,
            gss_done: false,
            minor: 0,
            replication_physical: false,
            slot: None,
            copy_table: String::new(),
            copy_csv: false,
            cursors: HashMap::new(),
            declaring: None,
            gone: None,
            responded: false,
            unserved_copy: Vec::new(),
            binary_result: false,
            cancel_pending: false,
            tx: TxChanges::default(),
            queried: false,
            startup_notices: Vec::new(),
            reported: HashMap::new(),
            multi_statement: false,
            auth_oversize_error: None,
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

    fn event(&mut self, kind: PgEventKind) -> PgEvent {
        let ev = PgEvent {
            seq: self.seq,
            elapsed_ms: self.elapsed_ms(),
            kind,
        };
        self.seq += 1;
        ev
    }

    fn emit(&mut self, kind: PgEventKind) {
        // The first record of something sent by a client that is gone says so first.
        let sent = matches!(
            kind,
            PgEventKind::Statement { .. }
                | PgEventKind::Credential { .. }
                | PgEventKind::Bound { .. }
                | PgEventKind::FunctionCall { .. }
                | PgEventKind::UploadStart { .. }
        );
        if sent
            && let Some(g) = &mut self.gone
            && !std::mem::replace(&mut g.announced, true)
        {
            let reason = g.end.clone();
            let ev = self.event(PgEventKind::Unanswered { reason });
            self.handler.on_event(&self.conn, &ev);
        }
        let ev = self.event(kind);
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

    /// Writes what is queued. A failed write does not end the session here: the client is then
    /// gone, and what it had sent is still recorded.
    async fn flush(&mut self) -> Flow {
        if self.out.buf.is_empty() {
            return Ok(());
        }
        let data = self.out.buf.split().freeze();
        if self.gone.is_some() {
            return Ok(());
        }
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
                None if state == "gone" => return Err(EndReason::ClientClosed),
                None => return Err(self.on_timeout(state).await),
                Some(Ok(0)) => return Err(EndReason::ClientClosed),
                Some(Ok(k)) => {
                    self.stats.bytes_in = self.stats.bytes_in.saturating_add(k as u64);
                    if let Some(g) = &mut self.gone {
                        g.left = g.left.saturating_sub(k as u64);
                    }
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

    /// The value `SHOW` prints for `v` given to `s`, or the error key and variables that
    /// reject it.
    #[allow(clippy::type_complexity)]
    fn checked_value(
        &self,
        s: &Setting,
        v: &str,
    ) -> Result<String, (String, Vec<(String, String)>)> {
        // The server cuts each name of a list to its longest identifier before it reports it.
        let cut_word = |(key, mut vars): (String, Vec<(String, String)>)| {
            for (name, value) in &mut vars {
                if name == "word" {
                    let max = self.persona.startup.identifier_max_bytes;
                    *value = crate::classify::truncate_str(value, max).to_owned();
                }
            }
            (key, vars)
        };
        if let Some(kw) = &s.keywords {
            let cur = self.state.setting(&s.name).unwrap_or_default();
            return kw
                .canonical(v, cur)
                .map_err(|e| cut_word(Self::keyword_error(kw, e, &s.name, v)));
        }
        let Some(check) = &s.check else {
            return Ok(v.to_owned());
        };
        // A name too long is cut (with a notice) before it is looked up.
        let v = check.truncated(v).unwrap_or(v);
        let shown = check.canonical(v).map(|shown| {
            let number = shown.parse::<f64>().ok();
            let above = check.ignored_above.as_deref();
            let ignored = above
                .and_then(|m| m.parse::<f64>().ok())
                .is_some_and(|m| number.is_some_and(|n| n > m));
            // A value that is not kept leaves the persona's, or what was there.
            if check.write_only || (check.zero_default && number == Some(0.0)) {
                s.value.render(&|n, a| self.var(n, a, &[]))
            } else if ignored {
                self.state.setting(&s.name).unwrap_or_default().to_owned()
            } else {
                shown
            }
        });
        shown.map_err(|r| {
            let mut vars = r.vars;
            vars.push(("name".to_owned(), s.name.clone()));
            if !vars.iter().any(|(n, _)| n == "value") {
                vars.push(("value".to_owned(), v.to_owned()));
            }
            cut_word((r.key, vars))
        })
    }

    /// The notice of a value that is cut to the parameter's longest.
    fn truncation_notice(&self, s: &Setting, value: &str) -> Option<Vec<(u8, String)>> {
        let check = s.check.as_ref()?;
        let kept = check.truncated(value)?;
        let spec = self.persona.errors.get(check.truncated_notice.as_ref()?)?;
        Some(self.render_spec(
            spec,
            &[("value", value.to_owned()), ("word", kept.to_owned())],
        ))
    }

    /// Refuses `SET name TO a, b` of a setting that takes one value; notices stay.
    fn refuse_value_list(&self, answer: &mut Answer, st: &Statement) {
        let Some(key) = &self.persona.too_many_values_error else {
            return;
        };
        let Answer::Results(results) = answer else {
            return;
        };
        let Some(r) = results.first_mut() else {
            return;
        };
        let Some(Effect::Set { name, .. } | Effect::SetLocal { name, .. }) = r.effects.first()
        else {
            return;
        };
        let name = name.to_ascii_lowercase();
        let several = r.source == "session:set"
            && st
                .tokens
                .iter()
                .skip_while(|t| !t.is_word("to") && !t.is_punct("="))
                .any(|t| t.is_punct(","));
        if !several
            || self
                .persona
                .list_settings
                .iter()
                .any(|l| l.eq_ignore_ascii_case(&name))
        {
            return;
        }
        r.completion = Completion::None;
        r.effects.clear();
        r.error = Some(ErrorOut::Persona {
            key: key.clone(),
            vars: vec![("name".to_owned(), name)],
        });
    }

    /// Adds the notice of a `SET` whose value is cut.
    fn with_truncation_notice(&self, answer: &mut Answer) {
        if let Answer::Results(rs) = answer
            && let Some(r) = rs.first_mut()
            && r.source == "session:set"
            && r.error.is_none()
            && let Some(Effect::Set { name, value } | Effect::SetLocal { name, value }) =
                r.effects.first()
            && let Some(s) = self.persona.setting(name)
            && let Some(notice) = value.as_ref().and_then(|v| self.truncation_notice(s, v))
        {
            r.notices.push(notice);
        }
    }

    /// The value of a `SET` statement as the parameter's type reads its tokens (quoting of
    /// lists, signs, `DEFAULT`), in place of the responder's plain reading.
    fn flatten_set(&self, answer: &mut Answer, st: &Statement) {
        let Answer::Results(results) = answer else {
            return;
        };
        let Some(r) = results.first_mut() else {
            return;
        };
        if r.source != "session:set" {
            return;
        }
        let Some(Effect::Set { name, value } | Effect::SetLocal { name, value }) =
            r.effects.first_mut()
        else {
            return;
        };
        let Some(s) = self.persona.setting(name) else {
            return;
        };
        let Some(check) = &s.check else {
            return;
        };
        let toks = &st.tokens;
        // `SET [SESSION | LOCAL] TIME ZONE x`, `… NAMES x`, `… SCHEMA x`, else what
        // follows `TO` or `=`.
        let word = |i: usize, w: &str| toks.get(i).is_some_and(|t| t.is_word(w));
        let keyword_form = (1..=2).find_map(|i| {
            if word(i, "time") && word(i + 1, "zone") {
                Some(i + 2)
            } else if (word(i, "names") || word(i, "schema"))
                && !word(i + 1, "to")
                && !toks.get(i + 1).is_some_and(|t| t.is_punct("="))
            {
                Some(i + 1)
            } else {
                None
            }
        });
        let from = match keyword_form {
            Some(i) => Some(i),
            None => toks
                .iter()
                .position(|t| t.is_word("to") || t.is_punct("="))
                .map(|i| i + 1),
        };
        let Some(rest) = from.and_then(|i| toks.get(i..)) else {
            return;
        };
        match guc::flatten(rest, check.kind) {
            Some(Flattened::Default) => *value = None,
            Some(Flattened::Value(v)) => *value = Some(v),
            Some(Flattened::TooMany) => {
                r.error = Some(ErrorOut::Persona {
                    key: guc::ONE_ARGUMENT.into(),
                    vars: vec![("name".into(), name.clone())],
                });
                r.effects.clear();
                r.completion = Completion::None;
            }
            None => {}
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
        self.record_rest(&reason).await;
        self.record_unexecuted();
        // What the client was lost to, not how reading it ended.
        let reason = self.gone.as_ref().map_or(reason, |g| g.end.clone());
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
        self.responded = true;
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
                    if let Some(notice) = self.truncation_notice(s, &v) {
                        self.startup_notices.push(notice);
                    }
                    let v = match self.checked_value(s, &v) {
                        Ok(v) => v,
                        Err((key, vars)) => {
                            startup_fail = Some((self.startup_key(&key), vars));
                            continue;
                        }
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
        // RESET and SET … TO DEFAULT go back to what the startup packet set.
        self.initial_settings.clone_from(&self.state.settings);
        if self.handler.admit(&self.conn) == Admission::TooManyConnections {
            return Err(self.fail("too_many_connections", &[]).await);
        }
        if let Some(c) = &persona.connection_slots
            && self.state.connection == ConnectionKind::Normal
            && let Some(max) = self.numeric_setting("max_connections")
        {
            self.slot = persona.slots.take(max);
            if self.slot.is_none() {
                return Err(self.fail(&c.full_error, &[]).await);
            }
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
            match rule.method {
                Method::Reject => "rejected_by_rule",
                Method::Gss => self.pick(&["gss_auth_failed", "auth_failed"]),
                Method::Sspi => self.pick(&["sspi_auth_failed", "auth_failed"]),
                Method::Oauth => self.pick(&["oauth_auth_failed", "auth_failed"]),
                _ => "auth_failed",
            }
            .into()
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
        // The last slots are kept for superusers.
        if self.slot.is_some()
            && let Some(c) = &persona.connection_slots
            && !persona.superusers.contains(&self.state.user)
            && let Some(max) = self.numeric_setting("max_connections")
            && let Some(reserved) = self.numeric_setting("superuser_reserved_connections")
            && max.saturating_sub(persona.slots.held()) < reserved
        {
            return Err(self.fail(&c.reserved_error, &[]).await);
        }
        // Only superusers and replication roles may start a WAL sender.
        if self.state.connection != ConnectionKind::Normal
            && let Some(r) = &persona.startup.replication
            && let Some(k) = &r.role_denied_error
            && !persona.superusers.contains(&self.state.user)
            && !r.roles.contains(&self.state.user)
        {
            let user = self.state.user.clone();
            return Err(self.fail(k, &[("user", user)]).await);
        }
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
        for notice in std::mem::take(&mut self.startup_notices) {
            self.out.fields(b'N', &notice);
        }
        for e in &persona.startup.parameter_status {
            let v = e.value.render(&|n, a| self.var(n, a, &[]));
            self.out.parameter_status(&e.name, &v);
            self.reported.insert(e.name.clone(), v);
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

    /// The value of a setting that counts something.
    fn numeric_setting(&self, name: &str) -> Option<u32> {
        let (_, value) = self.state.settings.get(name)?;
        value.parse().ok()
    }

    fn init_settings(&mut self) {
        let persona = self.persona.clone();
        let mut m = BTreeMap::new();
        for s in &persona.settings {
            let tpl = s.per_user.get(&self.state.user).unwrap_or(&s.value);
            let v = tpl.render(&|n, a| self.var(n, a, &[]));
            m.insert(s.name.to_ascii_lowercase(), (s.name.clone(), v));
        }
        if self.replication_physical
            && let Some(r) = &persona.startup.replication
        {
            for (name, value) in &r.physical_settings {
                if let Some((_, v)) = m.get_mut(&name.to_ascii_lowercase()) {
                    v.clone_from(value);
                }
            }
        }
        self.state.settings = m.clone();
        self.initial_settings = m;
        self.sync_transaction_settings();
    }

    /// Outside a block, `transaction_*` follows `default_transaction_*`.
    fn sync_transaction_settings(&mut self) {
        if self.persona.transactions.is_none() || self.state.transaction != TxStatus::Idle {
            return;
        }
        for suffix in TX_CHARACTERISTICS {
            let default = format!("default_transaction_{suffix}");
            let Some(v) = self.state.setting(&default).map(str::to_owned) else {
                continue;
            };
            if let Some((_, value)) = self
                .state
                .settings
                .get_mut(&format!("transaction_{suffix}"))
            {
                *value = v;
            }
        }
    }

    /// The error for changing a characteristic of a transaction that already ran a query.
    fn characteristic_error(&self, name: &str, value: &str) -> Option<String> {
        let t = self.persona.transactions.as_ref()?;
        if !self.queried || self.state.transaction != TxStatus::InBlock {
            return None;
        }
        let current = self.state.setting(name).unwrap_or_default();
        match name.to_ascii_lowercase().as_str() {
            "transaction_isolation" if !current.eq_ignore_ascii_case(value) => {
                Some(t.isolation_after_query.clone())
            }
            "transaction_read_only" if current == "on" && boolean(value) == Some(false) => {
                Some(t.read_write_after_query.clone())
            }
            "transaction_deferrable" => Some(t.deferrable_after_query.clone()),
            _ => None,
        }
    }

    /// The persona's refusal of a write in a read-only transaction, or of a statement that
    /// may not run in a block.
    fn transaction_refusal(&self, st: &Statement, unanswered: bool) -> Option<Answer> {
        let t = self.persona.transactions.as_ref()?;
        let rule = |key: &Option<String>, rules: &[crate::txmodes::StatementRule]| {
            let key = key.clone()?;
            let r = rules
                .iter()
                .filter(|r| r.unanswered == unanswered)
                .find(|r| r.matches(&st.tokens, &t.skip_words))?;
            Some((key, r.clone()))
        };
        let read_only = self.state.setting("transaction_read_only") == Some("on");
        let (key, refused) = read_only
            .then(|| rule(&t.read_only_error, &t.writes))
            .flatten()
            .or_else(|| {
                (!self.outside_block())
                    .then(|| rule(&t.in_block_error, &t.not_in_block))
                    .flatten()
            })?;
        let mut r = cursor_result("session:transaction_refusal");
        r.error = Some(ErrorOut::Persona {
            key,
            vars: vec![("command".into(), refused.command)],
        });
        // `SELECT f(…)`: the row is described before the function raises.
        let t = &st.tokens;
        if let (Some(column), Some(call)) = (refused.column, refused.call)
            && t.first().is_some_and(|w| w.is_word("select"))
            && t.get(1).is_some_and(|w| w.is_word(&call))
        {
            r.columns = Some(vec![FieldDesc {
                name: call,
                table_oid: 0,
                column: 0,
                type_oid: column.type_oid,
                type_size: column.type_size,
                type_modifier: -1,
                format: 0,
            }]);
        }
        Some(Answer::Results(vec![r]))
    }

    /// What `Parse` answers for a statement that only fails, or only reads a cursor's
    /// position, when it is executed: a refused write, a statement that may not run in a
    /// block, `WHERE CURRENT OF` (ext-refusals, ext-current-of).
    fn described_only(&self, st: &Statement) -> Option<Answer> {
        let positioned = self
            .persona
            .cursors
            .as_ref()
            .is_some_and(|c| c.current_of.is_some())
            && cursor::current_of(&st.tokens).is_some();
        let mut r = match self.transaction_refusal(st, false) {
            Some(Answer::Results(rs)) => rs.into_iter().next()?,
            _ if positioned => cursor_result("session:current_of"),
            _ => return None,
        };
        r.error = None;
        r.completion = Completion::None;
        r.param_types = Some(Vec::new());
        Some(Answer::Results(vec![r]))
    }

    /// The warning of `SET TRANSACTION` outside a block.
    fn set_transaction_notice(&self, st: &Statement) -> Option<Vec<(u8, String)>> {
        let t = &st.tokens;
        if !(t.first()?.is_word("set") && t.get(1)?.is_word("transaction") && self.outside_block())
        {
            return None;
        }
        let key = self
            .persona
            .transactions
            .as_ref()?
            .no_block_notice
            .as_ref()?;
        let spec = self.persona.errors.get(key)?;
        Some(self.render_spec(spec, &[]))
    }

    // -----------------------------------------------------------------------------------------
    // Authentication
    // -----------------------------------------------------------------------------------------

    /// Reads one authentication message. Anything but `p` is a protocol violation, reported
    /// with the SASL or password variant of the error.
    async fn read_auth(&mut self, sasl: bool) -> Flow<Vec<u8>> {
        if self.gone.is_some() {
            // No reply to this round can come: another message is a command sent behind the
            // login, not the answer.
            self.fill(1, Wait::Auth).await?;
            if self.rbuf.first() != Some(&b'p') {
                return Err(EndReason::ClientClosed);
            }
        }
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
        let ev = self.event(PgEventKind::Credential {
            credential,
            decision,
            verified,
        });
        // A password whose event was not kept is in no event: it is cut nowhere.
        if !self.handler.on_credential(&self.conn, &ev) {
            return;
        }
        let PgEventKind::Credential { credential, .. } = &ev.kind else {
            return;
        };
        match &credential.secret {
            CapturedSecret::Plaintext { password } => self.passwords.note(password.as_bytes()),
            CapturedSecret::PlaintextBytes { password } => self.passwords.note(password),
            CapturedSecret::Hash { value, .. } => self.passwords.note(value.as_bytes()),
            _ => {}
        }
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
            Method::Oauth => self.oauth().await,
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
        let failed = if code == 9 {
            "sspi_auth_failed"
        } else {
            "gss_auth_failed"
        };
        self.auth_oversize_error = self
            .persona
            .errors
            .contains_key(failed)
            .then(|| failed.to_owned());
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

    /// OAUTHBEARER (RFC 7628): the client's bearer token is captured. A client without one, or
    /// with a refused one, gets the persona's error result, and its acknowledgement is
    /// followed by the failure.
    async fn oauth(&mut self) -> Flow<Option<String>> {
        const MECHANISM: &str = "OAUTHBEARER";
        const ACKNOWLEDGE: &[u8] = &[0x01];
        let persona = self.persona.clone();
        let Some(cfg) = &persona.auth.oauth else {
            return Ok(None);
        };
        self.out.auth_sasl(&[MECHANISM]);
        self.flush().await?;
        self.auth_limit = cfg.max_token_bytes;
        let body = self.read_auth(true).await?;
        let (mech, data) = match parse_sasl_initial(&body) {
            Ok(x) => x,
            Err(e) => {
                self.anomaly(AnomalyKind::Malformed {
                    tag: b'p',
                    error: e,
                });
                let key = self.pick(&["scram_malformed", "protocol_violation"]);
                return Err(self.fail(key, &[]).await);
            }
        };
        let mech = String::from_utf8_lossy(&mech).into_owned();
        self.emit(PgEventKind::SaslNegotiation {
            offered: vec![MECHANISM.to_owned()],
            chosen: mech.clone(),
            cbind: None,
            binding_data: None,
            scram_username: None,
        });
        if mech != MECHANISM {
            return Err(self.fail("scram_invalid_mechanism", &[]).await);
        }
        let auth = data
            .as_deref()
            .and_then(parse_oauth_initial)
            .map(<[u8]>::to_vec);
        match auth {
            None => {
                self.anomaly(AnomalyKind::MalformedAuthResponse);
                return Ok(None);
            }
            // An empty value asks where to get a token: no credential yet.
            Some(v) if v.is_empty() => {}
            Some(v) => {
                // The scheme name is case-insensitive (RFC 6750).
                let token = match v.split_at_checked(7) {
                    Some((scheme, token)) if scheme.eq_ignore_ascii_case(b"Bearer ") => token,
                    _ => {
                        self.anomaly(AnomalyKind::MalformedAuthResponse);
                        v.as_slice()
                    }
                };
                let secret = match String::from_utf8(self.truncate(token)) {
                    Ok(password) => CapturedSecret::Plaintext { password },
                    Err(e) => CapturedSecret::PlaintextBytes {
                        password: e.into_bytes(),
                    },
                };
                let cred = self.credential("oauthbearer", secret);
                let decision = self.decide(&cred).await;
                self.record_credential(cred, decision.clone(), None);
                if let AuthDecision::Accept { principal } = decision {
                    return Ok(Some(principal));
                }
            }
        }
        let result = cfg.error_result.render(&|n, a| self.var(n, a, &[]));
        self.out.auth(11, result.as_bytes());
        self.flush().await?;
        let (tag, body) = self.read_message(Wait::Auth).await?;
        if tag != b'p' {
            self.anomaly(AnomalyKind::UnexpectedMessage {
                tag,
                state: "auth".into(),
            });
            let key = self.pick(&["sasl_unexpected_message", "protocol_violation"]);
            return Err(self.fail(key, &[("type", tag.to_string())]).await);
        }
        if body != ACKNOWLEDGE {
            self.anomaly(AnomalyKind::MalformedAuthResponse);
        }
        Ok(None)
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
            let a = match (&self.auth_oversize_error, &l.auth_oversized, tag) {
                (Some(k), _, b'p') => LimitAction::Error { error: k.clone() },
                (None, Some(a), b'p') => a.clone(),
                _ => l.oversized.clone(),
            };
            return Err(self.limit_action(&a).await);
        }
        let total = 1 + ulen as usize;
        self.fill(total, wait).await?;
        let msg = self.rbuf.split_to(total);
        self.handler.wait_for_room().await;
        Ok((tag, msg.get(5..).unwrap_or_default().to_vec()))
    }

    async fn ready(&mut self) -> Flow {
        self.multi_statement = false;
        // The implicit transaction of a query (or of a pipeline up to Sync) ends here: it
        // commits, and takes the cursors declared without WITH HOLD along.
        if self.state.transaction == TxStatus::Idle {
            self.commit_changes();
            self.sync_transaction_settings();
            if !self.cursors.is_empty() {
                self.end_block_cursors(true);
            }
        }
        for (n, v) in std::mem::take(&mut self.pending_status) {
            if self.persona.protocol.report_unchanged_settings {
                self.out.parameter_status(&n, &v);
                self.reported.insert(n, v);
                continue;
            }
            // Only a value other than the one the client was last told is reported.
            let current = self.state.setting(&n).map(str::to_owned).unwrap_or(v);
            if self.reported.get(&n) != Some(&current) {
                self.out.parameter_status(&n, &current);
                self.reported.insert(n, current);
            }
        }
        self.out.ready(self.state.transaction.byte());
        self.flush().await
    }

    async fn command_loop(&mut self) -> Flow<EndReason> {
        loop {
            let (tag, body) = self.read_message(Wait::Command).await?;
            // For a client that is gone only the end of the input ends the reading: there is
            // nobody left to close on.
            match self.one_message(tag, body).await {
                Ok(None) => {}
                Ok(Some(reason)) | Err(reason) => {
                    if self.gone.is_none() {
                        return Ok(reason);
                    }
                }
            }
        }
    }

    /// Serves one message; `Some`: the session ends.
    async fn one_message(&mut self, tag: u8, body: Vec<u8>) -> Flow<Option<EndReason>> {
        if self.gone.is_some() {
            // Nothing is skipped: every message is recorded.
            self.ignore_till_sync = false;
            match tag {
                b'd' => {
                    self.unserved_copy.extend_from_slice(&body);
                    return Ok(None);
                }
                b'c' | b'f' => {
                    self.end_unserved_copy().await;
                    return Ok(None);
                }
                _ => {}
            }
        }
        if self.ignore_till_sync && !matches!(tag, b'S' | b'X') {
            self.report_skipped(tag, &body);
            return Ok(None);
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
                    return Ok(Some(EndReason::FatalError { error: key.into() }));
                }
                if matches!(tag, b'P' | b'B' | b'D' | b'E' | b'C' | b'H') {
                    self.ignore_till_sync = true;
                    self.flush().await?;
                } else {
                    self.ready().await?;
                }
                return Ok(None);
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
                    return Ok(Some(EndReason::FatalError { error: k }));
                }
                if tag == b'F' {
                    self.ready().await?;
                } else {
                    self.ignore_till_sync = true;
                    self.flush().await?;
                }
                return Ok(None);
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
            Frontend::Terminate => return Ok(Some(EndReason::Terminate)),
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
                return Ok(Some(EndReason::FatalError {
                    error: "protocol_violation".into(),
                }));
            }
        }

        Ok(None)
    }

    // -----------------------------------------------------------------------------------------
    // Statements
    // -----------------------------------------------------------------------------------------

    fn statement(&self, text: &[u8]) -> (Statement, bool) {
        let mut toks = tokenize(text, &D, self.persona.limits.max_tokens);
        join_continued(text, &mut toks.tokens, &D);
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
        String::from_utf8_lossy(&found.redact(text.as_bytes(), &self.passwords)).into_owned()
    }

    /// Reports the passwords written in a query's text.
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

    /// Reports the passwords bound to a statement's placeholders, and those of the
    /// connection strings bound to any parameter.
    fn report_bound_secrets(&mut self, raw: &[u8], params: &[Option<Vec<u8>>]) {
        let found = self.secrets_in(raw);
        let mut seen = Vec::new();
        for s in &found.secrets {
            if seen.len() < MAX_STATEMENT_SECRETS
                && let Some(i) = s.param
                && !seen.contains(&i)
                && let Some(Some(value)) = params.get(i)
            {
                seen.push(i);
                self.report_secret(s, value);
            }
        }
        let others = params
            .iter()
            .enumerate()
            .filter(|(i, _)| !seen.contains(i))
            .filter_map(|(_, v)| v.as_ref());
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

    /// A message skipped up to the next `Sync`: nothing is answered, but the passwords it
    /// carries are still reported.
    fn report_skipped(&mut self, tag: u8, body: &[u8]) {
        match parse_frontend(tag, body, self.persona.limits.max_fields) {
            Ok(Frontend::Query(q)) => {
                self.report_secrets(&q);
                self.record_not_run(QueryPath::Simple, &q);
            }
            Ok(Frontend::Parse { name, query, .. }) => {
                self.report_secrets(&query);
                self.record_not_run(QueryPath::Parse, &query);
                self.last_parse = Some((name, query));
            }
            Ok(Frontend::Bind {
                statement, params, ..
            }) => {
                let raw = match (&self.last_parse, self.prepared.get(&statement)) {
                    (Some((name, query)), _) if *name == statement => Some(query.clone()),
                    (_, Some(p)) => Some(p.stmt.raw.clone().into_bytes()),
                    _ => None,
                };
                if let Some(raw) = raw {
                    self.report_bound_secrets(&raw, &params);
                }
            }
            _ => {}
        }
    }

    /// Each statement of `query`, recorded as received and not run.
    fn record_not_run(&mut self, path: QueryPath, query: &[u8]) {
        let toks = tokenize(query, &D, self.persona.limits.max_tokens);
        let spans = split_statements(query, &toks, &D);
        for span in spans.into_iter().take(self.persona.limits.max_statements) {
            let (st, _) = self.statement(query.get(span.text).unwrap_or_default());
            let c = self.classify(&st);
            self.record_statement(path, &st, c, StatementOutcome::NotRun);
        }
    }

    /// The session is over. What the client had sent behind its startup and the server does
    /// not serve is recorded: the messages already received, and, when the client is gone,
    /// those that arrive within the grace.
    async fn record_rest(&mut self, reason: &EndReason) {
        if !self.responded {
            return;
        }
        match reason {
            // The framing is broken, or the connection carries nothing else.
            EndReason::Oversized
            | EndReason::InputLimit
            | EndReason::TlsFailed { .. }
            | EndReason::CancelRequest => return,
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
        let _ = self.command_loop().await;
        self.record_partial();
        self.end_unserved_copy().await;
    }

    /// The statements a client that is gone parsed and never executed.
    fn record_unexecuted(&mut self) {
        let mut rest: Vec<_> = self.unexecuted.drain().map(|(_, v)| v).collect();
        rest.sort_unstable_by_key(|(order, _)| *order);
        for (_, st) in rest {
            let c = self.classify(&st);
            self.record_statement(QueryPath::Parse, &st, c, StatementOutcome::NotRun);
        }
    }

    /// The message a client that is gone did not finish.
    fn record_partial(&mut self) {
        let rest = std::mem::take(&mut self.rbuf);
        let Some(&tag) = rest.first() else {
            return;
        };
        self.anomaly(AnomalyKind::Malformed {
            tag,
            error: CodecError::InsufficientData,
        });
        let body = rest.get(5..).unwrap_or_default();
        let cstring = |b: &[u8]| b.iter().position(|&x| x == 0).unwrap_or(b.len());
        let (path, text) = match tag {
            b'Q' => (QueryPath::Simple, body.get(..cstring(body))),
            b'P' => {
                let query = body.get(cstring(body) + 1..);
                (QueryPath::Parse, query.and_then(|q| q.get(..cstring(q))))
            }
            b'd' => {
                self.unserved_copy.extend_from_slice(body);
                return;
            }
            _ => return,
        };
        if let Some(text) = text.filter(|t| !t.is_empty()) {
            self.report_secrets(text);
            self.record_not_run(path, text);
        }
    }

    /// Keeps the `COPY` data of a client that is gone.
    async fn end_unserved_copy(&mut self) {
        if self.unserved_copy.is_empty() {
            return;
        }
        let data = std::mem::take(&mut self.unserved_copy);
        self.upload_bytes(UploadOrigin::CopyIn, None, None, &data)
            .await;
    }

    fn report_secret(&mut self, s: &secrets::Secret, value: &[u8]) {
        let value = self.truncate(value);
        let secret = match (&s.scheme, String::from_utf8(value)) {
            (Some(scheme), v) => CapturedSecret::Hash {
                scheme: scheme.clone(),
                value: v.unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()),
            },
            (None, Ok(password)) => CapturedSecret::Plaintext { password },
            (None, Err(e)) => CapturedSecret::PlaintextBytes {
                password: e.into_bytes(),
            },
        };
        let mut cred = self.credential("postgres_statement", secret);
        if let Some(account) = &s.account {
            let max = self.persona.limits.max_event_bytes;
            cred.username = Some(crate::classify::truncate_str(account, max).to_owned());
        }
        self.record_credential(cred, AuthDecision::Reject, None);
    }

    /// Cuts the reported passwords out of the values a `Bind` or a miss reports.
    fn hide_params(&self, found: &secrets::Found, params: &mut [ParamValue]) {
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
                p.display = Some(String::from_utf8_lossy(&shown).into_owned());
                p.value = Some(shown);
            }
        }
    }

    /// A statement's text forms with passwords cut out, and what was cut.
    fn shown(&self, st: &Statement) -> Shown {
        let found = self.secrets_in(st.raw.as_bytes());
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
            found,
        }
    }

    /// The session state as a miss reports it.
    fn state_snapshot(&self) -> Box<SessionState> {
        let mut state = Box::new(self.state.clone());
        for (name, (_, value)) in &mut state.settings {
            if (name.ends_with("password") || name.ends_with("passwd"))
                && self.passwords.reports(value.as_bytes())
            {
                *value = secrets::REDACTED.into();
            }
        }
        state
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
            statement: statement
                .map(|s| crate::classify::truncate_str(&self.hidden(s), 1024).to_owned()),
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
        mut c: Classification,
        outcome: StatementOutcome,
    ) {
        self.stats.statements += 1;
        self.state.statements += 1;
        for cl in &c.classes {
            self.state.history.insert(*cl);
        }
        let shown = self.shown(st);
        let max_tokens = self.persona.limits.max_tokens;
        for value in &mut c.targets {
            if let Some(cut) = shown
                .found
                .cut_value(value, &D, max_tokens, &self.passwords)
            {
                *value = cut;
            }
        }
        let raw = self.truncate(shown.raw.as_bytes());
        let normalized =
            crate::classify::truncate_str(&shown.normalized, self.persona.limits.max_event_bytes)
                .to_owned();
        self.emit(PgEventKind::Statement {
            path,
            raw,
            normalized,
            classification: c,
            outcome,
        });
    }

    fn record_miss(&mut self, path: QueryPath, st: &Statement, mut params: Vec<ParamValue>) {
        self.stats.misses += 1;
        let max = self.persona.limits.max_event_bytes;
        let shown = self.shown(st);
        self.hide_params(&shown.found, &mut params);
        self.emit(PgEventKind::Miss {
            path,
            raw: self.truncate(shown.raw.as_bytes()),
            normalized: crate::classify::truncate_str(&shown.normalized, max).to_owned(),
            normalized_literals: crate::classify::truncate_str(&shown.normalized_literals, max)
                .to_owned(),
            params,
            session: self.state_snapshot(),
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
        // A physical replication connection takes replication commands and SHOW only.
        let replication = self
            .persona
            .startup
            .replication
            .as_ref()
            .filter(|r| r.physical_sql_error.is_some());
        let physical = self.state.connection == ConnectionKind::Physical && replication.is_some();
        if physical
            && let Some(r) = replication
            && !r.commands.is_empty()
            && let Some(first) = st.tokens.first()
            && !first.is_word("show")
            && !r
                .commands
                .iter()
                .any(|c| first.value.eq_ignore_ascii_case(c))
        {
            return Answer::Miss;
        }
        // The replication grammar is case-sensitive: `identify_system` is SQL.
        if self.state.connection != ConnectionKind::Normal
            && let Some(r) = &self.persona.startup.replication
        {
            let word: String = st
                .raw
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if r.commands.iter().any(|c| c.eq_ignore_ascii_case(&word))
                && word.bytes().any(|b| b.is_ascii_lowercase())
            {
                return Answer::Miss;
            }
        }
        if !whole && !physical && self.state.transaction != TxStatus::Failed {
            if path != QueryPath::Parse {
                if let Some(a) = self.transaction_refusal(st, false) {
                    return a;
                }
            } else if let Some(a) = self.described_only(st) {
                return a;
            }
        }
        if !whole && !physical {
            if let Some(a) = self.role_answer(path, st) {
                return self.with_set_local_notice(a, st);
            }
            if let Some(a) = self.cursor_answer(path, st, params).await {
                return a;
            }
        }
        let mut answer = match self.respond(path, st, whole, params).await {
            Some(a) => a,
            None => return Answer::Results(vec![canceled_result()]),
        };
        // Refusals that leave the statement to the responder first.
        if matches!(answer, Answer::Miss)
            && !whole
            && !physical
            && self.state.transaction != TxStatus::Failed
            && let Some(refusal) = self.transaction_refusal(st, true)
        {
            return refusal;
        }
        if physical
            && let Answer::Results(rs) = &answer
            && rs
                .iter()
                .any(|r| r.source.starts_with("session:") && r.source != "session:show")
        {
            return Answer::Miss;
        }
        if !whole
            && let Some(effect) = role_switch(&st.tokens)
            && let Answer::Results(rs) = &mut answer
            && let Some(r) = rs.first_mut()
            && r.error.is_none()
            && !r.effects.iter().any(is_role_effect)
        {
            r.effects.push(effect);
        }
        if !whole && path != QueryPath::Parse {
            self.flatten_set(&mut answer, st);
            self.with_truncation_notice(&mut answer);
            answer = self.with_set_local_notice(answer, st);
            self.refuse_value_list(&mut answer, st);
            if let Answer::Results(rs) = &mut answer
                && let Some(notice) = self.set_transaction_notice(st)
                && let Some(r) = rs.first_mut()
                && r.error.is_none()
            {
                r.notices.push(notice);
            }
            if self.state.transaction == TxStatus::InBlock && takes_snapshot(st) {
                self.queried = true;
            }
        }
        answer
    }

    fn with_set_local_notice(&self, mut answer: Answer, st: &Statement) -> Answer {
        if let Answer::Results(rs) = &mut answer
            && let Some(notice) = self.set_local_notice(st)
            && let Some(r) = rs.first_mut()
            && r.error.is_none()
        {
            r.notices.push(notice);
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

    /// `UPDATE` / `DELETE … WHERE CURRENT OF` by a superuser, from the engine's cursor.
    fn positioned(&mut self, path: QueryPath, st: &Statement) -> Option<Answer> {
        let persona = self.persona.clone();
        let cfg = persona.cursors.as_ref()?.current_of.as_ref()?;
        let c = cursor::current_of(&st.tokens)?;
        if path == QueryPath::Parse || !self.is_superuser() {
            return None;
        }
        let mut r = cursor_result("session:current_of");
        let failed = |key: &String| ErrorOut::Persona {
            key: key.clone(),
            vars: vec![
                ("name".into(), c.cursor.clone()),
                ("table".into(), c.table.clone()),
            ],
        };
        // The relation and the assigned columns are looked up before the cursor.
        if let Some(error) = unknown_name(cfg, &c, st) {
            r.error = Some(error);
            return Some(Answer::Results(vec![r]));
        }
        let Some(open) = self.cursors.get(&c.cursor) else {
            r.error = Some(failed(&cfg.missing_error));
            return Some(Answer::Results(vec![r]));
        };
        if open.held
            && let Some(key) = &cfg.held_error
        {
            r.error = Some(failed(key));
            return Some(Answer::Results(vec![r]));
        }
        let query = tokenize(open.query.as_bytes(), &D, self.persona.limits.max_tokens);
        match cursor::scanned_table(&query.tokens) {
            // Another table: whether it exists at all is the responder's knowledge.
            Some((table, _)) if table != c.table => return None,
            Some((table, sorted))
                if sorted.as_ref().is_none_or(|column| {
                    cfg.indexed
                        .get(&table)
                        .is_some_and(|columns| columns.contains(column))
                }) =>
            {
                let current = open.pos.checked_sub(1).and_then(|i| open.rows.get(i));
                if let Some(row) = current {
                    let row = (table, row.clone());
                    let gone = self.tx.deleted.contains(&row);
                    let (tag, of_gone) = if c.delete {
                        (&cfg.delete_tag, &cfg.gone_delete_tag)
                    } else {
                        (&cfg.update_tag, &cfg.gone_update_tag)
                    };
                    let tag = of_gone.as_ref().filter(|_| gone).unwrap_or(tag);
                    r.completion = Completion::Tag(tag.clone());
                    if c.delete && !gone && self.tx.deleted.len() < MAX_DELETED_ROWS {
                        self.tx.deleted.push(row);
                    }
                } else {
                    r.error = Some(failed(&cfg.not_positioned_error));
                }
            }
            _ => r.error = Some(failed(&cfg.not_updatable_error)),
        }
        Some(Answer::Results(vec![r]))
    }

    /// A plain query of `pg_cursors`, from the engine's cursors.
    fn cursor_view(&self, path: QueryPath, st: &Statement) -> Option<Answer> {
        let view = self.persona.cursors.as_ref()?.view.as_ref()?;
        let q = cursor::view_query(&st.tokens)?;
        // (name, statement, holdable, binary, scrollable, created)
        let mut rows: Vec<(String, String, bool, bool, bool, i128)> = self
            .cursors
            .iter()
            .map(|(n, c)| {
                (
                    n.clone(),
                    c.statement.clone(),
                    c.hold,
                    c.binary,
                    c.scroll,
                    c.created,
                )
            })
            .collect();
        rows.sort_by(|a, b| a.5.cmp(&b.5).then_with(|| a.0.cmp(&b.0)));
        // The extended protocol's own unnamed portal is a cursor of the view.
        if path != QueryPath::Simple {
            let now = self
                .env
                .now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| i128::try_from(d.as_nanos()).unwrap_or(0));
            rows.push((String::new(), st.raw.clone(), false, false, false, now));
        }
        if let Some(name) = &q.name {
            rows.retain(|row| row.0 == *name);
        }
        let time = |nanos: i128| {
            crate::template::render_time(
                nanos,
                &view.time_format,
                self.persona.clock.utc_offset_minutes,
            )
            .unwrap_or_default()
        };
        let cell = |row: &(String, String, bool, bool, bool, i128), column: &str| {
            let flag = |b: bool| if b { "t" } else { "f" }.to_owned();
            match column {
                "name" => row.0.clone(),
                "statement" => row.1.clone(),
                "is_holdable" => flag(row.2),
                "is_binary" => flag(row.3),
                "is_scrollable" => flag(row.4),
                _ => time(row.5),
            }
        };
        let mut r = cursor_result("session:pg_cursors");
        let value = |text: String| Cell::Value {
            text: text.into_bytes(),
            binary: None,
        };
        let described =
            |name: &str, table_oid: u32, column: i16, type_oid: u32, size: i16| FieldDesc {
                name: name.to_owned(),
                table_oid,
                column,
                type_oid,
                type_size: size,
                type_modifier: -1,
                format: 0,
            };
        match &q.columns {
            None => {
                // `count(*)` is an int8.
                r.columns = Some(vec![described("count", 0, 0, 20, 8)]);
                r.rows = vec![vec![value(rows.len().to_string())]];
            }
            Some(names) => {
                let all: Vec<String> = view.columns.iter().map(|c| c.name.clone()).collect();
                let names = if names.is_empty() { &all } else { names };
                let mut columns = Vec::new();
                for name in names {
                    let (i, c) = view
                        .columns
                        .iter()
                        .enumerate()
                        .find(|(_, c)| c.name == *name)?;
                    let number = i16::try_from(i + 1).unwrap_or(0);
                    columns.push(described(
                        &c.name,
                        view.table_oid,
                        number,
                        c.type_oid,
                        c.type_size,
                    ));
                }
                if let Some((by, descending)) = &q.order {
                    rows.sort_by_key(|row| cell(row, by));
                    if *descending {
                        rows.reverse();
                    }
                }
                r.rows = rows
                    .iter()
                    .map(|row| names.iter().map(|n| value(cell(row, n))).collect())
                    .collect();
                r.columns = Some(columns);
            }
        }
        r.completion = Completion::Tag(format!("SELECT {}", r.rows.len()));
        Some(Answer::Results(vec![r]))
    }

    /// Answers `DECLARE`, `FETCH`, `MOVE` and `CLOSE` when the persona keeps cursors.
    async fn cursor_answer(
        &mut self,
        path: QueryPath,
        st: &Statement,
        params: Option<BoundParams<'_>>,
    ) -> Option<Answer> {
        let cfg = self.persona.cursors.clone()?;
        // What the parser refuses, it refuses in a failed block too.
        if st
            .tokens
            .first()
            .is_some_and(|t| ["fetch", "move", "close"].iter().any(|w| t.is_word(w)))
        {
            let toks = tokenize(st.raw.as_bytes(), &D, self.persona.limits.max_tokens);
            if let Some(at) = cursor::fault(&toks.tokens) {
                let mut r = cursor_result("session:syntax_error");
                r.error = Some(ErrorOut::Persona {
                    key: match at {
                        crate::txmodes::ModeError::At(_) => "syntax_error",
                        crate::txmodes::ModeError::End => "syntax_error_end",
                    }
                    .into(),
                    vars: crate::txmodes::syntax_vars(&st.raw, &toks.tokens, at),
                });
                return Some(Answer::Results(vec![r]));
            }
        }
        // In a failed block every statement but the transaction verbs fails: the responder
        // gives that answer.
        if self.state.transaction == TxStatus::Failed {
            return None;
        }
        if let Some(answer) = self.positioned(path, st) {
            return Some(answer);
        }
        if let Some(answer) = self.cursor_view(path, st) {
            return Some(answer);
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
                // The grammar allows only a query after FOR.
                let query = st.raw.get(d.query_start..).unwrap_or_default();
                if let Some(k) = &cfg.not_query_error
                    && !d.is_query
                {
                    let position = st
                        .raw
                        .get(..d.query_start)
                        .map_or(0, |p| p.chars().count())
                        .saturating_add(1);
                    let token = st
                        .raw
                        .get(d.query_start..d.query_token_end)
                        .unwrap_or_default()
                        .to_owned();
                    let mut r = cursor_result("session:cursor");
                    r.error = Some(ErrorOut::Persona {
                        key: k.clone(),
                        vars: vec![
                            ("name".into(), d.name.clone()),
                            ("token".into(), token),
                            ("position".into(), position.to_string()),
                        ],
                    });
                    return Some(Answer::Results(vec![r]));
                }
                if path == QueryPath::Parse {
                    return Some(Answer::Results(vec![ok]));
                }
                if self.cursors.contains_key(&d.name) {
                    return Some(error(&cfg.exists_error, &d.name));
                }
                if !d.hold
                    && self.outside_block()
                    && let Some(k) = &cfg.no_transaction_error
                {
                    return Some(error(k, &d.name));
                }
                if self.cursors.len() >= cfg.max_cursors {
                    self.anomaly(AnomalyKind::TooManyPrepared);
                    let key = self.pick(&["too_many_prepared", "protocol_violation"]);
                    return Some(error(key, &d.name));
                }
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
                self.declaring = Some(
                    crate::classify::truncate_str(&st.raw, self.persona.limits.max_event_bytes)
                        .to_owned(),
                );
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
                    scroll: d.scroll.unwrap_or_else(|| {
                        cfg.scroll_by_default && {
                            let max = self.persona.limits.max_tokens;
                            cursor::reads_backward(
                                &tokenize(inner.raw.as_bytes(), &D, max).tokens,
                                &cfg.forward_only_views,
                            )
                        }
                    }),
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
                if !c.scroll
                    && let Some(v) = cursor::scroll_violation(direction, c.pos, c.rows.len(), fetch)
                {
                    let key = match (v, &cfg.rewind_error) {
                        (cursor::Violation::Rewind, Some(k)) => k,
                        _ => &cfg.no_scroll_error,
                    };
                    return Some(error(key, &name));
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
                            let key = cfg.close_missing_error.as_ref();
                            return Some(error(key.unwrap_or(&cfg.missing_error), n));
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
                let query = self.hidden(&c.query);
                self.state.cursors.insert(
                    name.to_owned(),
                    CursorInfo {
                        query,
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
            c.held = true;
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
        // Without a block, SET LOCAL changes nothing.
        if local && self.outside_block() {
            return;
        }
        let before: SavedRoles = (
            self.state.effective_user().to_owned(),
            self.state.session_user_name().to_owned(),
            self.state.role.clone(),
        );
        self.tx.roles_before.get_or_insert_with(|| before.clone());
        if local {
            self.tx.roles_local.get_or_insert(before);
        } else {
            // A session-level change survives the block's end.
            self.tx.roles_local = None;
        }
        self.switch_roles(current, session, role);
    }

    /// No block is open: neither an explicit one nor that of a multi-statement query.
    fn outside_block(&self) -> bool {
        self.state.transaction == TxStatus::Idle && !self.multi_statement
    }

    /// Answers a role switch itself when the persona says which roles exist.
    fn role_answer(&mut self, path: QueryPath, st: &Statement) -> Option<Answer> {
        let sw = self.persona.roles.switching.clone()?;
        if self.state.transaction == TxStatus::Failed {
            return None;
        }
        let effect = role_switch(&st.tokens)?;
        let is_reset = st.tokens.first().is_some_and(|t| t.is_word("reset"));
        let superuser = |u: &str| self.persona.superusers.iter().any(|s| s == u);
        let exists = |u: &str| sw.roles.iter().any(|r| r == u);
        let refused = match &effect {
            Effect::SetRole { role: Some(r), .. } => {
                let who = self.state.session_user_name();
                if !exists(r) {
                    Some((&sw.unknown_error, r))
                } else if superuser(who)
                    || r == who
                    || sw.members.get(who).is_some_and(|m| m.contains(r))
                {
                    None
                } else {
                    Some((&sw.set_role_denied_error, r))
                }
            }
            Effect::SetSessionAuthorization { user: Some(u), .. } => {
                let authenticated = self.state.user.as_str();
                if !exists(u) {
                    Some((&sw.unknown_error, u))
                } else if superuser(authenticated) || u == authenticated {
                    None
                } else {
                    Some((&sw.authorization_denied_error, u))
                }
            }
            _ => None,
        };
        let mut r = cursor_result("session:role");
        r.completion = Completion::Tag(if is_reset {
            sw.reset_tag.clone()
        } else {
            sw.set_tag.clone()
        });
        if path != QueryPath::Parse {
            match refused {
                Some((key, name)) => {
                    r.completion = Completion::None;
                    r.error = Some(ErrorOut::Persona {
                        key: key.clone(),
                        vars: vec![("name".into(), name.clone())],
                    });
                }
                None => r.effects.push(effect),
            }
        }
        Some(Answer::Results(vec![r]))
    }

    /// The notice a `SET LOCAL` outside a block gets.
    fn set_local_notice(&self, st: &Statement) -> Option<Vec<(u8, String)>> {
        let t = &st.tokens;
        if !(t.first()?.is_word("set") && t.get(1)?.is_word("local") && self.outside_block()) {
            return None;
        }
        let spec = self.persona.errors.get("set_local_no_transaction")?;
        Some(self.render_spec(spec, &[]))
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
        if hi == 0 || self.gone.is_some() {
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

    /// The persona's error for a query the product's parser refuses before running
    /// anything: key and variables.
    fn syntax_problem(&self, query: &[u8]) -> Option<(String, Vec<(&'static str, String)>)> {
        let standard = self.state.setting("standard_conforming_strings") != Some("off");
        let found = scan::check(query, standard)?;
        self.problem_error(found, query)
    }

    /// The persona's error for a statement that nothing answers and that stops short or
    /// holds a token that cannot be there: the statement is `span` of `query`.
    fn short_statement(
        &self,
        query: &[u8],
        span: std::ops::Range<usize>,
        st: &Statement,
    ) -> Option<(String, Vec<(&'static str, String)>)> {
        let found = match scan::stops_short(&st.tokens)? {
            scan::Short::At(i) => {
                let token = st.tokens.get(i)?;
                scan::Found {
                    problem: scan::Problem::Syntax,
                    start: span.start.saturating_add(token.span.start),
                    end: span.start.saturating_add(token.span.end),
                }
            }
            // What follows the statement is where the parser gives up: a `;`, or the end.
            scan::Short::End => {
                let rest = query.get(span.end..).unwrap_or_default();
                match rest.iter().position(|b| !b.is_ascii_whitespace()) {
                    Some(i) if rest.get(i) == Some(&b';') => scan::Found {
                        problem: scan::Problem::Syntax,
                        start: span.end + i,
                        end: span.end + i + 1,
                    },
                    _ => scan::Found {
                        problem: scan::Problem::EndOfInput,
                        start: query.len(),
                        end: query.len(),
                    },
                }
            }
        };
        self.problem_error(found, query)
    }

    fn problem_error(
        &self,
        found: scan::Found,
        query: &[u8],
    ) -> Option<(String, Vec<(&'static str, String)>)> {
        let key = found.problem.key();
        if !self.persona.errors.contains_key(key) {
            return None;
        }
        let mut vars = found.vars(query, self.persona.limits.max_event_bytes);
        let position = vars.pop()?.1;
        let token = vars.pop()?.1;
        Some((
            key.to_owned(),
            vec![("token", token), ("position", position)],
        ))
    }

    async fn simple_query(&mut self, q: Vec<u8>) -> Flow {
        // Before anything is answered: statements after a failing one are never reached.
        self.report_secrets(&q);
        // The whole text is parsed before its first statement runs.
        if let Some((key, vars)) = self.syntax_problem(&q) {
            let (st, _) = self.statement(&q);
            let c = self.classify(&st);
            self.embedded_uploads(&st).await;
            let outcome = if self.gone.is_some() {
                StatementOutcome::NotRun
            } else {
                self.pace().await;
                self.put_error(&key, &vars);
                self.on_error();
                StatementOutcome::Answered {
                    source: "syntax".into(),
                    error: true,
                }
            };
            self.record_statement(QueryPath::Simple, &st, c, outcome);
            return Ok(());
        }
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
        self.multi_statement = spans.len() > 1;
        if spans.len() > 1 && self.gone.is_none() {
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
        // Set once a statement stops the query: those behind it are recorded, not run.
        let mut stopped = false;
        let mut end = None;
        for span in spans {
            let text = q.get(span.text.clone()).unwrap_or_default();
            let (st, partial) = self.statement(text);
            if partial {
                self.anomaly(AnomalyKind::PartialTokenisation);
            }
            let c = self.classify(&st);
            self.embedded_uploads(&st).await;
            if stopped || self.gone.is_some() {
                self.record_statement(QueryPath::Simple, &st, c, StatementOutcome::NotRun);
                continue;
            }
            self.pace().await;
            match self.ask(QueryPath::Simple, &st, false, None).await {
                Answer::Miss => {
                    self.record_miss(QueryPath::Simple, &st, Vec::new());
                    self.record_statement(QueryPath::Simple, &st, c, StatementOutcome::Miss);
                    match self.short_statement(&q, span.text.clone(), &st) {
                        Some((key, vars)) => {
                            self.put_error(&key, &vars);
                            self.on_error();
                        }
                        None => self.miss_error(Some(&st)),
                    }
                    stopped = true;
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
                    stopped = error || fatal.is_some();
                    end = fatal;
                }
            }
        }
        end.map_or(Ok(()), Err)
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

    /// An error: a block fails and the transaction's changes are undone at once.
    fn on_error(&mut self) {
        match self.state.transaction {
            TxStatus::InBlock => {
                self.state.transaction = TxStatus::Failed;
                self.abort_changes();
            }
            TxStatus::Idle => self.abort_changes(),
            TxStatus::Failed => {}
        }
    }

    /// Records the value of setting `key` (lower case) before it changes.
    fn remember_setting(&mut self, key: &str, local: bool) {
        let current = self.state.settings.get(key).cloned();
        self.tx
            .before
            .entry(key.to_owned())
            .or_insert_with(|| current.clone());
        if local {
            self.tx.local.entry(key.to_owned()).or_insert(current);
        } else {
            self.tx.local.remove(key);
        }
    }

    fn restore_setting(&mut self, key: &str, value: Option<(String, String)>) {
        match value {
            Some((name, value)) => {
                let report = self.persona.setting(&name).is_some_and(|s| s.report);
                if self.state.setting(&name) != Some(value.as_str()) {
                    self.set_setting(&name, report, value);
                }
            }
            // A custom setting stays defined, and empty.
            None if key.contains('.') => self.set_setting(key, false, String::new()),
            None => {
                self.state.settings.remove(key);
            }
        }
    }

    fn commit_changes(&mut self) {
        let tx = std::mem::take(&mut self.tx);
        for (k, v) in tx.local {
            self.restore_setting(&k, v);
        }
        if let Some((current, session, role)) = tx.roles_local {
            self.switch_roles(current, session, role);
        }
    }

    fn abort_changes(&mut self) {
        let tx = std::mem::take(&mut self.tx);
        for (k, v) in tx.before {
            self.restore_setting(&k, v);
        }
        if let Some((current, session, role)) = tx.roles_before {
            self.switch_roles(current, session, role);
        }
    }

    /// Checks effects; returns the error to send instead of the result, if any.
    fn check_effects(&self, effects: &[Effect]) -> Option<ErrorOut> {
        for e in effects {
            if let Effect::TransactionModes {
                isolation,
                read_only,
                deferrable,
                session: false,
            } = e
            {
                let named = [
                    ("transaction_isolation", isolation.clone()),
                    ("transaction_read_only", read_only.map(on_off)),
                    ("transaction_deferrable", deferrable.map(on_off)),
                ];
                for (name, value) in named {
                    if let Some(v) = value
                        && let Some(key) = self.characteristic_error(name, &v)
                    {
                        return Some(ErrorOut::Persona {
                            key,
                            vars: vec![("name".into(), name.into())],
                        });
                    }
                }
            }
            if let Effect::Set { name, value } | Effect::SetLocal { name, value } = e {
                if let Some(v) = value
                    && let Some(key) = self.characteristic_error(name, v)
                {
                    return Some(ErrorOut::Persona {
                        key,
                        vars: vec![("name".into(), name.clone())],
                    });
                }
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
                        if let Some(v) = value
                            && let Err((key, vars)) = self.checked_value(s, v)
                        {
                            return Some(ErrorOut::Persona { key, vars });
                        }
                        if value.is_none()
                            && let Some(key) = s.check.as_ref().and_then(|c| c.reset_error.clone())
                        {
                            return Some(ErrorOut::Persona {
                                key,
                                vars: vec![("name".into(), s.name.clone())],
                            });
                        }
                    }
                }
            }
        }
        None
    }

    fn apply_effects(&mut self, effects: &[Effect]) {
        // What `AND CHAIN` carries over, read before the block ends.
        let chained: Vec<(String, String)> = if effects.contains(&Effect::Chain) {
            TX_CHARACTERISTICS
                .iter()
                .filter_map(|s| {
                    let name = format!("transaction_{s}");
                    let v = self.state.setting(&name)?.to_owned();
                    Some((name, v))
                })
                .collect()
        } else {
            Vec::new()
        };
        for e in effects {
            match e {
                Effect::Begin => {
                    self.state.transaction = TxStatus::InBlock;
                    self.queried = false;
                }
                Effect::Chain => {
                    self.state.transaction = TxStatus::InBlock;
                    self.queried = false;
                    for (name, v) in &chained {
                        if let Some(s) = self.persona.setting(name).cloned() {
                            self.remember_setting(name, true);
                            self.set_setting(&s.name, s.report, v.clone());
                        }
                    }
                }
                Effect::TransactionModes {
                    isolation,
                    read_only,
                    deferrable,
                    session,
                } => {
                    if !*session && self.state.transaction == TxStatus::Idle {
                        continue;
                    }
                    let prefix = if *session {
                        "default_transaction_"
                    } else {
                        "transaction_"
                    };
                    let values = [
                        isolation.clone(),
                        read_only.map(on_off),
                        deferrable.map(on_off),
                    ];
                    for (suffix, value) in TX_CHARACTERISTICS.iter().zip(values) {
                        let name = format!("{prefix}{suffix}");
                        if let Some(v) = value
                            && let Some(s) = self.persona.setting(&name).cloned()
                        {
                            self.remember_setting(&name, !*session);
                            self.set_setting(&s.name, s.report, v);
                        }
                    }
                }
                Effect::Commit | Effect::Rollback => {
                    self.queried = false;
                    self.state.transaction = TxStatus::Idle;
                    if matches!(e, Effect::Commit) {
                        self.commit_changes();
                    } else {
                        self.abort_changes();
                    }
                    self.end_block_cursors(matches!(e, Effect::Commit));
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
                    let statement = self
                        .declaring
                        .take()
                        .unwrap_or_else(|| format!("DECLARE {name} CURSOR FOR {query}"));
                    let created = self
                        .env
                        .now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_or(0, |d| i128::try_from(d.as_nanos()).unwrap_or(0));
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
                            held: false,
                            statement,
                            created,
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
                Effect::Set { name, value } | Effect::SetLocal { name, value } => {
                    let local = matches!(e, Effect::SetLocal { .. });
                    // Outside a block, SET LOCAL changes nothing.
                    if local && self.outside_block() {
                        continue;
                    }
                    let Some(s) = self.persona.setting(name).cloned() else {
                        if self.persona.custom_settings && name.contains('.') {
                            let lower = name.to_ascii_lowercase();
                            let v = value.clone().unwrap_or_default();
                            self.remember_setting(&lower, local);
                            self.set_setting(&lower, false, v);
                        }
                        continue;
                    };
                    let key = s.name.to_ascii_lowercase();
                    let v = match value {
                        Some(v) => self.checked_value(&s, v).unwrap_or_else(|_| v.clone()),
                        None => self
                            .initial_settings
                            .get(&key)
                            .map(|(_, v)| v.clone())
                            .unwrap_or_default(),
                    };
                    self.remember_setting(&key, local);
                    self.set_setting(&s.name, s.report, v);
                }
                Effect::NoticesAfterDescription => {}
                Effect::ResetAll => {
                    let roles = self.persona.roles.clone();
                    let follows_role = |n: &str| {
                        roles
                            .role_setting
                            .iter()
                            .chain(&roles.session_setting)
                            .chain(&roles.follow_role)
                            .any(|r| r.eq_ignore_ascii_case(n))
                    };
                    let all: Vec<(String, (String, String))> = self
                        .initial_settings
                        .iter()
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect();
                    for (key, (n, v)) in all {
                        // RESET ALL leaves alone the role, the session authorization and the
                        // characteristics of the transaction.
                        let of_transaction = TX_CHARACTERISTICS
                            .iter()
                            .any(|c| n.eq_ignore_ascii_case(&format!("transaction_{c}")));
                        if follows_role(&n)
                            || of_transaction
                            || self.state.setting(&n) == Some(v.as_str())
                        {
                            continue;
                        }
                        let report = self.persona.setting(&n).is_some_and(|s| s.report);
                        self.remember_setting(&key, false);
                        self.set_setting(&n, report, v);
                    }
                }
            }
        }
        self.sync_transaction_settings();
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
        let lower = name.to_ascii_lowercase();
        let secret = lower.ends_with("password") || lower.ends_with("passwd");
        if secret && !value.is_empty() && !self.passwords.reports(value.as_bytes()) {
            let password = String::from_utf8_lossy(&self.truncate(value.as_bytes())).into_owned();
            let cred =
                self.credential("postgres_statement", CapturedSecret::Plaintext { password });
            self.record_credential(cred, AuthDecision::Reject, None);
        }
        let shown = if secret && self.passwords.reports(value.as_bytes()) {
            secrets::REDACTED
        } else {
            crate::classify::truncate_str(&value, self.persona.limits.max_event_bytes)
        };
        self.emit(PgEventKind::SettingChanged {
            name: name.to_owned(),
            value: shown.to_owned(),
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
        let late_notices = r.effects.contains(&Effect::NoticesAfterDescription);
        if !late_notices {
            self.send_notices(&r);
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
                None => {
                    self.out.row_description(cols, &fmt);
                    if late_notices {
                        self.send_notices(&r);
                    }
                }
                Some((_, max_rows, portal)) => {
                    if late_notices {
                        self.send_notices(&r);
                    }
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

    fn send_notices(&mut self, r: &StatementResult) {
        for n in &r.notices {
            self.out.fields(b'N', n);
        }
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
        // Before anything may refuse it.
        self.report_secrets(&query);
        self.last_parse = Some((name.clone(), query.clone()));
        if self.gone.is_some() {
            self.parse_unserved(name, &query, client_types).await;
            return Ok(());
        }
        if !name.is_empty() && self.prepared.contains_key(&name) {
            return self.ext_error("prepared_exists", &[("name", sname)]).await;
        }
        if !name.is_empty() && self.prepared.len() >= self.persona.limits.max_prepared {
            self.anomaly(AnomalyKind::TooManyPrepared);
            let key = self.pick(&["too_many_prepared", "protocol_violation"]);
            return self.ext_error(key, &[("name", sname)]).await;
        }
        if let Some((key, vars)) = self.syntax_problem(&query) {
            let (st, _) = self.statement(&query);
            let c = self.classify(&st);
            self.embedded_uploads(&st).await;
            self.record_statement(
                QueryPath::Parse,
                &st,
                c,
                StatementOutcome::Answered {
                    source: "syntax".into(),
                    error: true,
                },
            );
            return self.ext_error(&key, &vars).await;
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
                let span = spans.first().map_or(0..query.len(), |s| s.text.clone());
                if let Some((key, vars)) = self.short_statement(&query, span, &st) {
                    return self.ext_error(&key, &vars).await;
                }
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
                query: crate::classify::truncate_str(
                    &self.hidden(&st.raw),
                    self.persona.limits.max_event_bytes,
                )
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

    /// `Parse` of a client that is gone: recorded, and kept so that the values it binds to it
    /// can be.
    async fn parse_unserved(&mut self, name: Vec<u8>, query: &[u8], client_types: Vec<u32>) {
        let (st, _) = self.statement(query);
        self.embedded_uploads(&st).await;
        let st = Arc::new(st);
        let max = self.persona.limits.max_prepared;
        // Recorded once: when executed, or at the end. One that cannot be kept for that is
        // recorded now.
        if self.prepared.len() < max && self.unexecuted.len() < max {
            self.parsed_unserved = self.parsed_unserved.saturating_add(1);
            self.unexecuted
                .insert(Arc::as_ptr(&st).addr(), (self.parsed_unserved, st.clone()));
        } else {
            let c = self.classify(&st);
            self.record_statement(QueryPath::Parse, &st, c, StatementOutcome::NotRun);
        }
        if self.prepared.len() < max {
            let default = self.persona.protocol.default_param_type;
            let n = client_types.len().max(st.param_count());
            let param_types = (0..n)
                .map(|i| match client_types.get(i).copied() {
                    Some(t) if t != 0 => t,
                    _ => default,
                })
                .collect();
            self.prepared.insert(
                name,
                Prepared {
                    stmt: st,
                    param_types,
                    columns: None,
                },
            );
        }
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
        // Before anything may refuse it.
        self.report_bound_secrets(stmt.raw.as_bytes(), &params);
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
        let found = self.secrets_in(stmt.raw.as_bytes());
        let mut values = self.param_values(&params, &param_formats, &types);
        self.hide_params(&found, &mut values);
        self.emit(PgEventKind::Bound {
            portal: pname.clone(),
            statement: sname.clone(),
            params: values,
            result_formats: result_formats.clone(),
        });
        let min = self.handler.classifier().min_embedded_binary();
        let passwords = found.bound_params();
        for (i, v) in params.iter().enumerate() {
            // A password is reported as a credential, not stored as a file.
            if let Some(v) = v
                && v.len() >= min
                && !passwords.contains(&i)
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
        if self.gone.is_some() {
            if let Some(stmt) = self.portals.get(&portal).map(|p| p.stmt.clone()) {
                self.unexecuted.remove(&Arc::as_ptr(&stmt).addr());
                let c = self.classify(&stmt);
                self.record_statement(QueryPath::Execute, &stmt, c, StatementOutcome::NotRun);
            }
            return Ok(());
        }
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
        if self.gone.is_some() {
            self.emit(PgEventKind::FunctionCall {
                oid,
                args: values,
                answered: false,
            });
            return Ok(());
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

/// The characteristics a transaction has, as the suffixes of their setting names.
const TX_CHARACTERISTICS: [&str; 3] = ["isolation", "read_only", "deferrable"];

/// Whether a statement of a block fixes the block's isolation level (anything that reads
/// the database; not transaction control, `SET`, `SHOW` or `RESET`).
fn takes_snapshot(st: &Statement) -> bool {
    st.tokens.first().is_some_and(|t| {
        ![
            "set", "show", "reset", "begin", "start", "commit", "end", "rollback", "abort",
        ]
        .iter()
        .any(|w| t.is_word(w))
    })
}

fn on_off(b: bool) -> String {
    if b { "on" } else { "off" }.to_owned()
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

/// The refusal of a positioned statement that names a relation or a column the persona does
/// not list. System catalogs and other schemas are left to the responder.
fn unknown_name(
    cfg: &crate::persona::CurrentOfConfig,
    c: &cursor::CurrentOf,
    st: &Statement,
) -> Option<ErrorOut> {
    let public = c.schema.as_deref().is_none_or(|s| s == "public");
    if cfg.relations.is_empty() || !public || c.table.starts_with("pg_") {
        return None;
    }
    let position = |i: usize| {
        let at = st.tokens.get(i).map_or(st.raw.len(), |t| t.span.start);
        let chars = st.raw.get(..at).map_or(0, |s| s.chars().count());
        chars.saturating_add(1).to_string()
    };
    let error = |key: &Option<String>, vars: Vec<(String, String)>| {
        key.clone().map(|key| ErrorOut::Persona { key, vars })
    };
    let Some(columns) = cfg.relations.get(&c.table) else {
        let (key, name) = match &c.schema {
            Some(schema) => (
                &cfg.no_qualified_relation_error,
                format!("{schema}.{}", c.table),
            ),
            None => (&cfg.no_relation_error, c.table.clone()),
        };
        return error(
            key,
            vec![
                ("name".into(), name),
                ("position".into(), position(c.table_at)),
            ],
        );
    };
    // Every table has these besides its own.
    const SYSTEM: [&str; 6] = ["tableoid", "xmin", "cmin", "xmax", "cmax", "ctid"];
    let (name, at) = c
        .assigned
        .iter()
        .find(|(n, _)| !columns.contains(n) && !SYSTEM.contains(&n.as_str()))?;
    error(
        &cfg.no_column_error,
        vec![
            ("name".into(), name.clone()),
            ("table".into(), c.table.clone()),
            ("position".into(), position(*at)),
        ],
    )
}

fn split_rows(mut rows: Rows, n: usize) -> (Rows, Rows) {
    let later = rows.split_off(n.min(rows.len()));
    (rows, later)
}

/// The words of the `options` startup option: separated by blanks, a backslash keeping the
/// character that follows it (a blank or a backslash) as part of the word.
fn option_words(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut word: Option<String> = None;
    let mut escaped = false;
    for c in s.chars() {
        if !escaped && crate::guc::is_c_space(c) {
            out.extend(word.take());
            continue;
        }
        let word = word.get_or_insert_default();
        if !escaped && c == '\\' {
            escaped = true;
        } else {
            escaped = false;
            word.push(c);
        }
    }
    out.extend(word);
    out
}

/// `-c name=value` and `--name=value` pairs of the `options` startup option.
fn parse_options(s: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut words = option_words(s).into_iter();
    while let Some(w) = words.next() {
        let pair = if w == "-c" {
            words.next()
        } else {
            w.strip_prefix("--")
                .or_else(|| w.strip_prefix("-c"))
                .map(str::to_owned)
        };
        if let Some((k, v)) = pair.as_deref().and_then(|p| p.split_once('=')) {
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
    fn options_words_keep_escaped_characters() {
        assert_eq!(option_words(r"  a\ b\\c   d\"), vec![r"a b\c", "d"]);
        assert_eq!(option_words(r"\ "), vec![" "]);
        assert_eq!(option_words("\t \n"), Vec::<String>::new());
        assert_eq!(
            parse_options(r"-c search_path=a\ b,C -c application_name=x\\"),
            vec![
                ("search_path".to_owned(), "a b,C".to_owned()),
                ("application_name".to_owned(), r"x\".to_owned()),
            ]
        );
    }

    proptest::proptest! {
        #[test]
        fn no_options_string_panics(s in "\\PC{0,200}") {
            let words: usize = option_words(&s).iter().map(String::len).sum();
            proptest::prop_assert!(words <= s.len());
            proptest::prop_assert!(parse_options(&s).len() <= s.len());
        }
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
