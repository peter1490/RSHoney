//! Telemetry of the PostgreSQL service: engine events become typed rsh-core events, and
//! uploaded bytes go to the session's recording.
//!
//! | Engine event | Event |
//! |---|---|
//! | `client_startup` | `rshoney.db` `StartupMessage`: options in order, application name, database, protocol version; the raw packet stored (client fingerprint material) |
//! | `encryption_request`, `cancel_request`, `protocol_negotiated` | `rshoney.db` (`SSLRequest`, `GSSENCRequest`, `DirectTLS`, `CancelRequest`, `NegotiateProtocolVersion`) |
//! | `credential` | `rshoney.credential` (+ method, SASL negotiation, channel binding, verification) |
//! | `statement` | `rshoney.command` (interface `sql`, classes, outcome, answer basis) |
//! | `bound`, `function_call` | `rshoney.db` `Bind` (parameters) / `rshoney.command` (fast path) |
//! | `upload` | `rshoney.file` (COPY FROM STDIN data, large literals, bound or function data) |
//! | `anomaly` | `rshoney.anomaly` |
//!
//! The TLS event comes from the handshake capture, captured statements from the responder,
//! the session summary from the node.

use std::collections::BTreeMap;
use std::sync::Arc;

use parking_lot::Mutex;
use rsh_base::{AuthDecision, BoxFuture, CapturedCredential, CapturedSecret, ConnInfo};
use rsh_core::event::{ArtifactOrigin, DatabaseDetail};
use rsh_proto_postgres::{
    EncryptionRequest, ParamValue, PgEvent, PgEventKind, SinkError, StatementOutcome, UploadMeta,
    UploadOutcome, UploadSink, UploadWriter,
};
use rsh_recorder::BodyRole;
use serde_json::{Map, Value, json};
use tokio::sync::mpsc;

use super::responder::{SOURCE_ACTOR, SOURCE_CAPTURED, SOURCE_LIMIT};
use rsh_proto_postgres::sqltok::{self, Dialect, TokenKind};

use super::sqlcommon::{
    BodyCapture, FileFacts, Item, MAX_EVENT_ITEMS, MAX_SECRET_CANDIDATES, SecretGuard,
    StoredObject, anomaly_event, cap, command_event, count_request, database_event, file_event,
    hex_capped, json_text, label, lossy, store_bytes,
};
use crate::events::Basis;
use crate::services::SessionCtx;
use crate::shared::access;
use crate::shared::redact::{
    SQL_TOKENS, Written, all_connection_passwords, mark_left_in, past_reader_limit,
    past_reader_limit_of_value,
};
use crate::shared::text::bounded_json;
use rsh_proto_mysql::secrets::Secret;

/// `system` of the database events and service of the credential events (the engine's
/// [`rsh_proto_postgres::SERVICE`]: persona accounts list it).
pub const SYSTEM: &str = rsh_proto_postgres::SERVICE;
/// Longest JSON of a SCRAM channel-binding flag (the binding name is client input).
const MAX_FLAG_JSON: usize = 256;
/// Most passwords of one request reported past the engine's reader, and the bytes of each.
const MAX_PAST_LIMIT: usize = 256;
const MAX_PAST_LIMIT_BYTES: usize = 4096;

/// Stored uploads waiting for the engine event that reports them, by upload index.
#[derive(Debug, Default)]
pub struct UploadSlots {
    stored: Mutex<BTreeMap<u32, Option<StoredObject>>>,
}

impl UploadSlots {
    fn put(&self, index: u32, s: Option<StoredObject>) {
        let mut m = self.stored.lock();
        // Bounded: the engine reports each upload right after finishing it.
        while m.len() >= 16 {
            m.pop_first();
        }
        m.insert(index, s);
    }

    fn take(&self, index: u32) -> Option<StoredObject> {
        self.stored.lock().remove(&index).flatten()
    }
}

/// The upload sink of one session: bytes go to the recording.
pub struct RecorderSink {
    pub(super) ctx: SessionCtx,
    pub(super) slots: Arc<UploadSlots>,
}

struct RecorderWriter {
    body: BodyCapture,
    index: u32,
    slots: Arc<UploadSlots>,
}

fn origin_label<T: serde::Serialize>(o: &T) -> String {
    label(o, "origin")
}

impl UploadSink for RecorderSink {
    fn open<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        meta: &'a UploadMeta,
    ) -> BoxFuture<'a, Result<Box<dyn UploadWriter>, SinkError>> {
        Box::pin(async move {
            let name = format!(
                "postgres-upload:{}:{}",
                origin_label(&meta.origin),
                meta.label.as_deref().unwrap_or("")
            );
            let body = BodyCapture::open(&self.ctx, &access::escaped(&name)).await;
            Ok(Box::new(RecorderWriter {
                body,
                index: meta.index,
                slots: self.slots.clone(),
            }) as Box<dyn UploadWriter>)
        })
    }
}

impl UploadWriter for RecorderWriter {
    fn write<'a>(&'a mut self, chunk: &'a [u8]) -> BoxFuture<'a, Result<(), SinkError>> {
        Box::pin(async move {
            self.body.write(chunk).await;
            Ok(())
        })
    }

    fn finish(
        self: Box<Self>,
        _outcome: UploadOutcome,
    ) -> BoxFuture<'static, Result<(), SinkError>> {
        Box::pin(async move {
            let RecorderWriter { body, index, slots } = *self;
            let stored = body.finish().await;
            slots.put(index, stored);
            Ok(())
        })
    }
}

/// Turns one session's engine events into events.
pub struct Translator {
    ctx: SessionCtx,
    guard: SecretGuard,
    slots: Arc<UploadSlots>,
    method: Option<String>,
    sasl: Map<String, Value>,
    sequence: u64,
    /// The engine said that what follows is not served.
    unanswered: bool,
    /// Longest statement or value of an engine event (the persona's `max_event_bytes`).
    text_limit: usize,
}

fn db(command: &str) -> DatabaseDetail {
    DatabaseDetail {
        system: Some(SYSTEM.to_owned()),
        command: Some(command.to_owned()),
        ..DatabaseDetail::default()
    }
}

fn params_json(guard: &SecretGuard, params: &[ParamValue]) -> Value {
    Value::Array(
        params
            .iter()
            .take(MAX_EVENT_ITEMS)
            .map(|p| match &p.display {
                Some(d) => json!({"binary": p.binary, "value": guard.text(&cap(d, 1024))}),
                None => json!({"binary": p.binary, "value": null}),
            })
            .collect(),
    )
}

fn basis_of(outcome: &StatementOutcome) -> (Basis, Option<String>) {
    match outcome {
        StatementOutcome::Miss | StatementOutcome::NotRun => (Basis::Degraded, None),
        StatementOutcome::Answered { source, .. } => {
            let basis = if source.starts_with(SOURCE_CAPTURED) || source == SOURCE_LIMIT {
                Basis::Class
            } else if source.starts_with(SOURCE_ACTOR) {
                Basis::Synthetic
            } else {
                Basis::Exact
            };
            (basis, Some(cap(source, 256)))
        }
    }
}

impl Translator {
    /// A translator for one session.
    pub fn new(ctx: SessionCtx, guard: SecretGuard, slots: Arc<UploadSlots>) -> Self {
        Self {
            ctx,
            guard,
            slots,
            method: None,
            sasl: Map::new(),
            sequence: 0,
            unanswered: false,
            text_limit: usize::MAX,
        }
    }

    /// Where the engine cuts the statements and values of its events.
    #[must_use]
    pub fn engine_text_limit(mut self, bytes: usize) -> Self {
        self.text_limit = bytes;
        self
    }

    /// Runs until the queue closes.
    pub async fn run(mut self, mut rx: mpsc::Receiver<Item<PgEvent>>) {
        while let Some(item) = rx.recv().await {
            match item {
                Item::Ready(e) => self.ctx.emitter.emit(*e).await,
                Item::Engine(e) => Box::pin(self.handle(e)).await,
            }
        }
    }

    /// The statement with account passwords in string literals redacted.
    fn scrub(&self, sql: String) -> String {
        let toks = sqltok::tokenize(
            sql.as_bytes(),
            &Dialect::POSTGRES,
            MAX_SECRET_CANDIDATES.saturating_mul(64),
        );
        let literals = toks
            .tokens
            .into_iter()
            .filter(|t| t.kind == TokenKind::String)
            .map(|t| (t.span, t.value));
        self.guard.scrub_sql(&sql, literals).unwrap_or(sql)
    }

    /// Reports the passwords the engine's connection-string reader does not reach (it stops
    /// at 64 per string), one credential each, as the engine reports the others: they are
    /// then cut from the events like them.
    async fn report_past_limit(&mut self, text: &[u8], found: Vec<Secret>) {
        // A text the engine cut may end inside a password: that one is not reported.
        let cut = text.len().saturating_add(4) > self.text_limit;
        for s in found
            .into_iter()
            .filter(|s| !(cut && s.at.iter().any(|r| r.end >= text.len())))
            .filter(|s| s.is_written() && !s.value.is_empty())
            .take(MAX_PAST_LIMIT)
        {
            let mut value = s.value;
            value.truncate(MAX_PAST_LIMIT_BYTES);
            let secret = match (s.scheme, String::from_utf8(value)) {
                (Some(scheme), v) => CapturedSecret::Hash {
                    scheme,
                    value: v.unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()),
                },
                (None, Ok(password)) => CapturedSecret::Plaintext { password },
                (None, Err(e)) => CapturedSecret::PlaintextBytes {
                    password: e.into_bytes(),
                },
            };
            let credential = CapturedCredential {
                mechanism: "postgres_statement".into(),
                username: s.account.map(|a| cap(&a, 256)),
                domain: None,
                workstation: None,
                secret,
            };
            let mut extra = Map::new();
            extra.insert("past_reader_limit".into(), json!(true));
            let ev =
                self.guard
                    .event_with(&self.ctx, &credential, Some(&AuthDecision::Reject), extra);
            self.ctx.emitter.emit(ev).await;
        }
    }

    async fn emit_db(&self, d: DatabaseDetail) {
        let e = database_event(&self.ctx, d);
        self.ctx.emitter.emit(e).await;
    }

    async fn handle(&mut self, e: PgEvent) {
        match e.kind {
            PgEventKind::ClientStartup {
                major,
                minor,
                params,
                raw,
            } => {
                let guard = &self.guard;
                let get = |n: &str| {
                    params
                        .iter()
                        .find(|p| p.name.eq_ignore_ascii_case(n))
                        .map(|p| guard.text(&cap(&p.value, 256)))
                };
                let mut d = db("StartupMessage");
                d.client_version = Some(format!("{major}.{minor}"));
                d.application_name = get("application_name");
                d.database = get("database").or_else(|| get("user"));
                d.extra.insert(
                    "startup_params".into(),
                    Value::Array(
                        params
                            .iter()
                            .take(MAX_EVENT_ITEMS)
                            .map(|p| json!([cap(&p.name, 256), guard.text(&cap(&p.value, 1024))]))
                            .collect(),
                    ),
                );
                if let Some(u) = get("user") {
                    d.extra.insert("user".into(), json!(u));
                }
                if let Some(enc) = get("client_encoding") {
                    d.extra.insert("client_encoding".into(), json!(enc));
                }
                // The packet has no field for a password; what a client typed into another
                // one is marked, as a SQL Server login record is.
                let holds = guard.auth().contains_password(&raw)
                    || !all_connection_passwords(&raw).0.secrets.is_empty();
                if let Some(s) = store_bytes(
                    &self.ctx,
                    BodyRole::Other,
                    &access::label("postgres-startup-packet", holds),
                    "application/octet-stream",
                    &raw,
                )
                .await
                {
                    let mut object = serde_json::to_value(s.object_ref()).unwrap_or(Value::Null);
                    if holds && let Some(o) = object.as_object_mut() {
                        o.insert("access".into(), "credential".into());
                    }
                    d.extra.insert("startup_packet".into(), object);
                }
                self.emit_db(d).await;
            }
            PgEventKind::EncryptionRequest { request, answer } => {
                let command = match request {
                    EncryptionRequest::Ssl => "SSLRequest",
                    EncryptionRequest::GssEnc => "GSSENCRequest",
                    EncryptionRequest::DirectTls => "DirectTLS",
                };
                let mut d = db(command);
                if answer != 0 {
                    d.extra
                        .insert("answer".into(), json!(char::from(answer).to_string()));
                }
                self.emit_db(d).await;
            }
            PgEventKind::CancelRequest { pid, secret } => {
                let mut d = db("CancelRequest");
                d.extra.insert("pid".into(), json!(pid));
                d.extra
                    .insert("secret".into(), json!(hex_capped(&secret, 256)));
                self.emit_db(d).await;
            }
            PgEventKind::ProtocolNegotiated {
                requested_minor,
                offered_minor,
                unrecognised,
            } => {
                let mut d = db("NegotiateProtocolVersion");
                d.extra
                    .insert("requested_minor".into(), json!(requested_minor));
                d.extra.insert("offered_minor".into(), json!(offered_minor));
                d.extra.insert(
                    "unrecognised".into(),
                    json!(
                        unrecognised
                            .iter()
                            .take(MAX_EVENT_ITEMS)
                            .map(|u| cap(u, 256))
                            .collect::<Vec<_>>()
                    ),
                );
                self.emit_db(d).await;
            }
            PgEventKind::AuthMethod { method, rule } => {
                self.method = Some(label(&method, "method"));
                if let Some(r) = rule {
                    self.sasl.insert("auth_rule".into(), json!(r));
                }
            }
            PgEventKind::SaslNegotiation {
                offered,
                chosen,
                cbind,
                binding_data,
                scram_username,
            } => {
                self.sasl.insert("sasl_offered".into(), json!(offered));
                self.sasl
                    .insert("sasl_mechanism".into(), json!(cap(&chosen, 64)));
                if let Some(c) = cbind {
                    self.sasl.insert(
                        "channel_binding_flag".into(),
                        bounded_json(&c, MAX_FLAG_JSON),
                    );
                }
                if let Some(b) = binding_data {
                    self.sasl
                        .insert("channel_binding_data".into(), json!(hex_capped(&b, 128)));
                }
                if let Some(u) = scram_username {
                    self.sasl
                        .insert("scram_username".into(), json!(cap(&u, 256)));
                }
            }
            PgEventKind::Credential {
                credential,
                decision,
                verified,
            } => {
                let mut extra = std::mem::take(&mut self.sasl);
                if let Some(m) = &self.method {
                    extra.insert("auth_method".into(), json!(m));
                }
                if let Some(v) = verified {
                    extra.insert("verified".into(), json!(v));
                }
                // A login that was not served was not judged either.
                let decision = (!self.unanswered).then_some(&decision);
                if self.unanswered {
                    extra.insert("answered".into(), json!(false));
                }
                let ev = self
                    .guard
                    .event_with(&self.ctx, &credential, decision, extra);
                self.ctx.emitter.emit(ev).await;
            }
            PgEventKind::Unanswered { .. } => self.unanswered = true,
            PgEventKind::Statement {
                path,
                raw,
                normalized,
                classification,
                outcome,
            } => {
                count_request(&self.ctx);
                let (basis, route) = basis_of(&outcome);
                let basis = (!matches!(outcome, StatementOutcome::NotRun)).then_some(basis);
                let past = past_reader_limit(&rsh_proto_mysql::sqltok::Dialect::POSTGRES, &raw);
                let past_the_limit = !past.is_empty();
                self.report_past_limit(&raw, past).await;
                let mut raw = lossy(&raw);
                let mut normalized = normalized;
                let mut classification = classification;
                if past_the_limit {
                    // The engine cut what it reported itself; the rest is cut here.
                    let dialect = &rsh_proto_mysql::sqltok::Dialect::POSTGRES;
                    let written = Written::in_statement(dialect, raw.as_bytes(), SQL_TOKENS);
                    let reported = self.ctx.emitter.reported();
                    for target in &mut classification.targets {
                        *target = written.value(target, reported).into_owned();
                    }
                    normalized = written.statement(&normalized, reported).into_owned();
                    raw = written.statement(&raw, reported).into_owned();
                }
                let raw = self.scrub(raw);
                let normalized = self.scrub(normalized);
                let mut extra = Map::new();
                extra.insert("protocol".into(), json!(SYSTEM));
                extra.insert("path".into(), json!(label(&path, "path")));
                extra.insert("normalized".into(), json!(cap(&normalized, 4096)));
                extra.insert(
                    "classes".into(),
                    json!(
                        classification
                            .classes
                            .iter()
                            .map(|c| label(c, "class"))
                            .collect::<Vec<_>>()
                    ),
                );
                if !classification.targets.is_empty() {
                    extra.insert(
                        "targets".into(),
                        json!(
                            classification
                                .targets
                                .iter()
                                .take(MAX_EVENT_ITEMS)
                                .map(|t| self.guard.text(&cap(t, 1024)))
                                .collect::<Vec<_>>()
                        ),
                    );
                }
                match &outcome {
                    StatementOutcome::Miss => {
                        extra.insert("outcome".into(), json!("miss"));
                    }
                    StatementOutcome::Answered { error, .. } => {
                        extra.insert("outcome".into(), json!("answered"));
                        extra.insert("error".into(), json!(error));
                    }
                    StatementOutcome::NotRun => {
                        extra.insert("outcome".into(), json!("not_run"));
                        extra.insert("answered".into(), json!(false));
                    }
                }
                mark_left_in(
                    &mut extra,
                    &raw,
                    |text| {
                        let dialect = &rsh_proto_mysql::sqltok::Dialect::POSTGRES;
                        Written::in_statement(dialect, text, SQL_TOKENS)
                    },
                    self.ctx.emitter.reported(),
                );
                let ev = command_event(
                    &self.ctx,
                    self.sequence,
                    raw,
                    basis,
                    route.as_deref(),
                    extra,
                );
                self.sequence = self.sequence.saturating_add(1);
                self.ctx.emitter.emit(ev).await;
            }
            PgEventKind::Bound {
                portal,
                statement,
                mut params,
                result_formats,
            } => {
                for param in &mut params {
                    let Some(value) = &param.value else { continue };
                    let past = past_reader_limit_of_value(value);
                    if past.is_empty() {
                        continue;
                    }
                    self.report_past_limit(value, past).await;
                    let cut = all_connection_passwords(value)
                        .0
                        .redact(value, self.ctx.emitter.reported());
                    param.display = Some(String::from_utf8_lossy(&cut).into_owned());
                    param.value = Some(cut);
                }
                if params.is_empty() {
                    return;
                }
                let mut d = db("Bind");
                if self.unanswered {
                    d.extra.insert("answered".into(), json!(false));
                }
                d.extra.insert("portal".into(), json!(cap(&portal, 256)));
                d.extra
                    .insert("prepared".into(), json!(cap(&statement, 256)));
                d.extra
                    .insert("params".into(), params_json(&self.guard, &params));
                d.extra.insert(
                    "result_formats".into(),
                    json!(
                        result_formats
                            .iter()
                            .take(MAX_EVENT_ITEMS)
                            .collect::<Vec<_>>()
                    ),
                );
                self.emit_db(d).await;
            }
            PgEventKind::FunctionCall {
                oid,
                args,
                answered,
            } => {
                count_request(&self.ctx);
                let mut extra = Map::new();
                extra.insert("protocol".into(), json!(SYSTEM));
                extra.insert("path".into(), json!("function_call"));
                extra.insert("oid".into(), json!(oid));
                extra.insert("args".into(), params_json(&self.guard, &args));
                let (outcome, basis) = if self.unanswered {
                    extra.insert("answered".into(), json!(false));
                    ("not_run", None)
                } else if answered {
                    ("answered", Some(Basis::Exact))
                } else {
                    ("miss", Some(Basis::Degraded))
                };
                extra.insert("outcome".into(), json!(outcome));
                let ev = command_event(
                    &self.ctx,
                    self.sequence,
                    format!("FunctionCall {oid}"),
                    basis,
                    None,
                    extra,
                );
                self.sequence = self.sequence.saturating_add(1);
                self.ctx.emitter.emit(ev).await;
            }
            PgEventKind::Upload {
                meta,
                outcome,
                sink_error,
            } => {
                let stored = self.slots.take(meta.index);
                let mut extra = Map::new();
                extra.insert("upload_origin".into(), json!(origin_label(&meta.origin)));
                extra.insert("index".into(), json!(meta.index));
                if let Some(s) = &meta.statement {
                    let s = cap(s, 1024);
                    let s = self.scrub(s);
                    extra.insert("statement".into(), json!(s));
                }
                extra.insert("complete".into(), json!(outcome.complete));
                extra.insert("cut".into(), json!(outcome.truncated));
                if let Some(e) = sink_error {
                    extra.insert("sink_error".into(), json!(cap(&e, 256)));
                }
                let ev = file_event(
                    &self.ctx,
                    SYSTEM,
                    ArtifactOrigin::Upload,
                    FileFacts {
                        name: meta.label.as_deref().map(|l| cap(l, 1024)),
                        stored,
                        sha256: Some(outcome.sha256.clone()),
                        size: outcome.size,
                        extra,
                    },
                );
                self.ctx.emitter.emit(ev).await;
            }
            PgEventKind::Anomaly { kind } => {
                let code = label(&kind, "anomaly");
                let ev = anomaly_event(&self.ctx, SYSTEM, &code, &json_text(&kind));
                self.ctx.emitter.emit(ev).await;
            }
            PgEventKind::Timeout { state } => {
                let ev = anomaly_event(
                    &self.ctx,
                    SYSTEM,
                    "timeout",
                    &format!("{} timeout", cap(&state, 64)),
                );
                self.ctx.emitter.emit(ev).await;
            }
            // Reported elsewhere (TLS capture, credential, summary) or carrying nothing new.
            PgEventKind::SessionStart { .. }
            | PgEventKind::TlsUpgrade { .. }
            | PgEventKind::LoginComplete { .. }
            | PgEventKind::Miss { .. }
            | PgEventKind::Prepared { .. }
            | PgEventKind::SettingChanged { .. }
            | PgEventKind::UploadStart { .. }
            | PgEventKind::SessionEnd { .. } => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answer_basis_by_source() {
        let a = |s: &str| StatementOutcome::Answered {
            source: s.into(),
            error: false,
        };
        assert_eq!(basis_of(&a("version")).0, Basis::Exact);
        assert_eq!(basis_of(&a("session:set")).0, Basis::Exact);
        assert_eq!(basis_of(&a("captured:program")).0, Basis::Class);
        assert_eq!(basis_of(&a("actor-state:create")).0, Basis::Synthetic);
        assert_eq!(basis_of(&a(SOURCE_LIMIT)).0, Basis::Class);
        assert_eq!(basis_of(&StatementOutcome::Miss).0, Basis::Degraded);
    }

    #[test]
    fn upload_slots_are_bounded() {
        let s = UploadSlots::default();
        for i in 0..40 {
            s.put(
                i,
                Some(StoredObject {
                    sha256: format!("{i}"),
                    size: 1,
                    truncated: false,
                }),
            );
        }
        assert!(s.stored.lock().len() <= 16);
        assert!(s.take(39).is_some());
        assert!(s.take(0).is_none());
    }
}
