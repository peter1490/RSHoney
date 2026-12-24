//! Telemetry of the MySQL service: engine events become typed rsh-core events, and uploaded
//! bytes go to the session's recording.
//!
//! | Engine event | Event |
//! |---|---|
//! | `client_hello` | `rshoney.db` `HandshakeResponse`: user, database, plugin, capabilities (names, unadvertised bits), charset, max packet, connection attributes in order, driver, filler and trailing bytes; the raw packet stored (client fingerprint material) |
//! | `ssl_request` | `rshoney.db` `SSLRequest` (capabilities, charset, accepted) |
//! | `credential` | `rshoney.credential` (+ plugin, rule, client plugin, switch, public-key request, password path, verification); one per login attempt: what the client sent for another plugin before a switch is `initial_response` on it (plugin, kind, verification, challenge; the secret a restricted object) |
//! | `statement` | `rshoney.command` (interface `sql`, classes, parameters, outcome, answer basis) |
//! | `command` | `rshoney.db` (`COM_INIT_DB`, `COM_PING`, `COM_STATISTICS`, …) |
//! | `change_user` | `rshoney.db` `COM_CHANGE_USER` |
//! | `file_request` | `rshoney.db` `LocalInfileRequest` (the path the client asked to send, refused; no file is requested) |
//! | `upload` | `rshoney.file` (statement literals, long data, parameters) |
//! | `anomaly`, `timeout` | `rshoney.anomaly` |
//!
//! The TLS event comes from the handshake capture, captured statements from the responder,
//! the session summary from the node.

use std::collections::BTreeMap;
use std::sync::Arc;

use parking_lot::Mutex;
use rsh_base::{BoxFuture, CapturedSecret, ConnInfo};
use rsh_core::event::{ArtifactOrigin, DatabaseDetail};
use rsh_proto_mysql::codec::BinParam;
use rsh_proto_mysql::sqltok::{self, Dialect, TokenKind};
use rsh_proto_mysql::{
    Attribute, InitialResponse, MyEvent, MyEventKind, SinkError, StatementOutcome, UploadMeta,
    UploadOutcome, UploadSink, UploadWriter,
};
use rsh_recorder::BodyRole;
use serde_json::{Map, Value, json};
use tokio::sync::mpsc;

use super::responder::{SOURCE_CAPTURED, SOURCE_LIMIT};
use super::sqlcommon::{
    BodyCapture, FileFacts, Item, MAX_EVENT_ITEMS, MAX_SECRET_CANDIDATES, SecretGuard,
    StoredObject, anomaly_event, cap, command_event, count_request, database_event, file_event,
    json_text, label, lossy, store_bytes,
};
use crate::events::Basis;
use crate::services::SessionCtx;
use crate::shared::access;
use crate::shared::redact::{SQL_TOKENS, Written, mark_left_in};
use crate::shared::text::bounded_json;

fn read_written(text: &[u8]) -> Written {
    Written::in_statement(&Dialect::MYSQL, text, SQL_TOKENS)
}

/// `system` of the database events and service of the credential events (the engine's
/// [`rsh_proto_mysql::SERVICE`]: persona accounts list it).
pub const SYSTEM: &str = rsh_proto_mysql::SERVICE;
/// Longest JSON of how a password arrived, in an event.
const MAX_PATH_JSON: usize = 256;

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

impl UploadSink for RecorderSink {
    fn open<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        meta: &'a UploadMeta,
    ) -> BoxFuture<'a, Result<Box<dyn UploadWriter>, SinkError>> {
        Box::pin(async move {
            let name = format!(
                "mysql-upload:{}:{}",
                label(&meta.origin, "origin"),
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

fn db(command: &str) -> DatabaseDetail {
    DatabaseDetail {
        system: Some(SYSTEM.to_owned()),
        command: Some(command.to_owned()),
        ..DatabaseDetail::default()
    }
}

/// The protocol name of an engine command (`ping` → `COM_PING`; unknown codes as reported).
fn command_name(engine: &str) -> String {
    let name = cap(engine, 64);
    if name.starts_with("command_0x") {
        name
    } else {
        format!("COM_{}", name.to_ascii_uppercase())
    }
}

fn basis_of(outcome: &StatementOutcome) -> (Basis, Option<String>) {
    match outcome {
        StatementOutcome::Miss | StatementOutcome::NotRun => (Basis::Degraded, None),
        StatementOutcome::Refused { error } => (Basis::Class, Some(cap(error, 256))),
        StatementOutcome::Answered { source, .. } => {
            let basis = if source.starts_with(SOURCE_CAPTURED) || source == SOURCE_LIMIT {
                Basis::Class
            } else {
                Basis::Exact
            };
            (basis, Some(cap(source, 256)))
        }
    }
}

/// Turns one session's engine events into events.
pub struct Translator {
    ctx: SessionCtx,
    guard: SecretGuard,
    slots: Arc<UploadSlots>,
    auth: Map<String, Value>,
    sequence: u64,
    /// The engine said that what follows is not served.
    unanswered: bool,
}

impl Translator {
    /// A translator for one session.
    pub fn new(ctx: SessionCtx, guard: SecretGuard, slots: Arc<UploadSlots>) -> Self {
        Self {
            ctx,
            guard,
            slots,
            auth: Map::new(),
            sequence: 0,
            unanswered: false,
        }
    }

    /// Runs until the queue closes.
    pub async fn run(mut self, mut rx: mpsc::Receiver<Item<MyEvent>>) {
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
            &Dialect::MYSQL,
            MAX_SECRET_CANDIDATES.saturating_mul(64),
        );
        let literals = toks
            .tokens
            .into_iter()
            .filter(|t| t.kind == TokenKind::String)
            .map(|t| (t.span, t.value));
        self.guard.scrub_sql(&sql, literals).unwrap_or(sql)
    }

    fn params_json(&self, params: &[BinParam]) -> Value {
        Value::Array(
            params
                .iter()
                .take(MAX_EVENT_ITEMS)
                .map(|p| {
                    json!({
                        "name": p.name.as_deref().map(|n| cap(n, 256)),
                        "type": p.type_code,
                        "value": p.display.as_deref().map(|d| self.guard.text(&cap(d, 1024))),
                    })
                })
                .collect(),
        )
    }

    fn attributes_json(&self, attrs: &[Attribute]) -> Value {
        Value::Array(
            attrs
                .iter()
                .take(MAX_EVENT_ITEMS)
                .map(|a| json!([cap(&a.name, 256), self.guard.text(&cap(&a.value, 1024))]))
                .collect(),
        )
    }

    async fn emit_db(&self, d: DatabaseDetail) {
        let e = database_event(&self.ctx, d);
        self.ctx.emitter.emit(e).await;
    }

    /// What the client sent for another plugin before it was asked to switch: the plugin
    /// and the verdict in the credential event, the secret a restricted object of the
    /// recording (a password of the persona is not stored at all).
    async fn initial_response(&self, first: &InitialResponse) -> Value {
        let secret = &first.credential.secret;
        // Reported by this event: cut wherever else it is written.
        self.ctx.emitter.reported().note(secret);
        let plugin = self.guard.text(&cap(&first.credential.mechanism, 128));
        let redacted = self.guard.reveals_password(secret);
        let (mut out, bytes) = initial_summary(first, plugin, redacted);
        if let Some(bytes) = bytes
            && let Some(s) = store_bytes(
                &self.ctx,
                BodyRole::Other,
                &access::label("mysql-initial-response", true),
                "application/octet-stream",
                bytes,
            )
            .await
        {
            let mut object = serde_json::to_value(s.object_ref()).unwrap_or(Value::Null);
            if let Some(o) = object.as_object_mut() {
                o.insert("access".into(), "credential".into());
            }
            out.insert("response".into(), object);
        }
        Value::Object(out)
    }

    fn mark_unanswered(&self, extra: &mut Map<String, Value>) {
        if self.unanswered {
            extra.insert("answered".into(), json!(false));
        }
    }

    async fn handle(&mut self, e: MyEvent) {
        match e.kind {
            MyEventKind::Unanswered { .. } => self.unanswered = true,
            MyEventKind::SslRequest {
                capabilities,
                max_packet,
                charset,
                accepted,
            } => {
                let mut d = db("SSLRequest");
                d.extra.insert("capabilities".into(), json!(capabilities));
                d.extra.insert("max_packet".into(), json!(max_packet));
                d.extra.insert("charset".into(), json!(charset));
                d.extra.insert("accepted".into(), json!(accepted));
                self.emit_db(d).await;
            }
            MyEventKind::ClientHello {
                capabilities,
                capability_names,
                unadvertised,
                max_packet,
                charset,
                user,
                database,
                plugin,
                attributes,
                driver,
                filler_nonzero,
                zstd_level,
                trailing,
                raw,
            } => {
                let mut d = db("HandshakeResponse");
                let attr = |n: &str| {
                    attributes
                        .iter()
                        .find(|a| a.name == n)
                        .map(|a| self.guard.text(&cap(&a.value, 256)))
                };
                d.client_version = driver.as_deref().map(|v| self.guard.text(&cap(v, 256)));
                d.application_name = attr("program_name");
                d.database = database.as_deref().map(|v| self.guard.text(&cap(v, 256)));
                d.extra
                    .insert("user".into(), json!(self.guard.text(&cap(&user, 256))));
                d.extra.insert("capabilities".into(), json!(capabilities));
                d.extra.insert(
                    "capability_names".into(),
                    json!(
                        capability_names
                            .iter()
                            .take(MAX_EVENT_ITEMS)
                            .collect::<Vec<_>>()
                    ),
                );
                d.extra.insert("unadvertised".into(), json!(unadvertised));
                d.extra.insert("max_packet".into(), json!(max_packet));
                d.extra.insert("charset".into(), json!(charset));
                if let Some(p) = &plugin {
                    d.extra.insert("plugin".into(), json!(cap(p, 128)));
                }
                d.extra
                    .insert("attributes".into(), self.attributes_json(&attributes));
                d.extra
                    .insert("filler_nonzero".into(), json!(filler_nonzero));
                if let Some(z) = zstd_level {
                    d.extra.insert("zstd_level".into(), json!(z));
                }
                d.extra.insert("trailing".into(), json!(trailing));
                if let Some(s) = store_bytes(
                    &self.ctx,
                    BodyRole::Other,
                    // It holds the client's answer to the challenge.
                    &access::label("mysql-handshake-response", true),
                    "application/octet-stream",
                    &raw,
                )
                .await
                {
                    let mut object = serde_json::to_value(s.object_ref()).unwrap_or(Value::Null);
                    if let Some(o) = object.as_object_mut() {
                        o.insert("access".into(), "credential".into());
                    }
                    d.extra.insert("handshake_packet".into(), object);
                }
                self.emit_db(d).await;
            }
            MyEventKind::AuthPlugin {
                plugin,
                rule,
                client_plugin,
                switched,
            } => {
                self.auth
                    .insert("auth_plugin".into(), json!(label(&plugin, "plugin")));
                if let Some(r) = rule {
                    self.auth.insert("auth_rule".into(), json!(r));
                }
                if let Some(c) = client_plugin {
                    self.auth
                        .insert("client_plugin".into(), json!(cap(&c, 128)));
                }
                self.auth.insert("plugin_switched".into(), json!(switched));
            }
            MyEventKind::PublicKeyRequest { sent, .. } => {
                self.auth.insert("public_key_requested".into(), json!(true));
                self.auth.insert("public_key_sent".into(), json!(sent));
            }
            MyEventKind::Credential {
                credential,
                decision,
                verified,
                path,
                initial,
            } => {
                let mut extra = self.auth.clone();
                if let Some(first) = initial {
                    extra.insert(
                        "initial_response".into(),
                        self.initial_response(&first).await,
                    );
                }
                if let Some(v) = verified {
                    extra.insert("verified".into(), json!(v));
                }
                if let Some(p) = path {
                    extra.insert("password_path".into(), bounded_json(&p, MAX_PATH_JSON));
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
            MyEventKind::Command { command, raw } => {
                let mut d = db(&command_name(&command));
                let text = self.guard.text(&lossy(&raw));
                let statement = cap(&text, 1024);
                self.mark_unanswered(&mut d.extra);
                mark_left_in(
                    &mut d.extra,
                    &statement,
                    read_written,
                    self.ctx.emitter.reported(),
                );
                d.statement = Some(statement);
                self.emit_db(d).await;
            }
            MyEventKind::ChangeUser {
                user,
                database,
                plugin,
                attributes,
            } => {
                let mut d = db("COM_CHANGE_USER");
                d.database = database.as_deref().map(|v| self.guard.text(&cap(v, 256)));
                d.extra
                    .insert("user".into(), json!(self.guard.text(&cap(&user, 256))));
                if let Some(p) = plugin {
                    d.extra.insert("plugin".into(), json!(cap(&p, 128)));
                }
                d.extra
                    .insert("attributes".into(), self.attributes_json(&attributes));
                self.mark_unanswered(&mut d.extra);
                self.emit_db(d).await;
            }
            MyEventKind::Statement {
                path,
                raw,
                normalized,
                classification,
                params,
                outcome,
            } => {
                count_request(&self.ctx);
                let (basis, route) = basis_of(&outcome);
                let basis = (!matches!(outcome, StatementOutcome::NotRun)).then_some(basis);
                let raw = self.scrub(lossy(&raw));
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
                if !params.is_empty() {
                    extra.insert("params".into(), self.params_json(&params));
                }
                match &outcome {
                    StatementOutcome::Miss => {
                        extra.insert("outcome".into(), json!("miss"));
                    }
                    StatementOutcome::Refused { error } => {
                        extra.insert("outcome".into(), json!("refused"));
                        extra.insert("refusal".into(), json!(cap(error, 256)));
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
                mark_left_in(&mut extra, &raw, read_written, self.ctx.emitter.reported());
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
            MyEventKind::FileRequest { kind, path } => {
                let mut d = db("LocalInfileRequest");
                d.extra.insert("kind".into(), json!(label(&kind, "kind")));
                d.extra.insert("path".into(), json!(cap(&path, 1024)));
                d.extra.insert("refused".into(), json!(true));
                self.emit_db(d).await;
            }
            MyEventKind::Upload {
                meta,
                outcome,
                sink_error,
            } => {
                let stored = self.slots.take(meta.index);
                let mut extra = Map::new();
                extra.insert("upload_origin".into(), json!(label(&meta.origin, "origin")));
                extra.insert("index".into(), json!(meta.index));
                if let Some(s) = &meta.statement {
                    let s = self.scrub(cap(s, 1024));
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
            MyEventKind::Anomaly { kind } => {
                let code = label(&kind, "anomaly");
                let ev = anomaly_event(&self.ctx, SYSTEM, &code, &json_text(&kind));
                self.ctx.emitter.emit(ev).await;
            }
            MyEventKind::Timeout { state } => {
                let ev = anomaly_event(
                    &self.ctx,
                    SYSTEM,
                    "timeout",
                    &format!("{} timeout", cap(&state, 64)),
                );
                self.ctx.emitter.emit(ev).await;
            }
            // See `ignored`: these are not queued.
            MyEventKind::SessionStart { .. }
            | MyEventKind::Greeting { .. }
            | MyEventKind::TlsUpgrade { .. }
            | MyEventKind::LoginComplete { .. }
            | MyEventKind::Miss { .. }
            | MyEventKind::Prepared { .. }
            | MyEventKind::VariableChanged { .. }
            | MyEventKind::DatabaseChanged { .. }
            | MyEventKind::UploadStart { .. }
            | MyEventKind::SessionEnd { .. } => {}
        }
    }
}

/// Kinds of engine events this module makes nothing of: they are reported elsewhere (TLS
/// capture, credential, summary) or carry nothing new. They are not queued either: a miss
/// carries the session's state, and a client chooses how many it causes.
pub(super) fn ignored(kind: &MyEventKind) -> bool {
    matches!(
        kind,
        MyEventKind::SessionStart { .. }
            | MyEventKind::Greeting { .. }
            | MyEventKind::TlsUpgrade { .. }
            | MyEventKind::LoginComplete { .. }
            | MyEventKind::Miss { .. }
            | MyEventKind::Prepared { .. }
            | MyEventKind::VariableChanged { .. }
            | MyEventKind::DatabaseChanged { .. }
            | MyEventKind::UploadStart { .. }
            | MyEventKind::SessionEnd { .. }
    )
}

/// The `initial_response` of a credential event, and the bytes to keep as a restricted object
/// (`None` when there are none, or when `redacted`: they are an account's password). The event
/// text holds no secret: it is not sealed as the event's own secret is.
fn initial_summary(
    first: &InitialResponse,
    plugin: String,
    redacted: bool,
) -> (Map<String, Value>, Option<&[u8]>) {
    let mut out = Map::new();
    out.insert("plugin".into(), json!(plugin));
    if let Some(v) = first.verified {
        out.insert("verified".into(), json!(v));
    }
    if let Some(p) = &first.path {
        out.insert("password_path".into(), bounded_json(p, MAX_PATH_JSON));
    }
    let (kind, bytes): (&str, Option<&[u8]>) = match &first.credential.secret {
        CapturedSecret::Plaintext { password } => ("plaintext", Some(password.as_bytes())),
        CapturedSecret::PlaintextBytes { password } => ("plaintext_bytes", Some(password)),
        CapturedSecret::ChallengeResponse {
            challenge,
            response,
            ..
        } => {
            out.insert("challenge".into(), json!(hex::encode(challenge)));
            ("challenge_response", Some(response))
        }
        _ => ("none", None),
    };
    out.insert("kind".into(), json!(kind));
    if redacted {
        out.insert("secret_redacted".into(), json!("account_password"));
        return (out, None);
    }
    (out, bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsh_base::CapturedCredential;

    #[test]
    fn answer_basis_by_source() {
        let a = |s: &str| StatementOutcome::Answered {
            source: s.into(),
            error: false,
        };
        assert_eq!(basis_of(&StatementOutcome::Miss).0, Basis::Degraded);
        assert_eq!(basis_of(&a("captured:udf")).0, Basis::Class);
        assert_eq!(basis_of(&a(SOURCE_LIMIT)).0, Basis::Class);
        assert_eq!(basis_of(&a("version")).0, Basis::Exact);
        let refused = StatementOutcome::Refused {
            error: "local_infile_refused".into(),
        };
        assert_eq!(
            basis_of(&refused),
            (Basis::Class, Some("local_infile_refused".into()))
        );
    }

    #[test]
    fn a_miss_is_not_queued_and_a_statement_is() {
        let miss = MyEventKind::Miss {
            path: rsh_proto_mysql::QueryPath::Query,
            raw: b"frobnicate".to_vec(),
            normalized: "frobnicate".into(),
            normalized_literals: "frobnicate".into(),
            params: Vec::new(),
            session: Box::default(),
        };
        assert!(ignored(&miss));
        assert!(!ignored(&MyEventKind::FileRequest {
            kind: rsh_proto_mysql::FileRequestKind::LocalInfile,
            path: "/etc/passwd".into(),
        }));
    }

    #[test]
    fn command_names() {
        assert_eq!(command_name("ping"), "COM_PING");
        assert_eq!(command_name("init_db"), "COM_INIT_DB");
        assert_eq!(command_name("command_0x1f"), "command_0x1f");
    }

    #[test]
    fn an_initial_response_puts_no_secret_in_the_event() {
        let first = |secret: CapturedSecret| InitialResponse {
            credential: CapturedCredential {
                mechanism: "mysql_clear_password".into(),
                username: Some("root".into()),
                domain: None,
                workstation: None,
                secret,
            },
            verified: Some(false),
            path: None,
        };
        let typed = first(CapturedSecret::Plaintext {
            password: "Typed-Guess-7".into(),
        });
        let (out, bytes) = initial_summary(&typed, "mysql_clear_password".into(), false);
        assert_eq!(bytes, Some(&b"Typed-Guess-7"[..]));
        assert_eq!(out["kind"], json!("plaintext"));
        assert_eq!(out["verified"], json!(false));
        assert!(!Value::Object(out).to_string().contains("Typed-Guess-7"));
        // An account's password is not stored either.
        let (out, bytes) = initial_summary(&typed, "mysql_clear_password".into(), true);
        assert_eq!(bytes, None);
        assert_eq!(out["secret_redacted"], json!("account_password"));
        let scramble = first(CapturedSecret::ChallengeResponse {
            scheme: "caching_sha2_password".into(),
            challenge: vec![0xab, 0xcd],
            response: b"token".to_vec(),
            crackable: None,
        });
        let (out, bytes) = initial_summary(&scramble, "caching_sha2_password".into(), false);
        assert_eq!(bytes, Some(&b"token"[..]));
        assert_eq!(out["challenge"], json!("abcd"));
        assert!(!Value::Object(out).to_string().contains("token"));
    }

    #[test]
    fn upload_slots_are_bounded() {
        let s = UploadSlots::default();
        for i in 0..100 {
            s.put(i, None);
        }
        assert!(s.stored.lock().len() <= 16);
        assert!(s.take(99).is_none());
    }
}
