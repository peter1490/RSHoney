//! The responder of one PostgreSQL session.
//!
//! In order, for each statement the engine offers:
//!
//! 1. the session's statement budget (descriptor `limits`): past it, the persona's error and
//!    the end of the session;
//! 2. statements in the "host interaction" classes (program execution, server-side files,
//!    untrusted languages, extensions, outbound connections): the full text is stored in the
//!    recording as a captured file and reported, then answered as the descriptor's captured
//!    rule says — **never acted on**;
//! 3. the dialect's recorded exchanges;
//! 4. the tables the actor created (per-actor state, when the descriptor keeps it);
//! 5. otherwise a miss: the engine sends the persona's miss error.
//!
//! A multi-statement query offered whole only gets an exact recording (the engine then
//! splits it and offers each statement).

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use parking_lot::Mutex;
use rsh_base::BoxFuture;
use rsh_core::event::ArtifactOrigin;
use rsh_proto_mysql::sqltok::Dialect;
use rsh_proto_postgres::codec::FieldDesc;
use rsh_proto_postgres::responder::{Cell, Completion, ErrorOut, StatementResult};
use rsh_proto_postgres::{
    Answer, Classification, Classifier, FunctionAnswer, FunctionRequest, PgEvent, PgEventKind,
    QueryPath, QueryRequest, QueryResponder, RecordedResponder, StatementClass, StatementOutcome,
};
use rsh_recorder::BodyRole;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use tokio_util::sync::CancellationToken;

use super::descriptor::{CapturedAnswer, CapturedSpec, SessionLimits};
use super::sqlcommon::{EventPush, EventQueue, FileFacts, cap, file_event, store_bytes};
use super::tables::{ActorTables, TableAnswer, parse as parse_table};
use crate::services::SessionCtx;
use crate::shared::access;
use crate::shared::redact::{SQL_TOKENS, Written, past_reader_limit};
use crate::shared::text::wire_cap;

/// Source prefix of answers to captured statements.
pub const SOURCE_CAPTURED: &str = "captured:";
/// Source prefix of answers from the actor's tables.
pub const SOURCE_ACTOR: &str = "actor-state:";
/// Source of the statement-budget answer.
pub const SOURCE_LIMIT: &str = "limit:statements";

/// What the responder shares with the session.
pub struct SessionResponder {
    pub(super) recorded: Arc<RecordedResponder>,
    pub(super) classifier: Arc<Classifier>,
    pub(super) captured: Arc<CapturedSpec>,
    pub(super) limits: Arc<SessionLimits>,
    pub(super) tables: Option<Mutex<ActorTables>>,
    pub(super) ctx: SessionCtx,
    pub(super) events: Arc<dyn EventPush>,
    /// The engine event queue: statements answered with a fatal error are reported here (the
    /// engine closes the session before it reports them).
    pub(super) engine_events: Arc<EventQueue<PgEvent>>,
    /// Keys of the persona's fatal errors.
    pub(super) fatal: Arc<BTreeSet<String>>,
    /// Cancelled when the budget is passed (ends the session).
    pub(super) stop: CancellationToken,
    pub(super) statements: AtomicU64,
    pub(super) stored: Mutex<BTreeSet<String>>,
    pub(super) limit_hit: std::sync::atomic::AtomicBool,
}

impl std::fmt::Debug for SessionResponder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionResponder")
            .field("statements", &self.statements.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

fn result(source: String) -> StatementResult {
    StatementResult {
        source,
        notices: Vec::new(),
        columns: None,
        rows: Vec::new(),
        completion: Completion::None,
        error: None,
        effects: Vec::new(),
        param_types: None,
        copy: None,
    }
}

fn error_result(source: String, key: &str, vars: Vec<(String, String)>) -> Answer {
    let mut r = result(source);
    r.error = Some(ErrorOut::Persona {
        key: key.to_owned(),
        vars,
    });
    Answer::Results(vec![r])
}

fn class_label(c: StatementClass) -> String {
    super::sqlcommon::label(&c, "class")
}

impl SessionResponder {
    /// Whether the statement budget ended the session.
    pub fn limit_hit(&self) -> bool {
        self.limit_hit.load(Ordering::Relaxed)
    }

    /// The actor's tables, to save at the end of the session.
    pub fn tables(&self) -> Option<&Mutex<ActorTables>> {
        self.tables.as_ref()
    }

    /// Counts one statement; the budget answer once it is passed.
    fn budget(&self) -> Option<Answer> {
        let n = self.statements.fetch_add(1, Ordering::Relaxed);
        if n < self.limits.max_statements {
            return None;
        }
        self.limit_hit.store(true, Ordering::Relaxed);
        self.stop.cancel();
        Some(error_result(
            SOURCE_LIMIT.to_owned(),
            &self.limits.statements_exceeded_error,
            Vec::new(),
        ))
    }

    /// Stores the text of a captured statement (once per distinct text and session, within
    /// the per-session bound) and reports it as a file.
    async fn capture(&self, raw: &str, c: &Classification, path: QueryPath) {
        let bytes = raw.as_bytes();
        let digest = hex::encode(Sha256::digest(bytes));
        {
            let mut seen = self.stored.lock();
            if seen.contains(&digest) {
                return;
            }
            if seen.len() >= self.captured.max_per_session {
                return;
            }
            seen.insert(digest.clone());
        }
        let keep = bytes.len().min(self.captured.max_statement_bytes);
        let classes: Vec<String> = c.classes.iter().map(|x| class_label(*x)).collect();
        let label = format!("postgres-statement:{}", classes.join(","));
        // A target may be a connection string or a URL that holds a password.
        let written = Written::in_statement(&Dialect::POSTGRES, bytes, SQL_TOKENS);
        // A statement that writes a password, or holds one of the decoy's, is marked.
        let holds = !written.secrets().is_empty()
            || self
                .ctx
                .emitter
                .redactor()
                .is_some_and(|a| a.contains_password(bytes));
        let stored = store_bytes(
            &self.ctx,
            BodyRole::Upload,
            &access::label(&label, holds),
            "text/plain",
            bytes.get(..keep).unwrap_or_default(),
        )
        .await;
        let reported = self.ctx.emitter.reported();
        // Passwords past the engine's reader are reported after this event (by the
        // telemetry, which has the statement as the engine reports it): until then nothing
        // cuts them, so the targets, which may hold them, are left to the stored statement.
        let unread = !past_reader_limit(&Dialect::POSTGRES, bytes).is_empty();
        let targets = if unread { &[] } else { c.targets.as_slice() };
        let mut extra = Map::new();
        extra.insert("classes".into(), json!(classes));
        extra.insert("rules".into(), json!(c.rules));
        extra.insert(
            "targets".into(),
            Value::Array(
                targets
                    .iter()
                    .take(super::sqlcommon::MAX_EVENT_ITEMS)
                    .map(|t| Value::String(cap(&written.value(t, reported), 1024)))
                    .collect(),
            ),
        );
        if unread {
            extra.insert("targets_omitted".into(), json!(true));
        }
        extra.insert("statement_cut".into(), json!(keep < bytes.len()));
        extra.insert("path".into(), json!(super::sqlcommon::label(&path, "path")));
        extra.insert("captured".into(), json!("statement"));
        if holds {
            extra.insert("access".into(), json!("credential"));
        }
        let event = file_event(
            &self.ctx,
            "postgresql",
            ArtifactOrigin::Upload,
            FileFacts {
                name: targets
                    .first()
                    .map(|t| cap(&written.value(t, reported), 1024)),
                stored,
                sha256: Some(digest),
                size: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
                extra,
            },
        );
        self.events.push_event(event).await;
    }

    fn table_result(&self, a: TableAnswer, op: &str) -> Answer {
        let source = format!("{SOURCE_ACTOR}{op}");
        match a {
            TableAnswer::Error { key, name } => {
                error_result(source, &key, vec![("name".to_owned(), name)])
            }
            TableAnswer::Done { notices, rows, tag } => {
                let mut r = result(source);
                r.notices = notices;
                r.completion = Completion::Tag(tag);
                if let Some((cols, rows)) = rows {
                    r.columns = Some(
                        cols.into_iter()
                            .map(|c| FieldDesc {
                                name: c.name,
                                table_oid: c.table_oid,
                                column: c.attnum,
                                type_oid: c.ty.oid,
                                type_size: c.ty.size,
                                type_modifier: -1,
                                format: 0,
                            })
                            .collect(),
                    );
                    r.rows = rows
                        .into_iter()
                        .map(|row| {
                            row.into_iter()
                                .map(|v| match v {
                                    Some(t) => Cell::Value {
                                        text: t.into_bytes(),
                                        binary: None,
                                    },
                                    None => Cell::Null,
                                })
                                .collect()
                        })
                        .collect();
                }
                Answer::Results(vec![r])
            }
        }
    }

    async fn answer(&self, req: &QueryRequest<'_>) -> Answer {
        if req.whole_query {
            return self.recorded.respond(req).await;
        }
        if let Some(a) = self.budget() {
            return a;
        }
        let st = req.statement;
        let c = self
            .classifier
            .classify(&st.tokens, &st.normalized, &req.session.history);
        if c.classes.iter().any(|x| self.captured.store.contains(x)) {
            self.capture(&st.raw, &c, req.path).await;
        }
        let rule = self
            .captured
            .rules
            .iter()
            .find(|r| r.classes.iter().any(|x| c.classes.contains(x)));
        if let Some(rule) = rule {
            let source = format!("{SOURCE_CAPTURED}{}", rule.id);
            match &rule.answer {
                CapturedAnswer::Error { key } => {
                    let name = c.targets.first().map(|t| wire_cap(t, 256));
                    let name = name.unwrap_or_default();
                    return error_result(
                        source,
                        key,
                        vec![
                            ("name".to_owned(), name),
                            ("query".to_owned(), wire_cap(&st.raw, 1024)),
                        ],
                    );
                }
                CapturedAnswer::Tag { tag } => {
                    let mut r = result(source);
                    r.completion = Completion::Tag(tag.clone());
                    return Answer::Results(vec![r]);
                }
                CapturedAnswer::Recorded => return self.recorded.respond(req).await,
            }
        }
        let recorded = self.recorded.respond(req).await;
        if !matches!(recorded, Answer::Miss) {
            return recorded;
        }
        if let (Some(tables), Some(op)) = (&self.tables, parse_table(&st.tokens)) {
            let apply = req.path != QueryPath::Parse;
            let label = match &op {
                super::tables::TableOp::Create { .. } => "create",
                super::tables::TableOp::Drop { .. } => "drop",
                super::tables::TableOp::Insert { .. } => "insert",
                super::tables::TableOp::Select { .. } => "select",
            };
            let answer = tables.lock().answer(&op, apply);
            if let Some(a) = answer {
                return self.table_result(a, label);
            }
        }
        Answer::Miss
    }
}

impl SessionResponder {
    /// The first persona error of an answer, when the persona makes it fatal.
    fn fatal_source(&self, answer: &Answer) -> Option<String> {
        let Answer::Results(rs) = answer else {
            return None;
        };
        rs.iter().find_map(|r| match &r.error {
            Some(ErrorOut::Persona { key, .. }) if self.fatal.contains(key) => {
                Some(r.source.clone())
            }
            _ => None,
        })
    }

    /// Reports a statement whose answer ends the session on the `Execute` path. The engine
    /// reports the statements of the simple path and of `Parse` itself, fatal or not, but
    /// not those of `Execute` (it reported them at `Parse`); a fatal answer there is the
    /// last thing the session does, so the farm reports it.
    fn report_fatal(&self, req: &QueryRequest<'_>, source: String) {
        let st = req.statement;
        let mut classification =
            self.classifier
                .classify(&st.tokens, &st.normalized, &req.session.history);
        // The engine cuts the passwords out of the statements it reports itself; those it
        // reported in a credential are cut here.
        let written = Written::in_statement(&Dialect::POSTGRES, st.raw.as_bytes(), SQL_TOKENS);
        let reported = self.ctx.emitter.reported();
        for target in &mut classification.targets {
            *target = written.value(target, reported).into_owned();
        }
        let raw = cap(
            &written.statement(&st.raw, reported),
            super::sqlcommon::MAX_EVENT_TEXT,
        );
        self.engine_events.push(PgEvent {
            seq: 0,
            elapsed_ms: 0,
            kind: PgEventKind::Statement {
                path: req.path,
                raw: raw.into_bytes(),
                normalized: cap(
                    &written.statement(&st.normalized, reported),
                    super::sqlcommon::MAX_EVENT_TEXT,
                ),
                classification,
                outcome: StatementOutcome::Answered {
                    source,
                    error: true,
                },
            },
        });
    }
}

impl QueryResponder for SessionResponder {
    fn respond<'a>(&'a self, req: &'a QueryRequest<'a>) -> BoxFuture<'a, Answer> {
        Box::pin(async move {
            let answer = self.answer(req).await;
            if req.path == QueryPath::Execute
                && !req.whole_query
                && let Some(source) = self.fatal_source(&answer)
            {
                self.report_fatal(req, source);
            }
            answer
        })
    }

    fn function_call<'a>(&'a self, req: &'a FunctionRequest<'a>) -> BoxFuture<'a, FunctionAnswer> {
        Box::pin(async move {
            if self.budget().is_some() {
                return FunctionAnswer::Error(ErrorOut::Persona {
                    key: self.limits.statements_exceeded_error.clone(),
                    vars: Vec::new(),
                });
            }
            self.recorded.function_call(req).await
        })
    }
}
