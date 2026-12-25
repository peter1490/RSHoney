//! The responder of one MySQL session.
//!
//! In order, for each statement the engine offers:
//!
//! 1. the session's statement budget (descriptor `limits`): past it, the persona's error and
//!    the end of the session;
//! 2. statements in the "host interaction" classes (`SELECT … INTO OUTFILE/DUMPFILE`,
//!    `LOAD_FILE`, `LOAD DATA INFILE`, UDF creation, `INSTALL PLUGIN`, outbound
//!    connections): the full text is stored in the recording as a captured file and
//!    reported, then answered as the descriptor's captured rule says. They are **never acted
//!    on**;
//! 3. the dialect's recorded exchanges (a miss otherwise: the engine sends the persona's
//!    miss error).
//!
//! `LOAD DATA LOCAL INFILE` never reaches the responder: the engine refuses it with the
//! persona's `local_infile_refused` error and never asks the client for a file.
//!
//! A multi-statement query offered whole only gets an exact recording (the engine then
//! splits it and offers each statement).

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use parking_lot::Mutex;
use rsh_base::BoxFuture;
use rsh_core::event::ArtifactOrigin;
use rsh_proto_mysql::sqltok::Dialect;
use rsh_proto_mysql::{
    Answer, Classification, Classifier, ErrorOut, OkInfo, QueryPath, QueryRequest, QueryResponder,
    RecordedResponder, StatementClass, StatementResult,
};
use rsh_recorder::BodyRole;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use tokio_util::sync::CancellationToken;

use super::descriptor::{CapturedAnswer, CapturedSpec, SessionLimits};
use super::sqlcommon::{
    EventPush, FileFacts, MAX_EVENT_ITEMS, cap, file_event, label, store_bytes,
};
use super::telemetry::SYSTEM;
use crate::services::SessionCtx;
use crate::shared::access;
use crate::shared::redact::{SQL_TOKENS, Written};
use crate::shared::text::wire_cap;

/// Source prefix of answers to captured statements.
pub const SOURCE_CAPTURED: &str = "captured:";
/// Source of the statement-budget answer.
pub const SOURCE_LIMIT: &str = "limit:statements";

/// What the responder shares with the session.
pub struct SessionResponder {
    pub(super) recorded: Arc<RecordedResponder>,
    pub(super) classifier: Arc<Classifier>,
    pub(super) captured: Arc<CapturedSpec>,
    pub(super) limits: Arc<SessionLimits>,
    pub(super) ctx: SessionCtx,
    pub(super) events: Arc<dyn EventPush>,
    /// Cancelled when the budget is passed (ends the session).
    pub(super) stop: CancellationToken,
    pub(super) statements: AtomicU64,
    pub(super) stored: Mutex<BTreeSet<String>>,
    pub(super) limit_hit: AtomicBool,
    /// The node's twin manager, when the decoy may have a twin.
    pub(super) twin: Option<Arc<crate::twin::TwinManager>>,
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
        columns: None,
        rows: Vec::new(),
        ok: OkInfo::default(),
        error: None,
        warnings: 0,
        status_add: 0,
        effects: Vec::new(),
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
    label(&c, "class")
}

impl SessionResponder {
    /// Whether the statement budget ended the session.
    pub fn limit_hit(&self) -> bool {
        self.limit_hit.load(Ordering::Relaxed)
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
            if seen.contains(&digest) || seen.len() >= self.captured.max_per_session {
                return;
            }
            seen.insert(digest.clone());
        }
        let keep = bytes.len().min(self.captured.max_statement_bytes);
        let classes: Vec<String> = c.classes.iter().map(|x| class_label(*x)).collect();
        let name = format!("mysql-statement:{}", classes.join(","));
        // A target may be a connection string or a URL that holds a password.
        let written = Written::in_statement(&Dialect::MYSQL, bytes, SQL_TOKENS);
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
            &access::label(&name, holds),
            "text/plain",
            bytes.get(..keep).unwrap_or_default(),
        )
        .await;
        let reported = self.ctx.emitter.reported();
        let mut extra = Map::new();
        extra.insert("classes".into(), json!(classes));
        extra.insert("rules".into(), json!(c.rules));
        extra.insert(
            "targets".into(),
            Value::Array(
                c.targets
                    .iter()
                    .take(MAX_EVENT_ITEMS)
                    .map(|t| Value::String(cap(&written.value(t, reported), 1024)))
                    .collect(),
            ),
        );
        extra.insert(
            "paths".into(),
            Value::Array(
                c.paths
                    .iter()
                    .take(MAX_EVENT_ITEMS)
                    .map(|p| Value::String(cap(&written.value(p, reported), 1024)))
                    .collect(),
            ),
        );
        extra.insert("statement_cut".into(), json!(keep < bytes.len()));
        extra.insert("path".into(), json!(label(&path, "path")));
        extra.insert("captured".into(), json!("statement"));
        if holds {
            extra.insert("access".into(), json!("credential"));
        }
        let event = file_event(
            &self.ctx,
            SYSTEM,
            ArtifactOrigin::Upload,
            FileFacts {
                name: first_name(c).map(|t| cap(&written.value(t, reported), 1024)),
                stored,
                sha256: Some(digest),
                size: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
                extra,
            },
        );
        self.events.push_event(event).await;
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
                    let name = first_name(&c).map(|t| wire_cap(t, 256));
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
                CapturedAnswer::Ok {
                    affected_rows,
                    info,
                } => {
                    let mut r = result(source);
                    r.ok = OkInfo {
                        affected_rows: *affected_rows,
                        last_insert_id: 0,
                        info: info.clone(),
                    };
                    return Answer::Results(vec![r]);
                }
                CapturedAnswer::Recorded => return self.recorded(req).await,
            }
        }
        self.recorded(req).await
    }

    /// The dialect's answer. After a honey login the actor is qualified for the decoy's
    /// twin (on its next connection) by a miss (no exchange, or an exchange marked `miss`) and
    /// by an answer the dialect marks `escalate`: the recorded tables and the statements that
    /// write, which only a server with state answers faithfully.
    async fn recorded(&self, req: &QueryRequest<'_>) -> Answer {
        let answer = self.recorded.respond(req).await;
        let reason = match &answer {
            Answer::Miss => Some("mysql statement without a recorded answer"),
            Answer::Results(results)
                if results.iter().any(|r| self.recorded.escalates(&r.source)) =>
            {
                Some("mysql statement answered from records that a stateful server owns")
            }
            Answer::Results(_) => None,
        };
        if let Some(reason) = reason
            && let Some(twin) = &self.twin
            && req.session.principal.is_some()
            && let Some(actor) = &self.ctx.actor
        {
            twin.qualify_actor(
                &self.ctx.conn.decoy_id,
                actor,
                crate::twin::QualifiedActor {
                    honey_credential_used: true,
                    reason: reason.into(),
                    ..crate::twin::QualifiedActor::default()
                },
            );
        }
        answer
    }
}

/// The name a captured statement is about: the file path it names (`INTO OUTFILE '/p'`,
/// `LOAD_FILE('/p')`), else its first literal target (library, host).
fn first_name(c: &Classification) -> Option<&String> {
    c.paths.first().or_else(|| c.targets.first())
}

impl QueryResponder for SessionResponder {
    fn respond<'a>(&'a self, req: &'a QueryRequest<'a>) -> BoxFuture<'a, Answer> {
        Box::pin(self.answer(req))
    }
}
