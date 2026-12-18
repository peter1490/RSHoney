//! The responder of one session: recorded exchanges first, then the descriptor's answers to
//! captured statements by category, else a miss (the persona's miss behaviour).
//!
//! Nothing is executed: the statement is classified from its text with the engine's tolerant
//! tokenizer, and the full text is remembered for the telemetry bridge, which stores it when it
//! would have acted on the host.

use std::sync::Arc;

use rsh_base::BoxFuture;
use rsh_proto_tds::codec::request::RpcCall;
use rsh_proto_tds::codec::types::code;
use rsh_proto_tds::sql::classify::{CallArg, Input, ProcCall, classify};
use rsh_proto_tds::{
    Answer, BatchResponder, Category, ClassifierRules, RecordedResponder, Request, RequestContext,
};

use super::descriptor::TdsDescriptor;
use super::telemetry::Stash;

/// Answers one session's batches and procedure calls.
pub struct SessionResponder {
    /// Recorded exchanges.
    pub recorded: Arc<RecordedResponder>,
    /// The service descriptor (captured answers).
    pub descriptor: Arc<TdsDescriptor>,
    /// Classification table.
    pub rules: Arc<ClassifierRules>,
    /// Full request texts for the bridge.
    pub stash: Stash,
}

impl std::fmt::Debug for SessionResponder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionResponder").finish_non_exhaustive()
    }
}

fn is_text(c: u8) -> bool {
    matches!(
        c,
        code::NVARCHAR | code::NCHAR | code::NTEXT | code::BIGVARCHAR | code::BIGCHAR | code::TEXT
    )
}

/// The classifier's view of a procedure call (as the engine builds it).
pub fn proc_call(call: &RpcCall) -> ProcCall {
    let proc = call.proc.display_name();
    ProcCall {
        name: proc.rsplit('.').next().unwrap_or(&proc).to_uppercase(),
        full_name: proc.clone(),
        args: call
            .params
            .iter()
            .map(|p| CallArg {
                name: (!p.name.is_empty()).then(|| p.name.to_uppercase()),
                value: p.rendered().unwrap_or_default(),
                is_string: is_text(p.type_info.code()),
            })
            .collect(),
    }
}

/// A procedure call as text, for storage: `proc @name=value, …`.
pub fn call_text(call: &RpcCall, statement: Option<&str>) -> String {
    let mut s = call.proc.display_name();
    for (i, p) in call.params.iter().enumerate() {
        s.push_str(if i == 0 { " " } else { ", " });
        if !p.name.is_empty() {
            s.push_str(&p.name);
            s.push('=');
        }
        match p.rendered() {
            Some(v) if is_text(p.type_info.code()) => {
                s.push_str("N'");
                s.push_str(&v.replace('\'', "''"));
                s.push('\'');
            }
            Some(v) => s.push_str(&v),
            None => s.push_str("NULL"),
        }
    }
    if let Some(st) = statement
        && !call.params.is_empty()
    {
        s.push_str("\n-- statement:\n");
        s.push_str(st);
    }
    s
}

impl SessionResponder {
    fn categories(&self, request: &Request<'_>) -> Vec<Category> {
        let input = match request {
            Request::Batch { text, .. } => Input {
                text: Some(text),
                calls: Vec::new(),
            },
            Request::Rpc {
                call, statement, ..
            } => Input {
                text: *statement,
                calls: vec![proc_call(call)],
            },
        };
        let mut out: Vec<Category> = Vec::new();
        for f in classify(&self.rules, &input) {
            if !out.contains(&f.category) {
                out.push(f.category);
            }
        }
        out
    }
}

impl BatchResponder for SessionResponder {
    fn respond<'a>(&'a self, ctx: &'a RequestContext<'a>) -> BoxFuture<'a, Answer> {
        Box::pin(async move {
            let max = self.descriptor.capture.max_statement_bytes;
            match ctx.request {
                Request::Batch { text, .. } => self.stash.push(text, max),
                Request::Rpc {
                    call, statement, ..
                } => self.stash.push(&call_text(call, statement), max),
            }
            if let ans @ Answer::Respond { .. } = self.recorded.respond(ctx).await {
                return ans;
            }
            if self.descriptor.captured.is_empty() {
                return Answer::Miss;
            }
            let categories = self.categories(&ctx.request);
            let Some(a) = self.descriptor.answer_for(&categories) else {
                return Answer::Miss;
            };
            match ctx.render(&a.response) {
                Ok(tokens) => Answer::Respond {
                    tokens,
                    source: a.source,
                    rule: Some(a.name.clone()),
                },
                Err(e) => {
                    tracing::warn!(answer = %a.name, error = %e, "captured answer failed to render");
                    Answer::Miss
                }
            }
        })
    }
}
