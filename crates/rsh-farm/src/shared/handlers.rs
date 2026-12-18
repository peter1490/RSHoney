//! WASM handlers through rsh-script, behind rsh-profile's [`HandlerHost`].
//!
//! The module is loaded once under its SHA-256 (as the bundle names it); the handler entry is
//! the bundle's handler id. The guest sees the persona fact tree with the route's handler
//! configuration at `/handlers/<handler>`, the request exactly as received, the connection
//! facts and fresh deterministic inputs from the node's `Env`.
//!
//! **Effects.** The adapter implements [`HandlerHost::call_with_effects`]: the guest's reply
//! is mapped into rsh-profile's [`HandlerEffects`] and the runtime applies them, as it does
//! for its own routes:
//!
//! * state mutations (`set`, `delete`, `add` on session and actor variables) become
//!   [`HandlerMutation`]s, which the runtime commits with compare-and-swap in the node's state
//!   store under `handler/<name>` (its bounds: `max_handler_state_keys`,
//!   `max_handler_state_bytes`);
//! * honeytoken requests (`mint` a placeholder, `register` a value the handler planted) become
//!   [`HandlerToken`]s: the runtime resolves minted tokens through the node's honeytoken
//!   source, substitutes them into the response and reports both kinds in the annotations;
//! * flow events (result envelope version 2) are applied after the route's own events;
//! * the latency class (version 2) replaces the route's;
//! * tags are reported in `Annotations::tags`.
//!
//! **State.** The invocation's state snapshot is the runtime's [`HandlerCall::state`] (the
//! variables as the handler's earlier answers left them); the adapter keeps no store of its
//! own. `http.handler_state` still bounds what a handler may write: with `enabled: false`
//! every call sees an empty snapshot and no mutation is passed on; mutations whose name or
//! value exceed `max_key_bytes` / `max_value_bytes` are dropped, and so are new variables past
//! `max_vars` per scope. Variable lifetimes are the runtime's state TTLs.
//!
//! A reply without a response (the SDK's "let the route's template answer") cannot be
//! expressed through the runtime's handler contract, which needs a response: it is an error
//! (the request is a miss with `handler_failed`), and its mutations are not applied.

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use bytes::Bytes;
use parking_lot::Mutex;
use rsh_base::BoxFuture;
use rsh_profile::{
    ChunkPlan, ConnectionDisposition, Framing, HandlerAnswer, HandlerCall, HandlerEffects,
    HandlerError, HandlerEvent, HandlerHost, HandlerMutation, HandlerOp, HandlerResponse,
    HandlerScope, HandlerState, HandlerToken, HandlerValue, LineEnding, PlannedHeader,
};
use rsh_script::abi::{self, Invocation, RequestView, StateValue};
use rsh_script::{HandlerOutcome, HandlerRef, HostConfig, ModuleSource, ScriptHost};
use serde_json::Value;

use crate::config::HandlerStateSection;

/// The rsh-script adapter.
pub struct ScriptHandlers {
    host: Arc<ScriptHost>,
    loaded: Mutex<HashSet<String>>,
    limits: HandlerStateSection,
}

impl std::fmt::Debug for ScriptHandlers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScriptHandlers")
            .field("loaded", &self.loaded.lock().len())
            .finish_non_exhaustive()
    }
}

fn to_abi_value(v: &HandlerValue) -> StateValue {
    match v {
        HandlerValue::Null => StateValue::Null,
        HandlerValue::Bool(b) => StateValue::Bool(*b),
        HandlerValue::Int(n) => StateValue::Int(*n),
        HandlerValue::Text(t) => StateValue::Text(t.clone()),
        HandlerValue::Bytes(b) => StateValue::Bytes(b.clone()),
    }
}

fn from_abi_value(v: StateValue) -> HandlerValue {
    match v {
        StateValue::Null => HandlerValue::Null,
        StateValue::Bool(b) => HandlerValue::Bool(b),
        StateValue::Int(n) => HandlerValue::Int(n),
        StateValue::Text(t) => HandlerValue::Text(t),
        StateValue::Bytes(b) => HandlerValue::Bytes(b),
    }
}

fn value_len(v: &StateValue) -> usize {
    match v {
        StateValue::Text(t) => t.len(),
        StateValue::Bytes(b) => b.len(),
        _ => 0,
    }
}

/// The ABI snapshot of the runtime's handler state, within the bounds (empty when
/// `http.handler_state.enabled` is off).
pub fn snapshot(state: &HandlerState, limits: &HandlerStateSection) -> abi::StateSnapshot {
    if !limits.enabled {
        return abi::StateSnapshot::default();
    }
    let map = |m: &BTreeMap<String, HandlerValue>| {
        m.iter()
            .filter(|(k, _)| k.len() <= limits.max_key_bytes)
            .map(|(k, v)| (k.clone(), to_abi_value(v)))
            .filter(|(_, v)| value_len(v) <= limits.max_value_bytes)
            .take(limits.max_vars)
            .collect::<BTreeMap<_, _>>()
    };
    abi::StateSnapshot {
        session: map(&state.session),
        actor: map(&state.actor),
    }
}

/// The guest's mutations as the runtime's, within the operator's bounds: a name or value too
/// long drops the mutation; a variable new to its scope is dropped once the scope would hold
/// more than `max_vars` (counting the variables `state` already has).
pub fn mutations(
    muts: Vec<abi::StateMutation>,
    state: &HandlerState,
    limits: &HandlerStateSection,
) -> Vec<HandlerMutation> {
    if !limits.enabled {
        return Vec::new();
    }
    let mut session: HashSet<String> = state.session.keys().cloned().collect();
    let mut actor: HashSet<String> = state.actor.keys().cloned().collect();
    let mut out = Vec::with_capacity(muts.len());
    for m in muts {
        if m.key.len() > limits.max_key_bytes {
            continue;
        }
        let (scope, names) = match m.scope {
            abi::Scope::Session => (HandlerScope::Session, &mut session),
            abi::Scope::Actor => (HandlerScope::Actor, &mut actor),
        };
        let op = match m.op {
            abi::StateOp::Set(v) => {
                if value_len(&v) > limits.max_value_bytes {
                    continue;
                }
                HandlerOp::Set(from_abi_value(v))
            }
            abi::StateOp::Delete => {
                names.remove(&m.key);
                out.push(HandlerMutation::new(scope, m.key, HandlerOp::Delete));
                continue;
            }
            abi::StateOp::Add(d) => HandlerOp::Add(d),
        };
        if !names.contains(&m.key) {
            if names.len() >= limits.max_vars {
                continue;
            }
            names.insert(m.key.clone());
        }
        out.push(HandlerMutation::new(scope, m.key, op));
    }
    out
}

/// The guest's reply as the runtime's effects.
pub fn effects(
    reply: &mut abi::Reply,
    state: &HandlerState,
    limits: &HandlerStateSection,
) -> HandlerEffects {
    let mut fx = HandlerEffects::default();
    fx.mutations = mutations(std::mem::take(&mut reply.mutations), state, limits);
    fx.honeytokens = std::mem::take(&mut reply.annotations.honeytokens)
        .into_iter()
        .map(|t| match t {
            abi::HoneytokenRequest::Mint { kind, placeholder } => {
                HandlerToken::Mint { kind, placeholder }
            }
            abi::HoneytokenRequest::Register { kind, value } => {
                HandlerToken::Register { kind, value }
            }
        })
        .collect();
    fx.tags = std::mem::take(&mut reply.annotations.tags);
    let v2 = std::mem::take(&mut reply.effects);
    fx.events = v2
        .flow_events
        .into_iter()
        .map(|e| HandlerEvent::new(e.flow, e.event))
        .collect();
    fx.latency_class = v2.latency_class;
    fx
}

impl ScriptHandlers {
    /// A host with `config`'s limits, bounding handler variables by `limits`.
    pub fn new(
        config: HostConfig,
        env: Arc<dyn rsh_base::Env>,
        limits: HandlerStateSection,
    ) -> Result<Self, String> {
        let host = ScriptHost::new(config, env).map_err(|e| e.to_string())?;
        Ok(Self {
            host: Arc::new(host),
            loaded: Mutex::new(HashSet::new()),
            limits,
        })
    }

    fn ensure_loaded(&self, sha: &str, module: &Bytes) -> Result<(), HandlerError> {
        if self.loaded.lock().contains(sha) {
            return Ok(());
        }
        self.host
            .upsert(ModuleSource::new(sha, module.to_vec()))
            .map_err(|e| HandlerError(format!("module load: {e}")))?;
        let mut l = self.loaded.lock();
        if l.len() > 256 {
            l.clear();
        }
        l.insert(sha.to_owned());
        Ok(())
    }

    async fn invoke(&self, call: &HandlerCall<'_>) -> Result<HandlerOutcome, HandlerError> {
        self.ensure_loaded(call.module_sha256, call.module)?;
        let req = call.request;
        let invocation = Invocation {
            request: RequestView {
                method: req.method.to_vec(),
                target: req.target.to_vec(),
                version: req.version.to_vec(),
                headers: req
                    .headers
                    .iter()
                    .map(|(n, v)| abi::Header::new(n.to_vec(), v.to_vec()))
                    .collect(),
                body: req.body.to_vec(),
                ..RequestView::default()
            },
            connection: rsh_script::connection_facts(call.conn),
            persona_json: persona_json(call.facts, call.handler, call.config, call.params),
            state: snapshot(call.state, &self.limits),
            inputs: self.host.fresh_inputs(),
        };
        self.host
            .invoke_async(
                HandlerRef::new(call.module_sha256, call.handler),
                invocation,
            )
            .await
            .map_err(|e| HandlerError(e.to_string()))
    }
}

fn persona_json(
    facts: &Value,
    handler: &str,
    config: &Value,
    params: &[(String, Vec<u8>)],
) -> String {
    let mut root = match facts {
        Value::Object(m) => m.clone(),
        _ => serde_json::Map::new(),
    };
    let mut cfg = config.clone();
    if let Value::Object(m) = &mut cfg
        && !params.is_empty()
    {
        let p: serde_json::Map<String, Value> = params
            .iter()
            .map(|(k, v)| {
                (
                    k.clone(),
                    Value::String(String::from_utf8_lossy(v).into_owned()),
                )
            })
            .collect();
        m.entry("params").or_insert(Value::Object(p));
    }
    let mut handlers = serde_json::Map::new();
    handlers.insert(handler.to_owned(), cfg);
    root.insert("handlers".to_owned(), Value::Object(handlers));
    Value::Object(root).to_string()
}

fn chunk_sizes(len: usize, size: usize) -> Vec<usize> {
    let size = size.max(1);
    let mut out = Vec::new();
    let mut left = len;
    while left > 0 && out.len() < 65_535 {
        let n = size.min(left);
        out.push(n);
        left -= n;
    }
    if left > 0 {
        out.push(left);
    }
    out
}

/// Converts a guest plan into the runtime's handler response.
pub fn to_response(plan: abi::ResponsePlan) -> HandlerResponse {
    let body = Bytes::from(plan.body);
    let framing = match plan.framing {
        abi::Framing::ContentLength => Framing::ContentLength,
        abi::Framing::Chunked { chunk_size } => Framing::Chunked(ChunkPlan {
            sizes: chunk_sizes(
                body.len(),
                usize::try_from(chunk_size).unwrap_or(usize::MAX),
            ),
            upper: false,
            width: 0,
            trailers: Vec::new(),
        }),
        // The guest's headers are written as given and the body follows them unframed.
        abi::Framing::AsIs | abi::Framing::CloseDelimited => Framing::CloseDelimited,
    };
    HandlerResponse {
        status_line: (!plan.status_line.is_empty()).then(|| Bytes::from(plan.status_line)),
        headers: plan
            .headers
            .into_iter()
            .map(|h| PlannedHeader::Pair {
                name: Bytes::from(h.name),
                separator: Bytes::from_static(b": "),
                value: Bytes::from(h.value),
            })
            .collect(),
        line_ending: LineEnding::Crlf,
        body,
        framing,
        connection: match plan.disposition {
            abi::Disposition::KeepAlive => ConnectionDisposition::KeepAlive,
            abi::Disposition::Close => ConnectionDisposition::Close,
            abi::Disposition::Reset => ConnectionDisposition::Reset,
        },
    }
}

impl HandlerHost for ScriptHandlers {
    fn call<'a>(
        &'a self,
        call: HandlerCall<'a>,
    ) -> BoxFuture<'a, Result<HandlerResponse, HandlerError>> {
        Box::pin(async move { self.call_with_effects(call).await.map(|a| a.response) })
    }

    fn call_with_effects<'a>(
        &'a self,
        call: HandlerCall<'a>,
    ) -> BoxFuture<'a, Result<HandlerAnswer, HandlerError>> {
        Box::pin(async move {
            match self.invoke(&call).await? {
                HandlerOutcome::Miss => Err(HandlerError("handler declined".into())),
                HandlerOutcome::Respond(mut reply) => {
                    let fx = effects(&mut reply, call.state, &self.limits);
                    let response = reply
                        .response
                        .take()
                        .map(to_response)
                        .ok_or_else(|| HandlerError("handler returned no response".into()))?;
                    Ok(HandlerAnswer::new(response).with_effects(fx))
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handler_config_is_placed_under_handlers() {
        let facts = serde_json::json!({"host": {"name": "gw"}});
        let s = persona_json(&facts, "diag", &serde_json::json!({"mode": "ping"}), &[]);
        let v: Value = serde_json::from_str(&s).expect("json");
        assert_eq!(v["handlers"]["diag"]["mode"], "ping");
        assert_eq!(v["host"]["name"], "gw");
    }

    #[test]
    fn chunked_plan_covers_the_body() {
        let r = to_response(abi::ResponsePlan {
            status_line: b"HTTP/1.1 200 OK".to_vec(),
            headers: vec![],
            body: vec![b'x'; 10],
            framing: abi::Framing::Chunked { chunk_size: 4 },
            delay_ms: 0,
            disposition: abi::Disposition::Close,
        });
        match r.framing {
            Framing::Chunked(p) => assert_eq!(p.sizes, vec![4, 4, 2]),
            other => panic!("unexpected framing {other:?}"),
        }
        assert_eq!(r.connection, ConnectionDisposition::Close);
    }
}
