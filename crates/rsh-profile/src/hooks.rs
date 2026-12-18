//! Traits the caller implements: handler host, honeytoken source, signature verifier.

use std::collections::BTreeMap;

use bytes::Bytes;
use rsh_base::{BoxFuture, ConnInfo};
use serde::{Deserialize, Serialize};

use crate::plan::{ConnectionDisposition, Framing, LineEnding, PlannedHeader};
use crate::request::HttpRequestView;
use crate::state::FlowInstance;

/// Everything a handler receives.
#[derive(Clone, Copy, Debug)]
pub struct HandlerCall<'a> {
    pub profile: &'a str,
    /// Handler name (`handlers/<name>.wasm`).
    pub handler: &'a str,
    /// SHA-256 of the module, as verified at load time.
    pub module_sha256: &'a str,
    /// Module bytes.
    pub module: &'a Bytes,
    pub route: &'a str,
    pub request: &'a HttpRequestView,
    pub conn: &'a ConnInfo,
    pub facts: &'a serde_json::Value,
    /// Flow instances after this request's transitions, by flow id.
    pub flows: &'a BTreeMap<String, FlowInstance>,
    /// Parametric route parameters.
    pub params: &'a [(String, Vec<u8>)],
    /// Route-level handler configuration.
    pub config: &'a serde_json::Value,
    /// The handler's own session and actor variables, as its earlier answers left them
    /// ([`HandlerEffects::mutations`]).
    pub state: &'a HandlerState,
}

/// A handler's variables: one map per scope, keyed by name.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandlerState {
    pub session: BTreeMap<String, HandlerValue>,
    pub actor: BTreeMap<String, HandlerValue>,
}

/// A handler variable (the ABI's `StateValue`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HandlerValue {
    Null,
    Bool(bool),
    Int(i64),
    Text(String),
    Bytes(#[serde(with = "crate::lit::bytes_vec")] Vec<u8>),
}

/// Scope of a handler variable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HandlerScope {
    Session,
    Actor,
}

/// A change to a handler variable.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HandlerOp {
    /// Replace the value.
    Set(HandlerValue),
    /// Remove the variable.
    Delete,
    /// Add to an integer, saturating; a missing or non-integer value counts as 0.
    Add(i64),
}

/// One change to a handler's state, applied after the answer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct HandlerMutation {
    pub scope: HandlerScope,
    pub key: String,
    pub op: HandlerOp,
}

impl HandlerMutation {
    /// A mutation.
    pub fn new(scope: HandlerScope, key: impl Into<String>, op: HandlerOp) -> Self {
        Self {
            scope,
            key: key.into(),
            op,
        }
    }
}

impl HandlerState {
    /// Applies mutations in order (the ABI's `StateSnapshot::apply` semantics).
    pub fn apply(&mut self, mutations: &[HandlerMutation]) {
        for m in mutations {
            let map = match m.scope {
                HandlerScope::Session => &mut self.session,
                HandlerScope::Actor => &mut self.actor,
            };
            apply_op(map, &m.key, &m.op);
        }
    }
}

/// Applies one operation to a scope's map.
pub(crate) fn apply_op(map: &mut BTreeMap<String, HandlerValue>, key: &str, op: &HandlerOp) {
    match op {
        HandlerOp::Set(v) => {
            map.insert(key.to_owned(), v.clone());
        }
        HandlerOp::Delete => {
            map.remove(key);
        }
        HandlerOp::Add(d) => {
            let cur = match map.get(key) {
                Some(HandlerValue::Int(n)) => *n,
                _ => 0,
            };
            map.insert(key.to_owned(), HandlerValue::Int(cur.saturating_add(*d)));
        }
    }
}

/// A flow event a handler raises, applied like a route's `events` after the answer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct HandlerEvent {
    /// Flow id.
    pub flow: String,
    pub event: String,
}

impl HandlerEvent {
    /// An event.
    pub fn new(flow: impl Into<String>, event: impl Into<String>) -> Self {
        Self {
            flow: flow.into(),
            event: event.into(),
        }
    }
}

/// A honeytoken a handler asks for (the ABI's `HoneytokenRequest`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HandlerToken {
    /// The runtime resolves a token of `kind` through the [`HoneytokenSource`] (token id
    /// `handler:<handler>:<hex of placeholder>`) and substitutes it for every occurrence of
    /// `placeholder` in the response's headers and body.
    Mint {
        kind: String,
        #[serde(with = "crate::lit::bytes_vec")]
        placeholder: Vec<u8>,
    },
    /// The handler planted `value` itself; the runtime reports it.
    Register {
        kind: String,
        #[serde(with = "crate::lit::bytes_vec")]
        value: Vec<u8>,
    },
}

/// What a handler asks for besides its response.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct HandlerEffects {
    /// Flow events, applied in order after the route's own.
    pub events: Vec<HandlerEvent>,
    /// Honeytokens to mint into the response or to report.
    pub honeytokens: Vec<HandlerToken>,
    /// Changes to the handler's variables.
    pub mutations: Vec<HandlerMutation>,
    /// Latency class (a `latency.classes` name) replacing the route's; unknown names are
    /// ignored.
    pub latency_class: Option<String>,
    /// Labels reported in `Annotations::tags`.
    pub tags: Vec<String>,
}

/// A handler's response and effects ([`HandlerHost::call_with_effects`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct HandlerAnswer {
    pub response: HandlerResponse,
    pub effects: HandlerEffects,
}

impl HandlerAnswer {
    /// A response without effects.
    pub fn new(response: HandlerResponse) -> Self {
        Self {
            response,
            effects: HandlerEffects::default(),
        }
    }

    /// Sets the effects.
    pub fn with_effects(mut self, effects: HandlerEffects) -> Self {
        self.effects = effects;
        self
    }
}

/// A handler's answer, in the same terms as a template.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandlerResponse {
    /// Raw status line; `None` sends nothing.
    #[serde(with = "crate::lit::bytes_serde::opt")]
    pub status_line: Option<Bytes>,
    pub headers: Vec<PlannedHeader>,
    pub line_ending: LineEnding,
    #[serde(with = "crate::lit::bytes_serde")]
    pub body: Bytes,
    pub framing: Framing,
    pub connection: ConnectionDisposition,
}

/// Handler failure.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
#[error("handler error: {0}")]
pub struct HandlerError(pub String);

/// Runs handlers (WebAssembly in production; implemented by another crate).
pub trait HandlerHost: Send + Sync + 'static {
    fn call<'a>(
        &'a self,
        call: HandlerCall<'a>,
    ) -> BoxFuture<'a, Result<HandlerResponse, HandlerError>>;

    /// Like [`HandlerHost::call`], with the effects the handler asked for (flow events,
    /// honeytokens, state mutations, a latency class). The runtime calls this one; the
    /// default body answers [`HandlerHost::call`]'s response without effects.
    fn call_with_effects<'a>(
        &'a self,
        call: HandlerCall<'a>,
    ) -> BoxFuture<'a, Result<HandlerAnswer, HandlerError>> {
        Box::pin(async move { self.call(call).await.map(HandlerAnswer::new) })
    }
}

/// What the runtime asks a [`HoneytokenSource`] for.
#[derive(Clone, Copy, Debug)]
pub struct HoneytokenRequest<'a> {
    pub decoy: &'a str,
    pub profile: &'a str,
    /// Pack that declares the token (`None` for profile-level tokens).
    pub pack: Option<&'a str>,
    pub token: &'a str,
    pub kind: &'a str,
    /// Session the token is shown to, when rendering for a request.
    pub session: Option<&'a str>,
}

/// Resolves honeytoken placeholders to the values planted for this decoy.
pub trait HoneytokenSource: Send + Sync + 'static {
    /// The value, or `None` when no token is provisioned (the render then fails).
    fn resolve(&self, request: &HoneytokenRequest<'_>) -> Option<String>;
}

/// Verifies `signature.yaml` over the bytes of `manifest.yaml`.
pub trait SignatureVerifier: Send + Sync {
    /// `Ok` when `signature` is valid for `message` under `key_id`.
    fn verify(
        &self,
        algorithm: &str,
        key_id: &str,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), String>;
}
