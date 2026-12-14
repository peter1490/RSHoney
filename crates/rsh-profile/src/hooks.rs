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
