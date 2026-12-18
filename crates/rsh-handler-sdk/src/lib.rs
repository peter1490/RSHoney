//! `rsh-handler-sdk` — write RSHoney profile handlers in Rust and compile them to
//! WebAssembly.
//!
//! A *handler* is the piece of a profile that templates cannot express: a product-specific
//! token algorithm, a multi-step API. It is a pure function from an [`Invocation`] (the
//! request, the connection facts, the persona fact tree, the session and actor state, and the
//! time and random bytes the host drew) to a [`HandlerResult`]. It runs inside the
//! `rsh-script` sandbox with no ambient capability: no clock, no randomness, no I/O. Everything
//! it may use arrives in the invocation, so a handler is deterministic and replayable.
//!
//! ```
//! use rsh_handler_sdk::prelude::*;
//!
//! fn hello(inv: &Invocation) -> HandlerResult {
//!     // Everything an attacker can see comes from the persona, not from constants here.
//!     let Some(spec) = inv.persona_at::<ResponseSpec>("/handlers/hello/response") else {
//!         return HandlerResult::Miss;
//!     };
//!     let host = inv.persona_at::<String>("/host/name").unwrap_or_default();
//!     Reply::new()
//!         .respond(spec.render(&[("host", &host)]))
//!         .route("hello")
//!         .into()
//! }
//!
//! rsh_handler_sdk::export_handlers! {
//!     "hello" => hello,
//! }
//! # fn main() {
//! # let inv = Invocation { persona_json: r#"{"host":{"name":"web01"},"handlers":{"hello":
//! #   {"response":{"status_line":"HTTP/1.1 200 OK","body":"hi {host}"}}}}"#.into(),
//! #   ..Default::default() };
//! # let out = rsh_handler_sdk::testing::run(RSH_HANDLERS, "hello", &inv).unwrap();
//! # let HandlerResult::Respond(r) = out else { panic!() };
//! # assert_eq!(r.response.unwrap().body, b"hi web01");
//! # }
//! ```
//!
//! Build the crate as a `cdylib` for `wasm32-unknown-unknown`. [`export_handlers!`] emits the
//! three exports the host expects (`rsh_alloc`, `rsh_describe`, `rsh_invoke`) on wasm, and a
//! `RSH_HANDLERS` table on every target so the same handlers can be unit-tested natively with
//! [`testing::run`]. The ABI is documented in `crates/rsh-script/ABI.md`.
//!
//! The SDK itself contains no `unsafe` code. The only unsafe-flagged items are the
//! `#[unsafe(no_mangle)]` export attributes the macro emits in the handler crate, so a handler
//! crate may use `#![deny(unsafe_code)]` but not `forbid`.
#![forbid(unsafe_code)]

pub mod abi;
pub mod encoding;
pub mod guest;

use serde::Deserialize;
use serde::de::DeserializeOwned;

pub use abi::{
    Annotations, Call, ConnectionFacts, DeterministicInputs, Disposition, Effects, FlowEvent,
    Framing, HandlerResult, Header, HoneytokenRequest, Invocation, Manifest, Reply, RequestView,
    ResponsePlan, Scope, StateMutation, StateOp, StateSnapshot, StateValue, TlsFacts, VulnMark,
};
pub use serde_json;

/// Version of this SDK, reported in each module's manifest.
pub const SDK_VERSION: &str = concat!("rsh-handler-sdk/", env!("CARGO_PKG_VERSION"));

/// The signature of a handler.
pub type HandlerFn = fn(&Invocation) -> HandlerResult;

/// A named handler, as listed by [`export_handlers!`].
#[derive(Clone, Copy, Debug)]
pub struct Registration {
    /// Name the profile uses to refer to the handler.
    pub name: &'static str,
    pub handler: HandlerFn,
}

/// Everything a handler usually needs.
pub mod prelude {
    pub use crate::encoding;
    pub use crate::{
        Annotations, Disposition, Framing, HandlerResult, Header, HoneytokenRequest, Invocation,
        Reply, ResponsePlan, ResponseSpec, Scope, StateOp, StateValue,
    };
}

// ---------------------------------------------------------------------------------------------
// Reading the invocation
// ---------------------------------------------------------------------------------------------

impl Invocation {
    /// Value of the first header named `name` (ASCII case-insensitive).
    pub fn header(&self, name: &str) -> Option<&[u8]> {
        self.request
            .headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(name.as_bytes()))
            .map(|h| h.value.as_slice())
    }

    /// Like [`Invocation::header`], as text when the value is valid UTF-8.
    pub fn header_str(&self, name: &str) -> Option<&str> {
        self.header(name).and_then(|v| std::str::from_utf8(v).ok())
    }

    /// Values of every header named `name`, in wire order.
    pub fn headers_all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a [u8]> + 'a {
        self.request
            .headers
            .iter()
            .filter(move |h| h.name.eq_ignore_ascii_case(name.as_bytes()))
            .map(|h| h.value.as_slice())
    }

    /// Path part of the target (before `?`), raw.
    pub fn path(&self) -> &[u8] {
        encoding::split_target(&self.request.target).0
    }

    /// Query part of the target (after `?`), raw.
    pub fn query(&self) -> Option<&[u8]> {
        encoding::split_target(&self.request.target).1
    }

    /// First query parameter named `name`, percent-decoded (`+` as space).
    pub fn query_param(&self, name: &str) -> Option<Vec<u8>> {
        let query = self.query()?;
        encoding::query_pairs(query)
            .into_iter()
            .find(|(k, _)| encoding::percent_decode(k, true) == name.as_bytes())
            .map(|(_, v)| encoding::percent_decode(v, true))
    }

    /// First cookie named `name` across all `Cookie` headers, raw.
    pub fn cookie(&self, name: &str) -> Option<&[u8]> {
        self.headers_all("cookie")
            .flat_map(encoding::cookie_pairs)
            .find(|(k, _)| *k == name.as_bytes())
            .map(|(_, v)| v)
    }

    /// The persona fact tree, parsed. `None` when it is not valid JSON.
    pub fn persona(&self) -> Option<serde_json::Value> {
        serde_json::from_str(&self.persona_json).ok()
    }

    /// The persona fact at a JSON pointer (`/host/name`), deserialised as `T`. `None` when the
    /// persona is not valid JSON, the pointer does not resolve, or the type does not match.
    ///
    /// While a handler runs under the module's dispatcher (in the sandbox, or through
    /// [`testing::run`]), the persona is parsed once per call and shared by every
    /// `persona_at`; called elsewhere it parses on every call.
    pub fn persona_at<T: DeserializeOwned>(&self, pointer: &str) -> Option<T> {
        match persona_cache::get(&self.persona_json) {
            Some(tree) => fact_at(tree.as_ref().as_ref()?, pointer),
            None => fact_at(&self.persona()?, pointer),
        }
    }

    /// A session variable.
    pub fn session(&self, key: &str) -> Option<&StateValue> {
        self.state.session.get(key)
    }

    /// An actor variable.
    pub fn actor(&self, key: &str) -> Option<&StateValue> {
        self.state.actor.get(key)
    }

    /// Wall-clock time supplied by the host, seconds since the Unix epoch.
    pub fn unix_time_secs(&self) -> u64 {
        self.inputs.unix_time_ms / 1000
    }

    /// Random bytes supplied by the host. May be shorter than a handler wants; use
    /// [`Invocation::random_or_derived`] when a fixed length is needed.
    pub fn random(&self) -> &[u8] {
        &self.inputs.random
    }

    /// `len` bytes derived from the host's random block (HMAC-SHA-256 in counter mode keyed by
    /// it, with `label` for domain separation). Deterministic for a given invocation.
    pub fn random_or_derived(&self, label: &str, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        let mut counter: u32 = 0;
        while out.len() < len {
            let mut msg = Vec::with_capacity(label.len().saturating_add(4));
            msg.extend_from_slice(label.as_bytes());
            msg.extend_from_slice(&counter.to_be_bytes());
            let block = encoding::hmac_sha256(&self.inputs.random, &msg);
            let take = len.saturating_sub(out.len()).min(block.len());
            out.extend_from_slice(block.get(..take).unwrap_or_default());
            counter = counter.wrapping_add(1);
        }
        out
    }
}

/// The persona of the call being dispatched, parsed once.
pub(crate) mod persona_cache {
    use std::cell::{Cell, RefCell};
    use std::rc::Rc;

    type Parsed = Rc<Option<serde_json::Value>>;

    thread_local! {
        static ACTIVE: Cell<bool> = const { Cell::new(false) };
        /// Address and length of the persona text, and its parse.
        static CACHE: RefCell<Option<(usize, usize, Parsed)>> = const { RefCell::new(None) };
    }

    /// Runs one handler call with the cache on. The invocation is borrowed for the whole
    /// call, so its persona text cannot move or change while the cache is keyed on it.
    pub(crate) fn scoped<R>(f: impl FnOnce() -> R) -> R {
        let was = ACTIVE.with(|a| a.replace(true));
        CACHE.with(|c| c.borrow_mut().take());
        let out = f();
        CACHE.with(|c| c.borrow_mut().take());
        ACTIVE.with(|a| a.set(was));
        out
    }

    /// The parse of `json`, from the cache while a call is dispatched; `None` otherwise.
    pub(crate) fn get(json: &str) -> Option<Parsed> {
        if !ACTIVE.with(Cell::get) {
            return None;
        }
        let key = (json.as_ptr() as usize, json.len());
        let hit = CACHE.with(|c| {
            c.borrow()
                .as_ref()
                .filter(|(p, l, _)| (*p, *l) == key)
                .map(|(_, _, v)| Rc::clone(v))
        });
        if let Some(v) = hit {
            return Some(v);
        }
        let parsed: Parsed = Rc::new(serde_json::from_str(json).ok());
        CACHE.with(|c| *c.borrow_mut() = Some((key.0, key.1, Rc::clone(&parsed))));
        Some(parsed)
    }
}

/// Reads the value at a JSON pointer in an already-parsed fact tree as `T`.
pub fn fact_at<T: DeserializeOwned>(tree: &serde_json::Value, pointer: &str) -> Option<T> {
    T::deserialize(tree.pointer(pointer)?).ok()
}

// ---------------------------------------------------------------------------------------------
// Building the answer
// ---------------------------------------------------------------------------------------------

impl ResponsePlan {
    /// A response with this raw status line, no headers, empty body, `Content-Length` framing,
    /// no delay, connection kept alive.
    pub fn new(status_line: impl Into<Vec<u8>>) -> Self {
        Self {
            status_line: status_line.into(),
            ..Self::default()
        }
    }

    /// Appends a header field.
    pub fn header(mut self, name: impl Into<Vec<u8>>, value: impl Into<Vec<u8>>) -> Self {
        self.headers.push(Header::new(name, value));
        self
    }

    /// Sets the body.
    pub fn body(mut self, body: impl Into<Vec<u8>>) -> Self {
        self.body = body.into();
        self
    }

    /// Sets the framing.
    pub fn framing(mut self, framing: Framing) -> Self {
        self.framing = framing;
        self
    }

    /// Sets the delay before sending.
    pub fn delay_ms(mut self, delay_ms: u32) -> Self {
        self.delay_ms = delay_ms;
        self
    }

    /// Sets what happens to the connection afterwards.
    pub fn disposition(mut self, disposition: Disposition) -> Self {
        self.disposition = disposition;
        self
    }
}

impl Reply {
    /// An empty reply: no response (the route template answers), no mutation, no annotation.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the response.
    pub fn respond(mut self, plan: ResponsePlan) -> Self {
        self.response = Some(plan);
        self
    }

    /// Appends a mutation.
    pub fn mutate(mut self, scope: Scope, key: impl Into<String>, op: StateOp) -> Self {
        self.mutations.push(StateMutation {
            scope,
            key: key.into(),
            op,
        });
        self
    }

    /// Sets a session variable.
    pub fn set_session(self, key: impl Into<String>, value: impl Into<StateValue>) -> Self {
        self.mutate(Scope::Session, key, StateOp::Set(value.into()))
    }

    /// Sets an actor variable.
    pub fn set_actor(self, key: impl Into<String>, value: impl Into<StateValue>) -> Self {
        self.mutate(Scope::Actor, key, StateOp::Set(value.into()))
    }

    /// Adds `delta` to an integer session variable.
    pub fn add_session(self, key: impl Into<String>, delta: i64) -> Self {
        self.mutate(Scope::Session, key, StateOp::Add(delta))
    }

    /// Adds `delta` to an integer actor variable.
    pub fn add_actor(self, key: impl Into<String>, delta: i64) -> Self {
        self.mutate(Scope::Actor, key, StateOp::Add(delta))
    }

    /// Deletes a variable.
    pub fn delete(self, scope: Scope, key: impl Into<String>) -> Self {
        self.mutate(scope, key, StateOp::Delete)
    }

    /// Sets the route identifier.
    pub fn route(mut self, route_id: impl Into<String>) -> Self {
        self.annotations.route_id = Some(route_id.into());
        self
    }

    /// Marks the exchange as a stage of a vulnerability pack.
    pub fn vuln(mut self, pack: impl Into<String>, stage: impl Into<String>) -> Self {
        self.annotations.vuln = Some(VulnMark {
            pack: pack.into(),
            stage: stage.into(),
        });
        self
    }

    /// Asks the host to mint a honeytoken of `kind` and substitute it for `placeholder`.
    pub fn mint_token(mut self, kind: impl Into<String>, placeholder: impl Into<Vec<u8>>) -> Self {
        self.annotations.honeytokens.push(HoneytokenRequest::Mint {
            kind: kind.into(),
            placeholder: placeholder.into(),
        });
        self
    }

    /// Records a token the handler derived and planted itself.
    pub fn register_token(mut self, kind: impl Into<String>, value: impl Into<Vec<u8>>) -> Self {
        self.annotations
            .honeytokens
            .push(HoneytokenRequest::Register {
                kind: kind.into(),
                value: value.into(),
            });
        self
    }

    /// Adds a free-form tag.
    pub fn tag(mut self, tag: impl Into<String>) -> Self {
        self.annotations.tags.push(tag.into());
        self
    }

    /// Raises an event on one of the profile's flows, applied after the route's own events
    /// (result envelope version 2).
    pub fn flow_event(mut self, flow: impl Into<String>, event: impl Into<String>) -> Self {
        self.effects.flow_events.push(FlowEvent {
            flow: flow.into(),
            event: event.into(),
        });
        self
    }

    /// Answers with the timing of one of the profile's latency classes instead of the
    /// route's (result envelope version 2).
    pub fn latency_class(mut self, class: impl Into<String>) -> Self {
        self.effects.latency_class = Some(class.into());
        self
    }
}

impl From<Reply> for HandlerResult {
    fn from(reply: Reply) -> Self {
        HandlerResult::Respond(reply)
    }
}

impl HandlerResult {
    /// A failure with this reason.
    pub fn fail(reason: impl Into<String>) -> Self {
        HandlerResult::Fail {
            reason: reason.into(),
        }
    }
}

/// A response described as data, typically read from the persona or the profile so that no
/// attacker-visible text is hard-coded in the handler (rule R1).
///
/// ```json
/// { "status_line": "HTTP/1.1 200 OK",
///   "headers": [["Content-Type", "application/json"]],
///   "body": "{\"token\":\"{token}\"}",
///   "framing": "content_length", "delay_ms": 0, "disposition": "keep_alive" }
/// ```
///
/// `{name}` placeholders in header values and the body are replaced by [`ResponseSpec::render`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct ResponseSpec {
    pub status_line: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
    pub framing: Framing,
    pub delay_ms: u32,
    pub disposition: Disposition,
}

impl ResponseSpec {
    /// Builds the response, replacing each `{name}` in header values and body by its value.
    /// Unknown placeholders are left as they are.
    pub fn render(&self, vars: &[(&str, &str)]) -> ResponsePlan {
        let subst = |text: &str| -> Vec<u8> {
            let mut out = text.to_owned();
            for (name, value) in vars {
                out = out.replace(&format!("{{{name}}}"), value);
            }
            out.into_bytes()
        };
        ResponsePlan {
            status_line: self.status_line.clone().into_bytes(),
            headers: self
                .headers
                .iter()
                .map(|(n, v)| Header::new(n.as_bytes(), subst(v)))
                .collect(),
            body: subst(&self.body),
            framing: self.framing,
            delay_ms: self.delay_ms,
            disposition: self.disposition,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Testing on the host
// ---------------------------------------------------------------------------------------------

/// Running handlers natively, through the same codec path the sandbox uses.
pub mod testing {
    use crate::abi::{self, DecodeError};
    use crate::{HandlerResult, Invocation, Manifest, Registration};

    /// Encodes a call to `handler`, dispatches it exactly as `rsh_invoke` would, and decodes
    /// the result.
    pub fn run(
        handlers: &[Registration],
        handler: &str,
        invocation: &Invocation,
    ) -> Result<HandlerResult, DecodeError> {
        let input = abi::encode_call_parts(handler, invocation)
            .map_err(|e| DecodeError::Body(e.to_string()))?;
        abi::decode_result(&crate::guest::dispatch(handlers, &input))
    }

    /// The manifest `rsh_describe` would return.
    pub fn manifest(handlers: &[Registration]) -> Result<Manifest, DecodeError> {
        abi::decode_manifest(&crate::guest::describe(handlers))
    }
}

/// Exports handlers from a module.
///
/// ```ignore
/// rsh_handler_sdk::export_handlers! {
///     "derive-token" => derive_token,
///     "session-counter" => session_counter,
/// }
/// ```
///
/// Expands to a `pub static RSH_HANDLERS: &[Registration]` on every target and, on
/// `wasm32`, to the `rsh_alloc`, `rsh_describe` and `rsh_invoke` exports. Use it once per
/// crate.
#[macro_export]
macro_rules! export_handlers {
    ($($name:literal => $func:path),+ $(,)?) => {
        /// The handlers this module exports, in declaration order.
        pub static RSH_HANDLERS: &[$crate::Registration] = &[
            $($crate::Registration { name: $name, handler: $func }),+
        ];

        /// ABI export: allocates the input buffer.
        #[cfg(target_arch = "wasm32")]
        #[allow(unsafe_code)]
        #[unsafe(no_mangle)]
        pub extern "C" fn rsh_alloc(len: i32) -> i32 {
            $crate::guest::wasm_alloc(len)
        }

        /// ABI export: describes the module.
        #[cfg(target_arch = "wasm32")]
        #[allow(unsafe_code)]
        #[unsafe(no_mangle)]
        pub extern "C" fn rsh_describe() -> i64 {
            $crate::guest::wasm_describe(RSH_HANDLERS)
        }

        /// ABI export: runs one call.
        #[cfg(target_arch = "wasm32")]
        #[allow(unsafe_code)]
        #[unsafe(no_mangle)]
        pub extern "C" fn rsh_invoke(ptr: i32, len: i32) -> i64 {
            $crate::guest::wasm_invoke(RSH_HANDLERS, ptr, len)
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inv() -> Invocation {
        Invocation {
            request: RequestView {
                method: b"GET".to_vec(),
                target: b"/p/q?a=1&name=J%C3%A9+R&a=2".to_vec(),
                version: b"HTTP/1.1".to_vec(),
                headers: vec![
                    Header::new("Host", "h"),
                    Header::new("cookie", "sid=1; theme=dark"),
                    Header::new("Cookie", "x=y"),
                ],
                ..Default::default()
            },
            persona_json: r#"{"host":{"name":"web01","ports":[80,443]}}"#.into(),
            inputs: DeterministicInputs {
                unix_time_ms: 12_345,
                random: vec![1, 2, 3],
            },
            ..Default::default()
        }
    }

    #[test]
    fn accessors() {
        let i = inv();
        assert_eq!(i.header("HOST"), Some(&b"h"[..]));
        assert_eq!(i.path(), b"/p/q");
        assert_eq!(i.query_param("a").as_deref(), Some(&b"1"[..]));
        assert_eq!(i.query_param("name").as_deref(), Some("Jé R".as_bytes()));
        assert_eq!(i.cookie("theme"), Some(&b"dark"[..]));
        assert_eq!(i.cookie("x"), Some(&b"y"[..]));
        assert_eq!(
            i.persona_at::<String>("/host/name").as_deref(),
            Some("web01")
        );
        assert_eq!(i.persona_at::<Vec<u16>>("/host/ports"), Some(vec![80, 443]));
        assert_eq!(i.persona_at::<String>("/nope"), None);
        assert_eq!(i.unix_time_secs(), 12);
        let a = i.random_or_derived("x", 70);
        assert_eq!(a.len(), 70);
        assert_eq!(a, i.random_or_derived("x", 70));
        assert_ne!(a, i.random_or_derived("y", 70));
    }

    #[test]
    fn spec_renders() {
        let spec: ResponseSpec = serde_json::from_str(
            r#"{"status_line":"HTTP/1.1 403 Forbidden","headers":[["X-T","{t}"]],
                "body":"{t}/{u}","framing":{"chunked":{"chunk_size":4}},"disposition":"close"}"#,
        )
        .unwrap();
        let plan = spec.render(&[("t", "abc")]);
        assert_eq!(plan.status_line, b"HTTP/1.1 403 Forbidden");
        assert_eq!(plan.headers, vec![Header::new("X-T", "abc")]);
        assert_eq!(plan.body, b"abc/{u}");
        assert_eq!(plan.framing, Framing::Chunked { chunk_size: 4 });
        assert_eq!(plan.disposition, Disposition::Close);
    }

    fn echo(inv: &Invocation) -> HandlerResult {
        Reply::new()
            .respond(ResponsePlan::new("HTTP/1.1 200 OK").body(inv.request.target.clone()))
            .add_session("n", 1)
            .mint_token("aws-key", "@@KEY@@")
            .into()
    }

    fn miss(_: &Invocation) -> HandlerResult {
        HandlerResult::Miss
    }

    export_handlers! {
        "echo" => echo,
        "miss" => miss,
    }

    #[test]
    fn macro_registers_and_dispatches() {
        let m = testing::manifest(RSH_HANDLERS).unwrap();
        assert_eq!(m.handlers, vec!["echo".to_owned(), "miss".to_owned()]);
        assert_eq!(m.sdk_version, SDK_VERSION);
        let HandlerResult::Respond(r) = testing::run(RSH_HANDLERS, "echo", &inv()).unwrap() else {
            panic!("expected a response");
        };
        assert_eq!(r.response.unwrap().body, inv().request.target);
        assert_eq!(
            testing::run(RSH_HANDLERS, "miss", &inv()).unwrap(),
            HandlerResult::Miss
        );
        assert!(matches!(
            testing::run(RSH_HANDLERS, "nope", &inv()).unwrap(),
            HandlerResult::Fail { .. }
        ));
    }
}
