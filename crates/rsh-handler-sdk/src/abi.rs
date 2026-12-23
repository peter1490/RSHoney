//! The handler ABI shared by the host (`rsh-script`) and handler modules.
//!
//! Every message crossing the sandbox boundary is an *envelope*:
//!
//! ```text
//! magic (4 bytes) | ABI version (u16, little endian) | postcard body (no trailing bytes)
//! ```
//!
//! | Message | Direction | Magic | Body type |
//! |---|---|---|---|
//! | call | host → guest | `RSHI` | [`Call`] |
//! | result | guest → host | `RSHR` | [`HandlerResult`] |
//! | manifest | guest → host | `RSHM` | [`Manifest`] |
//!
//! The body is the [postcard 1.x wire format](https://postcard.jamesmunns.com/wire-format)
//! of the Rust types below, fields in declaration order. Both sides reject an unknown magic,
//! an unknown version and trailing bytes. Any change to a type in this module — a field added,
//! removed or reordered, an enum variant inserted anywhere but the end — is a new
//! [`ABI_VERSION`]. `crates/rsh-script/ABI.md` is the normative description.
//!
//! **Version 2 of the result envelope** ([`RESULT_EFFECTS_VERSION`]) is the only addition so
//! far: a [`Reply`] whose [`Reply::effects`] are not empty is sent with version 2, its body
//! the version 1 body followed by the postcard encoding of [`Effects`]. Every other result,
//! and every call and manifest, keeps version 1, so the bytes of existing modules and hosts
//! are unchanged; [`decode_result`] accepts both.
//!
//! None of these types is recursive, so decoding needs bounded stack whatever the input.

use std::collections::BTreeMap;
use std::fmt;

use serde::ser::SerializeStruct;
use serde::{Deserialize, Serialize};

/// Version of the ABI this crate speaks. Bumped on any wire-visible change.
pub const ABI_VERSION: u16 = 1;

/// Version of a result envelope that carries [`Effects`] after its [`HandlerResult`].
pub const RESULT_EFFECTS_VERSION: u16 = 2;

/// Magic of a [`Call`] envelope.
pub const CALL_MAGIC: [u8; 4] = *b"RSHI";
/// Magic of a [`HandlerResult`] envelope.
pub const RESULT_MAGIC: [u8; 4] = *b"RSHR";
/// Magic of a [`Manifest`] envelope.
pub const MANIFEST_MAGIC: [u8; 4] = *b"RSHM";

/// Length of the envelope header (magic and version).
pub const HEADER_LEN: usize = 6;

/// Name of the exported linear memory.
pub const EXPORT_MEMORY: &str = "memory";
/// `rsh_alloc(len: i32) -> i32`: returns the address of `len` writable bytes, 0 on failure.
pub const EXPORT_ALLOC: &str = "rsh_alloc";
/// `rsh_describe() -> i64`: returns a packed pointer to a [`Manifest`] envelope.
pub const EXPORT_DESCRIBE: &str = "rsh_describe";
/// `rsh_invoke(ptr: i32, len: i32) -> i64`: runs a [`Call`] and returns a packed pointer to a
/// [`HandlerResult`] envelope.
pub const EXPORT_INVOKE: &str = "rsh_invoke";

/// Packs an address and a length into the `i64` returned by `rsh_describe` and `rsh_invoke`:
/// address in the high 32 bits, length in the low 32 bits.
pub fn pack_ptr_len(ptr: u32, len: u32) -> i64 {
    ((u64::from(ptr) << 32) | u64::from(len)) as i64
}

/// Inverse of [`pack_ptr_len`]: `(address, length)`.
pub fn unpack_ptr_len(packed: i64) -> (u32, u32) {
    let v = packed as u64;
    ((v >> 32) as u32, (v & 0xFFFF_FFFF) as u32)
}

// ---------------------------------------------------------------------------------------------
// Host → guest
// ---------------------------------------------------------------------------------------------

/// What the host sends to `rsh_invoke`: which handler to run, and its input.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Call {
    /// Name of the handler inside the module, as listed in its [`Manifest`].
    pub handler: String,
    pub invocation: Invocation,
}

/// Everything a handler may look at. A handler sees nothing else: no clock, no randomness,
/// no file, no network. Same invocation, same result.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Invocation {
    pub request: RequestView,
    pub connection: ConnectionFacts,
    /// The persona fact tree, as JSON text.
    pub persona_json: String,
    pub state: StateSnapshot,
    pub inputs: DeterministicInputs,
}

/// One request, as received. Every field is raw and lossless, even when malformed.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestView {
    /// Method token, for example `GET`.
    #[serde(with = "serde_bytes")]
    pub method: Vec<u8>,
    /// Request target exactly as sent (path and query, or absolute form).
    #[serde(with = "serde_bytes")]
    pub target: Vec<u8>,
    /// Protocol version token, for example `HTTP/1.1`.
    #[serde(with = "serde_bytes")]
    pub version: Vec<u8>,
    /// Header fields in wire order, names in their original case.
    pub headers: Vec<Header>,
    /// Decoded message body (after de-chunking), raw bytes.
    #[serde(with = "serde_bytes")]
    pub body: Vec<u8>,
    /// Protocol anomaly codes the parser noted (bare LF, duplicate Host, obs-fold…).
    pub anomalies: Vec<String>,
}

/// One header field.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Header {
    #[serde(with = "serde_bytes")]
    pub name: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub value: Vec<u8>,
}

impl Header {
    /// Builds a header from anything byte-like.
    pub fn new(name: impl Into<Vec<u8>>, value: impl Into<Vec<u8>>) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
        }
    }
}

/// Facts about the connection the request arrived on.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionFacts {
    /// Remote (attacker) address, textual form.
    pub peer_ip: String,
    pub peer_port: u16,
    /// Decoy address that was contacted, textual form.
    pub local_ip: String,
    pub local_port: u16,
    /// `tcp` or `udp`.
    pub transport: String,
    pub decoy_id: String,
    pub session_id: String,
    pub tls: Option<TlsFacts>,
}

/// Negotiated TLS parameters.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsFacts {
    pub version: String,
    pub cipher_suite: String,
    pub sni: Option<String>,
    pub alpn: Option<String>,
}

/// Session and actor variables at the time of the call. Keys are sorted, so the encoding of
/// a snapshot is canonical.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateSnapshot {
    /// Variables of this session.
    pub session: BTreeMap<String, StateValue>,
    /// Variables of this actor (shared across the actor's sessions).
    pub actor: BTreeMap<String, StateValue>,
}

impl StateSnapshot {
    /// Applies mutations in order, with the reference semantics of [`StateOp`]. The profile
    /// runtime applies them to its stores the same way; tests use this to simulate sessions.
    pub fn apply(&mut self, mutations: &[StateMutation]) {
        for m in mutations {
            let map = match m.scope {
                Scope::Session => &mut self.session,
                Scope::Actor => &mut self.actor,
            };
            match &m.op {
                StateOp::Set(v) => {
                    map.insert(m.key.clone(), v.clone());
                }
                StateOp::Delete => {
                    map.remove(&m.key);
                }
                StateOp::Add(delta) => {
                    let current = map.get(&m.key).and_then(StateValue::as_int).unwrap_or(0);
                    map.insert(
                        m.key.clone(),
                        StateValue::Int(current.saturating_add(*delta)),
                    );
                }
            }
        }
    }
}

/// A state variable. Deliberately flat: no nesting, so decoding is bounded.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum StateValue {
    Null,
    Bool(bool),
    Int(i64),
    Text(String),
    Bytes(#[serde(with = "serde_bytes")] Vec<u8>),
}

impl StateValue {
    /// The integer, if this is an [`StateValue::Int`].
    pub fn as_int(&self) -> Option<i64> {
        match self {
            Self::Int(v) => Some(*v),
            _ => None,
        }
    }

    /// The text, if this is a [`StateValue::Text`].
    pub fn as_text(&self) -> Option<&str> {
        match self {
            Self::Text(v) => Some(v),
            _ => None,
        }
    }

    /// The boolean, if this is a [`StateValue::Bool`].
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(v) => Some(*v),
            _ => None,
        }
    }

    /// The bytes, if this is a [`StateValue::Bytes`].
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Bytes(v) => Some(v),
            _ => None,
        }
    }
}

impl From<i64> for StateValue {
    fn from(v: i64) -> Self {
        Self::Int(v)
    }
}

impl From<bool> for StateValue {
    fn from(v: bool) -> Self {
        Self::Bool(v)
    }
}

impl From<&str> for StateValue {
    fn from(v: &str) -> Self {
        Self::Text(v.to_owned())
    }
}

impl From<String> for StateValue {
    fn from(v: String) -> Self {
        Self::Text(v)
    }
}

impl From<Vec<u8>> for StateValue {
    fn from(v: Vec<u8>) -> Self {
        Self::Bytes(v)
    }
}

/// Inputs the host draws for the handler, so that the handler itself stays deterministic and
/// replayable.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeterministicInputs {
    /// Wall-clock time as the decoy perceives it, milliseconds since the Unix epoch.
    pub unix_time_ms: u64,
    /// Fresh random bytes (cryptographic quality in production).
    #[serde(with = "serde_bytes")]
    pub random: Vec<u8>,
}

// ---------------------------------------------------------------------------------------------
// Guest → host
// ---------------------------------------------------------------------------------------------

/// What a handler returns.
// One value per invocation; boxing the reply would only complicate handler code.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum HandlerResult {
    /// No opinion: the profile runtime continues as if the handler did not exist.
    Miss,
    /// The handler's answer.
    Respond(Reply),
    /// The handler could not process the call (bad configuration, unknown handler name…).
    /// The host turns this into an error.
    Fail { reason: String },
}

/// A handler's answer: an optional response, state changes, and annotations.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reply {
    /// The response to send. `None` lets the route's own template answer, with the mutations
    /// and annotations below still applied.
    pub response: Option<ResponsePlan>,
    /// State changes, applied in order.
    pub mutations: Vec<StateMutation>,
    pub annotations: Annotations,
    /// Requests to the profile runtime beyond state and annotations. Not part of the
    /// version 1 body: [`encode_result`] sends them in a version 2 envelope when there are
    /// any, and [`decode_result`] restores them. Text formats such as JSON carry them as an
    /// `effects` field; binary serde formats other than the envelope skip them.
    pub effects: Effects,
}

// The postcard body of a reply is positional and older hosts and modules agree on it, so
// `effects` must not be in it. Text formats carry the field, so that a logged reply is whole.
impl Serialize for Reply {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let effects = serializer.is_human_readable() && !self.effects.is_empty();
        let mut s = serializer.serialize_struct("Reply", 3 + usize::from(effects))?;
        s.serialize_field("response", &self.response)?;
        s.serialize_field("mutations", &self.mutations)?;
        s.serialize_field("annotations", &self.annotations)?;
        if effects {
            s.serialize_field("effects", &self.effects)?;
        }
        s.end()
    }
}

impl<'de> Deserialize<'de> for Reply {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename = "Reply")]
        struct Body {
            response: Option<ResponsePlan>,
            mutations: Vec<StateMutation>,
            annotations: Annotations,
        }
        #[derive(Deserialize)]
        #[serde(rename = "Reply")]
        struct Whole {
            response: Option<ResponsePlan>,
            mutations: Vec<StateMutation>,
            annotations: Annotations,
            #[serde(default)]
            effects: Effects,
        }
        Ok(if deserializer.is_human_readable() {
            let w = Whole::deserialize(deserializer)?;
            Reply {
                response: w.response,
                mutations: w.mutations,
                annotations: w.annotations,
                effects: w.effects,
            }
        } else {
            let b = Body::deserialize(deserializer)?;
            Reply {
                response: b.response,
                mutations: b.mutations,
                annotations: b.annotations,
                effects: Effects::default(),
            }
        })
    }
}

/// What a reply asks of the profile runtime besides state and annotations (result envelope
/// version 2).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Effects {
    /// Flow events, applied in order after the route's own events.
    pub flow_events: Vec<FlowEvent>,
    /// Name of a latency class of the profile that replaces the route's.
    pub latency_class: Option<String>,
}

impl Effects {
    /// No effect requested.
    pub fn is_empty(&self) -> bool {
        self.flow_events.is_empty() && self.latency_class.is_none()
    }
}

/// An event for one of the profile's flows.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowEvent {
    /// Flow id.
    pub flow: String,
    /// Event name, as in a route's `events`.
    pub event: String,
}

/// The exact response to put on the wire.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponsePlan {
    /// Raw status line without its line terminator, for example `HTTP/1.1 200 OK`.
    #[serde(with = "serde_bytes")]
    pub status_line: Vec<u8>,
    /// Header fields in wire order, exactly as they must be sent.
    pub headers: Vec<Header>,
    #[serde(with = "serde_bytes")]
    pub body: Vec<u8>,
    pub framing: Framing,
    /// Delay before the response is sent, milliseconds. The host caps it.
    pub delay_ms: u32,
    pub disposition: Disposition,
}

/// How the body is delimited on the wire.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Framing {
    /// Headers and body are written verbatim; the handler supplied any framing header itself.
    AsIs,
    /// The engine sends a `Content-Length` matching the body.
    #[default]
    ContentLength,
    /// The engine sends the body with chunked transfer coding, in chunks of at most
    /// `chunk_size` bytes (0: one chunk).
    Chunked { chunk_size: u32 },
    /// The body ends when the connection closes.
    CloseDelimited,
}

/// What happens to the connection after the response.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Disposition {
    /// Keep the connection open for the next request.
    #[default]
    KeepAlive,
    /// Close the connection gracefully after the response.
    Close,
    /// Abort the connection (TCP reset) after the response.
    Reset,
}

/// One change to session or actor state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateMutation {
    pub scope: Scope,
    pub key: String,
    pub op: StateOp,
}

/// Which state a mutation targets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    Session,
    Actor,
}

/// A state operation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum StateOp {
    /// Replace the value.
    Set(StateValue),
    /// Remove the variable.
    Delete,
    /// Add to an integer, saturating; a missing or non-integer value counts as 0.
    Add(i64),
}

/// What the handler tells the pipeline about this exchange.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Annotations {
    /// Identifier of the logical route the handler served.
    pub route_id: Option<String>,
    /// Vulnerability pack and stage this exchange belongs to.
    pub vuln: Option<VulnMark>,
    /// Honeytokens to mint or to record.
    pub honeytokens: Vec<HoneytokenRequest>,
    /// Free-form labels for the event stream.
    pub tags: Vec<String>,
}

/// Position of an exchange in a vulnerability pack.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VulnMark {
    /// Pack identifier, for example `cve-2024-0000`.
    pub pack: String,
    /// Stage: `detect`, `trigger`, `outcome`…
    pub stage: String,
}

/// A honeytoken the handler wants planted in the response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum HoneytokenRequest {
    /// The host mints a token of `kind` and substitutes it for every occurrence of
    /// `placeholder` in the response's headers and body before sending.
    Mint {
        kind: String,
        #[serde(with = "serde_bytes")]
        placeholder: Vec<u8>,
    },
    /// The handler derived `value` itself and placed it in the response; the host records it
    /// as planted in this session.
    Register {
        kind: String,
        #[serde(with = "serde_bytes")]
        value: Vec<u8>,
    },
}

/// What a module declares about itself, returned by `rsh_describe`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    /// Version of the SDK (or other toolchain) that built the module, informative.
    pub sdk_version: String,
    /// Names of the handlers the module serves.
    pub handlers: Vec<String>,
}

// ---------------------------------------------------------------------------------------------
// Codec
// ---------------------------------------------------------------------------------------------

/// Why an envelope could not be decoded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// Fewer bytes than the envelope header.
    Truncated { len: usize },
    /// The magic is not the one expected for this message.
    BadMagic { expected: [u8; 4], found: [u8; 4] },
    /// The ABI version is not one this side speaks.
    UnsupportedVersion { found: u16, supported: u16 },
    /// The body does not decode as the expected type.
    Body(String),
    /// Bytes remain after the body.
    TrailingBytes { count: usize },
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated { len } => write!(f, "envelope truncated ({len} bytes)"),
            Self::BadMagic { expected, found } => write!(
                f,
                "bad envelope magic: expected {}, found {}",
                hex::encode(expected),
                hex::encode(found)
            ),
            Self::UnsupportedVersion { found, supported } => {
                write!(
                    f,
                    "unsupported ABI version {found} (this side speaks {supported})"
                )
            }
            Self::Body(e) => write!(f, "malformed body: {e}"),
            Self::TrailingBytes { count } => write!(f, "{count} trailing bytes after body"),
        }
    }
}

impl std::error::Error for DecodeError {}

/// A value could not be encoded (should not happen for the types of this module).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncodeError(pub String);

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "encoding failed: {}", self.0)
    }
}

impl std::error::Error for EncodeError {}

fn encode<T: Serialize>(magic: [u8; 4], value: &T) -> Result<Vec<u8>, EncodeError> {
    encode_version(magic, ABI_VERSION, value)
}

fn encode_version<T: Serialize>(
    magic: [u8; 4],
    version: u16,
    value: &T,
) -> Result<Vec<u8>, EncodeError> {
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(&magic);
    out.extend_from_slice(&version.to_le_bytes());
    postcard::to_extend(value, out).map_err(|e| EncodeError(e.to_string()))
}

/// Reads and checks an envelope header, returning the body.
pub fn split_envelope(magic: [u8; 4], bytes: &[u8]) -> Result<&[u8], DecodeError> {
    split_envelope_versions(magic, bytes, ABI_VERSION, ABI_VERSION).map(|(_, body)| body)
}

/// Reads and checks an envelope header whose version may be any of `min..=max`, returning
/// the version and the body.
pub fn split_envelope_versions(
    magic: [u8; 4],
    bytes: &[u8],
    min: u16,
    max: u16,
) -> Result<(u16, &[u8]), DecodeError> {
    let truncated = DecodeError::Truncated { len: bytes.len() };
    let found: [u8; 4] = bytes
        .get(..4)
        .and_then(|m| m.try_into().ok())
        .ok_or_else(|| truncated.clone())?;
    let version: [u8; 2] = bytes
        .get(4..HEADER_LEN)
        .and_then(|v| v.try_into().ok())
        .ok_or(truncated)?;
    if found != magic {
        return Err(DecodeError::BadMagic {
            expected: magic,
            found,
        });
    }
    let version = u16::from_le_bytes(version);
    if !(min..=max).contains(&version) {
        return Err(DecodeError::UnsupportedVersion {
            found: version,
            supported: max,
        });
    }
    Ok((version, bytes.get(HEADER_LEN..).unwrap_or_default()))
}

fn decode<'a, T: Deserialize<'a>>(magic: [u8; 4], bytes: &'a [u8]) -> Result<T, DecodeError> {
    let body = split_envelope(magic, bytes)?;
    let (value, rest) =
        postcard::take_from_bytes::<T>(body).map_err(|e| DecodeError::Body(e.to_string()))?;
    if !rest.is_empty() {
        return Err(DecodeError::TrailingBytes { count: rest.len() });
    }
    Ok(value)
}

/// Encodes a call envelope.
pub fn encode_call(call: &Call) -> Result<Vec<u8>, EncodeError> {
    encode(CALL_MAGIC, call)
}

/// Encodes a call envelope from its parts, without cloning the invocation.
pub fn encode_call_parts(handler: &str, invocation: &Invocation) -> Result<Vec<u8>, EncodeError> {
    #[derive(Serialize)]
    struct CallRef<'a> {
        handler: &'a str,
        invocation: &'a Invocation,
    }
    encode(
        CALL_MAGIC,
        &CallRef {
            handler,
            invocation,
        },
    )
}

/// Decodes a call envelope.
pub fn decode_call(bytes: &[u8]) -> Result<Call, DecodeError> {
    decode(CALL_MAGIC, bytes)
}

/// Encodes a result envelope: version 1, or [`RESULT_EFFECTS_VERSION`] when the reply has
/// [`Effects`].
pub fn encode_result(result: &HandlerResult) -> Result<Vec<u8>, EncodeError> {
    match result {
        HandlerResult::Respond(reply) if !reply.effects.is_empty() => {
            let out = encode_version(RESULT_MAGIC, RESULT_EFFECTS_VERSION, result)?;
            postcard::to_extend(&reply.effects, out).map_err(|e| EncodeError(e.to_string()))
        }
        _ => encode(RESULT_MAGIC, result),
    }
}

/// Decodes a result envelope of version 1 or [`RESULT_EFFECTS_VERSION`].
pub fn decode_result(bytes: &[u8]) -> Result<HandlerResult, DecodeError> {
    let (version, body) =
        split_envelope_versions(RESULT_MAGIC, bytes, ABI_VERSION, RESULT_EFFECTS_VERSION)?;
    let body_error = |e: postcard::Error| DecodeError::Body(e.to_string());
    let (mut value, rest) = postcard::take_from_bytes::<HandlerResult>(body).map_err(body_error)?;
    let rest = if version == RESULT_EFFECTS_VERSION {
        let (effects, rest) = postcard::take_from_bytes::<Effects>(rest).map_err(body_error)?;
        match &mut value {
            HandlerResult::Respond(reply) => reply.effects = effects,
            _ => {
                return Err(DecodeError::Body(
                    "effects on a result that is not a reply".to_owned(),
                ));
            }
        }
        rest
    } else {
        rest
    };
    if !rest.is_empty() {
        return Err(DecodeError::TrailingBytes { count: rest.len() });
    }
    Ok(value)
}

/// Encodes a manifest envelope.
pub fn encode_manifest(manifest: &Manifest) -> Result<Vec<u8>, EncodeError> {
    encode(MANIFEST_MAGIC, manifest)
}

/// Decodes a manifest envelope.
pub fn decode_manifest(bytes: &[u8]) -> Result<Manifest, DecodeError> {
    decode(MANIFEST_MAGIC, bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Invocation {
        let mut state = StateSnapshot::default();
        state.session.insert("n".into(), StateValue::Int(3));
        state.actor.insert("seen".into(), StateValue::Bool(true));
        Invocation {
            request: RequestView {
                method: b"GET".to_vec(),
                target: b"/a?b=c".to_vec(),
                version: b"HTTP/1.1".to_vec(),
                headers: vec![
                    Header::new("Host", "x"),
                    Header::new(&b"X-\xff"[..], &b"\x00\x01"[..]),
                ],
                body: vec![0, 159, 146, 150],
                anomalies: vec!["bare-lf".into()],
            },
            connection: ConnectionFacts {
                peer_ip: "203.0.113.5".into(),
                peer_port: 4444,
                local_ip: "198.51.100.1".into(),
                local_port: 443,
                transport: "tcp".into(),
                decoy_id: "d".into(),
                session_id: "s".into(),
                tls: Some(TlsFacts::default()),
            },
            persona_json: "{\"a\":1}".into(),
            state,
            inputs: DeterministicInputs {
                unix_time_ms: 1_700_000_000_000,
                random: vec![7; 32],
            },
        }
    }

    #[test]
    fn call_round_trip_and_parts_agree() {
        let call = Call {
            handler: "h".into(),
            invocation: sample(),
        };
        let a = encode_call(&call).unwrap();
        let b = encode_call_parts("h", &call.invocation).unwrap();
        assert_eq!(a, b);
        assert_eq!(&a[..4], b"RSHI");
        assert_eq!(decode_call(&a).unwrap(), call);
    }

    #[test]
    fn result_round_trip() {
        let r = HandlerResult::Respond(Reply {
            response: Some(ResponsePlan {
                status_line: b"HTTP/1.1 200 OK".to_vec(),
                headers: vec![Header::new("A", "b")],
                body: b"x".to_vec(),
                framing: Framing::Chunked { chunk_size: 3 },
                delay_ms: 5,
                disposition: Disposition::Reset,
            }),
            mutations: vec![StateMutation {
                scope: Scope::Actor,
                key: "k".into(),
                op: StateOp::Add(-2),
            }],
            annotations: Annotations {
                route_id: Some("r".into()),
                vuln: Some(VulnMark {
                    pack: "p".into(),
                    stage: "detect".into(),
                }),
                honeytokens: vec![HoneytokenRequest::Mint {
                    kind: "aws".into(),
                    placeholder: b"@@".to_vec(),
                }],
                tags: vec!["t".into()],
            },
            effects: Effects::default(),
        });
        let bytes = encode_result(&r).unwrap();
        assert_eq!(decode_result(&bytes).unwrap(), r);
    }

    #[test]
    fn a_reply_is_whole_in_text_and_positional_in_binary() {
        let mut reply = Reply::default();
        reply.effects.latency_class = Some("illustrative-slow".into());
        // Text formats carry the effects and read them back.
        let text = serde_json::to_string(&reply).unwrap();
        assert!(
            text.contains("\"latency_class\":\"illustrative-slow\""),
            "{text}"
        );
        assert_eq!(serde_json::from_str::<Reply>(&text).unwrap(), reply);
        // Without effects the text is as it always was.
        let plain = serde_json::to_string(&Reply::default()).unwrap();
        assert!(!plain.contains("effects"), "{plain}");
        assert_eq!(
            serde_json::from_str::<Reply>(&plain).unwrap(),
            Reply::default()
        );
        // The postcard body does not change: the envelope adds the effects itself.
        let binary = postcard::to_allocvec(&reply).unwrap();
        assert_eq!(binary, postcard::to_allocvec(&Reply::default()).unwrap());
        assert_eq!(
            postcard::from_bytes::<Reply>(&binary).unwrap(),
            Reply::default()
        );
        let envelope = encode_result(&HandlerResult::Respond(reply.clone())).unwrap();
        assert_eq!(
            decode_result(&envelope).unwrap(),
            HandlerResult::Respond(reply)
        );
    }

    /// Golden bytes, hand-derived from `crates/rsh-script/ABI.md` §4–§5. If this test fails,
    /// the wire format changed: bump `ABI_VERSION` and update the document.
    #[test]
    fn golden_call_bytes_match_the_spec() {
        let mut session = BTreeMap::new();
        session.insert("n".to_owned(), StateValue::Int(-1));
        let call = Call {
            handler: "h".into(),
            invocation: Invocation {
                request: RequestView {
                    method: b"GET".to_vec(),
                    target: b"/".to_vec(),
                    headers: vec![Header::new("A", "b")],
                    ..Default::default()
                },
                connection: ConnectionFacts {
                    peer_port: 300,
                    ..Default::default()
                },
                persona_json: "{}".into(),
                state: StateSnapshot {
                    session,
                    actor: BTreeMap::new(),
                },
                inputs: DeterministicInputs {
                    unix_time_ms: 1,
                    random: vec![0xAA],
                },
            },
        };
        let expected: &[u8] = b"RSHI\x01\x00\
            \x01h\
            \x03GET\x01/\x00\x01\x01A\x01b\x00\x00\
            \x00\xac\x02\x00\x00\x00\x00\x00\x00\
            \x02{}\
            \x01\x01n\x02\x01\x00\
            \x01\x01\xaa";
        assert_eq!(encode_call(&call).unwrap(), expected);
    }

    #[test]
    fn golden_result_bytes_match_the_spec() {
        let r = HandlerResult::Respond(Reply {
            response: Some(ResponsePlan {
                status_line: b"S".to_vec(),
                headers: vec![],
                body: b"x".to_vec(),
                framing: Framing::Chunked { chunk_size: 2 },
                delay_ms: 0,
                disposition: Disposition::Reset,
            }),
            mutations: vec![StateMutation {
                scope: Scope::Actor,
                key: "k".into(),
                op: StateOp::Add(1),
            }],
            annotations: Annotations::default(),
            effects: Effects::default(),
        });
        let expected: &[u8] = b"RSHR\x01\x00\
            \x01\x01\x01S\x00\x01x\x02\x02\x00\x02\
            \x01\x01\x01k\x02\x02\
            \x00\x00\x00\x00";
        assert_eq!(encode_result(&r).unwrap(), expected);
        assert_eq!(decode_result(expected).unwrap(), r);
    }

    #[test]
    fn apply_follows_the_reference_semantics() {
        let mut s = StateSnapshot::default();
        s.session.insert("t".into(), StateValue::Text("x".into()));
        s.apply(&[
            StateMutation {
                scope: Scope::Session,
                key: "t".into(),
                op: StateOp::Add(2),
            },
            StateMutation {
                scope: Scope::Actor,
                key: "m".into(),
                op: StateOp::Set(StateValue::Int(i64::MAX)),
            },
            StateMutation {
                scope: Scope::Actor,
                key: "m".into(),
                op: StateOp::Add(5),
            },
            StateMutation {
                scope: Scope::Session,
                key: "gone".into(),
                op: StateOp::Delete,
            },
        ]);
        assert_eq!(s.session.get("t"), Some(&StateValue::Int(2)));
        assert_eq!(s.actor.get("m"), Some(&StateValue::Int(i64::MAX)));
    }

    #[test]
    fn miss_is_seven_bytes() {
        let bytes = encode_result(&HandlerResult::Miss).unwrap();
        assert_eq!(bytes, b"RSHR\x01\x00\x00");
    }

    #[test]
    fn rejects_wrong_magic_version_and_trailing() {
        let mut bytes = encode_result(&HandlerResult::Miss).unwrap();
        assert!(matches!(
            decode_call(&bytes),
            Err(DecodeError::BadMagic { .. })
        ));
        bytes[4] = 3;
        assert_eq!(
            decode_result(&bytes),
            Err(DecodeError::UnsupportedVersion {
                found: 3,
                supported: RESULT_EFFECTS_VERSION
            })
        );
        bytes[4] = 1;
        bytes.push(0);
        assert_eq!(
            decode_result(&bytes),
            Err(DecodeError::TrailingBytes { count: 1 })
        );
        assert_eq!(
            decode_result(b"RSH"),
            Err(DecodeError::Truncated { len: 3 })
        );
        let mut call = encode_call_parts("h", &Invocation::default()).unwrap();
        call.push(0);
        assert_eq!(
            decode_call(&call),
            Err(DecodeError::TrailingBytes { count: 1 })
        );
        let mut manifest = encode_manifest(&Manifest {
            sdk_version: "1".into(),
            handlers: vec!["h".into()],
        })
        .unwrap();
        manifest.push(0);
        assert_eq!(
            decode_manifest(&manifest),
            Err(DecodeError::TrailingBytes { count: 1 })
        );
    }

    #[test]
    fn pack_round_trip() {
        for (p, l) in [(0, 0), (1, 2), (u32::MAX, u32::MAX), (0x8000_0000, 7)] {
            assert_eq!(unpack_ptr_len(pack_ptr_len(p, l)), (p, l));
        }
    }
}
