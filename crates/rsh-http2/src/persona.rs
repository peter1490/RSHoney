//! [`H2Persona`]: everything about an HTTP/2 server that a client can observe.
//!
//! The engine holds no product behaviour of its own. Settings, frame ordering, HPACK choices,
//! DATA sizing, flow control, error reactions, limits and timeouts all come from here. A
//! persona is meant to be compiled from captures of a real product (rule R1); there is no
//! `Default` implementation on purpose.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::frame::{ErrorCode, SettingEntry, SettingId};
use crate::hpack::HpackEncoderPolicy;

/// Hard cap on the advertised `SETTINGS_HEADER_TABLE_SIZE` the engine accepts in a persona,
/// so a client cannot make the decoder hold more than this per connection.
pub const MAX_DECODER_TABLE_SIZE: u32 = 1 << 20;

/// Complete HTTP/2 behaviour of one product at one build.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct H2Persona {
    /// Free text: product, build and capture the persona was compiled from.
    pub label: String,
    pub preface: PrefacePolicy,
    pub settings_ack: SettingsAckPolicy,
    pub hpack: HpackEncoderPolicy,
    pub response_headers: ResponseHeaderPolicy,
    pub data: DataPolicy,
    pub flow_control: FlowControlPolicy,
    pub ping: PingPolicy,
    pub goaway: GoawayPolicy,
    pub errors: ErrorPolicy,
    pub limits: Limits,
    pub timeouts: Timeouts,
    pub cleartext: CleartextPolicy,
    /// What an HTTP/1 request gets on this endpoint when it is not upgraded.
    pub http1_on_h2_endpoint: Http1Reaction,
    /// CONNECT and extended CONNECT (RFC 8441) rules. Absent: as before this section
    /// existed (`:protocol` accepted like any known pseudo-header).
    #[serde(default)]
    pub connect: ConnectPolicy,
    /// Server push (RFC 9113 §8.4). Absent: no PUSH_PROMISE is ever sent.
    #[serde(default)]
    pub push: Option<PushPolicy>,
    /// Leniencies of the HPACK decoder. Absent: strict (RFC 7541).
    #[serde(default)]
    pub decoder: DecoderPolicy,
    /// Request checks beyond RFC 9113 that some servers apply. Absent: none.
    #[serde(default)]
    pub request_checks: RequestChecks,
    /// Request fields (lowercase names) a server takes once only: a second field of the
    /// same name raises [`Violation::DuplicateSingleField`] where the persona lists it.
    /// Absent: none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub single_value_fields: Vec<String>,
}

/// Where the engine's HPACK decoder is more lenient than RFC 7541.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DecoderPolicy {
    /// Accept Huffman padding longer than 7 bits when it is all one bits (§5.2 requires a
    /// decoding error).
    pub allow_long_huffman_padding: bool,
    /// Accept a dynamic table size update after a header field (§4.2 requires a decoding
    /// error).
    pub allow_late_size_update: bool,
}

/// Checks on request values that RFC 9113 does not make a protocol error but that some
/// servers refuse. Each failed check raises its [`Violation`]; CONNECT requests are not
/// checked for a path or a scheme (the CONNECT violations judge those).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RequestChecks {
    /// `:method` must be one or more of `A`–`Z`, `_` and `-`
    /// ([`Violation::InvalidMethod`]).
    pub method_uppercase: bool,
    /// `:method` must be a non-empty token of RFC 9110 §5.6.2
    /// ([`Violation::InvalidMethod`]).
    pub method_token: bool,
    /// `:path` must start with `/` and hold no byte of 0x20 or below, or 0x7f
    /// ([`Violation::InvalidPath`]; so `*` is refused, unless `options_asterisk`).
    pub path_origin_form: bool,
    /// With `path_origin_form`: `OPTIONS *` is accepted.
    pub options_asterisk: bool,
    /// `:authority` or `host` must be present ([`Violation::MissingAuthority`]).
    pub require_authority: bool,
    /// `:authority` and `host` must hold no byte of 0x20 or below, or 0x7f, and a `host`
    /// field must not be empty ([`Violation::InvalidAuthority`]).
    pub authority_token: bool,
    /// `:authority` and `host` must not hold `@`, so no userinfo
    /// ([`Violation::InvalidAuthority`]).
    pub authority_no_userinfo: bool,
    /// No field value may hold a byte below 0x20 other than tab, or 0x7f
    /// ([`Violation::InvalidHeaderValue`]; NUL, CR and LF are refused in any case).
    pub value_no_controls: bool,
    /// When both are sent, `host` must equal `:authority` (ASCII case aside)
    /// ([`Violation::HostMismatch`]).
    pub host_matches_authority: bool,
    /// `:scheme` of a request other than CONNECT must be `http` or `https`, ASCII case
    /// aside ([`Violation::InvalidScheme`]).
    pub scheme_http_or_https: bool,
    /// Bytes a regular field name may hold besides the uppercase letters, which are
    /// judged on their own ([`Violation::UppercaseHeaderName`]); any other byte raises
    /// [`Violation::InvalidHeaderName`]. Absent: the token characters of RFC 9110 §5.6.2.
    /// A server that only ignores a field with an odd name lists that byte here, and the
    /// request is served.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name_bytes: Option<ByteSet>,
    /// The `:path` of a CONNECT without `:protocol` that also has `:scheme` is read as a
    /// URI path: besides what `path_origin_form` refuses, a `%` that does not start two
    /// hexadecimal digits, `%00` and a `..` leading above the root
    /// ([`Violation::InvalidPath`]). A query is not looked at.
    pub connect_path_parsed: bool,
}

/// A set of byte values, written as a list of hexadecimal bytes and inclusive ranges
/// (`["21", "23-27", "80-ff"]`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Vec<String>", into = "Vec<String>")]
pub struct ByteSet([u64; 4]);

impl ByteSet {
    /// Adds `byte`.
    pub fn insert(&mut self, byte: u8) {
        if let Some(word) = self.0.get_mut(usize::from(byte / 64)) {
            *word |= 1 << (byte % 64);
        }
    }

    /// Whether `byte` is in the set.
    pub fn contains(&self, byte: u8) -> bool {
        self.0
            .get(usize::from(byte / 64))
            .is_some_and(|word| word & (1 << (byte % 64)) != 0)
    }
}

impl FromIterator<u8> for ByteSet {
    fn from_iter<I: IntoIterator<Item = u8>>(bytes: I) -> Self {
        let mut set = ByteSet::default();
        for byte in bytes {
            set.insert(byte);
        }
        set
    }
}

impl TryFrom<Vec<String>> for ByteSet {
    type Error = String;

    fn try_from(entries: Vec<String>) -> Result<Self, String> {
        let byte = |text: &str| {
            u8::from_str_radix(text, 16).map_err(|_| format!("not a hexadecimal byte: {text:?}"))
        };
        let mut set = ByteSet::default();
        for entry in &entries {
            let (first, last) = entry.split_once('-').unwrap_or((entry, entry));
            let (first, last) = (byte(first)?, byte(last)?);
            if first > last {
                return Err(format!("empty byte range: {entry:?}"));
            }
            for b in first..=last {
                set.insert(b);
            }
        }
        Ok(set)
    }
}

impl From<ByteSet> for Vec<String> {
    fn from(set: ByteSet) -> Self {
        let mut ranges: Vec<(u8, u8)> = Vec::new();
        for b in (0..=u8::MAX).filter(|&b| set.contains(b)) {
            match ranges.last_mut() {
                Some((_, last)) if last.checked_add(1) == Some(b) => *last = b,
                _ => ranges.push((b, b)),
            }
        }
        ranges
            .into_iter()
            .map(|(first, last)| {
                if first == last {
                    format!("{first:02x}")
                } else {
                    format!("{first:02x}-{last:02x}")
                }
            })
            .collect()
    }
}

/// Server push: which responses carry promises, what the promised requests look like and
/// where the PUSH_PROMISE frames go.
///
/// Nothing is pushed while the client's `SETTINGS_ENABLE_PUSH` is 0, after a GOAWAY in either
/// direction, on a stream the server has already ended, or beyond the client's
/// `SETTINGS_MAX_CONCURRENT_STREAMS` (pushed streams not yet closed, reserved ones included).
/// The promised request goes to the handler like any request, with
/// [`crate::StreamMeta::pushed_from`] set; its answer is written on the promised stream.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PushPolicy {
    /// Where the PUSH_PROMISE frames go on the associated stream.
    pub placement: PushPlacement,
    /// Pseudo-header order of each promised request: a permutation of `:method`, `:scheme`,
    /// `:authority`, `:path`. `:scheme` and `:authority` are those of the associated request.
    pub pseudo_order: Vec<String>,
    /// Request fields copied, in this order, from the associated request when it has them
    /// (lowercase names, for example `user-agent`, `accept-encoding`).
    #[serde(default)]
    pub copy_headers: Vec<String>,
    /// Most promises per associated response.
    pub max_per_response: u32,
    /// Most promises per connection.
    pub max_per_connection: u32,
    /// RFC 9218 urgency of pushed responses (`data.priority: rfc9218`). Absent: 3. Under
    /// `rfc7540` a pushed stream depends on its associated stream with weight 16 (RFC 7540
    /// §5.3.5).
    #[serde(default = "default_urgency")]
    pub urgency: u8,
    /// RFC 9218 incremental flag of pushed responses. Absent: `false`.
    #[serde(default)]
    pub incremental: bool,
    /// Rules, first match wins.
    pub rules: Vec<PushRule>,
}

fn default_urgency() -> u8 {
    3
}

fn default_get() -> String {
    "GET".into()
}

/// Position of the PUSH_PROMISE frames on the associated stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PushPlacement {
    /// Before the response HEADERS (after the response delay).
    BeforeHeaders,
    /// After the response HEADERS, before its DATA. A response whose HEADERS end the stream
    /// gets its promises before the HEADERS instead.
    AfterHeaders,
}

/// Which requests carry promises.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PushRule {
    /// `:path` of the request, exact, or a prefix when it ends with `*` (the query is part
    /// of the path).
    pub path: String,
    /// `:method` of the request. Absent: `GET`.
    #[serde(default = "default_get")]
    pub method: String,
    /// Response statuses that carry the promises. Absent or empty: 200 only.
    #[serde(default)]
    pub statuses: Vec<u16>,
    /// The promised requests, in promise order.
    pub promises: Vec<PushPromiseSpec>,
}

/// One promised request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PushPromiseSpec {
    /// `:path` of the promised request.
    pub path: String,
    /// `:method`: `GET` or `HEAD` (RFC 9113 §8.4: safe and cacheable). Absent: `GET`.
    #[serde(default = "default_get")]
    pub method: String,
    /// Fields added after the copied ones, in this order.
    #[serde(default)]
    pub headers: Vec<PushField>,
}

impl PushPromiseSpec {
    /// A `GET` of `path` with no field beyond the copied ones.
    pub fn get(path: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            method: default_get(),
            headers: Vec::new(),
        }
    }

    /// Adds a field after the copied ones.
    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push(PushField {
            name: name.into(),
            value: value.into(),
        });
        self
    }

    /// What a promise may be: an origin-form path, `GET` or `HEAD`, lowercase field names.
    pub(crate) fn check(&self) -> Result<(), String> {
        if !self.path.starts_with('/') || self.path.bytes().any(|b| b <= b' ' || b == 0x7f) {
            return Err("path: an origin-form path".into());
        }
        if self.method != "GET" && self.method != "HEAD" {
            return Err("method: GET or HEAD".into());
        }
        if self.headers.len() > PushPolicy::MAX_FIELDS
            || !self.headers.iter().all(|f| {
                is_lower_token(&f.name) && !f.value.bytes().any(|b| matches!(b, 0 | b'\r' | b'\n'))
            })
        {
            return Err(format!(
                "headers: at most {} lowercase fields",
                PushPolicy::MAX_FIELDS
            ));
        }
        Ok(())
    }
}

/// A field name a promised request may carry: a lowercase token.
fn is_lower_token(n: &str) -> bool {
    !n.is_empty()
        && n.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_.!#$%&'*+^`|~".contains(&b)
        })
}

/// A field of a promised request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PushField {
    pub name: String,
    pub value: String,
}

impl PushPolicy {
    const MAX_RULES: usize = 256;
    const MAX_PROMISES: usize = 64;
    const MAX_FIELDS: usize = 64;

    fn validate(&self) -> Result<(), String> {
        let mut order = self.pseudo_order.clone();
        order.sort();
        if order != [":authority", ":method", ":path", ":scheme"] {
            return Err(
                "push.pseudo_order must be a permutation of :method, :scheme, :authority, :path"
                    .into(),
            );
        }
        if self.urgency > 7 {
            return Err("push.urgency must be in 0..=7".into());
        }
        if self.rules.len() > Self::MAX_RULES {
            return Err(format!("push.rules: at most {}", Self::MAX_RULES));
        }
        if self.copy_headers.len() > Self::MAX_FIELDS
            || !self.copy_headers.iter().all(|n| is_lower_token(n))
        {
            return Err(format!(
                "push.copy_headers: at most {} lowercase field names",
                Self::MAX_FIELDS
            ));
        }
        for (i, r) in self.rules.iter().enumerate() {
            if r.path.is_empty() || r.promises.len() > Self::MAX_PROMISES {
                return Err(format!(
                    "push.rules[{i}]: a path and at most {} promises",
                    Self::MAX_PROMISES
                ));
            }
            for (j, p) in r.promises.iter().enumerate() {
                p.check()
                    .map_err(|e| format!("push.rules[{i}].promises[{j}].{e}"))?;
            }
        }
        Ok(())
    }
}

/// CONNECT handling.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConnectPolicy {
    /// Check `:protocol` (RFC 8441 §4): allowed only on CONNECT, and only when the preface
    /// advertises `SETTINGS_ENABLE_CONNECT_PROTOCOL = 1`; otherwise
    /// [`Violation::ProtocolNotEnabled`]. Off: `:protocol` is accepted anywhere.
    pub check_protocol: bool,
}

/// Response bytes read and held in buffers, as a server that reads a file into a chain of
/// buffers does: a DATA frame never goes past the end of the data held. That end is set,
/// to the buffer boundary `count` buffers on, when the response starts, when the held data
/// has been sent and when the response resumes after a closed flow-control window.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadBuffers {
    /// Size of one buffer in bytes.
    pub buffer: u32,
    /// Buffers held at once.
    pub count: u32,
}

/// How written frames are grouped into transport writes (each group is one `write_all`
/// followed by a flush, which usually becomes its own TCP segment or TLS record).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlushPolicy {
    /// Everything produced in one engine turn is written at once.
    #[default]
    Batch,
    /// A write ends after each response HEADERS block (with its CONTINUATION frames).
    AfterHeaders,
    /// A write ends after each response frame (HEADERS block, DATA, RST_STREAM).
    PerFrame,
}

/// Whether client priority signals order response writing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PriorityMode {
    /// Priority signals are recorded only; ready streams are served by stream identifier.
    #[default]
    Ignore,
    /// RFC 7540 §5.3: a stream is served before the streams that depend on it; among
    /// streams at the same depth, higher weight first, then stream identifier. Uses the
    /// priority block of HEADERS and later PRIORITY frames.
    Rfc7540,
    /// RFC 9218: lower urgency first, then stream identifier. Uses the `priority` request
    /// header and PRIORITY_UPDATE frames (type 0x10); urgency 3 when absent.
    Rfc9218,
}

/// When the server connection preface is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrefaceTiming {
    /// As soon as the HTTP/2 connection starts (accept, or right after the 101 of an h2c
    /// upgrade), before reading anything.
    OnConnect,
    /// Once the 24-byte client preface has been read.
    AfterClientPreface,
    /// Once the client's first SETTINGS frame has been read.
    AfterClientSettings,
}

/// A frame sent right after the server's SETTINGS frame, in order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "frame", rename_all = "snake_case", deny_unknown_fields)]
pub enum PrefaceFrame {
    /// A connection-level WINDOW_UPDATE (enlarges the receive window by `increment`).
    WindowUpdate { increment: u32 },
    /// A PING with this opaque payload.
    Ping { opaque: [u8; 8] },
}

/// The server connection preface.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrefacePolicy {
    pub timing: PrefaceTiming,
    /// SETTINGS parameters, sent in this order (duplicates and unknown identifiers allowed).
    pub settings: Vec<SettingEntry>,
    /// Frames following the SETTINGS frame.
    #[serde(default)]
    pub then: Vec<PrefaceFrame>,
    /// With timing `on_connect`: before writing, take the client bytes that have already
    /// arrived, so that the preface and the answers to them leave in one write. Absent:
    /// the preface is written first.
    #[serde(default)]
    pub join_pending_input: bool,
    /// The response to a request that arrived in the same input as the client preface has
    /// its HEADERS and its DATA in separate writes. Absent: they follow `data.flush`, as
    /// those of later requests do.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub split_early_response: bool,
    /// On a TLS connection: bytes that differ from the client preface are a bad preface as
    /// soon as they arrive, instead of being read as an HTTP/1 request. Absent: `false`.
    #[serde(default)]
    pub reject_mismatch: bool,
}

/// How the client's SETTINGS frames are acknowledged.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettingsAckPolicy {
    /// Acknowledge at all (`false` is non-compliant and models broken servers).
    pub send: bool,
    /// Delay before the acknowledgement is written.
    pub delay_ms: u64,
    /// With timing `after_client_settings`: write the ACK before the server preface.
    pub before_server_preface: bool,
}

/// Where `:status` goes among the response header fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PseudoPlacement {
    First,
    /// After the regular fields (non-compliant).
    Last,
}

/// Casing applied to response field names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NameCase {
    /// ASCII lower case, as RFC 9113 requires.
    Lowercase,
    /// As the handler gave them (non-compliant if upper case is present).
    Preserve,
}

/// Response header block rules owned by the persona (ordering of regular fields is the
/// handler's, `last_fields` apart).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResponseHeaderPolicy {
    pub pseudo_placement: PseudoPlacement,
    pub name_case: NameCase,
    /// Regular fields written after all others, in this order, whatever order the handler
    /// gave them (lowercase names). Absent: the handler's order.
    #[serde(default)]
    pub last_fields: Vec<String>,
    /// Largest header block fragment per HEADERS or CONTINUATION frame (also capped by the
    /// peer's `SETTINGS_MAX_FRAME_SIZE`).
    pub max_fragment_size: u32,
}

/// Where END_STREAM goes when a response has a body and no trailers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EndStreamPlacement {
    /// On the last DATA frame carrying body bytes.
    OnLastData,
    /// On an extra empty DATA frame.
    SeparateEmptyFrame,
}

/// How a response without body and without trailers ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmptyBodyPolicy {
    /// END_STREAM on the HEADERS frame.
    EndStreamOnHeaders,
    /// HEADERS, then an empty DATA frame with END_STREAM.
    EmptyDataFrame,
}

/// Order in which concurrent responses are written.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scheduling {
    /// One frame per ready stream in turn, lowest stream identifier first.
    RoundRobin,
    /// Each ready stream writes until blocked before the next one starts.
    Sequential,
}

/// DATA frame production.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DataPolicy {
    /// Default body chunk per DATA frame (capped by the peer's `SETTINGS_MAX_FRAME_SIZE`).
    pub max_frame_size: u32,
    pub end_stream: EndStreamPlacement,
    pub empty_body: EmptyBodyPolicy,
    /// Pad length added to every DATA frame (0: no PADDED flag).
    pub padding: u8,
    /// When the flow-control window is smaller than the next frame: send what fits (`true`)
    /// or wait for a window large enough for the whole frame (`false`).
    pub split_to_window: bool,
    pub scheduling: Scheduling,
    /// Transport write boundaries. Absent: `batch`.
    #[serde(default)]
    pub flush: FlushPolicy,
    /// Use of client priority signals for the order in `scheduling`. Absent: `ignore`.
    #[serde(default)]
    pub priority: PriorityMode,
    /// How streams share the connection when `priority` is not `ignore`. Absent: `order`.
    #[serde(default)]
    pub priority_share: PriorityShare,
    /// Write a response that is ready at once before the next client frame is processed (a
    /// server that serves requests as it parses them). It keeps quickly answered requests
    /// from counting against `limits.max_concurrent_streams`. Absent: `false`.
    #[serde(default)]
    pub respond_inline: bool,
    /// Buffering that bounds DATA frames of responses with `BodyFraming::PolicyDefault`.
    /// Absent: frames are cut from the whole body.
    #[serde(default)]
    pub read_buffers: Option<ReadBuffers>,
    /// Bodies of `BodyFraming::PolicyDefault` are cut into frames as they are written: each
    /// takes what the frame size and the window allow, so a window smaller than a frame
    /// leaves no short remainder. Absent: frames are cut in advance, and one split by the
    /// window is completed by a frame of its own. `read_buffers` implies it.
    #[serde(default)]
    pub cut_as_written: bool,
    /// The RST_STREAM of `reset_unfinished_request` shares a write with the end of the
    /// response. Absent: it is written on its own.
    #[serde(default)]
    pub reset_joins_response: bool,
    /// RST_STREAM sent, with this code, after a response that ends while the client is
    /// still sending the request (RFC 9113 §8.1 allows `no_error`), once the handler has
    /// returned. Absent: the stream stays half-closed.
    #[serde(default)]
    pub reset_unfinished_request: Option<ErrorCode>,
    /// Take what the client has sent between the parts of a response too large for
    /// `limits.max_output_buffer_bytes`: a PING is answered and an RST_STREAM stops a
    /// download under way. Absent: `false`, nothing is read until all that the client's
    /// windows allow is written.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub read_while_writing: bool,
}

/// How priority signals divide the connection between ready streams.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PriorityShare {
    /// Priority only orders the streams of each turn; `scheduling` then applies.
    #[default]
    Order,
    /// Priority divides the bytes written (`scheduling` is not used):
    /// * `rfc7540`: a stream is served only when none of its ancestors with a response under
    ///   way can progress; the streams served share the bytes in proportion to their weight
    ///   (RFC 7540 §5.3.2). The tree follows §5.3: the exclusive flag adopts the parent's
    ///   other children, a stream moved under its own dependant first gives it its old
    ///   parent, and the children of a closed stream move to its parent.
    /// * `rfc9218`: only the lowest urgency that can progress is served (RFC 9218 §4). Within
    ///   it, the incremental streams (`i`) share the bytes equally, together with the
    ///   lowest-numbered non-incremental stream, which is served alone before the next one.
    Proportional,
}

/// When received DATA is credited back with WINDOW_UPDATE.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum WindowUpdatePolicy {
    /// Never credit (the peer stalls once its window is used).
    Never,
    /// Credit every DATA frame immediately.
    EveryFrame,
    /// Credit everything consumed once it reaches `bytes`.
    Threshold { bytes: u32 },
    /// For streams only: one WINDOW_UPDATE that opens the window to 2^31-1 when the
    /// request body is read, and nothing afterwards. A streaming handler reads it at its
    /// first call of [`crate::RequestBodyStream::next`]; a buffered request (which a real
    /// server may discard unread) has the window opened only once less than half of the
    /// initial window is left. The engine stops reading from the client while
    /// `limits.max_request_body_bytes` of streamed body wait for their handlers.
    MaximumOnRead,
}

/// Receive-side flow control.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlowControlPolicy {
    pub connection: WindowUpdatePolicy,
    /// Stream updates are only sent while the client may still send on the stream.
    pub stream: WindowUpdatePolicy,
}

/// PING handling.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PingPolicy {
    /// Answer PINGs with a PING ACK.
    pub respond: bool,
    pub delay_ms: u64,
}

/// Last-stream-identifier written in server GOAWAY frames.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LastStreamPolicy {
    /// Highest client stream the server accepted.
    HighestProcessed,
    /// Highest client stream identifier seen, accepted or not.
    HighestSeen,
    /// Highest client stream that began with a HEADERS frame that passed the frame-level
    /// checks (odd, higher than the last, not depending on itself, not an empty block),
    /// whether or not its header block then decoded.
    HighestOpened,
    /// [`LastStreamPolicy::HighestOpened`], but a stream above
    /// `limits.max_concurrent_streams` is not counted.
    HighestWithinLimit,
    /// Highest client stream whose request was handed to the handler or answered by the
    /// engine: a stream reset before that is not counted.
    HighestAnswered,
    Zero,
}

/// What the server does when the client sends GOAWAY.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum ClientGoawayReaction {
    /// Close at once.
    Close,
    /// Finish streams in progress, then close.
    FinishStreams,
    /// Answer with a GOAWAY of its own, then finish streams in progress and close.
    Reply {
        code: ErrorCode,
        #[serde(default)]
        debug: String,
    },
    /// Take no notice: the connection goes on as before.
    Ignore,
    /// With no stream open, `reply` and close. With streams open, those whose response is
    /// under way are finished first, then `reply` and close; requests not yet answered are
    /// dropped, and with no response under way the connection is closed without a GOAWAY.
    ReplyWhenIdle {
        code: ErrorCode,
        #[serde(default)]
        debug: String,
    },
}

/// GOAWAY behaviour.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GoawayPolicy {
    pub last_stream: LastStreamPolicy,
    /// The last-stream policy of a GOAWAY with NO_ERROR (a shutdown the server starts on
    /// its own: timeouts, the answer to a client GOAWAY). Absent: `last_stream`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shutdown_last_stream: Option<LastStreamPolicy>,
    /// After a GOAWAY that ends the connection, keep reading and discarding for this long
    /// (lets the peer receive the GOAWAY before the socket closes).
    pub linger_ms: u64,
    pub on_client_goaway: ClientGoawayReaction,
    /// After the header block of the request that brings the connection to this many
    /// accepted streams, send GOAWAY(NO_ERROR) naming it, serve what is open and close;
    /// later streams are ignored. Absent: no such limit.
    #[serde(default)]
    pub after_streams: Option<u32>,
    /// Whether the transport is shut down (on TLS: a close_notify) when the connection
    /// ends because the client closed its side. `false` drops it without. Absent: `true`.
    #[serde(default = "default_true")]
    pub shutdown_on_peer_close: bool,
    /// GOAWAY with this code when the client closes its sending side. Absent: none.
    #[serde(default)]
    pub on_peer_close: Option<ErrorCode>,
}

fn default_true() -> bool {
    true
}

/// Visible reaction to a [`Violation`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Reaction {
    /// The reaction RFC 9113 prescribes for this violation (see
    /// [`Violation::rfc_default`]); the persona's `fallback` where the RFC prescribes none.
    Rfc,
    /// GOAWAY with this code and debug data, then close.
    Goaway {
        code: ErrorCode,
        #[serde(default)]
        debug: String,
        /// A second GOAWAY with this code, no debug data and last stream 0, written after
        /// the first (a server whose shutdown path sends one of its own).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        followed_by: Option<ErrorCode>,
    },
    /// RST_STREAM on the stream concerned; GOAWAY with the same code when no stream is.
    RstStream { code: ErrorCode },
    /// Close the transport without a frame.
    Close,
    /// Keep the connection and refuse every further stream as one over
    /// `limits.max_concurrent_streams`: the reaction to
    /// [`Violation::ConcurrentStreamsExceeded`] applies to each, and each counts toward
    /// `limits.max_refused_streams`, which ends the connection (a server that throttles a
    /// client resetting its streams).
    RefuseStreams,
    /// Continue as if the offending frame had not been received (it still counts for flow
    /// control and HPACK). For request-level violations, the request is processed.
    Ignore,
    /// For request-level violations: hand the request to the handler with the violation
    /// listed in [`crate::H2Request::anomalies`]. Otherwise the same as `ignore`.
    Deliver,
    /// For request-level violations: the engine answers the request itself with this
    /// response; the handler does not see it and an [`crate::H2Event::RequestRefused`] is
    /// emitted. In a header value, `{date}` is replaced by the current date in the IMF
    /// format of RFC 9110 §5.6.7 and `{body_length}` by the number of body bytes. In the
    /// body, `{authority_host}` and `{authority_port}` are replaced by the parts of the
    /// request's `:authority` as a server names its virtual host: the host lowercased,
    /// without a trailing dot or IPv6 brackets and HTML-escaped; the port as a number (0
    /// where it is not one, empty where there is none). Otherwise the same as `rfc`.
    Respond {
        status: u16,
        /// Name and value of each regular field, in order.
        #[serde(default)]
        headers: Vec<(String, String)>,
        #[serde(default)]
        body: String,
        /// A server that cannot go on reading the header block after it has refused the
        /// request: GOAWAY with this code follows the response headers when the first
        /// field found at fault has an empty value and a later field is a literal with a
        /// literal name that is not added to the dynamic table. Absent: never.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        goaway_on_later_literal_names: Option<ErrorCode>,
    },
}

impl Reaction {
    /// Longest body of a `respond` reaction.
    pub const MAX_BODY: usize = 64 * 1024;

    fn validate(&self) -> Result<(), String> {
        let Reaction::Respond {
            status,
            headers,
            body,
            goaway_on_later_literal_names: _,
        } = self
        else {
            return Ok(());
        };
        if !(100..=599).contains(status) {
            return Err(format!("respond.status {status}"));
        }
        if body.len() > Self::MAX_BODY {
            return Err(format!("respond.body above {} bytes", Self::MAX_BODY));
        }
        if headers.len() > 64
            || !headers.iter().all(|(n, v)| {
                is_lower_token(n) && !v.bytes().any(|b| matches!(b, 0 | b'\r' | b'\n'))
            })
        {
            return Err("respond.headers: at most 64 lowercase fields".into());
        }
        Ok(())
    }
}

/// Reactions to protocol errors, limits and timeouts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorPolicy {
    /// Reaction where none is listed and RFC 9113 prescribes none (limits, floods,
    /// timeouts). `rfc` here means close.
    pub fallback: Reaction,
    /// Per-violation reactions; unlisted violations use `rfc`.
    #[serde(default)]
    pub reactions: BTreeMap<Violation, Reaction>,
    /// Reactions for a violation raised by a particular frame or setting, taking
    /// precedence over `reactions`; the first that matches applies.
    #[serde(default)]
    pub overrides: Vec<ReactionOverride>,
    /// When the reaction to one of these violations ends the connection while a response
    /// is still under way, the transport is dropped without being shut down (over TLS: no
    /// `close_notify`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub abrupt_close: Vec<Violation>,
    /// The same for every violation that ends the connection, while a response waits for
    /// flow-control window or after the client has reset a stream whose response was not
    /// all written (a server that leaves such output behind). Absent: `false`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub abrupt_close_when_held: bool,
    /// A connection error drops the frames queued and not yet written (SETTINGS
    /// acknowledgements, PING answers, RST_STREAM, responses): only the server preface and
    /// the GOAWAY are written. Absent: `false`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub discard_queued_frames: bool,
    /// The GOAWAY of a connection error goes into a transport write of its own when a
    /// response ended in the output not yet written (a server that writes each response
    /// out as it completes). Absent: `false`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub goaway_apart_from_response: bool,
    /// DATA that follows the END_STREAM of a request body, while the response is still
    /// under way, is ignored (a server that threw the body away ignores what comes of it).
    /// A request that ended with its HEADERS has no body: DATA behind it is
    /// [`Violation::DataAfterEndStream`]. Absent: `false`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ignore_data_after_body: bool,
}

/// A [`Reaction`] that applies to a violation only when it comes from a given frame type
/// or setting (a server's texts and behaviour often differ between frames).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReactionOverride {
    pub violation: Violation,
    /// Type of the frame being processed when the violation was found. Absent: any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame: Option<u8>,
    /// Identifier of the SETTINGS parameter being processed. Absent: any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub setting: Option<u16>,
    pub reaction: Reaction,
}

/// A count of events allowed within a sliding window.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimit {
    pub max: u32,
    pub window_ms: u64,
}

/// Enforced limits. Exceeding one raises the matching [`Violation`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    /// Open client streams (independent of the advertised setting).
    pub max_concurrent_streams: u32,
    pub max_streams_per_connection: u32,
    /// Decoded header list size (RFC 9113 §6.5.2 accounting).
    pub max_header_list_size: u32,
    /// Encoded header block size across HEADERS and CONTINUATION frames.
    pub max_header_block_bytes: u32,
    /// CONTINUATION frames per header block.
    pub max_continuation_frames: u32,
    /// Request body bytes kept per stream.
    pub max_request_body_bytes: u32,
    /// HTTP/1 request head read before giving up (h2c detection and rejection).
    pub max_http1_head_bytes: u32,
    /// Client RST_STREAM on streams still in progress (CVE-2023-44487). `null`: the server
    /// counts no such rate (it must be written, one way or the other).
    #[serde(deserialize_with = "Option::deserialize")]
    pub rapid_reset: Option<RateLimit>,
    /// New streams taken from what the client has sent at once: the count starts again
    /// only when no more input is waiting to be read. Each further one raises
    /// [`Violation::NewStreamsExceeded`] and counts toward `max_refused_streams`. Absent:
    /// no such limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_new_streams_per_batch: Option<u32>,
    /// Client SETTINGS frames (CVE-2019-9515).
    pub settings_flood: RateLimit,
    /// Client PING frames (CVE-2019-9512).
    pub ping_flood: RateLimit,
    /// Client PRIORITY frames (CVE-2019-9513).
    pub priority_flood: RateLimit,
    pub window_update_flood: RateLimit,
    /// Empty DATA without END_STREAM and empty CONTINUATION without END_HEADERS
    /// (CVE-2019-9518).
    pub empty_frame_flood: RateLimit,
    /// RST_STREAM frames the server is provoked into sending (CVE-2019-9514).
    pub reset_flood: RateLimit,
    /// Delayed control frames (PING and SETTINGS acknowledgements) waiting to be written.
    pub max_pending_control_frames: u32,
    /// Items kept in telemetry lists (violations, settings, priorities, unknown frames).
    pub max_telemetry_items: u32,
    /// `Anomaly` events emitted per violation kind and connection; further occurrences are
    /// counted and reported once, at the end, as `AnomaliesSuppressed` (reactions still
    /// apply to every occurrence). Absent: 32.
    #[serde(default = "default_anomaly_events")]
    pub max_anomaly_events_per_kind: u32,
    /// Response bytes a streaming handler may queue on one stream (through its
    /// `ResponseWriter`) before its writes wait for the engine. Absent: 65536.
    #[serde(default = "default_queued_response")]
    pub max_queued_response_bytes: u32,
    /// Longest single field name or value of a request
    /// ([`Violation::HeaderFieldTooLarge`]). Absent: no limit beyond the list size.
    #[serde(default)]
    pub max_header_field_bytes: Option<u32>,
    /// Sum of the name and value lengths of a request's fields, without the 32 bytes per
    /// field of `max_header_list_size` ([`Violation::HeaderListTooLarge`]). Absent: no
    /// such limit.
    #[serde(default)]
    pub max_header_bytes: Option<u32>,
    /// Regular (not pseudo) fields in a request ([`Violation::TooManyHeaderFields`]).
    /// Absent: no limit beyond the list size.
    #[serde(default)]
    pub max_header_fields: Option<u32>,
    /// REFUSED_STREAM answers to streams over the concurrency limit after which the next
    /// one raises [`Violation::RefusedStreamsExceeded`] instead. Absent: no limit.
    #[serde(default)]
    pub max_refused_streams: Option<u32>,
    /// Added to `priority_flood.max` for every stream the client has opened. Absent: 0.
    #[serde(default)]
    pub priority_flood_per_stream: u32,
    /// Count the client's RST_STREAMs on streams the server has already answered towards
    /// `rapid_reset` too. Absent: only those on streams still in progress.
    #[serde(default)]
    pub rapid_reset_counts_closed_streams: bool,
    /// Longest field of a request counted as `name: value`
    /// ([`Violation::HeaderFieldTooLarge`]). Absent: no such limit.
    #[serde(default)]
    pub max_header_line_bytes: Option<u32>,
    /// Longest `:path` ([`Violation::PathTooLong`]). Absent: no such limit.
    #[serde(default)]
    pub max_path_bytes: Option<u32>,
    /// A second, larger limit on a single name or value
    /// ([`Violation::HeaderFieldExcessive`]), for servers that answer a long field with a
    /// status and a far longer one with an error. Absent: no such limit.
    #[serde(default)]
    pub max_header_field_bytes_hard: Option<u32>,
    /// The same for the number of regular fields ([`Violation::HeaderFieldsExcessive`]).
    #[serde(default)]
    pub max_header_fields_hard: Option<u32>,
    /// Header list size (name + value + 32 per field, RFC 9113 §6.5.2) of the requests and
    /// trailers held over all streams of a connection: those waiting for their body and
    /// those whose handler has not returned. A block that would take it above this raises
    /// [`Violation::HeldHeadersExceeded`]; while the connection holds nothing, a block is
    /// taken whatever its size. Without it one client makes the server keep
    /// `max_concurrent_streams` times `max_header_list_size`, and a table reference of one
    /// byte is a field. Absent: 4 MiB.
    #[serde(default = "default_held_headers")]
    pub max_held_header_list_size: u32,
    /// Request body bytes kept over all streams of a connection until their handlers
    /// return (requests not streamed). Bytes past it are dropped and
    /// `meta.body_truncated` is set; nothing is seen on the wire. Absent: 8 MiB.
    #[serde(default = "default_held_body")]
    pub max_held_body_bytes: u32,
    /// Response bytes gathered before they are written. Past it, responses wait in their
    /// streams, which keep counting toward `max_concurrent_streams`, until what was
    /// gathered has left. Without it one client makes the engine copy every response its
    /// windows allow before the first byte is written. Absent: 128 KiB.
    #[serde(default = "default_output_buffer")]
    pub max_output_buffer_bytes: u32,
}

fn default_anomaly_events() -> u32 {
    32
}

fn default_queued_response() -> u32 {
    65_536
}

fn default_held_headers() -> u32 {
    4 << 20
}

fn default_held_body() -> u32 {
    8 << 20
}

fn default_output_buffer() -> u32 {
    128 << 10
}

/// Timeouts. Each raises the matching [`Violation`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Timeouts {
    /// Time allowed for the client preface (or the HTTP/1 request head).
    pub preface_ms: u64,
    /// Time without client input while no request is in progress (see
    /// `idle_resets_on_input`).
    pub idle_ms: u64,
    /// Time a response may wait for flow-control window.
    pub send_stall_ms: u64,
    /// Time a write may block; the connection is dropped without a frame afterwards.
    pub write_ms: u64,
    /// Total connection lifetime.
    pub lifetime_ms: u64,
    /// Time the client has to acknowledge the server's SETTINGS (RFC 9113 §6.5.3), from
    /// the moment they are written; [`Violation::SettingsTimeout`] afterwards. Absent: no
    /// limit.
    #[serde(default)]
    pub settings_ack_ms: Option<u64>,
    /// `idle_ms` once a request has been made on the connection. Absent: `idle_ms`.
    #[serde(default)]
    pub idle_after_request_ms: Option<u64>,
    /// Time allowed from a HEADERS frame without END_HEADERS to the end of its block
    /// ([`Violation::HeaderBlockTimeout`]); the idle timer does not run meanwhile. Absent:
    /// no separate limit.
    #[serde(default)]
    pub header_block_ms: Option<u64>,
    /// Whether bytes from the client restart the idle time. `false`: it runs from the
    /// start of the connection or the end of the last stream, so PING and other frames
    /// that open no stream do not extend it (a half received frame or a missing SETTINGS
    /// is still judged by the last input). Absent: `true`.
    #[serde(default = "default_true")]
    pub idle_resets_on_input: bool,
    /// Whether bytes from the client restart the send-stall time of a blocked response.
    /// Absent: `false`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub send_stall_resets_on_input: bool,
    /// Whether the header-block time starts when the frame header of a HEADERS frame has
    /// arrived, before the frame has: a client that sends the frame slowly is timed.
    /// Absent: `false` (it starts at a HEADERS frame received without END_HEADERS).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub header_block_from_frame_header: bool,
}

/// HTTP/2 over cleartext TCP.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CleartextPolicy {
    /// Accept the client preface directly ("prior knowledge"). When false, a preface on a
    /// cleartext connection is answered like any HTTP/1 request.
    pub prior_knowledge: bool,
    /// Accept `Upgrade: h2c`; `None` when the product does not.
    #[serde(default)]
    pub h2c_upgrade: Option<H2cUpgradePolicy>,
}

/// `Upgrade: h2c` support.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct H2cUpgradePolicy {
    /// Raw bytes of the 101 response, status line to the empty line included.
    pub response: String,
}

/// Answer to an HTTP/1 request that is not upgraded.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Http1Reaction {
    /// Close without writing.
    Close,
    /// Write these raw bytes, then close.
    Respond { raw: String },
    /// Write the server preface and a GOAWAY, then close.
    Goaway {
        code: ErrorCode,
        #[serde(default)]
        debug: String,
    },
}

/// Every condition the engine can react to. Used as keys of [`ErrorPolicy::reactions`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Violation {
    // Connection start.
    BadPreface,
    FirstFrameNotSettings,
    // Framing.
    FrameTooLarge,
    InvalidFrameLength,
    InvalidPriorityFrame,
    StreamIdRequired,
    StreamIdForbidden,
    InvalidPadding,
    ReservedBitSet,
    UnknownFrameType,
    // Stream identifiers and states.
    EvenStreamId,
    StreamIdRegression,
    FrameOnIdleStream,
    StreamClosed,
    SelfDependency,
    PushPromiseReceived,
    // SETTINGS values.
    InvalidSettingValue,
    InitialWindowTooLarge,
    // Flow control.
    ZeroWindowIncrement,
    WindowOverflow,
    FlowControlViolation,
    // Header blocks.
    CompressionError,
    ContinuationExpected,
    UnexpectedContinuation,
    // Request semantics (RFC 9113 §8).
    PseudoHeaderAfterRegular,
    UnknownPseudoHeader,
    DuplicatePseudoHeader,
    MissingPseudoHeader,
    UppercaseHeaderName,
    InvalidHeaderName,
    InvalidHeaderValue,
    ConnectionSpecificHeader,
    ContentLengthMismatch,
    InvalidTrailers,
    /// `:protocol` on a request that is not CONNECT, or without our
    /// `SETTINGS_ENABLE_CONNECT_PROTOCOL = 1` (checked when `connect.check_protocol`).
    ProtocolNotEnabled,
    // Limits and abuse.
    ConcurrentStreamsExceeded,
    StreamsPerConnectionExceeded,
    HeaderListTooLarge,
    HeaderBlockTooLarge,
    ContinuationFlood,
    RequestBodyTooLarge,
    RapidReset,
    SettingsFlood,
    PingFlood,
    PriorityFlood,
    WindowUpdateFlood,
    EmptyFrameFlood,
    ResetFlood,
    // Time.
    PrefaceTimeout,
    IdleTimeout,
    SendStall,
    LifetimeExceeded,
    /// The client did not acknowledge our SETTINGS within `timeouts.settings_ack_ms`.
    SettingsTimeout,
    // Refinements. Unless the persona's `errors.reactions` lists them (or the limit or
    // check that raises them is configured), the engine treats them as the violation named.
    /// A HEADERS frame with END_HEADERS and no fragment (else: the request it makes).
    EmptyHeaderBlock,
    /// A header block that ends inside a field (else: `compression_error`).
    HeaderBlockTruncated,
    /// A field with an empty name (else: `invalid_header_name`).
    EmptyHeaderName,
    /// A value with leading or trailing space or tab and nothing else wrong (else:
    /// `invalid_header_value`).
    HeaderValueWhitespace,
    /// A CONNECT request (else: none).
    ConnectRequest,
    /// `request_checks.method_uppercase` failed.
    InvalidMethod,
    /// `request_checks.path_origin_form` failed.
    InvalidPath,
    /// `request_checks.require_authority` failed.
    MissingAuthority,
    /// `request_checks.authority_token` failed.
    InvalidAuthority,
    /// `request_checks.host_matches_authority` failed.
    HostMismatch,
    /// `limits.max_header_field_bytes` exceeded.
    HeaderFieldTooLarge,
    /// `limits.max_header_fields` exceeded.
    TooManyHeaderFields,
    /// `limits.max_refused_streams` exceeded.
    RefusedStreamsExceeded,
    /// HEADERS on a stream the server has reset (else: ignored).
    HeadersAfterReset,
    /// `timeouts.header_block_ms` passed.
    HeaderBlockTimeout,
    /// The idle time passed with a frame half received or before the client's SETTINGS
    /// (else: `idle_timeout`).
    IncompleteFrameTimeout,
    /// `limits.max_path_bytes` exceeded.
    PathTooLong,
    /// `request_checks.scheme_http_or_https` failed.
    InvalidScheme,
    /// `limits.max_header_field_bytes_hard` exceeded.
    HeaderFieldExcessive,
    /// `limits.max_header_fields_hard` exceeded.
    HeaderFieldsExcessive,
    /// DATA on a stream whose request has ended and whose response has not (else:
    /// `stream_closed`).
    DataAfterEndStream,
    /// A WINDOW_UPDATE of 0 on a stream that is closed (else: `zero_window_increment`).
    ZeroIncrementOnClosedStream,
    /// `limits.max_new_streams_per_batch` exceeded.
    NewStreamsExceeded,
    /// A `:method`, `:scheme`, `:authority` or `:path` with an empty value (else: as the
    /// other checks judge it).
    EmptyPseudoHeader,
    /// A second header block on a stream, the request trailers (else: accepted).
    RequestTrailers,
    /// The first frame is a SETTINGS acknowledgement (else: accepted).
    SettingsAckFirst,
    /// A HEADERS frame with neither a fragment nor END_HEADERS (else: accepted).
    EmptyHeadersFragment,
    /// A CONNECT without `:protocol`, `:scheme` or `:path` whose `:authority` is a host
    /// and a port in digits (else: `connect_request`).
    ConnectAuthorityForm,
    /// A CONNECT without `:protocol` with both `:scheme` and `:path` (else:
    /// `connect_request`).
    ConnectWithTarget,
    /// A CONNECT without `:protocol` with one of `:scheme` and `:path` (else:
    /// `connect_request`).
    ConnectWithPartialTarget,
    /// A `:scheme` that is not a URI scheme (RFC 3986 §3.1), judged where the persona
    /// lists it; `invalid_scheme` is then not judged.
    MalformedScheme,
    /// HEADERS on a stream whose request has ended and whose response has not (else:
    /// `stream_closed`).
    HeadersAfterEndStream,
    /// A second field of a name in `single_value_fields`, judged where the persona lists
    /// it.
    DuplicateSingleField,
    /// `limits.max_held_header_list_size` exceeded.
    HeldHeadersExceeded,
}

/// What RFC 9113 prescribes for a violation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RfcDefault {
    /// Connection error with this code.
    Connection(ErrorCode),
    /// Stream error with this code.
    Stream(ErrorCode),
    /// Stream error when a stream is concerned, connection error otherwise.
    Either(ErrorCode),
    /// The frame is ignored.
    Ignore,
    /// Nothing prescribed: the persona's fallback applies.
    Unspecified,
}

impl Violation {
    /// The RFC 9113 reaction for this violation.
    pub fn rfc_default(self) -> RfcDefault {
        use RfcDefault::*;
        use Violation::*;
        match self {
            BadPreface
            | FirstFrameNotSettings
            | StreamIdRequired
            | StreamIdForbidden
            | InvalidPadding
            | EvenStreamId
            | StreamIdRegression
            | FrameOnIdleStream
            | PushPromiseReceived
            | InvalidSettingValue
            | ContinuationExpected
            | UnexpectedContinuation => Connection(ErrorCode::PROTOCOL_ERROR),
            FrameTooLarge | InvalidFrameLength => Connection(ErrorCode::FRAME_SIZE_ERROR),
            InvalidPriorityFrame => Stream(ErrorCode::FRAME_SIZE_ERROR),
            InitialWindowTooLarge => Connection(ErrorCode::FLOW_CONTROL_ERROR),
            CompressionError => Connection(ErrorCode::COMPRESSION_ERROR),
            StreamClosed => Stream(ErrorCode::STREAM_CLOSED),
            SelfDependency
            | PseudoHeaderAfterRegular
            | UnknownPseudoHeader
            | DuplicatePseudoHeader
            | MissingPseudoHeader
            | UppercaseHeaderName
            | InvalidHeaderName
            | InvalidHeaderValue
            | ConnectionSpecificHeader
            | ContentLengthMismatch
            | InvalidTrailers
            | ProtocolNotEnabled => Stream(ErrorCode::PROTOCOL_ERROR),
            SettingsTimeout => Connection(ErrorCode::SETTINGS_TIMEOUT),
            EmptyHeaderBlock => Connection(ErrorCode::PROTOCOL_ERROR),
            HeaderBlockTruncated => Connection(ErrorCode::COMPRESSION_ERROR),
            EmptyHeaderName
            | HeaderValueWhitespace
            | InvalidMethod
            | InvalidPath
            | MissingAuthority
            | InvalidAuthority
            | HostMismatch
            | InvalidScheme => Stream(ErrorCode::PROTOCOL_ERROR),
            ConnectRequest | ConnectAuthorityForm | HeadersAfterReset | RequestTrailers
            | EmptyHeadersFragment => Ignore,
            ConnectWithTarget
            | ConnectWithPartialTarget
            | MalformedScheme
            | DuplicateSingleField => Stream(ErrorCode::PROTOCOL_ERROR),
            HeadersAfterEndStream => Stream(ErrorCode::STREAM_CLOSED),
            SettingsAckFirst => Connection(ErrorCode::PROTOCOL_ERROR),
            EmptyPseudoHeader => Stream(ErrorCode::PROTOCOL_ERROR),
            NewStreamsExceeded | HeldHeadersExceeded => Stream(ErrorCode::REFUSED_STREAM),
            DataAfterEndStream => Stream(ErrorCode::STREAM_CLOSED),
            ZeroIncrementOnClosedStream => Either(ErrorCode::PROTOCOL_ERROR),
            ZeroWindowIncrement => Either(ErrorCode::PROTOCOL_ERROR),
            WindowOverflow | FlowControlViolation => Either(ErrorCode::FLOW_CONTROL_ERROR),
            ConcurrentStreamsExceeded => Stream(ErrorCode::REFUSED_STREAM),
            ReservedBitSet | UnknownFrameType => Ignore,
            StreamsPerConnectionExceeded
            | HeaderListTooLarge
            | HeaderBlockTooLarge
            | ContinuationFlood
            | RequestBodyTooLarge
            | RapidReset
            | SettingsFlood
            | PingFlood
            | PriorityFlood
            | WindowUpdateFlood
            | EmptyFrameFlood
            | ResetFlood
            | PrefaceTimeout
            | IdleTimeout
            | SendStall
            | LifetimeExceeded
            | HeaderFieldTooLarge
            | TooManyHeaderFields
            | RefusedStreamsExceeded
            | HeaderBlockTimeout
            | IncompleteFrameTimeout
            | PathTooLong
            | HeaderFieldExcessive
            | HeaderFieldsExcessive => Unspecified,
        }
    }

    /// True for violations about one request's content (RFC 9113 §8), where `deliver`
    /// hands the request to the handler.
    pub fn is_request_level(self) -> bool {
        use Violation::*;
        matches!(
            self,
            PseudoHeaderAfterRegular
                | UnknownPseudoHeader
                | DuplicatePseudoHeader
                | MissingPseudoHeader
                | UppercaseHeaderName
                | InvalidHeaderName
                | InvalidHeaderValue
                | ConnectionSpecificHeader
                | ContentLengthMismatch
                | InvalidTrailers
                | ProtocolNotEnabled
                | HeaderListTooLarge
                | RequestBodyTooLarge
                | EmptyHeaderName
                | HeaderValueWhitespace
                | ConnectRequest
                | EmptyPseudoHeader
                | InvalidMethod
                | InvalidPath
                | MissingAuthority
                | InvalidAuthority
                | HostMismatch
                | HeaderFieldTooLarge
                | TooManyHeaderFields
                | PathTooLong
                | InvalidScheme
                | HeaderFieldExcessive
                | HeaderFieldsExcessive
                | ConnectAuthorityForm
                | ConnectWithTarget
                | ConnectWithPartialTarget
                | MalformedScheme
                | DuplicateSingleField
        )
    }
}

/// Our own settings as derived from the preface (RFC defaults for absent ones; the last
/// occurrence wins), clamped to what the engine can honour.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalSettings {
    pub header_table_size: u32,
    pub initial_window_size: u32,
    pub max_frame_size: u32,
    /// `SETTINGS_ENABLE_CONNECT_PROTOCOL = 1` is advertised (RFC 8441).
    pub connect_protocol: bool,
}

impl H2Persona {
    /// Checks the persona for values the engine cannot work with.
    pub fn validate(&self) -> Result<(), String> {
        let l = &self.limits;
        let positive = [
            ("data.max_frame_size", u64::from(self.data.max_frame_size)),
            (
                "response_headers.max_fragment_size",
                u64::from(self.response_headers.max_fragment_size),
            ),
            (
                "limits.max_concurrent_streams",
                u64::from(l.max_concurrent_streams),
            ),
            (
                "limits.max_streams_per_connection",
                u64::from(l.max_streams_per_connection),
            ),
            (
                "limits.max_header_block_bytes",
                u64::from(l.max_header_block_bytes),
            ),
            (
                "limits.max_http1_head_bytes",
                u64::from(l.max_http1_head_bytes),
            ),
            ("limits.settings_flood.max", u64::from(l.settings_flood.max)),
            ("timeouts.preface_ms", self.timeouts.preface_ms),
            ("timeouts.idle_ms", self.timeouts.idle_ms),
            ("timeouts.send_stall_ms", self.timeouts.send_stall_ms),
            ("timeouts.write_ms", self.timeouts.write_ms),
            ("timeouts.lifetime_ms", self.timeouts.lifetime_ms),
            (
                "timeouts.settings_ack_ms",
                self.timeouts.settings_ack_ms.unwrap_or(1),
            ),
            (
                "limits.max_queued_response_bytes",
                u64::from(l.max_queued_response_bytes),
            ),
            (
                "limits.max_held_header_list_size",
                u64::from(l.max_held_header_list_size),
            ),
            (
                "limits.max_held_body_bytes",
                u64::from(l.max_held_body_bytes),
            ),
            (
                "limits.max_output_buffer_bytes",
                u64::from(l.max_output_buffer_bytes),
            ),
        ];
        for (name, v) in positive {
            if v == 0 {
                return Err(format!("{name} must be greater than zero"));
            }
        }
        if l.rapid_reset.is_some_and(|r| r.window_ms == 0) {
            return Err("limits.rapid_reset.window_ms must be greater than zero".into());
        }
        if self.flow_control.connection == WindowUpdatePolicy::MaximumOnRead {
            return Err("flow_control.connection: maximum_on_read is for streams only".into());
        }
        for (name, r) in [
            ("settings_flood", l.settings_flood),
            ("ping_flood", l.ping_flood),
            ("priority_flood", l.priority_flood),
            ("window_update_flood", l.window_update_flood),
            ("empty_frame_flood", l.empty_frame_flood),
            ("reset_flood", l.reset_flood),
        ] {
            if r.window_ms == 0 {
                return Err(format!("limits.{name}.window_ms must be greater than zero"));
            }
        }
        if let Some(p) = &self.push {
            p.validate()?;
        }
        if self
            .hpack
            .max_entry_percent
            .is_some_and(|p| !(1..=100).contains(&p))
        {
            return Err("hpack.max_entry_percent must be between 1 and 100".into());
        }
        for (name, v) in [
            ("limits.max_header_field_bytes", l.max_header_field_bytes),
            ("limits.max_header_bytes", l.max_header_bytes),
            ("limits.max_header_fields", l.max_header_fields),
            ("limits.max_header_line_bytes", l.max_header_line_bytes),
            ("limits.max_path_bytes", l.max_path_bytes),
            (
                "limits.max_header_field_bytes_hard",
                l.max_header_field_bytes_hard,
            ),
            ("limits.max_header_fields_hard", l.max_header_fields_hard),
            ("limits.max_refused_streams", l.max_refused_streams),
            (
                "limits.max_new_streams_per_batch",
                l.max_new_streams_per_batch,
            ),
            ("goaway.after_streams", self.goaway.after_streams),
        ] {
            if v == Some(0) {
                return Err(format!("{name} must be greater than zero"));
            }
        }
        for (name, v) in [
            (
                "timeouts.idle_after_request_ms",
                self.timeouts.idle_after_request_ms,
            ),
            ("timeouts.header_block_ms", self.timeouts.header_block_ms),
        ] {
            if v == Some(0) {
                return Err(format!("{name} must be greater than zero"));
            }
        }
        if let Some(b) = self.data.read_buffers
            && (b.buffer == 0 || b.buffer > 1 << 24 || b.count == 0 || b.count > 64)
        {
            return Err("data.read_buffers: buffer in 1..=2^24, count in 1..=64".into());
        }
        if self.single_value_fields.len() > 64
            || !self.single_value_fields.iter().all(|n| is_lower_token(n))
        {
            return Err("single_value_fields: at most 64 lowercase field names".into());
        }
        self.errors.fallback.validate()?;
        if self.errors.overrides.len() > 64 {
            return Err("errors.overrides: at most 64".into());
        }
        for o in &self.errors.overrides {
            o.reaction
                .validate()
                .map_err(|e| format!("errors.overrides.{:?}: {e}", o.violation))?;
        }
        if self.response_headers.last_fields.len() > 16
            || !self
                .response_headers
                .last_fields
                .iter()
                .all(|n| is_lower_token(n))
        {
            return Err("response_headers.last_fields: at most 16 lowercase names".into());
        }
        for (v, r) in &self.errors.reactions {
            r.validate()
                .map_err(|e| format!("errors.reactions.{v:?}: {e}"))?;
        }
        let local = self.local_settings();
        if local.header_table_size > MAX_DECODER_TABLE_SIZE {
            return Err(format!(
                "advertised HEADER_TABLE_SIZE above the engine cap of {MAX_DECODER_TABLE_SIZE}"
            ));
        }
        Ok(())
    }

    /// Values of our own SETTINGS the engine enforces on received frames.
    pub fn local_settings(&self) -> LocalSettings {
        let mut s = LocalSettings {
            header_table_size: 4096,
            initial_window_size: crate::frame::DEFAULT_INITIAL_WINDOW,
            max_frame_size: crate::frame::DEFAULT_MAX_FRAME_SIZE,
            connect_protocol: false,
        };
        for e in &self.preface.settings {
            match e.id {
                SettingId::ENABLE_CONNECT_PROTOCOL => s.connect_protocol = e.value == 1,
                SettingId::HEADER_TABLE_SIZE => s.header_table_size = e.value,
                SettingId::INITIAL_WINDOW_SIZE => {
                    s.initial_window_size = e.value.min(crate::frame::MAX_WINDOW);
                }
                SettingId::MAX_FRAME_SIZE => {
                    s.max_frame_size = e.value.clamp(
                        crate::frame::DEFAULT_MAX_FRAME_SIZE,
                        crate::frame::MAX_MAX_FRAME_SIZE,
                    );
                }
                _ => {}
            }
        }
        s
    }
}
