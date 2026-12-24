//! The SNMP persona: everything an attacker could observe about the emulated agent, as data.
//!
//! Every field that changes bytes on the wire, which requests get an answer, or when, is
//! here. There are no serde defaults for observable behaviour: a persona states all of it.
//! Optional fields exist only where absence is itself a behaviour (no SNMPv3 at all, no
//! policy-granted communities).

use std::collections::BTreeMap;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::ber::DecodeOptions;
use crate::message::{IntegerRules, LengthRules, Version};
use crate::oid::Oid;
use crate::stats::StatCounter;
use crate::usm::{AuthProtocol, PrivProtocol};
use crate::value::ValueEncoding;

/// Octets given as text or as hex (`{hex: "00ff"}`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Octets {
    /// UTF-8 text, used byte for byte.
    Text(String),
    /// Hex digits (spaces and colons ignored).
    Hex {
        /// The hex string.
        hex: String,
    },
}

impl Default for Octets {
    fn default() -> Self {
        Octets::Text(String::new())
    }
}

impl Octets {
    /// The octets.
    pub fn to_bytes(&self) -> Result<Vec<u8>, PersonaError> {
        match self {
            Octets::Text(s) => Ok(s.as_bytes().to_vec()),
            Octets::Hex { hex } => parse_hex(hex),
        }
    }
}

/// Parses YAML (or JSON) into `T`. Goes through a JSON value so that externally tagged
/// enums may be written in the natural `{variant: value}` map form.
pub fn from_yaml<T: serde::de::DeserializeOwned>(text: &str) -> Result<T, String> {
    let v: serde_json::Value = serde_yaml_ng::from_str(text).map_err(|e| e.to_string())?;
    serde_json::from_value(v).map_err(|e| e.to_string())
}

/// Parses hex digits, ignoring whitespace, `:` and `-` separators.
pub fn parse_hex(s: &str) -> Result<Vec<u8>, PersonaError> {
    let clean: String = s
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ':' && *c != '-')
        .collect();
    hex::decode(&clean).map_err(|_| PersonaError::Invalid(format!("bad hex string {s:?}")))
}

/// Persona loading or validation failure.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PersonaError {
    /// Could not deserialise.
    #[error("persona parse error: {0}")]
    Parse(String),
    /// Semantically invalid.
    #[error("invalid persona: {0}")]
    Invalid(String),
}

/// The complete persona.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnmpPersona {
    /// Persona name (telemetry only).
    pub name: String,
    /// Facts substituted into dynamic values (`${name}` in templates).
    pub facts: BTreeMap<String, String>,
    /// Named clocks (system boot, agent start…) that uptimes and engine time count from.
    pub clocks: BTreeMap<String, ClockDesc>,
    /// Named counter series (accumulators) that counter objects derive from.
    pub series: BTreeMap<String, SeriesDesc>,
    /// Which message versions are served.
    pub versions: VersionsDesc,
    /// Community strings and what each may see and do.
    pub communities: Vec<CommunityDesc>,
    /// Access given to communities the persona does not list but the farm's `AuthPolicy`
    /// accepts. `None`: the policy is not consulted for communities.
    pub policy_access: Option<AccessDesc>,
    /// What a request with an unknown community gets.
    pub unknown_community: UnknownCommunity,
    /// MIB views by name.
    pub views: BTreeMap<String, ViewDesc>,
    /// Byte-level encoding of responses.
    pub encoding: EncodingDesc,
    /// Decoder strictness.
    pub decoding: DecodeOptions,
    /// Size limits.
    pub limits: LimitsDesc,
    /// Behaviour at the edges.
    pub errors: ErrorsDesc,
    /// Set handling.
    pub writes: WritesDesc,
    /// Response timing.
    pub timing: TimingDesc,
    /// Handling of traps and informs sent to the decoy.
    pub notifications: NotificationsDesc,
    /// SNMPv3 engine and users; `None` when the device has no v3.
    pub v3: Option<V3Desc>,
    /// How the statistics counters advance.
    #[serde(default)]
    pub counting: CountingDesc,
    /// Initial values of the agent's statistics counters (a device that has been up for a
    /// year has non-zero counters).
    pub stats_initial: BTreeMap<StatCounter, u32>,
    /// Abuse controls (amplification, rate, state bounds).
    pub safety: SafetyDesc,
}

/// How the statistics counters advance, where agents differ. The default counts what each
/// request asks for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct CountingDesc {
    /// snmpInTotalReqVars counts the variable bindings of error-free responses (sets
    /// included), not those of the read requests received.
    pub request_vars_when_answered: bool,
    /// snmpInTotalSetVars never advances.
    pub set_vars_never: bool,
    /// snmpInSetRequests advances only for a community or user that has write access.
    pub set_requests_need_write_access: bool,
    /// A get-bulk is not counted in snmpInGetNexts.
    pub bulk_is_not_get_next: bool,
    /// Every error response advances the SNMPv1 error counter its status maps to
    /// (snmpOutNoSuchNames, snmpOutBadValues or snmpOutGenErrs).
    pub error_status_counters: bool,
    /// A notification, response or report PDU advances snmpUnknownPDUHandlers, and none of
    /// snmpInTraps, snmpInGetResponses and snmpInBadCommunityNames.
    pub unexpected_pdus_are_unknown_handlers: bool,
    /// Reports are not counted in snmpOutPkts.
    pub reports_not_counted_out: bool,
    /// What an unknown PDU type adds to snmpInASNParseErrs. `None`: 1.
    pub unknown_pdu_parse_errors: Option<u32>,
    /// A msgID or msgMaxSize out of range is counted in snmpInASNParseErrs, not in
    /// snmpInvalidMsgs.
    pub header_range_is_parse_error: bool,
    /// The answer to a user below its security level is not a get-response, and advances no
    /// error counter.
    pub access_denied_not_get_response: bool,
    /// A response too large to send is counted as sent (snmpOutPkts, snmpOutGetResponses),
    /// not as silently dropped.
    pub unsendable_responses_count_as_sent: bool,
}

/// Origin of a clock.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ClockDesc {
    /// Fixed origin, Unix seconds: stable across restarts of the decoy.
    BootedAtUnix(u64),
    /// Origin this many seconds before the agent was constructed: resets on restart.
    UpForSecs(u64),
}

/// A counter accumulator.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeriesDesc {
    /// Value at the clock origin (or at agent start when `clock` is `None`).
    pub initial: u64,
    /// When set, the value at agent start is `initial + rate × seconds since the clock's
    /// origin`, consistent with the uptime.
    pub clock: Option<String>,
    /// Average increase per second.
    pub rate_per_sec: f64,
    /// Relative jitter of each increment, 0 ≤ jitter < 1 (keeps the counter monotonic).
    pub jitter: f64,
}

/// Served versions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VersionsDesc {
    /// SNMPv1.
    pub v1: bool,
    /// SNMPv2c.
    pub v2c: bool,
    /// SNMPv3 (also needs [`SnmpPersona::v3`]).
    pub v3: bool,
    /// What a message of an unsupported or disabled version gets.
    pub unsupported: Unsupported,
}

/// Reaction to unsupported input.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Unsupported {
    /// Drop silently.
    Silence,
}

/// Access level.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Access {
    /// Read only.
    ReadOnly,
    /// Read and write.
    ReadWrite,
}

/// Access granted to a community.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessDesc {
    /// Read only or read-write.
    pub access: Access,
    /// View for reads.
    pub read_view: String,
    /// View for writes (read-write only).
    pub write_view: Option<String>,
}

/// One community string.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommunityDesc {
    /// The community, byte for byte.
    pub community: Octets,
    /// Read only or read-write.
    pub access: Access,
    /// View for reads.
    pub read_view: String,
    /// View for writes (read-write only).
    pub write_view: Option<String>,
    /// Versions it is valid for.
    pub versions: Vec<Version>,
    /// Source networks it is valid from (`10.0.0.0/8`); empty means any source.
    pub sources: Vec<String>,
}

/// What a request with an unknown community gets.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum UnknownCommunity {
    /// Nothing (most agents).
    Silence,
    /// A response echoing the request's varbinds with this error.
    Respond {
        /// error-status.
        error_status: i32,
        /// error-index.
        error_index: i32,
    },
}

/// A MIB view (RFC 3415 view tree families).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ViewDesc {
    /// Families; the most specific match decides.
    pub families: Vec<FamilyDesc>,
}

/// One view tree family.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FamilyDesc {
    /// Subtree.
    pub subtree: Oid,
    /// Optional mask in hex (bit = 1: sub-identifier must match; missing bits are 1).
    pub mask: Option<String>,
    /// Included or excluded.
    pub included: bool,
}

/// How to echo an element received in the request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Echo {
    /// Re-encode the decoded value with the persona's forms.
    Reencode,
    /// Copy the received bytes.
    Raw,
}

/// Echo rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EchoRules {
    /// request-id.
    pub request_id: Echo,
    /// Requested names (get, set, end-of-view, error echoes).
    pub names: Echo,
    /// Values in error echoes and set responses.
    pub values: Echo,
    /// v3 msgID.
    pub msg_id: Echo,
}

/// Encoding of everything the agent sends.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncodingDesc {
    /// Length forms per structure.
    pub lengths: LengthRules,
    /// Integer forms per header field.
    pub integers: IntegerRules,
    /// Value encoding (also used to pre-encode the object store).
    pub values: ValueEncoding,
    /// Echo rules.
    pub echo: EchoRules,
}

/// Size limits.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LimitsDesc {
    /// Largest message the agent sends (its own buffer).
    pub max_message_size: usize,
    /// Largest datagram processed; larger ones are dropped.
    pub max_request_size: usize,
    /// Largest number of varbinds decoded in one request; more makes it malformed.
    pub max_varbinds: usize,
    /// Largest message the agent sends on a stream. `None`: `max_message_size`.
    #[serde(default)]
    pub max_stream_message_size: Option<usize>,
}

/// Varbinds of a tooBig response.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TooBigVarbinds {
    /// The request's varbinds (RFC 1157 "identical form").
    Echo,
    /// No varbinds (RFC 3416).
    Empty,
}

/// Per-version choice of tooBig varbinds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TooBigDesc {
    /// SNMPv1.
    pub v1: TooBigVarbinds,
    /// SNMPv2c and v3.
    pub v2: TooBigVarbinds,
    /// A v1 or v2c response that does not fit `limits.max_message_size`.
    #[serde(default)]
    pub community_overflow: Overflow,
}

/// What a community-based response that is too large gets.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Overflow {
    /// A tooBig response (RFC 3416 §4.2.1).
    #[default]
    TooBig,
    /// Nothing: the agent builds the response and the transport refuses it.
    Silence,
}

/// Counter64 values requested over SNMPv1 (which cannot carry them).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum V1Counter64 {
    /// Skipped by get-next, noSuchName for get (RFC 2576 §4.1.2.1).
    Skip,
    /// Sent anyway (seen on some agents).
    Send,
}

/// Reaction to a request the agent cannot or will not process.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Refusal {
    /// Drop silently.
    Silence,
    /// Answer genErr, echoing varbinds (only when request-id and community decoded).
    GenErr,
}

/// How get-bulk responses are truncated when they do not fit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BulkTruncation {
    /// Drop trailing varbinds (RFC 3416).
    Varbind,
    /// Drop to whole repetitions.
    Repetition,
}

/// Negative get-bulk parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NegativeBulk {
    /// Treat as zero (RFC 3416).
    Clamp,
    /// Answer genErr.
    GenErr,
    /// Drop.
    Silence,
}

/// get-bulk behaviour.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BulkDesc {
    /// max-repetitions above this are lowered to it.
    pub max_repetitions_cap: u32,
    /// Largest number of varbinds in a get-bulk response.
    pub max_varbinds: u32,
    /// Stop after a complete row in which every repeater reached endOfMibView.
    pub stop_when_all_end: bool,
    /// Truncation unit.
    pub truncate: BulkTruncation,
    /// Negative non-repeaters or max-repetitions.
    pub negative: NegativeBulk,
    /// With `r` repeaters, max-repetitions is also lowered to `max_repeater_varbinds / r`
    /// (none at all when `r` is larger). Non-repeaters are not counted. `None`: no such rule.
    #[serde(default)]
    pub max_repeater_varbinds: Option<u32>,
    /// A get-bulk response larger than the requester's msgMaxSize (SNMPv3).
    #[serde(default)]
    pub over_msg_max_size: BulkOverflow,
    /// The end test of `stop_when_all_end` skips the last repeater of a row when there are
    /// two or more (an off-by-one of net-snmp's `_reorder_getbulk`).
    #[serde(default)]
    pub stop_ignores_last_repeater: bool,
}

/// What a get-bulk response larger than the SNMPv3 requester's msgMaxSize gets.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BulkOverflow {
    /// Trim it (RFC 3416).
    #[default]
    Truncate,
    /// genErr with the request's variable bindings.
    GenErr,
}

/// get-bulk inside an SNMPv1 message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BulkInV1 {
    /// Drop.
    Silence,
    /// genErr.
    GenErr,
    /// Answer it as an SNMPv2c get-bulk would be (in an SNMPv1 message).
    Process,
}

/// Classification of a get on a missing instance (SNMPv2 exceptions).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MissingDesc {
    /// Answer noSuchInstance (rather than noSuchObject) when a stored instance has the same
    /// parent as the requested name, or a stored instance is a proper prefix of it. Objects
    /// declared in the tree descriptor always count.
    pub infer_from_instances: bool,
}

/// Behaviour at the edges.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorsDesc {
    /// tooBig responses.
    pub too_big: TooBigDesc,
    /// Counter64 over SNMPv1.
    pub v1_counter64: V1Counter64,
    /// Malformed requests.
    pub malformed: Refusal,
    /// get-bulk inside an SNMPv1 message.
    pub bulk_in_v1: BulkInV1,
    /// get-bulk.
    pub bulk: BulkDesc,
    /// Missing instances.
    pub missing: MissingDesc,
    /// Requests whose request-id is zero.
    pub zero_request_id: ZeroRequestId,
    /// error of a set carrying a NULL value, checked before access (net-snmp does).
    /// `None`: it is treated like any other value of the wrong type.
    #[serde(default)]
    pub null_set_value: Option<VersionedError>,
    /// error-index of an SNMPv1 noSuchName when several variable bindings fail.
    #[serde(default)]
    pub v1_error_index: V1ErrorIndex,
}

/// Which of several failing variable bindings an SNMPv1 error names.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum V1ErrorIndex {
    /// The first (RFC 3584 §4.4).
    #[default]
    First,
    /// The last.
    Last,
}

/// Requests with request-id zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ZeroRequestId {
    /// Process normally.
    Respond,
    /// Drop.
    Silence,
}

/// An error-status per version.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VersionedError {
    /// SNMPv1 error-status.
    pub v1: i32,
    /// SNMPv2c / v3 error-status.
    pub v2: i32,
}

/// Write mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WriteMode {
    /// Every set is refused with [`WritesDesc::refused`].
    Refuse,
    /// Valid sets are accepted into a per-source overlay, never into the shared tree.
    Overlay,
}

/// Set handling.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WritesDesc {
    /// Refuse or overlay.
    pub mode: WriteMode,
    /// Subtrees writable in overlay mode.
    pub writable: Vec<Oid>,
    /// Error when the community or user has no write access (or the name is outside the
    /// write view).
    pub denied: VersionedError,
    /// Error in refuse mode, or for an existing object outside `writable`.
    pub refused: VersionedError,
    /// Error for a name with no instance.
    pub no_such: VersionedError,
    /// Error for a value of the wrong type.
    pub wrong_type: VersionedError,
    /// Error for a value longer than `safety.overlay.max_value_len` octets.
    pub wrong_length: VersionedError,
    /// Error when the source's overlay is full.
    pub overlay_full: VersionedError,
    /// Tables whose rows a manager may create and destroy through a RowStatus column
    /// (RFC 2579), in overlay mode. Empty: sets only replace existing instances.
    #[serde(default)]
    pub rows: Vec<RowCreationDesc>,
    /// With `no_such_elsewhere` set, `no_such` answers only names under one of these
    /// (table columns whose rows could be created, say).
    #[serde(default)]
    pub no_such_in: Vec<Oid>,
    /// Error for a name with no instance that is not under `no_such_in`. `None`: every such
    /// name gets `no_such`.
    #[serde(default)]
    pub no_such_elsewhere: Option<VersionedError>,
    /// Error for a value of the right type and length that `constraints` refuses.
    /// `None`: `wrong_type`.
    #[serde(default)]
    pub wrong_value: Option<VersionedError>,
    /// Values some writable objects refuse.
    #[serde(default)]
    pub constraints: Vec<ConstraintDesc>,
    /// Subtrees whose every set fails with a fixed error (a handler that cannot act).
    #[serde(default)]
    pub fail: Vec<FailDesc>,
    /// A set with no variable bindings succeeds, whatever the access.
    #[serde(default)]
    pub empty_set_succeeds: bool,
    /// Whether a set by a read-only community counts in snmpInBadCommunityUses.
    #[serde(default = "yes")]
    pub count_bad_community_use: bool,
    /// TestAndIncr objects (RFC 2579): a set must carry the current value, which then
    /// advances by one.
    #[serde(default)]
    pub spin_locks: Vec<SpinLockDesc>,
}

/// One TestAndIncr instance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpinLockDesc {
    /// The instance.
    pub oid: Oid,
    /// Error for any value but the current one.
    pub wrong_value: VersionedError,
    /// Error for a value that is not an integer. `None`: `writes.wrong_type`.
    #[serde(default)]
    pub wrong_type: Option<VersionedError>,
    /// Instances of the object other than this one that do not exist are answered as the
    /// lock is, always with `wrong_value` for an integer (net-snmp's snmpTargetSpinLock).
    #[serde(default)]
    pub any_instance: bool,
}

fn yes() -> bool {
    true
}

/// Values a writable object refuses (wrongValue).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConstraintDesc {
    /// The object: every instance below it is constrained. Ignored in a row column's
    /// `check`, which needs none.
    #[serde(default = "no_oid", skip_serializing_if = "Oid::is_empty")]
    pub oid: Oid,
    /// Smallest and largest integer accepted.
    #[serde(default)]
    pub integer: Option<(i64, i64)>,
    /// Octet strings must be printable ASCII (space to tilde).
    #[serde(default)]
    pub printable: bool,
    /// Integers accepted, as inclusive ranges. Empty: any (within `integer`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub values: Vec<(i64, i64)>,
    /// Fewest and most content octets of an octet string, or arcs of an object identifier;
    /// outside them `writes.wrong_length`.
    #[serde(default)]
    pub length: Option<(usize, usize)>,
    /// An octet string must read as a number in this range: its octets up to the first NUL,
    /// empty counting as zero.
    #[serde(default)]
    pub number: Option<(i64, i64)>,
    /// Octet strings must not begin with a space.
    #[serde(default)]
    pub no_leading_space: bool,
    /// Octet strings must not be empty (answered as a refused value, not a refused length).
    #[serde(default)]
    pub non_empty: bool,
    /// Octet strings must not hold a NUL octet.
    #[serde(default)]
    pub no_nul: bool,
    /// Octet strings are a tag or a list of tags, and these octets separate them.
    #[serde(default)]
    pub tags: Option<TagDesc>,
    /// The object identifiers accepted. Empty: any.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub oids: Vec<Oid>,
    /// Error for a refused value (not for a refused length). `None`: `writes.wrong_value`.
    #[serde(default)]
    pub error: Option<VersionedError>,
}

/// How an octet string holding SnmpTagValue or SnmpTagList (RFC 3413) is judged.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TagDesc {
    /// The separator octets.
    pub separators: Vec<u8>,
    /// A list: tags with one separator between two, none before the first or after the last.
    /// Otherwise a single tag, without any.
    #[serde(default)]
    pub list: bool,
}

fn no_oid() -> Oid {
    Oid::from(Vec::new())
}

/// A subtree whose sets end the same way whatever the value: with an error, or (error-status
/// 0) accepted and forgotten.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FailDesc {
    /// Subtree.
    pub oid: Oid,
    /// The answer to a manager with write access; error-status 0 accepts the set and keeps
    /// the old value.
    pub error: VersionedError,
    /// Applies to instances before their type and constraint checks.
    #[serde(default)]
    pub any_type: bool,
    /// Also for names with no instance (otherwise only for instances, after their type and
    /// constraint checks).
    #[serde(default)]
    pub missing: bool,
    /// Only for these integers, as inclusive ranges. Empty: every value. The first entry
    /// matching name and value applies.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub values: Vec<(i64, i64)>,
}

/// A table that accepts row creation through its RowStatus column.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RowCreationDesc {
    /// The conceptual row (`…Entry`); instances are `entry.column.index…`. Must lie under
    /// one of `writes.writable`.
    pub entry: Oid,
    /// Column of the RowStatus object.
    pub status_column: u32,
    /// Columns a manager may set in a created row (the status column excluded).
    pub columns: Vec<RowColumnDesc>,
    /// Most index sub-identifiers after the column (1..=128).
    pub max_index_arcs: usize,
    /// Error for a transition the row's state does not allow: creating an existing row,
    /// activating a row with required columns missing, changing a missing row.
    pub inconsistent_value: VersionedError,
    /// Error for a RowStatus value that may never be set (notReady, out of range).
    pub wrong_value: VersionedError,
    /// Error for a cell of a missing row, or a column the table does not let managers set.
    pub no_creation: VersionedError,
    /// Error for a column the table does not let managers set, when it differs from
    /// `no_creation`.
    #[serde(default)]
    pub unknown_column: Option<VersionedError>,
    /// createAndGo with a required column missing creates the row as notReady instead of
    /// being refused.
    #[serde(default)]
    pub incomplete_create_and_go: bool,
    /// Two status cells for one row in one request: the last one counts.
    #[serde(default)]
    pub repeated_status: bool,
    /// With `repeated_status`, the first of them counts instead.
    #[serde(default)]
    pub first_status_counts: bool,
    /// A column whose value names another row, parts of which the new row takes.
    #[serde(default)]
    pub clone: Option<RowCloneDesc>,
    /// The status of a row made with createAndWait, when it is not notInService for a row
    /// with every required column and notReady otherwise. A row left in createAndWait (5)
    /// cannot be activated or taken out of service, only destroyed.
    #[serde(default)]
    pub wait_status: Option<i64>,
    /// A notReady row stays notReady when its columns are set, until it is activated.
    #[serde(default)]
    pub stays_not_ready: bool,
    /// The answer to notInService for an active row when it does not take the row out of
    /// service: error-status 0 accepts and ignores it. `None`: the row becomes notInService.
    #[serde(default)]
    pub active_not_in_service: Option<VersionedError>,
    /// The answer to destroy for a row that does not exist. `None`: accepted.
    #[serde(default)]
    pub destroy_missing: Option<VersionedError>,
    /// The shape of the index. A set under an index of another shape is refused before its
    /// value is looked at. `None`: every index is taken.
    #[serde(default)]
    pub index: Option<RowIndexDesc>,
}

/// What the index of a row must look like.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RowIndexDesc {
    /// The parts of the index, in order.
    pub parts: Vec<IndexPart>,
    /// The error for an index of another shape.
    pub error: VersionedError,
}

/// One part of a row index (RFC 2578 §7.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum IndexPart {
    /// One sub-identifier.
    Integer,
    /// A length and that many octets.
    String,
    /// Octets to the end of the index (IMPLIED); only as the last part.
    Implied,
}

/// Copying a row (usmUserCloneFrom). The source must be an active row, and a row is cloned
/// once: a later set of the column is accepted and changes nothing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RowCloneDesc {
    /// The column set to the name of the source row (any of its cells).
    pub column: u32,
    /// Columns copied from the source.
    pub copy: Vec<u32>,
    /// Error when the value names no row.
    pub no_source: VersionedError,
}

/// One settable column of a creatable row.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RowColumnDesc {
    /// Column sub-identifier.
    pub column: u32,
    /// Type a set must carry.
    #[serde(rename = "type")]
    pub value_type: crate::value::ValueType,
    /// Must be set before the row can become active.
    #[serde(default)]
    pub required: bool,
    /// Value element (hex) of the column in a created row when the manager did not set it.
    #[serde(default)]
    pub default: Option<String>,
    /// Values the column refuses: the first of these a value fails answers it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub checks: Vec<ConstraintDesc>,
    /// Values refused only for a row that is there or being made, after `checks`: a set for a
    /// missing row is answered as missing (`missing_row`), whatever the value.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub row_checks: Vec<ConstraintDesc>,
    /// Answer to a set of this column of a row that does not exist and is not being
    /// created; an error-status of 0 accepts and forgets it. `None`: `no_creation`.
    #[serde(default)]
    pub missing_row: Option<VersionedError>,
    /// An accepted string is kept up to its first NUL octet, in a created row as in a row of
    /// the tree.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ends_at_nul: bool,
    /// The column cannot be set (it answers `unknown_column`) but a created row holds it.
    #[serde(default)]
    pub read_only: bool,
    /// In a created row the column holds this length-prefixed string of the row's index,
    /// counted from 0 (usmUserSecurityName is the index's user name).
    #[serde(default)]
    pub from_index: Option<usize>,
    /// In a created row the column holds what this column of the row holds, whenever that
    /// changes (schedOperStatus follows schedAdminStatus). Only for a `read_only` column.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub copy_of: Option<u32>,
    /// The answer to every value of the right type that `check` passes; error-status 0
    /// accepts and forgets it. `None`: the value is stored.
    #[serde(default)]
    pub error: Option<VersionedError>,
    /// Answers that depend on the value and on what the row holds. For a row that exists or
    /// is being made, the first case that matches a value `checks` passes decides instead of
    /// `error`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cases: Vec<RowCaseDesc>,
}

/// One answer of a column of a created row. Every condition that is given must hold.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct RowCaseDesc {
    /// The row's RowStatus is one of these. Empty: any.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub status: Vec<i64>,
    /// The row has (`true`) or has not (`false`) been cloned ([`RowCreationDesc::clone`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cloned: Option<bool>,
    /// Object identifiers that columns of the row hold.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub holds: Vec<HeldDesc>,
    /// The value is the one the column holds.
    pub same: bool,
    /// An integer within these inclusive ranges. Empty: any value.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub values: Vec<(i64, i64)>,
    /// One of these object identifiers. Empty: any value.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub oids: Vec<Oid>,
    /// An octet string of this many octets.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub length: Option<(usize, usize)>,
    /// The error the set is refused with; `None`: it is accepted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<VersionedError>,
    /// An accepted value is kept in the row (otherwise it is forgotten).
    pub store: bool,
}

/// An object identifier a column of a row holds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeldDesc {
    /// Column sub-identifier.
    pub column: u32,
    /// The identifier.
    pub oid: Oid,
}

/// A delay distribution in microseconds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum DelayDesc {
    /// Always the same.
    Fixed {
        /// Microseconds.
        us: u32,
    },
    /// Uniform in `[min_us, max_us]`.
    Uniform {
        /// Lower bound.
        min_us: u32,
        /// Upper bound.
        max_us: u32,
    },
    /// Drawn from measured samples.
    Empirical {
        /// Samples in microseconds.
        samples_us: Vec<u32>,
    },
}

/// Response timing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimingDesc {
    /// Base processing delay of a response.
    pub response: DelayDesc,
    /// Added per varbind in the response.
    pub per_varbind_us: u32,
    /// Delay of v3 reports, when different.
    pub report: Option<DelayDesc>,
    /// Delay of set responses, when different.
    pub set: Option<DelayDesc>,
}

/// Inform handling.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InformHandling {
    /// Record only.
    Silence,
    /// Record and answer with a Response echoing the varbinds.
    Acknowledge,
}

/// Notifications sent to the decoy, and those it sends on its own.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotificationsDesc {
    /// InformRequest handling.
    pub inform: InformHandling,
    /// Notifications the device sends unsolicited, on a schedule, to receivers the
    /// operator configures (never to an address taken from traffic). Empty: none.
    #[serde(default)]
    pub send: Vec<SendDesc>,
    /// Informs awaiting acknowledgement at once; beyond, the oldest is given up.
    #[serde(default = "default_outstanding_informs")]
    pub max_outstanding_informs: usize,
}

fn default_outstanding_informs() -> usize {
    16
}

/// One scheduled notification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SendDesc {
    /// Receiver (a trap sink of the decoy's configuration).
    pub to: std::net::SocketAddr,
    /// Message version: v1 (Trap-PDU), v2c or v3 (SNMPv2-Trap or InformRequest).
    pub version: Version,
    /// Community of a v1 or v2c message.
    #[serde(default)]
    pub community: Octets,
    /// The USM parameters of a v3 message.
    #[serde(default)]
    pub v3: Option<V3SendDesc>,
    /// Trap or inform.
    pub kind: SendKind,
    /// First sending, seconds after the agent starts.
    pub after_secs: u64,
    /// Interval of the following sendings; `None`: once.
    #[serde(default)]
    pub every_secs: Option<u64>,
    /// Most sendings with `every_secs` (`None`: no bound).
    #[serde(default)]
    pub count: Option<u32>,
    /// snmpTrapOID.0 value (v2c).
    pub trap_oid: Oid,
    /// The Trap-PDU fields (v1).
    #[serde(default)]
    pub v1: Option<V1TrapDesc>,
    /// Varbinds after sysUpTime.0 and snmpTrapOID.0 (v2c), or the whole list (v1).
    #[serde(default)]
    pub varbinds: Vec<SendVarBind>,
    /// Tree instance whose value is the time stamp (sysUpTime.0 in MIB-II).
    #[serde(default = "default_uptime_instance")]
    pub uptime_instance: Oid,
    /// Name of the trap-identity varbind (snmpTrapOID.0, RFC 3418).
    #[serde(default = "default_trap_oid_instance")]
    pub trap_oid_instance: Oid,
}

fn default_uptime_instance() -> Oid {
    Oid::from(vec![1, 3, 6, 1, 2, 1, 1, 3, 0])
}

fn default_trap_oid_instance() -> Oid {
    Oid::from(vec![1, 3, 6, 1, 6, 3, 1, 1, 4, 1, 0])
}

/// Trap or inform.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum SendKind {
    /// Sent once per occurrence, never acknowledged.
    Trap,
    /// Resent every `timeout_ms` until acknowledged, at most `retries` more times.
    Inform {
        /// Wait for the acknowledgement.
        timeout_ms: u64,
        /// Resendings after the first.
        retries: u32,
    },
}

/// SNMPv3 (USM) parameters of a scheduled trap or inform. For a trap the agent is the
/// authoritative engine; for an inform the receiver is (RFC 3414 §1.5.1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V3SendDesc {
    /// A user of `v3.users`: its protocols and keys protect the message.
    pub user: Octets,
    /// Security level of the message.
    pub level: SecurityLevel,
    /// contextName.
    #[serde(default)]
    pub context: Octets,
    /// Informs only: the receiver's snmpEngineID in hex. `None`: discovered (RFC 3414 §4).
    #[serde(default)]
    pub receiver_engine_id: Option<String>,
}

/// The v1 Trap-PDU fields.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V1TrapDesc {
    /// enterprise.
    pub enterprise: Oid,
    /// agent-addr.
    pub agent_addr: std::net::Ipv4Addr,
    /// generic-trap.
    pub generic: i32,
    /// specific-trap.
    pub specific: i32,
}

/// One varbind of a scheduled notification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SendVarBind {
    /// Name.
    pub oid: Oid,
    /// The value element in hex; `None`: the instance's value in the tree (left out when
    /// the tree has no such instance).
    #[serde(default)]
    pub raw: Option<String>,
}

/// Security levels, ordered.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityLevel {
    /// noAuthNoPriv.
    NoAuthNoPriv,
    /// authNoPriv.
    AuthNoPriv,
    /// authPriv.
    AuthPriv,
}

impl SecurityLevel {
    /// From msgFlags.
    pub fn from_flags(flags: u8) -> Self {
        match (flags & 1 != 0, flags & 2 != 0) {
            (true, true) => SecurityLevel::AuthPriv,
            (true, false) => SecurityLevel::AuthNoPriv,
            _ => SecurityLevel::NoAuthNoPriv,
        }
    }

    /// msgFlags bits (without reportable).
    pub fn flags(self) -> u8 {
        match self {
            SecurityLevel::NoAuthNoPriv => 0,
            SecurityLevel::AuthNoPriv => 1,
            SecurityLevel::AuthPriv => 3,
        }
    }
}

/// How the engine identifier is obtained.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum EngineIdDesc {
    /// Exactly these octets (from a capture).
    Literal {
        /// Hex.
        hex: String,
    },
    /// `prefix ‖ SHA-256("rsh-proto-snmp/engine-id" ‖ fact)[..octets]`: stable across
    /// restarts and unique per decoy when the fact is.
    Derived {
        /// Fixed leading octets in hex (enterprise and format octets).
        prefix_hex: String,
        /// Number of derived octets.
        octets: u8,
        /// Fact whose value seeds the derivation.
        seed_fact: String,
    },
}

/// Report or silence.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportChoice {
    /// Send the RFC 3414 report.
    Report,
    /// Drop.
    Silence,
}

/// request-id of a report when the request's PDU could not be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportRequestId {
    /// Zero.
    Zero,
    /// The msgID.
    MsgId,
}

/// Reports.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportsDesc {
    /// usmStatsUnknownEngineIDs (discovery).
    pub unknown_engine_id: ReportChoice,
    /// usmStatsUnknownUserNames.
    pub unknown_user: ReportChoice,
    /// usmStatsUnsupportedSecLevels.
    pub unsupported_level: ReportChoice,
    /// usmStatsWrongDigests.
    pub wrong_digest: ReportChoice,
    /// usmStatsNotInTimeWindows.
    pub not_in_time_window: ReportChoice,
    /// Security level of the not-in-time-window report.
    pub not_in_time_window_level: SecurityLevel,
    /// usmStatsDecryptionErrors.
    pub decryption_error: ReportChoice,
    /// snmpUnknownContexts.
    pub unknown_context: ReportChoice,
    /// snmpUnknownPDUHandlers (contextEngineID not ours).
    pub unknown_context_engine: ReportChoice,
    /// request-id when the request PDU is unreadable.
    pub request_id_when_unknown: ReportRequestId,
    /// A privacy payload that decrypts to something that is not a scopedPDU (the wrong
    /// key). `None`: as `decryption_error`.
    #[serde(default)]
    pub garbled_plaintext: Option<ReportChoice>,
    /// Report on a confirmed-class request whose PDU is readable whether or not its
    /// reportableFlag is set.
    #[serde(default)]
    pub ignore_reportable_flag: bool,
    /// At authPriv, msgPrivacyParameters that are not eight octets are a decryption error
    /// before the engine id and the user are looked at.
    #[serde(default)]
    pub priv_params_length_first: bool,
}

/// Key material of a v3 user.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum KeyDesc {
    /// Pass phrase (RFC 3414 password-to-key, then localised).
    Password(String),
    /// Master key Ku in hex (localised with the engine id).
    Master {
        /// Hex.
        hex: String,
    },
    /// Already localised key Kul in hex.
    Localized {
        /// Hex.
        hex: String,
    },
    /// The farm's `AuthPolicy::known_password("snmp", user)` supplies the pass phrase.
    FromPolicy,
}

/// Authentication of a v3 user.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserAuthDesc {
    /// Protocol.
    pub protocol: AuthProtocol,
    /// Key.
    pub key: KeyDesc,
}

/// Privacy of a v3 user.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserPrivDesc {
    /// Protocol.
    pub protocol: PrivProtocol,
    /// Key (derived with the user's authentication protocol).
    pub key: KeyDesc,
}

/// A v3 user (a honey account).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserDesc {
    /// msgUserName.
    pub name: Octets,
    /// Authentication, if any.
    pub auth: Option<UserAuthDesc>,
    /// Privacy, if any (requires auth).
    pub privacy: Option<UserPrivDesc>,
    /// Lowest security level the user's access entry allows.
    pub min_level: SecurityLevel,
    /// View for reads.
    pub read_view: String,
    /// View for writes.
    pub write_view: Option<String>,
}

/// VACM refusal (security level below the user's minimum).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum AccessDenied {
    /// Response with this error-status (authorizationError is 16).
    Respond {
        /// error-status.
        error_status: i32,
        /// error-index copies the request's error-index field (which in a get-bulk is
        /// max-repetitions, as sent) instead of being zero.
        #[serde(default)]
        keep_error_index: bool,
    },
    /// Drop.
    Silence,
}

/// SNMPv3.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V3Desc {
    /// snmpEngineID.
    pub engine_id: EngineIdDesc,
    /// snmpEngineBoots.
    pub engine_boots: u32,
    /// Clock that snmpEngineTime counts from.
    pub engine_time_clock: String,
    /// msgMaxSize the agent advertises.
    pub max_message_size: i32,
    /// msgMaxSize advertised in messages sent on a stream. `None`: `max_message_size`.
    #[serde(default)]
    pub stream_max_message_size: Option<i32>,
    /// Accepted clock difference in seconds (RFC 3414: 150).
    pub time_window_secs: u32,
    /// Authentication protocols the engine implements.
    pub auth_protocols: Vec<AuthProtocol>,
    /// Privacy protocols the engine implements.
    pub priv_protocols: Vec<PrivProtocol>,
    /// Users.
    pub users: Vec<UserDesc>,
    /// Context names served (the default context is the empty string).
    pub contexts: Vec<Octets>,
    /// A context name is compared up to its first NUL octet (net-snmp takes it for a C
    /// string).
    #[serde(default)]
    pub context_name_ends_at_nul: bool,
    /// Accept an empty contextEngineID as meaning this engine.
    pub accept_empty_context_engine_id: bool,
    /// Serve a request whatever contextEngineID it names.
    #[serde(default)]
    pub accept_any_context_engine_id: bool,
    /// Response, Report and Trap class messages go through the security checks, and are
    /// counted by them, before being dropped (never reported either way).
    #[serde(default)]
    pub count_unreportable_classes: bool,
    /// Responses name the contextEngineID of the request instead of this engine's.
    #[serde(default)]
    pub echo_context_engine_id: bool,
    /// Drop a message whose msgMaxSize is below 484 or whose msgID is negative
    /// (the ranges of RFC 3412 §6).
    #[serde(default)]
    pub enforce_header_ranges: bool,
    /// Reports.
    pub reports: ReportsDesc,
    /// VACM refusal.
    pub access_denied: AccessDenied,
}

/// Amplification control.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AmplificationDesc {
    /// A response is at most `max(allowance_bytes, max_factor × request size)`.
    pub max_factor: f64,
    /// Absolute allowance in bytes.
    pub allowance_bytes: usize,
    /// Explicitly allow this device to exceed the cap (reported, never silent).
    pub allow_exceed: bool,
}

/// A token bucket.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BucketDesc {
    /// Burst size in requests.
    pub burst: u32,
    /// Refill rate in requests per second.
    pub per_sec: f64,
}

/// Over-budget reaction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum OverBudget {
    /// Drop.
    Silence,
    /// Delay the response until the budget allows, up to this long, then drop.
    Delay {
        /// Longest delay in milliseconds.
        max_delay_ms: u32,
    },
}

/// Rate budgets.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateDesc {
    /// Per source address.
    pub per_source: BucketDesc,
    /// For the whole agent.
    pub global: BucketDesc,
    /// Reaction.
    pub over_budget: OverBudget,
}

/// Write overlay bounds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OverlayLimits {
    /// Sources with an overlay at once (least recently used evicted).
    pub max_sources: usize,
    /// Values per source.
    pub max_entries_per_source: usize,
    /// Largest accepted value element in bytes.
    pub max_value_len: usize,
    /// Lifetime of an idle overlay.
    pub ttl_secs: u64,
}

/// Bounds of one SNMP-over-TCP connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamDesc {
    /// Close after this long without a complete message.
    pub idle_secs: u64,
    /// Close after this long in all.
    pub max_connection_secs: u64,
    /// Close after this many messages.
    pub max_messages: u64,
    /// Longest response delay honoured on a stream (longer delays are cut to it).
    pub max_delay_ms: u64,
    /// Largest message read from a stream. `None`: `limits.max_request_size`.
    #[serde(default)]
    pub max_request_size: Option<usize>,
    /// Judge a header only once two octets have arrived, and wait (rather than close) on an
    /// indefinite length.
    #[serde(default)]
    pub wait_on_unfinished_header: bool,
    /// Most length octets a message may be framed with (1..=8; `None`: 4). A longer length
    /// is waited on for ever with `wait_on_unfinished_header`, else the connection closes.
    #[serde(default)]
    pub max_length_octets: Option<u8>,
}

impl Default for StreamDesc {
    fn default() -> Self {
        Self {
            idle_secs: 120,
            max_connection_secs: 3600,
            max_messages: 10_000,
            max_delay_ms: 5_000,
            max_request_size: None,
            wait_on_unfinished_header: false,
            max_length_octets: None,
        }
    }
}

/// Abuse controls and state bounds.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SafetyDesc {
    /// Amplification.
    pub amplification: AmplificationDesc,
    /// Rate budgets.
    pub rate: RateDesc,
    /// Sources tracked at once (rate state and walk telemetry).
    pub max_sources: usize,
    /// A source idle this long gets its walk summary emitted and its state dropped.
    pub source_idle_secs: u64,
    /// Delayed responses held at once.
    pub max_pending: usize,
    /// Write overlays.
    pub overlay: OverlayLimits,
    /// Samples kept per source (request-ids, starting points, bulk parameters).
    pub max_walk_samples: usize,
    /// Invisible store entries examined per get-next in a view with masked families (a skip
    /// past a whole invisible subtree counts once); exhausting it ends the view.
    pub max_scan_per_request: usize,
    /// Names reported per request event.
    pub max_event_oids: usize,
    /// SNMP over TCP (RFC 3430) connection bounds.
    #[serde(default)]
    pub stream: StreamDesc,
}

/// A parsed `address/prefix` network.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cidr {
    addr: IpAddr,
    prefix: u8,
}

impl Cidr {
    /// Parses `a.b.c.d/n`, `x::/n` or a bare address.
    pub fn parse(s: &str) -> Result<Self, PersonaError> {
        let bad = || PersonaError::Invalid(format!("bad network {s:?}"));
        let (a, p) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let addr: IpAddr = a.trim().parse().map_err(|_| bad())?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match p {
            Some(p) => p.trim().parse::<u8>().map_err(|_| bad())?,
            None => max,
        };
        if prefix > max {
            return Err(bad());
        }
        Ok(Cidr { addr, prefix })
    }

    /// Whether `ip` is inside.
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
            v4 => v4,
        };
        match (self.addr, ip) {
            (IpAddr::V4(n), IpAddr::V4(a)) => {
                let shift = 32u32.saturating_sub(u32::from(self.prefix));
                let mask = u32::MAX.checked_shl(shift).unwrap_or(0);
                (u32::from(n) & mask) == (u32::from(a) & mask)
            }
            (IpAddr::V6(n), IpAddr::V6(a)) => {
                let shift = 128u32.saturating_sub(u32::from(self.prefix));
                let mask = u128::MAX.checked_shl(shift).unwrap_or(0);
                (u128::from(n) & mask) == (u128::from(a) & mask)
            }
            _ => false,
        }
    }
}

impl CommunityDesc {
    /// The access this community grants.
    pub fn grant(&self) -> AccessDesc {
        AccessDesc {
            access: self.access,
            read_view: self.read_view.clone(),
            write_view: self.write_view.clone(),
        }
    }
}

impl SnmpPersona {
    /// Parses YAML (or JSON, which YAML accepts) and validates.
    pub fn from_yaml(text: &str) -> Result<Self, PersonaError> {
        let p: SnmpPersona = from_yaml(text).map_err(PersonaError::Parse)?;
        p.validate()?;
        Ok(p)
    }

    /// A v3 scheduled notification names a user that can protect it at its level.
    fn validate_v3_send(
        &self,
        i: usize,
        kind: SendKind,
        m: &V3SendDesc,
    ) -> Result<(), PersonaError> {
        let inv = |what: &str| {
            Err(PersonaError::Invalid(format!(
                "notifications.send[{i}].v3: {what}"
            )))
        };
        let Some(v3) = self.v3.as_ref().filter(|_| self.versions.v3) else {
            return inv("SNMPv3 is not configured");
        };
        let name = m.user.to_bytes()?;
        let mut users = v3.users.iter();
        let Some(user) = users.find(|u| u.name.to_bytes().is_ok_and(|n| n == name)) else {
            return inv("unknown user");
        };
        if m.context.to_bytes()?.len() > 255 {
            return inv("context longer than 255 octets");
        }
        let auth = m.level >= SecurityLevel::AuthNoPriv;
        let private = m.level == SecurityLevel::AuthPriv;
        if (auth && user.auth.is_none()) || (private && user.privacy.is_none()) {
            return inv("the user has no key for this level");
        }
        let inform = matches!(kind, SendKind::Inform { .. });
        if let Some(id) = &m.receiver_engine_id {
            if !inform {
                return inv("receiver_engine_id is for informs");
            }
            if !(5..=32).contains(&parse_hex(id)?.len()) {
                return inv("receiver_engine_id must be 5..=32 octets");
            }
        }
        // Keys for another engine are derived from the pass phrase or the master key.
        let localized = |k: &KeyDesc| matches!(k, KeyDesc::Localized { .. });
        if inform
            && ((auth && user.auth.as_ref().is_some_and(|a| localized(&a.key)))
                || (private && user.privacy.as_ref().is_some_and(|p| localized(&p.key))))
        {
            return inv("an inform needs a pass phrase or a master key, not a localized key");
        }
        Ok(())
    }

    /// Checks internal consistency. Returns warnings that do not prevent use.
    pub fn validate(&self) -> Result<Vec<String>, PersonaError> {
        let inv = |m: String| Err(PersonaError::Invalid(m));
        let mut warnings = Vec::new();
        let view_ok = |v: &str| self.views.contains_key(v);
        for (i, n) in self.notifications.send.iter().enumerate() {
            if n.version != Version::V3 && n.community.to_bytes()?.is_empty() {
                return inv(format!(
                    "notifications.send[{i}]: v1 and v2c need a community"
                ));
            }
            if (n.version == Version::V3) != n.v3.is_some() {
                return inv(format!(
                    "notifications.send[{i}]: the v3 fields go with version v3"
                ));
            }
            if let Some(m) = &n.v3 {
                self.validate_v3_send(i, n.kind, m)?;
            }
            if n.to.ip().is_unspecified() || n.to.port() == 0 {
                return inv(format!("notifications.send[{i}].to must be a full address"));
            }
            match (n.version, n.kind) {
                (Version::V1, SendKind::Trap) => {
                    if n.v1.is_none() {
                        return inv(format!("notifications.send[{i}]: v1 needs the v1 fields"));
                    }
                }
                (Version::V2c | Version::V3, SendKind::Trap) => {}
                (
                    Version::V2c | Version::V3,
                    SendKind::Inform {
                        timeout_ms,
                        retries,
                    },
                ) => {
                    if timeout_ms == 0 || retries > 16 {
                        return inv(format!(
                            "notifications.send[{i}]: inform timeout_ms > 0, retries <= 16"
                        ));
                    }
                }
                _ => {
                    return inv(format!("notifications.send[{i}]: informs over v2c or v3"));
                }
            }
            if n.every_secs == Some(0) {
                return inv(format!("notifications.send[{i}].every_secs must be > 0"));
            }
            if n.varbinds.len() > self.limits.max_varbinds {
                return inv(format!("notifications.send[{i}]: too many varbinds"));
            }
            for v in &n.varbinds {
                if let Some(r) = &v.raw {
                    let b = parse_hex(r)?;
                    if b.len() < 2 {
                        return inv(format!("notifications.send[{i}]: raw value too short"));
                    }
                }
            }
        }
        if self.notifications.max_outstanding_informs == 0
            || self.notifications.max_outstanding_informs > 1024
        {
            return inv("notifications.max_outstanding_informs must be 1..=1024".into());
        }
        for (i, r) in self.writes.rows.iter().enumerate() {
            if r.entry.arcs().is_empty() || r.status_column == 0 {
                return inv(format!(
                    "writes.rows[{i}]: entry and status_column required"
                ));
            }
            if !(1..=128).contains(&r.max_index_arcs) {
                return inv(format!("writes.rows[{i}].max_index_arcs must be 1..=128"));
            }
            if !self.writes.writable.iter().any(|w| r.entry.starts_with(w)) {
                return inv(format!(
                    "writes.rows[{i}].entry is not under writes.writable"
                ));
            }
            let mut seen = std::collections::BTreeSet::new();
            for c in &r.columns {
                if c.column == 0 || c.column == r.status_column || !seen.insert(c.column) {
                    return inv(format!(
                        "writes.rows[{i}]: column {} is zero, the status column or repeated",
                        c.column
                    ));
                }
            }
            if self
                .writes
                .rows
                .iter()
                .take(i)
                .any(|o| o.entry.starts_with(&r.entry) || r.entry.starts_with(&o.entry))
            {
                return inv(format!("writes.rows[{i}] overlaps another table"));
            }
        }
        if !self.writes.rows.is_empty() && self.writes.mode == WriteMode::Refuse {
            warnings.push("writes.rows has no effect in refuse mode".into());
        }
        for c in &self.communities {
            c.community.to_bytes()?;
            if !view_ok(&c.read_view) {
                return inv(format!("community view {:?} undefined", c.read_view));
            }
            if let Some(w) = &c.write_view
                && !view_ok(w)
            {
                return inv(format!("community write view {w:?} undefined"));
            }
            if c.versions.is_empty() || c.versions.contains(&Version::V3) {
                return inv("community versions must be v1 and/or v2c".into());
            }
            for s in &c.sources {
                Cidr::parse(s)?;
            }
        }
        if let Some(a) = &self.policy_access {
            if !view_ok(&a.read_view) {
                return inv(format!("policy view {:?} undefined", a.read_view));
            }
            if let Some(w) = &a.write_view
                && !view_ok(w)
            {
                return inv(format!("policy write view {w:?} undefined"));
            }
        }
        for (name, v) in &self.views {
            for f in &v.families {
                if let Some(m) = &f.mask {
                    parse_hex(m)?;
                }
                if f.subtree.is_empty() {
                    return inv(format!("view {name:?} has an empty subtree"));
                }
            }
        }
        for (name, s) in &self.series {
            if !(0.0..1.0).contains(&s.jitter)
                || !s.rate_per_sec.is_finite()
                || s.rate_per_sec < 0.0
            {
                return inv(format!(
                    "series {name:?}: jitter must be in [0,1), rate ≥ 0"
                ));
            }
            if let Some(c) = &s.clock
                && !self.clocks.contains_key(c)
            {
                return inv(format!("series {name:?}: clock {c:?} undefined"));
            }
        }
        let l = &self.limits;
        if !(484..=65_507).contains(&l.max_message_size) {
            return inv("limits.max_message_size must be in 484..=65507".into());
        }
        if l.max_request_size == 0 || l.max_request_size > 65_535 {
            return inv("limits.max_request_size must be in 1..=65535".into());
        }
        if l.max_varbinds == 0 || l.max_varbinds > 65_535 {
            return inv("limits.max_varbinds must be in 1..=65535".into());
        }
        const MAX_STREAM: usize = 1 << 20;
        if self
            .safety
            .stream
            .max_length_octets
            .is_some_and(|n| !(1..=8).contains(&n))
        {
            return inv("safety.stream.max_length_octets must be in 1..=8".into());
        }
        if l.max_stream_message_size
            .is_some_and(|v| !(484..=MAX_STREAM).contains(&v))
        {
            return inv("limits.max_stream_message_size must be in 484..=1048576".into());
        }
        if self
            .safety
            .stream
            .max_request_size
            .is_some_and(|v| !(1..=MAX_STREAM).contains(&v))
        {
            return inv("safety.stream.max_request_size must be in 1..=1048576".into());
        }
        let ordered = |c: &ConstraintDesc| {
            c.integer
                .iter()
                .chain(&c.values)
                .chain(&c.number)
                .all(|(lo, hi)| lo <= hi)
                && c.length.is_none_or(|(lo, hi)| lo <= hi)
        };
        for c in &self.writes.constraints {
            if c.oid.arcs().is_empty() || !ordered(c) {
                return inv("writes.constraints: an oid and lo <= hi are required".into());
            }
        }
        if self
            .writes
            .fail
            .iter()
            .any(|f| f.oid.arcs().is_empty() || f.values.iter().any(|(lo, hi)| lo > hi))
        {
            return inv("writes.fail: an oid and lo <= hi are required".into());
        }
        if self
            .writes
            .spin_locks
            .iter()
            .any(|s| s.oid.arcs().is_empty())
        {
            return inv("writes.spin_locks need an oid".into());
        }
        for r in &self.writes.rows {
            let known = |c: u32| r.columns.iter().any(|x| x.column == c);
            if r.clone
                .as_ref()
                .is_some_and(|c| !known(c.column) || !c.copy.iter().all(|&x| known(x)))
            {
                return inv("writes.rows.clone names a column the table does not have".into());
            }
            if r.columns
                .iter()
                .flat_map(|c| c.checks.iter().chain(&c.row_checks))
                .any(|c| !ordered(c))
            {
                return inv("writes.rows: a column check needs lo <= hi".into());
            }
        }
        for r in &self.writes.rows {
            for c in &r.columns {
                if let Some(d) = &c.default
                    && parse_hex(d)?.len() < 2
                {
                    return inv("writes.rows: a column default is a whole value element".into());
                }
            }
        }
        for r in &self.writes.rows {
            if !matches!(r.wait_status, None | Some(1 | 2 | 3 | 5)) {
                return inv("writes.rows.wait_status must be 1, 2, 3 or 5".into());
            }
            if let Some(shape) = &r.index
                && (shape.parts.is_empty()
                    || shape
                        .parts
                        .iter()
                        .rev()
                        .skip(1)
                        .any(|p| *p == IndexPart::Implied))
            {
                return inv("writes.rows.index needs parts, with implied only last".into());
            }
            let known = |c: u32| c == r.status_column || r.columns.iter().any(|x| x.column == c);
            for c in &r.columns {
                if c.ends_at_nul && c.value_type != crate::value::ValueType::OctetString {
                    return inv("writes.rows: ends_at_nul is for an octet-string column".into());
                }
                if let Some(of) = c.copy_of
                    && !(c.read_only
                        && of != c.column
                        && r.columns
                            .iter()
                            .any(|x| x.column == of && x.copy_of.is_none()))
                {
                    return inv(
                        "writes.rows: copy_of is for a read_only column, of another column".into(),
                    );
                }
                for case in &c.cases {
                    if !case.holds.iter().all(|h| known(h.column)) {
                        return inv(
                            "writes.rows: a case holds a column the table does not have".into()
                        );
                    }
                    if case.values.iter().any(|(lo, hi)| lo > hi)
                        || case.length.is_some_and(|(lo, hi)| lo > hi)
                    {
                        return inv("writes.rows: a case needs lo <= hi".into());
                    }
                }
            }
        }
        if !(1..=8).contains(&self.decoding.max_length_octets) {
            return inv("decoding.max_length_octets must be in 1..=8".into());
        }
        for d in [
            Some(&self.timing.response),
            self.timing.report.as_ref(),
            self.timing.set.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            match d {
                DelayDesc::Uniform { min_us, max_us } if min_us > max_us => {
                    return inv("timing: uniform min_us > max_us".into());
                }
                DelayDesc::Empirical { samples_us } if samples_us.is_empty() => {
                    return inv("timing: empirical distribution without samples".into());
                }
                _ => {}
            }
        }
        let s = &self.safety;
        if !s.amplification.max_factor.is_finite() || s.amplification.max_factor <= 0.0 {
            return inv("safety.amplification.max_factor must be > 0".into());
        }
        if s.amplification.allow_exceed {
            warnings.push("amplification cap disabled for this device (allow_exceed)".into());
        }
        for b in [&s.rate.per_source, &s.rate.global] {
            if b.burst == 0 || !b.per_sec.is_finite() || b.per_sec <= 0.0 {
                return inv("safety.rate buckets need burst ≥ 1 and per_sec > 0".into());
            }
        }
        if s.max_sources == 0 || s.max_pending == 0 || s.max_walk_samples == 0 {
            return inv("safety bounds must be ≥ 1".into());
        }
        if s.overlay.max_sources == 0 || s.overlay.max_entries_per_source == 0 {
            return inv("safety.overlay bounds must be ≥ 1".into());
        }
        if s.max_scan_per_request == 0 {
            return inv("safety.max_scan_per_request must be ≥ 1".into());
        }
        if self.errors.bulk.max_varbinds == 0 {
            return inv("errors.bulk.max_varbinds must be ≥ 1".into());
        }
        if self.versions.v3 && self.v3.is_none() {
            return inv("versions.v3 is true but the v3 section is missing".into());
        }
        if let Some(v3) = &self.v3 {
            match &v3.engine_id {
                EngineIdDesc::Literal { hex } => {
                    let b = parse_hex(hex)?;
                    if !(5..=32).contains(&b.len()) {
                        warnings.push("engine id outside RFC 3411 size 5..32".into());
                    }
                }
                EngineIdDesc::Derived {
                    prefix_hex,
                    octets,
                    seed_fact,
                } => {
                    let b = parse_hex(prefix_hex)?;
                    if *octets > 32 || b.len() + usize::from(*octets) > 32 {
                        return inv("derived engine id longer than 32 octets".into());
                    }
                    if !self.facts.contains_key(seed_fact) {
                        return inv(format!("engine id seed fact {seed_fact:?} undefined"));
                    }
                }
            }
            if !self.clocks.contains_key(&v3.engine_time_clock) {
                return inv(format!("v3 clock {:?} undefined", v3.engine_time_clock));
            }
            if v3.stream_max_message_size.is_some_and(|v| v < 484) {
                return inv("v3.stream_max_message_size must be ≥ 484".into());
            }
            if v3.max_message_size < 484 {
                return inv("v3.max_message_size must be ≥ 484".into());
            }
            for u in &v3.users {
                u.name.to_bytes()?;
                if !view_ok(&u.read_view) {
                    return inv(format!("user view {:?} undefined", u.read_view));
                }
                if let Some(w) = &u.write_view
                    && !view_ok(w)
                {
                    return inv(format!("user write view {w:?} undefined"));
                }
                if let Some(a) = &u.auth {
                    if !v3.auth_protocols.contains(&a.protocol) {
                        return inv(format!("user auth protocol {:?} not offered", a.protocol));
                    }
                    check_key(&a.key)?;
                } else if u.privacy.is_some() {
                    return inv("a user with privacy needs authentication".into());
                }
                if let Some(p) = &u.privacy {
                    if !v3.priv_protocols.contains(&p.protocol) {
                        return inv(format!(
                            "user privacy protocol {:?} not offered",
                            p.protocol
                        ));
                    }
                    check_key(&p.key)?;
                }
                let max_level = match (&u.auth, &u.privacy) {
                    (Some(_), Some(_)) => SecurityLevel::AuthPriv,
                    (Some(_), None) => SecurityLevel::AuthNoPriv,
                    _ => SecurityLevel::NoAuthNoPriv,
                };
                if u.min_level > max_level {
                    warnings.push(format!(
                        "user {:?} can never reach its minimum level",
                        u.name
                    ));
                }
            }
            for c in &v3.contexts {
                c.to_bytes()?;
            }
        }
        Ok(warnings)
    }
}

fn check_key(k: &KeyDesc) -> Result<(), PersonaError> {
    match k {
        KeyDesc::Password(p) if p.is_empty() => {
            Err(PersonaError::Invalid("empty pass phrase".into()))
        }
        KeyDesc::Master { hex } | KeyDesc::Localized { hex } => parse_hex(hex).map(|_| ()),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr() {
        let c = Cidr::parse("10.0.0.0/8").unwrap();
        assert!(c.contains("10.1.2.3".parse().unwrap()));
        assert!(!c.contains("11.0.0.1".parse().unwrap()));
        assert!(c.contains("::ffff:10.0.0.1".parse().unwrap()));
        let any = Cidr::parse("0.0.0.0/0").unwrap();
        assert!(any.contains("203.0.113.9".parse().unwrap()));
        assert!(Cidr::parse("10.0.0.0/33").is_err());
        let v6 = Cidr::parse("2001:db8::/32").unwrap();
        assert!(v6.contains("2001:db8::1".parse().unwrap()));
    }

    #[test]
    fn octets() {
        assert_eq!(Octets::Text("ab".into()).to_bytes().unwrap(), b"ab");
        assert_eq!(
            Octets::Hex {
                hex: "00:ff 10".into()
            }
            .to_bytes()
            .unwrap(),
            vec![0, 0xff, 0x10]
        );
    }
}
