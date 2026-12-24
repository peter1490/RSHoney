//! The sans-IO SNMP agent state machine.
//!
//! The caller owns the socket. For every datagram it calls
//! [`SnmpAgent::handle_datagram`] and sends what comes back; it also calls
//! [`SnmpAgent::handle_timeout`] when [`SnmpAgent::poll_timeout`] says so (delayed responses,
//! idle-source summaries, overlay expiry). Time is the monotonic time of the same
//! [`rsh_base::Env`] the agent was built with; randomness comes only from that `Env`.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use bytes::Bytes;
use rsh_base::{
    AuthDecision, AuthPolicy, BoxFuture, CapturedCredential, CapturedSecret, ConnInfo, Env,
    Transport, random_array,
};
use zeroize::Zeroizing;

use crate::ber::{self, tag};
use crate::dynamic::{self, CompiledRule, DynState};
use crate::event::{
    AmplificationEvent, AnomalyEvent, CredentialEvent, Lossless, NotificationEvent, Outcome,
    RequestEvent, SetEvent, SnmpEvent, SnmpObserver, VarBindRecord, WalkSummary,
};
use crate::limits::{LruMap, TokenBucket};
use crate::message::{
    self, AnyPdu, CommunityMessage, DecodeError, Message, Pdu, PduType, ScopedData, UsmParams,
    V3Data, V3Message, V3Out, VarBind, Version, flags,
};
use crate::oid::Oid;
use crate::persona::{
    Access, AccessDenied, BulkInV1, BulkOverflow, Cidr, ConstraintDesc, DelayDesc, Echo,
    EngineIdDesc, IndexPart, InformHandling, KeyDesc, NegativeBulk, OverBudget, Overflow,
    PersonaError, Refusal, ReportChoice, ReportRequestId, RowCaseDesc, RowCloneDesc, RowColumnDesc,
    RowCreationDesc, SecurityLevel, SendKind, SnmpPersona, TagDesc, TooBigVarbinds,
    UnknownCommunity, V1Counter64, V1ErrorIndex, VersionedError, WriteMode, WritesDesc,
    ZeroRequestId, parse_hex,
};
use crate::stats::{DropCounters, DropReason, StatCounter, Stats};
use crate::store::{ObjectStore, rename_engine_index};
use crate::usm::{self, AuthProtocol, PrivProtocol};
use crate::value::{Value, ValueType};
use crate::view::{Next, View};

/// Protocol name passed to [`AuthPolicy`].
pub const SERVICE: &str = "snmp";

/// error-status values (RFC 3416).
mod es {
    pub const TOO_BIG: i32 = 1;
    pub const NO_SUCH_NAME: i32 = 2;
    pub const GEN_ERR: i32 = 5;
}

/// A datagram to send.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transmit {
    /// Destination (the request's source).
    pub to: SocketAddr,
    /// Source address to send from (the decoy address that was contacted).
    pub from: SocketAddr,
    /// Payload.
    pub payload: Bytes,
}

/// Agent construction failure.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum AgentError {
    /// Persona inconsistent with itself or with the tree.
    #[error(transparent)]
    Persona(#[from] PersonaError),
    /// Key derivation failed.
    #[error("key derivation for user {0:?} failed")]
    Key(String),
}

/// Everything the agent needs.
pub struct AgentConfig {
    /// The persona.
    pub persona: Arc<SnmpPersona>,
    /// The object tree.
    pub store: Arc<ObjectStore>,
    /// Time and randomness.
    pub env: Arc<dyn Env>,
    /// Telemetry sink.
    pub observer: Arc<dyn SnmpObserver>,
    /// Optional farm policy (honey communities, pass phrases of `from_policy` users).
    pub auth_policy: Option<Arc<dyn AuthPolicy>>,
    /// Decoy identifier for telemetry.
    pub decoy_id: String,
}

#[derive(Clone, Copy, Debug)]
struct Grant {
    access: Access,
    read_view: usize,
    write_view: Option<usize>,
}

#[derive(Clone, Debug)]
struct CompiledCommunity {
    bytes: Vec<u8>,
    grant: Grant,
    v1: bool,
    v2c: bool,
    sources: Vec<Cidr>,
}

struct CompiledUser {
    name: Vec<u8>,
    auth: Option<(AuthProtocol, Option<Zeroizing<Vec<u8>>>)>,
    privacy: Option<(PrivProtocol, Option<Zeroizing<Vec<u8>>>)>,
    min_level: SecurityLevel,
    read_view: usize,
    write_view: Option<usize>,
}

struct V3State {
    engine_id: Vec<u8>,
    boots: u32,
    time_clock: usize,
    users: Vec<CompiledUser>,
    contexts: Vec<Vec<u8>>,
    salt_aes: u64,
    salt_des: u32,
}

#[derive(Debug)]
struct SourceState {
    session_id: String,
    first_seen: Duration,
    last_seen: Duration,
    bucket: TokenBucket,
    requests: u64,
    rate_dropped: u64,
    pdu_counts: BTreeMap<PduType, u64>,
    request_ids: Vec<i32>,
    msg_ids: Vec<i32>,
    starts: Vec<Oid>,
    bulk_params: Vec<(i32, i32)>,
    last_names: Vec<Oid>,
    furthest: Option<Oid>,
    reached_end: bool,
    varbinds_returned: u64,
    communities: Vec<Vec<u8>>,
    users: Vec<Vec<u8>>,
    ports: Vec<u16>,
    ports_overflow: u64,
}

#[derive(Debug, Default)]
struct Overlay {
    /// New values of instances of the shared tree.
    values: BTreeMap<Oid, Vec<u8>>,
    /// Cells of rows the source created (encoded values), status cells included.
    created: BTreeMap<Oid, Vec<u8>>,
    /// RowStatus of each created row, by status-cell name.
    rows: BTreeMap<Oid, i64>,
    /// Cells of `created` that hold a default the source never set: a required column is
    /// not given by one.
    defaulted: BTreeSet<Oid>,
    last: Duration,
}

/// RowStatus values (RFC 2579 textual convention).
mod row_status {
    pub const ACTIVE: i64 = 1;
    pub const NOT_IN_SERVICE: i64 = 2;
    pub const NOT_READY: i64 = 3;
    pub const CREATE_AND_GO: i64 = 4;
    pub const CREATE_AND_WAIT: i64 = 5;
    pub const DESTROY: i64 = 6;
}

/// One varbind of a set, checked.
enum SetCell {
    /// A new value for an instance of the shared tree.
    Store(Oid, Vec<u8>),
    /// A cell of a created (or to-be-created) row.
    Row {
        table: usize,
        index: Vec<u32>,
        oid: Oid,
        enc: Vec<u8>,
        vb: usize,
    },
    /// The RowStatus cell of a row that is not in the shared tree.
    Status {
        table: usize,
        index: Vec<u32>,
        value: i64,
        vb: usize,
    },
}

/// What a set has staged, searchable by name: one request names thousands of cells, so
/// nothing may look through all of them for each.
#[derive(Default)]
struct StagedCells {
    /// Position in the staged list of the last cell of each name.
    at: HashMap<Oid, usize>,
    /// Entries of the list already indexed.
    indexed: usize,
}

impl StagedCells {
    fn catch_up(&mut self, staged: &[SetCell]) {
        for (n, s) in staged.iter().enumerate().skip(self.indexed) {
            if let SetCell::Row { oid, .. } = s {
                self.at.insert(oid.clone(), n);
            }
        }
        self.indexed = staged.len();
    }

    /// The value element the set has given cell `oid`.
    fn get<'a>(&self, staged: &'a [SetCell], oid: &Oid) -> Option<&'a [u8]> {
        match staged.get(*self.at.get(oid)?)? {
            SetCell::Row { enc, .. } => Some(enc),
            _ => None,
        }
    }
}

/// A created row, as a set of one of its columns finds it.
struct HeldRow<'a> {
    spec: &'a RowCreationDesc,
    table: usize,
    index: &'a [u32],
    /// Its RowStatus, if the row exists already.
    status: Option<i64>,
    /// The cells this set has staged so far.
    staged: &'a [SetCell],
    cells: &'a StagedCells,
    src: IpAddr,
}

/// What a set does to one created row.
enum RowChange {
    Write {
        status_oid: Oid,
        status: i64,
        cells: Vec<(Oid, Vec<u8>)>,
        /// Defaults for the columns the new row was not given.
        filled: Vec<(Oid, Vec<u8>)>,
    },
    Destroy {
        table: usize,
        index: Vec<u32>,
    },
}

#[derive(Debug, PartialEq, Eq)]
struct Pending {
    due: Duration,
    seq: u64,
    tx: Transmit,
}

impl Ord for Pending {
    fn cmp(&self, o: &Self) -> std::cmp::Ordering {
        (self.due, self.seq).cmp(&(o.due, o.seq))
    }
}

impl PartialOrd for Pending {
    fn partial_cmp(&self, o: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(o))
    }
}

/// Per-datagram context.
struct Ctx {
    now: Duration,
    peer: SocketAddr,
    local: SocketAddr,
    req_len: usize,
    delay_floor: Duration,
    out: Vec<Transmit>,
    /// A message from a stream (TCP): answers are returned with their delay instead of
    /// being queued, and the reflection cap does not apply (the peer is not spoofable).
    stream: bool,
    /// Largest response delay of a stream message.
    stream_delay: Duration,
}

/// How a response is framed.
enum Frame {
    Community {
        version: Version,
        community: Bytes,
    },
    V3 {
        stream: bool,
        msg_id_tlv: Vec<u8>,
        user: Option<usize>,
        level: SecurityLevel,
        user_name: Bytes,
        context_name: Bytes,
        /// Empty: this engine's.
        context_engine_id: Bytes,
    },
}

/// Delay class of a response.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Class {
    Response,
    Report,
    Set,
}

/// The PDU part of a response before framing.
struct PduOut {
    /// A get-bulk answer longer than this is genErr instead of being trimmed.
    gen_err_above: Option<usize>,
    pdu_tag: u8,
    rid_tlv: Vec<u8>,
    error_status: i32,
    error_index: i32,
    varbinds: Vec<Vec<u8>>,
    /// Varbinds of the request, re-encoded per echo rules (for tooBig echoes).
    echo: Vec<Vec<u8>>,
    /// Whether trailing varbinds may be dropped to fit (get-bulk).
    truncatable: Option<(usize, usize)>,
    /// The answer to a user below its security level.
    access_refusal: bool,
}

/// Result of a get-like operation.
struct OpResult {
    error_status: i32,
    error_index: i32,
    varbinds: Vec<Vec<u8>>,
    /// Names returned (for walk telemetry).
    names: Vec<Oid>,
    reached_end: bool,
    /// (non-repeaters, repeaters) for get-bulk truncation.
    bulk: Option<(usize, usize)>,
}

/// One amplification finding of [`SnmpAgent::amplification_report`].
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct AmplificationWarning {
    /// The instance.
    pub oid: Oid,
    /// Size of the smallest get request for it.
    pub request_bytes: usize,
    /// Size of the response.
    pub response_bytes: usize,
    /// The cap for that request.
    pub cap_bytes: usize,
}

fn poll_ready<T>(mut fut: BoxFuture<'_, T>) -> Option<T> {
    let mut cx = Context::from_waker(Waker::noop());
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(v) => Some(v),
        Poll::Pending => None,
    }
}

fn push_bounded<T: PartialEq>(v: &mut Vec<T>, item: T, cap: usize, distinct: bool) {
    if v.len() >= cap || (distinct && v.contains(&item)) {
        return;
    }
    v.push(item);
}

/// Why a value is refused.
enum ValueRefusal {
    Length,
    Value(Option<VersionedError>),
}

fn in_ranges(ranges: &[(i64, i64)], v: i64) -> bool {
    ranges.iter().any(|&(lo, hi)| (lo..=hi).contains(&v))
}

/// Whether an octet string reads as a number of `lo..=hi`: C `strtod` of the octets up to the
/// first NUL, with nothing left over (hexadecimal forms aside).
fn reads_as_number(s: &[u8], (lo, hi): (i64, i64)) -> bool {
    let s = s.split(|&b| b == 0).next().unwrap_or_default();
    if s.is_empty() {
        return lo <= 0 && hi >= 0;
    }
    let Ok(text) = std::str::from_utf8(s) else {
        return false;
    };
    // Not a number at all compares false to both bounds, as in C.
    text.trim_start()
        .parse::<f64>()
        .is_ok_and(|v| !(v < lo as f64 || v > hi as f64))
}

/// What `column` keeps of an accepted `value`.
fn kept(column: Option<&RowColumnDesc>, value: &Value) -> Value {
    if let Value::OctetString(s) = value
        && column.is_some_and(|c| c.ends_at_nul)
        && let Some(end) = s.iter().position(|&b| b == 0)
    {
        return Value::OctetString(s.slice(..end));
    }
    value.clone()
}

/// Whether `index` has the shape `parts` give it: every part there, no arc beyond an octet
/// in a string, nothing left over.
fn index_fits(parts: &[IndexPart], index: &[u32]) -> bool {
    let octets = |arcs: &[u32]| arcs.iter().all(|&a| a <= 255);
    let mut rest = index;
    for part in parts {
        let taken = match part {
            IndexPart::Integer => 1,
            IndexPart::String => match rest.first() {
                Some(&n) => usize::try_from(n).map_or(usize::MAX, |n| n.saturating_add(1)),
                None => return false,
            },
            IndexPart::Implied => rest.len(),
        };
        let Some((head, tail)) = rest.split_at_checked(taken) else {
            return false;
        };
        if taken == 0 || (*part != IndexPart::Integer && !octets(head)) {
            return false;
        }
        rest = tail;
    }
    rest.is_empty()
}

/// The number an integer or unsigned value holds.
fn number_of(value: &Value) -> Option<i64> {
    match value {
        Value::Integer(v) => Some(*v),
        Value::Counter32(v) | Value::Gauge32(v) | Value::TimeTicks(v) => Some(i64::from(*v)),
        _ => None,
    }
}

/// Whether `s` is a tag, or a list of tags, as `rule` has it. An empty string is both.
fn tags_hold(rule: &TagDesc, s: &[u8]) -> bool {
    let separator = |b: &u8| rule.separators.contains(b);
    if !rule.list {
        return !s.iter().any(separator);
    }
    s.is_empty() || s.split(separator).all(|tag| !tag.is_empty())
}

/// What one constraint says about a value.
fn check_value(c: &ConstraintDesc, value: &Value) -> Option<ValueRefusal> {
    let refused = match value {
        Value::Integer(_) | Value::Counter32(_) | Value::Gauge32(_) | Value::TimeTicks(_) => {
            number_of(value).is_some_and(|v| {
                c.integer.is_some_and(|(lo, hi)| v < lo || v > hi)
                    || (!c.values.is_empty() && !in_ranges(&c.values, v))
            })
        }
        Value::ObjectId(o) => {
            if c.length
                .is_some_and(|(lo, hi)| o.arcs().len() < lo || o.arcs().len() > hi)
            {
                return Some(ValueRefusal::Length);
            }
            !c.oids.is_empty() && !c.oids.contains(o)
        }
        Value::OctetString(s) => {
            if c.length
                .is_some_and(|(lo, hi)| s.len() < lo || s.len() > hi)
            {
                return Some(ValueRefusal::Length);
            }
            (c.printable && !s.iter().all(|b| (0x20..=0x7E).contains(b)))
                || (c.no_nul && s.contains(&0))
                || c.tags.as_ref().is_some_and(|t| !tags_hold(t, s))
                || (c.non_empty && s.is_empty())
                || (c.no_leading_space && s.first() == Some(&b' '))
                || c.number.is_some_and(|range| !reads_as_number(s, range))
        }
        _ => false,
    };
    refused.then_some(ValueRefusal::Value(c.error))
}

/// Every identifier of `w` that carries the engine id `from` as an index, carrying `to`.
fn rename_writes(w: &mut WritesDesc, from: &[u8], to: &[u8]) {
    let rename = |oid: &mut Oid| {
        if let Some(arcs) = rename_engine_index(oid.arcs(), from, to) {
            *oid = Oid::from(arcs);
        }
    };
    w.writable.iter_mut().for_each(rename);
    w.no_such_in.iter_mut().for_each(rename);
    w.fail.iter_mut().for_each(|f| rename(&mut f.oid));
    w.spin_locks.iter_mut().for_each(|l| rename(&mut l.oid));
    let checks = w
        .constraints
        .iter_mut()
        .chain(w.rows.iter_mut().flat_map(|r| {
            rename(&mut r.entry);
            r.columns.iter_mut().flat_map(|c| &mut c.checks)
        }));
    for c in checks {
        rename(&mut c.oid);
        c.oids.iter_mut().for_each(rename);
    }
}

/// The error a refusal is answered with.
fn refusal_error(w: &WritesDesc, refusal: ValueRefusal) -> VersionedError {
    match refusal {
        ValueRefusal::Length => w.wrong_length,
        ValueRefusal::Value(e) => e.unwrap_or_else(|| w.wrong_value.unwrap_or(w.wrong_type)),
    }
}

/// The first refusal of the constraints that cover `name`.
fn refused_value(w: &WritesDesc, name: &Oid, value: &Value) -> Option<VersionedError> {
    w.constraints
        .iter()
        .filter(|c| name.starts_with(&c.oid))
        .find_map(|c| check_value(c, value))
        .map(|r| refusal_error(w, r))
}

/// The `n`th length-prefixed string of a row index, counted from 0.
fn index_string(mut index: &[u32], n: usize) -> Option<Vec<u8>> {
    for i in 0..=n {
        let (&len, rest) = index.split_first()?;
        let (string, rest) = rest.split_at_checked(usize::try_from(len).ok()?)?;
        if i == n {
            return string.iter().map(|&a| u8::try_from(a).ok()).collect();
        }
        index = rest;
    }
    None
}

/// The integer of an encoded INTEGER value element.
fn integer_of(tlv: &[u8]) -> Option<i64> {
    let (&tag, rest) = tlv.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let content = if first & 0x80 == 0 {
        rest.get(..usize::from(first))?
    } else {
        rest.get(usize::from(first & 0x7F)..)?
    };
    if tag != 0x02 || content.is_empty() || content.len() > 8 {
        return None;
    }
    let negative = content.first().is_some_and(|b| b & 0x80 != 0);
    let mut v: i64 = if negative { -1 } else { 0 };
    for &b in content {
        v = (v << 8) | i64::from(b);
    }
    Some(v)
}

/// Remembers the first and the last position of an endOfMibView.
fn note_end(ended: &mut Option<(usize, usize)>, at: usize) {
    *ended = Some((ended.map_or(at, |(first, _)| first), at));
}

fn record(vb: &VarBind) -> VarBindRecord {
    let text = match &vb.value {
        Value::OctetString(b) => std::str::from_utf8(b)
            .ok()
            .filter(|s| {
                s.chars()
                    .all(|c| !c.is_control() || c == '\n' || c == '\r' || c == '\t')
            })
            .map(str::to_owned),
        Value::Integer(i) => Some(i.to_string()),
        Value::Counter32(v) | Value::Gauge32(v) | Value::TimeTicks(v) => Some(v.to_string()),
        Value::Counter64(v) => Some(v.to_string()),
        Value::ObjectId(o) => Some(o.to_string()),
        Value::IpAddress(b) if b.len() == 4 => Some(format!(
            "{}.{}.{}.{}",
            b.first().copied().unwrap_or(0),
            b.get(1).copied().unwrap_or(0),
            b.get(2).copied().unwrap_or(0),
            b.get(3).copied().unwrap_or(0)
        )),
        _ => None,
    };
    VarBindRecord {
        oid: vb.name.clone(),
        value_type: vb.value.type_name().to_owned(),
        raw: hex::encode(&vb.value_raw),
        text,
    }
}

/// The hashcat / John-the-Ripper "SNMPv3" line for an authenticated message.
fn crackable_line(
    type_code: u8,
    msg_id: i32,
    zeroed: &[u8],
    engine_id: &[u8],
    digest: &[u8],
) -> String {
    format!(
        "$SNMPv3${type_code}${msg_id}${}${}${}",
        hex::encode(zeroed),
        hex::encode(engine_id),
        hex::encode(digest)
    )
}

fn hashcat_type(p: Option<AuthProtocol>, mac_len: usize) -> u8 {
    match p {
        Some(AuthProtocol::HmacMd5) => 1,
        Some(AuthProtocol::HmacSha1) => 2,
        Some(AuthProtocol::HmacSha224) => 3,
        Some(AuthProtocol::HmacSha256) => 4,
        Some(AuthProtocol::HmacSha384) => 5,
        Some(AuthProtocol::HmacSha512) => 6,
        None => match mac_len {
            16 => 3,
            24 => 4,
            32 => 5,
            48 => 6,
            _ => 0,
        },
    }
}

/// The SNMP agent emulator.
pub struct SnmpAgent {
    persona: Arc<SnmpPersona>,
    /// The persona's `writes`, with the identifiers it indexes by an engine id under ours.
    writes: Arc<WritesDesc>,
    store: Arc<ObjectStore>,
    env: Arc<dyn Env>,
    observer: Arc<dyn SnmpObserver>,
    policy: Option<Arc<dyn AuthPolicy>>,
    decoy_id: String,
    views: Vec<View>,
    communities: Vec<CompiledCommunity>,
    policy_grant: Option<Grant>,
    v3: Option<V3State>,
    dynamic: DynState,
    rules: Vec<CompiledRule>,
    stats: Stats,
    drops: DropCounters,
    sources: LruMap<IpAddr, SourceState>,
    overlays: LruMap<IpAddr, Overlay>,
    global: TokenBucket,
    pending: BinaryHeap<Reverse<Pending>>,
    seq: u64,
    /// Monotonic time the agent was built (scheduled notifications count from it).
    started: Duration,
    /// Next sending of each scheduled notification (`None`: finished).
    scheduled: Vec<Option<(Duration, u32)>>,
    /// Informs awaiting acknowledgement, oldest first.
    outstanding: std::collections::VecDeque<OutstandingInform>,
    /// Local address notifications are sent from.
    notification_source: Option<SocketAddr>,
    notification_counters: NotificationCounters,
    /// Per scheduled notification, for v3.
    v3_notify: Vec<Option<V3Notify>>,
    /// Per scheduled notification, the receiver's engine (v3 informs).
    receivers: Vec<Option<Receiver>>,
}

/// An inform waiting for its acknowledgement.
#[derive(Debug)]
struct OutstandingInform {
    to: SocketAddr,
    request_id: i32,
    payload: Bytes,
    next: Duration,
    timeout: Duration,
    retries_left: u32,
    /// v3: what it takes to build the message again.
    v3: Option<OutstandingV3>,
}

#[derive(Debug)]
struct OutstandingV3 {
    /// Index in `notifications.send`.
    entry: usize,
    /// The InformRequest PDU.
    pdu: Vec<u8>,
    /// msgIDs of the last sendings.
    msg_ids: Vec<i32>,
    /// Sendings made because of a report, at most [`MAX_REPORT_FOLLOWS`].
    follows: u8,
}

/// msgIDs an inform is recognised by.
const KEPT_MSG_IDS: usize = 4;
/// Discovery, time synchronisation and one more.
const MAX_REPORT_FOLLOWS: u8 = 3;

/// The keys of a v3 scheduled notification: localised to this engine for a trap, the master
/// keys for an inform.
struct V3Notify {
    user: Vec<u8>,
    level: SecurityLevel,
    context: Vec<u8>,
    auth: Option<(AuthProtocol, Zeroizing<Vec<u8>>)>,
    privacy: Option<(PrivProtocol, Zeroizing<Vec<u8>>)>,
    /// The receiver's engine id from the persona (never replaced by a report).
    configured: bool,
}

/// What is known of an inform receiver's engine.
#[derive(Clone, Debug)]
struct Receiver {
    engine_id: Vec<u8>,
    /// 0 and 0 until an authenticated message gave them.
    boots: u32,
    time: u32,
    learned: Duration,
}

/// What a reply to a v3 inform means.
enum InformReply {
    Acknowledged,
    /// A report taught something: send again.
    Learned,
    Ignored,
}

/// One built notification.
struct Built {
    to: SocketAddr,
    request_id: i32,
    message: Vec<u8>,
    v3: Option<OutstandingV3>,
}

/// The security parameters of an outgoing v3 message.
struct Seal<'a> {
    engine_id: &'a [u8],
    boots: u32,
    time: u32,
    user: &'a [u8],
    level: SecurityLevel,
    reportable: bool,
    /// The message goes on a stream (its msgMaxSize may differ).
    stream: bool,
    auth: Option<(AuthProtocol, &'a [u8])>,
    privacy: Option<(PrivProtocol, &'a [u8])>,
}

/// What became of the notifications the agent sent on its own.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct NotificationCounters {
    /// Traps sent.
    pub traps_sent: u64,
    /// Informs sent (first sending).
    pub informs_sent: u64,
    /// Inform resendings.
    pub informs_resent: u64,
    /// Informs acknowledged by their receiver.
    pub informs_acknowledged: u64,
    /// Informs given up (retries exhausted or too many outstanding).
    pub informs_given_up: u64,
    /// Sendings skipped (no local address known yet, or larger than the message size).
    pub not_sent: u64,
}

impl SnmpAgent {
    /// Builds an agent: validates the persona against itself and the tree, resolves views,
    /// derives the engine identifier and the users' localised keys.
    pub fn new(cfg: AgentConfig) -> Result<Self, AgentError> {
        let AgentConfig {
            persona,
            store,
            env,
            observer,
            auth_policy,
            decoy_id,
        } = cfg;
        persona.validate()?;
        let started = env.monotonic();
        let scheduled: Vec<Option<(Duration, u32)>> = persona
            .notifications
            .send
            .iter()
            .map(|n| Some((started.saturating_add(Duration::from_secs(n.after_secs)), 0)))
            .collect();
        let mut view_index = HashMap::new();
        let mut views = Vec::new();
        for (name, desc) in &persona.views {
            view_index.insert(name.clone(), views.len());
            views.push(View::compile(desc)?);
        }
        let view_of = |n: &str| -> Result<usize, PersonaError> {
            view_index
                .get(n)
                .copied()
                .ok_or_else(|| PersonaError::Invalid(format!("view {n:?} undefined")))
        };
        let mut communities = Vec::new();
        for c in &persona.communities {
            communities.push(CompiledCommunity {
                bytes: c.community.to_bytes()?,
                grant: Grant {
                    access: c.access,
                    read_view: view_of(&c.read_view)?,
                    write_view: c.write_view.as_deref().map(view_of).transpose()?,
                },
                v1: c.versions.contains(&Version::V1),
                v2c: c.versions.contains(&Version::V2c),
                sources: c
                    .sources
                    .iter()
                    .map(|s| Cidr::parse(s))
                    .collect::<Result<_, _>>()?,
            });
        }
        let policy_grant = match &persona.policy_access {
            Some(a) => Some(Grant {
                access: a.access,
                read_view: view_of(&a.read_view)?,
                write_view: a.write_view.as_deref().map(view_of).transpose()?,
            }),
            None => None,
        };
        let wall0_ms = env
            .now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0);
        let mono0 = env.monotonic();
        let dynamic = DynState::new(&persona.clocks, &persona.series, wall0_ms, mono0);
        let mut rules = Vec::new();
        for (i, rule) in store.rules().iter().enumerate() {
            // Find the type of the instance carrying the rule.
            let ty = (0..store.len())
                .filter_map(|j| store.at(j))
                .find(|r| r.rule == Some(i))
                .and_then(|r| ValueType::from_tag(r.tag))
                .unwrap_or(ValueType::OctetString);
            rules.push(dynamic.compile(rule, ty, &persona.facts)?);
        }
        let v3 = match (&persona.v3, persona.versions.v3) {
            (Some(d), true) => {
                let engine_id = match &d.engine_id {
                    EngineIdDesc::Literal { hex } => parse_hex(hex)?,
                    EngineIdDesc::Derived {
                        prefix_hex,
                        octets,
                        seed_fact,
                    } => {
                        let mut id = parse_hex(prefix_hex)?;
                        let seed = persona.facts.get(seed_fact).cloned().unwrap_or_default();
                        let h = usm::hash(
                            AuthProtocol::HmacSha256,
                            &[b"rsh-proto-snmp/engine-id", seed.as_bytes()],
                        );
                        id.extend(h.iter().take(usize::from(*octets)));
                        id
                    }
                };
                let time_clock = dynamic.clock_index(&d.engine_time_clock).ok_or_else(|| {
                    PersonaError::Invalid("v3 engine time clock undefined".into())
                })?;
                let mut users = Vec::new();
                for u in &d.users {
                    let name = u.name.to_bytes()?;
                    let lossy = String::from_utf8_lossy(&name).into_owned();
                    let derive =
                        |proto: AuthProtocol, k: &KeyDesc| -> Result<Option<Vec<u8>>, AgentError> {
                            let pw = match k {
                                KeyDesc::Password(p) => Some(p.clone()),
                                KeyDesc::FromPolicy => auth_policy
                                    .as_ref()
                                    .and_then(|p| p.known_password(SERVICE, &lossy, None)),
                                KeyDesc::Master { hex } => {
                                    let ku = parse_hex(hex)?;
                                    return Ok(Some(usm::localize_key(proto, &ku, &engine_id)));
                                }
                                KeyDesc::Localized { hex } => return Ok(Some(parse_hex(hex)?)),
                            };
                            match pw {
                                Some(p) => {
                                    let ku = usm::password_to_key(proto, p.as_bytes())
                                        .map_err(|_| AgentError::Key(lossy.clone()))?;
                                    Ok(Some(usm::localize_key(proto, &ku, &engine_id)))
                                }
                                None => Ok(None),
                            }
                        };
                    let auth = match &u.auth {
                        Some(a) => {
                            Some((a.protocol, derive(a.protocol, &a.key)?.map(Zeroizing::new)))
                        }
                        None => None,
                    };
                    let privacy = match (&u.privacy, &u.auth) {
                        (Some(p), Some(a)) => {
                            let kul = derive(a.protocol, &p.key)?;
                            let key = match kul {
                                Some(k) => Some(Zeroizing::new(
                                    usm::priv_key(a.protocol, p.protocol, &k, &engine_id)
                                        .map_err(|_| AgentError::Key(lossy.clone()))?,
                                )),
                                None => None,
                            };
                            Some((p.protocol, key))
                        }
                        _ => None,
                    };
                    users.push(CompiledUser {
                        name,
                        auth,
                        privacy,
                        min_level: u.min_level,
                        read_view: view_of(&u.read_view)?,
                        write_view: u.write_view.as_deref().map(view_of).transpose()?,
                    });
                }
                let contexts = d
                    .contexts
                    .iter()
                    .map(|c| c.to_bytes())
                    .collect::<Result<Vec<_>, _>>()?;
                Some(V3State {
                    engine_id,
                    boots: d.engine_boots,
                    time_clock,
                    users,
                    contexts,
                    salt_aes: u64::from_le_bytes(random_array::<8>(&*env)),
                    salt_des: u32::from_le_bytes(random_array::<4>(&*env)),
                })
            }
            _ => None,
        };
        let mut v3_notify = Vec::new();
        let mut receivers = Vec::new();
        for n in &persona.notifications.send {
            let mut notify = None;
            let mut receiver = None;
            if let (Some(m), Some(state), Some(desc)) = (&n.v3, &v3, &persona.v3) {
                let name = m.user.to_bytes()?;
                let inform = matches!(n.kind, SendKind::Inform { .. });
                let (auth, privacy) = if inform {
                    let user = desc
                        .users
                        .iter()
                        .find(|u| u.name.to_bytes().is_ok_and(|x| x == name));
                    let lossy = String::from_utf8_lossy(&name).into_owned();
                    let master =
                        |proto: AuthProtocol,
                         k: &KeyDesc|
                         -> Result<Option<Zeroizing<Vec<u8>>>, AgentError> {
                            let password = match k {
                                KeyDesc::Password(p) => Some(p.clone()),
                                KeyDesc::FromPolicy => auth_policy
                                    .as_ref()
                                    .and_then(|p| p.known_password(SERVICE, &lossy, None)),
                                KeyDesc::Master { hex } => {
                                    return Ok(Some(Zeroizing::new(parse_hex(hex)?)));
                                }
                                KeyDesc::Localized { .. } => None,
                            };
                            password
                                .map(|p| {
                                    usm::password_to_key(proto, p.as_bytes())
                                        .map(Zeroizing::new)
                                        .map_err(|_| AgentError::Key(lossy.clone()))
                                })
                                .transpose()
                        };
                    let a = user.and_then(|u| u.auth.as_ref());
                    let auth = match a {
                        Some(a) => master(a.protocol, &a.key)?.map(|k| (a.protocol, k)),
                        None => None,
                    };
                    let privacy = match (user.and_then(|u| u.privacy.as_ref()), a) {
                        (Some(p), Some(a)) => master(a.protocol, &p.key)?.map(|k| (p.protocol, k)),
                        _ => None,
                    };
                    (auth, privacy)
                } else {
                    let user = state.users.iter().find(|u| u.name == name);
                    let auth = user
                        .and_then(|u| u.auth.as_ref())
                        .and_then(|(p, k)| k.clone().map(|k| (*p, k)));
                    let privacy = user
                        .and_then(|u| u.privacy.as_ref())
                        .and_then(|(p, k)| k.clone().map(|k| (*p, k)));
                    (auth, privacy)
                };
                if let Some(id) = &m.receiver_engine_id {
                    receiver = Some(Receiver {
                        engine_id: parse_hex(id)?,
                        boots: 0,
                        time: 0,
                        learned: started,
                    });
                }
                notify = Some(V3Notify {
                    user: name,
                    level: m.level,
                    context: m.context.to_bytes()?,
                    auth,
                    privacy,
                    configured: m.receiver_engine_id.is_some(),
                });
            }
            v3_notify.push(notify);
            receivers.push(receiver);
        }
        // Instances indexed by the engine id the tree was recorded with show this one, and
        // the rules that name them follow.
        let mut writes = persona.writes.clone();
        if let Some(v) = &v3 {
            rename_writes(&mut writes, store.recorded_engine_id(), &v.engine_id);
        }
        let store = v3
            .as_ref()
            .and_then(|v| store.reindexed(&v.engine_id))
            .map_or(store, Arc::new);
        let now = env.monotonic();
        let s = &persona.safety;
        Ok(SnmpAgent {
            stats: Stats::new(&persona.stats_initial),
            sources: LruMap::new(s.max_sources),
            overlays: LruMap::new(s.overlay.max_sources),
            global: TokenBucket::new(s.rate.global.burst, s.rate.global.per_sec, now),
            persona: persona.clone(),
            writes: Arc::new(writes),
            store,
            env,
            observer,
            policy: auth_policy,
            decoy_id,
            views,
            communities,
            policy_grant,
            v3,
            dynamic,
            rules,
            drops: DropCounters::default(),
            pending: BinaryHeap::new(),
            seq: 0,
            started,
            scheduled,
            outstanding: std::collections::VecDeque::new(),
            notification_source: None,
            notification_counters: NotificationCounters::default(),
            v3_notify,
            receivers,
        })
    }

    /// Sets the local address unsolicited notifications are sent from (by default the
    /// address the first datagram arrived at).
    pub fn set_notification_source(&mut self, local: SocketAddr) {
        self.notification_source = Some(local);
    }

    /// Counters of the notifications sent on the persona's schedule.
    pub fn notification_counters(&self) -> &NotificationCounters {
        &self.notification_counters
    }

    /// Encodes scheduled notification `i`.
    fn build_notification(&mut self, i: usize, now: Duration) -> Option<Built> {
        let p = Arc::clone(&self.persona);
        let n = p.notifications.send.get(i)?;
        let enc = p.encoding;
        let nobody = IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED);
        let uptime = match self.store.find(n.uptime_instance.arcs()) {
            Some(k) => self.value_tlv(k, nobody, now).map(|(v, _)| v),
            None => None,
        }
        .unwrap_or_else(|| {
            let centis = now.saturating_sub(self.started).as_millis() / 10;
            Value::TimeTicks(u32::try_from(centis).unwrap_or(u32::MAX)).encode(&enc.values)
        });
        let mut varbinds: Vec<Vec<u8>> = Vec::new();
        for v in &n.varbinds {
            let value = match &v.raw {
                Some(r) => parse_hex(r).ok(),
                None => match self.store.find(v.oid.arcs()) {
                    Some(k) => self.value_tlv(k, nobody, now).map(|(x, _)| x),
                    None => None,
                },
            };
            if let Some(value) = value {
                let name = self.name_tlv(v.oid.arcs());
                varbinds.push(self.vb(&name, &value));
            }
        }
        let rid = i32::try_from(self.rand_u64() & 0x7fff_ffff).unwrap_or(1);
        let pdu = match (n.version, &n.v1) {
            (Version::V1, Some(t)) => {
                let mut content = self.name_tlv(t.enterprise.arcs());
                content.extend(
                    Value::IpAddress(Bytes::copy_from_slice(&t.agent_addr.octets()))
                        .encode(&enc.values),
                );
                content.extend(message::int_tlv(
                    i64::from(t.generic),
                    enc.integers.error_fields,
                    enc.lengths.field,
                ));
                content.extend(message::int_tlv(
                    i64::from(t.specific),
                    enc.integers.error_fields,
                    enc.lengths.field,
                ));
                content.extend(uptime);
                ber::push_tlv(
                    &mut content,
                    tag::SEQUENCE,
                    &varbinds.concat(),
                    enc.lengths.varbind_list,
                );
                ber::tlv(PduType::TrapV1.tag(), &content, enc.lengths.pdu)
            }
            _ => {
                let up_name = self.name_tlv(n.uptime_instance.arcs());
                let trap_name = self.name_tlv(n.trap_oid_instance.arcs());
                let trap_value = Value::ObjectId(n.trap_oid.clone()).encode(&enc.values);
                let mut all = vec![self.vb(&up_name, &uptime), self.vb(&trap_name, &trap_value)];
                all.extend(varbinds);
                let tag = match n.kind {
                    SendKind::Trap => PduType::TrapV2.tag(),
                    SendKind::Inform { .. } => PduType::Inform.tag(),
                };
                let rid_tlv =
                    message::int_tlv(i64::from(rid), enc.integers.request_id, enc.lengths.field);
                message::pdu_tlv(
                    tag,
                    &rid_tlv,
                    &self.int_field(0),
                    &self.int_field(0),
                    &all,
                    &enc.lengths,
                )
            }
        };
        let (msg, v3) = if n.version != Version::V3 {
            let community = n.community.to_bytes().ok()?;
            let ver = message::int_tlv(n.version.wire(), enc.integers.version, enc.lengths.field);
            let msg = message::community_message(&ver, &community, &pdu, &enc.lengths);
            (msg, None)
        } else if n.kind == SendKind::Trap {
            (self.v3_trap(i, &pdu, now)?, None)
        } else {
            let mut pending = OutstandingV3 {
                entry: i,
                pdu,
                msg_ids: Vec::new(),
                follows: 0,
            };
            let msg = self.v3_inform(&mut pending, rid, now)?;
            (msg, Some(pending))
        };
        if msg.len() > p.limits.max_message_size {
            return None;
        }
        Some(Built {
            to: n.to,
            request_id: rid,
            message: msg,
            v3,
        })
    }

    fn new_msg_id(&self) -> i32 {
        i32::try_from(self.rand_u64() & 0x7fff_ffff).unwrap_or(1)
    }

    /// A v3 trap: this engine is the authoritative one.
    fn v3_trap(&mut self, entry: usize, pdu: &[u8], now: Duration) -> Option<Vec<u8>> {
        let time = self.engine_time(now);
        let (engine_id, boots) = {
            let v3 = self.v3.as_ref()?;
            (v3.engine_id.clone(), v3.boots)
        };
        let msg_id = self.new_msg_id();
        let notify = self.v3_notify.get(entry)?.as_ref()?;
        let (user, level, context) = (notify.user.clone(), notify.level, notify.context.clone());
        let auth = notify.auth.clone();
        let privacy = notify.privacy.clone();
        let seal = Seal {
            engine_id: &engine_id,
            boots,
            time,
            user: &user,
            level,
            reportable: false,
            stream: false,
            auth: auth.as_ref().map(|(p, k)| (*p, k.as_slice())),
            privacy: privacy.as_ref().map(|(p, k)| (*p, k.as_slice())),
        };
        self.seal(msg_id, &seal, &engine_id, &context, pdu)
    }

    /// The keys of an inform, localised to the receiver's engine.
    #[allow(clippy::type_complexity)]
    fn receiver_keys(
        &self,
        entry: usize,
        engine_id: &[u8],
    ) -> (
        Option<(AuthProtocol, Zeroizing<Vec<u8>>)>,
        Option<(PrivProtocol, Zeroizing<Vec<u8>>)>,
    ) {
        let Some(Some(notify)) = self.v3_notify.get(entry) else {
            return (None, None);
        };
        let Some((proto, master)) = &notify.auth else {
            return (None, None);
        };
        let auth = Zeroizing::new(usm::localize_key(*proto, master, engine_id));
        let privacy = notify.privacy.as_ref().and_then(|(private, master)| {
            let kul = Zeroizing::new(usm::localize_key(*proto, master, engine_id));
            usm::priv_key(*proto, *private, &kul, engine_id)
                .ok()
                .map(|k| (*private, Zeroizing::new(k)))
        });
        (Some((*proto, auth)), privacy)
    }

    /// The message of a v3 inform in its present state: the discovery probe while the
    /// receiver's engine is unknown (RFC 3414 §4), the InformRequest afterwards.
    fn v3_inform(
        &mut self,
        pending: &mut OutstandingV3,
        request_id: i32,
        now: Duration,
    ) -> Option<Vec<u8>> {
        let enc = self.persona.encoding;
        let msg_id = self.new_msg_id();
        pending.msg_ids.push(msg_id);
        if pending.msg_ids.len() > KEPT_MSG_IDS {
            pending.msg_ids.remove(0);
        }
        let Some(receiver) = self.receivers.get(pending.entry)?.clone() else {
            let rid = message::int_tlv(
                i64::from(request_id),
                enc.integers.request_id,
                enc.lengths.field,
            );
            let probe = message::pdu_tlv(
                PduType::Get.tag(),
                &rid,
                &self.int_field(0),
                &self.int_field(0),
                &[],
                &enc.lengths,
            );
            let seal = Seal {
                engine_id: &[],
                boots: 0,
                time: 0,
                user: &[],
                level: SecurityLevel::NoAuthNoPriv,
                reportable: true,
                stream: false,
                auth: None,
                privacy: None,
            };
            return self.seal(msg_id, &seal, &[], &[], &probe);
        };
        let notify = self.v3_notify.get(pending.entry)?.as_ref()?;
        let (user, level, context) = (notify.user.clone(), notify.level, notify.context.clone());
        let (auth, privacy) = self.receiver_keys(pending.entry, &receiver.engine_id);
        let time = if receiver.boots == 0 && receiver.time == 0 {
            0
        } else {
            let since = now.saturating_sub(receiver.learned).as_secs();
            receiver
                .time
                .saturating_add(u32::try_from(since).unwrap_or(u32::MAX))
        };
        let seal = Seal {
            engine_id: &receiver.engine_id,
            boots: receiver.boots,
            time,
            user: &user,
            level,
            reportable: true,
            stream: false,
            auth: auth.as_ref().map(|(p, k)| (*p, k.as_slice())),
            privacy: privacy.as_ref().map(|(p, k)| (*p, k.as_slice())),
        };
        // The data is this engine's: its id is the context engine id (RFC 3413 §3.3).
        let ours = self.v3.as_ref()?.engine_id.clone();
        self.seal(msg_id, &seal, &ours, &context, &pending.pdu)
    }

    /// Wraps a PDU in a v3 message: scoped PDU, encryption and authentication.
    fn seal(
        &mut self,
        msg_id: i32,
        seal: &Seal<'_>,
        context_engine_id: &[u8],
        context_name: &[u8],
        pdu: &[u8],
    ) -> Option<Vec<u8>> {
        let enc = self.persona.encoding;
        let msg_id_tlv =
            message::int_tlv(i64::from(msg_id), enc.integers.v3_header, enc.lengths.field);
        let flags = if seal.reportable {
            seal.level.flags() | flags::REPORTABLE
        } else {
            seal.level.flags()
        };
        self.v3_encode(
            &msg_id_tlv,
            flags,
            seal,
            context_engine_id,
            context_name,
            pdu,
        )
    }

    fn v3_encode(
        &mut self,
        msg_id_tlv: &[u8],
        msg_flags: u8,
        seal: &Seal<'_>,
        context_engine_id: &[u8],
        context_name: &[u8],
        pdu: &[u8],
    ) -> Option<Vec<u8>> {
        let enc = self.persona.encoding;
        let max_size = i64::from(
            self.persona
                .v3
                .as_ref()
                .map(|v| match v.stream_max_message_size {
                    Some(n) if seal.stream => n,
                    _ => v.max_message_size,
                })
                .unwrap_or(484),
        );
        let v3 = self.v3.as_mut()?;
        let scoped = message::scoped_pdu_tlv(context_engine_id, context_name, pdu, &enc.lengths);
        let private = seal.level == SecurityLevel::AuthPriv;
        let (data, priv_params): (Vec<u8>, Vec<u8>) = if private {
            let (proto, key) = seal.privacy?;
            let salt: [u8; 8] = if proto.is_cbc() {
                v3.salt_des = v3.salt_des.wrapping_add(1);
                let mut s = [0u8; 8];
                s[..4].copy_from_slice(&seal.boots.to_be_bytes());
                s[4..].copy_from_slice(&v3.salt_des.to_be_bytes());
                s
            } else {
                v3.salt_aes = v3.salt_aes.wrapping_add(1);
                v3.salt_aes.to_be_bytes()
            };
            let ct = usm::encrypt(proto, key, seal.boots, seal.time, &salt, &scoped).ok()?;
            (ct, salt.to_vec())
        } else {
            (scoped, Vec::new())
        };
        let auth = if seal.level >= SecurityLevel::AuthNoPriv {
            Some(seal.auth?)
        } else {
            None
        };
        let usm_params = UsmParams {
            engine_id: Bytes::copy_from_slice(seal.engine_id),
            boots: i32::try_from(seal.boots).unwrap_or(i32::MAX),
            time: i32::try_from(seal.time).unwrap_or(i32::MAX),
            user: Bytes::copy_from_slice(seal.user),
            auth_params: auth
                .map(|(p, _)| vec![0u8; p.mac_len()])
                .unwrap_or_default()
                .into(),
            priv_params: priv_params.into(),
            auth_params_range: 0..0,
        };
        let out = V3Out {
            msg_id_tlv,
            msg_max_size: max_size,
            flags: msg_flags,
            usm: &usm_params,
            data: if private {
                V3Data::Encrypted(&data)
            } else {
                V3Data::Plain(&data)
            },
        };
        let (mut msg, off) = message::v3_message(&out, &enc.integers, &enc.lengths);
        if let Some((proto, key)) = auth {
            let digest = usm::auth_digest(proto, key, &msg);
            let slot = msg.get_mut(off..off.checked_add(digest.len())?)?;
            slot.copy_from_slice(&digest);
        }
        Some(msg)
    }

    /// Takes a message that answers one of the agent's v3 informs: recognised by the
    /// receiver's address and a msgID the agent drew. Returns whether it was one.
    fn v3_inform_reply(&mut self, ctx: &mut Ctx, msg: &V3Message, data: &Bytes) -> bool {
        if ctx.stream {
            return false;
        }
        let Some(k) = self.outstanding.iter().position(|o| {
            o.to == ctx.peer
                && o.v3
                    .as_ref()
                    .is_some_and(|v| v.msg_ids.contains(&msg.msg_id))
        }) else {
            return false;
        };
        let Some(mut o) = self.outstanding.remove(k) else {
            return false;
        };
        let Some(mut pending) = o.v3.take() else {
            return false;
        };
        match self.read_inform_reply(&pending, o.request_id, msg, data, ctx.now) {
            InformReply::Acknowledged => {
                self.stats.inc(StatCounter::SnmpInGetResponses);
                self.notification_counters.informs_acknowledged += 1;
                return true;
            }
            InformReply::Learned if pending.follows < MAX_REPORT_FOLLOWS => {
                pending.follows += 1;
                if let Some(payload) = self.v3_inform(&mut pending, o.request_id, ctx.now)
                    && payload.len() <= self.persona.limits.max_message_size
                {
                    o.payload = payload.into();
                    o.next = ctx.now.saturating_add(o.timeout);
                    ctx.out.push(Transmit {
                        to: o.to,
                        from: ctx.local,
                        payload: o.payload.clone(),
                    });
                    self.stats.inc(StatCounter::SnmpOutPkts);
                }
            }
            _ => {
                self.drops.inc(DropReason::UnexpectedPdu);
            }
        }
        o.v3 = Some(pending);
        self.outstanding.push_back(o);
        true
    }

    /// Checks a reply (RFC 3414 §3.2, the agent being the non-authoritative engine).
    fn read_inform_reply(
        &mut self,
        pending: &OutstandingV3,
        request_id: i32,
        msg: &V3Message,
        data: &Bytes,
        now: Duration,
    ) -> InformReply {
        let Some(usm) = msg.usm.as_ref().filter(|_| msg.security_model == 3) else {
            return InformReply::Ignored;
        };
        let level = SecurityLevel::from_flags(msg.flags);
        let entry = pending.entry;
        let Some(Some(notify)) = self.v3_notify.get(entry) else {
            return InformReply::Ignored;
        };
        let (sent_level, configured) = (notify.level, notify.configured);
        let user_matches = usm.user.as_ref() == notify.user.as_slice();
        let receiver = self.receivers.get(entry).and_then(Clone::clone);
        let same_engine = receiver
            .as_ref()
            .is_some_and(|r| r.engine_id == usm.engine_id);
        // The digest, with the key localised to the engine the agent knows.
        let (auth, privacy) = if same_engine {
            self.receiver_keys(entry, &usm.engine_id)
        } else {
            (None, None)
        };
        let authenticated = msg.flags & flags::AUTH != 0
            && user_matches
            && auth.as_ref().is_some_and(|(proto, key)| {
                let mut zeroed = data.to_vec();
                if let Some(slot) = zeroed.get_mut(usm.auth_params_range.clone()) {
                    slot.fill(0);
                }
                usm::verify_digest(*proto, key, &zeroed, &usm.auth_params)
            });
        let scoped = match &msg.data {
            ScopedData::Unreadable => return InformReply::Ignored,
            ScopedData::Plain(s) => s.clone(),
            ScopedData::Encrypted(ct) => {
                let Some((proto, key)) = privacy.filter(|_| authenticated) else {
                    return InformReply::Ignored;
                };
                let Ok(plain) = usm::decrypt(
                    proto,
                    &key,
                    usm.boots as u32,
                    usm.time as u32,
                    &usm.priv_params,
                    ct,
                ) else {
                    return InformReply::Ignored;
                };
                let (r, _, _) = message::decode_scoped_pdu(
                    &plain.into(),
                    &self.persona.decoding,
                    self.persona.limits.max_varbinds,
                );
                match r {
                    Ok(s) => s,
                    Err(_) => return InformReply::Ignored,
                }
            }
        };
        let AnyPdu::Standard(pdu) = &scoped.pdu else {
            return InformReply::Ignored;
        };
        let synchronised = Receiver {
            engine_id: usm.engine_id.to_vec(),
            boots: u32::try_from(usm.boots).unwrap_or(0),
            time: u32::try_from(usm.time).unwrap_or(0),
            learned: now,
        };
        match pdu.pdu_type {
            PduType::Report => {
                let Some(name) = pdu.varbinds.first().map(|v| v.name.arcs()) else {
                    return InformReply::Ignored;
                };
                if name == StatCounter::UsmStatsUnknownEngineIds.oid().arcs()
                    && !configured
                    && !same_engine
                    && (5..=32).contains(&usm.engine_id.len())
                {
                    // Not authenticated: the clock is not taken from it.
                    if let Some(slot) = self.receivers.get_mut(entry) {
                        *slot = Some(Receiver {
                            boots: 0,
                            time: 0,
                            ..synchronised
                        });
                        return InformReply::Learned;
                    }
                } else if name == StatCounter::UsmStatsNotInTimeWindows.oid().arcs()
                    && authenticated
                    && let Some(slot) = self.receivers.get_mut(entry)
                {
                    *slot = Some(synchronised);
                    return InformReply::Learned;
                }
                InformReply::Ignored
            }
            PduType::Response => {
                let protected = level == sent_level
                    && (level == SecurityLevel::NoAuthNoPriv || authenticated)
                    && (level != SecurityLevel::AuthPriv
                        || matches!(msg.data, ScopedData::Encrypted(_)));
                if !(protected && same_engine && user_matches && pdu.request_id == request_id) {
                    return InformReply::Ignored;
                }
                if authenticated && let Some(slot) = self.receivers.get_mut(entry) {
                    *slot = Some(synchronised);
                }
                InformReply::Acknowledged
            }
            _ => InformReply::Ignored,
        }
    }

    /// Sends the scheduled notifications that are due and resends unacknowledged informs.
    fn notifications_due(&mut self, now: Duration, out: &mut Vec<Transmit>) {
        let p = Arc::clone(&self.persona);
        for i in 0..self.scheduled.len() {
            let Some(Some((due, sent))) = self.scheduled.get(i).copied() else {
                continue;
            };
            if due > now {
                continue;
            }
            let Some(n) = p.notifications.send.get(i) else {
                continue;
            };
            let sent = sent.saturating_add(1);
            let next = match (n.every_secs, n.count) {
                (Some(_), Some(c)) if sent >= c => None,
                (Some(e), _) => Some((now.saturating_add(Duration::from_secs(e)), sent)),
                (None, _) => None,
            };
            if let Some(slot) = self.scheduled.get_mut(i) {
                *slot = next;
            }
            let (Some(from), Some(built)) =
                (self.notification_source, self.build_notification(i, now))
            else {
                self.notification_counters.not_sent += 1;
                continue;
            };
            let Built {
                to,
                request_id: rid,
                message,
                v3,
            } = built;
            let payload = Bytes::from(message);
            out.push(Transmit {
                to,
                from,
                payload: payload.clone(),
            });
            self.stats.inc(StatCounter::SnmpOutPkts);
            match n.kind {
                SendKind::Trap => {
                    self.stats.inc(StatCounter::SnmpOutTraps);
                    self.notification_counters.traps_sent += 1;
                }
                SendKind::Inform {
                    timeout_ms,
                    retries,
                } => {
                    self.notification_counters.informs_sent += 1;
                    if self.outstanding.len() >= p.notifications.max_outstanding_informs {
                        self.outstanding.pop_front();
                        self.notification_counters.informs_given_up += 1;
                    }
                    let timeout = Duration::from_millis(timeout_ms);
                    self.outstanding.push_back(OutstandingInform {
                        to,
                        request_id: rid,
                        payload,
                        next: now.saturating_add(timeout),
                        timeout,
                        retries_left: retries,
                        v3,
                    });
                }
            }
        }
        let mut keep = std::collections::VecDeque::with_capacity(self.outstanding.len());
        while let Some(mut o) = self.outstanding.pop_front() {
            if o.next > now {
                keep.push_back(o);
                continue;
            }
            if o.retries_left == 0 {
                self.notification_counters.informs_given_up += 1;
                continue;
            }
            o.retries_left -= 1;
            o.next = now.saturating_add(o.timeout);
            // A v3 message is built again: new msgID, present time (RFC 3412 §6.2).
            if let Some(mut pending) = o.v3.take() {
                if let Some(payload) = self.v3_inform(&mut pending, o.request_id, now) {
                    o.payload = payload.into();
                }
                o.v3 = Some(pending);
            }
            if let Some(from) = self.notification_source {
                out.push(Transmit {
                    to: o.to,
                    from,
                    payload: o.payload.clone(),
                });
                self.stats.inc(StatCounter::SnmpOutPkts);
                self.notification_counters.informs_resent += 1;
            }
            keep.push_back(o);
        }
        self.outstanding = keep;
    }

    /// Whether a Response from `peer` acknowledges one of the agent's informs (and settles
    /// it).
    fn acknowledges_inform(&mut self, peer: SocketAddr, request_id: i32) -> bool {
        let Some(k) = self
            .outstanding
            .iter()
            .position(|o| o.to == peer && o.request_id == request_id)
        else {
            return false;
        };
        self.outstanding.remove(k);
        self.notification_counters.informs_acknowledged += 1;
        true
    }

    /// The persona the agent serves.
    pub fn persona(&self) -> &SnmpPersona {
        &self.persona
    }

    /// The agent's statistics counters.
    pub fn stats(&self) -> &Stats {
        &self.stats
    }

    /// Drops by reason.
    pub fn drops(&self) -> &DropCounters {
        &self.drops
    }

    /// snmpEngineID, when v3 is served.
    pub fn engine_id(&self) -> Option<&[u8]> {
        self.v3.as_ref().map(|v| v.engine_id.as_slice())
    }

    /// Number of sources currently tracked.
    pub fn tracked_sources(&self) -> usize {
        self.sources.len()
    }

    /// Number of sources with a write overlay.
    pub fn overlay_sources(&self) -> usize {
        self.overlays.len()
    }

    /// Number of delayed responses waiting.
    pub fn pending_responses(&self) -> usize {
        self.pending.len()
    }

    fn rand_u64(&self) -> u64 {
        u64::from_le_bytes(random_array::<8>(&*self.env))
    }

    fn rand_unit(&self) -> f64 {
        (self.rand_u64() >> 11) as f64 / (1u64 << 53) as f64
    }

    fn emit(&self, e: SnmpEvent) {
        self.observer.on_event(e);
    }

    fn session_id(&self, src: IpAddr) -> String {
        self.sources
            .get(&src)
            .map(|s| s.session_id.clone())
            .unwrap_or_default()
    }

    fn conn(&self, ctx: &Ctx) -> ConnInfo {
        ConnInfo {
            peer: ctx.peer,
            local: ctx.local,
            transport: Transport::Udp,
            decoy_id: self.decoy_id.clone(),
            session_id: self.session_id(ctx.peer.ip()),
            tls: None,
        }
    }

    // -----------------------------------------------------------------------------------------
    // Entry points
    // -----------------------------------------------------------------------------------------

    /// Processes one datagram received from `peer` on decoy address `local` at monotonic
    /// time `now` (from the agent's `Env`). Returns the datagrams to send immediately;
    /// delayed responses come out of [`SnmpAgent::handle_timeout`].
    pub fn handle_datagram(
        &mut self,
        now: Duration,
        peer: SocketAddr,
        local: SocketAddr,
        bytes: &[u8],
    ) -> Vec<Transmit> {
        self.handle_message(now, peer, local, bytes, false).out
    }

    /// Handles one message read from a stream (SNMP over TCP, RFC 3430): the answers are
    /// returned at once with the delay the persona gives them, for the caller to wait before
    /// writing them. Rate budgets apply as for datagrams; the reflection cap does not.
    pub fn handle_stream_message(
        &mut self,
        now: Duration,
        peer: SocketAddr,
        local: SocketAddr,
        bytes: &[u8],
    ) -> (Vec<Transmit>, Duration) {
        let ctx = self.handle_message(now, peer, local, bytes, true);
        (ctx.out, ctx.stream_delay)
    }

    fn handle_message(
        &mut self,
        now: Duration,
        peer: SocketAddr,
        local: SocketAddr,
        bytes: &[u8],
        stream: bool,
    ) -> Ctx {
        if self.notification_source.is_none() && !stream {
            self.notification_source = Some(local);
        }
        let mut ctx = Ctx {
            now,
            peer,
            local,
            req_len: bytes.len(),
            delay_floor: Duration::ZERO,
            out: Vec::new(),
            stream,
            stream_delay: Duration::ZERO,
        };
        let max_request = match self.persona.safety.stream.max_request_size {
            Some(n) if stream => n,
            _ => self.persona.limits.max_request_size,
        };
        if bytes.len() > max_request {
            self.drops.inc(DropReason::OversizeRequest);
            return ctx;
        }
        let src = peer.ip();
        let over = self.persona.safety.rate.over_budget.clone();
        // Global budget first: a spoofed flood must not even create per-source state.
        if let Err(wait) = self.global.take(now) {
            match over {
                OverBudget::Delay { max_delay_ms }
                    if wait <= Duration::from_millis(u64::from(max_delay_ms)) =>
                {
                    self.global.borrow();
                    ctx.delay_floor = wait;
                }
                OverBudget::Delay { .. } => {
                    self.drops.inc(DropReason::DelayTooLong);
                    if let Some(s) = self.sources.get_mut(&src) {
                        s.rate_dropped += 1;
                    }
                    return ctx;
                }
                OverBudget::Silence => {
                    self.drops.inc(DropReason::RateGlobal);
                    if let Some(s) = self.sources.get_mut(&src) {
                        s.rate_dropped += 1;
                    }
                    return ctx;
                }
            }
        }
        if self.sources.get_mut(&src).is_none() {
            let per = &self.persona.safety.rate.per_source;
            let state = SourceState {
                session_id: format!("snmp-{}", hex::encode(random_array::<8>(&*self.env))),
                first_seen: now,
                last_seen: now,
                bucket: TokenBucket::new(per.burst, per.per_sec, now),
                requests: 0,
                rate_dropped: 0,
                pdu_counts: BTreeMap::new(),
                request_ids: Vec::new(),
                msg_ids: Vec::new(),
                starts: Vec::new(),
                bulk_params: Vec::new(),
                last_names: Vec::new(),
                furthest: None,
                reached_end: false,
                varbinds_returned: 0,
                communities: Vec::new(),
                users: Vec::new(),
                ports: Vec::new(),
                ports_overflow: 0,
            };
            if let Some((ip, old)) = self.sources.insert(src, state) {
                self.emit_walk(ip, old);
            }
        }
        let per_source = match self.sources.get_mut(&src) {
            Some(s) => {
                s.last_seen = now;
                if s.ports.len() < 64 {
                    push_bounded(&mut s.ports, peer.port(), 64, true);
                } else if !s.ports.contains(&peer.port()) {
                    s.ports_overflow += 1;
                }
                s.bucket.take(now)
            }
            None => Ok(()),
        };
        if let Err(wait) = per_source {
            match over {
                OverBudget::Delay { max_delay_ms }
                    if wait <= Duration::from_millis(u64::from(max_delay_ms)) =>
                {
                    if let Some(s) = self.sources.get_mut(&src) {
                        s.bucket.borrow();
                    }
                    ctx.delay_floor = ctx.delay_floor.max(wait);
                }
                _ => {
                    self.drops.inc(if matches!(over, OverBudget::Silence) {
                        DropReason::RateSource
                    } else {
                        DropReason::DelayTooLong
                    });
                    if let Some(s) = self.sources.get_mut(&src) {
                        s.rate_dropped += 1;
                    }
                    return ctx;
                }
            }
        }
        if let Some(s) = self.sources.get_mut(&src) {
            s.requests += 1;
        }
        self.stats.inc(StatCounter::SnmpInPkts);
        let data = Bytes::copy_from_slice(bytes);
        let decoded = message::decode_message(
            &data,
            &self.persona.decoding,
            self.persona.limits.max_varbinds,
        );
        let error_text = match &decoded.result {
            Err(DecodeError::Malformed { error, .. }) => Some(error.to_string()),
            Err(DecodeError::UnsupportedVersion(v)) => Some(format!("unsupported version {v}")),
            Ok(_) => None,
        };
        if !decoded.anomalies.is_empty()
            || matches!(decoded.result, Err(DecodeError::Malformed { .. }))
        {
            self.emit(SnmpEvent::Anomaly(Box::new(AnomalyEvent {
                peer,
                session_id: self.session_id(src),
                anomalies: decoded.anomalies.clone(),
                error: error_text,
            })));
        }
        match decoded.result {
            Err(DecodeError::UnsupportedVersion(_)) => {
                self.stats.inc(StatCounter::SnmpInBadVersions);
                self.drops.inc(DropReason::UnsupportedVersion);
            }
            Err(DecodeError::Malformed { partial, .. }) => {
                let unknown_pdu = partial
                    .pdu_tag
                    .is_some_and(|t| PduType::from_tag(t).is_none());
                let errors = match self.persona.counting.unknown_pdu_parse_errors {
                    Some(n) if unknown_pdu => n,
                    _ => 1,
                };
                self.stats.add(StatCounter::SnmpInAsnParseErrs, errors);
                self.handle_malformed(&mut ctx, partial);
            }
            Ok(Message::Community(m)) => self.handle_community(&mut ctx, m),
            Ok(Message::V3(m)) => self.handle_v3(&mut ctx, *m, &data),
        }
        ctx
    }

    /// The next monotonic time at which [`SnmpAgent::handle_timeout`] has work.
    pub fn poll_timeout(&mut self) -> Option<Duration> {
        let mut t: Option<Duration> = self.pending.peek().map(|p| p.0.due);
        let idle = Duration::from_secs(self.persona.safety.source_idle_secs);
        if let Some((_, s)) = self.sources.peek_lru() {
            let d = s.last_seen.saturating_add(idle);
            t = Some(t.map_or(d, |x| x.min(d)));
        }
        let ttl = Duration::from_secs(self.persona.safety.overlay.ttl_secs);
        if let Some((_, o)) = self.overlays.peek_lru() {
            let d = o.last.saturating_add(ttl);
            t = Some(t.map_or(d, |x| x.min(d)));
        }
        for d in self
            .scheduled
            .iter()
            .flatten()
            .map(|(d, _)| *d)
            .chain(self.outstanding.iter().map(|o| o.next))
        {
            t = Some(t.map_or(d, |x| x.min(d)));
        }
        t
    }

    /// Releases due responses, sends due notifications, emits summaries of idle sources and
    /// expires overlays.
    pub fn handle_timeout(&mut self, now: Duration) -> Vec<Transmit> {
        let mut out = Vec::new();
        self.notifications_due(now, &mut out);
        while let Some(Reverse(p)) = self.pending.peek() {
            if p.due > now {
                break;
            }
            if let Some(Reverse(p)) = self.pending.pop() {
                out.push(p.tx);
            }
        }
        let idle = Duration::from_secs(self.persona.safety.source_idle_secs);
        loop {
            let expired = match self.sources.peek_lru() {
                Some((_, s)) => s.last_seen.saturating_add(idle) <= now,
                None => false,
            };
            if !expired {
                break;
            }
            if let Some((ip, s)) = self.sources.pop_lru() {
                self.emit_walk(ip, s);
            }
        }
        let ttl = Duration::from_secs(self.persona.safety.overlay.ttl_secs);
        loop {
            let expired = match self.overlays.peek_lru() {
                Some((_, o)) => o.last.saturating_add(ttl) <= now,
                None => false,
            };
            if !expired {
                break;
            }
            self.overlays.pop_lru();
        }
        out
    }

    /// Emits the walk summary of every tracked source and forgets them (shutdown).
    pub fn flush_summaries(&mut self) {
        while let Some((ip, s)) = self.sources.pop_lru() {
            self.emit_walk(ip, s);
        }
    }

    fn emit_walk(&self, ip: IpAddr, s: SourceState) {
        let lossless = |v: &[Vec<u8>]| v.iter().map(|b| Lossless::new(b)).collect::<Vec<_>>();
        self.emit(SnmpEvent::Walk(Box::new(WalkSummary {
            peer: ip,
            session_id: s.session_id,
            decoy_id: self.decoy_id.clone(),
            first_seen_ms: u64::try_from(s.first_seen.as_millis()).unwrap_or(u64::MAX),
            last_seen_ms: u64::try_from(s.last_seen.as_millis()).unwrap_or(u64::MAX),
            requests: s.requests,
            rate_dropped: s.rate_dropped,
            pdu_counts: s.pdu_counts,
            request_ids: s.request_ids,
            msg_ids: s.msg_ids,
            starts: s.starts,
            bulk_params: s.bulk_params,
            furthest: s.furthest,
            reached_end: s.reached_end,
            varbinds_returned: s.varbinds_returned,
            communities: lossless(&s.communities),
            users: lossless(&s.users),
            source_ports: (s.ports.len() as u64).saturating_add(s.ports_overflow),
        })));
    }

    // -----------------------------------------------------------------------------------------
    // Telemetry helpers
    // -----------------------------------------------------------------------------------------

    fn track_request(
        &mut self,
        src: IpAddr,
        pdu: Option<&AnyPdu>,
        msg_id: Option<i32>,
        community: Option<&[u8]>,
        user: Option<&[u8]>,
    ) {
        let cap = self.persona.safety.max_walk_samples;
        let Some(s) = self.sources.get_mut(&src) else {
            return;
        };
        if let Some(m) = msg_id {
            push_bounded(&mut s.msg_ids, m, cap, false);
        }
        if let Some(c) = community {
            push_bounded(&mut s.communities, c.to_vec(), cap, true);
        }
        if let Some(u) = user
            && !u.is_empty()
        {
            push_bounded(&mut s.users, u.to_vec(), cap, true);
        }
        let Some(pdu) = pdu else { return };
        let ty = pdu.pdu_type();
        let c = s.pdu_counts.entry(ty).or_insert(0);
        *c = c.saturating_add(1);
        if let AnyPdu::Standard(p) = pdu {
            push_bounded(&mut s.request_ids, p.request_id, cap, false);
            if ty == PduType::GetBulk {
                push_bounded(
                    &mut s.bulk_params,
                    (p.non_repeaters(), p.max_repetitions()),
                    cap,
                    true,
                );
            }
            if matches!(ty, PduType::GetNext | PduType::GetBulk) {
                let continuation = p
                    .varbinds
                    .first()
                    .is_some_and(|v| s.last_names.contains(&v.name));
                if !continuation {
                    for v in &p.varbinds {
                        push_bounded(&mut s.starts, v.name.clone(), cap, false);
                    }
                }
            }
        }
    }

    fn track_response(&mut self, src: IpAddr, names: &[Oid], reached_end: bool) {
        let Some(s) = self.sources.get_mut(&src) else {
            return;
        };
        s.varbinds_returned = s.varbinds_returned.saturating_add(names.len() as u64);
        s.reached_end |= reached_end;
        s.last_names.clear();
        for n in names.iter().rev().take(32) {
            s.last_names.push(n.clone());
        }
        if let Some(m) = names.iter().max()
            && s.furthest.as_ref().is_none_or(|f| m > f)
        {
            s.furthest = Some(m.clone());
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn request_event(
        &self,
        ctx: &Ctx,
        version: Version,
        community: Option<&[u8]>,
        user: Option<&[u8]>,
        level: Option<SecurityLevel>,
        context_name: Option<&[u8]>,
        msg_id: Option<i32>,
        pdu: Option<&AnyPdu>,
        features: &message::WireFeatures,
        outcome: Outcome,
    ) {
        let max = self.persona.safety.max_event_oids;
        let (pdu_type, request_id, nr, mr, oids, omitted) = match pdu {
            Some(p) => {
                let vbs = p.varbinds();
                let oids: Vec<Oid> = vbs.iter().take(max).map(|v| v.name.clone()).collect();
                let omitted = vbs.len().saturating_sub(oids.len());
                match p {
                    AnyPdu::Standard(s) => {
                        let bulk = s.pdu_type == PduType::GetBulk;
                        (
                            Some(s.pdu_type),
                            Some(s.request_id),
                            bulk.then_some(s.non_repeaters()),
                            bulk.then_some(s.max_repetitions()),
                            oids,
                            omitted,
                        )
                    }
                    AnyPdu::TrapV1(_) => (Some(PduType::TrapV1), None, None, None, oids, omitted),
                }
            }
            None => (None, None, None, None, Vec::new(), 0),
        };
        self.emit(SnmpEvent::Request(Box::new(RequestEvent {
            peer: ctx.peer,
            local: ctx.local,
            decoy_id: self.decoy_id.clone(),
            session_id: self.session_id(ctx.peer.ip()),
            version,
            community: community.map(Lossless::new),
            user: user.map(Lossless::new),
            security_level: level,
            context_name: context_name.map(Lossless::new),
            msg_id,
            pdu_type,
            request_id,
            non_repeaters: nr,
            max_repetitions: mr,
            oids,
            oids_omitted: omitted,
            features: features.clone(),
            request_bytes: ctx.req_len,
            outcome,
        })));
    }

    fn drop_with(&mut self, r: DropReason) -> Outcome {
        self.drops.inc(r);
        Outcome::Dropped { reason: r }
    }

    // -----------------------------------------------------------------------------------------
    // Encoding helpers
    // -----------------------------------------------------------------------------------------

    fn name_tlv(&self, arcs: &[u32]) -> Vec<u8> {
        let enc = &self.persona.encoding;
        ber::tlv(
            tag::OID,
            &ber::encode_oid_content(arcs, enc.values.oid),
            enc.lengths.field,
        )
    }

    fn echo_name(&self, vb: &VarBind) -> Vec<u8> {
        match self.persona.encoding.echo.names {
            Echo::Raw => vb.name_raw.to_vec(),
            Echo::Reencode => self.name_tlv(vb.name.arcs()),
        }
    }

    fn echo_value(&self, vb: &VarBind) -> Vec<u8> {
        match self.persona.encoding.echo.values {
            Echo::Raw => vb.value_raw.to_vec(),
            Echo::Reencode => vb.value.encode(&self.persona.encoding.values),
        }
    }

    fn echo_varbinds(&self, vbs: &[VarBind]) -> Vec<Vec<u8>> {
        let form = self.persona.encoding.lengths.varbind;
        vbs.iter()
            .map(|vb| message::varbind_tlv(&self.echo_name(vb), &self.echo_value(vb), form))
            .collect()
    }

    fn vb(&self, name: &[u8], value: &[u8]) -> Vec<u8> {
        message::varbind_tlv(name, value, self.persona.encoding.lengths.varbind)
    }

    fn exception(&self, v: Value) -> Vec<u8> {
        v.encode(&self.persona.encoding.values)
    }

    fn rid_tlv(&self, p: &Pdu) -> Vec<u8> {
        match self.persona.encoding.echo.request_id {
            Echo::Raw => p.request_id_raw.to_vec(),
            Echo::Reencode => message::int_tlv(
                i64::from(p.request_id),
                self.persona.encoding.integers.request_id,
                self.persona.encoding.lengths.field,
            ),
        }
    }

    fn int_field(&self, v: i32) -> Vec<u8> {
        message::int_tlv(
            i64::from(v),
            self.persona.encoding.integers.error_fields,
            self.persona.encoding.lengths.field,
        )
    }

    /// The encoded value of store entry `i` for `src` (overlay, dynamic rule or stored).
    fn value_tlv(&mut self, i: usize, src: IpAddr, now: Duration) -> Option<(Vec<u8>, u8)> {
        let store = self.store.clone();
        let r = store.at(i)?;
        if let Some(ov) = self.overlays.get(&src)
            && let Some(v) = ov.values.get(&Oid::from(r.oid))
        {
            return Some((v.clone(), v.first().copied().unwrap_or(r.tag)));
        }
        match r.rule {
            None => Some((r.encoded.to_vec(), r.tag)),
            Some(ri) => {
                let v = self.eval_rule(ri, r.tag, now)?;
                Some((v.encode(&self.persona.encoding.values), r.tag))
            }
        }
    }

    fn eval_rule(&mut self, ri: usize, tag: u8, now: Duration) -> Option<Value> {
        let rule = self.rules.get(ri)?.clone();
        let ty = ValueType::from_tag(tag)?;
        let num = |v: u64| -> Value {
            match ty {
                ValueType::Counter64 => Value::Counter64(v),
                ValueType::Counter32 => Value::Counter32(v as u32),
                ValueType::Gauge32 => Value::Gauge32(v as u32),
                ValueType::Timeticks => Value::TimeTicks(v as u32),
                _ => Value::Integer(i64::from(v as u32 as i32)),
            }
        };
        Some(match rule {
            CompiledRule::Uptime(c) => num(self.dynamic.clock_centis(c, now) & 0xFFFF_FFFF),
            CompiledRule::Series { series, divisor } => {
                let u = self.rand_unit();
                num(self.dynamic.series_value(series, now, u) / divisor)
            }
            CompiledRule::Template(pieces) => {
                let s = dynamic::render(&pieces, &self.persona.facts);
                match ty {
                    ValueType::IpAddress => {
                        let a: std::net::Ipv4Addr = s.trim().parse().ok()?;
                        Value::IpAddress(a.octets().to_vec().into())
                    }
                    ValueType::Oid => Value::ObjectId(s.parse().ok()?),
                    _ => Value::OctetString(s.into_bytes().into()),
                }
            }
            CompiledRule::DateAndTime {
                offset_minutes,
                with_zone,
            } => Value::OctetString(
                dynamic::date_and_time(self.dynamic.wall_ms(now), offset_minutes, with_zone).into(),
            ),
            CompiledRule::Ctime { offset_minutes } => Value::OctetString(
                dynamic::ctime(self.dynamic.wall_ms(now), offset_minutes)
                    .into_bytes()
                    .into(),
            ),
            CompiledRule::Jitter { base, spread } => {
                let span = u64::from(spread) * 2 + 1;
                let off = (self.rand_u64() % span) as i64 - i64::from(spread);
                let v = base.saturating_add(off);
                match ty {
                    ValueType::Integer => Value::Integer(v),
                    _ => num(u64::try_from(v.max(0)).unwrap_or(0)),
                }
            }
            CompiledRule::EngineId => Value::OctetString(
                self.v3
                    .as_ref()
                    .map(|v| v.engine_id.clone())
                    .unwrap_or_default()
                    .into(),
            ),
            CompiledRule::EngineBoots => {
                num(u64::from(self.v3.as_ref().map(|v| v.boots).unwrap_or(0)))
            }
            CompiledRule::EngineTime => num(u64::from(self.engine_time(now))),
            CompiledRule::Stat(c) => num(u64::from(self.stats.get(c))),
        })
    }

    fn engine_time(&self, now: Duration) -> u32 {
        match &self.v3 {
            Some(v) => {
                let secs = self.dynamic.clock_centis(v.time_clock, now) / 100;
                u32::try_from(secs.min(0x7FFF_FFFF)).unwrap_or(0x7FFF_FFFF)
            }
            None => 0,
        }
    }

    // -----------------------------------------------------------------------------------------
    // Get, get-next, get-bulk, set
    // -----------------------------------------------------------------------------------------

    fn op_get(&mut self, p: &Pdu, version: Version, view: usize, ctx: &Ctx) -> OpResult {
        let src = ctx.peer.ip();
        let mut out = OpResult {
            error_status: 0,
            error_index: 0,
            varbinds: Vec::with_capacity(p.varbinds.len()),
            names: Vec::new(),
            reached_end: false,
            bulk: None,
        };
        let infer = self.persona.errors.missing.infer_from_instances;
        for (k, vb) in p.varbinds.iter().enumerate() {
            let arcs = vb.name.arcs();
            let visible = self.views.get(view).is_some_and(|v| v.contains(arcs));
            let found = if visible { self.store.find(arcs) } else { None };
            let value = match found {
                Some(i) => self.value_tlv(i, src, ctx.now),
                None if visible => self.overlays.get(&src).and_then(|o| {
                    let v = o.created.get(&Oid::from(arcs.to_vec()))?;
                    Some((v.clone(), v.first().copied().unwrap_or(0)))
                }),
                None => None,
            };
            let skip64 = version == Version::V1
                && self.persona.errors.v1_counter64 == V1Counter64::Skip
                && value.as_ref().is_some_and(|(_, t)| *t == tag::COUNTER64);
            match value {
                Some((v, _)) if !skip64 => {
                    let n = self.echo_name(vb);
                    out.varbinds.push(self.vb(&n, &v));
                }
                _ if version == Version::V1 => {
                    out.error_status = es::NO_SUCH_NAME;
                    out.error_index = i32::try_from(k + 1).unwrap_or(i32::MAX);
                    if self.persona.errors.v1_error_index == V1ErrorIndex::First {
                        break;
                    }
                }
                _ => {
                    let exc = if visible && self.store.is_known_object(arcs, infer) {
                        Value::NoSuchInstance
                    } else {
                        Value::NoSuchObject
                    };
                    let n = self.echo_name(vb);
                    let e = self.exception(exc);
                    out.varbinds.push(self.vb(&n, &e));
                }
            }
        }
        if version == Version::V1 && out.error_status != 0 {
            self.count_v1_no_such_name();
            out.varbinds = self.echo_varbinds(&p.varbinds);
        }
        out
    }

    /// Next visible instance after `arcs`, honouring the v1 Counter64 rule.
    fn next_instance(&self, arcs: &[u32], view: usize, version: Version) -> Option<usize> {
        let v = self.views.get(view)?;
        let budget = self.persona.safety.max_scan_per_request;
        let mut start = self.store.next_after(arcs);
        loop {
            match v.next_visible(&self.store, start, budget) {
                Next::Found(i) => {
                    let skip = version == Version::V1
                        && self.persona.errors.v1_counter64 == V1Counter64::Skip
                        && self.store.at(i).is_some_and(|r| r.tag == tag::COUNTER64);
                    if skip {
                        start = i + 1;
                        continue;
                    }
                    return Some(i);
                }
                Next::End => return None,
            }
        }
    }

    fn op_next(&mut self, p: &Pdu, version: Version, view: usize, ctx: &Ctx) -> OpResult {
        let src = ctx.peer.ip();
        let mut out = OpResult {
            error_status: 0,
            error_index: 0,
            varbinds: Vec::with_capacity(p.varbinds.len()),
            names: Vec::new(),
            reached_end: false,
            bulk: None,
        };
        for (k, vb) in p.varbinds.iter().enumerate() {
            let item = self.next_item(vb.name.arcs(), view, version, src, ctx.now);
            match item {
                Some((oid, v)) => {
                    let n = self.name_tlv(&oid);
                    out.varbinds.push(self.vb(&n, &v));
                    out.names.push(Oid::from(oid));
                }
                None if version == Version::V1 => {
                    out.error_status = es::NO_SUCH_NAME;
                    out.error_index = i32::try_from(k + 1).unwrap_or(i32::MAX);
                    out.reached_end = true;
                    if self.persona.errors.v1_error_index == V1ErrorIndex::First {
                        break;
                    }
                }
                None => {
                    let n = self.echo_name(vb);
                    let e = self.exception(Value::EndOfMibView);
                    out.varbinds.push(self.vb(&n, &e));
                    out.reached_end = true;
                }
            }
        }
        if version == Version::V1 && out.error_status != 0 {
            self.count_v1_no_such_name();
            out.varbinds = self.echo_varbinds(&p.varbinds);
            out.names.clear();
        }
        out
    }

    /// get-bulk (RFC 3416 §4.2.3). `size_hint` stops generation once the varbinds alone
    /// exceed the size limit.
    fn op_bulk(
        &mut self,
        p: &Pdu,
        version: Version,
        view: usize,
        ctx: &Ctx,
        size_hint: usize,
    ) -> OpResult {
        let src = ctx.peer.ip();
        let b = self.persona.errors.bulk.clone();
        let total = p.varbinds.len();
        let n = usize::try_from(p.non_repeaters().max(0))
            .unwrap_or(0)
            .min(total);
        let r = total - n;
        let m = usize::try_from(p.max_repetitions().max(0))
            .unwrap_or(0)
            .min(b.max_repetitions_cap as usize);
        let m = match b.max_repeater_varbinds {
            Some(budget) if r > 0 => m.min(budget as usize / r),
            _ => m,
        };
        let max_vb = b.max_varbinds as usize;
        let mut out = OpResult {
            error_status: 0,
            error_index: 0,
            varbinds: Vec::new(),
            names: Vec::new(),
            reached_end: false,
            bulk: Some((n, r)),
        };
        let mut bytes = 0usize;
        // Position of the last endOfMibView (an SNMPv1 answer cannot carry one).
        let mut ended_at: Option<(usize, usize)> = None;
        for vb in p.varbinds.iter().take(n) {
            if out.varbinds.len() >= max_vb {
                break;
            }
            let item = self.next_item(vb.name.arcs(), view, version, src, ctx.now);
            let enc = match item {
                Some((oid, v)) => {
                    out.names.push(Oid::from(oid.clone()));
                    let nm = self.name_tlv(&oid);
                    self.vb(&nm, &v)
                }
                None => {
                    out.reached_end = true;
                    note_end(&mut ended_at, out.varbinds.len());
                    let nm = self.echo_name(vb);
                    let e = self.exception(Value::EndOfMibView);
                    self.vb(&nm, &e)
                }
            };
            bytes += enc.len();
            out.varbinds.push(enc);
        }
        // Repeaters: (last name, ended).
        let mut cursors: Vec<(Vec<u32>, Option<Vec<u8>>, bool)> = p
            .varbinds
            .iter()
            .skip(n)
            .map(|vb| (vb.name.arcs().to_vec(), Some(vb.name_raw.to_vec()), false))
            .collect();
        'rows: for _ in 0..m {
            if r == 0 {
                break;
            }
            let mut all_end = true;
            // The repeaters the end test looks at.
            let tested = if b.stop_ignores_last_repeater {
                r.saturating_sub(1).max(1)
            } else {
                r
            };
            for (k, c) in cursors.iter_mut().enumerate() {
                if out.varbinds.len() >= max_vb || bytes > size_hint {
                    break 'rows;
                }
                let enc = if c.2 {
                    note_end(&mut ended_at, out.varbinds.len());
                    let nm = match (&c.1, self.persona.encoding.echo.names) {
                        (Some(raw), Echo::Raw) => raw.clone(),
                        _ => self.name_tlv(&c.0),
                    };
                    let e = self.exception(Value::EndOfMibView);
                    self.vb(&nm, &e)
                } else {
                    let item = self.next_item(&c.0, view, version, src, ctx.now);
                    match item {
                        Some((oid, v)) => {
                            all_end &= k >= tested;
                            let nm = self.name_tlv(&oid);
                            out.names.push(Oid::from(oid.clone()));
                            c.0 = oid;
                            c.1 = None;
                            self.vb(&nm, &v)
                        }
                        None => {
                            c.2 = true;
                            out.reached_end = true;
                            note_end(&mut ended_at, out.varbinds.len());
                            let nm = match (&c.1, self.persona.encoding.echo.names) {
                                (Some(raw), Echo::Raw) => raw.clone(),
                                _ => self.name_tlv(&c.0),
                            };
                            let e = self.exception(Value::EndOfMibView);
                            self.vb(&nm, &e)
                        }
                    }
                };
                bytes += enc.len();
                out.varbinds.push(enc);
            }
            if b.stop_when_all_end && all_end {
                break;
            }
        }
        if version == Version::V1
            && let Some((first, last)) = ended_at
        {
            let at = match self.persona.errors.v1_error_index {
                V1ErrorIndex::First => first,
                V1ErrorIndex::Last => last,
            };
            self.count_v1_no_such_name();
            out.error_status = es::NO_SUCH_NAME;
            out.error_index = i32::try_from(at + 1).unwrap_or(i32::MAX);
            out.varbinds = self.echo_varbinds(&p.varbinds);
            out.names.clear();
            out.bulk = None;
        }
        out
    }

    /// The creatable table, column and index of `arcs`, if it names a cell of one.
    fn row_of<'a>(&self, arcs: &'a [u32]) -> Option<(usize, u32, &'a [u32])> {
        for (t, r) in self.writes.rows.iter().enumerate() {
            let e = r.entry.arcs();
            if !arcs.starts_with(e) {
                continue;
            }
            let (col, index) = arcs.get(e.len()..)?.split_first()?;
            if index.is_empty() || index.len() > r.max_index_arcs {
                return None;
            }
            return Some((t, *col, index));
        }
        None
    }

    /// The cells a new row takes from the row `value` names, if there is such a row.
    fn cloned_cells(
        &mut self,
        spec: &RowCreationDesc,
        clone: &RowCloneDesc,
        value: &Value,
        src: IpAddr,
        now: Duration,
    ) -> Option<Vec<(u32, Vec<u8>)>> {
        let Value::ObjectId(named) = value else {
            return None;
        };
        let rest = named.arcs().strip_prefix(spec.entry.arcs())?;
        let (_, index) = rest.split_first()?;
        if index.is_empty() || index.len() > spec.max_index_arcs {
            return None;
        }
        // Only an active row can be cloned.
        let mut status = spec.entry.arcs().to_vec();
        status.push(spec.status_column);
        status.extend_from_slice(index);
        let made = self
            .overlays
            .get(&src)
            .and_then(|o| o.rows.get(&Oid::from(status.clone())).copied());
        let held = match made {
            Some(s) => Some(s),
            None => self
                .store
                .find(&status)
                .and_then(|i| self.value_tlv(i, src, now))
                .and_then(|(tlv, _)| integer_of(&tlv)),
        };
        if held.is_some_and(|s| s != row_status::ACTIVE) {
            return None;
        }
        let mut cells = Vec::new();
        for &column in &clone.copy {
            let mut oid = spec.entry.arcs().to_vec();
            oid.push(column);
            oid.extend_from_slice(index);
            let created = self
                .overlays
                .get(&src)
                .and_then(|o| o.created.get(&Oid::from(oid.clone())).cloned());
            let enc = match created {
                Some(v) => v,
                None => {
                    let i = self.store.find(&oid)?;
                    self.value_tlv(i, src, now)?.0
                }
            };
            cells.push((column, enc));
        }
        Some(cells)
    }

    /// The first case of `column` that setting `name` to `value` meets.
    fn row_case<'a>(
        &self,
        row: &HeldRow<'_>,
        column: &'a RowColumnDesc,
        name: &Oid,
        value: &Value,
    ) -> Option<&'a RowCaseDesc> {
        let venc = self.persona.encoding.values;
        let overlay = self.overlays.get(&row.src);
        // The value element a cell holds: what this set has given it, else the source's.
        let held = |oid: &Oid| {
            row.cells
                .get(row.staged, oid)
                .or_else(|| overlay?.created.get(oid).map(Vec::as_slice))
        };
        let cloned = || {
            let Some(clone) = row.spec.clone.as_ref() else {
                return false;
            };
            let Some(oid) = self.cell_oid(row.table, clone.column, row.index) else {
                return false;
            };
            overlay.is_some_and(|o| o.created.contains_key(&oid) && !o.defaulted.contains(&oid))
                || row.cells.get(row.staged, &oid).is_some()
        };
        column.cases.iter().find(|case| {
            (case.status.is_empty() || row.status.is_some_and(|s| case.status.contains(&s)))
                && case.cloned.is_none_or(|want| want == cloned())
                && case.holds.iter().all(|h| {
                    self.cell_oid(row.table, h.column, row.index)
                        .and_then(|oid| held(&oid))
                        .is_some_and(|enc| enc == Value::ObjectId(h.oid.clone()).encode(&venc))
                })
                && (!case.same || held(name).is_some_and(|enc| enc == value.encode(&venc)))
                && (case.values.is_empty()
                    || number_of(value).is_some_and(|v| in_ranges(&case.values, v)))
                && (case.oids.is_empty()
                    || matches!(value, Value::ObjectId(o) if case.oids.contains(o)))
                && case.length.is_none_or(|(lo, hi)| {
                    matches!(value, Value::OctetString(s) if (lo..=hi).contains(&s.len()))
                })
        })
    }

    /// Name of cell `column` of row `index` in table `table`.
    fn cell_oid(&self, table: usize, column: u32, index: &[u32]) -> Option<Oid> {
        let r = self.writes.rows.get(table)?;
        let mut v = r.entry.arcs().to_vec();
        v.push(column);
        v.extend_from_slice(index);
        Some(Oid::from(v))
    }

    /// Next instance after `arcs` the source sees: the shared tree merged with the rows it
    /// created. Returns the name and the encoded value.
    fn next_item(
        &mut self,
        arcs: &[u32],
        view: usize,
        version: Version,
        src: IpAddr,
        now: Duration,
    ) -> Option<(Vec<u32>, Vec<u8>)> {
        let stored = self
            .next_instance(arcs, view, version)
            .and_then(|i| Some((i, self.store.at(i)?.oid.to_vec())));
        let skip64 =
            version == Version::V1 && self.persona.errors.v1_counter64 == V1Counter64::Skip;
        let created = self.overlays.get(&src).and_then(|o| {
            let v = self.views.get(view)?;
            o.created
                .range((
                    std::ops::Bound::Excluded(Oid::from(arcs.to_vec())),
                    std::ops::Bound::Unbounded,
                ))
                .find(|(k, val)| {
                    v.contains(k.arcs()) && !(skip64 && val.first() == Some(&tag::COUNTER64))
                })
                .map(|(k, val)| (k.arcs().to_vec(), val.clone()))
        });
        match (stored, created) {
            (Some((_, so)), Some((co, cv))) if co < so => Some((co, cv)),
            (Some((i, so)), _) => {
                let (v, _) = self.value_tlv(i, src, now)?;
                Some((so, v))
            }
            (None, c) => c,
        }
    }

    /// set. Returns the result and whether it was accepted into the overlay.
    fn op_set(&mut self, p: &Pdu, version: Version, grant: Grant, ctx: &Ctx) -> (OpResult, bool) {
        let src = ctx.peer.ip();
        let writes = Arc::clone(&self.writes);
        let w = &*writes;
        let err = |e: VersionedError| if version == Version::V1 { e.v1 } else { e.v2 };
        let echo = self.echo_varbinds(&p.varbinds);
        let fail = |status: i32, index: usize| OpResult {
            error_status: status,
            error_index: i32::try_from(index).unwrap_or(i32::MAX),
            varbinds: echo.clone(),
            names: Vec::new(),
            reached_end: false,
            bulk: None,
        };
        if w.empty_set_succeeds && p.varbinds.is_empty() {
            return (fail(0, 0), true);
        }
        if let Some(e) = self.persona.errors.null_set_value
            && let Some(at) = p.varbinds.iter().position(|v| v.value == Value::Null)
        {
            return (fail(err(e), at.saturating_add(1)), false);
        }
        let write_view = match (grant.access, grant.write_view) {
            (Access::ReadWrite, Some(v)) => v,
            _ => return (fail(err(w.denied), 1), false),
        };
        if w.mode == WriteMode::Refuse {
            return (fail(err(w.refused), 1), false);
        }
        let limits = self.persona.safety.overlay.clone();
        let venc = self.persona.encoding.values;
        let mut staged: Vec<SetCell> = Vec::new();
        let mut staged_cells = StagedCells::default();
        let mut named: Option<BTreeSet<&Oid>> = None;
        for (k, vb) in p.varbinds.iter().enumerate() {
            let idx = k + 1;
            let arcs = vb.name.arcs();
            if !self.views.get(write_view).is_some_and(|v| v.contains(arcs)) {
                return (fail(err(w.denied), idx), false);
            }
            let too_long = vb.value.encode_content(&venc).len() > limits.max_value_len;
            if let Some(lock) = w.spin_locks.iter().find(|s| {
                s.oid == vb.name
                    || (s.any_instance && self.store.find(arcs).is_none() && {
                        let object = s.oid.arcs().split_last().map(|(_, o)| o);
                        object.is_some_and(|o| !o.is_empty() && arcs.starts_with(o))
                    })
            }) {
                let Value::Integer(v) = vb.value else {
                    let e = lock.wrong_type.unwrap_or(w.wrong_type);
                    return (fail(err(e), idx), false);
                };
                let current = self
                    .store
                    .find(arcs)
                    .and_then(|i| self.value_tlv(i, src, ctx.now))
                    .and_then(|(tlv, _)| integer_of(&tlv));
                if current != Some(v) {
                    return (fail(err(lock.wrong_value), idx), false);
                }
                let next = if v >= i64::from(i32::MAX) { 0 } else { v + 1 };
                staged.push(SetCell::Store(
                    vb.name.clone(),
                    Value::Integer(next).encode(&venc),
                ));
                continue;
            }
            let failing = w.fail.iter().find(|f| {
                vb.name.starts_with(&f.oid)
                    && (f.values.is_empty()
                        || matches!(vb.value, Value::Integer(v) if in_ranges(&f.values, v)))
            });
            if let Some(f) = failing
                && (f.missing || (f.any_type && self.store.find(arcs).is_some()))
            {
                if err(f.error) == 0 {
                    continue;
                }
                return (fail(err(f.error), idx), false);
            }
            let row = self
                .row_of(arcs)
                .map(|(t, c, i)| (t, c, i.to_vec()))
                .and_then(|(t, c, i)| Some((w.rows.get(t)?, t, c, i)));
            if let Some((spec, _, _, index)) = &row
                && let Some(shape) = &spec.index
                && self.store.find(arcs).is_none()
                && !index_fits(&shape.parts, index)
            {
                return (fail(err(shape.error), idx), false);
            }
            if let Some(i) = self.store.find(arcs) {
                if !w.writable.iter().any(|s| vb.name.starts_with(s)) {
                    return (fail(err(w.refused), idx), false);
                }
                let stored_tag = self.store.at(i).map(|r| r.tag).unwrap_or(0);
                if vb.value.tag() != stored_tag {
                    return (fail(err(w.wrong_type), idx), false);
                }
                if too_long {
                    return (fail(err(w.wrong_length), idx), false);
                }
                if let Some(e) = refused_value(w, &vb.name, &vb.value) {
                    return (fail(err(e), idx), false);
                }
                if let Some(f) = failing {
                    if err(f.error) == 0 {
                        continue;
                    }
                    return (fail(err(f.error), idx), false);
                }
                // The RowStatus of a row of the shared tree. Where the persona says how the
                // instance takes a value, that decides; creating and destroying it are then
                // accepted and forgotten, the tree being shared. Otherwise only state
                // changes that keep the row.
                if let Some((spec, _, col, _)) = &row
                    && *col == spec.status_column
                {
                    let ruled = w
                        .constraints
                        .iter()
                        .map(|c| &c.oid)
                        .chain(w.fail.iter().map(|f| &f.oid))
                        .any(|oid| vb.name.starts_with(oid));
                    if ruled {
                        if !matches!(
                            vb.value,
                            Value::Integer(
                                row_status::CREATE_AND_GO
                                    | row_status::CREATE_AND_WAIT
                                    | row_status::DESTROY
                            )
                        ) {
                            staged.push(SetCell::Store(vb.name.clone(), vb.value.encode(&venc)));
                        }
                        continue;
                    }
                    match vb.value {
                        Value::Integer(row_status::ACTIVE | row_status::NOT_IN_SERVICE) => {}
                        Value::Integer(row_status::CREATE_AND_GO | row_status::CREATE_AND_WAIT) => {
                            return (fail(err(spec.inconsistent_value), idx), false);
                        }
                        Value::Integer(row_status::DESTROY) => {
                            return (fail(err(w.refused), idx), false);
                        }
                        _ => return (fail(err(spec.wrong_value), idx), false),
                    }
                }
                let column = row
                    .as_ref()
                    .and_then(|(spec, _, col, _)| spec.columns.iter().find(|c| c.column == *col));
                let value = kept(column, &vb.value).encode(&venc);
                staged.push(SetCell::Store(vb.name.clone(), value));
                continue;
            }
            let Some((spec, table, col, index)) = row else {
                let creatable = w.no_such_in.iter().any(|s| vb.name.starts_with(s));
                let e = match w.no_such_elsewhere {
                    Some(e) if !creatable => e,
                    _ => w.no_such,
                };
                return (fail(err(e), idx), false);
            };
            if col == spec.status_column {
                let Value::Integer(v) = vb.value else {
                    return (fail(err(w.wrong_type), idx), false);
                };
                staged.push(SetCell::Status {
                    table,
                    index,
                    value: v,
                    vb: idx,
                });
                continue;
            }
            let Some(c) = spec
                .columns
                .iter()
                .find(|c| c.column == col && !c.read_only)
            else {
                let e = spec.unknown_column.unwrap_or(spec.no_creation);
                return (fail(err(e), idx), false);
            };
            if vb.value.tag() != c.value_type.tag() {
                return (fail(err(w.wrong_type), idx), false);
            }
            if too_long {
                return (fail(err(w.wrong_length), idx), false);
            }
            if let Some(r) = c.checks.iter().find_map(|c| check_value(c, &vb.value)) {
                return (fail(err(refusal_error(w, r)), idx), false);
            }
            // `writes.constraints` were learnt on instances that exist: for a column with
            // `row_checks` they, too, wait until the row is found.
            let late = !c.row_checks.is_empty();
            if !late && let Some(e) = refused_value(w, &vb.name, &vb.value) {
                return (fail(err(e), idx), false);
            }
            // A row that is neither there nor made by this set is answered as missing,
            // whatever the value: that comes first.
            let status_oid = self.cell_oid(table, spec.status_column, &index);
            let there = status_oid.as_ref().is_some_and(|s| {
                named
                    .get_or_insert_with(|| p.varbinds.iter().map(|v| &v.name).collect())
                    .contains(s)
                    || self
                        .overlays
                        .get(&src)
                        .is_some_and(|o| o.rows.contains_key(s))
            });
            if there {
                if let Some(r) = c.row_checks.iter().find_map(|c| check_value(c, &vb.value)) {
                    return (fail(err(refusal_error(w, r)), idx), false);
                }
                if late && let Some(e) = refused_value(w, &vb.name, &vb.value) {
                    return (fail(err(e), idx), false);
                }
                let status = status_oid
                    .as_ref()
                    .and_then(|s| self.overlays.get(&src)?.rows.get(s).copied());
                staged_cells.catch_up(&staged);
                let row = HeldRow {
                    spec,
                    table,
                    index: &index,
                    status,
                    staged: &staged,
                    cells: &staged_cells,
                    src,
                };
                let case = self.row_case(&row, c, &vb.name, &vb.value);
                if let Some(case) = case.map(|k| (k.error, k.store)) {
                    match case {
                        (Some(e), _) if err(e) != 0 => return (fail(err(e), idx), false),
                        (None, true) => {}
                        _ => continue,
                    }
                } else if let Some(e) = c.error {
                    if err(e) == 0 {
                        continue;
                    }
                    return (fail(err(e), idx), false);
                }
            }
            if let Some(clone) = spec.clone.as_ref().filter(|x| x.column == col) {
                // A row is cloned once: a later clone changes nothing, whatever it names.
                let done = self.overlays.get(&src).is_some_and(|o| {
                    o.created.contains_key(&vb.name) && !o.defaulted.contains(&vb.name)
                });
                let cells = if done {
                    Vec::new()
                } else {
                    match self.cloned_cells(spec, clone, &vb.value, src, ctx.now) {
                        Some(cells) => cells,
                        None => return (fail(err(clone.no_source), idx), false),
                    }
                };
                for (column, enc) in cells {
                    if let Some(oid) = self.cell_oid(table, column, &index) {
                        staged.push(SetCell::Row {
                            table,
                            index: index.clone(),
                            oid,
                            enc,
                            vb: idx,
                        });
                    }
                }
                // The column itself keeps its default: it is not readable back.
                if let Some(enc) = c.default.as_deref().and_then(|d| parse_hex(d).ok()) {
                    staged.push(SetCell::Row {
                        table,
                        index,
                        oid: vb.name.clone(),
                        enc,
                        vb: idx,
                    });
                }
                continue;
            }
            staged.push(SetCell::Row {
                table,
                index,
                oid: vb.name.clone(),
                enc: kept(Some(c), &vb.value).encode(&venc),
                vb: idx,
            });
        }
        // Rows: the requested status (if any) and cells of each row the set touches.
        type Cells = Vec<(Oid, Vec<u8>)>;
        type Plan = (Option<(i64, usize)>, Cells, usize);
        let mut repeated: BTreeSet<(usize, Vec<u32>)> = BTreeSet::new();
        let mut plans: BTreeMap<(usize, Vec<u32>), Plan> = BTreeMap::new();
        let mut store_writes: Vec<(Oid, Vec<u8>)> = Vec::new();
        for c in staged {
            match c {
                SetCell::Store(o, v) => store_writes.push((o, v)),
                SetCell::Row {
                    table,
                    index,
                    oid,
                    enc,
                    vb,
                } => {
                    let e = plans
                        .entry((table, index))
                        .or_insert_with(|| (None, Vec::new(), vb));
                    e.1.push((oid, enc));
                }
                SetCell::Status {
                    table,
                    index,
                    value,
                    vb,
                } => {
                    let spec = w.rows.get(table);
                    let e = plans
                        .entry((table, index.clone()))
                        .or_insert_with(|| (None, Vec::new(), vb));
                    if e.0.is_some() {
                        // Two status cells for one row in one PDU.
                        if !spec.is_some_and(|r| r.repeated_status) {
                            let code = spec.map(|r| r.inconsistent_value);
                            return (fail(code.map_or(err(w.no_such), err), vb), false);
                        }
                        repeated.insert((table, index));
                        if spec.is_some_and(|r| r.first_status_counts) {
                            continue;
                        }
                    }
                    e.0 = Some((value, vb));
                }
            }
        }
        let mut changes: Vec<RowChange> = Vec::new();
        for ((table, index), (status, cells, first_vb)) in plans {
            let Some(spec) = w.rows.get(table) else {
                return (fail(err(w.no_such), first_vb), false);
            };
            let Some(status_oid) = self.cell_oid(table, spec.status_column, &index) else {
                return (fail(err(w.no_such), first_vb), false);
            };
            let ov = self.overlays.get(&src);
            let current = ov.and_then(|o| o.rows.get(&status_oid)).copied();
            let mut present: Vec<u32> = Vec::new();
            for c in &spec.columns {
                let in_overlay = self.cell_oid(table, c.column, &index).is_some_and(|o| {
                    ov.is_some_and(|ov| ov.created.contains_key(&o) && !ov.defaulted.contains(&o))
                });
                let staged_here = cells
                    .iter()
                    .any(|(o, _)| o.arcs().get(spec.entry.arcs().len()).copied() == Some(c.column));
                if in_overlay || staged_here {
                    present.push(c.column);
                }
            }
            let complete = spec
                .columns
                .iter()
                .filter(|c| c.required)
                .all(|c| present.contains(&c.column));
            let inconsistent = |i: usize| fail(err(spec.inconsistent_value), i);
            // A destroy that follows another status of the same set has a row to act on.
            let alone = !repeated.contains(&(table, index.clone()));
            let next = match (current, status) {
                (None, None) => {
                    // Cells of a row that does not exist and is not being created.
                    for (oid, _) in &cells {
                        let column = oid.arcs().get(spec.entry.arcs().len()).copied();
                        let e = spec
                            .columns
                            .iter()
                            .find(|c| Some(c.column) == column)
                            .and_then(|c| c.missing_row)
                            .unwrap_or(spec.no_creation);
                        if err(e) != 0 {
                            return (fail(err(e), first_vb), false);
                        }
                    }
                    continue;
                }
                (None, Some((row_status::CREATE_AND_GO, i))) => {
                    if complete {
                        Some(row_status::ACTIVE)
                    } else if spec.incomplete_create_and_go {
                        Some(row_status::NOT_READY)
                    } else {
                        return (inconsistent(i), false);
                    }
                }
                (None, Some((row_status::CREATE_AND_WAIT, _))) => {
                    Some(spec.wait_status.unwrap_or(if complete {
                        row_status::NOT_IN_SERVICE
                    } else {
                        row_status::NOT_READY
                    }))
                }
                (_, Some((row_status::DESTROY, i))) => {
                    if let (None, Some(e)) = (current, spec.destroy_missing)
                        && alone
                        && err(e) != 0
                    {
                        return (fail(err(e), i), false);
                    }
                    None
                }
                (None, Some((row_status::ACTIVE | row_status::NOT_IN_SERVICE, i))) => {
                    return (inconsistent(i), false);
                }
                (Some(_), Some((row_status::CREATE_AND_GO | row_status::CREATE_AND_WAIT, i))) => {
                    return (inconsistent(i), false);
                }
                (Some(row_status::CREATE_AND_WAIT), Some((row_status::ACTIVE, i)))
                | (Some(row_status::CREATE_AND_WAIT), Some((row_status::NOT_IN_SERVICE, i))) => {
                    return (inconsistent(i), false);
                }
                (Some(_), Some((row_status::ACTIVE, i))) => {
                    if !complete {
                        return (inconsistent(i), false);
                    }
                    Some(row_status::ACTIVE)
                }
                (Some(cur), Some((row_status::NOT_IN_SERVICE, i))) => {
                    if !complete {
                        return (inconsistent(i), false);
                    }
                    match spec.active_not_in_service {
                        Some(e) if cur == row_status::ACTIVE => {
                            if err(e) != 0 {
                                return (fail(err(e), i), false);
                            }
                            Some(cur)
                        }
                        _ => Some(row_status::NOT_IN_SERVICE),
                    }
                }
                (_, Some((_, i))) => return (fail(err(spec.wrong_value), i), false),
                (Some(cur), None) => Some(
                    if cur == row_status::NOT_READY && complete && !spec.stays_not_ready {
                        row_status::NOT_IN_SERVICE
                    } else {
                        cur
                    },
                ),
            };
            let mut filled = Vec::new();
            if current.is_none() && next.is_some() {
                // Columns the manager left alone take the table's defaults.
                for c in &spec.columns {
                    let value = match c.from_index {
                        Some(n) => index_string(&index, n)
                            .map(|s| Value::OctetString(s.into()).encode(&venc)),
                        None => c.default.as_deref().and_then(|d| parse_hex(d).ok()),
                    };
                    let Some(value) = value else {
                        continue;
                    };
                    if let Some(o) = self.cell_oid(table, c.column, &index)
                        && !cells.iter().any(|(k, _)| *k == o)
                    {
                        filled.push((o, value));
                    }
                }
            }
            // The columns that hold what another holds, as this set leaves it.
            for c in spec.columns.iter().filter(|_| next.is_some()) {
                let Some((own, of)) = c.copy_of.and_then(|of| {
                    Some((
                        self.cell_oid(table, c.column, &index)?,
                        self.cell_oid(table, of, &index)?,
                    ))
                }) else {
                    continue;
                };
                let value = cells
                    .iter()
                    .rev()
                    .chain(filled.iter())
                    .find(|(o, _)| *o == of)
                    .map(|(_, v)| v.clone())
                    .or_else(|| self.overlays.get(&src)?.created.get(&of).cloned());
                if let Some(value) = value {
                    filled.push((own, value));
                }
            }
            match next {
                Some(st) => changes.push(RowChange::Write {
                    status_oid,
                    status: st,
                    cells,
                    filled,
                }),
                None if current.is_some() => changes.push(RowChange::Destroy { table, index }),
                None => {}
            }
        }
        // Capacity after the set.
        let (mut values, mut created) = self
            .overlays
            .get(&src)
            .map(|o| (o.values.clone(), o.created.clone()))
            .unwrap_or_default();
        let (mut rows, mut defaulted) = self
            .overlays
            .get(&src)
            .map(|o| (o.rows.clone(), o.defaulted.clone()))
            .unwrap_or_default();
        for (n, v) in store_writes {
            values.insert(n, v);
        }
        for ch in changes {
            match ch {
                RowChange::Write {
                    status_oid,
                    status,
                    cells,
                    filled,
                } => {
                    for (n, v) in filled {
                        defaulted.insert(n.clone());
                        created.insert(n, v);
                    }
                    for (n, v) in cells {
                        defaulted.remove(&n);
                        created.insert(n, v);
                    }
                    created.insert(status_oid.clone(), Value::Integer(status).encode(&venc));
                    rows.insert(status_oid, status);
                }
                RowChange::Destroy { table, index } => {
                    let Some(spec) = w.rows.get(table) else {
                        continue;
                    };
                    let cols = spec
                        .columns
                        .iter()
                        .map(|c| c.column)
                        .chain(std::iter::once(spec.status_column));
                    for col in cols {
                        if let Some(o) = self.cell_oid(table, col, &index) {
                            created.remove(&o);
                            rows.remove(&o);
                            defaulted.remove(&o);
                        }
                    }
                }
            }
        }
        if values.len().saturating_add(created.len()) > limits.max_entries_per_source {
            return (fail(err(w.overlay_full), 1), false);
        }
        if self.overlays.get_mut(&src).is_none() {
            self.overlays.insert(src, Overlay::default());
        }
        if let Some(o) = self.overlays.get_mut(&src) {
            o.last = ctx.now;
            o.values = values;
            o.created = created;
            o.rows = rows;
            o.defaulted = defaulted;
        }
        (
            OpResult {
                error_status: 0,
                error_index: 0,
                varbinds: echo,
                names: Vec::new(),
                reached_end: false,
                bulk: None,
            },
            true,
        )
    }

    // -----------------------------------------------------------------------------------------
    // Framing, fitting, scheduling
    // -----------------------------------------------------------------------------------------

    fn encode_frame(
        &mut self,
        frame: &Frame,
        pdu: &PduOut,
        varbinds: &[Vec<u8>],
        error_status: i32,
        error_index: i32,
        now: Duration,
    ) -> Option<Vec<u8>> {
        let enc = self.persona.encoding;
        let pdu_bytes = message::pdu_tlv(
            pdu.pdu_tag,
            &pdu.rid_tlv,
            &self.int_field(error_status),
            &self.int_field(error_index),
            varbinds,
            &enc.lengths,
        );
        match frame {
            Frame::Community { version, community } => {
                let ver = message::int_tlv(version.wire(), enc.integers.version, enc.lengths.field);
                Some(message::community_message(
                    &ver,
                    community,
                    &pdu_bytes,
                    &enc.lengths,
                ))
            }
            Frame::V3 {
                stream,
                msg_id_tlv,
                user,
                level,
                user_name,
                context_name,
                context_engine_id,
            } => {
                let time = self.engine_time(now);
                let v3 = self.v3.as_ref()?;
                let boots = v3.boots;
                let engine_id = v3.engine_id.clone();
                let user = user.and_then(|u| v3.users.get(u));
                let (auth, privacy) = match user {
                    Some(u) => (u.auth.clone(), u.privacy.clone()),
                    None => (None, None),
                };
                let auth = auth.and_then(|(p, k)| k.map(|k| (p, k)));
                let privacy = privacy.and_then(|(p, k)| k.map(|k| (p, k)));
                let seal = Seal {
                    engine_id: &engine_id,
                    boots,
                    time,
                    user: user_name,
                    level: *level,
                    reportable: false,
                    stream: *stream,
                    auth: auth.as_ref().map(|(p, k)| (*p, k.as_slice())),
                    privacy: privacy.as_ref().map(|(p, k)| (*p, k.as_slice())),
                };
                let named: &[u8] = if context_engine_id.is_empty() {
                    &engine_id
                } else {
                    context_engine_id
                };
                self.v3_encode(
                    msg_id_tlv,
                    level.flags(),
                    &seal,
                    named,
                    context_name,
                    &pdu_bytes,
                )
            }
        }
    }

    /// Builds the response, trimming get-bulk varbinds or falling back to tooBig when it
    /// does not fit `limit`. Returns the payload, the varbind count, the error fields and
    /// whether anything was trimmed.
    #[allow(clippy::too_many_arguments)]
    fn fit(
        &mut self,
        frame: &Frame,
        pdu: &PduOut,
        limit: usize,
        natural_limit: usize,
        version: Version,
        now: Duration,
    ) -> Option<(Vec<u8>, usize, i32, i32, bool)> {
        let mut count = pdu.varbinds.len();
        let mut trimmed = false;
        loop {
            let vbs = pdu.varbinds.get(..count).unwrap_or(&[]);
            let msg = self.encode_frame(frame, pdu, vbs, pdu.error_status, pdu.error_index, now)?;
            // Larger than the agent itself may send (not merely than the reflection cap).
            if count == pdu.varbinds.len() && msg.len() > natural_limit {
                if matches!(frame, Frame::Community { .. })
                    && self.persona.errors.too_big.community_overflow == Overflow::Silence
                {
                    return None;
                }
                if pdu.gen_err_above.is_some_and(|max| msg.len() > max) {
                    if !self.persona.counting.error_status_counters {
                        self.stats.inc(StatCounter::SnmpOutGenErrs);
                    }
                    let msg = self.encode_frame(frame, pdu, &pdu.echo, es::GEN_ERR, 0, now)?;
                    return (msg.len() <= limit).then_some((
                        msg,
                        pdu.echo.len(),
                        es::GEN_ERR,
                        0,
                        true,
                    ));
                }
            }
            if msg.len() <= limit {
                let mut final_count = count;
                if trimmed
                    && let Some((nr, r)) = pdu.truncatable
                    && self.persona.errors.bulk.truncate
                        == crate::persona::BulkTruncation::Repetition
                    && r > 0
                    && final_count > nr
                {
                    let whole = nr + ((final_count - nr) / r) * r;
                    if whole != final_count {
                        final_count = whole;
                        let vbs = pdu.varbinds.get(..final_count).unwrap_or(&[]);
                        let msg = self.encode_frame(
                            frame,
                            pdu,
                            vbs,
                            pdu.error_status,
                            pdu.error_index,
                            now,
                        )?;
                        return Some((msg, final_count, pdu.error_status, pdu.error_index, true));
                    }
                }
                return Some((msg, final_count, pdu.error_status, pdu.error_index, trimmed));
            }
            if pdu.truncatable.is_none() || count == 0 {
                break;
            }
            // Drop enough trailing varbinds to cover the excess (length octets may shrink
            // too, so this can only over-drop by a varbind, corrected on the next pass).
            let excess = msg.len() - limit;
            let mut removed = 0usize;
            while count > 0 && removed < excess {
                count -= 1;
                removed += pdu.varbinds.get(count).map_or(0, Vec::len);
            }
            trimmed = true;
            if count == 0 {
                // Even no varbinds may fit; try once more with none.
                let msg =
                    self.encode_frame(frame, pdu, &[], pdu.error_status, pdu.error_index, now)?;
                if msg.len() <= limit {
                    return Some((msg, 0, pdu.error_status, pdu.error_index, true));
                }
                break;
            }
        }
        // tooBig.
        self.stats.inc(StatCounter::SnmpOutTooBigs);
        let choice = if version == Version::V1 {
            self.persona.errors.too_big.v1
        } else {
            self.persona.errors.too_big.v2
        };
        let vbs: &[Vec<u8>] = match choice {
            TooBigVarbinds::Echo => &pdu.echo,
            TooBigVarbinds::Empty => &[],
        };
        let n = vbs.len();
        let msg = self.encode_frame(frame, pdu, vbs, es::TOO_BIG, 0, now)?;
        if msg.len() <= limit {
            Some((msg, n, es::TOO_BIG, 0, true))
        } else {
            None
        }
    }

    /// The reflection cap for the answers to `ctx` (none on a stream).
    fn cap_for(&self, ctx: &Ctx) -> usize {
        if ctx.stream {
            usize::MAX
        } else {
            self.amplification_cap(ctx.req_len)
        }
    }

    fn amplification_cap(&self, req_len: usize) -> usize {
        let a = &self.persona.safety.amplification;
        let scaled = (a.max_factor * req_len as f64).floor();
        let scaled = if scaled.is_finite() && scaled > 0.0 {
            scaled as usize
        } else {
            0
        };
        a.allowance_bytes.max(scaled)
    }

    fn sample(&self, d: &DelayDesc) -> Duration {
        let us = match d {
            DelayDesc::Fixed { us } => u64::from(*us),
            DelayDesc::Uniform { min_us, max_us } => {
                let span = u64::from(max_us.saturating_sub(*min_us)) + 1;
                u64::from(*min_us) + self.rand_u64() % span
            }
            DelayDesc::Empirical { samples_us } => {
                if samples_us.is_empty() {
                    0
                } else {
                    let i = (self.rand_u64() % samples_us.len() as u64) as usize;
                    samples_us.get(i).copied().map(u64::from).unwrap_or(0)
                }
            }
        };
        Duration::from_micros(us)
    }

    /// Final amplification check, delay, and send or queue. Returns the outcome.
    fn dispatch(
        &mut self,
        ctx: &mut Ctx,
        payload: Vec<u8>,
        varbinds: usize,
        class: Class,
    ) -> Result<(usize, Duration), DropReason> {
        let cap = self.cap_for(ctx);
        if payload.len() > cap {
            if self.persona.safety.amplification.allow_exceed {
                self.emit(SnmpEvent::Amplification(Box::new(AmplificationEvent {
                    peer: ctx.peer,
                    request_bytes: ctx.req_len,
                    cap_bytes: cap,
                    action: "exceeded".into(),
                })));
            } else {
                self.emit(SnmpEvent::Amplification(Box::new(AmplificationEvent {
                    peer: ctx.peer,
                    request_bytes: ctx.req_len,
                    cap_bytes: cap,
                    action: "dropped".into(),
                })));
                self.drops.inc(DropReason::Amplification);
                self.stats.inc(StatCounter::SnmpSilentDrops);
                return Err(DropReason::Amplification);
            }
        }
        let t = &self.persona.timing;
        let base = match class {
            Class::Report => t.report.as_ref().unwrap_or(&t.response),
            Class::Set => t.set.as_ref().unwrap_or(&t.response),
            Class::Response => &t.response,
        };
        let mut delay = self.sample(base);
        delay += Duration::from_micros(u64::from(t.per_varbind_us).saturating_mul(varbinds as u64));
        delay = delay.max(ctx.delay_floor);
        let len = payload.len();
        let tx = Transmit {
            to: ctx.peer,
            from: ctx.local,
            payload: payload.into(),
        };
        if !(class == Class::Report && self.persona.counting.reports_not_counted_out) {
            self.stats.inc(StatCounter::SnmpOutPkts);
        }
        if ctx.stream {
            ctx.stream_delay = ctx.stream_delay.max(delay);
            ctx.out.push(tx);
        } else if delay.is_zero() {
            ctx.out.push(tx);
        } else {
            if self.pending.len() >= self.persona.safety.max_pending {
                self.drops.inc(DropReason::PendingFull);
                return Err(DropReason::PendingFull);
            }
            self.seq += 1;
            self.pending.push(Reverse(Pending {
                due: ctx.now.saturating_add(delay),
                seq: self.seq,
                tx,
            }));
        }
        Ok((len, delay))
    }

    /// The statistics an answered request advances (`persona.counting`).
    fn count_answer(&mut self, pdu: &PduOut, error_status: i32, varbinds: usize) {
        let counting = self.persona.counting;
        if pdu.access_refusal && counting.access_denied_not_get_response {
            return;
        }
        if counting.error_status_counters {
            // The SNMPv1 error an SNMPv2 status stands for (RFC 3584 §4.4).
            let counter = match error_status {
                2 | 6 | 11 | 16 | 17 | 18 => Some(StatCounter::SnmpOutNoSuchNames),
                3 | 7..=10 | 12 => Some(StatCounter::SnmpOutBadValues),
                5 | 13..=15 => Some(StatCounter::SnmpOutGenErrs),
                _ => None,
            };
            if let Some(counter) = counter {
                self.stats.inc(counter);
            }
        } else if error_status == es::GEN_ERR {
            self.stats.inc(StatCounter::SnmpOutGenErrs);
        }
        if pdu.pdu_tag == PduType::Response.tag() {
            self.stats.inc(StatCounter::SnmpOutGetResponses);
            if counting.request_vars_when_answered && error_status == 0 {
                self.stats.add(
                    StatCounter::SnmpInTotalReqVars,
                    u32::try_from(varbinds).unwrap_or(u32::MAX),
                );
            }
        }
    }

    /// snmpOutNoSuchNames for an SNMPv1 noSuchName, unless every error status is counted.
    fn count_v1_no_such_name(&mut self) {
        if !self.persona.counting.error_status_counters {
            self.stats.inc(StatCounter::SnmpOutNoSuchNames);
        }
    }

    /// The variable bindings of a read request, unless they are counted when answered.
    fn count_read_vars(&mut self, n: u32) {
        if !self.persona.counting.request_vars_when_answered {
            self.stats.add(StatCounter::SnmpInTotalReqVars, n);
        }
    }

    /// What a set request advances before it is carried out.
    fn count_set_request(&mut self, access: Access, varbinds: usize) {
        let counting = self.persona.counting;
        if access == Access::ReadWrite || !counting.set_requests_need_write_access {
            self.stats.inc(StatCounter::SnmpInSetRequests);
        }
        if !counting.set_vars_never {
            self.stats.add(
                StatCounter::SnmpInTotalSetVars,
                u32::try_from(varbinds).unwrap_or(u32::MAX),
            );
        }
    }

    /// Fits, dispatches and returns the outcome of a PDU response.
    #[allow(clippy::too_many_arguments)]
    fn respond(
        &mut self,
        ctx: &mut Ctx,
        frame: &Frame,
        pdu: PduOut,
        version: Version,
        natural_limit: usize,
        class: Class,
    ) -> (Outcome, usize) {
        let cap = self.cap_for(ctx);
        let allow = self.persona.safety.amplification.allow_exceed || ctx.stream;
        let limit = if allow {
            natural_limit
        } else {
            natural_limit.min(cap)
        };
        let Some((payload, count, es_out, ei_out, trimmed)) =
            self.fit(frame, &pdu, limit, natural_limit, version, ctx.now)
        else {
            let as_sent = self.persona.counting.unsendable_responses_count_as_sent
                && limit >= natural_limit
                && pdu.pdu_tag == PduType::Response.tag();
            if as_sent {
                self.stats.inc(StatCounter::SnmpOutPkts);
                self.stats.inc(StatCounter::SnmpOutGetResponses);
                if self.persona.counting.request_vars_when_answered {
                    let n = u32::try_from(pdu.varbinds.len()).unwrap_or(u32::MAX);
                    self.stats.add(StatCounter::SnmpInTotalReqVars, n);
                }
            } else {
                self.stats.inc(StatCounter::SnmpSilentDrops);
            }
            let reason = if limit < natural_limit {
                self.emit(SnmpEvent::Amplification(Box::new(AmplificationEvent {
                    peer: ctx.peer,
                    request_bytes: ctx.req_len,
                    cap_bytes: cap,
                    action: "dropped".into(),
                })));
                DropReason::Amplification
            } else {
                DropReason::TooBigUnsendable
            };
            return (self.drop_with(reason), 0);
        };
        if trimmed && limit < natural_limit {
            self.emit(SnmpEvent::Amplification(Box::new(AmplificationEvent {
                peer: ctx.peer,
                request_bytes: ctx.req_len,
                cap_bytes: cap,
                action: if es_out == es::TOO_BIG {
                    "too_big".into()
                } else {
                    "truncated".into()
                },
            })));
        }
        self.count_answer(&pdu, es_out, count);
        match self.dispatch(ctx, payload, count, class) {
            Ok((bytes, delay)) => (
                Outcome::Response {
                    error_status: es_out,
                    error_index: ei_out,
                    varbinds: count,
                    bytes,
                    delay_us: u64::try_from(delay.as_micros()).unwrap_or(u64::MAX),
                },
                count,
            ),
            Err(r) => (Outcome::Dropped { reason: r }, 0),
        }
    }

    // -----------------------------------------------------------------------------------------
    // Community messages
    // -----------------------------------------------------------------------------------------

    /// The largest message the agent sends.
    fn message_limit(&self, stream: bool) -> usize {
        let l = &self.persona.limits;
        match l.max_stream_message_size {
            Some(n) if stream => n,
            _ => l.max_message_size,
        }
    }

    fn version_enabled(&self, v: Version) -> bool {
        let vs = &self.persona.versions;
        match v {
            Version::V1 => vs.v1,
            Version::V2c => vs.v2c,
            Version::V3 => vs.v3 && self.v3.is_some(),
        }
    }

    fn check_community(
        &self,
        ctx: &Ctx,
        version: Version,
        community: &[u8],
    ) -> (
        Option<Grant>,
        CapturedCredential,
        AuthDecision,
        String,
        Option<String>,
    ) {
        let secret = match std::str::from_utf8(community) {
            Ok(s) => CapturedSecret::Plaintext {
                password: s.to_owned(),
            },
            Err(_) => CapturedSecret::PlaintextBytes {
                password: community.to_vec(),
            },
        };
        let cred = CapturedCredential {
            mechanism: "community".into(),
            username: None,
            domain: None,
            workstation: None,
            secret,
        };
        let src = ctx.peer.ip();
        let mut reason = "unknown_community";
        for c in &self.communities {
            if c.bytes != community {
                continue;
            }
            let ver_ok = match version {
                Version::V1 => c.v1,
                Version::V2c => c.v2c,
                Version::V3 => false,
            };
            if !ver_ok {
                reason = "wrong_version";
                continue;
            }
            if !c.sources.is_empty() && !c.sources.iter().any(|n| n.contains(src)) {
                reason = "source_not_allowed";
                continue;
            }
            return (
                Some(c.grant),
                cred,
                AuthDecision::Accept {
                    principal: String::from_utf8_lossy(community).into_owned(),
                },
                "persona".into(),
                None,
            );
        }
        if let (Some(policy), Some(grant)) = (&self.policy, self.policy_grant) {
            let conn = self.conn(ctx);
            let decision = poll_ready(policy.check(&conn, SERVICE, &cred));
            match decision {
                Some(d @ AuthDecision::Accept { .. }) => {
                    return (Some(grant), cred, d, "policy".into(), None);
                }
                Some(AuthDecision::Reject) => {
                    return (
                        None,
                        cred,
                        AuthDecision::Reject,
                        "policy".into(),
                        Some(reason.into()),
                    );
                }
                None => {
                    return (
                        None,
                        cred,
                        AuthDecision::Reject,
                        "policy".into(),
                        Some("policy_not_ready".into()),
                    );
                }
            }
        }
        (
            None,
            cred,
            AuthDecision::Reject,
            "persona".into(),
            Some(reason.into()),
        )
    }

    fn handle_malformed(&mut self, ctx: &mut Ctx, partial: message::Partial) {
        let version = match partial.version {
            Some(0) => Some(Version::V1),
            Some(1) => Some(Version::V2c),
            _ => None,
        };
        if let (Some(version), Some(community)) = (version, &partial.community) {
            self.track_request(ctx.peer.ip(), None, None, Some(community), None);
            let (grant, cred, decision, by, reason) = self.check_community(ctx, version, community);
            self.emit(SnmpEvent::Credential(Box::new(CredentialEvent {
                conn: self.conn(ctx),
                credential: cred,
                decision,
                version,
                decided_by: by,
                reason,
            })));
            let answer = self.persona.errors.malformed == Refusal::GenErr
                && grant.is_some()
                && self.version_enabled(version)
                && partial.request_id_raw.is_some();
            if answer
                && let (Some(rid), Some(rid_raw)) = (partial.request_id, partial.request_id_raw)
            {
                let rid_tlv = match self.persona.encoding.echo.request_id {
                    Echo::Raw => rid_raw.to_vec(),
                    Echo::Reencode => message::int_tlv(
                        i64::from(rid),
                        self.persona.encoding.integers.request_id,
                        self.persona.encoding.lengths.field,
                    ),
                };
                let frame = Frame::Community {
                    version,
                    community: community.clone(),
                };
                let pdu = PduOut {
                    gen_err_above: None,
                    pdu_tag: PduType::Response.tag(),
                    rid_tlv,
                    error_status: es::GEN_ERR,
                    error_index: 0,
                    varbinds: Vec::new(),
                    echo: Vec::new(),
                    truncatable: None,
                    access_refusal: false,
                };
                let limit = self.message_limit(ctx.stream);
                let _ = self.respond(ctx, &frame, pdu, version, limit, Class::Response);
                return;
            }
        }
        self.drops.inc(DropReason::Malformed);
    }

    fn handle_community(&mut self, ctx: &mut Ctx, m: CommunityMessage) {
        let src = ctx.peer.ip();
        let version = m.version;
        self.track_request(src, Some(&m.pdu), None, Some(&m.community), None);
        let ev = |this: &mut Self, ctx: &Ctx, outcome: Outcome| {
            this.request_event(
                ctx,
                version,
                Some(&m.community),
                None,
                None,
                None,
                None,
                Some(&m.pdu),
                &m.features,
                outcome,
            );
        };
        if !self.version_enabled(version) {
            self.stats.inc(StatCounter::SnmpInBadVersions);
            let o = self.drop_with(DropReason::UnsupportedVersion);
            ev(self, ctx, o);
            return;
        }
        let pdu_type = m.pdu.pdu_type();
        // Notifications are recorded whatever the community.
        if matches!(
            pdu_type,
            PduType::TrapV1 | PduType::TrapV2 | PduType::Inform
        ) {
            self.notification(ctx, version, &m.community, &m.pdu);
            if self.persona.counting.unexpected_pdus_are_unknown_handlers {
                self.stats.inc(StatCounter::SnmpUnknownPduHandlers);
            } else if pdu_type != PduType::Inform {
                self.stats.inc(StatCounter::SnmpInTraps);
            }
        }
        let p = match &m.pdu {
            AnyPdu::Standard(p) => p.clone(),
            AnyPdu::TrapV1(_) => {
                let o = self.drop_with(DropReason::Notification);
                ev(self, ctx, o);
                return;
            }
        };
        match pdu_type {
            PduType::TrapV2 => {
                let o = self.drop_with(DropReason::Notification);
                ev(self, ctx, o);
                return;
            }
            PduType::Response | PduType::Report => {
                let unknown = self.persona.counting.unexpected_pdus_are_unknown_handlers;
                if pdu_type == PduType::Response {
                    if !unknown {
                        self.stats.inc(StatCounter::SnmpInGetResponses);
                    }
                    if self.acknowledges_inform(ctx.peer, p.request_id) {
                        if unknown {
                            self.stats.inc(StatCounter::SnmpInGetResponses);
                        }
                        return;
                    }
                }
                if unknown {
                    self.stats.inc(StatCounter::SnmpUnknownPduHandlers);
                }
                let o = self.drop_with(DropReason::UnexpectedPdu);
                ev(self, ctx, o);
                return;
            }
            PduType::GetBulk
                if version == Version::V1
                    && self.persona.errors.bulk_in_v1 == BulkInV1::Silence =>
            {
                self.stats.inc(StatCounter::SnmpInAsnParseErrs);
                let o = self.drop_with(DropReason::UnexpectedPdu);
                ev(self, ctx, o);
                return;
            }
            _ => {}
        }
        if p.request_id == 0 && self.persona.errors.zero_request_id == ZeroRequestId::Silence {
            let o = self.drop_with(DropReason::ZeroRequestId);
            ev(self, ctx, o);
            return;
        }
        let (grant, cred, decision, by, reason) = self.check_community(ctx, version, &m.community);
        self.emit(SnmpEvent::Credential(Box::new(CredentialEvent {
            conn: self.conn(ctx),
            credential: cred,
            decision,
            version,
            decided_by: by,
            reason,
        })));
        let frame = Frame::Community {
            version,
            community: m.community.clone(),
        };
        let limit = self.message_limit(ctx.stream);
        let echo = self.echo_varbinds(&p.varbinds);
        let rid_tlv = self.rid_tlv(&p);
        let Some(grant) = grant else {
            let handled = pdu_type == PduType::Inform
                && self.persona.counting.unexpected_pdus_are_unknown_handlers;
            if !handled {
                self.stats.inc(StatCounter::SnmpInBadCommunityNames);
            }
            match self.persona.unknown_community.clone() {
                UnknownCommunity::Silence => {
                    let o = self.drop_with(DropReason::UnknownCommunity);
                    ev(self, ctx, o);
                }
                UnknownCommunity::Respond {
                    error_status,
                    error_index,
                } => {
                    let pdu = PduOut {
                        gen_err_above: None,
                        pdu_tag: PduType::Response.tag(),
                        rid_tlv,
                        error_status,
                        error_index,
                        varbinds: echo.clone(),
                        echo,
                        truncatable: None,
                        access_refusal: false,
                    };
                    let (o, _) = self.respond(ctx, &frame, pdu, version, limit, Class::Response);
                    ev(self, ctx, o);
                }
            }
            return;
        };
        let (result, class) = match pdu_type {
            PduType::Inform => {
                if self.persona.notifications.inform == InformHandling::Silence {
                    let o = self.drop_with(DropReason::Notification);
                    ev(self, ctx, o);
                    return;
                }
                (
                    OpResult {
                        error_status: 0,
                        error_index: 0,
                        varbinds: echo.clone(),
                        names: Vec::new(),
                        reached_end: false,
                        bulk: None,
                    },
                    Class::Response,
                )
            }
            PduType::GetBulk
                if version == Version::V1
                    && self.persona.errors.bulk_in_v1 != BulkInV1::Process =>
            {
                (
                    OpResult {
                        error_status: es::GEN_ERR,
                        error_index: 0,
                        varbinds: echo.clone(),
                        names: Vec::new(),
                        reached_end: false,
                        bulk: None,
                    },
                    Class::Response,
                )
            }
            PduType::Set => {
                self.count_set_request(grant.access, p.varbinds.len());
                if grant.access == Access::ReadOnly && self.writes.count_bad_community_use {
                    self.stats.inc(StatCounter::SnmpInBadCommunityUses);
                }
                let (r, accepted) = self.op_set(&p, version, grant, ctx);
                self.emit(SnmpEvent::Set(Box::new(SetEvent {
                    peer: ctx.peer,
                    session_id: self.session_id(src),
                    version,
                    principal: Lossless::new(&m.community),
                    varbinds: p.varbinds.iter().map(record).collect(),
                    accepted,
                    error_status: r.error_status,
                    error_index: r.error_index,
                })));
                (r, Class::Set)
            }
            _ => match self.read_op(&p, version, grant.read_view, ctx, limit) {
                Ok(r) => (r, Class::Response),
                Err(o) => {
                    ev(self, ctx, o);
                    return;
                }
            },
        };
        let names = result.names.clone();
        let reached_end = result.reached_end;
        let pdu = PduOut {
            gen_err_above: None,
            pdu_tag: PduType::Response.tag(),
            rid_tlv,
            error_status: result.error_status,
            error_index: result.error_index,
            varbinds: result.varbinds,
            echo,
            truncatable: result.bulk,
            access_refusal: false,
        };
        let (o, count) = self.respond(ctx, &frame, pdu, version, limit, class);
        let returned: Vec<Oid> = names.into_iter().take(count).collect();
        self.track_response(src, &returned, reached_end);
        ev(self, ctx, o);
    }

    /// get / get-next / get-bulk dispatch with statistics. `Err` carries a drop outcome.
    fn read_op(
        &mut self,
        p: &Pdu,
        version: Version,
        view: usize,
        ctx: &Ctx,
        limit: usize,
    ) -> Result<OpResult, Outcome> {
        let n = u32::try_from(p.varbinds.len()).unwrap_or(u32::MAX);
        match p.pdu_type {
            PduType::Get => {
                self.stats.inc(StatCounter::SnmpInGetRequests);
                self.count_read_vars(n);
                Ok(self.op_get(p, version, view, ctx))
            }
            PduType::GetNext => {
                self.stats.inc(StatCounter::SnmpInGetNexts);
                self.count_read_vars(n);
                Ok(self.op_next(p, version, view, ctx))
            }
            PduType::GetBulk => {
                if p.non_repeaters() < 0 || p.max_repetitions() < 0 {
                    match self.persona.errors.bulk.negative {
                        NegativeBulk::Clamp => {}
                        NegativeBulk::Silence => {
                            return Err(self.drop_with(DropReason::BulkParameters));
                        }
                        NegativeBulk::GenErr => {
                            return Ok(OpResult {
                                error_status: es::GEN_ERR,
                                error_index: 0,
                                varbinds: self.echo_varbinds(&p.varbinds),
                                names: Vec::new(),
                                reached_end: false,
                                bulk: None,
                            });
                        }
                    }
                }
                if !self.persona.counting.bulk_is_not_get_next {
                    self.stats.inc(StatCounter::SnmpInGetNexts);
                }
                self.count_read_vars(n);
                let hint = if self.persona.safety.amplification.allow_exceed {
                    limit
                } else {
                    limit.min(self.cap_for(ctx))
                };
                Ok(self.op_bulk(p, version, view, ctx, hint))
            }
            _ => Err(self.drop_with(DropReason::UnexpectedPdu)),
        }
    }

    fn notification(&mut self, ctx: &Ctx, version: Version, principal: &[u8], pdu: &AnyPdu) {
        let max = self.persona.safety.max_event_oids;
        let (enterprise, agent_addr, numbers) = match pdu {
            AnyPdu::TrapV1(t) => (
                Some(t.enterprise.clone()),
                Some(hex::encode(&t.agent_addr)),
                Some((t.generic_trap, t.specific_trap)),
            ),
            AnyPdu::Standard(_) => (None, None, None),
        };
        self.emit(SnmpEvent::Notification(Box::new(NotificationEvent {
            peer: ctx.peer,
            session_id: self.session_id(ctx.peer.ip()),
            pdu_type: pdu.pdu_type(),
            version,
            principal: Lossless::new(principal),
            enterprise,
            agent_addr,
            trap_numbers: numbers,
            varbinds: pdu.varbinds().iter().take(max).map(record).collect(),
        })));
    }

    // -----------------------------------------------------------------------------------------
    // SNMPv3
    // -----------------------------------------------------------------------------------------

    fn usm_credential(
        &self,
        msg: &V3Message,
        usm: &UsmParams,
        data: &Bytes,
        proto: Option<AuthProtocol>,
    ) -> CapturedCredential {
        let secret = if msg.flags & flags::AUTH != 0 && !usm.auth_params.is_empty() {
            let mut zeroed = data.to_vec();
            if let Some(slot) = zeroed.get_mut(usm.auth_params_range.clone()) {
                slot.fill(0);
            }
            let t = hashcat_type(proto, usm.auth_params.len());
            CapturedSecret::ChallengeResponse {
                scheme: proto
                    .map(|p| p.scheme().to_owned())
                    .unwrap_or_else(|| format!("snmpv3-hmac-{}", usm.auth_params.len() * 8)),
                crackable: Some(crackable_line(
                    t,
                    msg.msg_id,
                    &zeroed,
                    &usm.engine_id,
                    &usm.auth_params,
                )),
                challenge: zeroed,
                response: usm.auth_params.to_vec(),
            }
        } else {
            CapturedSecret::None
        };
        CapturedCredential {
            mechanism: "usm".into(),
            username: Some(String::from_utf8_lossy(&usm.user).into_owned()),
            domain: Some(hex::encode(&usm.engine_id)),
            workstation: None,
            secret,
        }
    }

    fn emit_usm_credential(
        &self,
        ctx: &Ctx,
        cred: CapturedCredential,
        decision: AuthDecision,
        reason: Option<&str>,
    ) {
        self.emit(SnmpEvent::Credential(Box::new(CredentialEvent {
            conn: self.conn(ctx),
            credential: cred,
            decision,
            version: Version::V3,
            decided_by: "usm".into(),
            reason: reason.map(str::to_owned),
        })));
    }

    /// Sends a v3 report for `counter` (already incremented) at `level`.
    #[allow(clippy::too_many_arguments)]
    fn v3_report(
        &mut self,
        ctx: &mut Ctx,
        msg: &V3Message,
        usm: &UsmParams,
        user: Option<usize>,
        level: SecurityLevel,
        counter: StatCounter,
        request_id: Option<(i32, Bytes)>,
    ) -> Outcome {
        let v = Value::Counter32(self.stats.get(counter));
        let name = self.name_tlv(counter.oid().arcs());
        let value = v.encode(&self.persona.encoding.values);
        let vb = self.vb(&name, &value);
        let rid_tlv = match request_id {
            Some((rid, raw)) => match self.persona.encoding.echo.request_id {
                Echo::Raw => raw.to_vec(),
                Echo::Reencode => message::int_tlv(
                    i64::from(rid),
                    self.persona.encoding.integers.request_id,
                    self.persona.encoding.lengths.field,
                ),
            },
            None => {
                let rid = match self
                    .persona
                    .v3
                    .as_ref()
                    .map(|v| v.reports.request_id_when_unknown)
                {
                    Some(ReportRequestId::MsgId) => msg.msg_id,
                    _ => 0,
                };
                message::int_tlv(
                    i64::from(rid),
                    self.persona.encoding.integers.request_id,
                    self.persona.encoding.lengths.field,
                )
            }
        };
        let frame = Frame::V3 {
            stream: ctx.stream,
            msg_id_tlv: self.msg_id_tlv(msg),
            user,
            level,
            user_name: usm.user.clone(),
            context_name: Bytes::new(),
            context_engine_id: Bytes::new(),
        };
        let pdu = PduOut {
            gen_err_above: None,
            pdu_tag: PduType::Report.tag(),
            rid_tlv,
            error_status: 0,
            error_index: 0,
            varbinds: vec![vb],
            echo: Vec::new(),
            truncatable: None,
            access_refusal: false,
        };
        let Some(payload) = self.encode_frame(&frame, &pdu, &pdu.varbinds, 0, 0, ctx.now) else {
            return self.drop_with(DropReason::ReportSuppressed);
        };
        match self.dispatch(ctx, payload, 1, Class::Report) {
            Ok((bytes, _)) => Outcome::Report { counter, bytes },
            Err(r) => Outcome::Dropped { reason: r },
        }
    }

    fn msg_id_tlv(&self, msg: &V3Message) -> Vec<u8> {
        match self.persona.encoding.echo.msg_id {
            Echo::Raw => msg.msg_id_raw.to_vec(),
            Echo::Reencode => message::int_tlv(
                i64::from(msg.msg_id),
                self.persona.encoding.integers.v3_header,
                self.persona.encoding.lengths.field,
            ),
        }
    }

    fn handle_v3(&mut self, ctx: &mut Ctx, msg: V3Message, data: &Bytes) {
        if self.v3_inform_reply(ctx, &msg, data) {
            return;
        }
        let src = ctx.peer.ip();
        let level = SecurityLevel::from_flags(msg.flags);
        let user_bytes = msg.usm.as_ref().map(|u| u.user.clone());
        let plain_pdu = match &msg.data {
            ScopedData::Plain(s) => Some(s.pdu.clone()),
            ScopedData::Encrypted(_) | ScopedData::Unreadable => None,
        };
        self.track_request(
            src,
            plain_pdu.as_ref(),
            Some(msg.msg_id),
            None,
            user_bytes.as_deref(),
        );
        let features = msg.features.clone();
        let event = |this: &mut Self,
                     ctx: &Ctx,
                     pdu: Option<&AnyPdu>,
                     context: Option<&[u8]>,
                     outcome: Outcome| {
            this.request_event(
                ctx,
                Version::V3,
                None,
                user_bytes.as_deref(),
                Some(level),
                context,
                Some(msg.msg_id),
                pdu,
                &features,
                outcome,
            );
        };
        if !self.version_enabled(Version::V3) {
            self.stats.inc(StatCounter::SnmpInBadVersions);
            let o = self.drop_with(DropReason::UnsupportedVersion);
            event(self, ctx, plain_pdu.as_ref(), None, o);
            return;
        }
        if msg.flags & flags::PRIV != 0 && msg.flags & flags::AUTH == 0 {
            self.stats.inc(StatCounter::SnmpInvalidMsgs);
            let o = self.drop_with(DropReason::InvalidMsgFlags);
            event(self, ctx, plain_pdu.as_ref(), None, o);
            return;
        }
        if self
            .persona
            .v3
            .as_ref()
            .is_some_and(|v| v.enforce_header_ranges)
            && (msg.msg_max_size < 484 || msg.msg_id < 0)
        {
            self.stats
                .inc(if self.persona.counting.header_range_is_parse_error {
                    StatCounter::SnmpInAsnParseErrs
                } else {
                    StatCounter::SnmpInvalidMsgs
                });
            let o = self.drop_with(DropReason::InvalidHeader);
            event(self, ctx, plain_pdu.as_ref(), None, o);
            return;
        }
        let Some(usm) = msg.usm.clone().filter(|_| msg.security_model == 3) else {
            self.stats.inc(StatCounter::SnmpUnknownSecurityModels);
            let o = self.drop_with(DropReason::UnknownSecurityModel);
            event(self, ctx, plain_pdu.as_ref(), None, o);
            return;
        };
        let Some(v3desc) = self.persona.v3.clone() else {
            return;
        };
        let reports = v3desc.reports.clone();
        // RFC 3412 §7.2: never report on Response, Report or Trap class PDUs.
        // Of a damaged one, a PDU identifier that was read and names no request counts too.
        let confirmed = !matches!(
            plain_pdu.as_ref().map(AnyPdu::pdu_type),
            Some(PduType::Response | PduType::Report | PduType::TrapV1 | PduType::TrapV2)
        ) && msg.unreadable.pdu_tag.is_none_or(|tag| {
            matches!(
                PduType::from_tag(tag),
                Some(
                    PduType::Get
                        | PduType::GetNext
                        | PduType::Set
                        | PduType::GetBulk
                        | PduType::Inform
                )
            )
        });
        // With the privacy flag set the data is an encryptedPDU: nothing in it is read
        // before decryption, even if it happens to be in clear.
        let readable = plain_pdu
            .as_ref()
            .filter(|_| level != SecurityLevel::AuthPriv);
        let reportable = confirmed
            && (msg.flags & flags::REPORTABLE != 0
                || (reports.ignore_reportable_flag && readable.is_some()));
        let plain_rid = match readable {
            Some(AnyPdu::Standard(p)) => Some((p.request_id, p.request_id_raw.clone())),
            // Of a damaged scopedPDU, whatever was read before the damage.
            _ => msg
                .unreadable
                .request_id
                .clone()
                .filter(|_| level != SecurityLevel::AuthPriv),
        };
        // A trap is recorded here, whatever the security checks then make of it: its
        // sender, not this engine, is authoritative for it.
        let count_first = v3desc.count_unreportable_classes;
        let mut recorded = false;
        if let Some(pdu @ AnyPdu::Standard(p)) = &plain_pdu {
            if p.pdu_type == PduType::TrapV2 {
                self.notification(ctx, Version::V3, &usm.user, pdu);
                if !self.persona.counting.unexpected_pdus_are_unknown_handlers {
                    self.stats.inc(StatCounter::SnmpInTraps);
                }
                recorded = true;
            }
            let reason = match p.pdu_type {
                PduType::TrapV2 => Some(DropReason::Notification),
                PduType::Response | PduType::Report => Some(DropReason::UnexpectedPdu),
                _ => None,
            };
            if !count_first && let Some(reason) = reason {
                if self.persona.counting.unexpected_pdus_are_unknown_handlers {
                    self.stats.inc(StatCounter::SnmpUnknownPduHandlers);
                }
                let o = self.drop_with(reason);
                event(self, ctx, plain_pdu.as_ref(), None, o);
                return;
            }
        }
        let (engine_id, our_boots) = match &self.v3 {
            Some(v) => (v.engine_id.clone(), v.boots),
            None => return,
        };
        let report = |this: &mut Self,
                      ctx: &mut Ctx,
                      choice: ReportChoice,
                      counter: StatCounter,
                      user: Option<usize>,
                      lvl: SecurityLevel| {
            this.stats.inc(counter);
            let o = if choice == ReportChoice::Report && reportable {
                this.v3_report(ctx, &msg, &usm, user, lvl, counter, plain_rid.clone())
            } else {
                this.drop_with(DropReason::ReportSuppressed)
            };
            event(this, ctx, plain_pdu.as_ref(), None, o);
        };
        // Privacy parameters that cannot be used are judged before anything else.
        let length_first = reports.priv_params_length_first
            && level == SecurityLevel::AuthPriv
            && usm.priv_params.len() != 8;
        if msg.bad_priv_params || length_first {
            if !usm.user.is_empty() {
                let cred = self.usm_credential(&msg, &usm, data, None);
                self.emit_usm_credential(ctx, cred, AuthDecision::Reject, Some("bad_priv_params"));
            }
            self.stats.inc(StatCounter::UsmStatsDecryptionErrors);
            // Nothing of the PDU was read: only the flag can ask for the report.
            let o = if reports.decryption_error == ReportChoice::Report
                && confirmed
                && msg.flags & flags::REPORTABLE != 0
            {
                self.v3_report(
                    ctx,
                    &msg,
                    &usm,
                    None,
                    SecurityLevel::NoAuthNoPriv,
                    StatCounter::UsmStatsDecryptionErrors,
                    None,
                )
            } else {
                self.drop_with(DropReason::ReportSuppressed)
            };
            event(self, ctx, None, None, o);
            return;
        }
        // Step 3: engine id.
        if usm.engine_id.as_ref() != engine_id.as_slice() {
            if !usm.user.is_empty() || level > SecurityLevel::NoAuthNoPriv {
                let cred = self.usm_credential(&msg, &usm, data, None);
                self.emit_usm_credential(
                    ctx,
                    cred,
                    AuthDecision::Reject,
                    Some("unknown_engine_id"),
                );
            }
            report(
                self,
                ctx,
                reports.unknown_engine_id,
                StatCounter::UsmStatsUnknownEngineIds,
                None,
                SecurityLevel::NoAuthNoPriv,
            );
            return;
        }
        // Step 4: user.
        let user_idx = self
            .v3
            .as_ref()
            .and_then(|v| v.users.iter().position(|u| u.name == usm.user.as_ref()));
        let Some(ui) = user_idx else {
            let cred = self.usm_credential(&msg, &usm, data, None);
            self.emit_usm_credential(ctx, cred, AuthDecision::Reject, Some("unknown_user"));
            report(
                self,
                ctx,
                reports.unknown_user,
                StatCounter::UsmStatsUnknownUserNames,
                None,
                SecurityLevel::NoAuthNoPriv,
            );
            return;
        };
        let (auth, privacy, min_level, read_view, write_view) =
            match self.v3.as_ref().and_then(|v| v.users.get(ui)) {
                Some(u) => (
                    u.auth.as_ref().map(|(p, k)| (*p, k.clone())),
                    u.privacy.as_ref().map(|(p, k)| (*p, k.clone())),
                    u.min_level,
                    u.read_view,
                    u.write_view,
                ),
                None => return,
            };
        let auth_proto = auth.as_ref().map(|(p, _)| *p);
        // Step 5: security level supported by the user.
        if (level >= SecurityLevel::AuthNoPriv && auth.is_none())
            || (level == SecurityLevel::AuthPriv && privacy.is_none())
        {
            let cred = self.usm_credential(&msg, &usm, data, auth_proto);
            self.emit_usm_credential(ctx, cred, AuthDecision::Reject, Some("unsupported_level"));
            report(
                self,
                ctx,
                reports.unsupported_level,
                StatCounter::UsmStatsUnsupportedSecLevels,
                None,
                SecurityLevel::NoAuthNoPriv,
            );
            return;
        }
        // Step 6: authentication.
        if level >= SecurityLevel::AuthNoPriv {
            let (proto, key) = match &auth {
                Some((p, k)) => (*p, k.clone()),
                None => return,
            };
            let mut zeroed = data.to_vec();
            if let Some(slot) = zeroed.get_mut(usm.auth_params_range.clone()) {
                slot.fill(0);
            }
            let ok = key
                .as_ref()
                .is_some_and(|k| usm::verify_digest(proto, k, &zeroed, &usm.auth_params));
            let cred = self.usm_credential(&msg, &usm, data, Some(proto));
            if !ok {
                self.emit_usm_credential(ctx, cred, AuthDecision::Reject, Some("wrong_digest"));
                report(
                    self,
                    ctx,
                    reports.wrong_digest,
                    StatCounter::UsmStatsWrongDigests,
                    None,
                    SecurityLevel::NoAuthNoPriv,
                );
                return;
            }
            self.emit_usm_credential(
                ctx,
                cred,
                AuthDecision::Accept {
                    principal: String::from_utf8_lossy(&usm.user).into_owned(),
                },
                None,
            );
            // Step 7: timeliness (RFC 3414 §3.2 7a, authoritative receiver).
            let our_time = i64::from(self.engine_time(ctx.now));
            let window = i64::from(v3desc.time_window_secs);
            let out_of_window = our_boots == 0x7FFF_FFFF
                || i64::from(usm.boots) != i64::from(our_boots)
                || (i64::from(usm.time) - our_time).abs() > window;
            if out_of_window {
                let lvl = reports
                    .not_in_time_window_level
                    .min(SecurityLevel::AuthNoPriv);
                report(
                    self,
                    ctx,
                    reports.not_in_time_window,
                    StatCounter::UsmStatsNotInTimeWindows,
                    (lvl >= SecurityLevel::AuthNoPriv).then_some(ui),
                    lvl,
                );
                return;
            }
        } else if !usm.user.is_empty() {
            // A known user at noAuthNoPriv: the user name is the whole credential.
            let cred = self.usm_credential(&msg, &usm, data, None);
            if level >= min_level {
                let principal = String::from_utf8_lossy(&usm.user).into_owned();
                self.emit_usm_credential(ctx, cred, AuthDecision::Accept { principal }, None);
            } else {
                self.emit_usm_credential(
                    ctx,
                    cred,
                    AuthDecision::Reject,
                    Some("below_minimum_level"),
                );
            }
        }
        // Step 8: privacy.
        let scoped = match &msg.data {
            ScopedData::Unreadable => {
                self.stats.inc(StatCounter::SnmpInAsnParseErrs);
                let o = self.drop_with(DropReason::Malformed);
                event(self, ctx, None, None, o);
                return;
            }
            ScopedData::Plain(s) => {
                if level == SecurityLevel::AuthPriv {
                    // privFlag set but plaintext data: a decryption error.
                    report(
                        self,
                        ctx,
                        reports.decryption_error,
                        StatCounter::UsmStatsDecryptionErrors,
                        None,
                        SecurityLevel::NoAuthNoPriv,
                    );
                    return;
                }
                s.clone()
            }
            ScopedData::Encrypted(ct) => {
                let decrypted = match (&privacy, level) {
                    (Some((proto, Some(key))), SecurityLevel::AuthPriv) => usm::decrypt(
                        *proto,
                        key,
                        usm.boots as u32,
                        usm.time as u32,
                        &usm.priv_params,
                        ct,
                    )
                    .ok(),
                    _ => None,
                };
                // Nothing to decrypt is a decryption error; a payload that decrypts to
                // something else than a scopedPDU may be treated differently.
                let decrypted = decrypted.filter(|_| !ct.is_empty());
                let garbled = decrypted.is_some();
                let choice = match reports.garbled_plaintext {
                    Some(c) if garbled => c,
                    _ => reports.decryption_error,
                };
                let parsed = decrypted.and_then(|pt| {
                    let pt = Bytes::from(pt);
                    let (r, _anoms, _partial) = message::decode_scoped_pdu(
                        &pt,
                        &self.persona.decoding,
                        self.persona.limits.max_varbinds,
                    );
                    r.ok()
                });
                match parsed {
                    Some(s) => s,
                    None if garbled && reports.garbled_plaintext == Some(ReportChoice::Silence) => {
                        self.stats.inc(StatCounter::SnmpInAsnParseErrs);
                        let o = self.drop_with(DropReason::ReportSuppressed);
                        event(self, ctx, None, None, o);
                        return;
                    }
                    None => {
                        report(
                            self,
                            ctx,
                            choice,
                            StatCounter::UsmStatsDecryptionErrors,
                            None,
                            SecurityLevel::NoAuthNoPriv,
                        );
                        return;
                    }
                }
            }
        };
        let pdu = scoped.pdu.clone();
        if msg.data_is_encrypted() {
            self.track_request(src, Some(&pdu), None, None, None);
        }
        let ctx_name = scoped.context_name.clone();
        let event2 = |this: &mut Self, ctx: &Ctx, outcome: Outcome| {
            this.request_event(
                ctx,
                Version::V3,
                None,
                user_bytes.as_deref(),
                Some(level),
                Some(&ctx_name),
                Some(msg.msg_id),
                Some(&pdu),
                &features,
                outcome,
            );
        };
        let p = match &pdu {
            AnyPdu::Standard(p) => p.clone(),
            AnyPdu::TrapV1(_) => {
                let o = self.drop_with(DropReason::UnexpectedPdu);
                event2(self, ctx, o);
                return;
            }
        };
        if self.persona.counting.unexpected_pdus_are_unknown_handlers
            && matches!(
                p.pdu_type,
                PduType::Response | PduType::Report | PduType::TrapV2 | PduType::Inform
            )
        {
            self.stats.inc(StatCounter::SnmpUnknownPduHandlers);
        }
        if matches!(
            p.pdu_type,
            PduType::Response | PduType::Report | PduType::TrapV2
        ) {
            let reason = if p.pdu_type == PduType::TrapV2 {
                if !recorded {
                    self.notification(ctx, Version::V3, &usm.user, &pdu);
                }
                DropReason::Notification
            } else {
                DropReason::UnexpectedPdu
            };
            let o = self.drop_with(reason);
            event2(self, ctx, o);
            return;
        }
        let rid = Some((p.request_id, p.request_id_raw.clone()));
        let rep_level = SecurityLevel::NoAuthNoPriv;
        // Context engine id and context name.
        let ce_ok = v3desc.accept_any_context_engine_id
            || scoped.context_engine_id.as_ref() == engine_id.as_slice()
            || (scoped.context_engine_id.is_empty() && v3desc.accept_empty_context_engine_id);
        if !ce_ok {
            self.stats.inc(StatCounter::SnmpUnknownPduHandlers);
            let o = if reports.unknown_context_engine == ReportChoice::Report && reportable {
                self.v3_report(
                    ctx,
                    &msg,
                    &usm,
                    None,
                    rep_level,
                    StatCounter::SnmpUnknownPduHandlers,
                    rid,
                )
            } else {
                self.drop_with(DropReason::ReportSuppressed)
            };
            event2(self, ctx, o);
            return;
        }
        let named = scoped.context_name.as_ref();
        let named = if v3desc.context_name_ends_at_nul {
            named.split(|&b| b == 0).next().unwrap_or_default()
        } else {
            named
        };
        let known_context = self
            .v3
            .as_ref()
            .is_some_and(|v| v.contexts.iter().any(|c| c.as_slice() == named));
        if !known_context {
            self.stats.inc(StatCounter::SnmpUnknownContexts);
            let o = if reports.unknown_context == ReportChoice::Report && reportable {
                self.v3_report(
                    ctx,
                    &msg,
                    &usm,
                    None,
                    rep_level,
                    StatCounter::SnmpUnknownContexts,
                    rid,
                )
            } else {
                self.drop_with(DropReason::ReportSuppressed)
            };
            event2(self, ctx, o);
            return;
        }
        let frame = Frame::V3 {
            stream: ctx.stream,
            msg_id_tlv: self.msg_id_tlv(&msg),
            user: Some(ui),
            level,
            user_name: usm.user.clone(),
            context_name: scoped.context_name.clone(),
            context_engine_id: if v3desc.echo_context_engine_id {
                scoped.context_engine_id.clone()
            } else {
                Bytes::new()
            },
        };
        let echo = self.echo_varbinds(&p.varbinds);
        let rid_tlv = self.rid_tlv(&p);
        let req_max = usize::try_from(msg.msg_max_size.max(484)).unwrap_or(484);
        let limit = self.message_limit(ctx.stream).min(req_max);
        // VACM: level below the user's minimum.
        if level < min_level {
            match v3desc.access_denied {
                AccessDenied::Silence => {
                    let o = self.drop_with(DropReason::AccessDenied);
                    event2(self, ctx, o);
                }
                AccessDenied::Respond {
                    error_status,
                    keep_error_index,
                } => {
                    let pdu_out = PduOut {
                        gen_err_above: None,
                        pdu_tag: PduType::Response.tag(),
                        rid_tlv,
                        error_status,
                        error_index: if keep_error_index { p.error_index } else { 0 },
                        varbinds: echo.clone(),
                        echo,
                        truncatable: None,
                        access_refusal: true,
                    };
                    let (o, _) =
                        self.respond(ctx, &frame, pdu_out, Version::V3, limit, Class::Response);
                    event2(self, ctx, o);
                }
            }
            return;
        }
        let grant = Grant {
            access: if write_view.is_some() {
                Access::ReadWrite
            } else {
                Access::ReadOnly
            },
            read_view,
            write_view,
        };
        let (result, class) = match p.pdu_type {
            PduType::Inform => {
                self.notification(ctx, Version::V3, &usm.user, &pdu);
                if self.persona.notifications.inform == InformHandling::Silence {
                    let o = self.drop_with(DropReason::Notification);
                    event2(self, ctx, o);
                    return;
                }
                (
                    OpResult {
                        error_status: 0,
                        error_index: 0,
                        varbinds: echo.clone(),
                        names: Vec::new(),
                        reached_end: false,
                        bulk: None,
                    },
                    Class::Response,
                )
            }
            PduType::Set => {
                self.count_set_request(grant.access, p.varbinds.len());
                let (r, accepted) = self.op_set(&p, Version::V3, grant, ctx);
                self.emit(SnmpEvent::Set(Box::new(SetEvent {
                    peer: ctx.peer,
                    session_id: self.session_id(src),
                    version: Version::V3,
                    principal: Lossless::new(&usm.user),
                    varbinds: p.varbinds.iter().map(record).collect(),
                    accepted,
                    error_status: r.error_status,
                    error_index: r.error_index,
                })));
                (r, Class::Set)
            }
            _ => match self.read_op(&p, Version::V3, read_view, ctx, limit) {
                Ok(r) => (r, Class::Response),
                Err(o) => {
                    event2(self, ctx, o);
                    return;
                }
            },
        };
        let names = result.names.clone();
        let reached_end = result.reached_end;
        let gen_err = self.persona.errors.bulk.over_msg_max_size == BulkOverflow::GenErr;
        let pdu_out = PduOut {
            gen_err_above: result.bulk.and(gen_err.then_some(req_max)),
            pdu_tag: PduType::Response.tag(),
            rid_tlv,
            error_status: result.error_status,
            error_index: result.error_index,
            varbinds: result.varbinds,
            echo,
            truncatable: result.bulk,
            access_refusal: false,
        };
        let (o, count) = self.respond(ctx, &frame, pdu_out, Version::V3, limit, class);
        let returned: Vec<Oid> = names.into_iter().take(count).collect();
        self.track_response(src, &returned, reached_end);
        event2(self, ctx, o);
    }

    // -----------------------------------------------------------------------------------------
    // Persona review
    // -----------------------------------------------------------------------------------------

    /// Instances whose answer to the smallest possible get request exceeds the
    /// amplification cap (at most `max` findings). Dynamic instances are evaluated now.
    pub fn amplification_report(&mut self, max: usize) -> Vec<AmplificationWarning> {
        let rules = self.persona.encoding.lengths;
        let community_len = self
            .communities
            .iter()
            .map(|c| c.bytes.len())
            .min()
            .unwrap_or(1);
        let mut out = Vec::new();
        let now = self.env.monotonic();
        let src = IpAddr::from([0u8, 0, 0, 0]);
        for i in 0..self.store.len() {
            if out.len() >= max {
                break;
            }
            let Some(oid) = self.store.at(i).map(|r| r.oid.to_vec()) else {
                continue;
            };
            let Some((value, _)) = self.value_tlv(i, src, now) else {
                continue;
            };
            let name = ber::framed_len(oid.len().max(1) + 2, ber::LengthForm::Minimal);
            let req_vb = ber::framed_len(name + 2, ber::LengthForm::Minimal);
            let req_pdu = message::pdu_len(9, req_vb, &rules);
            let req = message::community_message_len(3, community_len, req_pdu, &rules);
            let resp_vb = ber::framed_len(name + value.len(), rules.varbind);
            let resp_pdu = message::pdu_len(9, resp_vb, &rules);
            let resp = message::community_message_len(3, community_len, resp_pdu, &rules);
            let cap = self.amplification_cap(req);
            if resp > cap {
                out.push(AmplificationWarning {
                    oid: Oid::from(oid),
                    request_bytes: req,
                    response_bytes: resp,
                    cap_bytes: cap,
                });
            }
        }
        out
    }
}

impl V3Message {
    fn data_is_encrypted(&self) -> bool {
        matches!(self.data, ScopedData::Encrypted(_))
    }
}
