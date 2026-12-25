//! The connection engine: read loop, dispatch, and every implemented command.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use rsh_base::{AuthDecision, BoxedIo, CapturedCredential, CapturedSecret, ConnInfo, Env};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::Instant;

use crate::events::{
    AnomalyKind, Arg, AuthForm, ClientInfoSource, EndReason, Outcome, RedisEvent, RedisEventKind,
};
use crate::handler::{PersistMeta, PersistOutcome, RedisHandler};
use crate::hash_value::{HashValue, Rewrite};
use crate::keyspace::{Slot, Stored, View, glob_match, unix_ms};
use crate::persona::{CommandSpec, ConfigParam, IntSpec, RedisPersona, ReplySpec, StatsKind};
use crate::rdb::{self, RdbHeader};
use crate::resp::{self, ProtoError, Value};
use crate::state::CachedScript;
use crate::template::Template;
use crate::{RedisSummary, SERVICE};

mod acl;
mod bits;
mod block;
mod core;
mod dumpcmd;
mod extra;
mod geo;
mod groups;
mod hashfields;
mod hll;
mod list;
mod object;
mod repl;
mod script;
mod secrets;
mod server;
mod slowlog;
mod stream;
mod watch;
mod zset;
pub(crate) use groups::GroupRead;

/// A reply: a value encoded for the session's protocol, or exact bytes.
#[derive(Clone, Debug)]
pub(crate) enum Reply {
    V(Value),
    Raw(Vec<u8>),
}

impl Reply {
    fn error_text(&self) -> Option<String> {
        match self {
            Reply::V(Value::Error(t) | Value::BulkError(t)) => {
                Some(String::from_utf8_lossy(t).into_owned())
            }
            Reply::Raw(b) if b.first() == Some(&b'-') => {
                let line = b.split(|&c| c == b'\r').next().unwrap_or(&[]);
                Some(String::from_utf8_lossy(line.get(1..).unwrap_or(&[])).into_owned())
            }
            _ => None,
        }
    }
}

fn int(n: i64) -> Reply {
    Reply::V(Value::Integer(n))
}

fn count(n: usize) -> Reply {
    int(i64::try_from(n).unwrap_or(i64::MAX))
}

fn bulk(b: Bytes) -> Reply {
    Reply::V(Value::Bulk(b))
}

fn null() -> Reply {
    Reply::V(Value::Null)
}

fn opt_bulk(b: Option<Bytes>) -> Value {
    b.map_or(Value::Null, Value::Bulk)
}

/// The least the replies take on the wire.
fn payload_len(replies: &[Reply]) -> usize {
    replies.iter().fold(0usize, |n, r| {
        n.saturating_add(match r {
            Reply::V(v) => v.payload_len(),
            Reply::Raw(b) => b.len(),
        })
    })
}

/// The values of `items` until together they pass `max` bytes: enough for the output limit to
/// refuse the reply without holding all of it.
fn up_to<T>(items: impl Iterator<Item = T>, max: usize, len: impl Fn(&T) -> usize) -> Vec<T> {
    let mut held = 0usize;
    let mut out = Vec::new();
    for item in items {
        held = held.saturating_add(len(&item));
        out.push(item);
        if held > max {
            break;
        }
    }
    out
}

/// Distinct patterns of one `CONFIG GET` that are matched against the parameters.
const MAX_CONFIG_PATTERNS: usize = 1024;
/// Test builds count the elements a set or hash write looks at, so that its cost can be
/// asserted without timing anything.
#[cfg(test)]
mod steps {
    use std::cell::Cell;

    thread_local! {
        static SEEN: Cell<u64> = const { Cell::new(0) };
    }

    pub(super) fn add() {
        SEEN.with(|s| s.set(s.get().saturating_add(1)));
    }

    pub(super) fn take() -> u64 {
        SEEN.with(Cell::take)
    }
}

/// One element of a set or hash was looked at.
pub(super) fn visited() {
    #[cfg(test)]
    steps::add();
}

/// Finds keys in a list: by scanning it for a few look-ups, through an index for many, so that
/// one command does not compare every argument with every element.
struct Finder(Option<HashMap<Bytes, usize>>);

impl Finder {
    fn new<'k>(keys: impl Iterator<Item = &'k Bytes>, lookups: usize) -> Self {
        Self((lookups > 16).then(|| {
            keys.inspect(|_| visited())
                .cloned()
                .enumerate()
                .map(|(i, k)| (k, i))
                .collect()
        }))
    }

    fn find<'k>(&self, mut keys: impl Iterator<Item = &'k Bytes>, key: &[u8]) -> Option<usize> {
        match &self.0 {
            Some(index) => {
                visited();
                index.get(key).copied()
            }
            None => keys.position(|k| {
                visited();
                k[..] == *key
            }),
        }
    }

    /// `key` was appended at `at`.
    fn appended(&mut self, key: &Bytes, at: usize) {
        if let Some(index) = &mut self.0 {
            index.insert(key.clone(), at);
        }
    }
}

/// The result of one command.
struct Done {
    replies: Vec<Reply>,
    outcome: Outcome,
    end: Option<EndReason>,
    miss: bool,
}

impl Done {
    fn reply(r: Reply) -> Self {
        let outcome = r
            .error_text()
            .map_or(Outcome::Answered, |text| Outcome::Error { text });
        Self {
            replies: vec![r],
            outcome,
            end: None,
            miss: false,
        }
    }

    fn many(replies: Vec<Reply>) -> Self {
        Self {
            replies,
            outcome: Outcome::Answered,
            end: None,
            miss: false,
        }
    }

    fn recorded(r: Reply) -> Self {
        Self {
            outcome: Outcome::Recorded,
            ..Self::reply(r)
        }
    }

    fn closing(mut self, reason: EndReason) -> Self {
        self.end = Some(reason);
        self
    }
}

/// Keyspace failures, turned into persona replies outside the store lock.
enum KErr {
    WrongType,
    NotInteger,
    /// An increment that leaves the range of a 64-bit integer.
    Overflow,
    /// An expiry beyond the range.
    Expire,
    Full,
}

enum Change {
    Keep,
    Delete,
    Set(Slot),
}

type Vars = Vec<(&'static str, String)>;

/// A typed value and its expiry, or nothing.
type Typed<T> = Result<Option<(T, Option<u64>)>, KErr>;

#[derive(Default)]
struct Stats {
    commands: u64,
    credentials: u64,
    inline: u64,
    pipelined: u64,
    misses: u64,
    errors: u64,
    abuse: u64,
    bytes_in: u64,
    bytes_out: u64,
    peak: usize,
}

fn lossy(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// Bytes as template text: valid UTF-8 kept, every other byte mapped to a private-use
/// character that [`crate::persona::unraw`] turns back into the byte, so replies echo
/// attacker bytes exactly.
pub(crate) fn raw_text(b: &[u8]) -> String {
    let mut out = String::with_capacity(b.len());
    for chunk in b.utf8_chunks() {
        out.push_str(chunk.valid());
        for &x in chunk.invalid() {
            out.push(char::from_u32(0xE000 + u32::from(x)).unwrap_or('?'));
        }
    }
    out
}

/// At most `n` bytes of template text, counted as the bytes they stand for.
fn clip_raw(s: &str, n: usize) -> String {
    let b = crate::persona::unraw(s);
    if b.len() <= n {
        return s.to_owned();
    }
    raw_text(b.get(..n).unwrap_or(&[]))
}

/// Redis `sdscatrepr`: the argument quoted, with C escapes for everything not printable.
fn repr(b: &[u8]) -> String {
    let mut s = String::from("\"");
    for &c in b {
        match c {
            b'\\' => s.push_str("\\\\"),
            b'"' => s.push_str("\\\""),
            b'\n' => s.push_str("\\n"),
            b'\r' => s.push_str("\\r"),
            b'\t' => s.push_str("\\t"),
            0x07 => s.push_str("\\a"),
            0x08 => s.push_str("\\b"),
            0x20..=0x7e => s.push(char::from(c)),
            _ => s.push_str(&format!("\\x{c:02x}")),
        }
    }
    s.push('"');
    s
}

fn has_flag(flags: &[String], f: &str) -> bool {
    flags.iter().any(|x| x.eq_ignore_ascii_case(f))
}

fn upper(b: &[u8]) -> String {
    String::from_utf8_lossy(b).to_ascii_uppercase()
}

fn arg(args: &[Bytes], i: usize) -> &[u8] {
    args.get(i).map_or(&[][..], |b| &b[..])
}

/// Strict decimal integer, as the server parses numbers: optional `-`, no leading zeros.
fn parse_int(b: &[u8]) -> Option<i64> {
    if b.is_empty() || b.len() > 20 {
        return None;
    }
    let s = std::str::from_utf8(b).ok()?;
    let v: i64 = s.parse().ok()?;
    (v.to_string() == s).then_some(v)
}

fn human_bytes(n: u64) -> String {
    #[allow(clippy::cast_precision_loss)]
    let f = n as f64;
    if n < 1024 {
        format!("{n}B")
    } else if n < 1024 * 1024 {
        format!("{:.2}K", f / 1024.0)
    } else if n < 1024 * 1024 * 1024 {
        format!("{:.2}M", f / (1024.0 * 1024.0))
    } else {
        format!("{:.2}G", f / (1024.0 * 1024.0 * 1024.0))
    }
}

fn arity_ok(arity: i64, argc: usize) -> bool {
    let argc = i64::try_from(argc).unwrap_or(i64::MAX);
    if arity > 0 {
        argc == arity
    } else {
        argc >= arity.saturating_neg()
    }
}

/// Normalises `start..=stop` (negative from the end) over `len` items.
fn norm_range(start: i64, stop: i64, len: usize) -> Option<(usize, usize)> {
    let n = i64::try_from(len).ok()?;
    let s = if start < 0 {
        n.saturating_add(start).max(0)
    } else {
        start
    };
    let e = if stop < 0 {
        n.saturating_add(stop)
    } else {
        stop.min(n.saturating_sub(1))
    };
    if s > e || s >= n || e < 0 {
        return None;
    }
    Some((usize::try_from(s).ok()?, usize::try_from(e).ok()?))
}

async fn pause(d: Duration) {
    if !d.is_zero() {
        tokio::time::sleep(d).await;
    }
}

fn io_reason(e: &std::io::Error) -> EndReason {
    use std::io::ErrorKind::{BrokenPipe, ConnectionAborted, ConnectionReset, UnexpectedEof};
    match e.kind() {
        UnexpectedEof | ConnectionReset | ConnectionAborted | BrokenPipe => EndReason::ClientClosed,
        _ => EndReason::Io {
            message: e.to_string(),
        },
    }
}

/// One secret of a command line that a credential event reports.
struct Reportable {
    /// Index among the arguments after the command name.
    at: usize,
    /// Where it stands in that argument; `None`: all of it.
    part: Option<std::ops::Range<usize>>,
    value: secrets::Value,
    user: Option<Bytes>,
    via: String,
    login: bool,
}

/// The secrets of `argv` that are reported as credentials: the first `max`. Events cut
/// these and nothing else.
fn reportable(argv: &[Bytes], max: usize) -> Vec<Reportable> {
    secrets::find(argv)
        .into_iter()
        .flat_map(|s| {
            let secrets::Secret {
                at,
                user,
                values,
                via,
                login,
            } = s;
            values.into_iter().map(move |(value, part)| Reportable {
                at,
                part,
                value,
                user: user.clone(),
                via: via.clone(),
                login,
            })
        })
        .take(max)
        .collect()
}

/// What events show in place of an argument that holds reported secrets.
struct Mask {
    /// Held so that its address stands for it.
    original: Bytes,
    /// Where the secrets stand in it; `None`: all of it.
    parts: Vec<Option<std::ops::Range<usize>>>,
    shown: Bytes,
}

/// An argument by its place in memory.
fn place(b: &[u8]) -> (usize, usize) {
    (b.as_ptr() as usize, b.len())
}

/// `arg` with `parts` (`None`: all of it) replaced by [`crate::events::REDACTED`].
fn masked(arg: &[u8], parts: &[Option<std::ops::Range<usize>>]) -> Bytes {
    let mark = crate::events::REDACTED.as_bytes();
    let mut parts: Vec<_> = parts
        .iter()
        .map(|p| p.clone().unwrap_or(0..arg.len()))
        .collect();
    parts.sort_by_key(|r| (r.start, r.end));
    let mut out = Vec::new();
    let mut done = 0;
    for r in parts {
        if r.start < done || r.end > arg.len() || r.is_empty() {
            continue;
        }
        out.extend_from_slice(arg.get(done..r.start).unwrap_or_default());
        out.extend_from_slice(mark);
        done = r.end;
    }
    out.extend_from_slice(arg.get(done..).unwrap_or_default());
    out.into()
}

/// An error may quote the argument it refuses. When that is a secret that was reported,
/// the quoted secret is cut out of the text.
fn redact_outcome(
    outcome: Outcome,
    args: &[Bytes],
    masks: &HashMap<(usize, usize), Mask>,
) -> Outcome {
    let Outcome::Error { mut text } = outcome else {
        return outcome;
    };
    for mask in args.iter().filter_map(|a| masks.get(&place(a))) {
        let quoted = lossy(&mask.original);
        if quoted.is_empty() {
            continue;
        }
        // Redis quotes an argument whole, or its start.
        let start: String = quoted.chars().take(8).collect();
        for form in [format!("'{quoted}'"), quoted.clone(), format!("'{start}")] {
            if (form.len() >= 6 || form.starts_with('\'')) && text.contains(&form) {
                let open = if form.starts_with('\'') { "'" } else { "" };
                let close = if form.ends_with('\'') && form.len() > 1 {
                    "'"
                } else {
                    ""
                };
                text = text.replace(&form, &format!("{open}{}{close}", crate::events::REDACTED));
            }
        }
    }
    Outcome::Error { text }
}

/// Commands that run immediately inside `MULTI` instead of being queued.
const MULTI_IMMEDIATE: &[&str] = &["exec", "discard", "multi", "quit", "reset"];

/// Distinct command names the statistics track (more than any command table has).
const STATS_MAX_NAMES: usize = 4096;

/// Highest value of the bucket holding `v` in a latency histogram of `digits` significant
/// decimal digits and unit 1 (the value a percentile reports).
fn hdr_highest(v: u64, digits: u32) -> u64 {
    let largest = 10u64.saturating_pow(digits.min(5)).saturating_mul(2);
    // Sub-bucket count: the power of two at or above `largest`.
    let sbc_mag = 64 - (largest.saturating_sub(1)).leading_zeros();
    let mask = (1u64 << sbc_mag.min(62)) - 1;
    let pow2ceiling = 64 - (v | mask).leading_zeros();
    let bucket = pow2ceiling.saturating_sub(sbc_mag);
    let lowest = (v >> bucket) << bucket;
    lowest.saturating_add((1u64 << bucket.min(62)) - 1)
}

pub(crate) struct Session {
    /// Value bytes copied or scanned since this connection last let others run.
    worked: AtomicUsize,
    io: BoxedIo,
    conn: ConnInfo,
    p: Arc<RedisPersona>,
    h: Arc<dyn RedisHandler>,
    env: Arc<dyn Env>,
    buf: BytesMut,
    rbuf: Vec<u8>,
    out: Vec<u8>,
    /// Why replies can no longer be written (the client has gone, or does not read them).
    /// What it already sent is still run and recorded.
    unwritable: Option<EndReason>,
    started: Duration,
    deadline: Instant,
    seq: u64,
    proto: u8,
    authed: bool,
    user: Option<String>,
    principal: Option<String>,
    db: u32,
    client_id: u64,
    client_name: Option<Bytes>,
    lib_name: Option<Bytes>,
    lib_ver: Option<Bytes>,
    multi: Option<Vec<Vec<Bytes>>>,
    multi_dirty: bool,
    channels: BTreeSet<Bytes>,
    patterns: BTreeSet<Bytes>,
    shard: BTreeSet<Bytes>,
    monitor: bool,
    /// The arguments that hold a reported secret (the command being run and those of an open
    /// transaction), by their place.
    masks: HashMap<(usize, usize), Mask>,
    /// The login password of the command being run, reported by the login when it is carried
    /// out, with the argument that holds it.
    login: Vec<(Bytes, Reportable)>,
    /// The replica announced `REPLCONF capa eof` (diskless payloads).
    capa_eof: bool,
    /// The deadline the scripts of the transaction being run share.
    script_until: Option<Duration>,
    /// The replica announced `REPLCONF rdb-only 1` (no stream after the payload).
    rdb_only: bool,
    /// A full resynchronisation answered, its payload not sent yet.
    sync: Option<repl::Pending>,
    /// The connection is an attached replica.
    link: Option<repl::Link>,
    /// What the command being run streams to replicas.
    prop: server::Prop,
    /// Keys watched for the next `EXEC`.
    watches: watch::WatchSet,
    /// A blocking command waiting for data.
    blocked: Option<Box<block::Blocked>>,
    /// The port a replica announced (`REPLCONF listening-port`).
    replica_port: Option<u16>,
    /// Added to the next reply's pacing.
    extra_delay: Duration,
    /// What `CLIENT TRACKING` set.
    tracking: core::Tracking,
    st: Stats,
    /// Reads that delivered data.
    reads: u64,
    /// Reads that delivered at least one command.
    pipe_cnt: u64,
    /// Largest reply written so far.
    max_reply: u64,
    /// Largest reply written after the client model's peak reset.
    max_reply_late: u64,
    /// Peak-reset window `max_reply_late` belongs to.
    peak_window: u64,
    /// Monotonic time of the last read.
    last_read: Duration,
    /// The command being answered: raw request size, argument count and bytes, full name.
    cur_raw_len: usize,
    cur_argc: usize,
    cur_argv_mem: usize,
    /// While `EXEC` runs its queue: the number of queued commands and their argument bytes.
    exec_queue: Option<(usize, usize)>,
    /// A script runs its commands: none of them waits.
    in_script: bool,
    cur_cmd: String,
}

impl Session {
    pub(crate) fn new(
        io: BoxedIo,
        conn: ConnInfo,
        p: Arc<RedisPersona>,
        h: Arc<dyn RedisHandler>,
        env: Arc<dyn Env>,
    ) -> Self {
        let started = env.monotonic();
        let deadline = Instant::now() + Duration::from_secs(p.timeouts.session_secs);
        let counters = &h.store().counters;
        let n = counters
            .connections
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        counters.clients.fetch_add(1, Ordering::Relaxed);
        let client_id = p.dynamics.base_connections.saturating_add(n);
        let watches = watch::WatchSet::new(Arc::clone(&h));
        Self {
            worked: AtomicUsize::new(0),
            io,
            conn,
            h,
            env,
            buf: BytesMut::new(),
            rbuf: vec![0; 16 * 1024],
            out: Vec::new(),
            unwritable: None,
            started,
            deadline,
            seq: 0,
            proto: 2,
            authed: !p.auth.required,
            user: None,
            principal: None,
            db: 0,
            client_id,
            client_name: None,
            lib_name: None,
            lib_ver: None,
            multi: None,
            multi_dirty: false,
            channels: BTreeSet::new(),
            patterns: BTreeSet::new(),
            shard: BTreeSet::new(),
            monitor: false,
            masks: HashMap::new(),
            login: Vec::new(),
            capa_eof: false,
            script_until: None,
            rdb_only: false,
            sync: None,
            link: None,
            prop: server::Prop::default(),
            watches,
            blocked: None,
            replica_port: None,
            extra_delay: Duration::ZERO,
            tracking: core::Tracking::default(),
            st: Stats::default(),
            reads: 0,
            pipe_cnt: 0,
            max_reply: 0,
            max_reply_late: 0,
            peak_window: 0,
            last_read: started,
            cur_raw_len: 0,
            cur_argc: 0,
            cur_argv_mem: 0,
            exec_queue: None,
            in_script: false,
            cur_cmd: String::new(),
            p,
        }
    }

    pub(crate) async fn run(mut self) -> RedisSummary {
        self.emit(RedisEventKind::SessionStart {
            peer: self.conn.peer.to_string(),
            local: self.conn.local.to_string(),
        });
        // A password set in this scope (`CONFIG SET requirepass`, `ACL SETUSER default`)
        // guards new connections.
        if self.authed && self.default_guarded() {
            self.authed = false;
        }
        let end = self.main().await;
        self.h
            .store()
            .counters
            .clients
            .fetch_sub(1, Ordering::Relaxed);
        let _ = tokio::time::timeout(
            Duration::from_secs(self.p.timeouts.write_secs),
            self.io.shutdown(),
        )
        .await;
        tracing::debug!(peer = %self.conn.peer, reason = ?end, commands = self.st.commands, "redis session ended");
        self.emit(RedisEventKind::SessionEnd {
            reason: end.clone(),
        });
        RedisSummary {
            end_reason: end,
            protocol: self.proto,
            authenticated: self.authed && self.p.auth.required,
            user: self.user.clone(),
            principal: self.principal.clone(),
            client_name: self.client_name.as_deref().map(lossy),
            lib_name: self.lib_name.as_deref().map(lossy),
            lib_ver: self.lib_ver.as_deref().map(lossy),
            credentials: self.st.credentials,
            commands: self.st.commands,
            inline_commands: self.st.inline,
            pipelined_commands: self.st.pipelined,
            misses: self.st.misses,
            errors: self.st.errors,
            abuse_events: self.st.abuse,
            bytes_in: self.st.bytes_in,
            bytes_out: self.st.bytes_out,
            peak_buffered: self.st.peak,
            duration_ms: self.elapsed_ms(),
        }
    }

    fn elapsed_ms(&self) -> u64 {
        u64::try_from(
            self.env
                .monotonic()
                .saturating_sub(self.started)
                .as_millis(),
        )
        .unwrap_or(u64::MAX)
    }

    fn now_ms(&self) -> u64 {
        unix_ms(self.env.now())
    }

    fn emit(&mut self, kind: RedisEventKind) {
        if matches!(
            kind,
            RedisEventKind::Persistence { .. }
                | RedisEventKind::ConfigSet { .. }
                | RedisEventKind::ReplicationRequest { .. }
                | RedisEventKind::ModuleLoad { .. }
                | RedisEventKind::Script { .. }
                | RedisEventKind::Admin { .. }
                | RedisEventKind::Monitor
        ) {
            self.st.abuse = self.st.abuse.saturating_add(1);
        }
        let ev = self.event(kind);
        self.h.on_event(&self.conn, &ev);
    }

    fn event(&mut self, kind: RedisEventKind) -> RedisEvent {
        self.seq = self.seq.saturating_add(1);
        RedisEvent {
            seq: self.seq,
            elapsed_ms: self.elapsed_ms(),
            kind,
        }
    }

    /// Emits a `Credential` event: `false` when the handler could not keep it.
    fn emit_credential(&mut self, kind: RedisEventKind) -> bool {
        let ev = self.event(kind);
        self.h.on_credential(&self.conn, &ev)
    }

    fn anomaly(&mut self, kind: AnomalyKind, detail: impl Into<String>) {
        self.emit(RedisEventKind::Anomaly {
            kind,
            detail: detail.into(),
        });
    }

    /// An argument as events show it. The arguments of the command being run that carry a
    /// reported secret are recognised by their place in memory, and shown without it.
    fn rec(&self, b: &[u8]) -> Arg {
        let max = self.p.limits.max_recorded_arg;
        match self.masks.get(&place(b)) {
            Some(mask) => {
                let mut arg = Arg::new(&mask.shown, max);
                arg.len = b.len();
                arg.sha256 = None;
                arg
            }
            None => Arg::new(b, max),
        }
    }

    /// Reports the passwords a command line writes, before it is run: its events are cut of
    /// those whose credential the handler kept, and of nothing else. The connection's own
    /// login password is left to the login.
    fn report_written(&mut self, argv: &[Bytes]) {
        // The commands of an open transaction keep theirs until it ends.
        if self.multi.is_none() {
            self.masks.clear();
        }
        let (login, written): (Vec<_>, Vec<_>) = self
            .reportable(argv)
            .into_iter()
            .map(|r| {
                let argument = argv.get(r.at.saturating_add(1));
                (argument.cloned().unwrap_or_default(), r)
            })
            .partition(|(_, r)| r.login);
        self.login = login;
        let kept = self.report(written);
        self.mask(kept);
    }

    /// Cuts these places of arguments out of what events show.
    fn mask(&mut self, places: Vec<(Bytes, Option<std::ops::Range<usize>>)>) {
        let mut changed = HashSet::new();
        for (original, part) in places.into_iter().filter(|(a, _)| !a.is_empty()) {
            let key = place(&original);
            self.masks
                .entry(key)
                .or_insert_with(|| Mask {
                    original,
                    parts: Vec::new(),
                    shown: Bytes::new(),
                })
                .parts
                .push(part);
            changed.insert(key);
        }
        for key in changed {
            if let Some(mask) = self.masks.get_mut(&key) {
                mask.shown = masked(&mask.original, &mask.parts);
            }
        }
    }

    /// The secrets this command reports. An `EVALSHA` passes arguments to a script seen
    /// before: what the script does with them is read in its body.
    fn reportable(&self, argv: &[Bytes]) -> Vec<Reportable> {
        let max = self.p.limits.max_recorded_args;
        let mut found = reportable(argv, max);
        let by_sha = argv.first().is_some_and(|c| {
            c.eq_ignore_ascii_case(b"evalsha") || c.eq_ignore_ascii_case(b"evalsha_ro")
        });
        let body = argv
            .get(1)
            .filter(|_| by_sha)
            .and_then(|sha| self.cached_script(&lossy(sha).to_ascii_lowercase()));
        if let Some(body) = body {
            let mut script = vec![Bytes::from_static(b"EVAL"), body];
            script.extend(argv.iter().skip(2).cloned());
            // Only what the arguments carry: the body's own literals were reported with it.
            found.extend(reportable(&script, max).into_iter().filter(|r| r.at >= 2));
        }
        found
    }

    /// Arguments of a command (`argv` without the name) as recorded in events: the reported
    /// secrets are cut, the credential itself being in the `Credential` event.
    fn rec_cmd_args(&self, argv: &[Bytes]) -> Vec<Arg> {
        self.rec_all(argv.get(1..).unwrap_or(&[]))
    }

    fn rec_all(&self, args: &[Bytes]) -> Vec<Arg> {
        args.iter()
            .take(self.p.limits.max_recorded_args)
            .map(|a| self.rec(a))
            .collect()
    }

    // ----------------------------------------------------------------------------------------
    // Templates and replies
    // ----------------------------------------------------------------------------------------

    fn uptime_secs(&self) -> u64 {
        let since = self.now_ms().saturating_sub(self.h.store().started_ms()) / 1000;
        self.p.dynamics.uptime_offset_secs.saturating_add(since)
    }

    fn total_keys(&self) -> u64 {
        let dbs = self.p.server.databases;
        let n: usize = self.view(|v| (0..dbs).map(|d| v.keys(d).len()).sum());
        u64::try_from(n).unwrap_or(u64::MAX)
    }

    fn used_memory(&self) -> u64 {
        let d = &self.p.dynamics;
        d.base_memory
            .saturating_add(d.memory_per_key.saturating_mul(self.total_keys()))
    }

    fn random_text(&self, n: usize, digits: bool) -> String {
        let n = n.min(64);
        let mut b = vec![0u8; n];
        self.env.fill_random(&mut b);
        if digits {
            b.iter().map(|x| char::from(b'0' + x % 10)).collect()
        } else {
            let mut s = hex::encode(&b);
            s.truncate(n);
            s
        }
    }

    fn lookup(&self, vars: &[(&str, String)], name: &str, a: Option<usize>) -> Option<String> {
        let v = self.lookup_raw(vars, name, a)?;
        Some(match a {
            Some(n) if !matches!(name, "rand_hex" | "rand_digits" | "rand_int") => clip_raw(&v, n),
            _ => v,
        })
    }

    fn now_us(&self) -> u64 {
        u64::try_from(
            self.env
                .now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_micros(),
        )
        .unwrap_or(u64::MAX)
    }

    fn rand_u64(&self) -> u64 {
        u64::from_le_bytes(rsh_base::random_array::<8>(self.env.as_ref()))
    }

    fn dyn_value(&self, name: &str) -> Option<String> {
        let d = self.p.dynamic_values.iter().find(|d| d.name == name)?;
        let store = self.h.store();
        let c = &store.counters;
        let secs = self.now_ms().saturating_sub(store.started_ms()) / 1000;
        let keys = if d.per_key > 0 { self.total_keys() } else { 0 };
        let jitter = if d.jitter > 0 {
            self.rand_u64() % d.jitter.saturating_add(1)
        } else {
            0
        };
        let v = i128::from(d.base)
            + i128::from(d.per_second) * i128::from(secs)
            + i128::from(d.per_command) * i128::from(c.commands.load(Ordering::Relaxed))
            + i128::from(d.per_connection) * i128::from(c.connections.load(Ordering::Relaxed))
            + i128::from(d.per_key) * i128::from(keys)
            + i128::from(jitter)
            + if d.from_start {
                i128::from(self.start_secs())
            } else {
                0
            };
        Some(if d.human {
            human_bytes(u64::try_from(v.max(0)).unwrap_or(u64::MAX))
        } else if d.scale > 0 {
            let div = 10i128.checked_pow(d.scale.min(18)).unwrap_or(1);
            let sign = if v < 0 { "-" } else { "" };
            let a = v.abs();
            format!(
                "{sign}{}.{:0w$}",
                a / div,
                a % div,
                w = usize::try_from(d.scale.min(18)).unwrap_or(0)
            )
        } else {
            v.to_string()
        })
    }

    /// Server start, Unix seconds: the store's creation minus the persona's uptime offset.
    fn start_secs(&self) -> u64 {
        (self.h.store().started_ms() / 1000).saturating_sub(self.p.dynamics.uptime_offset_secs)
    }

    fn age_ms(&self) -> u64 {
        u64::try_from(
            self.env
                .monotonic()
                .saturating_sub(self.started)
                .as_millis(),
        )
        .unwrap_or(u64::MAX)
    }

    /// Reply buffer size and peak, per the client model.
    fn reply_buffer(&self) -> (u64, u64) {
        let cm = &self.p.client_model;
        if cm.reply_buffer_initial == 0 {
            return (cm.reply_buffer, self.max_reply.min(cm.reply_buffer));
        }
        let age = self.age_ms();
        let rbs = if age < cm.shrink_ms {
            cm.reply_buffer_initial
        } else {
            cm.reply_buffer
        };
        let rbp = match self.peak_window_now() {
            None => cm.reply_buffer_initial,
            Some(w) if w == self.peak_window => self.max_reply_late.min(rbs),
            Some(_) => 0,
        };
        (rbs, rbp)
    }

    /// Peak-reset window of the connection's current age (`None` before the first reset).
    fn peak_window_now(&self) -> Option<u64> {
        let cm = &self.p.client_model;
        let since = self.age_ms().checked_sub(cm.peak_reset_ms)?;
        Some(since.checked_div(cm.peak_period_ms).unwrap_or(0))
    }

    // Statistics ------------------------------------------------------------------------------

    /// Counts the error replies among `replies` (and inside arrays, as `EXEC` answers them).
    fn count_errors(&self, replies: &[Reply]) {
        let Some(st) = &self.p.stats else {
            return;
        };
        fn walk(v: &Value, out: &mut Vec<Bytes>) {
            match v {
                Value::Error(t) | Value::BulkError(t) => out.push(t.clone()),
                Value::Array(items) => items.iter().for_each(|i| walk(i, out)),
                _ => {}
            }
        }
        let mut errs = Vec::new();
        for r in replies {
            match r {
                Reply::V(v) => walk(v, &mut errs),
                Reply::Raw(b) if b.first() == Some(&b'-') => {
                    let line = b.split(|&c| c == b'\r').next().unwrap_or(&[]);
                    errs.push(Bytes::copy_from_slice(line.get(1..).unwrap_or(&[])));
                }
                Reply::Raw(_) => {}
            }
        }
        for e in errs {
            self.h
                .store()
                .stats()
                .error(&error_code(&e), st.max_error_codes);
        }
    }

    /// Records one executed call of `full` (`config|get`) and whether it failed.
    fn stat_call(&self, full: &str, failed: bool) {
        let Some(st) = &self.p.stats else {
            return;
        };
        let usec = st
            .commands
            .iter()
            .find(|c| c.name == full)
            .and_then(|c| c.usec.checked_div(c.calls))
            .unwrap_or(st.default_usec);
        self.h.store().stats().command(full, STATS_MAX_NAMES, |c| {
            c.calls = c.calls.saturating_add(1);
            c.usec = c.usec.saturating_add(usec);
            if failed {
                c.failed = c.failed.saturating_add(1);
            }
        });
    }

    /// Records one call of `full` refused before execution.
    fn stat_reject(&self, full: &str) {
        if self.p.stats.is_none() {
            return;
        }
        self.h.store().stats().command(full, STATS_MAX_NAMES, |c| {
            c.rejected = c.rejected.saturating_add(1)
        });
    }

    /// Full lower-case name (`config|get`) of a resolvable command.
    fn full_name(p: &RedisPersona, args: &[Bytes]) -> Option<String> {
        let spec = Self::resolve(p, &upper(args.first()?))?;
        let canon = spec.name.to_ascii_lowercase();
        if spec.subcommands.is_empty() {
            return Some(canon);
        }
        let sub = upper(args.get(1)?);
        let s = spec
            .subcommands
            .iter()
            .find(|s| s.name.eq_ignore_ascii_case(&sub))?;
        Some(format!("{canon}|{}", s.name.to_ascii_lowercase()))
    }

    /// Statistics lines of one `INFO` section.
    fn stats_lines(&self, kind: StatsKind) -> Vec<String> {
        let Some(st) = &self.p.stats else {
            return Vec::new();
        };
        let live = self.h.store().stats();
        let mut out = Vec::new();
        if kind == StatsKind::Errors {
            let (errs, _) = live.errors();
            let mut all: std::collections::BTreeMap<String, u64> = errs;
            for (code, n) in &st.errors {
                let e = all.entry(code.clone()).or_insert(0);
                *e = e.saturating_add(*n);
            }
            for (code, n) in all {
                let v: Vars = vec![("name", code), ("count", n.to_string())];
                out.push(self.render(&st.error_line, &v));
            }
            return out;
        }
        let names: Vec<String> = match self.p.table() {
            Some(t) => t.list.iter().map(|(n, _)| n.clone()).collect(),
            None => self
                .p
                .commands
                .iter()
                .flat_map(|c| {
                    let base = c.name.to_ascii_lowercase();
                    std::iter::once(base.clone()).chain(
                        c.subcommands
                            .iter()
                            .map(move |s| format!("{base}|{}", s.name.to_ascii_lowercase())),
                    )
                })
                .collect(),
        };
        for name in names {
            let base = st.commands.iter().find(|c| c.name == name);
            let own = live
                .command_stat(&name.to_ascii_lowercase())
                .unwrap_or_default();
            let calls = own.calls.saturating_add(base.map_or(0, |b| b.calls));
            let usec = own.usec.saturating_add(base.map_or(0, |b| b.usec));
            let rejected = own.rejected.saturating_add(base.map_or(0, |b| b.rejected));
            let failed = own.failed.saturating_add(base.map_or(0, |b| b.failed));
            match kind {
                StatsKind::Commands if calls > 0 || rejected > 0 || failed > 0 => {
                    let per_call = if calls == 0 {
                        "0.00".to_owned()
                    } else {
                        let hundredths = u128::from(usec) * 100 * 2 / u128::from(calls);
                        let r = hundredths.div_ceil(2);
                        format!("{}.{:02}", r / 100, r % 100)
                    };
                    let v: Vars = vec![
                        ("name", name),
                        ("calls", calls.to_string()),
                        ("usec", usec.to_string()),
                        ("usec_per_call", per_call),
                        ("rejected", rejected.to_string()),
                        ("failed", failed.to_string()),
                    ];
                    out.push(self.render(&st.command_line, &v));
                }
                StatsKind::Latency if calls > 0 => {
                    let (p50, p99, p999) = match base.and_then(|b| b.latency.clone()) {
                        Some(l) => l,
                        None => {
                            let per = usec.checked_div(calls).unwrap_or(0);
                            let q = hdr_highest(per.saturating_mul(1000), st.latency_digits);
                            let t = format!("{}.{:03}", q / 1000, q % 1000);
                            (t.clone(), t.clone(), t)
                        }
                    };
                    let v: Vars = vec![("name", name), ("p50", p50), ("p99", p99), ("p999", p999)];
                    out.push(self.render(&st.latency_line, &v));
                }
                _ => {}
            }
        }
        out
    }

    fn client_flags(&self) -> String {
        let letters = &self.p.client_model.flag_letters;
        let get = |k: &str| {
            letters
                .iter()
                .find(|(s, _)| s == k)
                .map(|(_, l)| l.clone())
                .unwrap_or_default()
        };
        let mut s = String::new();
        if self.monitor {
            s.push_str(&get("monitor"));
        }
        if self.subscribed() > 0 || !self.shard.is_empty() {
            s.push_str(&get("pubsub"));
        }
        if self.multi.is_some() || self.exec_queue.is_some() {
            s.push_str(&get("multi"));
        }
        if s.is_empty() {
            s = get("normal");
        }
        s
    }

    fn lookup_raw(&self, vars: &[(&str, String)], name: &str, a: Option<usize>) -> Option<String> {
        if let Some((_, v)) = vars.iter().find(|(k, _)| *k == name) {
            return Some(v.clone());
        }
        if let Some(d) = name.strip_prefix("dyn.") {
            return self.dyn_value(d);
        }
        if name == "replica_lines" {
            return Some(self.replica_lines());
        }
        let p = &self.p;
        let cm = &p.client_model;
        let secs_since = |t: Duration| self.env.monotonic().saturating_sub(t).as_secs().to_string();
        let c = &self.h.store().counters;
        Some(match name {
            "version" => p.server.version.clone(),
            "run_id" => p.server.run_id.clone(),
            "port" => p.server.port.to_string(),
            "proto" => self.proto.to_string(),
            "client_id" => self.client_id.to_string(),
            "client_name" => self.client_name.as_deref().map(lossy).unwrap_or_default(),
            "client_ip" => self.conn.peer.ip().to_string(),
            "client_port" => self.conn.peer.port().to_string(),
            "local_ip" => self.conn.local.ip().to_string(),
            "local_port" => self.conn.local.port().to_string(),
            "user" => self
                .user
                .clone()
                .unwrap_or_else(|| p.auth.default_user.clone()),
            "db" => self.db.to_string(),
            "uptime_in_seconds" => self.uptime_secs().to_string(),
            "uptime_in_days" => (self.uptime_secs() / 86_400).to_string(),
            "connected_clients" => p
                .dynamics
                .base_clients
                .saturating_add(c.clients.load(Ordering::Relaxed))
                .to_string(),
            "used_memory" => self.used_memory().to_string(),
            "used_memory_human" => human_bytes(self.used_memory()),
            "total_commands_processed" => p
                .dynamics
                .base_commands
                .saturating_add(c.commands.load(Ordering::Relaxed))
                .to_string(),
            "total_connections_received" => p
                .dynamics
                .base_connections
                .saturating_add(c.connections.load(Ordering::Relaxed))
                .to_string(),
            "keyspace_hits" => p
                .dynamics
                .base_keyspace_hits
                .saturating_add(c.hits.load(Ordering::Relaxed))
                .to_string(),
            "keyspace_misses" => p
                .dynamics
                .base_keyspace_misses
                .saturating_add(c.misses.load(Ordering::Relaxed))
                .to_string(),
            "unix_time" => (self.now_ms() / 1000).to_string(),
            "unix_time_ms" => self.now_ms().to_string(),
            "rand_hex" => self.random_text(a.unwrap_or(8), false),
            "rand_digits" => self.random_text(a.unwrap_or(8), true),
            "rand_int" => {
                let hi = u64::try_from(a.unwrap_or(9)).unwrap_or(u64::MAX);
                (self.rand_u64() % hi.saturating_add(1)).to_string()
            }
            "unix_time_us" => self.now_us().to_string(),
            "lru_clock" => ((self.now_ms() / 1000) & 0x00FF_FFFF).to_string(),
            "start_time" => self.start_secs().to_string(),
            "monitor_time" => {
                let us = self.now_us();
                format!("{}.{:06}", us / 1_000_000, us % 1_000_000)
            }
            "age" => secs_since(self.started),
            "idle" => secs_since(self.last_read),
            "cmd" => self.cur_cmd.clone(),
            "qbuf" => self.cur_raw_len.to_string(),
            "qbuf_free" => cm
                .query_buffer
                .saturating_sub(u64::try_from(self.cur_raw_len).unwrap_or(u64::MAX))
                .to_string(),
            "argv_mem" => self.cur_argv_mem.to_string(),
            "tot_mem" => {
                let argc = u64::try_from(self.cur_argc).unwrap_or(u64::MAX);
                let mem = u64::try_from(self.cur_argv_mem).unwrap_or(u64::MAX);
                cm.mem_base
                    .saturating_add(mem)
                    .saturating_add(cm.mem_per_arg.saturating_mul(argc))
                    .saturating_add(self.reply_buffer().0.saturating_sub(cm.reply_buffer))
                    .saturating_add(if self.subscribed() > 0 || !self.shard.is_empty() {
                        cm.mem_subscribed
                    } else {
                        0
                    })
                    .to_string()
            }
            "rbs" => self.reply_buffer().0.to_string(),
            "rbp" => self.reply_buffer().1.to_string(),
            "tot_net_in" => self.st.bytes_in.to_string(),
            "tot_net_out" => self.st.bytes_out.to_string(),
            "tot_cmds" => self.st.commands.saturating_sub(1).to_string(),
            "read_events" => self.reads.to_string(),
            "pipeline_sum" => self.st.commands.to_string(),
            "pipeline_cnt" => self.pipe_cnt.to_string(),
            "multi" => match (&self.exec_queue, &self.multi) {
                (Some((n, _)), _) => n.to_string(),
                (None, Some(q)) => q.len().to_string(),
                (None, None) => "-1".to_owned(),
            },
            "multi_mem" => match (&self.exec_queue, &self.multi) {
                (Some((_, m)), _) => m.to_string(),
                (None, Some(q)) => q
                    .iter()
                    .map(|c| c.iter().map(Bytes::len).sum::<usize>())
                    .sum::<usize>()
                    .to_string(),
                (None, None) => "0".to_owned(),
            },
            "sub" => self.channels.len().to_string(),
            "psub" => self.patterns.len().to_string(),
            "ssub" => self.shard.len().to_string(),
            "lib_name" => self.lib_name.as_deref().map(raw_text).unwrap_or_default(),
            "lib_ver" => self.lib_ver.as_deref().map(raw_text).unwrap_or_default(),
            "client_flags" => self.client_flags(),
            "auth_failures" => {
                // Rejected credentials: the error-statistics count of the persona's own
                // `wrongpass` reply code (baseline plus this decoy's replies).
                let code = match &p.auth.wrongpass {
                    ReplySpec::Error(t) => error_code(t.source().as_bytes()),
                    _ => return Some("0".to_owned()),
                };
                let base: u64 = p.stats.as_ref().map_or(0, |s| {
                    s.errors
                        .iter()
                        .filter(|(c, _)| *c == code)
                        .map(|(_, n)| *n)
                        .sum()
                });
                let live = self
                    .h
                    .store()
                    .stats()
                    .errors()
                    .0
                    .get(&code)
                    .copied()
                    .unwrap_or(0);
                base.saturating_add(live).to_string()
            }
            "total_error_replies" => {
                let base: u64 = p
                    .stats
                    .as_ref()
                    .map_or(0, |s| s.errors.iter().map(|(_, n)| *n).sum());
                base.saturating_add(self.h.store().stats().errors().1)
                    .to_string()
            }
            _ => return self.state_value(name),
        })
    }

    fn render(&self, t: &Template, vars: &[(&str, String)]) -> String {
        t.render(&|n, a| self.lookup(vars, n, a))
    }

    fn build(&self, spec: &ReplySpec, vars: &[(&str, String)]) -> Reply {
        match spec.build(&|n, a| self.lookup(vars, n, a)) {
            Ok(v) => Reply::V(v),
            Err(raw) => Reply::Raw(raw),
        }
    }

    fn int_spec(&self, s: &IntSpec) -> i64 {
        match s {
            IntSpec::Lit(n) => *n,
            IntSpec::Var(t) => self.render(t, &[]).trim().parse().unwrap_or(0),
        }
    }

    /// `{command}`, `{subcommand}`, `{arg}` and `{args}` for an error about `args`.
    fn cmd_vars(&self, command: &str, args: &[Bytes]) -> Vars {
        let f = &self.p.errors.args_format;
        // With a shared budget the server clips bytes (`%.*s`); otherwise characters.
        let clip = |b: &[u8], n: usize| -> String {
            if f.max_total.is_some() {
                raw_text(b.get(..n.min(b.len())).unwrap_or(&[]))
            } else {
                raw_text(b).chars().take(n).collect()
            }
        };
        let mut rendered = String::new();
        let mut used = 0usize;
        for a in args.iter().skip(1).take(f.max_items) {
            let n = match f.max_total {
                Some(t) if used >= t => break,
                Some(t) => (t - used).min(f.max_len),
                None => f.max_len,
            };
            let v: Vars = vec![("arg", clip(a, n))];
            let item = self.render(&f.item, &v);
            used = used.saturating_add(crate::persona::unraw(&item).len());
            rendered.push_str(&item);
        }
        let name = args.first().map(|n| raw_text(n)).unwrap_or_default();
        vec![
            ("command", command.to_owned()),
            (
                "subcommand",
                // The server writes it as a C string: up to its first null byte.
                args.get(1)
                    .map(|s| clip(s.split(|&c| c == 0).next().unwrap_or_default(), f.max_len))
                    .unwrap_or_default(),
            ),
            (
                "arg",
                args.get(1).map(|s| clip(s, f.max_len)).unwrap_or_default(),
            ),
            ("args", rendered),
            ("name_upper", name.to_ascii_uppercase()),
            ("name", name),
        ]
    }

    fn err(&self, spec: &ReplySpec, command: &str, args: &[Bytes]) -> Reply {
        let vars = self.cmd_vars(command, args);
        self.build(spec, &vars)
    }

    /// [`Self::err`] with extra variables taking precedence.
    fn err_with(&self, spec: &ReplySpec, command: &str, args: &[Bytes], extra: Vars) -> Reply {
        let mut vars = extra;
        vars.extend(self.cmd_vars(command, args));
        self.build(spec, &vars)
    }

    fn encode(&self, r: &Reply, out: &mut Vec<u8>) {
        match r {
            Reply::V(v) => v.clone().for_protocol(self.proto).encode(out),
            Reply::Raw(b) => out.extend_from_slice(b),
        }
    }

    fn agg_array(&self, items: Vec<Reply>) -> Reply {
        if items.iter().all(|r| matches!(r, Reply::V(_))) {
            return Reply::V(Value::Array(
                items
                    .into_iter()
                    .filter_map(|r| match r {
                        Reply::V(v) => Some(v),
                        Reply::Raw(_) => None,
                    })
                    .collect(),
            ));
        }
        let mut out = format!("*{}\r\n", items.len()).into_bytes();
        for r in &items {
            self.encode(r, &mut out);
        }
        Reply::Raw(out)
    }

    fn agg_map(&self, pairs: Vec<(Reply, Reply)>) -> Reply {
        if pairs
            .iter()
            .all(|(k, v)| matches!((k, v), (Reply::V(_), Reply::V(_))))
        {
            return Reply::V(Value::Map(
                pairs
                    .into_iter()
                    .filter_map(|kv| match kv {
                        (Reply::V(k), Reply::V(v)) => Some((k, v)),
                        _ => None,
                    })
                    .collect(),
            ));
        }
        let mut out = if self.proto >= 3 {
            format!("%{}\r\n", pairs.len())
        } else {
            format!("*{}\r\n", pairs.len().saturating_mul(2))
        }
        .into_bytes();
        for (k, v) in &pairs {
            self.encode(k, &mut out);
            self.encode(v, &mut out);
        }
        Reply::Raw(out)
    }

    fn text_reply(&self, text: String) -> Reply {
        if self.proto >= 3 && self.p.protocol.verbatim_resp3 {
            Reply::V(Value::Verbatim {
                format: *b"txt",
                text: Bytes::from(text),
            })
        } else {
            bulk(Bytes::from(text))
        }
    }

    fn ok(&self) -> Reply {
        self.build(&self.p.replies.ok, &[])
    }

    // ----------------------------------------------------------------------------------------
    // I/O loop
    // ----------------------------------------------------------------------------------------

    async fn main(&mut self) -> EndReason {
        if let Some(pm) = self.p.server.protected_mode.clone()
            && !self.conn.peer.ip().is_loopback()
        {
            self.emit(RedisEventKind::ProtectedModeRefusal);
            let r = self.build(&pm.reply, &[]);
            let mut out = Vec::new();
            self.encode(&r, &mut out);
            self.out = out;
            self.flush().await;
            if let Some(e) = self.unwritable.clone() {
                return e;
            }
            if pm.close {
                return EndReason::ProtectedMode;
            }
        }
        loop {
            if let Some(end) = self.process_buffer().await {
                self.flush().await;
                return end;
            }
            self.flush().await;
            if let Some(req) = self.sync.take() {
                if let Err(e) = self.replicate(req).await {
                    self.flush().await;
                    return e;
                }
                continue;
            }
            if self.blocked.is_some() {
                if let Err(e) = self.wait_blocked().await {
                    self.flush().await;
                    return e;
                }
                continue;
            }
            // A client that does not read its replies is not read from again.
            if self.unwritable == Some(EndReason::WriteTimeout) {
                return EndReason::WriteTimeout;
            }
            if self.buf.len() > self.p.limits.max_query_buffer {
                if let Some(spec) = self.p.errors.protocol.query_buffer_exceeded.clone() {
                    let r = self.build(&spec, &[]);
                    let mut out = Vec::new();
                    self.encode(&r, &mut out);
                    self.out = out;
                    self.flush().await;
                }
                return EndReason::QueryBufferLimit;
            }
            match self.read_more().await {
                Ok(()) => {}
                Err(EndReason::ServerShutdown) => return EndReason::ServerShutdown,
                Err(e) => return self.unwritable.clone().unwrap_or(e),
            }
        }
    }

    async fn read_more(&mut self) -> Result<(), EndReason> {
        let now = Instant::now();
        if now >= self.deadline {
            return Err(EndReason::SessionTimeout);
        }
        let left = self.deadline - now;
        let idle = self.p.timeouts.idle_secs;
        let exempt = self.monitor
            || self.link.is_some()
            || !self.channels.is_empty()
            || !self.patterns.is_empty()
            || !self.shard.is_empty();
        let (limit, reason) = if idle > 0 && !exempt && Duration::from_secs(idle) < left {
            (Duration::from_secs(idle), EndReason::IdleTimeout)
        } else {
            (left, EndReason::SessionTimeout)
        };
        let n = if self.link.is_some() {
            self.link_read(now + limit, reason).await?
        } else {
            let h = Arc::clone(&self.h);
            tokio::select! {
                r = tokio::time::timeout(limit, self.io.read(&mut self.rbuf)) => match r {
                    Err(_) => return Err(reason),
                    Ok(Ok(0)) => return Err(EndReason::ClientClosed),
                    Ok(Ok(n)) => n,
                    Ok(Err(e)) => return Err(io_reason(&e)),
                },
                () = h.shutdown_signal() => return Err(EndReason::ServerShutdown),
            }
        };
        self.received(n)
    }

    /// Takes the `n` bytes just read into the query buffer.
    fn received(&mut self, n: usize) -> Result<(), EndReason> {
        self.st.bytes_in = self
            .st
            .bytes_in
            .saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        self.reads = self.reads.saturating_add(1);
        self.last_read = self.env.monotonic();
        self.buf
            .extend_from_slice(self.rbuf.get(..n).unwrap_or(&[]));
        self.st.peak = self.st.peak.max(self.buf.len());
        if self.st.bytes_in > self.p.limits.max_input_bytes {
            return Err(EndReason::InputLimit);
        }
        Ok(())
    }

    /// Writes what is answered. A write that fails ends no work: it is noted, and this and
    /// every later answer is dropped.
    async fn flush(&mut self) {
        let out = std::mem::take(&mut self.out);
        if out.is_empty() || self.unwritable.is_some() {
            return;
        }
        let d = Duration::from_secs(self.p.timeouts.write_secs);
        match tokio::time::timeout(d, async {
            self.io.write_all(&out).await?;
            self.io.flush().await
        })
        .await
        {
            Err(_) => self.unwritable = Some(EndReason::WriteTimeout),
            Ok(Err(e)) => self.unwritable = Some(io_reason(&e)),
            Ok(Ok(())) => {
                self.st.bytes_out = self
                    .st
                    .bytes_out
                    .saturating_add(u64::try_from(out.len()).unwrap_or(u64::MAX));
            }
        }
    }

    /// Answers every complete request in the buffer. `Some`: the connection ends.
    async fn process_buffer(&mut self) -> Option<EndReason> {
        let limits = resp::Limits {
            max_bulk_len: self.p.limits.max_bulk_len,
            max_multibulk_len: self.p.limits.max_multibulk_len,
            max_inline_len: self.p.limits.max_inline_len,
            max_depth: 1,
        };
        let mut index = 0usize;
        loop {
            if self.buf.is_empty() {
                return None;
            }
            match resp::parse_request_with(&self.buf, &limits, self.p.protocol.wire) {
                Ok(None) => return None,
                Ok(Some(req)) => {
                    let _ = self.buf.split_to(req.raw_len.min(self.buf.len()));
                    if req.args.is_empty() {
                        continue;
                    }
                    if index == 0 {
                        self.pipe_cnt = self.pipe_cnt.saturating_add(1);
                    } else if index.is_multiple_of(self.p.limits.max_pipeline.max(1)) {
                        // Pipeline depth bound: write what is answered, let others run.
                        self.flush().await;
                        tokio::task::yield_now().await;
                    }
                    self.cur_raw_len = req.raw_len;
                    self.cur_argc = req.args.len();
                    self.cur_argv_mem = req.args.iter().map(Bytes::len).sum();
                    if req.inline && !self.p.protocol.inline {
                        self.anomaly(AnomalyKind::InlineRefused, lossy(arg(&req.args, 0)));
                        return Some(self.protocol_error(ProtoError::InvalidMultibulkLength, &[]));
                    }
                    let pipelined = index > 0 || !self.buf.is_empty();
                    index = index.saturating_add(1);
                    if self.st.commands >= self.p.limits.max_commands {
                        return Some(EndReason::CommandLimit);
                    }
                    self.h.wait_for_room().await;
                    if let Some(end) = self.acl_revoked() {
                        return Some(end);
                    }
                    if let Some(end) = self.dispatch(req.args, req.inline, pipelined).await {
                        return Some(end);
                    }
                    if self.sync.is_some() || self.blocked.is_some() {
                        // The payload, or the data waited for, goes first; what follows
                        // waits for it.
                        return None;
                    }
                    if self.out.len() >= self.p.limits.max_output_buffer {
                        self.flush().await;
                    }
                    // Short commands on a long value copy it each time: a pipeline of
                    // them must not hold the thread for the whole of it.
                    if self.worked.load(Ordering::Relaxed) >= self.p.limits.max_turn_bytes {
                        self.worked.store(0, Ordering::Relaxed);
                        self.flush().await;
                        tokio::task::yield_now().await;
                    }
                }
                Err(e) => {
                    let head = self
                        .buf
                        .get(..self.buf.len().min(64))
                        .unwrap_or(&[])
                        .to_vec();
                    return Some(self.protocol_error(e, &head));
                }
            }
        }
    }

    fn protocol_error(&mut self, e: ProtoError, head: &[u8]) -> EndReason {
        self.emit(RedisEventKind::ProtocolError {
            error: e.clone(),
            input_hex: hex::encode(head),
        });
        let pe = &self.p.errors.protocol;
        let (spec, vars): (&ReplySpec, Vars) = match &e {
            ProtoError::InvalidBulkLength => (&pe.invalid_bulk_length, vec![]),
            ProtoError::ExpectedDollar { got } => {
                (&pe.expected_dollar, vec![("arg", raw_text(&[*got]))])
            }
            ProtoError::UnbalancedQuotes => (&pe.unbalanced_quotes, vec![]),
            ProtoError::InlineTooBig => (&pe.inline_too_big, vec![]),
            ProtoError::BadTerminator => (&pe.bad_terminator, vec![]),
            ProtoError::MbulkCountTooBig => (
                pe.mbulk_count_too_big
                    .as_ref()
                    .unwrap_or(&pe.invalid_multibulk_length),
                vec![],
            ),
            ProtoError::BulkCountTooBig => (
                pe.bulk_count_too_big
                    .as_ref()
                    .unwrap_or(&pe.invalid_bulk_length),
                vec![],
            ),
            _ => (&pe.invalid_multibulk_length, vec![]),
        };
        let r = self.build(spec, &vars);
        let mut out = std::mem::take(&mut self.out);
        self.encode(&r, &mut out);
        self.out = out;
        EndReason::ProtocolError
    }

    fn push(&mut self, replies: &[Reply]) -> Result<(), EndReason> {
        // A few bytes of request can name a large value many times: the reply is measured
        // before any of it is built.
        if payload_len(replies) > self.p.limits.max_output_buffer {
            return Err(EndReason::OutputLimit);
        }
        let mut tmp = Vec::new();
        for r in replies {
            self.encode(r, &mut tmp);
        }
        if tmp.len() > self.p.limits.max_output_buffer {
            return Err(EndReason::OutputLimit);
        }
        let len = u64::try_from(tmp.len()).unwrap_or(u64::MAX);
        self.max_reply = self.max_reply.max(len);
        if let Some(w) = self.peak_window_now() {
            if w != self.peak_window {
                self.peak_window = w;
                self.max_reply_late = 0;
            }
            self.max_reply_late = self.max_reply_late.max(len);
        }
        self.count_errors(replies);
        self.out.extend_from_slice(&tmp);
        Ok(())
    }

    // ----------------------------------------------------------------------------------------
    // Dispatch
    // ----------------------------------------------------------------------------------------

    fn resolve<'p>(p: &'p RedisPersona, upper: &str) -> Option<&'p CommandSpec> {
        if let Some(r) = p
            .renamed
            .iter()
            .find(|r| !r.to.is_empty() && r.to.eq_ignore_ascii_case(upper))
        {
            return p.command(&r.from);
        }
        if p.renamed.iter().any(|r| r.from.eq_ignore_ascii_case(upper)) {
            return None;
        }
        p.command(upper)
    }

    fn needs_auth(&self, upper: &str) -> bool {
        !self.authed
            && !self
                .p
                .auth
                .allowed_unauthenticated
                .iter()
                .any(|c| c.eq_ignore_ascii_case(upper))
    }

    /// Rejects before execution; inside `MULTI` this aborts the transaction.
    fn reject(&mut self, r: Reply) -> Done {
        if self.multi.is_some() {
            self.multi_dirty = true;
        }
        Done::reply(r)
    }

    async fn dispatch(
        &mut self,
        args: Vec<Bytes>,
        inline: bool,
        pipelined: bool,
    ) -> Option<EndReason> {
        self.st.commands = self.st.commands.saturating_add(1);
        if inline {
            self.st.inline = self.st.inline.saturating_add(1);
        }
        if pipelined {
            self.st.pipelined = self.st.pipelined.saturating_add(1);
        }
        self.h
            .store()
            .counters
            .commands
            .fetch_add(1, Ordering::Relaxed);
        let p = Arc::clone(&self.p);
        let name = args.first().cloned().unwrap_or_default();
        let up = upper(&name);
        if !name.iter().all(|b| b.is_ascii_graphic()) {
            self.anomaly(
                AnomalyKind::BinaryCommandName,
                hex::encode(name.get(..name.len().min(32)).unwrap_or(&[])),
            );
        }
        self.cur_cmd = up.to_ascii_lowercase();
        self.report_written(&args);
        let logins = self.st.credentials;
        let done = if let Some(d) = self.link_rule(&args) {
            d
        } else if p
            .protocol
            .close_commands
            .iter()
            .any(|c| c.eq_ignore_ascii_case(&up))
        {
            if p.protocol.close_commands_drop_replies {
                self.out.clear();
            }
            Done {
                replies: vec![],
                outcome: Outcome::Silent,
                end: Some(EndReason::PolicyClose),
                miss: false,
            }
        } else if self.monitor && p.replies.monitor_feed.is_none() && up != "QUIT" && up != "RESET"
        {
            Done {
                replies: vec![],
                outcome: Outcome::Silent,
                end: None,
                miss: false,
            }
        } else {
            self.route(&p, &args, &up).await
        };
        if let Outcome::Error { .. } = done.outcome {
            self.st.errors = self.st.errors.saturating_add(1);
        }
        let mut delay = p
            .pacing
            .command
            .draw(self.env.as_ref())
            .saturating_add(std::mem::take(&mut self.extra_delay));
        if done.miss {
            delay = delay.saturating_add(p.pacing.miss.draw(self.env.as_ref()));
        }
        pause(delay).await;
        let pushed = self.push(&done.replies);
        let index = self.st.commands;
        // A login password no login took (queued, refused before it was checked).
        let login = std::mem::take(&mut self.login);
        if self.st.credentials == logins {
            let kept = self.report(login);
            self.mask(kept);
        }
        self.emit(RedisEventKind::Command {
            index,
            name: self.rec(&name),
            args: self.rec_cmd_args(&args),
            argc: args.len().saturating_sub(1),
            inline,
            pipelined,
            db: self.db,
            authenticated: self.authed,
            outcome: redact_outcome(done.outcome, &args, &self.masks),
        });
        if let Err(e) = pushed {
            return Some(e);
        }
        done.end
    }

    async fn route(&mut self, p: &RedisPersona, args: &[Bytes], up: &str) -> Done {
        if p.auth.noauth_before_lookup && self.needs_auth(up) {
            let r = self.err(&p.auth.noauth, &up.to_ascii_lowercase(), args);
            return self.reject(r);
        }
        let Some(spec) = Self::resolve(p, up) else {
            let spec = match &p.errors.unknown_command_no_args {
                Some(s) if args.len() == 1 => s,
                _ => &p.errors.unknown_command,
            };
            let r = self.err(spec, &raw_text(arg(args, 0)), args);
            return self.reject(r);
        };
        let canon = spec.name.to_ascii_lowercase();
        // A subcommand is looked up first, and its own arity counts.
        let container = !spec.subcommands.is_empty() && args.len() >= 2;
        if !container && !arity_ok(spec.arity, args.len()) {
            self.stat_reject(&canon);
            // A module's command is named as the module registered it, whatever was typed:
            // as the command table lists it.
            let shown = p
                .table()
                .filter(|_| has_flag(&spec.flags, "module"))
                .and_then(|t| {
                    t.list
                        .iter()
                        .find(|(n, _)| n.eq_ignore_ascii_case(&canon))
                        .map(|(n, _)| n.as_str())
                });
            let r = self.err(&p.errors.wrong_arity, shown.unwrap_or(&canon), args);
            return self.reject(r);
        }
        let mut full = canon.clone();
        let mut flags = &spec.flags;
        if !spec.subcommands.is_empty()
            && let Some(sub) = args.get(1)
        {
            let sub_up = upper(sub);
            match spec
                .subcommands
                .iter()
                .find(|s| s.name.eq_ignore_ascii_case(&sub_up))
            {
                None => {
                    let r = self.err(&p.errors.unknown_subcommand, &canon, args);
                    return self.reject(r);
                }
                Some(s) if !arity_ok(s.arity, args.len()) => {
                    let full = format!("{canon}|{}", s.name.to_ascii_lowercase());
                    self.stat_reject(&full);
                    let r = self.err(&p.errors.wrong_arity, &full, args);
                    return self.reject(r);
                }
                Some(s) => {
                    full = format!("{canon}|{}", s.name.to_ascii_lowercase());
                    if !s.flags.is_empty() {
                        flags = &s.flags;
                    }
                }
            }
        }
        self.cur_cmd.clone_from(&full);
        if let Some(pc) = p
            .protected
            .iter()
            .find(|c| c.name.eq_ignore_ascii_case(&full) || c.name.eq_ignore_ascii_case(&canon))
        {
            self.protected_attempt(&canon, args);
            self.stat_reject(&full);
            let r = self.err(&pc.reply, &canon, args);
            return self.reject(r);
        }
        let canon_up = canon.to_ascii_uppercase();
        if !p.auth.noauth_before_lookup && self.needs_auth(&canon_up) {
            self.stat_reject(&full);
            let r = self.err(&p.auth.noauth, &canon, args);
            return self.reject(r);
        }
        if let Some((user, denied)) = self.acl_denial(&full, flags, args) {
            self.stat_reject(&full);
            if self.multi.is_some() {
                self.acl_log_denial(&user, &full, &denied, |w| &w.multi);
            } else {
                self.acl_log_denial(&user, &full, &denied, |w| &w.toplevel);
            }
            // An `EXEC` that may not run takes its transaction with it.
            let abort = (full == "exec")
                .then(|| p.acl.as_ref()?.denied.as_ref()?.exec_abort.clone())
                .flatten();
            if let Some(spec) = abort {
                if self.multi.take().is_some() {
                    self.multi_dirty = false;
                    self.unwatch_all();
                }
                let vars = vec![("arg", user), ("arg2", full.clone())];
                return Done::reply(self.err_with(&spec, &full, &[], vars));
            }
            let r = self.acl_refusal(&user, &full, &denied);
            return self.reject(r);
        }
        if self.monitor
            && p.replies.monitor_feed.is_some()
            && let Some(spec) = &p.errors.monitor_keyspace
            && ["readonly", "write", "may_replicate"]
                .iter()
                .any(|f| has_flag(flags, f))
        {
            self.stat_reject(&full);
            let r = self.err(spec, &canon, args);
            return self.reject(r);
        }
        if self.proto < 3
            && (!self.channels.is_empty() || !self.patterns.is_empty() || !self.shard.is_empty())
            && !p
                .protocol
                .pubsub_allowed
                .iter()
                .any(|c| c.eq_ignore_ascii_case(&canon_up))
        {
            self.stat_reject(&full);
            let r = self.err(&p.errors.pubsub_context, &canon, args);
            return Done::reply(r);
        }
        if self.over_maxmemory(flags) {
            self.stat_reject(&full);
            let r = self.err(&p.errors.oom, &canon, args);
            return self.reject(r);
        }
        if let Some(ro) = &p.data_types.readonly
            && has_flag(flags, "write")
            && self.replica_of().is_some()
        {
            self.stat_reject(&full);
            let r = self.err(&ro.error, &canon, args);
            return self.reject(r);
        }
        let immediate = MULTI_IMMEDIATE.contains(&canon.as_str())
            // `WATCH` is refused at once inside `MULTI`, not queued.
            || (canon == "watch" && p.data_types.watch.is_some());
        if self.multi.is_some() && !immediate {
            let full = self
                .multi
                .as_ref()
                .is_some_and(|q| q.len() >= p.limits.max_multi_queue);
            if full {
                self.anomaly(AnomalyKind::MultiQueueFull, canon.clone());
                let r = self.err(&p.errors.oom, &canon, args);
                return self.reject(r);
            }
            if let Some(q) = self.multi.as_mut() {
                q.push(args.to_vec());
            }
            return Done {
                outcome: Outcome::Queued,
                ..Done::reply(self.build(&p.replies.queued, &[]))
            };
        }
        let feed = self.monitor
            && !has_flag(flags, "skip_monitor")
            && !has_flag(flags, "admin")
            && !matches!(canon.as_str(), "monitor" | "quit" | "reset");
        self.prop = server::Prop::AsSent;
        let started = self.env.monotonic();
        let mut done = self.exec(&canon, args).await;
        if let Some(b) = self.blocked.as_mut() {
            // Counted and streamed when it is served.
            b.name = full;
            b.flags = flags.clone();
            return done;
        }
        let failed = matches!(done.outcome, Outcome::Error { .. });
        self.stat_call(&full, failed);
        if !has_flag(flags, "skip_slowlog") {
            // `MIGRATE` holds the server while it tries to connect: its time is the wait.
            let waited = (canon == "migrate").then(|| self.env.monotonic() - started);
            self.log_slow(&canon, args, false, waited);
        }
        self.wrote(flags, args, failed);
        // What this command wrote may be what others wait for.
        self.serve_waiting();
        if feed
            && self.monitor
            && let Some(t) = &p.replies.monitor_feed
        {
            let a: Vec<String> = args.iter().map(|x| repr(x)).collect();
            let vars: Vars = vec![("monitor_args", a.join(" "))];
            let line = crate::persona::unraw(&self.render(t, &vars));
            done.replies
                .push(Reply::V(Value::Simple(Bytes::from(line))));
        }
        done
    }

    /// Events for a command refused as protected: the attempt is still evidence.
    fn protected_attempt(&mut self, canon: &str, args: &[Bytes]) {
        let sub = upper(arg(args, 1));
        if canon == "module" && (sub == "LOAD" || sub == "LOADEX") {
            self.emit(RedisEventKind::ModuleLoad {
                subcommand: sub,
                path: self.rec(arg(args, 2)),
                args: self.rec_all(args.get(3..).unwrap_or(&[])),
            });
        } else {
            self.admin(&canon.to_ascii_uppercase(), args);
        }
    }

    pub(crate) fn find_recorded<'p>(
        &self,
        p: &'p RedisPersona,
        up: &str,
        args: &[Bytes],
        exact_only: bool,
    ) -> Option<&'p ReplySpec> {
        let rest = args.get(1..).unwrap_or(&[]);
        p.recorded
            .iter()
            .filter(|r| r.script_sha.is_none() && r.command.eq_ignore_ascii_case(up))
            .find(|r| match &r.args {
                Some(want) => self.args_match(want, rest),
                None => !exact_only,
            })
            .map(|r| &r.reply)
    }

    /// Whether the arguments after the command fit a recording's pattern.
    fn args_match(&self, want: &[String], rest: &[Bytes]) -> bool {
        let (fixed, open) = match want.split_last() {
            Some((last, head)) if last == "{rest}" => (head, true),
            _ => (want, false),
        };
        if rest.len() < fixed.len() || (!open && rest.len() != fixed.len()) {
            return false;
        }
        let db = self.db;
        let exists = |key: &Bytes| self.view(|v| v.peek_slot(db, key, |e| e.is_some()));
        fixed.iter().zip(rest).all(|(w, a)| match w.as_str() {
            "{any}" => true,
            "{key}" => exists(a),
            "{nokey}" => !exists(a),
            w => w.as_bytes().eq_ignore_ascii_case(a),
        })
    }

    fn miss(&mut self, canon: &str, args: &[Bytes]) -> Done {
        let p = Arc::clone(&self.p);
        let up = canon.to_ascii_uppercase();
        if let Some(spec) = self.find_recorded(&p, &up, args, false) {
            return Done::recorded(self.build(spec, &[]));
        }
        self.st.misses = self.st.misses.saturating_add(1);
        self.emit(RedisEventKind::Miss {
            command: up,
            args: self.rec_cmd_args(args),
        });
        let denyoom = p.miss_denyoom.as_ref().filter(|_| {
            Self::resolve(&p, &upper(arg(args, 0))).is_some_and(|spec| {
                spec.subcommands
                    .iter()
                    .find(|s| s.name.as_bytes().eq_ignore_ascii_case(arg(args, 1)))
                    .map_or_else(
                        || has_flag(&spec.flags, "denyoom"),
                        |s| has_flag(&s.flags, "denyoom"),
                    )
            })
        });
        let r = self.err(denyoom.unwrap_or(&p.miss), canon, args);
        Done {
            outcome: Outcome::Miss,
            miss: true,
            ..Done::reply(r)
        }
    }

    async fn exec(&mut self, canon: &str, args: &[Bytes]) -> Done {
        match canon {
            "hello" => self.hello(args).await,
            "auth" => self.auth(args).await,
            "exec" => self.exec_multi(canon, args).await,
            c if script::runs_script(c) => {
                let _turn = script::turn().await;
                script::off_worker(|| self.exec_sync(canon, args))
            }
            "wait" | "waitaof" | "migrate" => {
                let delay = if canon == "migrate" {
                    self.migrate_delay(args)
                } else {
                    self.wait_delay(canon, args)
                };
                if let Some(d) = delay {
                    pause(d).await;
                }
                self.exec_sync(canon, args)
            }
            _ => self.exec_sync(canon, args),
        }
    }

    /// Every command but `HELLO`, `AUTH` and `EXEC`.
    fn exec_sync(&mut self, canon: &str, args: &[Bytes]) -> Done {
        let p = Arc::clone(&self.p);
        let up = canon.to_ascii_uppercase();
        if let Some(d) = self.exec_stateful(canon, args) {
            return d;
        }
        if let Some(d) = self.core_cmd(canon, args) {
            return d;
        }
        if let Some(d) = self.exec_typed(canon, args) {
            return d;
        }
        if let Some(spec) = self.find_recorded(&p, &up, args, true) {
            return Done::recorded(self.build(spec, &[]));
        }
        match canon {
            "ping" => self.ping(args),
            "echo" => Done::reply(bulk(Bytes::copy_from_slice(arg(args, 1)))),
            "quit" => Done::reply(self.ok()).closing(EndReason::Quit),
            "reset" => self.reset(),
            "select" => self.select(args),
            "dbsize" => {
                let db = self.db;
                Done::reply(count(self.view(|v| v.keys(db).len())))
            }
            "flushdb" | "flushall" => self.flush_cmd(canon, args),
            "keys" => self.keys(args),
            "scan" => self.scan(args),
            "randomkey" => self.randomkey(),
            "type" => self.type_cmd(args),
            "exists" => self.exists(args),
            "del" | "unlink" => self.del(args),
            "get" | "getdel" | "getset" | "strlen" => self.get_like(canon, args),
            "set" => self.set(args),
            "setnx" | "setex" | "psetex" => self.set_variant(canon, args),
            "mget" => self.mget(args),
            "mset" => self.mset(args),
            "incr" | "decr" | "incrby" | "decrby" => self.incr(canon, args),
            "append" => self.append(args),
            "expire" | "pexpire" | "expireat" | "pexpireat" => self.expire(canon, args),
            "ttl" | "pttl" => self.ttl(canon, args),
            "persist" => self.persist_cmd(args),
            "rename" | "renamenx" => self.rename(canon, args),
            "hset" | "hmset" | "hsetnx" => self.hset(canon, args),
            "hget" | "hmget" | "hgetall" | "hexists" | "hkeys" | "hvals" | "hlen" => {
                self.hread(canon, args)
            }
            "hdel" => self.hdel(args),
            "hincrby" => self.hincrby(args),
            "lpush" | "rpush" => self.push_list(canon, args),
            "lpop" | "rpop" => self.pop_list(canon, args),
            "lrange" | "llen" | "lindex" => self.lread(canon, args),
            "sadd" | "srem" => self.sadd_srem(canon, args),
            "smembers" | "sismember" | "scard" => self.sread(canon, args),
            "info" => self.info(args),
            "command" => self.command(canon, args),
            "config" => self.config(canon, args),
            "client" => self.client(canon, args),
            "time" => {
                let us = u64::try_from(
                    self.env
                        .now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_micros(),
                )
                .unwrap_or(u64::MAX);
                Done::reply(Reply::V(Value::Array(vec![
                    Value::Bulk(Bytes::from((us / 1_000_000).to_string())),
                    Value::Bulk(Bytes::from((us % 1_000_000).to_string())),
                ])))
            }
            "lastsave" => Done::reply(self.lastsave()),
            "role" => match (self.replica_of(), &p.replies.role_replica) {
                (Some((h, port)), Some(spec)) => {
                    let v: Vars = vec![("master_host", h), ("master_port", port)];
                    Done::reply(self.build(spec, &v))
                }
                _ => Done::reply(
                    self.role_with_replicas()
                        .unwrap_or_else(|| self.build(&p.replies.role, &[])),
                ),
            },
            "save" | "bgsave" => self.save_cmd(canon, &up),
            "bgrewriteaof" => self.bgrewriteaof(&up, args),
            "replicaof" | "slaveof" => self.replicaof(&up, args),
            "module" => self.module(canon, args),
            "eval" | "eval_ro" | "evalsha" | "evalsha_ro" | "fcall" | "fcall_ro" => {
                self.eval(canon, args)
            }
            "script" => self.script(canon, args),
            "function" => {
                if upper(arg(args, 1)) == "LOAD" {
                    let body = args.last().cloned().unwrap_or_default();
                    self.emit(RedisEventKind::Script {
                        command: "FUNCTION LOAD".into(),
                        sha1: Some(hex::encode(Sha1::digest(&body))),
                        script: Some(self.rec(&body)),
                        numkeys: None,
                        keys: vec![],
                        args: self.rec_all(args.get(2..).unwrap_or(&[])),
                        answered: false,
                    });
                }
                self.miss(canon, args)
            }
            "debug" => {
                self.admin(&up, args);
                let sub = upper(arg(args, 1));
                let spec = p
                    .replies
                    .debug
                    .iter()
                    .find(|(s, _)| s.eq_ignore_ascii_case(&sub))
                    .map_or(&p.replies.debug_default, |(_, r)| r);
                Done::reply(self.err(spec, canon, args))
            }
            "monitor" => {
                self.monitor = true;
                self.emit(RedisEventKind::Monitor);
                Done::reply(self.build(&p.replies.monitor, &[]))
            }
            "subscribe" | "psubscribe" | "ssubscribe" => self.subscribe(canon, args),
            "unsubscribe" | "punsubscribe" | "sunsubscribe" => self.unsubscribe(canon, args),
            "publish" | "spublish" => self.publish(args),
            "multi" => {
                if self.multi.is_some() {
                    Done::reply(self.err(&p.errors.nested_multi, canon, args))
                } else {
                    self.multi = Some(Vec::new());
                    self.multi_dirty = false;
                    Done::reply(self.ok())
                }
            }
            "discard" => {
                if self.multi.take().is_some() {
                    self.multi_dirty = false;
                    self.unwatch_all();
                    Done::reply(self.ok())
                } else {
                    Done::reply(self.err(&p.errors.discard_without_multi, canon, args))
                }
            }
            "watch" | "unwatch" => Done::reply(self.ok()),
            "wait" => match (&p.data_types.readonly, self.replica_of()) {
                (Some(ro), Some(_)) if ro.wait.is_some() => match &ro.wait {
                    Some(spec) => Done::reply(self.err(spec, canon, args)),
                    None => self.miss(canon, args),
                },
                _ => self.miss(canon, args),
            },
            "shutdown" => {
                self.admin(&up, args);
                let has = |w: &str| {
                    args.iter()
                        .skip(1)
                        .any(|a| a.eq_ignore_ascii_case(w.as_bytes()))
                };
                let known = args.iter().skip(1).all(|a| {
                    ["SAVE", "NOSAVE", "NOW", "FORCE", "ABORT"]
                        .iter()
                        .any(|w| a.eq_ignore_ascii_case(w.as_bytes()))
                });
                let how = has("SAVE") || has("NOSAVE") || has("NOW") || has("FORCE");
                if !known || (has("SAVE") && has("NOSAVE")) || (has("ABORT") && how) {
                    return Done::reply(self.err(&p.errors.syntax, canon, args));
                }
                if !has("NOSAVE") {
                    self.persist(&up);
                    self.count_save(false);
                }
                match &p.replies.shutdown {
                    // An error reply means the shutdown "failed": the connection stays open.
                    Some(s) => {
                        let d = Done::reply(self.build(s, &[]));
                        if matches!(d.outcome, Outcome::Error { .. }) {
                            d
                        } else {
                            d.closing(EndReason::Shutdown)
                        }
                    }
                    None => Done::many(vec![]).closing(EndReason::Shutdown),
                }
            }
            "migrate" | "sync" | "psync" | "swapdb" | "failover" | "acl" | "cluster" => {
                self.admin(&up, args);
                self.miss(canon, args)
            }
            _ => self.miss(canon, args),
        }
    }

    /// The commands of the persona's `data_types` blocks; `None`: as without the block.
    fn exec_typed(&mut self, canon: &str, args: &[Bytes]) -> Option<Done> {
        match canon {
            "zadd" | "zincrby" | "zscore" | "zmscore" | "zcard" | "zrank" | "zrevrank"
            | "zrange" | "zrevrange" | "zrangebyscore" | "zrevrangebyscore" | "zrangebylex"
            | "zrevrangebylex" | "zcount" | "zlexcount" | "zrem" | "zremrangebyrank"
            | "zremrangebyscore" | "zremrangebylex" | "zpopmin" | "zpopmax" | "zmpop" | "zscan" => {
                self.zset_cmd(canon, args)
            }
            "geoadd"
            | "geodist"
            | "geopos"
            | "geohash"
            | "geosearch"
            | "geosearchstore"
            | "georadius"
            | "georadius_ro"
            | "georadiusbymember"
            | "georadiusbymember_ro" => self.geo_cmd(canon, args),
            "xadd" | "xlen" | "xrange" | "xrevrange" | "xread" | "xdel" | "xtrim" | "xgroup"
            | "xinfo" | "xreadgroup" | "xack" | "xpending" | "xclaim" | "xautoclaim" | "xsetid"
            | "xdelex" | "xackdel" => self.stream_cmd(canon, args),
            "setbit" | "getbit" | "bitcount" | "bitpos" | "bitop" | "bitfield" | "bitfield_ro" => {
                self.bit_cmd(canon, args)
            }
            "pfadd" | "pfcount" | "pfmerge" => self.hll_cmd(canon, args),
            "linsert" | "lpos" | "lset" | "lrem" | "ltrim" | "lpushx" | "rpushx" | "rpoplpush"
            | "lmove" | "lmpop" => self.list_cmd(canon, args),
            "blpop" | "brpop" | "blmove" | "brpoplpush" | "blmpop" | "bzpopmin" | "bzpopmax"
            | "bzmpop" => self.blocking_cmd(canon, args),
            "object" | "memory" => self.object_cmd(canon, args),
            "spop" | "srandmember" | "sinter" | "sunion" | "sdiff" | "sinterstore"
            | "sunionstore" | "sdiffstore" | "sintercard" | "smismember" | "smove" | "setrange"
            | "getrange" | "substr" | "copy" | "touch" | "expiretime" | "pexpiretime" | "getex"
            | "hscan" | "sscan" | "hrandfield" | "hstrlen" => self.extra_cmd(canon, args),
            "watch" | "unwatch" => {
                let spec = self.p.data_types.watch.clone()?;
                Some(if canon == "unwatch" {
                    self.unwatch_all();
                    Done::reply(self.ok())
                } else if self.multi.is_some() {
                    Done::reply(self.err(&spec.inside_multi, canon, args))
                } else {
                    self.watch_cmd(args)
                })
            }
            _ => None,
        }
    }

    /// Commands answered from the scope's state when the persona models them; `None`: as
    /// without (recordings, then the miss).
    fn exec_stateful(&mut self, canon: &str, args: &[Bytes]) -> Option<Done> {
        match canon {
            "replconf" => self.replconf(args),
            "psync" | "sync" => self.sync_cmd(canon, args),
            "acl" => self.acl_cmd(canon, args),
            _ => None,
        }
    }

    fn admin(&mut self, up: &str, args: &[Bytes]) {
        self.emit(RedisEventKind::Admin {
            command: up.to_owned(),
            args: self.rec_cmd_args(args),
        });
    }

    // ----------------------------------------------------------------------------------------
    // Connection commands
    // ----------------------------------------------------------------------------------------

    fn subscribed(&self) -> usize {
        self.channels.len().saturating_add(self.patterns.len())
    }

    fn ping(&mut self, args: &[Bytes]) -> Done {
        if args.len() > 2 {
            return Done::reply(self.err(&self.p.errors.wrong_arity, "ping", args));
        }
        if self.proto < 3 && (self.subscribed() > 0 || !self.shard.is_empty()) {
            let vars: Vars = vec![("arg", lossy(arg(args, 1)))];
            let r = match self.build(&self.p.replies.pubsub_ping, &vars) {
                // The message is binary-safe: substitute it as bytes when the persona shapes
                // the reply as an array whose last element is the message.
                Reply::V(Value::Array(mut v)) if args.len() > 1 && !v.is_empty() => {
                    if let Some(last) = v.last_mut() {
                        *last = Value::Bulk(args.get(1).cloned().unwrap_or_default());
                    }
                    Reply::V(Value::Array(v))
                }
                other => other,
            };
            return Done::reply(r);
        }
        match args.get(1) {
            Some(m) => Done::reply(bulk(m.clone())),
            None => Done::reply(self.build(&self.p.replies.pong, &[])),
        }
    }

    fn reset(&mut self) -> Done {
        self.unwatch_all();
        self.multi = None;
        self.multi_dirty = false;
        self.channels.clear();
        self.patterns.clear();
        self.shard.clear();
        self.monitor = false;
        self.db = 0;
        self.proto = 2;
        self.client_name = None;
        if self.p.auth.required || self.default_guarded() {
            self.authed = false;
        }
        self.user = None;
        self.principal = None;
        Done::reply(self.build(&self.p.replies.reset, &[]))
    }

    /// Captures a credential and asks the policy; the verdict is applied to the connection
    /// when `apply` (the command is not refused for another reason).
    async fn credential(
        &mut self,
        user: Option<&[u8]>,
        pass: &[u8],
        via: &str,
        apply: bool,
    ) -> bool {
        let form = if user.is_some() {
            AuthForm::UserPassword
        } else {
            AuthForm::PasswordOnly
        };
        let username = user.map_or_else(|| self.p.auth.default_user.clone(), lossy);
        let secret = match std::str::from_utf8(pass) {
            Ok(s) => CapturedSecret::Plaintext {
                password: s.to_owned(),
            },
            Err(_) => CapturedSecret::PlaintextBytes {
                password: pass.to_vec(),
            },
        };
        let cred = CapturedCredential {
            mechanism: "password".into(),
            username: Some(username.clone()),
            domain: None,
            workstation: self.client_name.as_deref().map(lossy),
            secret,
        };
        let nopass = user.is_some()
            && self
                .p
                .auth
                .nopass_users
                .iter()
                .any(|u| u.as_bytes() == user.unwrap_or_default());
        // Users and passwords the scope set decide by themselves.
        let verdict = self.state_verdict(user, pass);
        // `AUTH <password>` without a password configured is not a refused login.
        let unconfigured = user.is_none() && !self.p.auth.required && verdict.is_none();
        let decision = match verdict {
            Some(true) => AuthDecision::Accept {
                principal: self.principal.clone().unwrap_or_else(|| username.clone()),
            },
            Some(false) => AuthDecision::Reject,
            None if nopass => AuthDecision::Accept {
                principal: username.clone(),
            },
            None => {
                let h = Arc::clone(&self.h);
                let conn = self.conn.clone();
                h.auth_policy().check(&conn, SERVICE, &cred).await
            }
        };
        self.st.credentials = self.st.credentials.saturating_add(1);
        let kept = self.emit_credential(RedisEventKind::Credential {
            credential: cred,
            form,
            via: via.into(),
            decision: decision.clone(),
        });
        if kept {
            let places = self
                .login
                .iter()
                .map(|(a, r)| (a.clone(), r.part.clone()))
                .collect();
            self.mask(places);
        }
        match decision {
            AuthDecision::Accept { .. } if !apply => false,
            AuthDecision::Accept { principal } => {
                self.authed = true;
                self.user = Some(username);
                // A login the scope decided keeps the scope (and the keyspace) it was made in.
                if verdict.is_none() {
                    self.principal = Some(principal);
                }
                true
            }
            AuthDecision::Reject => {
                if !unconfigured {
                    self.acl_log_auth(&username);
                }
                pause(self.p.auth.failure_delay.draw(self.env.as_ref())).await;
                false
            }
        }
    }

    /// Emits one credential for each password, and returns the places of those the handler
    /// kept. Nothing is checked, so the decision is always a refusal.
    fn report(
        &mut self,
        found: Vec<(Bytes, Reportable)>,
    ) -> Vec<(Bytes, Option<std::ops::Range<usize>>)> {
        let mut kept = Vec::new();
        for (
            argument,
            Reportable {
                part,
                user,
                via,
                value,
                ..
            },
        ) in found
        {
            let form = if user.is_some() {
                AuthForm::UserPassword
            } else {
                AuthForm::PasswordOnly
            };
            let secret = match value {
                secrets::Value::Sha256(value) => CapturedSecret::Hash {
                    scheme: "sha256".into(),
                    value,
                },
                secrets::Value::Password(p) => {
                    let p = p
                        .get(..p.len().min(self.p.limits.max_recorded_arg))
                        .unwrap_or(&[]);
                    match std::str::from_utf8(p) {
                        Ok(t) => CapturedSecret::Plaintext {
                            password: t.to_owned(),
                        },
                        Err(_) => CapturedSecret::PlaintextBytes {
                            password: p.to_vec(),
                        },
                    }
                }
            };
            self.st.credentials = self.st.credentials.saturating_add(1);
            let reported = self.emit_credential(RedisEventKind::Credential {
                credential: CapturedCredential {
                    mechanism: "password".into(),
                    username: user.as_deref().map(lossy),
                    domain: None,
                    workstation: self.client_name.as_deref().map(lossy),
                    secret,
                },
                form,
                via,
                decision: AuthDecision::Reject,
            });
            if reported {
                kept.push((argument, part));
            }
        }
        kept
    }

    async fn auth(&mut self, args: &[Bytes]) -> Done {
        let p = Arc::clone(&self.p);
        let (user, pass) = match args.len() {
            2 => (None, arg(args, 1)),
            3 if p.auth.users => (Some(arg(args, 1)), arg(args, 2)),
            _ => return Done::reply(self.err(&p.errors.syntax, "auth", args)),
        };
        // `AUTH <password>` when no password is asked for is refused whatever it holds: the
        // connection keeps its user.
        let configured = p.auth.required || user.is_some() || self.default_guarded();
        let accepted = self.credential(user, pass, "auth", configured).await;
        if !configured {
            return Done::reply(self.err(&p.auth.not_configured, "auth", args));
        }
        if accepted {
            Done::reply(self.build(&p.auth.ok, &[]))
        } else {
            Done::reply(self.err(&p.auth.wrongpass, "auth", args))
        }
    }

    fn valid_client_name(name: &[u8]) -> bool {
        name.iter().all(|&b| (b'!'..=b'~').contains(&b))
    }

    async fn hello(&mut self, args: &[Bytes]) -> Done {
        let p = Arc::clone(&self.p);
        let mut ver = self.proto;
        let mut asked = None;
        if let Some(v) = args.get(1) {
            asked = Some(lossy(v));
            match parse_int(v) {
                Some(n) if (2..=i64::from(p.protocol.max_proto)).contains(&n) => {
                    ver = u8::try_from(n).unwrap_or(2);
                }
                Some(_) => return Done::reply(self.err(&p.protocol.noproto, "hello", args)),
                None => {
                    let spec = p
                        .protocol
                        .version_not_integer
                        .as_ref()
                        .unwrap_or(&p.errors.not_integer);
                    return Done::reply(self.err(spec, "hello", args));
                }
            }
        }
        let mut creds = None;
        let mut name = None;
        let mut i = 2;
        while i < args.len() {
            let opt = upper(arg(args, i));
            let more = args.len() - i - 1;
            if opt == "AUTH" && more >= 2 {
                creds = Some((arg(args, i + 1).to_vec(), arg(args, i + 2).to_vec()));
                i += 3;
            } else if opt == "SETNAME" && more >= 1 {
                let n = Bytes::copy_from_slice(arg(args, i + 1));
                if !Self::valid_client_name(&n) {
                    return Done::reply(self.err(&p.errors.client_name, "hello", args));
                }
                name = Some(n);
                i += 2;
            } else {
                let spec = p.protocol.hello_syntax.as_ref().unwrap_or(&p.errors.syntax);
                let vars: Vars = vec![("arg", raw_text(arg(args, i)))];
                return Done::reply(self.err_with(spec, "hello", args, vars));
            }
        }
        if let Some((u, pw)) = &creds
            && !self.credential(Some(u.as_slice()), pw, "hello", true).await
        {
            return Done::reply(self.err(&p.auth.wrongpass, "hello", args));
        }
        if !self.authed {
            return Done::reply(self.err(&p.auth.hello_noauth, "hello", args));
        }
        if let Some(n) = &name {
            self.client_name = (!n.is_empty()).then(|| n.clone());
        }
        self.proto = ver;
        self.emit(RedisEventKind::ClientInfo {
            source: ClientInfoSource::Hello,
            protocol: asked,
            name: name.as_deref().map(|n| self.rec(n)),
            lib_name: None,
            lib_ver: None,
        });
        let pairs = p
            .protocol
            .hello
            .iter()
            .map(|(k, spec)| (bulk(Bytes::from(k.clone())), self.build(spec, &[])))
            .collect();
        Done::reply(self.agg_map(pairs))
    }

    fn select(&mut self, args: &[Bytes]) -> Done {
        let p = Arc::clone(&self.p);
        match parse_int(arg(args, 1)) {
            None => Done::reply(self.err(&p.errors.not_integer, "select", args)),
            Some(n) if n < 0 || n >= i64::from(p.server.databases) => {
                Done::reply(self.err(&p.errors.db_out_of_range, "select", args))
            }
            Some(n) => {
                self.db = u32::try_from(n).unwrap_or(0);
                Done::reply(self.ok())
            }
        }
    }

    // ----------------------------------------------------------------------------------------
    // Keyspace
    // ----------------------------------------------------------------------------------------

    /// The name of the connection's view of the keyspace.
    fn view_name(&self) -> String {
        self.h.principal_key(&self.conn, self.principal.as_deref())
    }

    fn view<R>(&self, f: impl FnOnce(&mut View<'_>) -> R) -> R {
        let key = self.view_name();
        self.h.store().with_view(&key, self.now_ms(), |v| {
            let r = f(v);
            self.worked.fetch_add(v.worked, Ordering::Relaxed);
            v.worked = 0;
            r
        })
    }

    fn kerr(&mut self, e: KErr, command: &str, args: &[Bytes]) -> Reply {
        let p = Arc::clone(&self.p);
        match e {
            KErr::WrongType => self.err(&p.errors.wrong_type, command, args),
            KErr::NotInteger => self.err(&p.errors.not_integer, command, args),
            KErr::Overflow => {
                let spec = p.data_types.core.as_ref().map(|c| &c.incr_overflow);
                self.err(spec.unwrap_or(&p.errors.not_integer), command, args)
            }
            KErr::Expire => self.err(&p.errors.invalid_expire, command, args),
            KErr::Full => {
                self.anomaly(AnomalyKind::OverlayFull, command);
                self.err(&p.errors.oom, command, args)
            }
        }
    }

    fn read(&self, key: &[u8]) -> Option<Slot> {
        self.peek_value(key, |e| e.cloned())
    }

    /// The same for the commands that ask about a key without using it (`TYPE`, `EXISTS`,
    /// `TTL`, `EXPIRETIME`): counted as a hit or a miss, not as an access.
    fn look(&self, key: &[u8]) -> Option<Slot> {
        let db = self.db;
        let c = &self.h.store().counters;
        self.view(|v| {
            let slot = v.slot(db, key);
            v.worked = v
                .worked
                .saturating_add(slot.as_ref().map_or(0, |e| e.data.weight()));
            let counter = if slot.is_some() { &c.hits } else { &c.misses };
            counter.fetch_add(1, Ordering::Relaxed);
            slot
        })
    }

    /// Runs `f` on the value of `key` without copying it: counted as a hit or a miss, and as
    /// an access of the key.
    fn peek_value<R>(&self, key: &[u8], f: impl FnOnce(Option<&Slot>) -> R) -> R {
        let db = self.db;
        let c = &self.h.store().counters;
        self.view(|v| {
            let mut weight = 0;
            let (r, found) = v.peek_slot(db, key, |e| {
                let found = e.is_some();
                weight = e.map_or(0, |e| e.data.weight());
                (f(e), found)
            });
            v.worked = v.worked.saturating_add(weight);
            if found {
                v.touch(db, key);
            }
            if found { &c.hits } else { &c.misses }.fetch_add(1, Ordering::Relaxed);
            r
        })
    }

    /// Read-modify-write of one key under the store lock.
    fn modify<R>(
        &mut self,
        command: &str,
        args: &[Bytes],
        key: &[u8],
        f: impl FnOnce(Option<Slot>, u64) -> Result<(Change, R), KErr>,
    ) -> Result<R, Reply> {
        let db = self.db;
        let r = self.view(|v| {
            let now = v.now_ms();
            let (ch, r) = f(v.slot(db, key), now)?;
            match ch {
                Change::Keep => {}
                Change::Delete => {
                    v.del(db, key).map_err(|_| KErr::Full)?;
                }
                Change::Set(e) => v.set_slot(db, key, e).map_err(|_| KErr::Full)?,
            }
            Ok(r)
        });
        r.map_err(|e| self.kerr(e, command, args))
    }

    fn flush_cmd(&mut self, canon: &str, args: &[Bytes]) -> Done {
        let mode_ok = match args.len() {
            1 => true,
            2 => {
                let m = arg(args, 1);
                m.eq_ignore_ascii_case(b"ASYNC") || m.eq_ignore_ascii_case(b"SYNC")
            }
            _ => false,
        };
        if !mode_ok {
            return Done::reply(self.err(&self.p.errors.syntax, canon, args));
        }
        self.admin(&canon.to_ascii_uppercase(), args);
        let (db, all) = (self.db, canon == "flushall");
        let dbs = self.p.server.databases;
        self.view(|v| {
            if all {
                (0..dbs).for_each(|d| v.flush(d));
            } else {
                v.flush(db);
            }
        });
        Done::reply(self.ok())
    }

    /// Keys of `db` in hash-table order: `(table size, [(bucket, key)])` sorted by bucket,
    /// then chain position. Without a persona layout: one bucket per key in byte order.
    fn table_order(&self, db: u32) -> (u64, Vec<(u64, Bytes)>) {
        let keys = self.view(|v| v.keys(db));
        let Some(l) = &self.p.keyspace_layout else {
            let n = u64::try_from(keys.len()).unwrap_or(u64::MAX);
            return (
                n.max(1),
                keys.into_iter()
                    .enumerate()
                    .map(|(i, k)| (u64::try_from(i).unwrap_or(u64::MAX), k))
                    .collect(),
            );
        };
        let count = u64::try_from(keys.len()).unwrap_or(u64::MAX);
        let mut size = l.table_size.max(1);
        while count > size.saturating_mul(l.max_load) && size < 1 << 32 {
            size = size.saturating_mul(2);
        }
        let hash = |k: &[u8]| -> u64 {
            let d = Sha256::digest(k);
            u64::from_le_bytes(d.get(..8).and_then(|b| b.try_into().ok()).unwrap_or([0; 8]))
        };
        let grow = size / l.table_size.max(1);
        let mut placed: Vec<(u64, usize, Bytes)> = keys
            .into_iter()
            .map(|k| {
                let known = l.buckets.iter().filter(|b| b.db == db).find_map(|b| {
                    b.keys
                        .iter()
                        .position(|x| x.as_bytes() == &k[..])
                        .map(|pos| (b.bucket, pos))
                });
                let h = hash(&k);
                match known {
                    // Higher bits of a grown table: from the key hash.
                    Some((b, pos)) => (
                        b + l.table_size * ((h >> 32) % grow.max(1)),
                        pos.saturating_add(1),
                        k,
                    ),
                    None => (h & (size - 1), 0, k),
                }
            })
            .collect();
        placed.sort_by(|a, b| (a.0, a.1, &a.2).cmp(&(b.0, b.1, &b.2)));
        (size, placed.into_iter().map(|(b, _, k)| (b, k)).collect())
    }

    fn keys(&mut self, args: &[Bytes]) -> Done {
        let db = self.db;
        let pat = arg(args, 1).to_vec();
        let keys: Vec<Bytes> = self.table_order(db).1.into_iter().map(|(_, k)| k).collect();
        Done::reply(Reply::V(Value::Array(
            keys.into_iter()
                .filter(|k| glob_match(&pat, k, false))
                .map(Value::Bulk)
                .collect(),
        )))
    }

    fn scan(&mut self, args: &[Bytes]) -> Done {
        let p = Arc::clone(&self.p);
        let Some(cursor) = std::str::from_utf8(arg(args, 1))
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
        else {
            return Done::reply(self.err(&p.errors.invalid_cursor, "scan", args));
        };
        let (mut pat, mut cnt, mut ty) = (None, 10usize, None);
        let mut i = 2;
        while i < args.len() {
            let opt = upper(arg(args, i));
            if opt == "NOVALUES"
                && let Some(spec) = &p.data_types.hash_commands
            {
                return Done::reply(self.err(&spec.novalues, "scan", args));
            }
            let Some(val) = args.get(i + 1) else {
                return Done::reply(self.err(&p.errors.syntax, "scan", args));
            };
            match opt.as_str() {
                "MATCH" => pat = Some(val.to_vec()),
                "COUNT" => match parse_int(val) {
                    Some(n) if n >= 1 => cnt = usize::try_from(n).unwrap_or(usize::MAX),
                    Some(_) => return Done::reply(self.err(&p.errors.syntax, "scan", args)),
                    None => return Done::reply(self.err(&p.errors.not_integer, "scan", args)),
                },
                "TYPE" => ty = Some(lossy(val).to_ascii_lowercase()),
                _ => return Done::reply(self.err(&p.errors.syntax, "scan", args)),
            }
            i += 2;
        }
        let db = self.db;
        let (next, sampled) = if self.p.keyspace_layout.is_some() {
            // The server's reverse-binary cursor over the buckets: at least one bucket, then
            // more while fewer than COUNT keys were seen, at most COUNT×10 more buckets.
            let (size, order) = self.table_order(db);
            let mask = size - 1;
            let mut v = cursor;
            let mut out = Vec::new();
            let mut budget = u64::try_from(cnt).unwrap_or(u64::MAX).saturating_mul(10);
            loop {
                let b = v & mask;
                out.extend(
                    order
                        .iter()
                        .filter(|(x, _)| *x == b)
                        .map(|(_, k)| k.clone()),
                );
                v |= !mask;
                v = v.reverse_bits().wrapping_add(1).reverse_bits();
                if v == 0 || out.len() >= cnt || budget == 0 {
                    break;
                }
                budget -= 1;
            }
            (v, out)
        } else {
            let keys = self.view(|v| v.keys(db));
            let start = usize::try_from(cursor)
                .unwrap_or(usize::MAX)
                .min(keys.len());
            let end = start.saturating_add(cnt).min(keys.len());
            let next = if end >= keys.len() { 0 } else { end };
            (
                u64::try_from(next).unwrap_or(0),
                keys.get(start..end).unwrap_or(&[]).to_vec(),
            )
        };
        let found: Vec<Bytes> = self.view(|v| {
            sampled
                .into_iter()
                .filter(|k| pat.as_deref().is_none_or(|pt| glob_match(pt, k, false)))
                .filter(|k| {
                    ty.as_deref()
                        .is_none_or(|t| v.slot(db, k).is_some_and(|e| e.data.type_name() == t))
                })
                .collect()
        });
        Done::reply(Reply::V(Value::Array(vec![
            Value::Bulk(Bytes::from(next.to_string())),
            Value::Array(found.into_iter().map(Value::Bulk).collect()),
        ])))
    }

    fn randomkey(&mut self) -> Done {
        let db = self.db;
        let keys = self.view(|v| v.keys(db));
        if keys.is_empty() {
            return Done::reply(null());
        }
        let r = u64::from_le_bytes(rsh_base::random_array::<8>(self.env.as_ref()));
        let idx = usize::try_from(r % u64::try_from(keys.len()).unwrap_or(1)).unwrap_or(0);
        Done::reply(Reply::V(opt_bulk(keys.get(idx).cloned())))
    }

    fn type_cmd(&mut self, args: &[Bytes]) -> Done {
        let t = self
            .look(arg(args, 1))
            .map_or("none", |e| e.data.type_name());
        Done::reply(Reply::V(Value::simple(t)))
    }

    fn exists(&mut self, args: &[Bytes]) -> Done {
        let n = args
            .iter()
            .skip(1)
            .filter(|k| self.look(k).is_some())
            .count();
        Done::reply(count(n))
    }

    fn del(&mut self, args: &[Bytes]) -> Done {
        let db = self.db;
        let keys: Vec<Bytes> = args.iter().skip(1).cloned().collect();
        let r = self.view(|v| {
            let mut n = 0usize;
            for k in &keys {
                if v.del(db, k)? {
                    n = n.saturating_add(1);
                }
            }
            Ok(n)
        });
        match r {
            Ok(n) => {
                if n == 0 {
                    self.prop = server::Prop::Nothing;
                }
                Done::reply(count(n))
            }
            Err(crate::keyspace::Full) => Done::reply(self.kerr(KErr::Full, "del", args)),
        }
    }

    fn string_of(e: Option<Slot>) -> Result<Option<Bytes>, KErr> {
        match e {
            None => Ok(None),
            Some(Slot {
                data: Stored::Str(b),
                ..
            }) => Ok(Some(b)),
            Some(_) => Err(KErr::WrongType),
        }
    }

    fn get_like(&mut self, canon: &str, args: &[Bytes]) -> Done {
        let key = arg(args, 1).to_vec();
        let r: Result<Option<Bytes>, Reply> = match canon {
            "getdel" => self.modify(canon, args, &key, |e, _| {
                let v = Self::string_of(e)?;
                Ok((
                    if v.is_some() {
                        Change::Delete
                    } else {
                        Change::Keep
                    },
                    v,
                ))
            }),
            "getset" => {
                let new = Bytes::copy_from_slice(arg(args, 2));
                self.modify(canon, args, &key, |e, _| {
                    let v = Self::string_of(e)?;
                    Ok((
                        Change::Set(Slot {
                            data: Stored::Str(new),
                            expire_at_ms: None,
                        }),
                        v,
                    ))
                })
            }
            _ => {
                let e = self.read(&key);
                Self::string_of(e).map_err(|e| self.kerr(e, canon, args))
            }
        };
        match &r {
            Ok(v) if canon == "getdel" => {
                self.prop = if v.is_some() {
                    server::Prop::Instead(vec![vec![Bytes::from_static(b"DEL"), Bytes::from(key)]])
                } else {
                    server::Prop::Nothing
                };
            }
            Ok(_) if canon == "getset" => {
                self.prop = server::Prop::Instead(vec![vec![
                    Bytes::from_static(b"SET"),
                    Bytes::from(key),
                    args.get(2).cloned().unwrap_or_default(),
                ]]);
            }
            _ => {}
        }
        match r {
            Err(reply) => Done::reply(reply),
            Ok(v) if canon == "strlen" => Done::reply(count(v.map_or(0, |b| b.len()))),
            Ok(v) => Done::reply(Reply::V(opt_bulk(v))),
        }
    }

    /// Absolute expiry from a relative or absolute amount in seconds or milliseconds.
    fn expiry(now: u64, n: i64, millis: bool, absolute: bool) -> Option<u64> {
        let ms = if millis { n } else { n.checked_mul(1000)? };
        let ms = u64::try_from(ms).ok()?;
        if absolute {
            Some(ms)
        } else {
            // The server's clock is a signed 64-bit number of milliseconds.
            let at = now.checked_add(ms)?;
            i64::try_from(at).ok()?;
            Some(at)
        }
    }

    fn set(&mut self, args: &[Bytes]) -> Done {
        let p = Arc::clone(&self.p);
        let (mut nx, mut xx, mut get, mut keepttl) = (false, false, false, false);
        let mut exp: Option<(i64, bool, bool)> = None;
        let mut i = 3;
        while i < args.len() {
            let opt = upper(arg(args, i));
            match opt.as_str() {
                "NX" if !xx => nx = true,
                "XX" if !nx => xx = true,
                "GET" => get = true,
                "KEEPTTL" if exp.is_none() => keepttl = true,
                "EX" | "PX" | "EXAT" | "PXAT" if exp.is_none() && !keepttl => {
                    let Some(v) = args.get(i + 1) else {
                        return Done::reply(self.err(&p.errors.syntax, "set", args));
                    };
                    let Some(n) = parse_int(v) else {
                        return Done::reply(self.err(&p.errors.not_integer, "set", args));
                    };
                    if n <= 0 {
                        return Done::reply(self.err(&p.errors.invalid_expire, "set", args));
                    }
                    exp = Some((n, opt.starts_with('P'), opt.ends_with("AT")));
                    i += 1;
                }
                _ => return Done::reply(self.err(&p.errors.syntax, "set", args)),
            }
            i += 1;
        }
        let key = arg(args, 1).to_vec();
        let val = Bytes::copy_from_slice(arg(args, 2));
        let streamed = val.clone();
        let mut expires = None;
        let r = self.modify("set", args, &key, |e, now| {
            if get
                && e.as_ref()
                    .is_some_and(|e| !matches!(e.data, Stored::Str(_)))
            {
                return Err(KErr::WrongType);
            }
            let exists = e.is_some();
            let old_ttl = e.as_ref().and_then(|e| e.expire_at_ms);
            let old = match e {
                Some(Slot {
                    data: Stored::Str(b),
                    ..
                }) => Some(b),
                _ => None,
            };
            if (nx && exists) || (xx && !exists) {
                return Ok((Change::Keep, (false, old)));
            }
            let expire_at_ms = match exp {
                Some((n, ms, abs)) => Some(Self::expiry(now, n, ms, abs).ok_or(KErr::Expire)?),
                None if keepttl => old_ttl,
                None => None,
            };
            expires = expire_at_ms.filter(|_| exp.is_some());
            Ok((
                Change::Set(Slot {
                    data: Stored::Str(val),
                    expire_at_ms,
                }),
                (true, old),
            ))
        });
        if let Ok((written, _)) = &r {
            self.prop = match (written, expires) {
                (false, _) => server::Prop::Nothing,
                // Replicas get the absolute expiry, and never `GET`.
                (true, Some(at)) => server::Prop::Instead(vec![vec![
                    Bytes::from_static(b"SET"),
                    Bytes::from(key),
                    streamed,
                    Bytes::from_static(b"PXAT"),
                    Bytes::from(at.to_string()),
                ]]),
                (true, None) if get => server::Prop::Instead(vec![
                    args.iter()
                        .enumerate()
                        .filter(|(i, a)| *i < 3 || !a.eq_ignore_ascii_case(b"GET"))
                        .map(|(_, a)| a.clone())
                        .collect(),
                ]),
                (true, None) => server::Prop::AsSent,
            };
        }
        match r {
            Err(reply) => Done::reply(reply),
            Ok((_, old)) if get => Done::reply(Reply::V(opt_bulk(old))),
            Ok((true, _)) => Done::reply(self.ok()),
            Ok((false, _)) => Done::reply(null()),
        }
    }

    fn set_variant(&mut self, canon: &str, args: &[Bytes]) -> Done {
        let p = Arc::clone(&self.p);
        let key = arg(args, 1).to_vec();
        if canon == "setnx" {
            let val = Bytes::copy_from_slice(arg(args, 2));
            let r = self.modify(canon, args, &key, |e, _| {
                if e.is_some() {
                    return Ok((Change::Keep, 0));
                }
                Ok((
                    Change::Set(Slot {
                        data: Stored::Str(val),
                        expire_at_ms: None,
                    }),
                    1,
                ))
            });
            if matches!(r, Ok(0)) {
                self.prop = server::Prop::Nothing;
            }
            return Done::reply(r.map_or_else(|e| e, int));
        }
        let Some(n) = parse_int(arg(args, 2)) else {
            return Done::reply(self.err(&p.errors.not_integer, canon, args));
        };
        if n <= 0 {
            return Done::reply(self.err(&p.errors.invalid_expire, canon, args));
        }
        let val = Bytes::copy_from_slice(arg(args, 3));
        let millis = canon == "psetex";
        let streamed = val.clone();
        let r = self.modify(canon, args, &key, |_, now| {
            let at = Self::expiry(now, n, millis, false).ok_or(KErr::Expire)?;
            Ok((
                Change::Set(Slot {
                    data: Stored::Str(val),
                    expire_at_ms: Some(at),
                }),
                at,
            ))
        });
        match r {
            Err(reply) => Done::reply(reply),
            Ok(at) => {
                self.prop = server::Prop::Instead(vec![vec![
                    Bytes::from_static(b"SET"),
                    Bytes::from(key),
                    streamed,
                    Bytes::from_static(b"PXAT"),
                    Bytes::from(at.to_string()),
                ]]);
                Done::reply(self.ok())
            }
        }
    }

    fn mget(&mut self, args: &[Bytes]) -> Done {
        let vals = args
            .iter()
            .skip(1)
            .map(|k| {
                // Without a copy of a value that is not a string.
                self.peek_value(k, |slot| match slot.map(|s| &s.data) {
                    Some(Stored::Str(b)) => Value::Bulk(b.clone()),
                    _ => Value::Null,
                })
            })
            .collect();
        Done::reply(Reply::V(Value::Array(vals)))
    }

    fn mset(&mut self, args: &[Bytes]) -> Done {
        if args.len().is_multiple_of(2) {
            let p = Arc::clone(&self.p);
            return Done::reply(self.err(&p.errors.wrong_arity, "mset", args));
        }
        let db = self.db;
        let pairs: Vec<(Bytes, Bytes)> = args
            .get(1..)
            .unwrap_or(&[])
            .chunks(2)
            .filter_map(|c| Some((c.first()?.clone(), c.get(1)?.clone())))
            .collect();
        let r = self.view(|v| {
            for (k, val) in pairs {
                v.set_slot(
                    db,
                    &k,
                    Slot {
                        data: Stored::Str(val),
                        expire_at_ms: None,
                    },
                )?;
            }
            Ok(())
        });
        match r {
            Ok(()) => Done::reply(self.ok()),
            Err(crate::keyspace::Full) => Done::reply(self.kerr(KErr::Full, "mset", args)),
        }
    }

    fn incr(&mut self, canon: &str, args: &[Bytes]) -> Done {
        let p = Arc::clone(&self.p);
        let by = match canon {
            "incr" => 1,
            "decr" => -1,
            _ => match parse_int(arg(args, 2)) {
                Some(n) if canon == "incrby" => n,
                Some(n) => match n.checked_neg() {
                    Some(n) => n,
                    None => {
                        let spec = p.data_types.core.as_ref().map(|c| &c.decr_overflow);
                        let spec = spec.unwrap_or(&p.errors.not_integer);
                        return Done::reply(self.err(spec, canon, args));
                    }
                },
                None => return Done::reply(self.err(&p.errors.not_integer, canon, args)),
            },
        };
        let key = arg(args, 1).to_vec();
        let r = self.modify(canon, args, &key, |e, _| {
            let ttl = e.as_ref().and_then(|e| e.expire_at_ms);
            let cur = match Self::string_of(e)? {
                None => 0,
                Some(b) => parse_int(&b).ok_or(KErr::NotInteger)?,
            };
            let n = cur.checked_add(by).ok_or(KErr::Overflow)?;
            Ok((
                Change::Set(Slot {
                    data: Stored::Str(Bytes::from(n.to_string())),
                    expire_at_ms: ttl,
                }),
                n,
            ))
        });
        Done::reply(r.map_or_else(|e| e, int))
    }

    fn append(&mut self, args: &[Bytes]) -> Done {
        let key = arg(args, 1).to_vec();
        let add = arg(args, 2).to_vec();
        let max = self.p.limits.max_bulk_len;
        let mut existed = false;
        let before = self.string_before(&key);
        let r = self.modify("append", args, &key, |e, _| {
            existed = e.is_some();
            let ttl = e.as_ref().and_then(|e| e.expire_at_ms);
            let mut cur = Self::string_of(e)?.map(|b| b.to_vec()).unwrap_or_default();
            if cur.len().saturating_add(add.len()) > max {
                return Err(KErr::Full);
            }
            cur.extend_from_slice(&add);
            let n = cur.len();
            Ok((
                Change::Set(Slot {
                    data: Stored::Str(Bytes::from(cur)),
                    expire_at_ms: ttl,
                }),
                n,
            ))
        });
        if existed && r.is_ok() {
            self.mark_raw(&key);
            self.mark_grown(&key, before);
        }
        Done::reply(r.map_or_else(|e| e, count))
    }

    fn expire(&mut self, canon: &str, args: &[Bytes]) -> Done {
        let p = Arc::clone(&self.p);
        // The options are read before the time, as the server reads them.
        let (mut nx, mut xx, mut gt, mut lt) = (false, false, false, false);
        for a in args.iter().skip(3) {
            match upper(a).as_str() {
                "NX" => nx = true,
                "XX" => xx = true,
                "GT" => gt = true,
                "LT" => lt = true,
                _ => {
                    let spec = p
                        .data_types
                        .core
                        .as_ref()
                        .and_then(|c| c.expire_unsupported.as_ref());
                    let vars: Vars = vec![("arg", raw_text(a))];
                    let spec = spec.unwrap_or(&p.errors.syntax);
                    return Done::reply(self.err_with(spec, canon, args, vars));
                }
            }
        }
        if (nx && (xx || gt || lt)) || (gt && lt) {
            let spec = p.data_types.core.as_ref().map(|c| {
                if nx && (xx || gt || lt) {
                    &c.expire_options
                } else {
                    &c.gt_lt_options
                }
            });
            return Done::reply(self.err(spec.unwrap_or(&p.errors.syntax), canon, args));
        }
        let Some(n) = parse_int(arg(args, 2)) else {
            return Done::reply(self.err(&p.errors.not_integer, canon, args));
        };
        let millis = canon.starts_with('p');
        let absolute = canon.ends_with("at");
        // A time that does not fit is refused whether or not the key exists: in seconds, one
        // that has no milliseconds; counted from now, one past the last millisecond.
        let fits = if millis { Some(n) } else { n.checked_mul(1000) };
        let now = i64::try_from(self.now_ms()).unwrap_or(i64::MAX);
        if !fits.is_some_and(|ms| absolute || ms.checked_add(now).is_some() || ms < 0) {
            return Done::reply(self.err(&p.errors.invalid_expire, canon, args));
        }
        let key = arg(args, 1).to_vec();
        let mut applied = server::Prop::Nothing;
        let r = self.modify(canon, args, &key, |e, now| {
            let Some(mut e) = e else {
                return Ok((Change::Keep, 0));
            };
            let at = Self::expiry(now, n.max(0), millis, absolute).ok_or(KErr::Expire)?;
            let cur = e.expire_at_ms;
            let allowed = !((nx && cur.is_some()) || (xx && cur.is_none()))
                && !(gt && cur.is_none_or(|c| at <= c))
                && !(lt && cur.is_some_and(|c| at >= c));
            if !allowed {
                return Ok((Change::Keep, 0));
            }
            if n <= 0 || at <= now {
                applied = server::Prop::Instead(vec![vec![
                    Bytes::from_static(b"DEL"),
                    Bytes::copy_from_slice(&key),
                ]]);
                return Ok((Change::Delete, 1));
            }
            applied = server::Prop::Instead(vec![vec![
                Bytes::from_static(b"PEXPIREAT"),
                Bytes::copy_from_slice(&key),
                Bytes::from(at.to_string()),
            ]]);
            e.expire_at_ms = Some(at);
            Ok((Change::Set(e), 1))
        });
        self.prop = applied;
        Done::reply(r.map_or_else(|e| e, int))
    }

    fn ttl(&mut self, canon: &str, args: &[Bytes]) -> Done {
        let now = self.now_ms();
        let n = match self.look(arg(args, 1)) {
            None => -2,
            Some(Slot {
                expire_at_ms: None, ..
            }) => -1,
            Some(Slot {
                expire_at_ms: Some(at),
                ..
            }) => {
                let left = i64::try_from(at.saturating_sub(now)).unwrap_or(i64::MAX);
                if canon == "pttl" {
                    left
                } else {
                    left.saturating_add(500) / 1000
                }
            }
        };
        Done::reply(int(n))
    }

    fn persist_cmd(&mut self, args: &[Bytes]) -> Done {
        let key = arg(args, 1).to_vec();
        let r = self.modify("persist", args, &key, |e, _| match e {
            Some(mut e) if e.expire_at_ms.is_some() => {
                e.expire_at_ms = None;
                Ok((Change::Set(e), 1))
            }
            _ => Ok((Change::Keep, 0)),
        });
        if matches!(r, Ok(0)) {
            self.prop = server::Prop::Nothing;
        }
        Done::reply(r.map_or_else(|e| e, int))
    }

    fn rename(&mut self, canon: &str, args: &[Bytes]) -> Done {
        let p = Arc::clone(&self.p);
        let (src, dst) = (arg(args, 1).to_vec(), arg(args, 2).to_vec());
        let db = self.db;
        let nx = canon == "renamenx";
        let r = self.view(|v| {
            let Some(e) = v.slot(db, &src) else {
                return Ok(None);
            };
            if nx && src != dst && v.slot(db, &dst).is_some() {
                return Ok(Some(0));
            }
            if src != dst {
                let raw = v.is_raw(db, &src);
                v.set_slot(db, &dst, e)?;
                if raw {
                    v.mark_raw(db, &dst);
                }
                v.del(db, &src)?;
            }
            Ok(Some(1))
        });
        if matches!(r, Ok(Some(0))) || src == dst {
            self.prop = server::Prop::Nothing;
        }
        match r {
            Err(crate::keyspace::Full) => Done::reply(self.kerr(KErr::Full, canon, args)),
            Ok(None) => Done::reply(self.err(&p.errors.no_such_key, canon, args)),
            Ok(Some(n)) if nx => Done::reply(int(n)),
            Ok(Some(_)) => Done::reply(self.ok()),
        }
    }

    // Hashes ----------------------------------------------------------------------------------

    fn hash_of(e: Option<Slot>) -> Typed<HashValue> {
        match e {
            None => Ok(None),
            Some(Slot {
                data: Stored::Hash(kv),
                expire_at_ms,
            }) => Ok(Some((kv, expire_at_ms))),
            Some(_) => Err(KErr::WrongType),
        }
    }

    fn hset(&mut self, canon: &str, args: &[Bytes]) -> Done {
        if !args.len().is_multiple_of(2) {
            let p = Arc::clone(&self.p);
            return Done::reply(self.err(&p.errors.wrong_arity, canon, args));
        }
        let key = arg(args, 1).to_vec();
        let pairs: Vec<(Bytes, Bytes)> = args
            .get(2..)
            .unwrap_or(&[])
            .chunks(2)
            .filter_map(|c| Some((c.first()?.clone(), c.get(1)?.clone())))
            .collect();
        let only_new = canon == "hsetnx";
        let compact = self.rdb_encoding().compact;
        let r = self.modify(canon, args, &key, |e, _| {
            let (mut kv, ttl) = Self::hash_of(e)?.unwrap_or_default();
            let mut added = 0i64;
            let mut index = Finder::new(kv.iter().map(|(k, _)| k), pairs.len());
            // A field written again loses its expiry there and then.
            let mut times = (kv.expiring() > 0).then(|| Rewrite::new(kv.len()));
            for (f, v) in pairs {
                let at = index.find(kv.iter().map(|(k, _)| k), &f);
                match at {
                    Some(_) if only_new => {}
                    Some(at) => {
                        if let Some(slot) = kv.get_mut(at) {
                            slot.1 = v;
                        }
                        if let Some(times) = &mut times {
                            times.written_again(&mut kv, at);
                        }
                    }
                    None => {
                        index.appended(&f, kv.len());
                        kv.push((f, v));
                        if let Some(times) = &mut times {
                            times.appended();
                        }
                        added = added.saturating_add(1);
                    }
                }
            }
            if let Some(times) = times {
                let ordered =
                    compact.is_some_and(|c| kv.fits(c.hash_max_entries, c.hash_max_value));
                times.finish(&mut kv, ordered);
            }
            // `HSETNX` of a field that is there writes nothing.
            let change = if only_new && added == 0 {
                Change::Keep
            } else {
                Change::Set(Slot {
                    data: Stored::Hash(kv),
                    expire_at_ms: ttl,
                })
            };
            Ok((change, added))
        });
        if only_new && matches!(r, Ok(0)) {
            self.prop = server::Prop::Nothing;
        }
        match r {
            Err(reply) => Done::reply(reply),
            Ok(_) if canon == "hmset" => Done::reply(self.ok()),
            Ok(n) => Done::reply(int(n)),
        }
    }

    fn hread(&mut self, canon: &str, args: &[Bytes]) -> Done {
        let e = self.read(arg(args, 1));
        let kv = match Self::hash_of(e) {
            Err(e) => return Done::reply(self.kerr(e, canon, args)),
            Ok(h) => h.map(|(kv, _)| kv).unwrap_or_default(),
        };
        let index = Finder::new(kv.iter().map(|(k, _)| k), args.len().saturating_sub(2));
        let field = |f: &[u8]| {
            let at = index.find(kv.iter().map(|(k, _)| k), f)?;
            kv.get(at).map(|(_, v)| v.clone())
        };
        let r = match canon {
            "hget" => Reply::V(opt_bulk(field(arg(args, 2)))),
            "hmget" => Reply::V(Value::Array(
                args.iter().skip(2).map(|f| opt_bulk(field(f))).collect(),
            )),
            "hexists" => int(i64::from(field(arg(args, 2)).is_some())),
            "hkeys" => Reply::V(Value::Array(
                kv.iter().map(|(k, _)| Value::Bulk(k.clone())).collect(),
            )),
            "hvals" => Reply::V(Value::Array(
                kv.iter().map(|(_, v)| Value::Bulk(v.clone())).collect(),
            )),
            "hlen" => count(kv.len()),
            _ => Reply::V(Value::Map(
                kv.iter()
                    .map(|(k, v)| (Value::Bulk(k.clone()), Value::Bulk(v.clone())))
                    .collect(),
            )),
        };
        Done::reply(r)
    }

    fn hdel(&mut self, args: &[Bytes]) -> Done {
        let key = arg(args, 1).to_vec();
        let fields: HashSet<Bytes> = args.iter().skip(2).cloned().collect();
        let r = self.modify("hdel", args, &key, |e, _| {
            let Some((mut kv, ttl)) = Self::hash_of(e)? else {
                return Ok((Change::Keep, 0));
            };
            let before = kv.len();
            kv.retain(|(k, _)| {
                visited();
                !fields.contains(k)
            });
            let n = before.saturating_sub(kv.len());
            let ch = if kv.is_empty() {
                Change::Delete
            } else if n > 0 {
                Change::Set(Slot {
                    data: Stored::Hash(kv),
                    expire_at_ms: ttl,
                })
            } else {
                Change::Keep
            };
            Ok((ch, n))
        });
        if matches!(r, Ok(0)) {
            self.prop = server::Prop::Nothing;
        }
        Done::reply(r.map_or_else(|e| e, count))
    }

    fn hincrby(&mut self, args: &[Bytes]) -> Done {
        let p = Arc::clone(&self.p);
        let Some(by) = parse_int(arg(args, 3)) else {
            return Done::reply(self.err(&p.errors.not_integer, "hincrby", args));
        };
        let key = arg(args, 1).to_vec();
        let field = Bytes::copy_from_slice(arg(args, 2));
        let mut not_integer = false;
        let r = self.modify("hincrby", args, &key, |e, _| {
            let (mut kv, ttl) = Self::hash_of(e)?.unwrap_or_default();
            let cur = match kv.iter().find(|(k, _)| *k == field) {
                Some((_, v)) => parse_int(v).ok_or_else(|| {
                    not_integer = true;
                    KErr::NotInteger
                })?,
                None => 0,
            };
            let n = cur.checked_add(by).ok_or(KErr::Overflow)?;
            let nv = Bytes::from(n.to_string());
            match kv.iter_mut().find(|(k, _)| *k == field) {
                Some(slot) => slot.1 = nv,
                None => kv.push((field, nv)),
            }
            Ok((
                Change::Set(Slot {
                    data: Stored::Hash(kv),
                    expire_at_ms: ttl,
                }),
                n,
            ))
        });
        let spec = p
            .data_types
            .core
            .as_ref()
            .and_then(|c| c.hash_not_integer.as_ref());
        match spec {
            Some(spec) if not_integer => Done::reply(self.err(spec, "hincrby", args)),
            _ => Done::reply(r.map_or_else(|e| e, int)),
        }
    }

    // Lists -----------------------------------------------------------------------------------

    /// Bytes `items` add to a list, as the store counts them.
    fn list_bytes(items: &[Bytes]) -> usize {
        items
            .iter()
            .fold(0usize, |n, x| n.saturating_add(x.len()).saturating_add(8))
    }

    fn push_list(&mut self, canon: &str, args: &[Bytes]) -> Done {
        let key = arg(args, 1);
        let items = args.get(2..).unwrap_or(&[]);
        let left = canon == "lpush";
        let grow = Self::list_bytes(items);
        let db = self.db;
        // In place: the list is not copied for each push.
        let r = self.view(|v| {
            v.update_slot(db, key, grow, |slot| {
                if slot.is_none() {
                    *slot = Some(Slot {
                        data: Stored::List(std::collections::VecDeque::new()),
                        expire_at_ms: None,
                    });
                }
                match slot.as_mut().map(|e| &mut e.data) {
                    Some(Stored::List(l)) => {
                        for x in items {
                            if left {
                                l.push_front(x.clone());
                            } else {
                                l.push_back(x.clone());
                            }
                        }
                        (Ok(l.len()), grow, 0)
                    }
                    _ => (Err(KErr::WrongType), 0, 0),
                }
            })
        });
        let r = r.unwrap_or(Err(KErr::Full));
        Done::reply(r.map_or_else(|e| self.kerr(e, canon, args), count))
    }

    fn pop_list(&mut self, canon: &str, args: &[Bytes]) -> Done {
        let p = Arc::clone(&self.p);
        let n = match args.get(2) {
            None => None,
            Some(c) => match parse_int(c) {
                Some(n) if n >= 0 => Some(usize::try_from(n).unwrap_or(usize::MAX)),
                _ => {
                    let spec = p.data_types.core.as_ref().map(|c| &c.positive);
                    let spec = spec.unwrap_or(&p.errors.not_integer);
                    return Done::reply(self.err(spec, canon, args));
                }
            },
        };
        let key = arg(args, 1);
        let left = canon == "lpop";
        let db = self.db;
        let r = self.view(|v| {
            v.update_slot(db, key, 0, |slot| {
                let (res, removed, empty) = match slot.as_mut().map(|e| &mut e.data) {
                    None => (Ok(None), 0, false),
                    Some(Stored::List(l)) => {
                        let mut out = Vec::new();
                        let mut removed = 0usize;
                        for _ in 0..n.unwrap_or(1) {
                            let x = if left { l.pop_front() } else { l.pop_back() };
                            match x {
                                Some(x) => {
                                    removed = removed.saturating_add(x.len()).saturating_add(8);
                                    out.push(x);
                                }
                                None => break,
                            }
                        }
                        (Ok(Some(out)), removed, l.is_empty())
                    }
                    Some(_) => (Err(KErr::WrongType), 0, false),
                };
                if empty {
                    *slot = None;
                }
                (res, 0, removed)
            })
        });
        let r = r.unwrap_or(Err(KErr::Full));
        if r.as_ref()
            .is_ok_and(|v| v.as_ref().is_none_or(Vec::is_empty))
        {
            self.prop = server::Prop::Nothing;
        }
        match (r, n) {
            (Err(e), _) => Done::reply(self.kerr(e, canon, args)),
            (Ok(None), None) => Done::reply(null()),
            (Ok(None), Some(_)) => Done::reply(Reply::V(Value::NullArray)),
            (Ok(Some(v)), None) => Done::reply(Reply::V(opt_bulk(v.into_iter().next()))),
            (Ok(Some(v)), Some(_)) => Done::reply(Reply::V(Value::Array(
                v.into_iter().map(Value::Bulk).collect(),
            ))),
        }
    }

    fn lread(&mut self, canon: &str, args: &[Bytes]) -> Done {
        enum Q {
            Len,
            Index(i64),
            Range(i64, i64),
            Bad,
        }
        let q = match canon {
            "llen" => Q::Len,
            "lindex" => parse_int(arg(args, 2)).map_or(Q::Bad, Q::Index),
            _ => match (parse_int(arg(args, 2)), parse_int(arg(args, 3))) {
                (Some(s), Some(e)) => Q::Range(s, e),
                _ => Q::Bad,
            },
        };
        let db = self.db;
        let key = arg(args, 1);
        // Only the elements answered are copied.
        let (r, found) = self.view(|v| {
            v.peek_slot(db, key, |e| {
                let found = e.is_some();
                let l = match e {
                    None => None,
                    Some(Slot {
                        data: Stored::List(l),
                        ..
                    }) => Some(l),
                    Some(_) => return (Err(KErr::WrongType), found),
                };
                let len = l.map_or(0, std::collections::VecDeque::len);
                let r = match q {
                    Q::Bad => Err(KErr::NotInteger),
                    Q::Len => Ok(count(len)),
                    Q::Index(i) => {
                        let n = i64::try_from(len).unwrap_or(i64::MAX);
                        let idx = if i < 0 { n.checked_add(i) } else { Some(i) };
                        let v = idx
                            .filter(|&x| x >= 0 && x < n)
                            .and_then(|x| usize::try_from(x).ok())
                            .and_then(|x| l.and_then(|l| l.get(x).cloned()));
                        Ok(Reply::V(opt_bulk(v)))
                    }
                    Q::Range(s, e) => {
                        let items = match (norm_range(s, e, len), l) {
                            (Some((s, e)), Some(l)) => {
                                let end = e.saturating_add(1).min(len);
                                l.range(s.min(end)..end).cloned().map(Value::Bulk).collect()
                            }
                            _ => Vec::new(),
                        };
                        Ok(Reply::V(Value::Array(items)))
                    }
                };
                (r, found)
            })
        });
        let c = &self.h.store().counters;
        if found { &c.hits } else { &c.misses }.fetch_add(1, Ordering::Relaxed);
        Done::reply(r.unwrap_or_else(|e| self.kerr(e, canon, args)))
    }

    // Sets ------------------------------------------------------------------------------------

    fn set_of(e: Option<Slot>) -> Typed<Vec<Bytes>> {
        match e {
            None => Ok(None),
            Some(Slot {
                data: Stored::Set(s),
                expire_at_ms,
            }) => Ok(Some((s, expire_at_ms))),
            Some(_) => Err(KErr::WrongType),
        }
    }

    fn sadd_srem(&mut self, canon: &str, args: &[Bytes]) -> Done {
        let key = arg(args, 1).to_vec();
        let members: Vec<Bytes> = args.iter().skip(2).cloned().collect();
        let add = canon == "sadd";
        let r = self.modify(canon, args, &key, |e, _| {
            let existing = Self::set_of(e)?;
            if existing.is_none() && !add {
                return Ok((Change::Keep, 0));
            }
            let (mut s, ttl) = existing.unwrap_or_default();
            let before = s.len();
            if add {
                let mut index = Finder::new(s.iter(), members.len());
                for m in members {
                    if index.find(s.iter(), &m).is_none() {
                        index.appended(&m, s.len());
                        s.push(m);
                    }
                }
            } else {
                let gone: HashSet<Bytes> = members.into_iter().collect();
                s.retain(|m| {
                    visited();
                    !gone.contains(m)
                });
            }
            let n = before.abs_diff(s.len());
            let ch = if s.is_empty() {
                Change::Delete
            } else if n > 0 {
                Change::Set(Slot {
                    data: Stored::Set(s),
                    expire_at_ms: ttl,
                })
            } else {
                Change::Keep
            };
            Ok((ch, n))
        });
        if matches!(r, Ok(0)) {
            self.prop = server::Prop::Nothing;
        }
        Done::reply(r.map_or_else(|e| e, count))
    }

    fn sread(&mut self, canon: &str, args: &[Bytes]) -> Done {
        let e = self.read(arg(args, 1));
        let s = match Self::set_of(e) {
            Err(e) => return Done::reply(self.kerr(e, canon, args)),
            Ok(s) => s.map(|(s, _)| s).unwrap_or_default(),
        };
        let r = match canon {
            "scard" => count(s.len()),
            "sismember" => int(i64::from(s.iter().any(|x| x == arg(args, 2)))),
            _ => Reply::V(Value::Set(
                extra::set_order(s).into_iter().map(Value::Bulk).collect(),
            )),
        };
        Done::reply(r)
    }

    // ----------------------------------------------------------------------------------------
    // Server commands
    // ----------------------------------------------------------------------------------------

    fn info(&mut self, args: &[Bytes]) -> Done {
        let p = Arc::clone(&self.p);
        let wanted: Vec<String> = if args.len() <= 1 {
            vec!["default".into()]
        } else {
            args.iter()
                .skip(1)
                .map(|a| lossy(a).to_ascii_lowercase())
                .collect()
        };
        let everything = wanted.iter().any(|w| w == "everything");
        let all = everything || wanted.iter().any(|w| w == "all");
        let default = wanted.iter().any(|w| w == "default");
        let needs_keyspace = p.info.sections.iter().any(|s| s.keyspace);
        let dbs = p.server.databases;
        let counts: Vec<(u32, usize, usize, usize)> = if needs_keyspace {
            self.view(|v| {
                (0..dbs)
                    .map(|d| (d, v.counts(d), v.hashes_with_expiries(d)))
                    .filter(|(_, (k, _), _)| *k > 0)
                    .map(|(d, (k, e), h)| (d, k, e, h))
                    .collect()
            })
        } else {
            Vec::new()
        };
        let mut parts = Vec::new();
        for sec in &p.info.sections {
            let lname = sec.name.to_ascii_lowercase();
            let in_default = p
                .info
                .default_sections
                .iter()
                .any(|d| d.eq_ignore_ascii_case(&sec.name));
            let by_all = if sec.module {
                everything
                    || wanted.iter().any(|w| w == "modules")
                    || sec
                        .module_name
                        .as_ref()
                        .is_some_and(|m| wanted.contains(&m.to_ascii_lowercase()))
            } else {
                all
            };
            if !(by_all || wanted.contains(&lname) || (default && in_default)) {
                continue;
            }
            let hv: Vars = vec![("arg", sec.name.clone())];
            let mut s = self.render(&p.info.header, &hv);
            s.push_str("\r\n");
            for l in &sec.lines {
                let line = self.render(l, &[]);
                // A line of placeholders that expand to nothing (no replica) is left out.
                if line.is_empty() && !l.source().is_empty() {
                    continue;
                }
                s.push_str(&line);
                s.push_str("\r\n");
            }
            if let Some(kind) = sec.stats {
                for line in self.stats_lines(kind) {
                    s.push_str(&line);
                    s.push_str("\r\n");
                }
            }
            if let Some(ks) = &sec.keysizes {
                for line in self.keysizes(ks) {
                    s.push_str(&line);
                    s.push_str("\r\n");
                }
            }
            if sec.keyspace {
                for (db, keys, expires, subexpiry) in &counts {
                    let kv: Vars = vec![
                        ("db", db.to_string()),
                        ("keys", keys.to_string()),
                        ("expires", expires.to_string()),
                        ("subexpiry", subexpiry.to_string()),
                    ];
                    s.push_str(&self.render(&p.info.keyspace_line, &kv));
                    s.push_str("\r\n");
                }
            }
            parts.push(s);
        }
        Done::reply(self.text_reply(parts.join("\r\n")))
    }

    /// Key-size distribution lines of every non-empty database.
    fn keysizes(&self, ks: &crate::persona::KeysizesSpec) -> Vec<String> {
        let dbs = self.p.server.databases;
        let per_db: Vec<(u32, Vec<Slot>)> = self.view(|v| {
            (0..dbs)
                .map(|d| {
                    let keys = v.keys(d);
                    (d, keys.iter().filter_map(|k| v.slot(d, k)).collect())
                })
                .filter(|(_, e): &(u32, Vec<Slot>)| !e.is_empty())
                .collect()
        });
        let label = |floor: u64| -> String {
            let mut n = floor;
            let mut unit = 0usize;
            while n >= 1024 && n.is_multiple_of(1024) && unit < ks.units.len() {
                n /= 1024;
                unit += 1;
            }
            match unit.checked_sub(1).and_then(|u| ks.units.get(u)) {
                Some(u) => format!("{n}{u}"),
                None => n.to_string(),
            }
        };
        let mut out = Vec::new();
        for (db, entries) in per_db {
            for k in &ks.kinds {
                let mut bins: std::collections::BTreeMap<u64, u64> =
                    std::collections::BTreeMap::new();
                for e in &entries {
                    let size = match (&e.data, k.kind.as_str()) {
                        (Stored::Str(b), "string") => b.len(),
                        (Stored::List(l), "list") => l.len(),
                        (Stored::Set(m), "set") => m.len(),
                        (Stored::Hash(h), "hash") => h.len(),
                        _ => continue,
                    };
                    let size = u64::try_from(size).unwrap_or(u64::MAX);
                    let floor = if size == 0 {
                        0
                    } else {
                        1u64 << (63 - size.leading_zeros())
                    };
                    *bins.entry(floor).or_insert(0) += 1;
                }
                if bins.is_empty() {
                    continue;
                }
                let rendered: Vec<String> = bins
                    .iter()
                    .map(|(f, n)| {
                        let v: Vars = vec![("arg", label(*f)), ("keys", n.to_string())];
                        self.render(&ks.bin, &v)
                    })
                    .collect();
                let v: Vars = vec![
                    ("db", db.to_string()),
                    ("arg", k.label.clone()),
                    ("args", rendered.join(&ks.separator)),
                ];
                out.push(self.render(&ks.line, &v));
            }
        }
        out
    }

    fn command_entry(&self, c: &CommandSpec) -> Value {
        let shape = self.p.command_info;
        let mut v = vec![
            Value::Bulk(Bytes::from(c.name.clone())),
            Value::Integer(c.arity),
            Value::Set(c.flags.iter().map(|f| Value::simple(f.clone())).collect()),
            Value::Integer(c.first_key),
            Value::Integer(c.last_key),
            Value::Integer(c.step),
        ];
        if shape.acl_categories {
            v.push(Value::Set(
                c.acl_categories
                    .iter()
                    .map(|f| Value::simple(f.clone()))
                    .collect(),
            ));
        }
        if shape.extended {
            v.push(Value::Set(vec![]));
            v.push(Value::Array(vec![]));
            v.push(Value::Array(vec![]));
        }
        Value::Array(v)
    }

    /// `COMMAND` family answered from the captured table.
    fn command_from_table(&mut self, canon: &str, args: &[Bytes]) -> Option<Done> {
        let p = Arc::clone(&self.p);
        let t = p.table()?;
        let names = || args.iter().skip(2).map(|n| lossy(n).to_ascii_lowercase());
        Some(match args.get(1).map(|s| upper(s)).as_deref() {
            None => Done::reply(Reply::V(Value::Array(t.entries.clone()))),
            Some("COUNT") => Done::reply(count(t.entries.len())),
            Some("LIST") => {
                let filter = match (args.get(2).map(|s| upper(s)), args.get(3), args.get(4)) {
                    (None, _, _) => None,
                    (Some(f), Some(kind), Some(val)) if f == "FILTERBY" && args.len() == 5 => {
                        Some((upper(kind), val.clone()))
                    }
                    _ => return Some(Done::reply(self.err(&p.errors.syntax, canon, args))),
                };
                let keep = |name: &str, e: &Value| match &filter {
                    None => true,
                    Some((k, v)) if k == "ACLCAT" => {
                        let want = format!("@{}", lossy(v)).to_ascii_lowercase();
                        match e {
                            Value::Array(f) => f.get(6).is_some_and(|c| match c {
                                Value::Array(x) | Value::Set(x) => x.iter().any(|y| {
                                    matches!(y, Value::Simple(b) | Value::Bulk(b)
                                        if b.eq_ignore_ascii_case(want.as_bytes()))
                                }),
                                _ => false,
                            }),
                            _ => false,
                        }
                    }
                    Some((k, v)) if k == "PATTERN" => glob_match(v, name.as_bytes(), true),
                    Some(_) => false,
                };
                Done::reply(Reply::V(Value::Array(
                    t.list
                        .iter()
                        .filter(|(n, e)| keep(n, e))
                        .map(|(n, _)| Value::Bulk(Bytes::from(n.clone())))
                        .collect(),
                )))
            }
            Some("INFO") if args.len() == 2 => {
                Done::reply(Reply::V(Value::Array(t.entries.clone())))
            }
            Some("INFO") => Done::reply(Reply::V(Value::Array(up_to(
                names().map(|n| t.by_name.get(&n).cloned().unwrap_or(Value::Null)),
                p.limits.max_output_buffer,
                Value::payload_len,
            )))),
            Some("DOCS") if args.len() == 2 => Done::reply(Reply::V(Value::Map(t.docs.clone()))),
            Some("DOCS") => Done::reply(Reply::V(Value::Map(up_to(
                names().filter_map(|n| t.docs_by_name.get(&n).cloned()),
                p.limits.max_output_buffer,
                |(k, v)| k.payload_len().saturating_add(v.payload_len()),
            )))),
            _ => return None,
        })
    }

    fn command(&mut self, canon: &str, args: &[Bytes]) -> Done {
        if let Some(d) = self.command_from_table(canon, args) {
            return d;
        }
        let p = Arc::clone(&self.p);
        let visible = |c: &&CommandSpec| {
            !p.renamed
                .iter()
                .any(|r| r.to.is_empty() && r.from.eq_ignore_ascii_case(&c.name))
        };
        match args.get(1).map(|s| upper(s)).as_deref() {
            None => Done::reply(Reply::V(Value::Array(
                p.commands
                    .iter()
                    .filter(visible)
                    .map(|c| self.command_entry(c))
                    .collect(),
            ))),
            Some("COUNT") => Done::reply(count(p.commands.iter().filter(visible).count())),
            Some("LIST") => Done::reply(Reply::V(Value::Array(
                p.commands
                    .iter()
                    .filter(visible)
                    .map(|c| Value::Bulk(Bytes::from(c.name.clone())))
                    .collect(),
            ))),
            Some("INFO") => Done::reply(Reply::V(Value::Array(
                args.iter()
                    .skip(2)
                    .map(|n| {
                        Self::resolve(&p, &upper(n)).map_or(Value::Null, |c| self.command_entry(c))
                    })
                    .collect(),
            ))),
            _ => self.miss(canon, args),
        }
    }

    fn config(&mut self, canon: &str, args: &[Bytes]) -> Done {
        let p = Arc::clone(&self.p);
        match upper(arg(args, 1)).as_str() {
            "GET" => {
                let wild = |a: &[u8]| a.iter().any(|b| matches!(b, b'*' | b'?' | b'['));
                let mut pairs = Vec::new();
                let mut seen: BTreeSet<String> = BTreeSet::new();
                // Each parameter is looked at once for the plain names, however many there
                // are, and once for each distinct pattern, of which only so many are used.
                let mut plain: HashSet<Vec<u8>> = HashSet::new();
                let mut patterns: BTreeSet<Vec<u8>> = BTreeSet::new();
                for a in args.iter().skip(2) {
                    let lower = a.to_ascii_lowercase();
                    let escaped = a.contains(&b'\\');
                    if !wild(a) && (p.config_echo_exact_name || !escaped) {
                        plain.insert(lower);
                    } else if patterns.len() < MAX_CONFIG_PATTERNS {
                        patterns.insert(lower);
                    }
                }
                if p.config_echo_exact_name {
                    // Exact names first, answered with the name as sent; then patterns.
                    let by_name: HashMap<Vec<u8>, &str> = p
                        .config
                        .iter()
                        .map(|c| (c.name.as_bytes().to_ascii_lowercase(), c.name.as_str()))
                        .collect();
                    for a in args.iter().skip(2).filter(|a| !wild(a)) {
                        if let Some(&name) = by_name.get(&a.to_ascii_lowercase())
                            && !seen.contains(name)
                        {
                            seen.insert(name.to_owned());
                            let v = self.config_value(name).unwrap_or_default();
                            pairs.push((bulk(a.clone()), bulk(Bytes::from(v))));
                        }
                    }
                }
                for c in &p.config {
                    let named = !p.config_echo_exact_name
                        && plain.contains(&c.name.as_bytes().to_ascii_lowercase());
                    if !seen.contains(&c.name)
                        && (named
                            || patterns
                                .iter()
                                .any(|pat| glob_match(pat, c.name.as_bytes(), true)))
                    {
                        seen.insert(c.name.clone());
                        let v = self.config_value(&c.name).unwrap_or_default();
                        pairs.push((bulk(Bytes::from(c.name.clone())), bulk(Bytes::from(v))));
                    }
                }
                Done::reply(self.agg_map(pairs))
            }
            "SET" => {
                let rest = args.get(2..).unwrap_or(&[]);
                if rest.is_empty() || !rest.len().is_multiple_of(2) {
                    return Done::reply(self.err(&p.errors.wrong_arity, "config|set", args));
                }
                let mut refusal = None;
                let mut accepted: Vec<(String, String)> = Vec::new();
                // Every name is looked at before any value: a refused name is answered
                // whatever the values before it are.
                let mut named = HashSet::new();
                let by_name = rest.chunks(2).find_map(|pair| {
                    let name = lossy(arg(pair, 0)).to_ascii_lowercase();
                    let param = p.config.iter().find(|c| c.name.eq_ignore_ascii_case(&name));
                    // Two names of one parameter are that parameter twice.
                    let real = param.and_then(|c| c.alias_of.clone());
                    let twice = !named.insert(real.unwrap_or_else(|| name.clone()));
                    let spec = match param {
                        None => Some(&p.errors.config_unknown),
                        Some(_) if twice && p.errors.config_duplicate.is_some() => {
                            p.errors.config_duplicate.as_ref()
                        }
                        Some(c) if c.set_error.is_some() => c.set_error.as_ref(),
                        Some(c) if !c.settable => Some(&p.errors.config_immutable),
                        Some(_) => None,
                    }?;
                    Some((
                        spec,
                        pair.first().cloned().unwrap_or_default(),
                        arg(pair, 1),
                    ))
                });
                // What can only be told when the change is applied.
                let mut unapplied = None;
                if let Some((spec, k, v)) = by_name {
                    let vars: Vars = vec![
                        ("param", raw_text(&k)),
                        ("arg", raw_text(v)),
                        ("command", "config|set".into()),
                    ];
                    refusal = Some(self.build(spec, &vars));
                }
                for pair in rest.chunks(2) {
                    let (k, v) = (
                        pair.first().cloned().unwrap_or_default(),
                        pair.get(1).cloned().unwrap_or_default(),
                    );
                    let name = lossy(&k).to_ascii_lowercase();
                    let param = p.config.iter().find(|c| c.name.eq_ignore_ascii_case(&name));
                    let verdict = match param {
                        None => Some(&p.errors.config_unknown),
                        Some(c) if c.set_error.is_some() => c.set_error.as_ref(),
                        Some(c) if !c.settable => Some(&p.errors.config_immutable),
                        Some(c) if c.kind.as_ref().is_some_and(|k| k.refusal(&v).is_some()) => {
                            c.kind.as_ref().and_then(|k| k.refusal(&v))
                        }
                        Some(c) if self.out_of_bounds(c, &v, &accepted).is_some() => {
                            self.out_of_bounds(c, &v, &accepted)
                        }
                        Some(_) if name == "dir" => p
                            .persistence
                            .existing_dirs
                            .as_ref()
                            .filter(|dirs| {
                                !dirs.iter().any(|d| {
                                    d.as_bytes() == &v[..] || format!("{d}/").as_bytes() == &v[..]
                                })
                            })
                            .map(|_| &p.errors.config_bad_dir),
                        Some(_) => None,
                    };
                    self.emit(RedisEventKind::ConfigSet {
                        param: self.rec(&k),
                        value: self.rec(&v),
                        accepted: verdict.is_none() && refusal.is_none(),
                    });
                    match verdict {
                        Some(spec) if refusal.is_none() => {
                            let vars: Vars = vec![
                                ("param", raw_text(&k)),
                                ("arg", raw_text(&v)),
                                ("command", "config|set".into()),
                            ];
                            refusal = Some(self.build(spec, &vars));
                        }
                        Some(_) => {}
                        None => {
                            if let Some(a) = param.and_then(|c| c.apply.as_ref())
                                && unapplied.is_none()
                                && !a
                                    .unless
                                    .iter()
                                    .any(|x| x.as_bytes().eq_ignore_ascii_case(&v))
                            {
                                unapplied = Some((&a.error, k.clone(), v.clone()));
                            }
                            let current = self.config_value(&name);
                            let kept = param
                                .and_then(|c| c.kind.as_ref())
                                .and_then(|k| k.kept(&v, current.as_deref()));
                            let value = kept.unwrap_or_else(|| lossy(&v));
                            // Every name of the parameter reads the new value.
                            let real = param.and_then(|c| c.alias_of.as_deref()).unwrap_or(&name);
                            let names = p.config.iter().filter(|c| {
                                c.name.eq_ignore_ascii_case(real)
                                    || c.alias_of
                                        .as_deref()
                                        .is_some_and(|a| a.eq_ignore_ascii_case(real))
                            });
                            accepted.extend(
                                names
                                    .filter(|c| !c.name.eq_ignore_ascii_case(&name))
                                    .map(|c| (c.name.to_ascii_lowercase(), value.clone())),
                            );
                            accepted.push((name, value));
                        }
                    }
                }
                if let Some(r) = refusal {
                    return Done::reply(r);
                }
                if let Some((spec, k, v)) = unapplied {
                    let vars: Vars = vec![
                        ("param", raw_text(&k)),
                        ("arg", raw_text(&v)),
                        ("command", "config|set".into()),
                    ];
                    return Done::reply(self.build(spec, &vars));
                }
                self.store_config(accepted);
                Done::reply(self.ok())
            }
            "RESETSTAT" | "REWRITE" => {
                self.admin(&format!("CONFIG {}", upper(arg(args, 1))), args);
                Done::reply(self.ok())
            }
            _ => self.miss(canon, args),
        }
    }

    /// The reply to a number on the wrong side of the parameter that bounds it, as the
    /// values accepted so far in this command leave that one.
    fn out_of_bounds<'p>(
        &self,
        param: &'p ConfigParam,
        value: &[u8],
        accepted: &[(String, String)],
    ) -> Option<&'p ReplySpec> {
        let number = |t: &str| t.trim().parse::<i64>().ok();
        let n = number(std::str::from_utf8(value).ok()?)?;
        let other = |name: &str| {
            let set = accepted
                .iter()
                .rev()
                .find(|(k, _)| k.eq_ignore_ascii_case(name));
            set.map(|(_, v)| v.clone())
                .or_else(|| self.config_value(name))
                .and_then(|v| number(&v))
        };
        if let Some(bound) = &param.above
            && n != 0
            && other(&bound.param).is_some_and(|o| n <= o)
        {
            return Some(&bound.error);
        }
        let bound = param.below.as_ref()?;
        other(&bound.param)
            .is_some_and(|o| o != 0 && n >= o)
            .then_some(&bound.error)
    }

    fn client(&mut self, canon: &str, args: &[Bytes]) -> Done {
        let p = Arc::clone(&self.p);
        match upper(arg(args, 1)).as_str() {
            "ID" => Done::reply(int(i64::try_from(self.client_id).unwrap_or(i64::MAX))),
            "GETNAME" => Done::reply(Reply::V(opt_bulk(self.client_name.clone()))),
            "SETNAME" => {
                let n = Bytes::copy_from_slice(arg(args, 2));
                if !Self::valid_client_name(&n) {
                    return Done::reply(self.err(&p.errors.client_name, "client|setname", args));
                }
                self.client_name = (!n.is_empty()).then(|| n.clone());
                self.emit(RedisEventKind::ClientInfo {
                    source: ClientInfoSource::SetName,
                    protocol: None,
                    name: Some(self.rec(&n)),
                    lib_name: None,
                    lib_ver: None,
                });
                Done::reply(self.ok())
            }
            "SETINFO" => {
                let attr = upper(arg(args, 2));
                // The attribute is a C string: it ends at a zero byte.
                let v = Bytes::copy_from_slice(crate::persona::before_zero(arg(args, 3)));
                let (lib_name, lib_ver) = match attr.as_str() {
                    "LIB-NAME" => {
                        self.lib_name = Some(v.clone());
                        (Some(self.rec(&v)), None)
                    }
                    "LIB-VER" => {
                        self.lib_ver = Some(v.clone());
                        (None, Some(self.rec(&v)))
                    }
                    _ => {
                        let spec = p
                            .errors
                            .unrecognized_option
                            .as_ref()
                            .unwrap_or(&p.errors.syntax);
                        let vars: Vars = vec![("arg", raw_text(arg(args, 2)))];
                        return Done::reply(self.err_with(spec, "client|setinfo", args, vars));
                    }
                };
                self.emit(RedisEventKind::ClientInfo {
                    source: ClientInfoSource::SetInfo,
                    protocol: None,
                    name: None,
                    lib_name,
                    lib_ver,
                });
                Done::reply(self.ok())
            }
            "INFO" | "LIST" => {
                let mut line = self.render(&p.replies.client_info, &[]);
                line.push('\n');
                Done::reply(self.text_reply(line))
            }
            "KILL" => {
                self.admin("CLIENT KILL", args);
                self.client_kill(canon, args)
            }
            _ => self.miss(canon, args),
        }
    }

    /// `CLIENT KILL addr` and `CLIENT KILL <filter> <value> ...`: the only client this
    /// connection can see is itself.
    fn client_kill(&mut self, canon: &str, args: &[Bytes]) -> Done {
        let p = Arc::clone(&self.p);
        let me = format!("{}:{}", self.conn.peer.ip(), self.conn.peer.port());
        if args.len() == 3 {
            let Some(none) = &p.errors.no_such_client else {
                return self.miss(canon, args);
            };
            if arg(args, 2) == me.as_bytes() {
                return Done::reply(self.ok()).closing(EndReason::Quit);
            }
            return Done::reply(self.err(none, canon, args));
        }
        let filters = args.get(2..).unwrap_or(&[]);
        if !filters.len().is_multiple_of(2) {
            return Done::reply(self.err(&p.errors.syntax, canon, args));
        }
        let (mut matches, mut skipme) = (true, true);
        for f in filters.chunks(2) {
            let (k, v) = (upper(arg(f, 0)), arg(f, 1));
            match k.as_str() {
                "ID" => match parse_int(v) {
                    Some(n) if n > 0 => {
                        matches &= u64::try_from(n).ok() == Some(self.client_id);
                    }
                    _ => return self.miss(canon, args),
                },
                "ADDR" => matches &= v == me.as_bytes(),
                "LADDR" => {
                    let l = format!("{}:{}", self.conn.local.ip(), self.conn.local.port());
                    matches &= v == l.as_bytes();
                }
                "USER" => {
                    let u = self
                        .user
                        .clone()
                        .unwrap_or_else(|| p.auth.default_user.clone());
                    matches &= v == u.as_bytes();
                }
                "TYPE" | "MAXAGE" => {}
                "SKIPME" if v.eq_ignore_ascii_case(b"yes") => skipme = true,
                "SKIPME" if v.eq_ignore_ascii_case(b"no") => skipme = false,
                _ => return Done::reply(self.err(&p.errors.syntax, canon, args)),
            }
        }
        if matches && !skipme {
            return Done::reply(int(1)).closing(EndReason::Quit);
        }
        Done::reply(int(0))
    }

    fn replicaof(&mut self, up: &str, args: &[Bytes]) -> Done {
        let p = Arc::clone(&self.p);
        let (host, port) = (arg(args, 1), arg(args, 2));
        let reset = host.eq_ignore_ascii_case(b"NO") && port.eq_ignore_ascii_case(b"ONE");
        if !reset && !parse_int(port).is_some_and(|n| (0..=65_535).contains(&n)) {
            // With the core block: the same text for a port out of range.
            let any = p.data_types.core.is_some();
            let spec = match (&p.errors.invalid_master_port, parse_int(port)) {
                (Some(s), n) if any || n.is_none() => s,
                _ => &p.errors.not_integer,
            };
            return Done::reply(self.err(spec, &up.to_ascii_lowercase(), args));
        }
        self.emit(RedisEventKind::ReplicationRequest {
            command: up.to_owned(),
            host: self.rec(host),
            port: self.rec(port),
            reset,
        });
        let master = (!reset).then(|| (raw_text(host), raw_text(port)));
        if let Some(c) = p.data_types.core.as_deref()
            && master.is_some()
            && self.replica_of() == master
        {
            return Done::reply(self.build(&c.already_master, &[]));
        }
        self.set_replica_of(master);
        let spec = if reset {
            &p.replies.replicaof_no_one
        } else {
            &p.replies.replicaof
        };
        Done::reply(self.build(spec, &[]))
    }

    fn module(&mut self, canon: &str, args: &[Bytes]) -> Done {
        let p = Arc::clone(&self.p);
        let sub = upper(arg(args, 1));
        match sub.as_str() {
            "LOAD" | "LOADEX" => {
                self.emit(RedisEventKind::ModuleLoad {
                    subcommand: sub,
                    path: self.rec(arg(args, 2)),
                    args: self.rec_all(args.get(3..).unwrap_or(&[])),
                });
                Done::reply(self.err(&p.replies.module_load, canon, args))
            }
            "LIST" => Done::reply(self.build(&p.replies.module_list, &[])),
            _ => self.miss(canon, args),
        }
    }

    /// The script of `sha` (lower case) in the scope's cache.
    fn cached_script(&self, sha: &str) -> Option<Bytes> {
        self.with_state(|s| {
            s.scripts
                .iter()
                .find(|c| c.sha == sha)
                .map(|c| c.body.clone())
        })
    }

    /// Caches a script for every connection of the scope. When the cache is full, the oldest
    /// that only `EVAL` sent make room first, as the server evicts those.
    fn remember_script(&mut self, sha: &str, body: &Bytes, loaded: bool) {
        let max = self.p.limits.max_scripts;
        let max_bytes = self.p.limits.max_script_cache_bytes;
        // A longer script is never run, or does not fit at all.
        if max == 0 || body.len() > max_bytes.min(script::MAX_SOURCE) {
            self.anomaly(AnomalyKind::ScriptCacheFull, sha);
            return;
        }
        let evicted = self.with_state(|s| {
            if let Some(old) = s.scripts.iter_mut().find(|c| c.sha == sha) {
                old.loaded |= loaded;
                return false;
            }
            s.scripts.push(CachedScript {
                sha: sha.to_owned(),
                body: body.clone(),
                loaded,
            });
            let mut bytes: usize = s.scripts.iter().map(|c| c.body.len()).sum();
            let mut evicted = false;
            while s.scripts.len() > max || bytes > max_bytes {
                // Never the one just added, which fits by itself.
                let older = s.scripts.len().saturating_sub(1);
                let at = s
                    .scripts
                    .iter()
                    .take(older)
                    .position(|c| !c.loaded)
                    .unwrap_or(0);
                bytes = bytes.saturating_sub(s.scripts.remove(at).body.len());
                evicted = true;
            }
            evicted
        });
        if evicted {
            self.anomaly(AnomalyKind::ScriptCacheFull, sha);
        }
    }

    fn eval(&mut self, canon: &str, args: &[Bytes]) -> Done {
        let p = Arc::clone(&self.p);
        let up = canon.to_ascii_uppercase();
        let first = args.get(1).cloned().unwrap_or_default();
        let Some(numkeys) = parse_int(arg(args, 2)) else {
            return Done::reply(self.err(&p.errors.not_integer, canon, args));
        };
        if numkeys < 0 {
            return Done::reply(self.err(&p.errors.numkeys_negative, canon, args));
        }
        let rest = args.get(3..).unwrap_or(&[]);
        let nk = usize::try_from(numkeys).unwrap_or(usize::MAX);
        if nk > rest.len() {
            return Done::reply(self.err(&p.errors.numkeys_too_large, canon, args));
        }
        let (keys, argv) = rest.split_at(nk);
        let (sha, script) = match canon {
            "eval" | "eval_ro" => {
                let sha = hex::encode(Sha1::digest(&first));
                // A script that does not compile is not kept.
                if self.script_refusal(&first).is_none() {
                    self.remember_script(&sha, &first, false);
                }
                (Some(sha), Some(self.rec(&first)))
            }
            "evalsha" | "evalsha_ro" => (Some(lossy(&first).to_ascii_lowercase()), None),
            _ => (None, Some(self.rec(&first))),
        };
        let by_sha = canon.starts_with("evalsha");
        let cached = sha
            .as_deref()
            .filter(|_| by_sha)
            .and_then(|s| self.cached_script(s));
        let noscript = by_sha && cached.is_none();
        let recorded = match &sha {
            // What was recorded of a script answers it, not the digest of one never sent.
            Some(_) if noscript => None,
            Some(s) => p
                .recorded
                .iter()
                .find(|r| {
                    r.script_sha
                        .as_deref()
                        .is_some_and(|x| x.eq_ignore_ascii_case(s))
                })
                .map(|r| &r.reply),
            None => self.find_recorded(&p, &up, args, false),
        };
        // Without a recorded answer, the few scripts that can be run are.
        let computed = match (&sha, recorded) {
            (Some(s), None) if !noscript => {
                let body = cached.unwrap_or_else(|| first.clone());
                self.run_script(canon, args, s, &body)
            }
            _ => None,
        };
        self.emit(RedisEventKind::Script {
            command: up.clone(),
            sha1: sha,
            script,
            numkeys: Some(numkeys),
            keys: self.rec_all(keys),
            args: self.rec_all(argv),
            answered: recorded.is_some() || computed.is_some(),
        });
        if noscript {
            return Done::reply(self.err(&p.errors.noscript, canon, args));
        }
        if let Some(done) = computed {
            return done;
        }
        match recorded {
            Some(spec) => Done::recorded(self.build(spec, &[])),
            None => {
                self.st.misses = self.st.misses.saturating_add(1);
                self.emit(RedisEventKind::Miss {
                    command: up,
                    args: self.rec_all(args.get(1..).unwrap_or(&[])),
                });
                Done {
                    outcome: Outcome::Miss,
                    miss: true,
                    ..Done::reply(self.err(&p.miss, canon, args))
                }
            }
        }
    }

    fn script(&mut self, canon: &str, args: &[Bytes]) -> Done {
        match upper(arg(args, 1)).as_str() {
            "LOAD" => {
                let body = args.get(2).cloned().unwrap_or_default();
                let sha = hex::encode(Sha1::digest(&body));
                let refusal = self.script_refusal(&body);
                if refusal.is_none() {
                    self.remember_script(&sha, &body, true);
                }
                self.emit(RedisEventKind::Script {
                    command: "SCRIPT LOAD".into(),
                    sha1: Some(sha.clone()),
                    script: Some(self.rec(&body)),
                    numkeys: None,
                    keys: vec![],
                    args: vec![],
                    answered: true,
                });
                Done::reply(refusal.unwrap_or_else(|| bulk(Bytes::from(sha))))
            }
            "EXISTS" => {
                let asked: Vec<String> = args
                    .iter()
                    .skip(2)
                    .map(|s| lossy(s).to_ascii_lowercase())
                    .collect();
                let v = self.with_state(|state| {
                    asked
                        .iter()
                        .map(|s| {
                            let known = state.scripts.iter().any(|c| c.sha == *s);
                            Value::Integer(i64::from(known))
                        })
                        .collect()
                });
                Done::reply(Reply::V(Value::Array(v)))
            }
            "FLUSH" => {
                self.with_state(|s| s.scripts.clear());
                Done::reply(self.ok())
            }
            _ => self.miss(canon, args),
        }
    }

    // Pub/sub ---------------------------------------------------------------------------------

    fn push_msg(&self, items: Vec<Value>) -> Reply {
        if self.proto >= 3 {
            Reply::V(Value::Push(items))
        } else {
            Reply::V(Value::Array(items))
        }
    }

    fn sub_count(&self, shard: bool) -> i64 {
        let n = if shard {
            self.shard.len()
        } else {
            self.subscribed()
        };
        i64::try_from(n).unwrap_or(i64::MAX)
    }

    fn subscribe(&mut self, canon: &str, args: &[Bytes]) -> Done {
        let up = canon.to_ascii_uppercase();
        let mut replies = Vec::new();
        for ch in args.iter().skip(1) {
            let total = self.subscribed().saturating_add(self.shard.len());
            let already = match canon {
                "psubscribe" => self.patterns.contains(ch),
                "ssubscribe" => self.shard.contains(ch),
                _ => self.channels.contains(ch),
            };
            if !already && total >= self.p.limits.max_subscriptions {
                self.anomaly(AnomalyKind::SubscriptionLimit, lossy(ch));
                break;
            }
            match canon {
                "psubscribe" => self.patterns.insert(ch.clone()),
                "ssubscribe" => self.shard.insert(ch.clone()),
                _ => self.channels.insert(ch.clone()),
            };
            let n = self.sub_count(canon == "ssubscribe");
            replies.push(self.push_msg(vec![
                Value::Bulk(Bytes::from(canon.to_owned())),
                Value::Bulk(ch.clone()),
                Value::Integer(n),
            ]));
        }
        self.emit(RedisEventKind::Subscribe {
            command: up,
            channels: self.rec_all(args.get(1..).unwrap_or(&[])),
        });
        Done::many(replies)
    }

    fn unsubscribe(&mut self, canon: &str, args: &[Bytes]) -> Done {
        let shard = canon == "sunsubscribe";
        let targets: Vec<Bytes> = if args.len() > 1 {
            args.iter().skip(1).cloned().collect()
        } else {
            match canon {
                "punsubscribe" => self.patterns.iter().cloned().collect(),
                "sunsubscribe" => self.shard.iter().cloned().collect(),
                _ => self.channels.iter().cloned().collect(),
            }
        };
        let mut replies = Vec::new();
        if targets.is_empty() {
            let n = self.sub_count(shard);
            replies.push(self.push_msg(vec![
                Value::Bulk(Bytes::from(canon.to_owned())),
                Value::Null,
                Value::Integer(n),
            ]));
        }
        for ch in targets {
            match canon {
                "punsubscribe" => self.patterns.remove(&ch),
                "sunsubscribe" => self.shard.remove(&ch),
                _ => self.channels.remove(&ch),
            };
            let n = self.sub_count(shard);
            replies.push(self.push_msg(vec![
                Value::Bulk(Bytes::from(canon.to_owned())),
                Value::Bulk(ch),
                Value::Integer(n),
            ]));
        }
        Done::many(replies)
    }

    fn publish(&mut self, args: &[Bytes]) -> Done {
        let (ch, msg) = (
            args.get(1).cloned().unwrap_or_default(),
            args.get(2).cloned().unwrap_or_default(),
        );
        self.emit(RedisEventKind::Publish {
            channel: self.rec(&ch),
            message: self.rec(&msg),
        });
        let mut replies = Vec::new();
        if self.channels.contains(&ch) {
            replies.push(self.push_msg(vec![
                Value::Bulk(Bytes::from_static(b"message")),
                Value::Bulk(ch.clone()),
                Value::Bulk(msg.clone()),
            ]));
        }
        for pat in self.patterns.iter().filter(|pt| glob_match(pt, &ch, false)) {
            replies.push(self.push_msg(vec![
                Value::Bulk(Bytes::from_static(b"pmessage")),
                Value::Bulk(pat.clone()),
                Value::Bulk(ch.clone()),
                Value::Bulk(msg.clone()),
            ]));
        }
        replies.push(count(replies.len()));
        self.prop = server::Prop::Instead(vec![args.to_vec()]);
        Done::many(replies)
    }

    // Transactions ----------------------------------------------------------------------------

    async fn exec_multi(&mut self, canon: &str, args: &[Bytes]) -> Done {
        let p = Arc::clone(&self.p);
        let Some(queue) = self.multi.take() else {
            return Done::reply(self.err(&p.errors.exec_without_multi, canon, args));
        };
        if std::mem::take(&mut self.multi_dirty) {
            self.unwatch_all();
            return Done::reply(self.err(&p.errors.exec_abort, canon, args));
        }
        let broken = self.watch_broken();
        self.unwatch_all();
        if broken {
            return Done::reply(Reply::V(Value::NullArray));
        }
        let mut results = Vec::new();
        let mut held = 0usize;
        let mut end = None;
        let queued_mem = queue
            .iter()
            .map(|c| c.iter().map(Bytes::len).sum::<usize>())
            .sum::<usize>();
        self.exec_queue = Some((queue.len(), queued_mem));
        // The scripts of a transaction take one turn and share their time.
        let scripts = queue.iter().any(|q| {
            let name = q.first().map(|n| upper(n)).unwrap_or_default();
            Self::resolve(&p, &name)
                .is_some_and(|s| script::runs_script(&s.name.to_ascii_lowercase()))
        });
        let _turn = if scripts { script::turn().await } else { None };
        self.script_until = scripts.then(|| {
            let share = Duration::from_millis(p.limits.max_script_ms).saturating_mul(4);
            self.env.monotonic().saturating_add(share)
        });
        // In rewrite mode the transaction is streamed whole, at the end.
        let mut streamed: Vec<(u32, Vec<Bytes>)> = Vec::new();
        for q in queue {
            // `CLIENT INFO` inside the transaction shows the queued command being run.
            self.cur_argc = q.len();
            self.cur_argv_mem = q.iter().map(Bytes::len).sum();
            let name = q.first().map(|n| upper(n)).unwrap_or_default();
            let Some(spec) = Self::resolve(&p, &name) else {
                continue;
            };
            let c = spec.name.to_ascii_lowercase();
            self.prop = server::Prop::AsSent;
            // The user's permissions may have changed since the command was queued.
            let flags = spec
                .subcommands
                .iter()
                .find(|s| s.name.as_bytes().eq_ignore_ascii_case(arg(&q, 1)))
                .map(|s| &s.flags)
                .filter(|f| !f.is_empty())
                .unwrap_or(&spec.flags);
            if let Some(full) = Self::full_name(&p, &q)
                && let Some((user, denied)) = self.acl_denial(&full, flags, &q)
            {
                self.stat_reject(&full);
                self.acl_log_denial(&user, &full, &denied, |w| &w.multi);
                results.push(self.acl_exec_refusal(&full, &denied));
                continue;
            }
            let d = match c.as_str() {
                "hello" => self.hello(&q).await,
                "auth" => self.auth(&q).await,
                c if script::runs_script(c) => script::off_worker(|| self.exec_sync(c, &q)),
                _ => self.exec_sync(&c, &q),
            };
            let failed = matches!(d.outcome, Outcome::Error { .. });
            if let Some(full) = Self::full_name(&p, &q) {
                self.stat_call(&full, failed);
            }
            self.log_slow(&c, &q, false, None);
            let cmds = self.stream_of(&spec.flags, &q, failed);
            if self.rewrites() {
                streamed.extend(cmds);
            } else {
                self.stream(cmds);
            }
            held = held.saturating_add(payload_len(&d.replies));
            if held > p.limits.max_output_buffer {
                // The reply cannot be sent: nothing more is run or kept for it.
                self.exec_queue = None;
                return Done::many(Vec::new()).closing(EndReason::OutputLimit);
            }
            results.extend(d.replies);
            if d.end.is_some() {
                end = d.end;
                break;
            }
        }
        self.exec_queue = None;
        self.script_until = None;
        if streamed.len() > 1 {
            let first = streamed.first().map_or(self.db, |c| c.0);
            let last = streamed.last().map_or(self.db, |c| c.0);
            streamed.insert(0, (first, vec![Bytes::from_static(b"MULTI")]));
            streamed.push((last, vec![Bytes::from_static(b"EXEC")]));
        }
        self.stream(streamed);
        let mut d = Done::reply(self.agg_array(results));
        d.end = end;
        d
    }

    // Persistence -----------------------------------------------------------------------------

    /// Builds the would-be file for the current view and hands it to the sink.
    fn persist(&mut self, trigger: &str) {
        let p = Arc::clone(&self.p);
        let dir = self.config_value("dir").unwrap_or_default();
        let dbfilename = self.config_value("dbfilename").unwrap_or_default();
        let path = if dbfilename.starts_with('/') {
            dbfilename.clone()
        } else if dir.ends_with('/') {
            format!("{dir}{dbfilename}")
        } else {
            format!("{dir}/{dbfilename}")
        };
        let header = RdbHeader {
            version: p.persistence.rdb_version.clone(),
            aux: p
                .persistence
                .aux
                .iter()
                .map(|(k, t)| (k.clone(), self.render(t, &[])))
                .collect(),
            checksum: p.persistence.checksum,
        };
        let enc = self.rdb_encoding();
        let dump = if p.keyspace_layout.is_some() {
            self.ordered_dump()
        } else {
            self.view(|v| v.dump_slots(p.server.databases))
        };
        let meta = PersistMeta {
            trigger: trigger.to_owned(),
            dir: dir.clone(),
            dbfilename: dbfilename.clone(),
            path: path.clone(),
            conn: self.conn.clone(),
        };
        let mut writer = self.h.persistence_sink().open(&meta);
        let cap = p.limits.max_persist_bytes;
        let (mut sent, mut size, mut truncated) = (0usize, 0u64, false);
        let mut sha = Sha256::new();
        let zset = self.rdb_zset_limits();
        let keys = rdb::write_slots(&header, &enc, zset, &dump, &mut |chunk| {
            sha.update(chunk);
            size = size.saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
            let room = cap.saturating_sub(sent);
            let part = chunk.get(..room.min(chunk.len())).unwrap_or(&[]);
            if !part.is_empty() {
                writer.write(part);
                sent = sent.saturating_add(part.len());
            }
            if part.len() < chunk.len() {
                truncated = true;
            }
        });
        let outcome = PersistOutcome {
            size,
            sha256: hex::encode(sha.finalize()),
            truncated,
        };
        writer.finish(&outcome);
        self.emit(RedisEventKind::Persistence {
            trigger: trigger.to_owned(),
            dir,
            dbfilename,
            path,
            size,
            sha256: outcome.sha256,
            truncated,
            keys,
        });
        if truncated {
            self.anomaly(AnomalyKind::PersistTruncated, format!("{size} bytes"));
        }
    }
}

/// The error-statistics code of an error text: its first word when a space occurs within the
/// first 32 bytes, otherwise `ERR` (as the reference counts `errorstat_*`).
fn error_code(e: &[u8]) -> String {
    let head = e.get(..e.len().min(32)).unwrap_or(&[]);
    match head.iter().position(|&c| c == b' ') {
        Some(n) => raw_text(head.get(..n).unwrap_or(&[])),
        None => "ERR".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn latency_buckets_match_the_reference() {
        // Values seen in the reference's `latency_percentiles_usec_*` lines.
        for (usec, shown) in [(1, 1003), (2, 2007), (3, 3007), (31, 31103), (24, 24063)] {
            assert_eq!(super::hdr_highest(usec * 1000, 2), shown);
        }
        assert_eq!(super::hdr_highest(100, 2), 100);
    }

    use super::*;

    #[test]
    fn ranges() {
        assert_eq!(norm_range(0, -1, 3), Some((0, 2)));
        assert_eq!(norm_range(-2, -1, 3), Some((1, 2)));
        assert_eq!(norm_range(5, 10, 3), None);
        assert_eq!(norm_range(-10, 0, 3), Some((0, 0)));
        assert_eq!(norm_range(i64::MIN, i64::MAX, 3), Some((0, 2)));
        assert_eq!(norm_range(0, 0, 0), None);
    }

    #[test]
    fn ints_and_sizes() {
        assert_eq!(parse_int(b"-12"), Some(-12));
        assert_eq!(parse_int(b"012"), None);
        assert_eq!(parse_int(b" 1"), None);
        assert_eq!(human_bytes(512), "512B");
        assert_eq!(human_bytes(2048), "2.00K");
        assert!(arity_ok(-2, 3) && !arity_ok(2, 3) && arity_ok(2, 2));
    }

    #[tokio::test]
    async fn writes_to_large_sets_and_hashes_look_at_each_element_a_bounded_number_of_times() {
        use std::sync::Arc;

        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        const N: usize = 4_000;
        let persona = crate::RedisPersona::from_yaml(include_str!(
            "../tests/fixtures/captured-redis-8.12.2/persona.yaml"
        ))
        .expect("persona");
        let env = Arc::new(rsh_base::TestEnv::new(1_767_225_600, 7));
        let store = Arc::new(crate::keyspace::Store::empty(
            crate::keyspace::StoreLimits::default(),
            rsh_base::Env::now(env.as_ref()),
        ));
        let services = Arc::new(crate::RedisServices::new(store));
        let (mut client, server) = tokio::io::duplex(1 << 20);
        let task = tokio::spawn(crate::serve_connection(
            server,
            rsh_base::ConnInfo::for_test(),
            Arc::new(persona),
            services,
            env,
        ));
        // Sends `command key` with `count` numbered arguments (pairs for a hash) and returns
        // the steps the command took; the reply ends with a line of its own.
        let mut run = async |words: &[&str], count: usize, pairs: bool| {
            let mut args: Vec<String> = words.iter().map(|w| (*w).to_owned()).collect();
            for i in 0..count {
                args.push(format!("m{i:05}"));
                if pairs {
                    args.push("v".into());
                }
            }
            let mut wire = format!("*{}\r\n", args.len());
            for a in &args {
                wire.push_str(&format!("${}\r\n{a}\r\n", a.len()));
            }
            steps::take();
            client.write_all(wire.as_bytes()).await.expect("write");
            let mut reply = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                let n = client.read(&mut chunk).await.expect("read");
                reply.extend_from_slice(&chunk[..n]);
                if n == 0 || reply.ends_with(b"\r\n") {
                    break;
                }
            }
            assert!(
                !reply.starts_with(b"-"),
                "{}",
                String::from_utf8_lossy(&reply)
            );
            steps::take()
        };
        // At least one look per element and argument (so the counted path is the one taken),
        // and not many more.
        let linear = |steps: u64, what: &str| {
            assert!(
                (N as u64..=4 * N as u64).contains(&steps),
                "{what}: {steps} steps for {N} elements and {N} arguments"
            );
        };
        for (add, key, pairs) in [("SADD", "s", false), ("HSET", "h", true)] {
            let first = run(&[add, key], N, pairs).await;
            linear(first, add);
            let again = run(&[add, key], N, pairs).await;
            linear(again, add);
        }
        linear(run(&["SREM", "s"], N / 2, false).await, "SREM");
        run(&["SADD", "s"], N / 2, false).await;
        linear(run(&["HDEL", "h"], N / 2, false).await, "HDEL");
        linear(
            run(&["SPOP", "s", &(N / 2).to_string()], 0, false).await,
            "SPOP",
        );
        task.abort();
    }
}
