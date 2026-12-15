//! The connection engine: read loop, dispatch, and every implemented command.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::Ordering;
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
use crate::keyspace::{Data, Entry, View, glob_match, unix_ms};
use crate::persona::{CommandSpec, IntSpec, RedisPersona, ReplySpec};
use crate::rdb::{self, RdbHeader};
use crate::resp::{self, ProtoError, Value};
use crate::template::Template;
use crate::{RedisSummary, SERVICE};

/// A reply: a value encoded for the session's protocol, or exact bytes.
#[derive(Clone, Debug)]
enum Reply {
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
    Full,
}

enum Change {
    Keep,
    Delete,
    Set(Entry),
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

/// Commands that run immediately inside `MULTI` instead of being queued.
const MULTI_IMMEDIATE: &[&str] = &["exec", "discard", "multi", "quit", "reset"];

pub(crate) struct Session {
    io: BoxedIo,
    conn: ConnInfo,
    p: Arc<RedisPersona>,
    h: Arc<dyn RedisHandler>,
    env: Arc<dyn Env>,
    buf: BytesMut,
    rbuf: Vec<u8>,
    out: Vec<u8>,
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
    config: Vec<(String, String)>,
    scripts: Vec<(String, Bytes)>,
    lastsave: Option<i64>,
    st: Stats,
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
        Self {
            io,
            conn,
            h,
            env,
            buf: BytesMut::new(),
            rbuf: vec![0; 16 * 1024],
            out: Vec::new(),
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
            config: Vec::new(),
            scripts: Vec::new(),
            lastsave: None,
            st: Stats::default(),
            p,
        }
    }

    pub(crate) async fn run(mut self) -> RedisSummary {
        self.emit(RedisEventKind::SessionStart {
            peer: self.conn.peer.to_string(),
            local: self.conn.local.to_string(),
        });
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
        self.seq = self.seq.saturating_add(1);
        let ev = RedisEvent {
            seq: self.seq,
            elapsed_ms: self.elapsed_ms(),
            kind,
        };
        self.h.on_event(&self.conn, &ev);
    }

    fn anomaly(&mut self, kind: AnomalyKind, detail: impl Into<String>) {
        self.emit(RedisEventKind::Anomaly {
            kind,
            detail: detail.into(),
        });
    }

    fn rec(&self, b: &[u8]) -> Arg {
        Arg::new(b, self.p.limits.max_recorded_arg)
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
        if let Some((_, v)) = vars.iter().find(|(k, _)| *k == name) {
            return Some(v.clone());
        }
        let p = &self.p;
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
            "keyspace_hits" => c.hits.load(Ordering::Relaxed).to_string(),
            "keyspace_misses" => c.misses.load(Ordering::Relaxed).to_string(),
            "unix_time" => (self.now_ms() / 1000).to_string(),
            "unix_time_ms" => self.now_ms().to_string(),
            "rand_hex" => self.random_text(a.unwrap_or(8), false),
            "rand_digits" => self.random_text(a.unwrap_or(8), true),
            _ => return None,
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
        let clip = |b: &[u8]| -> String { lossy(b).chars().take(f.max_len).collect() };
        let mut rendered = String::new();
        for a in args.iter().skip(1).take(f.max_items) {
            let v: Vars = vec![("arg", clip(a))];
            rendered.push_str(&self.render(&f.item, &v));
        }
        vec![
            ("command", command.to_owned()),
            (
                "subcommand",
                args.get(1).map(|s| clip(s)).unwrap_or_default(),
            ),
            ("arg", args.get(1).map(|s| clip(s)).unwrap_or_default()),
            ("args", rendered),
        ]
    }

    fn err(&self, spec: &ReplySpec, command: &str, args: &[Bytes]) -> Reply {
        let vars = self.cmd_vars(command, args);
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
            if let Err(e) = self.flush().await {
                return e;
            }
            if pm.close {
                return EndReason::ProtectedMode;
            }
        }
        loop {
            if let Some(end) = self.process_buffer().await {
                let _ = self.flush().await;
                return end;
            }
            if let Err(e) = self.flush().await {
                return e;
            }
            if self.buf.len() > self.p.limits.max_query_buffer {
                if let Some(spec) = self.p.errors.protocol.query_buffer_exceeded.clone() {
                    let r = self.build(&spec, &[]);
                    let mut out = Vec::new();
                    self.encode(&r, &mut out);
                    self.out = out;
                    let _ = self.flush().await;
                }
                return EndReason::QueryBufferLimit;
            }
            match self.read_more().await {
                Ok(()) => {}
                Err(e) => return e,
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
            || !self.channels.is_empty()
            || !self.patterns.is_empty()
            || !self.shard.is_empty();
        let (limit, reason) = if idle > 0 && !exempt && Duration::from_secs(idle) < left {
            (Duration::from_secs(idle), EndReason::IdleTimeout)
        } else {
            (left, EndReason::SessionTimeout)
        };
        let h = Arc::clone(&self.h);
        let n = tokio::select! {
            r = tokio::time::timeout(limit, self.io.read(&mut self.rbuf)) => match r {
                Err(_) => return Err(reason),
                Ok(Ok(0)) => return Err(EndReason::ClientClosed),
                Ok(Ok(n)) => n,
                Ok(Err(e)) => return Err(io_reason(&e)),
            },
            () = h.shutdown_signal() => return Err(EndReason::ServerShutdown),
        };
        self.st.bytes_in = self
            .st
            .bytes_in
            .saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        self.buf
            .extend_from_slice(self.rbuf.get(..n).unwrap_or(&[]));
        self.st.peak = self.st.peak.max(self.buf.len());
        if self.st.bytes_in > self.p.limits.max_input_bytes {
            return Err(EndReason::InputLimit);
        }
        Ok(())
    }

    async fn flush(&mut self) -> Result<(), EndReason> {
        if self.out.is_empty() {
            return Ok(());
        }
        let out = std::mem::take(&mut self.out);
        let d = Duration::from_secs(self.p.timeouts.write_secs);
        match tokio::time::timeout(d, async {
            self.io.write_all(&out).await?;
            self.io.flush().await
        })
        .await
        {
            Err(_) => Err(EndReason::WriteTimeout),
            Ok(Err(e)) => Err(io_reason(&e)),
            Ok(Ok(())) => {
                self.st.bytes_out = self
                    .st
                    .bytes_out
                    .saturating_add(u64::try_from(out.len()).unwrap_or(u64::MAX));
                Ok(())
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
            match resp::parse_request(&self.buf, &limits) {
                Ok(None) => return None,
                Ok(Some(req)) => {
                    let _ = self.buf.split_to(req.raw_len.min(self.buf.len()));
                    if req.args.is_empty() {
                        continue;
                    }
                    if req.inline && !self.p.protocol.inline {
                        self.anomaly(AnomalyKind::InlineRefused, lossy(arg(&req.args, 0)));
                        return Some(self.protocol_error(ProtoError::InvalidMultibulkLength, &[]));
                    }
                    let pipelined = index > 0 || !self.buf.is_empty();
                    index = index.saturating_add(1);
                    if self.st.commands >= self.p.limits.max_commands {
                        return Some(EndReason::CommandLimit);
                    }
                    if let Some(end) = self.dispatch(req.args, req.inline, pipelined).await {
                        return Some(end);
                    }
                    if self.out.len() >= self.p.limits.max_output_buffer
                        && let Err(e) = self.flush().await
                    {
                        return Some(e);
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
            ProtoError::ExpectedDollar { got } => (
                &pe.expected_dollar,
                vec![("arg", char::from(*got).to_string())],
            ),
            ProtoError::UnbalancedQuotes => (&pe.unbalanced_quotes, vec![]),
            ProtoError::InlineTooBig => (&pe.inline_too_big, vec![]),
            ProtoError::BadTerminator => (&pe.bad_terminator, vec![]),
            _ => (&pe.invalid_multibulk_length, vec![]),
        };
        let r = self.build(spec, &vars);
        let mut out = std::mem::take(&mut self.out);
        self.encode(&r, &mut out);
        self.out = out;
        EndReason::ProtocolError
    }

    fn push(&mut self, replies: &[Reply]) -> Result<(), EndReason> {
        let mut tmp = Vec::new();
        for r in replies {
            self.encode(r, &mut tmp);
        }
        if tmp.len() > self.p.limits.max_output_buffer {
            return Err(EndReason::OutputLimit);
        }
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
        let done = if p
            .protocol
            .close_commands
            .iter()
            .any(|c| c.eq_ignore_ascii_case(&up))
        {
            Done {
                replies: vec![],
                outcome: Outcome::Silent,
                end: Some(EndReason::PolicyClose),
                miss: false,
            }
        } else if self.monitor && up != "QUIT" && up != "RESET" {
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
        let mut delay = p.pacing.command.draw(self.env.as_ref());
        if done.miss {
            delay = delay.saturating_add(p.pacing.miss.draw(self.env.as_ref()));
        }
        pause(delay).await;
        let pushed = self.push(&done.replies);
        let index = self.st.commands;
        self.emit(RedisEventKind::Command {
            index,
            name: self.rec(&name),
            args: self.rec_all(args.get(1..).unwrap_or(&[])),
            argc: args.len().saturating_sub(1),
            inline,
            pipelined,
            db: self.db,
            authenticated: self.authed,
            outcome: done.outcome,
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
            let r = self.err(&p.errors.unknown_command, &lossy(arg(args, 0)), args);
            return self.reject(r);
        };
        let canon = spec.name.to_ascii_lowercase();
        if !arity_ok(spec.arity, args.len()) {
            let r = self.err(&p.errors.wrong_arity, &canon, args);
            return self.reject(r);
        }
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
                    let r = self.err(&p.errors.wrong_arity, &full, args);
                    return self.reject(r);
                }
                Some(_) => {}
            }
        }
        let canon_up = canon.to_ascii_uppercase();
        if !p.auth.noauth_before_lookup && self.needs_auth(&canon_up) {
            let r = self.err(&p.auth.noauth, &canon, args);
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
            let r = self.err(&p.errors.pubsub_context, &canon, args);
            return Done::reply(r);
        }
        if self.multi.is_some() && !MULTI_IMMEDIATE.contains(&canon.as_str()) {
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
        self.exec(&canon, args).await
    }

    fn find_recorded<'p>(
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
                Some(want) => {
                    want.len() == rest.len()
                        && want
                            .iter()
                            .zip(rest)
                            .all(|(w, a)| w.as_bytes().eq_ignore_ascii_case(a))
                }
                None => !exact_only,
            })
            .map(|r| &r.reply)
    }

    fn miss(&mut self, canon: &str, args: &[Bytes]) -> Done {
        let p = Arc::clone(&self.p);
        let up = canon.to_ascii_uppercase();
        if let Some(spec) = Self::find_recorded(&p, &up, args, false) {
            return Done::recorded(self.build(spec, &[]));
        }
        self.st.misses = self.st.misses.saturating_add(1);
        self.emit(RedisEventKind::Miss {
            command: up,
            args: self.rec_all(args.get(1..).unwrap_or(&[])),
        });
        let r = self.err(&p.miss, canon, args);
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
            _ => self.exec_sync(canon, args),
        }
    }

    /// Every command but `HELLO`, `AUTH` and `EXEC`.
    fn exec_sync(&mut self, canon: &str, args: &[Bytes]) -> Done {
        let p = Arc::clone(&self.p);
        let up = canon.to_ascii_uppercase();
        if let Some(spec) = Self::find_recorded(&p, &up, args, true) {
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
            "lastsave" => Done::reply(int(self
                .lastsave
                .unwrap_or_else(|| self.int_spec(&p.replies.lastsave)))),
            "role" => Done::reply(self.build(&p.replies.role, &[])),
            "save" | "bgsave" => {
                self.persist(&up);
                let spec = if canon == "save" {
                    &p.replies.save
                } else {
                    &p.replies.bgsave
                };
                Done::reply(self.build(spec, &[]))
            }
            "bgrewriteaof" => {
                self.admin(&up, args);
                Done::reply(self.build(&p.replies.bgrewriteaof, &[]))
            }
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
                    Done::reply(self.ok())
                } else {
                    Done::reply(self.err(&p.errors.discard_without_multi, canon, args))
                }
            }
            "watch" | "unwatch" => Done::reply(self.ok()),
            "shutdown" => {
                self.admin(&up, args);
                if !args
                    .iter()
                    .skip(1)
                    .any(|a| a.eq_ignore_ascii_case(b"NOSAVE"))
                {
                    self.persist(&up);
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

    fn admin(&mut self, up: &str, args: &[Bytes]) {
        self.emit(RedisEventKind::Admin {
            command: up.to_owned(),
            args: self.rec_all(args.get(1..).unwrap_or(&[])),
        });
    }

    // ----------------------------------------------------------------------------------------
    // Connection commands
    // ----------------------------------------------------------------------------------------

    fn subscribed(&self) -> usize {
        self.channels.len().saturating_add(self.patterns.len())
    }

    fn ping(&mut self, args: &[Bytes]) -> Done {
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
        self.multi = None;
        self.multi_dirty = false;
        self.channels.clear();
        self.patterns.clear();
        self.shard.clear();
        self.monitor = false;
        self.db = 0;
        self.proto = 2;
        self.client_name = None;
        if self.p.auth.required {
            self.authed = false;
        }
        self.user = None;
        self.principal = None;
        Done::reply(self.build(&self.p.replies.reset, &[]))
    }

    /// Captures a credential, asks the policy, and applies the verdict.
    async fn credential(&mut self, user: Option<&[u8]>, pass: &[u8], via: &str) -> bool {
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
        let h = Arc::clone(&self.h);
        let conn = self.conn.clone();
        let decision = h.auth_policy().check(&conn, SERVICE, &cred).await;
        self.st.credentials = self.st.credentials.saturating_add(1);
        self.emit(RedisEventKind::Credential {
            credential: cred,
            form,
            via: via.into(),
            decision: decision.clone(),
        });
        match decision {
            AuthDecision::Accept { principal } => {
                self.authed = true;
                self.user = Some(username);
                self.principal = Some(principal);
                true
            }
            AuthDecision::Reject => {
                pause(self.p.auth.failure_delay.draw(self.env.as_ref())).await;
                false
            }
        }
    }

    async fn auth(&mut self, args: &[Bytes]) -> Done {
        let p = Arc::clone(&self.p);
        let (user, pass) = match args.len() {
            2 => (None, arg(args, 1)),
            3 if p.auth.users => (Some(arg(args, 1)), arg(args, 2)),
            _ => return Done::reply(self.err(&p.errors.syntax, "auth", args)),
        };
        let accepted = self.credential(user, pass, "auth").await;
        if !p.auth.required && user.is_none() {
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
                None => return Done::reply(self.err(&p.errors.not_integer, "hello", args)),
            }
        }
        let mut creds = None;
        let mut name = None;
        let mut i = 2;
        while i < args.len() {
            let opt = upper(arg(args, i));
            if opt == "AUTH" && i + 2 < args.len() {
                creds = Some((arg(args, i + 1).to_vec(), arg(args, i + 2).to_vec()));
                i += 3;
            } else if opt == "SETNAME" && i + 1 < args.len() {
                name = Some(Bytes::copy_from_slice(arg(args, i + 1)));
                i += 2;
            } else {
                return Done::reply(self.err(&p.errors.syntax, "hello", args));
            }
        }
        if let Some((u, pw)) = &creds
            && !self.credential(Some(u.as_slice()), pw, "hello").await
        {
            return Done::reply(self.err(&p.auth.wrongpass, "hello", args));
        }
        if !self.authed {
            return Done::reply(self.err(&p.auth.hello_noauth, "hello", args));
        }
        if let Some(n) = &name {
            if !Self::valid_client_name(n) {
                return Done::reply(self.err(&p.errors.client_name, "hello", args));
            }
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

    fn view<R>(&self, f: impl FnOnce(&mut View<'_>) -> R) -> R {
        let key = self.h.principal_key(&self.conn, self.principal.as_deref());
        self.h.store().with_view(&key, self.now_ms(), f)
    }

    fn kerr(&mut self, e: KErr, command: &str, args: &[Bytes]) -> Reply {
        let p = Arc::clone(&self.p);
        match e {
            KErr::WrongType => self.err(&p.errors.wrong_type, command, args),
            KErr::NotInteger => self.err(&p.errors.not_integer, command, args),
            KErr::Full => {
                self.anomaly(AnomalyKind::OverlayFull, command);
                self.err(&p.errors.oom, command, args)
            }
        }
    }

    fn read(&self, key: &[u8]) -> Option<Entry> {
        let db = self.db;
        let e = self.view(|v| v.get(db, key));
        let c = &self.h.store().counters;
        if e.is_some() { &c.hits } else { &c.misses }.fetch_add(1, Ordering::Relaxed);
        e
    }

    /// Read-modify-write of one key under the store lock.
    fn modify<R>(
        &mut self,
        command: &str,
        args: &[Bytes],
        key: &[u8],
        f: impl FnOnce(Option<Entry>, u64) -> Result<(Change, R), KErr>,
    ) -> Result<R, Reply> {
        let db = self.db;
        let r = self.view(|v| {
            let now = v.now_ms();
            let (ch, r) = f(v.get(db, key), now)?;
            match ch {
                Change::Keep => {}
                Change::Delete => {
                    v.del(db, key).map_err(|_| KErr::Full)?;
                }
                Change::Set(e) => v.set(db, key, e).map_err(|_| KErr::Full)?,
            }
            Ok(r)
        });
        r.map_err(|e| self.kerr(e, command, args))
    }

    fn flush_cmd(&mut self, canon: &str, args: &[Bytes]) -> Done {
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

    fn keys(&mut self, args: &[Bytes]) -> Done {
        let db = self.db;
        let pat = arg(args, 1).to_vec();
        let keys = self.view(|v| v.keys(db));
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
        let (next, found) = self.view(|v| {
            let keys = v.keys(db);
            let start = usize::try_from(cursor)
                .unwrap_or(usize::MAX)
                .min(keys.len());
            let end = start.saturating_add(cnt).min(keys.len());
            let next = if end >= keys.len() { 0 } else { end };
            let found: Vec<Bytes> = keys
                .get(start..end)
                .unwrap_or(&[])
                .iter()
                .filter(|k| pat.as_deref().is_none_or(|pt| glob_match(pt, k, false)))
                .filter(|k| {
                    ty.as_deref()
                        .is_none_or(|t| v.get(db, k).is_some_and(|e| e.data.type_name() == t))
                })
                .cloned()
                .collect();
            (next, found)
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
            .read(arg(args, 1))
            .map_or("none", |e| e.data.type_name());
        Done::reply(Reply::V(Value::simple(t)))
    }

    fn exists(&mut self, args: &[Bytes]) -> Done {
        let n = args
            .iter()
            .skip(1)
            .filter(|k| self.read(k).is_some())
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
            Ok(n) => Done::reply(count(n)),
            Err(crate::keyspace::Full) => Done::reply(self.kerr(KErr::Full, "del", args)),
        }
    }

    fn string_of(e: Option<Entry>) -> Result<Option<Bytes>, KErr> {
        match e {
            None => Ok(None),
            Some(Entry {
                data: Data::Str(b), ..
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
                        Change::Set(Entry {
                            data: Data::Str(new),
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
        match r {
            Err(reply) => Done::reply(reply),
            Ok(v) if canon == "strlen" => Done::reply(count(v.map_or(0, |b| b.len()))),
            Ok(v) => Done::reply(Reply::V(opt_bulk(v))),
        }
    }

    /// Absolute expiry from a relative or absolute amount in seconds or milliseconds.
    fn expiry(now: u64, n: i64, millis: bool, absolute: bool) -> Option<u64> {
        let ms = if millis { n } else { n.checked_mul(1000)? };
        if absolute {
            u64::try_from(ms).ok()
        } else {
            now.checked_add(u64::try_from(ms).ok()?)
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
        let r = self.modify("set", args, &key, |e, now| {
            if get && e.as_ref().is_some_and(|e| !matches!(e.data, Data::Str(_))) {
                return Err(KErr::WrongType);
            }
            let exists = e.is_some();
            let old_ttl = e.as_ref().and_then(|e| e.expire_at_ms);
            let old = match e {
                Some(Entry {
                    data: Data::Str(b), ..
                }) => Some(b),
                _ => None,
            };
            if (nx && exists) || (xx && !exists) {
                return Ok((Change::Keep, (false, old)));
            }
            let expire_at_ms = match exp {
                Some((n, ms, abs)) => Some(Self::expiry(now, n, ms, abs).ok_or(KErr::NotInteger)?),
                None if keepttl => old_ttl,
                None => None,
            };
            Ok((
                Change::Set(Entry {
                    data: Data::Str(val),
                    expire_at_ms,
                }),
                (true, old),
            ))
        });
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
                    Change::Set(Entry {
                        data: Data::Str(val),
                        expire_at_ms: None,
                    }),
                    1,
                ))
            });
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
        let r = self.modify(canon, args, &key, |_, now| {
            let at = Self::expiry(now, n, millis, false).ok_or(KErr::NotInteger)?;
            Ok((
                Change::Set(Entry {
                    data: Data::Str(val),
                    expire_at_ms: Some(at),
                }),
                (),
            ))
        });
        match r {
            Err(reply) => Done::reply(reply),
            Ok(()) => Done::reply(self.ok()),
        }
    }

    fn mget(&mut self, args: &[Bytes]) -> Done {
        let vals = args
            .iter()
            .skip(1)
            .map(|k| match self.read(k) {
                Some(Entry {
                    data: Data::Str(b), ..
                }) => Value::Bulk(b),
                _ => Value::Null,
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
                v.set(
                    db,
                    &k,
                    Entry {
                        data: Data::Str(val),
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
                    None => return Done::reply(self.err(&p.errors.not_integer, canon, args)),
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
            let n = cur.checked_add(by).ok_or(KErr::NotInteger)?;
            Ok((
                Change::Set(Entry {
                    data: Data::Str(Bytes::from(n.to_string())),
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
        let r = self.modify("append", args, &key, |e, _| {
            let ttl = e.as_ref().and_then(|e| e.expire_at_ms);
            let mut cur = Self::string_of(e)?.map(|b| b.to_vec()).unwrap_or_default();
            if cur.len().saturating_add(add.len()) > max {
                return Err(KErr::Full);
            }
            cur.extend_from_slice(&add);
            let n = cur.len();
            Ok((
                Change::Set(Entry {
                    data: Data::Str(Bytes::from(cur)),
                    expire_at_ms: ttl,
                }),
                n,
            ))
        });
        Done::reply(r.map_or_else(|e| e, count))
    }

    fn expire(&mut self, canon: &str, args: &[Bytes]) -> Done {
        let p = Arc::clone(&self.p);
        let Some(n) = parse_int(arg(args, 2)) else {
            return Done::reply(self.err(&p.errors.not_integer, canon, args));
        };
        let (mut nx, mut xx, mut gt, mut lt) = (false, false, false, false);
        for a in args.iter().skip(3) {
            match upper(a).as_str() {
                "NX" => nx = true,
                "XX" => xx = true,
                "GT" => gt = true,
                "LT" => lt = true,
                _ => return Done::reply(self.err(&p.errors.syntax, canon, args)),
            }
        }
        if (nx && (xx || gt || lt)) || (gt && lt) {
            return Done::reply(self.err(&p.errors.syntax, canon, args));
        }
        let millis = canon.starts_with('p');
        let absolute = canon.ends_with("at");
        let key = arg(args, 1).to_vec();
        let r = self.modify(canon, args, &key, |e, now| {
            let Some(mut e) = e else {
                return Ok((Change::Keep, 0));
            };
            let at = Self::expiry(now, n.max(0), millis, absolute).ok_or(KErr::NotInteger)?;
            let cur = e.expire_at_ms;
            let allowed = !((nx && cur.is_some()) || (xx && cur.is_none()))
                && !(gt && cur.is_none_or(|c| at <= c))
                && !(lt && cur.is_some_and(|c| at >= c));
            if !allowed {
                return Ok((Change::Keep, 0));
            }
            if n <= 0 || at <= now {
                return Ok((Change::Delete, 1));
            }
            e.expire_at_ms = Some(at);
            Ok((Change::Set(e), 1))
        });
        Done::reply(r.map_or_else(|e| e, int))
    }

    fn ttl(&mut self, canon: &str, args: &[Bytes]) -> Done {
        let now = self.now_ms();
        let n = match self.read(arg(args, 1)) {
            None => -2,
            Some(Entry {
                expire_at_ms: None, ..
            }) => -1,
            Some(Entry {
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
        Done::reply(r.map_or_else(|e| e, int))
    }

    fn rename(&mut self, canon: &str, args: &[Bytes]) -> Done {
        let p = Arc::clone(&self.p);
        let (src, dst) = (arg(args, 1).to_vec(), arg(args, 2).to_vec());
        let db = self.db;
        let nx = canon == "renamenx";
        let r = self.view(|v| {
            let Some(e) = v.get(db, &src) else {
                return Ok(None);
            };
            if nx && src != dst && v.get(db, &dst).is_some() {
                return Ok(Some(0));
            }
            if src != dst {
                v.set(db, &dst, e)?;
                v.del(db, &src)?;
            }
            Ok(Some(1))
        });
        match r {
            Err(crate::keyspace::Full) => Done::reply(self.kerr(KErr::Full, canon, args)),
            Ok(None) => Done::reply(self.err(&p.errors.no_such_key, canon, args)),
            Ok(Some(n)) if nx => Done::reply(int(n)),
            Ok(Some(_)) => Done::reply(self.ok()),
        }
    }

    // Hashes ----------------------------------------------------------------------------------

    fn hash_of(e: Option<Entry>) -> Typed<Vec<(Bytes, Bytes)>> {
        match e {
            None => Ok(None),
            Some(Entry {
                data: Data::Hash(kv),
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
        let r = self.modify(canon, args, &key, |e, _| {
            let (mut kv, ttl) = Self::hash_of(e)?.unwrap_or_default();
            let mut added = 0i64;
            for (f, v) in pairs {
                match kv.iter_mut().find(|(k, _)| *k == f) {
                    Some(_) if only_new => {}
                    Some(slot) => slot.1 = v,
                    None => {
                        kv.push((f, v));
                        added = added.saturating_add(1);
                    }
                }
            }
            Ok((
                Change::Set(Entry {
                    data: Data::Hash(kv),
                    expire_at_ms: ttl,
                }),
                added,
            ))
        });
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
        let field = |f: &[u8]| kv.iter().find(|(k, _)| k == f).map(|(_, v)| v.clone());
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
        let fields: Vec<Bytes> = args.iter().skip(2).cloned().collect();
        let r = self.modify("hdel", args, &key, |e, _| {
            let Some((mut kv, ttl)) = Self::hash_of(e)? else {
                return Ok((Change::Keep, 0));
            };
            let before = kv.len();
            kv.retain(|(k, _)| !fields.contains(k));
            let n = before.saturating_sub(kv.len());
            let ch = if kv.is_empty() {
                Change::Delete
            } else if n > 0 {
                Change::Set(Entry {
                    data: Data::Hash(kv),
                    expire_at_ms: ttl,
                })
            } else {
                Change::Keep
            };
            Ok((ch, n))
        });
        Done::reply(r.map_or_else(|e| e, count))
    }

    fn hincrby(&mut self, args: &[Bytes]) -> Done {
        let p = Arc::clone(&self.p);
        let Some(by) = parse_int(arg(args, 3)) else {
            return Done::reply(self.err(&p.errors.not_integer, "hincrby", args));
        };
        let key = arg(args, 1).to_vec();
        let field = Bytes::copy_from_slice(arg(args, 2));
        let r = self.modify("hincrby", args, &key, |e, _| {
            let (mut kv, ttl) = Self::hash_of(e)?.unwrap_or_default();
            let cur = match kv.iter().find(|(k, _)| *k == field) {
                Some((_, v)) => parse_int(v).ok_or(KErr::NotInteger)?,
                None => 0,
            };
            let n = cur.checked_add(by).ok_or(KErr::NotInteger)?;
            let nv = Bytes::from(n.to_string());
            match kv.iter_mut().find(|(k, _)| *k == field) {
                Some(slot) => slot.1 = nv,
                None => kv.push((field, nv)),
            }
            Ok((
                Change::Set(Entry {
                    data: Data::Hash(kv),
                    expire_at_ms: ttl,
                }),
                n,
            ))
        });
        Done::reply(r.map_or_else(|e| e, int))
    }

    // Lists -----------------------------------------------------------------------------------

    fn list_of(e: Option<Entry>) -> Typed<std::collections::VecDeque<Bytes>> {
        match e {
            None => Ok(None),
            Some(Entry {
                data: Data::List(l),
                expire_at_ms,
            }) => Ok(Some((l, expire_at_ms))),
            Some(_) => Err(KErr::WrongType),
        }
    }

    fn push_list(&mut self, canon: &str, args: &[Bytes]) -> Done {
        let key = arg(args, 1).to_vec();
        let items: Vec<Bytes> = args.iter().skip(2).cloned().collect();
        let left = canon == "lpush";
        let r = self.modify(canon, args, &key, |e, _| {
            let (mut l, ttl) = Self::list_of(e)?.unwrap_or_default();
            for x in items {
                if left {
                    l.push_front(x);
                } else {
                    l.push_back(x);
                }
            }
            let n = l.len();
            Ok((
                Change::Set(Entry {
                    data: Data::List(l),
                    expire_at_ms: ttl,
                }),
                n,
            ))
        });
        Done::reply(r.map_or_else(|e| e, count))
    }

    fn pop_list(&mut self, canon: &str, args: &[Bytes]) -> Done {
        let p = Arc::clone(&self.p);
        let n = match args.get(2) {
            None => None,
            Some(c) => match parse_int(c) {
                Some(n) if n >= 0 => Some(usize::try_from(n).unwrap_or(usize::MAX)),
                _ => return Done::reply(self.err(&p.errors.not_integer, canon, args)),
            },
        };
        let key = arg(args, 1).to_vec();
        let left = canon == "lpop";
        let r = self.modify(canon, args, &key, |e, _| {
            let Some((mut l, ttl)) = Self::list_of(e)? else {
                return Ok((Change::Keep, None));
            };
            let mut out = Vec::new();
            for _ in 0..n.unwrap_or(1) {
                let x = if left { l.pop_front() } else { l.pop_back() };
                match x {
                    Some(x) => out.push(x),
                    None => break,
                }
            }
            let ch = if l.is_empty() {
                Change::Delete
            } else {
                Change::Set(Entry {
                    data: Data::List(l),
                    expire_at_ms: ttl,
                })
            };
            Ok((ch, Some(out)))
        });
        match (r, n) {
            (Err(reply), _) => Done::reply(reply),
            (Ok(None), None) => Done::reply(null()),
            (Ok(None), Some(_)) => Done::reply(Reply::V(Value::NullArray)),
            (Ok(Some(v)), None) => Done::reply(Reply::V(opt_bulk(v.into_iter().next()))),
            (Ok(Some(v)), Some(_)) => Done::reply(Reply::V(Value::Array(
                v.into_iter().map(Value::Bulk).collect(),
            ))),
        }
    }

    fn lread(&mut self, canon: &str, args: &[Bytes]) -> Done {
        let p = Arc::clone(&self.p);
        let e = self.read(arg(args, 1));
        let l = match Self::list_of(e) {
            Err(e) => return Done::reply(self.kerr(e, canon, args)),
            Ok(l) => l.map(|(l, _)| l).unwrap_or_default(),
        };
        match canon {
            "llen" => Done::reply(count(l.len())),
            "lindex" => {
                let Some(i) = parse_int(arg(args, 2)) else {
                    return Done::reply(self.err(&p.errors.not_integer, canon, args));
                };
                let n = i64::try_from(l.len()).unwrap_or(i64::MAX);
                let idx = if i < 0 { n.checked_add(i) } else { Some(i) };
                let v = idx
                    .filter(|&x| x >= 0 && x < n)
                    .and_then(|x| usize::try_from(x).ok())
                    .and_then(|x| l.get(x).cloned());
                Done::reply(Reply::V(opt_bulk(v)))
            }
            _ => {
                let (Some(s), Some(e)) = (parse_int(arg(args, 2)), parse_int(arg(args, 3))) else {
                    return Done::reply(self.err(&p.errors.not_integer, canon, args));
                };
                let items = norm_range(s, e, l.len())
                    .map(|(s, e)| {
                        l.iter()
                            .skip(s)
                            .take(e.saturating_sub(s).saturating_add(1))
                            .cloned()
                            .map(Value::Bulk)
                            .collect()
                    })
                    .unwrap_or_default();
                Done::reply(Reply::V(Value::Array(items)))
            }
        }
    }

    // Sets ------------------------------------------------------------------------------------

    fn set_of(e: Option<Entry>) -> Typed<Vec<Bytes>> {
        match e {
            None => Ok(None),
            Some(Entry {
                data: Data::Set(s),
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
            let mut n = 0usize;
            for m in members {
                let pos = s.iter().position(|x| *x == m);
                match (add, pos) {
                    (true, None) => {
                        s.push(m);
                        n = n.saturating_add(1);
                    }
                    (false, Some(i)) => {
                        s.remove(i);
                        n = n.saturating_add(1);
                    }
                    _ => {}
                }
            }
            let ch = if s.is_empty() {
                Change::Delete
            } else if n > 0 {
                Change::Set(Entry {
                    data: Data::Set(s),
                    expire_at_ms: ttl,
                })
            } else {
                Change::Keep
            };
            Ok((ch, n))
        });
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
            _ => Reply::V(Value::Set(s.into_iter().map(Value::Bulk).collect())),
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
        let all = wanted.iter().any(|w| w == "all" || w == "everything");
        let default = wanted.iter().any(|w| w == "default");
        let needs_keyspace = p.info.sections.iter().any(|s| s.keyspace);
        let dbs = p.server.databases;
        let counts: Vec<(u32, usize, usize)> = if needs_keyspace {
            self.view(|v| {
                (0..dbs)
                    .map(|d| (d, v.counts(d)))
                    .filter(|(_, (k, _))| *k > 0)
                    .map(|(d, (k, e))| (d, k, e))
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
            if !(all || wanted.contains(&lname) || (default && in_default)) {
                continue;
            }
            let hv: Vars = vec![("arg", sec.name.clone())];
            let mut s = self.render(&p.info.header, &hv);
            s.push_str("\r\n");
            for l in &sec.lines {
                s.push_str(&self.render(l, &[]));
                s.push_str("\r\n");
            }
            if sec.keyspace {
                for (db, keys, expires) in &counts {
                    let kv: Vars = vec![
                        ("db", db.to_string()),
                        ("keys", keys.to_string()),
                        ("expires", expires.to_string()),
                    ];
                    s.push_str(&self.render(&p.info.keyspace_line, &kv));
                    s.push_str("\r\n");
                }
            }
            parts.push(s);
        }
        Done::reply(self.text_reply(parts.join("\r\n")))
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

    fn command(&mut self, canon: &str, args: &[Bytes]) -> Done {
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

    fn config_value(&self, name: &str) -> Option<String> {
        self.config
            .iter()
            .rev()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
            .or_else(|| {
                self.p
                    .config
                    .iter()
                    .find(|c| c.name.eq_ignore_ascii_case(name))
                    .map(|c| c.value.clone())
            })
    }

    fn config(&mut self, canon: &str, args: &[Bytes]) -> Done {
        let p = Arc::clone(&self.p);
        match upper(arg(args, 1)).as_str() {
            "GET" => {
                let mut pairs = Vec::new();
                for c in &p.config {
                    if args
                        .iter()
                        .skip(2)
                        .any(|pat| glob_match(&pat.to_ascii_lowercase(), c.name.as_bytes(), true))
                    {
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
                let mut accepted = Vec::new();
                for pair in rest.chunks(2) {
                    let (k, v) = (
                        pair.first().cloned().unwrap_or_default(),
                        pair.get(1).cloned().unwrap_or_default(),
                    );
                    let name = lossy(&k).to_ascii_lowercase();
                    let param = p.config.iter().find(|c| c.name.eq_ignore_ascii_case(&name));
                    let verdict = match param {
                        None => Some(&p.errors.config_unknown),
                        Some(c) if !c.settable => Some(&p.errors.config_immutable),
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
                                ("param", lossy(&k)),
                                ("arg", lossy(&v)),
                                ("command", "config|set".into()),
                            ];
                            refusal = Some(self.build(spec, &vars));
                        }
                        Some(_) => {}
                        None => accepted.push((name, lossy(&v))),
                    }
                }
                if let Some(r) = refusal {
                    return Done::reply(r);
                }
                for (k, v) in accepted {
                    self.config.retain(|(n, _)| *n != k);
                    self.config.push((k, v));
                }
                Done::reply(self.ok())
            }
            "RESETSTAT" | "REWRITE" => {
                self.admin(&format!("CONFIG {}", upper(arg(args, 1))), args);
                Done::reply(self.ok())
            }
            _ => self.miss(canon, args),
        }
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
                let v = Bytes::copy_from_slice(arg(args, 3));
                let (lib_name, lib_ver) = match attr.as_str() {
                    "LIB-NAME" => {
                        self.lib_name = Some(v.clone());
                        (Some(self.rec(&v)), None)
                    }
                    "LIB-VER" => {
                        self.lib_ver = Some(v.clone());
                        (None, Some(self.rec(&v)))
                    }
                    _ => return Done::reply(self.err(&p.errors.syntax, "client|setinfo", args)),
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
                self.miss(canon, args)
            }
            _ => self.miss(canon, args),
        }
    }

    fn replicaof(&mut self, up: &str, args: &[Bytes]) -> Done {
        let p = Arc::clone(&self.p);
        let (host, port) = (arg(args, 1), arg(args, 2));
        let reset = host.eq_ignore_ascii_case(b"NO") && port.eq_ignore_ascii_case(b"ONE");
        if !reset && !parse_int(port).is_some_and(|n| (0..=65_535).contains(&n)) {
            return Done::reply(self.err(&p.errors.not_integer, &up.to_ascii_lowercase(), args));
        }
        self.emit(RedisEventKind::ReplicationRequest {
            command: up.to_owned(),
            host: self.rec(host),
            port: self.rec(port),
            reset,
        });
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

    fn remember_script(&mut self, sha: &str, body: &Bytes) {
        if self.scripts.iter().any(|(s, _)| s == sha) {
            return;
        }
        if self.scripts.len() >= self.p.limits.max_scripts {
            self.anomaly(AnomalyKind::ScriptCacheFull, sha);
            return;
        }
        self.scripts.push((sha.to_owned(), body.clone()));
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
                self.remember_script(&sha, &first);
                (Some(sha), Some(self.rec(&first)))
            }
            "evalsha" | "evalsha_ro" => (Some(lossy(&first).to_ascii_lowercase()), None),
            _ => (None, Some(self.rec(&first))),
        };
        let recorded = match &sha {
            Some(s) => p
                .recorded
                .iter()
                .find(|r| {
                    r.script_sha
                        .as_deref()
                        .is_some_and(|x| x.eq_ignore_ascii_case(s))
                })
                .map(|r| &r.reply),
            None => Self::find_recorded(&p, &up, args, false),
        };
        let noscript = canon.starts_with("evalsha")
            && recorded.is_none()
            && !sha
                .as_ref()
                .is_some_and(|s| self.scripts.iter().any(|(x, _)| x == s));
        self.emit(RedisEventKind::Script {
            command: up.clone(),
            sha1: sha,
            script,
            numkeys: Some(numkeys),
            keys: self.rec_all(keys),
            args: self.rec_all(argv),
            answered: recorded.is_some(),
        });
        if noscript {
            return Done::reply(self.err(&p.errors.noscript, canon, args));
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
                self.remember_script(&sha, &body);
                self.emit(RedisEventKind::Script {
                    command: "SCRIPT LOAD".into(),
                    sha1: Some(sha.clone()),
                    script: Some(self.rec(&body)),
                    numkeys: None,
                    keys: vec![],
                    args: vec![],
                    answered: true,
                });
                Done::reply(bulk(Bytes::from(sha)))
            }
            "EXISTS" => {
                let p = Arc::clone(&self.p);
                let v = args
                    .iter()
                    .skip(2)
                    .map(|s| {
                        let s = lossy(s).to_ascii_lowercase();
                        let known = self.scripts.iter().any(|(x, _)| *x == s)
                            || p.recorded.iter().any(|r| {
                                r.script_sha
                                    .as_deref()
                                    .is_some_and(|x| x.eq_ignore_ascii_case(&s))
                            });
                        Value::Integer(i64::from(known))
                    })
                    .collect();
                Done::reply(Reply::V(Value::Array(v)))
            }
            "FLUSH" => {
                self.scripts.clear();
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
        Done::many(replies)
    }

    // Transactions ----------------------------------------------------------------------------

    async fn exec_multi(&mut self, canon: &str, args: &[Bytes]) -> Done {
        let p = Arc::clone(&self.p);
        let Some(queue) = self.multi.take() else {
            return Done::reply(self.err(&p.errors.exec_without_multi, canon, args));
        };
        if std::mem::take(&mut self.multi_dirty) {
            return Done::reply(self.err(&p.errors.exec_abort, canon, args));
        }
        let mut results = Vec::new();
        let mut end = None;
        for q in queue {
            let name = q.first().map(|n| upper(n)).unwrap_or_default();
            let Some(spec) = Self::resolve(&p, &name) else {
                continue;
            };
            let c = spec.name.to_ascii_lowercase();
            let d = match c.as_str() {
                "hello" => self.hello(&q).await,
                "auth" => self.auth(&q).await,
                _ => self.exec_sync(&c, &q),
            };
            results.extend(d.replies);
            if d.end.is_some() {
                end = d.end;
                break;
            }
        }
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
        let dump = self.view(|v| v.dump(p.server.databases));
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
        let keys = rdb::write(&header, &dump, &mut |chunk| {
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
        self.lastsave = i64::try_from(self.now_ms() / 1000).ok();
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

#[cfg(test)]
mod tests {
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
}
