//! Replay of the recorded exchanges with Redis 8.12.2 (`tests/fixtures/captured-redis-8.12.2/s6`
//! and `s8` to `s10`): sorted sets, streams, bitmaps, HyperLogLog, lists, sets, string and key
//! commands, blocking commands, `OBJECT`, `MEMORY USAGE`, `WATCH`, ACL rules and selectors,
//! memory units, `READONLY` and what a replica receives. The engine runs the captured persona
//! over an empty store and every reply is compared byte for byte. The only normalisations are
//! wall-clock milliseconds, and the member order of replies that the reference takes from a
//! hash table or a random choice.
//!
//! Replies the engine does not reproduce are listed in `known()` with their cause; the test
//! fails on any other difference and also when a listed one starts to match.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime};

use rsh_base::{ConnInfo, Env, SystemEnv};
use rsh_proto_redis::keyspace::{Store, StoreLimits};
use rsh_proto_redis::{RedisHandler, RedisPersona, RedisServices, serve_connection};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::task::JoinHandle;

const DIR: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/captured-redis-8.12.2"
);

fn transcript(file: &str) -> Value {
    let text = std::fs::read_to_string(format!("{DIR}/{file}")).expect("transcript");
    serde_json::from_str(&text).expect("transcript parses")
}

/// The captured persona, parsed once.
fn persona() -> Arc<RedisPersona> {
    static PERSONA: OnceLock<Arc<RedisPersona>> = OnceLock::new();
    PERSONA
        .get_or_init(|| {
            let text = std::fs::read_to_string(format!("{DIR}/persona.yaml")).expect("persona");
            Arc::new(RedisPersona::from_yaml(&text).expect("captured persona"))
        })
        .clone()
}

/// The engine's clock: real time plus what a test skips ahead.
struct SkipEnv {
    real: SystemEnv,
    extra_ms: AtomicU64,
}

impl Env for SkipEnv {
    fn now(&self) -> SystemTime {
        self.real.now() + Duration::from_millis(self.extra_ms.load(Ordering::Relaxed))
    }
    fn monotonic(&self) -> Duration {
        self.real.monotonic() + Duration::from_millis(self.extra_ms.load(Ordering::Relaxed))
    }
    fn fill_random(&self, buf: &mut [u8]) {
        self.real.fill_random(buf);
    }
}

/// One server with an empty keyspace, as the reference had after `FLUSHALL`.
struct World {
    persona: Arc<RedisPersona>,
    handler: Arc<dyn RedisHandler>,
    env: Arc<SkipEnv>,
    port: AtomicU16,
}

impl World {
    fn new() -> Self {
        let store = Arc::new(Store::empty(StoreLimits::default(), SystemTime::now()));
        Self {
            persona: persona(),
            handler: Arc::new(RedisServices::new(store)),
            env: Arc::new(SkipEnv {
                real: SystemEnv::new(),
                extra_ms: AtomicU64::new(0),
            }),
            port: AtomicU16::new(41000),
        }
    }

    fn skip(&self, ms: u64) {
        self.env.extra_ms.fetch_add(ms, Ordering::Relaxed);
    }

    async fn connect(&self, proto: u8) -> Conn {
        let (io, server) = tokio::io::duplex(1 << 23);
        let mut info = ConnInfo::for_test();
        let port = self.port.fetch_add(1, Ordering::Relaxed);
        info.peer = std::net::SocketAddr::new([10, 231, 12, 2].into(), port);
        info.local = std::net::SocketAddr::new([10, 231, 12, 10].into(), 6379);
        let task = tokio::spawn(serve_connection(
            server,
            info,
            Arc::clone(&self.persona),
            Arc::clone(&self.handler),
            Arc::clone(&self.env) as Arc<dyn Env>,
        ));
        let mut c = Conn {
            io,
            buf: Vec::new(),
            _task: AbortOnDrop(task.abort_handle()),
        };
        drop::<JoinHandle<_>>(task);
        if proto == 3 {
            c.cmd(&[b"HELLO".to_vec(), b"3".to_vec()]).await;
        }
        c
    }
}

struct AbortOnDrop(tokio::task::AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct Conn {
    io: DuplexStream,
    buf: Vec<u8>,
    _task: AbortOnDrop,
}

/// End of the RESP value starting at `i`, when it is complete.
fn reply_end(b: &[u8], i: usize) -> Option<usize> {
    let kind = *b.get(i)?;
    let eol = i + b.get(i..)?.windows(2).position(|w| w == b"\r\n")?;
    // Only the lengths are read; an error or status line carries any bytes.
    let line = std::str::from_utf8(b.get(i + 1..eol)?).unwrap_or("");
    let after = eol + 2;
    match kind {
        b'$' | b'=' | b'!' => match line.parse::<i64>().ok()? {
            n if n < 0 => Some(after),
            n => {
                let end = after + usize::try_from(n).ok()? + 2;
                (end <= b.len()).then_some(end)
            }
        },
        b'*' | b'%' | b'~' | b'>' | b'|' => {
            let n = line.parse::<i64>().ok()?;
            let n = if matches!(kind, b'%' | b'|') {
                n * 2
            } else {
                n
            };
            (0..n.max(0)).try_fold(after, |at, _| reply_end(b, at))
        }
        _ => Some(after),
    }
}

impl Conn {
    async fn send(&mut self, args: &[Vec<u8>]) {
        let mut out = format!("*{}\r\n", args.len()).into_bytes();
        for a in args {
            out.extend_from_slice(format!("${}\r\n", a.len()).as_bytes());
            out.extend_from_slice(a);
            out.extend_from_slice(b"\r\n");
        }
        // A closed connection shows as an empty reply.
        let _ = self.io.write_all(&out).await;
    }

    /// The next reply, escaped as the capture scripts escaped it; empty when none arrives.
    async fn read(&mut self) -> String {
        let mut chunk = vec![0u8; 1 << 16];
        loop {
            if let Some(end) = reply_end(&self.buf, 0) {
                let reply: Vec<u8> = self.buf.drain(..end).collect();
                return esc(&reply);
            }
            match tokio::time::timeout(Duration::from_secs(10), self.io.read(&mut chunk)).await {
                Ok(Ok(n)) if n > 0 => self.buf.extend_from_slice(&chunk[..n]),
                _ => return esc(&std::mem::take(&mut self.buf)),
            }
        }
    }

    async fn cmd(&mut self, args: &[Vec<u8>]) -> String {
        self.send(args).await;
        self.read().await
    }
}

fn esc(b: &[u8]) -> String {
    let mut s = String::new();
    for &c in b {
        match c {
            b'\\' => s.push_str("\\\\"),
            b'\r' => s.push_str("\\r"),
            b'\n' => s.push_str("\\n"),
            0x20..=0x7e => s.push(char::from(c)),
            _ => s.push_str(&format!("\\x{c:02x}")),
        }
    }
    s
}

/// Python's `repr` of a byte string, as the capture scripts stored binary arguments.
fn unrepr(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 2;
    while i + 1 < b.len() {
        if b[i] != b'\\' {
            out.push(b[i]);
            i += 1;
            continue;
        }
        match b[i + 1] {
            b'x' => {
                let h = std::str::from_utf8(&b[i + 2..i + 4]).expect("hex");
                out.push(u8::from_str_radix(h, 16).expect("hex"));
                i += 4;
            }
            c => {
                out.push(match c {
                    b'r' => b'\r',
                    b'n' => b'\n',
                    b't' => b'\t',
                    other => other,
                });
                i += 2;
            }
        }
    }
    out
}

/// An argument vector as recorded: strings, byte-string reprs and the two generators
/// `{"seq": p, "from": a, "n": n}` and `{"rep": s, "n": n}`.
fn argv(v: &Value) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for a in v.as_array().expect("argv") {
        match a {
            Value::String(s) if s.starts_with("b'") && s.ends_with('\'') => out.push(unrepr(s)),
            Value::String(s) => out.push(s.clone().into_bytes()),
            Value::Object(o) if o.contains_key("seq") => {
                let prefix = o["seq"].as_str().expect("prefix");
                let from = o["from"].as_u64().expect("from");
                let n = o["n"].as_u64().expect("n");
                out.extend((from..from + n).map(|i| format!("{prefix}{i}").into_bytes()));
            }
            Value::Object(o) => {
                let unit = o["rep"].as_str().expect("unit");
                let n = usize::try_from(o["n"].as_u64().expect("n")).expect("n");
                out.push(unit.repeat(n).into_bytes());
            }
            other => panic!("argument {other}"),
        }
    }
    out
}

fn shown(args: &[Vec<u8>]) -> String {
    let mut s = args.iter().map(|a| esc(a)).collect::<Vec<_>>().join(" ");
    if s.len() > 100 {
        s.truncate(100);
        s.push('…');
    }
    s
}

/// Replaces wall-clock milliseconds (13 digits starting with `1`): stream IDs and expiry times.
fn clockless(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = String::new();
    let mut i = 0;
    while i < b.len() {
        let digits = b[i..].iter().take_while(|c| c.is_ascii_digit()).count();
        if digits == 13 && b[i] == b'1' {
            out.push_str("<ms>");
            i += 13;
        } else if digits > 0 {
            out.push_str(&s[i..i + digits]);
            i += digits;
        } else {
            out.push(char::from(b[i]));
            i += 1;
        }
    }
    out
}

/// Collects the differences of one transcript.
#[derive(Default)]
struct Diffs {
    found: BTreeMap<String, String>,
    compared: usize,
    /// Transcript prefixes compared in full, whose known differences must all occur.
    complete: Vec<String>,
}

impl Diffs {
    fn check(&mut self, at: String, what: &str, want: &str, got: &str) {
        self.compared += 1;
        if clockless(want) != clockless(got) {
            let cut = |s: &str| {
                let d = s
                    .bytes()
                    .zip(want.bytes().zip(got.bytes()))
                    .take_while(|(_, (a, b))| a == b)
                    .count();
                let from = d.saturating_sub(40);
                s.chars().skip(from).take(160).collect::<String>()
            };
            self.found.insert(
                at,
                format!(
                    "{what}\n      reference {}\n      engine    {}",
                    cut(want),
                    cut(got)
                ),
            );
        }
    }
}

/// `MEMORY USAGE` of an encoding the persona's model does not cover (hash table, B-tree,
/// stream, several quicklist nodes): the engine records a miss.
const UNMODELLED: &str = "memory of this encoding is not modelled";
/// Consumer groups and `XINFO` are not implemented.
const GROUPS: &str = "consumer groups and XINFO are not implemented";
/// Strings changed in place keep a larger allocation on the reference; the engine counts the
/// string's length.
const GROWN: &str = "allocation of a string grown in place is not tracked";

/// The S15 survey ran on an x86_64 reference; the persona's machine is arm64.
const LONG_DOUBLE: &str = "x86_64 prints its 80-bit long double, the persona's arm64 the decimal";
/// Scripts beyond a constant or one command.
const SCRIPTS: &str = "only constants and single commands are run";

/// Differences that are known and why, as `(transcript position, cause)`.
fn known() -> &'static [(&'static str, &'static str)] {
    &[
        ("s6/obj.json/object_memory[114]", UNMODELLED),
        ("s6/obj.json/object_memory[136]", UNMODELLED),
        ("s6/more.json/encodings[3].memory", UNMODELLED),
        ("s6/more.json/encodings[5].memory", UNMODELLED),
        ("s6/more.json/encodings[7].memory", UNMODELLED),
        ("s6/more.json/encodings[8].memory", UNMODELLED),
        ("s6/more.json/encodings[9].memory", UNMODELLED),
        ("s6/more.json/encodings[18].memory", UNMODELLED),
        ("s6/x.json/streams_resp2[43]", GROUPS),
        ("s6/x.json/streams_resp2[44]", GROUPS),
        ("s6/x.json/streams_resp2[45]", GROUPS),
        ("s6/x.json/streams_resp3[43]", GROUPS),
        ("s6/x.json/streams_resp3[44]", GROUPS),
        ("s6/x.json/streams_resp3[45]", GROUPS),
        (
            "s6/zmore.json/zset_more[17]",
            "SCAN order follows the reference's randomly seeded hash table",
        ),
        (
            "s6/more.json/floats[51]",
            "beyond 2^63 the reference prints Grisu2 digits that are not the shortest",
        ),
        ("s10/memory.json/memory[241]", GROWN),
        ("s10/memory.json/memory[243]", GROWN),
        ("s10/memory.json/memory[248]", GROWN),
        ("s10/memory.json/memory[250]", GROWN),
        ("s10/memory.json/memory[269]", GROWN),
        ("s10/memory.json/memory[271]", GROWN),
        ("s10/memory.json/memory[283]", GROWN),
        ("s10/memory.json/memory[288]", GROWN),
        ("s10/memory.json/memory[327]", GROWN),
        ("s10/memory.json/memory[332]", GROWN),
        (
            "s6/ro.json/readonly[1]",
            "the reference's state after a refused connection; the engine never connects and \
             shows a connect attempt in progress (captured_reference m-slaveof)",
        ),
        ("s6/ro.json/readonly[31]", "scripts are not run"),
        ("s6/ro.json/readonly[33]", "scripts are not run"),
        ("s15/core.json/core[84]", LONG_DOUBLE),
        ("s15/core.json/core[86]", LONG_DOUBLE),
        ("s15/core.json/core[163]", "the slow log is not modelled"),
        (
            "s15/core.json/core[198]",
            "the keys are those of the seed the capture ran with",
        ),
        ("s15/core.json/core[215]", SCRIPTS),
        ("s15/core.json/core[217]", SCRIPTS),
        ("s15/core.json/core[218]", SCRIPTS),
        (
            "s6/ro.json/readonly[52]",
            "the reference's replication offset had advanced in earlier probes",
        ),
    ]
}

/// The entries of `known()` for transcripts `prefix` that now match.
fn stale(prefix: &str, found: &BTreeMap<String, String>) -> Vec<String> {
    known()
        .iter()
        .filter(|(at, _)| at.starts_with(prefix) && !found.contains_key(*at))
        .map(|(at, _)| (*at).to_owned())
        .collect()
}

fn finish(diffs: Diffs) {
    let known: BTreeMap<&str, &str> = known().iter().copied().collect();
    let mut bad = Vec::new();
    for (at, text) in &diffs.found {
        if !known.contains_key(at.as_str()) {
            bad.push(format!("  {at}: {text}"));
        }
    }
    assert!(diffs.compared > 0, "nothing was compared");
    for prefix in &diffs.complete {
        for at in stale(prefix, &diffs.found) {
            bad.push(format!("  {at}: listed as a known difference but matches"));
        }
    }
    assert!(
        bad.is_empty(),
        "{} of {} replies differ:\n{}",
        bad.len(),
        diffs.compared,
        bad.join("\n")
    );
}

/// Replays `[argv, reply]` pairs on one connection.
async fn pairs(diffs: &mut Diffs, world: &World, file: &str, key: &str, proto: u8) {
    let t = transcript(file);
    let mut c = world.connect(proto).await;
    diffs.complete.push(format!("{file}/{key}["));
    for (i, item) in t[key].as_array().expect("list").iter().enumerate() {
        let args = argv(&item[0]);
        let got = c.cmd(&args).await;
        let want = item[1].as_str().expect("reply");
        let at = format!("{file}/{key}[{i}]");
        if generated(&args) {
            // Random text: only its length is the reference's.
            diffs.check(at, &shown(&args), header(want), header(&got));
        } else if unordered(&args, proto) {
            diffs.check(at, &shown(&args), &sorted(want), &sorted(&got));
        } else {
            diffs.check(at, &shown(&args), want, &got);
        }
    }
}

/// `ACL GENPASS`.
fn generated(args: &[Vec<u8>]) -> bool {
    args.len() >= 2
        && args[0].eq_ignore_ascii_case(b"ACL")
        && args[1].eq_ignore_ascii_case(b"GENPASS")
}

/// The first line of an escaped reply.
fn header(reply: &str) -> &str {
    reply.split_once("\\r\\n").map_or(reply, |(h, _)| h)
}

/// Replies whose member order the reference takes from chance: a random pop of several
/// members, and in RESP3 capture a union or difference built in a hash table.
fn unordered(args: &[Vec<u8>], proto: u8) -> bool {
    let name = args[0].to_ascii_uppercase();
    (name == b"SPOP" && args.len() == 3)
        || (proto == 3 && matches!(&name[..], b"SUNION" | b"SDIFF"))
}

/// An escaped aggregate of bulk strings with its members sorted.
fn sorted(reply: &str) -> String {
    let parts: Vec<&str> = reply.split_terminator("\\r\\n").collect();
    let Some((head, rest)) = parts.split_first() else {
        return reply.to_owned();
    };
    let mut members: Vec<String> = rest.chunks(2).map(|c| c.join("\\r\\n")).collect();
    members.sort();
    format!("{head} {}", members.join(" "))
}

async fn replay(file: &str, keys: &[(&str, u8)]) {
    let mut diffs = Diffs::default();
    for (key, proto) in keys {
        let world = World::new();
        pairs(&mut diffs, &world, file, key, *proto).await;
    }
    finish(diffs);
}

#[tokio::test]
async fn sorted_sets() {
    let mut diffs = Diffs::default();
    let keys = [("zsets_resp2", 2), ("zsets_resp3", 3)];
    for (key, proto) in keys {
        pairs(&mut diffs, &World::new(), "s6/z.json", key, proto).await;
    }
    pairs(&mut diffs, &World::new(), "s6/zmore.json", "zset_more", 2).await;
    finish(diffs);
}

#[tokio::test]
async fn streams() {
    replay("s6/x.json", &[("streams_resp2", 2), ("streams_resp3", 3)]).await;
}

#[tokio::test]
async fn bitmaps() {
    replay("s6/b.json", &[("bitmaps", 2)]).await;
}

#[tokio::test]
async fn hyperloglog() {
    replay("s6/hll.json", &[("hll", 2)]).await;
}

#[tokio::test]
async fn blocking_commands() {
    replay(
        "s6/blk.json",
        &[("blocking_resp2", 2), ("blocking_resp3", 3)],
    )
    .await;
}

#[tokio::test]
async fn list_and_argument_errors() {
    replay("s6/errors.json", &[("errors", 2)]).await;
}

#[tokio::test]
async fn memory_units() {
    replay("s6/mem.json", &[("memory_units", 2)]).await;
}

#[tokio::test]
async fn object_and_memory_usage() {
    let mut diffs = Diffs::default();
    pairs(&mut diffs, &World::new(), "s6/obj.json", "object_memory", 2).await;
    pairs(&mut diffs, &World::new(), "s6/more.json", "floats", 2).await;
    pairs(&mut diffs, &World::new(), "s6/more.json", "strings_mem", 2).await;
    finish(diffs);
}

#[tokio::test]
async fn read_only_replica() {
    let world = World::new();
    // The capture stored this key on another connection before the probes.
    let mut first = world.connect(2).await;
    first
        .cmd(&[b"SET".to_vec(), b"ro".to_vec(), b"1".to_vec()])
        .await;
    let mut diffs = Diffs::default();
    pairs(&mut diffs, &world, "s6/ro.json", "readonly", 2).await;
    finish(diffs);
}

#[tokio::test]
async fn acl_users() {
    replay("s6/acl.json", &[("acl_users", 2)]).await;
}

#[tokio::test]
async fn acl_rule_errors() {
    let t = transcript("s6/acl.json");
    let world = World::new();
    let mut c = world.connect(2).await;
    let mut diffs = Diffs::default();
    let list = t["acl_bad"].as_array().expect("list");
    for (i, pair) in list.chunks(2).enumerate() {
        let rule = pair[0][0].as_str().expect("rule");
        let user = format!("bad{i}").into_bytes();
        let mut args = vec![b"ACL".to_vec(), b"SETUSER".to_vec(), user.clone()];
        if rule.trim().is_empty() {
            args.push(rule.as_bytes().to_vec());
        } else {
            args.extend(rule.split(' ').map(|p| p.as_bytes().to_vec()));
        }
        let got = c.cmd(&args).await;
        let want = pair[0][1].as_str().expect("reply");
        diffs.check(
            format!("s6/acl.json/acl_bad[{}]", i * 2),
            &shown(&args),
            want,
            &got,
        );
        let get = [b"ACL".to_vec(), b"GETUSER".to_vec(), user.clone()];
        let got = c.cmd(&get).await;
        let want = pair[1][1].as_str().expect("reply");
        diffs.check(
            format!("s6/acl.json/acl_bad[{}]", i * 2 + 1),
            rule,
            want,
            &got,
        );
        c.cmd(&[b"ACL".to_vec(), b"DELUSER".to_vec(), user]).await;
    }
    finish(diffs);
}

/// `[who, argv, reply]` over two connections; `pause` advances the clock after a command.
async fn two_connections(diffs: &mut Diffs, file: &str, key: &str, proto: u8) {
    let t = transcript(file);
    let world = World::new();
    let mut a = world.connect(proto).await;
    let mut b = world.connect(2).await;
    let list = t[key].as_array().expect("list");
    for (i, item) in list.iter().enumerate() {
        // The capture sent a blocking command before this step and recorded its reply in the
        // next one, labelled with the command in parentheses.
        if let Some(next) = list.get(i + 1)
            && let Some(label) = next[1][0].as_str()
            && let Some(command) = label.strip_prefix('(').and_then(|l| l.strip_suffix(')'))
        {
            let args: Vec<Vec<u8>> = command.split(' ').map(|p| p.as_bytes().to_vec()).collect();
            a.send(&args).await;
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        let args = argv(&item[1]);
        let c = if item[0] == "a" { &mut a } else { &mut b };
        // `["(BLPOP k 1)"]`: the reply of the command sent before the other connection's.
        let pending = args.len() == 1 && args[0].starts_with(b"(");
        let got = if pending {
            c.read().await
        } else {
            c.cmd(&args).await
        };
        let want = item[2].as_str().expect("reply");
        diffs.check(format!("{file}/{key}[{i}]"), &shown(&args), want, &got);
        // The capture slept here so that the watched key expired.
        if args.len() == 2 && args[0] == b"WATCH" && args[1] == b"e" {
            world.skip(300);
        }
    }
}

#[tokio::test]
async fn watched_keys() {
    let mut diffs = Diffs::default();
    two_connections(&mut diffs, "s6/watch.json", "watch_resp2", 2).await;
    two_connections(&mut diffs, "s6/watch.json", "watch_resp3", 3).await;
    two_connections(&mut diffs, "s8/misc.json", "blocked", 2).await;
    finish(diffs);
}

#[tokio::test]
async fn bit_operations_and_idle_time() {
    let world = World::new();
    let mut diffs = Diffs::default();
    pairs(&mut diffs, &world, "s6/extra.json", "extra", 2).await;
    world.skip(2100);
    pairs(&mut diffs, &world, "s6/extra.json", "idle", 2).await;
    finish(diffs);
}

#[tokio::test]
async fn later_observations() {
    let mut diffs = Diffs::default();
    for key in ["misc", "memory", "encodings"] {
        pairs(&mut diffs, &World::new(), "s8/misc.json", key, 2).await;
    }
    finish(diffs);
}

#[tokio::test]
async fn acl_selectors() {
    let world = World::new();
    let mut diffs = Diffs::default();
    pairs(&mut diffs, &world, "s9/selectors.json", "selectors", 2).await;
    pairs(&mut diffs, &world, "s9/selectors.json", "selectors3", 3).await;
    finish(diffs);
}

#[tokio::test]
async fn bitfield() {
    replay("s9/bitfield.json", &[("bitfield", 2)]).await;
}

#[tokio::test]
async fn set_commands() {
    replay("s9/sets.json", &[("sets", 2)]).await;
}

#[tokio::test]
async fn string_and_key_commands() {
    replay("s9/strings.json", &[("strings", 2)]).await;
}

#[tokio::test]
async fn hash_and_set_scans() {
    let world = World::new();
    let mut diffs = Diffs::default();
    pairs(&mut diffs, &world, "s9/scans.json", "scans", 2).await;
    pairs(&mut diffs, &world, "s9/scans.json", "scans3", 3).await;
    finish(diffs);
}

#[tokio::test]
async fn memory_of_strings_and_keys() {
    let world = World::new();
    let mut c = world.connect(2).await;
    let mut diffs = Diffs::default();
    diffs.complete.push("s10/memory.json/memory[".into());
    let t = transcript("s10/memory.json");
    let mut skip = 0;
    for (i, item) in t["memory"].as_array().expect("list").iter().enumerate() {
        let args = argv(&item[0]);
        // Larger than the persona lets one connection buffer; its `MEMORY USAGE` and `DEL`
        // go with it.
        if args.iter().any(|a| a.len() > 2_000_000) && args[0] == b"SET" {
            skip = 3;
        }
        if skip > 0 {
            skip -= 1;
            continue;
        }
        let got = c.cmd(&args).await;
        let want = item[1].as_str().expect("reply");
        diffs.check(
            format!("s10/memory.json/memory[{i}]"),
            &shown(&args),
            want,
            &got,
        );
    }
    finish(diffs);
}

/// Reads everything a connection has for us until it stays quiet.
async fn drain(c: &mut Conn) -> String {
    let mut out = std::mem::take(&mut c.buf);
    let mut chunk = vec![0u8; 1 << 16];
    while let Ok(Ok(n)) =
        tokio::time::timeout(Duration::from_millis(60), c.io.read(&mut chunk)).await
    {
        if n == 0 {
            break;
        }
        out.extend_from_slice(&chunk[..n]);
    }
    esc(&out)
}

/// `[argv, reply, stream]`: what a replica receives for each command.
async fn replicated(diffs: &mut Diffs, file: &str, key: &str) {
    diffs.complete.push(format!("{file}/{key}["));
    let t = transcript(file);
    let world = World::new();
    let mut replica = world.connect(2).await;
    replica
        .send(&[b"PSYNC".to_vec(), b"?".to_vec(), b"-1".to_vec()])
        .await;
    // The capture saw the whole snapshot before its first command.
    tokio::time::sleep(Duration::from_millis(300)).await;
    drain(&mut replica).await;
    let mut c = world.connect(2).await;
    for (i, item) in t[key].as_array().expect("list").iter().enumerate() {
        let args = argv(&item[0]);
        let got = c.cmd(&args).await;
        // The periodic ping falls where it falls.
        let stream = drain(&mut replica)
            .await
            .replace("*1\\r\\n$4\\r\\nping\\r\\n", "");
        // A random member of several.
        let random = args[0].eq_ignore_ascii_case(b"SRANDMEMBER");
        let multi_pop = args[0].eq_ignore_ascii_case(b"SPOP") && args.len() == 3;
        let want = item[1].as_str().expect("reply");
        // One member popped at random: the replica is told of the one that was.
        let one_pop = args[0].eq_ignore_ascii_case(b"SPOP")
            && args.len() == 2
            && want.starts_with('$')
            && got.starts_with('$')
            && got.len() == want.len();
        let told = item[2].as_str().expect("stream");
        let told = if one_pop {
            told.replace(want, &got)
        } else {
            told.to_owned()
        };
        if !random && !one_pop {
            if multi_pop {
                diffs.check(
                    format!("{file}/{key}[{i}]"),
                    &shown(&args),
                    &sorted(want),
                    &sorted(&got),
                );
            } else {
                diffs.check(format!("{file}/{key}[{i}]"), &shown(&args), want, &got);
            }
        }
        diffs.check(
            format!("{file}/{key}[{i}].stream"),
            &shown(&args),
            &told,
            &stream,
        );
    }
}

#[tokio::test]
async fn replication_stream() {
    let mut diffs = Diffs::default();
    replicated(&mut diffs, "s6/propagation.json", "propagation").await;
    replicated(&mut diffs, "s9/propagation.json", "propagation").await;
    finish(diffs);
}

/// The collections of `s6/more.json`: `[command, count, _, ENCODING reply, MEMORY reply]`.
#[tokio::test]
async fn collection_encodings() {
    let t = transcript("s6/more.json");
    let mut diffs = Diffs::default();
    let n_args = |from: u64, n: u64| (from..from + n).map(|i| i.to_string().into_bytes());
    for (i, item) in t["encodings"].as_array().expect("list").iter().enumerate() {
        let verb = item[0].as_str().expect("verb");
        let n = item[1].as_u64().expect("count");
        let world = World::new();
        let mut c = world.connect(2).await;
        let key = b"k".to_vec();
        let cmd = |name: &str, rest: Vec<Vec<u8>>| {
            let mut v = vec![name.as_bytes().to_vec()];
            v.extend(rest);
            v
        };
        let words = |w: &[&str]| w.iter().map(|s| s.as_bytes().to_vec()).collect::<Vec<_>>();
        let mut probe = key.clone();
        match verb {
            "HSET" | "ZADD" | "SADD" | "RPUSH" => {
                let mut args = vec![key.clone()];
                for j in 0..n {
                    let m = format!("m{j}").into_bytes();
                    match verb {
                        "ZADD" => args.extend([j.to_string().into_bytes(), m]),
                        "HSET" => args.extend([m, b"v".to_vec()]),
                        _ => args.push(m),
                    }
                }
                c.cmd(&cmd(verb, args)).await;
            }
            "SADDint" => {
                let mut args = vec![key.clone()];
                args.extend(n_args(0, n));
                c.cmd(&cmd("SADD", args)).await;
            }
            "RPUSHbig" => {
                let big = "x".repeat(usize::try_from(n).expect("n")).into_bytes();
                c.cmd(&cmd("RPUSH", vec![key.clone(), big])).await;
            }
            "SADDmix" => {
                c.cmd(&words(&["SADD", "k", "a"])).await;
                c.cmd(&words(&["SADD", "k", "1"])).await;
            }
            "intset32" => {
                probe = b"i".to_vec();
                c.cmd(&words(&["SADD", "i", "1", "2", "100000"])).await;
            }
            "intset64" => {
                probe = b"j".to_vec();
                c.cmd(&words(&["SADD", "j", "1", "5000000000"])).await;
            }
            "hashint" => {
                probe = b"h".to_vec();
                c.cmd(&words(&[
                    "HSET",
                    "h",
                    "f",
                    "123456",
                    "g",
                    "-5000",
                    "i",
                    "100000000000",
                ]))
                .await;
            }
            "lpenc" => {
                probe = b"l".to_vec();
                let mut args = words(&[
                    "RPUSH",
                    "l",
                    "0",
                    "127",
                    "128",
                    "4095",
                    "4096",
                    "32767",
                    "32768",
                    "8388607",
                    "8388608",
                    "2147483647",
                    "2147483648",
                    "-1",
                    "-4096",
                    "-4097",
                    "9223372036854775807",
                    "007",
                    "-0",
                ]);
                for (unit, len) in [("x", 63), ("y", 64), ("z", 127), ("w", 4095)] {
                    args.push(unit.repeat(len).into_bytes());
                }
                c.cmd(&args).await;
            }
            other => panic!("unknown verb {other}"),
        }
        let enc = c
            .cmd(&cmd("OBJECT", vec![b"ENCODING".to_vec(), probe.clone()]))
            .await;
        diffs.check(
            format!("s6/more.json/encodings[{i}].encoding"),
            &format!("{verb} {n}"),
            item[3].as_str().expect("encoding"),
            &enc,
        );
        let mem = c.cmd(&cmd("MEMORY", vec![b"USAGE".to_vec(), probe])).await;
        diffs.check(
            format!("s6/more.json/encodings[{i}].memory"),
            &format!("{verb} {n}"),
            item[4].as_str().expect("memory"),
            &mem,
        );
    }
    finish(diffs);
}

// ---------------------------------------------------------------------------------------------
// Hostile arguments
// ---------------------------------------------------------------------------------------------

const NAMES: &[&str] = &[
    "ACL",
    "SPOP",
    "SRANDMEMBER",
    "SINTER",
    "SUNION",
    "SDIFF",
    "SINTERSTORE",
    "SUNIONSTORE",
    "SDIFFSTORE",
    "SINTERCARD",
    "SMISMEMBER",
    "SMOVE",
    "SADD",
    "SETRANGE",
    "GETRANGE",
    "SUBSTR",
    "COPY",
    "TOUCH",
    "EXPIRETIME",
    "PEXPIRETIME",
    "GETEX",
    "SET",
    "HSET",
    "HSCAN",
    "SSCAN",
    "HRANDFIELD",
    "HSTRLEN",
    "BITFIELD",
    "BITFIELD_RO",
    "SETBIT",
    "BITCOUNT",
    "BITPOS",
    "BITOP",
    "ZADD",
    "ZRANGE",
    "ZPOPMIN",
    "ZMPOP",
    "XADD",
    "XRANGE",
    "XREAD",
    "XTRIM",
    "XDEL",
    "PFADD",
    "PFCOUNT",
    "PFMERGE",
    "LPUSH",
    "LINSERT",
    "LPOS",
    "LSET",
    "LREM",
    "LTRIM",
    "LMOVE",
    "LMPOP",
    "BLPOP",
    "BLMOVE",
    "BLMPOP",
    "BZPOPMIN",
    "OBJECT",
    "MEMORY",
    "WATCH",
    "UNWATCH",
    "MULTI",
    "EXEC",
    "REPLICAOF",
    "REPLCONF",
    "DEL",
    "RPUSH",
    "INFO",
];

const WORDS: &[&str] = &[
    "k1",
    "k2",
    "k3",
    "0",
    "1",
    "-1",
    "2",
    "7",
    "100",
    "9223372036854775807",
    "-9223372036854775808",
    "18446744073709551615",
    "536870912",
    "4294967295",
    "1e308",
    "nan",
    "inf",
    "0.5",
    "",
    "*",
    "?",
    "-",
    "+",
    "$",
    "#3",
    "#99999999999",
    "u8",
    "i64",
    "u63",
    "i65",
    "u0",
    "GET",
    "SET",
    "INCRBY",
    "OVERFLOW",
    "WRAP",
    "SAT",
    "FAIL",
    "LIMIT",
    "MATCH",
    "COUNT",
    "NOVALUES",
    "WITHVALUES",
    "DB",
    "REPLACE",
    "EX",
    "PX",
    "EXAT",
    "PERSIST",
    "BYSCORE",
    "BYLEX",
    "REV",
    "WITHSCORES",
    "NX",
    "XX",
    "GT",
    "CH",
    "INCR",
    "MAXLEN",
    "MINID",
    "~",
    "=",
    "STREAMS",
    "BLOCK",
    "LEFT",
    "RIGHT",
    "BEFORE",
    "RANK",
    "MIN",
    "MAX",
    "AND",
    "NOT",
    "ONE",
    "SETUSER",
    "GETUSER",
    "LIST",
    "DELUSER",
    "(",
    ")",
    "(~a",
    "+get)",
    "(%R~x",
    "&c",
    "on",
    "ENCODING",
    "USAGE",
    "HELP",
    "NO",
    "127.0.0.1",
    "ACK",
    "5-1",
    "1-*",
    "18446744073709551615-*",
    "HYLL",
    "1-18446744073709551615",
];

fn hostile_arg() -> impl proptest::strategy::Strategy<Value = Vec<u8>> {
    use proptest::prelude::*;
    prop_oneof![
        8 => proptest::sample::select(WORDS).prop_map(|w| w.as_bytes().to_vec()),
        1 => proptest::collection::vec(any::<u8>(), 0..24),
        1 => Just(b"HYLL\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x80\xff\xff\x40".to_vec()),
    ]
}

fn hostile_command() -> impl proptest::strategy::Strategy<Value = Vec<Vec<u8>>> {
    use proptest::prelude::*;
    (
        proptest::sample::select(NAMES),
        proptest::collection::vec(hostile_arg(), 0..7),
    )
        .prop_map(|(name, mut args)| {
            // A zero timeout would wait for a writer that never comes.
            if name.starts_with('B') && !name.starts_with("BIT") || name == "XREAD" {
                for a in &mut args {
                    if std::str::from_utf8(a)
                        .ok()
                        .and_then(|s| s.parse::<f64>().ok())
                        .is_some_and(|t| t == 0.0 || t > 0.05)
                    {
                        *a = b"0.01".to_vec();
                    }
                }
            }
            // A replica's acknowledgement is not answered.
            if name == "REPLCONF" {
                for a in &mut args {
                    if a.eq_ignore_ascii_case(b"ACK") {
                        *a = b"capa".to_vec();
                    }
                }
            }
            let mut out = vec![name.as_bytes().to_vec()];
            out.extend(args);
            out
        })
}

proptest::proptest! {
    #![proptest_config(proptest::test_runner::Config::with_cases(96))]

    /// Random arguments to every command of the new blocks: every reply is well-formed RESP
    /// and the connection keeps answering.
    #[test]
    fn hostile_arguments_get_replies(commands in proptest::collection::vec(hostile_command(), 1..24)) {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        rt.block_on(async {
            let world = World::new();
            let mut c = world.connect(2).await;
            for args in &commands {
                // `REPLICAOF` turns writes off; keep the sequence writing.
                if args[0] == b"REPLICAOF" {
                    c.cmd(&[b"REPLICAOF".to_vec(), b"NO".to_vec(), b"ONE".to_vec()]).await;
                }
                let got = c.cmd(args).await;
                proptest::prop_assert!(
                    got.starts_with(['+', '-', ':', '$', '*', '%', '~', '_']),
                    "{} answered {got:?}",
                    shown(args)
                );
            }
            let pong = [b"EXEC".to_vec()];
            c.cmd(&pong).await;
            let got = c.cmd(&[b"PING".to_vec()]).await;
            proptest::prop_assert_eq!(got, "+PONG\\r\\n");
            Ok(())
        })?;
    }
}

/// The core commands of the S15 survey: their edge cases and error texts.
#[tokio::test]
async fn core_commands() {
    let mut diffs = Diffs::default();
    // One server ran both, one after the other.
    let world = World::new();
    pairs(&mut diffs, &world, "s15/core.json", "core", 2).await;
    pairs(&mut diffs, &world, "s15/ranges.json", "ranges", 2).await;
    finish(diffs);
}
