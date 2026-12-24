//! The replay harness of the captured reference conversations: an engine with the captured
//! persona over an empty store, a RESP connection that shows replies as the capture scripts
//! wrote them, and the list of differences.
#![allow(dead_code)]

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

pub const DIR: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/captured-redis-8.12.2"
);

pub fn transcript(file: &str) -> Value {
    let text = std::fs::read_to_string(format!("{DIR}/{file}")).expect("transcript");
    serde_json::from_str(&text).expect("transcript parses")
}

/// The captured persona, parsed once.
pub fn persona() -> Arc<RedisPersona> {
    static PERSONA: OnceLock<Arc<RedisPersona>> = OnceLock::new();
    PERSONA
        .get_or_init(|| {
            let text = std::fs::read_to_string(format!("{DIR}/persona.yaml")).expect("persona");
            Arc::new(RedisPersona::from_yaml(&text).expect("captured persona"))
        })
        .clone()
}

/// The engine's clock: real time plus what a test skips ahead.
pub struct SkipEnv {
    pub real: SystemEnv,
    pub extra_ms: AtomicU64,
    /// The wall clock stands here (plus what is skipped), for a survey whose replies depend on
    /// which commands share a millisecond.
    pub stopped: Option<SystemTime>,
}

impl Env for SkipEnv {
    fn now(&self) -> SystemTime {
        self.stopped.unwrap_or_else(|| self.real.now())
            + Duration::from_millis(self.extra_ms.load(Ordering::Relaxed))
    }
    fn monotonic(&self) -> Duration {
        self.real.monotonic() + Duration::from_millis(self.extra_ms.load(Ordering::Relaxed))
    }
    fn fill_random(&self, buf: &mut [u8]) {
        self.real.fill_random(buf);
    }
}

/// One server with an empty keyspace, as the reference had after `FLUSHALL`.
pub struct World {
    pub persona: Arc<RedisPersona>,
    pub handler: Arc<dyn RedisHandler>,
    pub env: Arc<SkipEnv>,
    port: AtomicU16,
}

impl World {
    pub fn new() -> Self {
        let store = Arc::new(Store::empty(StoreLimits::default(), SystemTime::now()));
        Self {
            persona: persona(),
            handler: Arc::new(RedisServices::new(store)),
            env: Arc::new(SkipEnv {
                real: SystemEnv::new(),
                extra_ms: AtomicU64::new(0),
                stopped: None,
            }),
            port: AtomicU16::new(41000),
        }
    }

    /// A world whose wall clock moves only when skipped.
    pub fn stopped() -> Self {
        let mut world = Self::new();
        world.env = Arc::new(SkipEnv {
            real: SystemEnv::new(),
            extra_ms: AtomicU64::new(0),
            stopped: Some(SystemTime::now()),
        });
        world
    }

    pub fn skip(&self, ms: u64) {
        self.env.extra_ms.fetch_add(ms, Ordering::Relaxed);
    }

    pub async fn connect(&self, proto: u8) -> Conn {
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

pub struct Conn {
    pub io: DuplexStream,
    pub buf: Vec<u8>,
    _task: AbortOnDrop,
}

/// End of the RESP value starting at `i`, when it is complete.
pub fn reply_end(b: &[u8], i: usize) -> Option<usize> {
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
    pub async fn send(&mut self, args: &[Vec<u8>]) {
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
    pub async fn read(&mut self) -> String {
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

    pub async fn cmd(&mut self, args: &[Vec<u8>]) -> String {
        self.send(args).await;
        self.read().await
    }
}

pub fn esc(b: &[u8]) -> String {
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
pub fn unrepr(s: &str) -> Vec<u8> {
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
pub fn argv(v: &Value) -> Vec<Vec<u8>> {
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

pub fn shown(args: &[Vec<u8>]) -> String {
    let mut s = args.iter().map(|a| esc(a)).collect::<Vec<_>>().join(" ");
    if s.len() > 100 {
        s.truncate(100);
        s.push('…');
    }
    s
}

/// Replaces wall-clock milliseconds (13 digits starting with `1`): stream IDs and expiry times.
pub fn clockless(s: &str) -> String {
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
pub struct Diffs {
    pub found: BTreeMap<String, String>,
    pub compared: usize,
    /// Transcript prefixes compared in full, whose known differences must all occur.
    pub complete: Vec<String>,
}

impl Diffs {
    pub fn check(&mut self, at: String, what: &str, want: &str, got: &str) {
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

/// The entries of `known()` for transcripts `prefix` that now match.
fn stale(known: &[(&str, &str)], prefix: &str, found: &BTreeMap<String, String>) -> Vec<String> {
    known
        .iter()
        .filter(|(at, _)| at.starts_with(prefix) && !found.contains_key(*at))
        .map(|(at, _)| (*at).to_owned())
        .collect()
}

/// Fails on a difference that `listed` does not name, and on a listed one that matches.
pub fn finish(diffs: Diffs, listed: &[(&str, &str)]) {
    let known: BTreeMap<&str, &str> = listed.iter().copied().collect();
    let mut bad = Vec::new();
    for (at, text) in &diffs.found {
        if !known.contains_key(at.as_str()) {
            bad.push(format!("  {at}: {text}"));
        }
    }
    assert!(diffs.compared > 0, "nothing was compared");
    for prefix in &diffs.complete {
        for at in stale(listed, prefix, &diffs.found) {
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

/// How an engine reply is brought to the reference's before the comparison: `(command,
/// reference reply, engine reply)`.
pub type Normalise = fn(&[Vec<u8>], &str, &str) -> String;

/// The recording writes a connection the server closed as `<closed>`; here it reads as
/// nothing. Gives the engine's `ACL LOG` entries the run's own values of the reference.
pub fn log_entries(args: &[Vec<u8>], want: &str, got: &str) -> String {
    if want == "<closed>" && got.is_empty() {
        return want.to_owned();
    }
    let is = |i: usize, w: &str| {
        args.get(i)
            .is_some_and(|a| a.eq_ignore_ascii_case(w.as_bytes()))
    };
    if !(is(0, "ACL") && is(1, "LOG")) {
        return got.to_owned();
    }
    let reference: Vec<&str> = want.split("\\r\\n").collect();
    let mut tokens: Vec<String> = got.split("\\r\\n").map(str::to_owned).collect();
    if reference.len() != tokens.len() {
        return got.to_owned();
    }
    let own = [
        "age-seconds",
        "client-info",
        "entry-id",
        "timestamp-created",
        "timestamp-last-updated",
    ];
    for i in 0..tokens.len() {
        if !own.contains(&tokens[i].as_str()) {
            continue;
        }
        // A number follows at once; a string follows its length.
        let width = if tokens.get(i + 1).is_some_and(|t| t.starts_with('$')) {
            2
        } else {
            1
        };
        for j in i + 1..=i + width {
            if j < tokens.len() {
                tokens[j] = reference[j].to_owned();
            }
        }
    }
    tokens.join("\\r\\n")
}

/// Replays one scene of a survey recorded by `scenes.py`, on an empty server.
async fn scene(
    diffs: &mut Diffs,
    world: World,
    file: &str,
    name: &str,
    steps: &[Value],
    normalise: Normalise,
) {
    let mut conns = std::collections::HashMap::new();
    diffs.complete.push(format!("{file}/{name}["));
    for (i, step) in steps.iter().enumerate() {
        let at = format!("{file}/{name}[{i}]");
        let first = step[0].as_str().expect("connection or sleep");
        if first == "sleep" {
            let ms = step[1].as_u64().expect("milliseconds");
            // Idle times and expiries come from the clock: skip it, and let waiting
            // commands run.
            world.skip(ms);
            tokio::time::sleep(Duration::from_millis(5)).await;
            continue;
        }
        if !conns.contains_key(first) {
            let proto = if first.ends_with('3') { 3 } else { 2 };
            conns.insert(first.to_owned(), world.connect(proto).await);
        }
        let conn = conns.get_mut(first).expect("connected");
        match step[1].as_str() {
            Some("send") => {
                conn.send(&argv(&step[2])).await;
                // Queued before the next step runs.
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
            Some("read") => {
                let want = step[2].as_str().expect("reply");
                let got = conn.read().await.replace("\\x09", "\\t");
                diffs.check(at, "read", want, &got);
            }
            _ => {
                let args = argv(&step[1]);
                // `scenes.py` writes a tab as `\t`.
                let got = conn.cmd(&args).await.replace("\\x09", "\\t");
                // The `HELLO 3` a RESP3 connection starts with is the harness's own.
                let Some(want) = step[2].as_str() else {
                    continue;
                };
                diffs.check(at, &shown(&args), want, &normalise(&args, want, &got));
            }
        }
    }
}

/// Replays every scene of a survey.
pub async fn scenes(diffs: &mut Diffs, file: &str, normalise: Normalise) {
    replay(diffs, file, normalise, false).await;
}

/// The same with a wall clock that only moves at the survey's pauses: the reference ran the
/// commands of a scene within a millisecond of each other, and a loaded machine does not.
pub async fn scenes_stopped(diffs: &mut Diffs, file: &str, normalise: Normalise) {
    replay(diffs, file, normalise, true).await;
}

async fn replay(diffs: &mut Diffs, file: &str, normalise: Normalise, stopped: bool) {
    let t = transcript(file);
    for (name, steps) in t.as_object().expect("scenes") {
        let world = if stopped {
            World::stopped()
        } else {
            World::new()
        };
        scene(
            diffs,
            world,
            file,
            name,
            steps.as_array().expect("steps"),
            normalise,
        )
        .await;
    }
}
