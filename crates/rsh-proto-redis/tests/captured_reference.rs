//! Captured-reference regression: the probes of `tests/fixtures/captured-redis-8.12.2/probes.yaml`
//! replayed against the engine running the captured persona and seed, compared byte for byte
//! (after the normalisation each probe names) with the replies Redis 8.12.2 sent. Each probe
//! group (`session`, `mutating`, `survey`) runs against its own store, as each was recorded
//! from its own start of the reference; differences the engine does not reproduce are listed
//! in `KNOWN_DIFFERENCES` with their cause.
//!
//! Environment:
//! - nothing: offline replay against the engine (no Docker, no network).
//! - `RSH_REDIS_REFERENCE=host:port`: `live_reference_matches_fixtures` also replays the
//!   restart-stable probes against that reference; without it the test is skipped.
//! - `RSH_REDIS_RECORD=<group>` with `RSH_REDIS_REFERENCE` and `RSH_REDIS_RECORD_OUT=<file>`:
//!   `record` captures the group's probes from the reference (three repetitions, checked for
//!   stability after normalisation) into a JSON dump.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

use regex::bytes::Regex;
use rsh_base::{ConnInfo, Env, SystemEnv};
use rsh_proto_redis::keyspace::{Store, StoreLimits};
use rsh_proto_redis::{RedisHandler, RedisPersona, RedisServices, serve_connection};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const DIR: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/captured-redis-8.12.2"
);

#[derive(Deserialize)]
struct ProbeFile {
    rules: BTreeMap<String, RuleDef>,
    probes: Vec<Probe>,
}

#[derive(Deserialize)]
struct RuleDef {
    #[serde(default)]
    after: Option<String>,
    re: String,
    with: String,
}

#[derive(Clone, Deserialize)]
struct Probe {
    id: String,
    group: String,
    #[serde(default = "yes")]
    stable: bool,
    steps: Vec<Step>,
    #[serde(default)]
    normalise: Vec<String>,
    #[serde(default)]
    sort_pairs: bool,
}

fn yes() -> bool {
    true
}

#[derive(Clone, Deserialize)]
struct Step {
    #[serde(default)]
    cmd: Option<Vec<String>>,
    #[serde(default)]
    inline: Option<String>,
    #[serde(default)]
    raw: Option<String>,
    #[serde(default)]
    repeat: Option<(String, usize)>,
    #[serde(default)]
    suffix: Option<String>,
    #[serde(default)]
    idle_ms: Option<u64>,
}

/// Reference replies, as checked in.
#[derive(Serialize, Deserialize)]
struct Responses {
    reference: String,
    probes: BTreeMap<String, Recorded>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Recorded {
    /// Per step: the escaped reply, or `sha256:<hex>:<len>` of a large reply.
    steps: Vec<String>,
    closed: bool,
}

/// Escaped bytes: printable ASCII as is, `\\`, `\r`, `\n`, `\t`, `\xHH`.
fn esc(b: &[u8]) -> String {
    let mut s = String::new();
    for &c in b {
        match c {
            b'\\' => s.push_str("\\\\"),
            b'\r' => s.push_str("\\r"),
            b'\n' => s.push_str("\\n"),
            b'\t' => s.push_str("\\t"),
            0x20..=0x7e => s.push(char::from(c)),
            _ => s.push_str(&format!("\\x{c:02x}")),
        }
    }
    s
}

fn unesc(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(&c) = b.get(i) {
        if c != b'\\' {
            out.push(c);
            i += 1;
            continue;
        }
        match b.get(i + 1) {
            Some(b'r') => out.push(b'\r'),
            Some(b'n') => out.push(b'\n'),
            Some(b't') => out.push(b'\t'),
            Some(b'\\') => out.push(b'\\'),
            Some(b'x') => {
                let h = std::str::from_utf8(b.get(i + 2..i + 4).unwrap_or(b"3f")).unwrap_or("3f");
                out.push(u8::from_str_radix(h, 16).unwrap_or(b'?'));
                i += 2;
            }
            Some(&o) => out.push(o),
            None => out.push(b'\\'),
        }
        i += 2;
    }
    out
}

fn step_bytes(s: &Step) -> Vec<u8> {
    let mut out = Vec::new();
    if let Some(args) = &s.cmd {
        out.extend_from_slice(format!("*{}\r\n", args.len()).as_bytes());
        for a in args {
            out.extend_from_slice(format!("${}\r\n", a.len()).as_bytes());
            out.extend_from_slice(a.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
    }
    if let Some(t) = &s.inline {
        out.extend_from_slice(t.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    if let Some(r) = &s.raw {
        out.extend_from_slice(&unesc(r));
    }
    if let Some((t, n)) = &s.repeat {
        let unit = unesc(t);
        for _ in 0..*n {
            out.extend_from_slice(&unit);
        }
    }
    if let Some(t) = &s.suffix {
        out.extend_from_slice(&unesc(t));
    }
    out
}

fn load_probes() -> ProbeFile {
    let text = std::fs::read_to_string(format!("{DIR}/probes.yaml")).expect("probes.yaml");
    serde_yaml_ng::from_str(&text).expect("probes.yaml parses")
}

fn load_responses() -> Responses {
    let text = std::fs::read_to_string(format!("{DIR}/responses.yaml")).expect("responses.yaml");
    serde_yaml_ng::from_str(&text).expect("responses.yaml parses")
}

// ---------------------------------------------------------------------------------------------
// Normalisation
// ---------------------------------------------------------------------------------------------

struct Rule {
    after: Option<Regex>,
    re: Regex,
    with: Vec<u8>,
}

fn rules_for(file: &ProbeFile, probe: &Probe) -> Vec<Rule> {
    probe
        .normalise
        .iter()
        .map(|n| {
            let d = file
                .rules
                .get(n)
                .unwrap_or_else(|| panic!("{}: unknown rule {n}", probe.id));
            Rule {
                after: d
                    .after
                    .as_deref()
                    .map(|a| Regex::new(a).expect("rule regex")),
                re: Regex::new(&d.re).expect("rule regex"),
                with: d.with.as_bytes().to_vec(),
            }
        })
        .collect()
}

enum Frame {
    /// Aggregate header (`*3`, `%2`…), kept.
    Agg(u8, Vec<u8>),
    /// One-line value (`+OK`, `:3`, `-ERR …`).
    Line(u8, Vec<u8>),
    /// Length-prefixed value (`$`, `=`, `!`).
    Blob(u8, Vec<u8>),
    /// Bytes that do not frame as RESP.
    Rest(Vec<u8>),
}

fn frames(b: &[u8]) -> Vec<Frame> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let rest = || Frame::Rest(b.get(i..).unwrap_or(&[]).to_vec());
        let Some(t) = b.get(i).copied() else { break };
        let Some(eol) = b
            .get(i..)
            .and_then(|h| h.windows(2).position(|w| w == b"\r\n"))
            .map(|p| i + p)
        else {
            out.push(rest());
            break;
        };
        let line = b.get(i + 1..eol).unwrap_or(&[]).to_vec();
        match t {
            b'*' | b'%' | b'~' | b'>' | b'|' => {
                out.push(Frame::Agg(t, line));
                i = eol + 2;
            }
            b'$' | b'=' | b'!' => {
                let n = std::str::from_utf8(&line)
                    .ok()
                    .and_then(|s| s.parse::<i64>().ok());
                match n {
                    Some(n) if n < 0 => {
                        out.push(Frame::Line(t, line));
                        i = eol + 2;
                    }
                    Some(n) => {
                        let n = usize::try_from(n).unwrap_or(usize::MAX);
                        let start = eol + 2;
                        match b.get(start..start.saturating_add(n).saturating_add(2)) {
                            Some(p) if p.ends_with(b"\r\n") => {
                                out.push(Frame::Blob(t, p[..n].to_vec()));
                                i = start + n + 2;
                            }
                            _ => {
                                out.push(rest());
                                break;
                            }
                        }
                    }
                    None => {
                        out.push(rest());
                        break;
                    }
                }
            }
            b'+' | b'-' | b':' | b',' | b'(' | b'_' | b'#' => {
                out.push(Frame::Line(t, line));
                i = eol + 2;
            }
            _ => {
                out.push(rest());
                break;
            }
        }
    }
    out
}

fn normalise(b: &[u8], rules: &[Rule], sort_pairs: bool) -> Vec<u8> {
    if rules.is_empty() && !sort_pairs {
        return b.to_vec();
    }
    let mut fr = frames(b);
    let mut prev: Vec<u8> = Vec::new();
    for f in &mut fr {
        let text = match f {
            Frame::Line(_, t) | Frame::Blob(_, t) | Frame::Rest(t) => t,
            Frame::Agg(..) => continue,
        };
        let orig = text.clone();
        for r in rules {
            if r.after.as_ref().is_some_and(|a| !a.is_match(&prev)) {
                continue;
            }
            *text = r.re.replace_all(text, r.with.as_slice()).into_owned();
        }
        prev = orig;
    }
    if sort_pairs && matches!(fr.first(), Some(Frame::Agg(..))) {
        let head = fr.remove(0);
        let mut pairs: Vec<Vec<Frame>> = Vec::new();
        let mut it = fr.into_iter();
        while let Some(k) = it.next() {
            let mut p = vec![k];
            p.extend(it.next());
            pairs.push(p);
        }
        pairs.sort_by_key(|p| encode(p));
        fr = std::iter::once(head)
            .chain(pairs.into_iter().flatten())
            .collect();
    }
    encode(&fr)
}

fn encode(fr: &[Frame]) -> Vec<u8> {
    let mut out = Vec::new();
    for f in fr {
        match f {
            Frame::Agg(t, l) | Frame::Line(t, l) => {
                out.push(*t);
                out.extend_from_slice(l);
                out.extend_from_slice(b"\r\n");
            }
            Frame::Blob(t, p) => {
                out.push(*t);
                out.extend_from_slice(p.len().to_string().as_bytes());
                out.extend_from_slice(b"\r\n");
                out.extend_from_slice(p);
                out.extend_from_slice(b"\r\n");
            }
            Frame::Rest(r) => out.extend_from_slice(r),
        }
    }
    out
}

/// What a recorded step is compared on: the escaped normalised reply, or its digest when large.
fn digest(b: &[u8]) -> String {
    if b.len() > 32 * 1024 {
        format!("sha256:{}:{}", hex::encode(Sha256::digest(b)), b.len())
    } else {
        esc(b)
    }
}

// ---------------------------------------------------------------------------------------------
// Running probes
// ---------------------------------------------------------------------------------------------

async fn read_idle<S: AsyncRead + Unpin>(s: &mut S, idle: Duration) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        match tokio::time::timeout(idle, s.read(&mut buf)).await {
            Err(_) => return (out, false),
            Ok(Ok(0) | Err(_)) => return (out, true),
            Ok(Ok(n)) => out.extend_from_slice(&buf[..n]),
        }
    }
}

/// Idle time the reference was given after each step (`record` and the live check).
const REFERENCE_IDLE: Duration = Duration::from_millis(300);

/// Runs one probe on a connection: per-step replies and whether the server closed. After each
/// step `advance` receives how much longer the reference waited than this run did.
async fn run<S: AsyncRead + AsyncWrite + Unpin>(
    io: &mut S,
    probe: &Probe,
    idle: Duration,
    advance: &dyn Fn(Duration),
) -> (Vec<Vec<u8>>, bool) {
    let mut outs = Vec::new();
    for st in &probe.steps {
        let wait = st
            .idle_ms
            .map_or(idle, |ms| idle.max(Duration::from_millis(ms)));
        let reference_wait = st.idle_ms.map_or(REFERENCE_IDLE, |ms| {
            REFERENCE_IDLE.max(Duration::from_millis(ms))
        });
        let bytes = step_bytes(st);
        if io.write_all(&bytes).await.is_err() {
            outs.push(Vec::new());
            return (outs, true);
        }
        let (out, closed) = read_idle(io, wait).await;
        advance(reference_wait.saturating_sub(wait));
        outs.push(out);
        if closed {
            while outs.len() < probe.steps.len() {
                outs.push(Vec::new());
            }
            return (outs, true);
        }
    }
    (outs, false)
}

/// The engine's clock: real time plus the extra idle time the reference had before each step,
/// so connection ages and reply-buffer timing follow the reference's pacing.
struct StepEnv {
    real: SystemEnv,
    extra_ms: AtomicU64,
}

impl StepEnv {
    fn extra(&self) -> Duration {
        Duration::from_millis(self.extra_ms.load(Ordering::Relaxed))
    }
}

impl Env for StepEnv {
    fn now(&self) -> SystemTime {
        self.real.now() + self.extra()
    }
    fn monotonic(&self) -> Duration {
        self.real.monotonic() + self.extra()
    }
    fn fill_random(&self, buf: &mut [u8]) {
        self.real.fill_random(buf);
    }
}

struct Engine {
    persona: Arc<RedisPersona>,
    handler: Arc<dyn RedisHandler>,
    env: Arc<StepEnv>,
    port: u16,
}

impl Engine {
    fn new() -> Self {
        let persona = std::fs::read_to_string(format!("{DIR}/persona.yaml")).expect("persona");
        let persona = Arc::new(RedisPersona::from_yaml(&persona).expect("captured persona"));
        let seed = std::fs::read_to_string(format!("{DIR}/seed.yaml")).expect("seed");
        let store = Arc::new(
            Store::from_yaml(&seed, StoreLimits::default(), SystemTime::now()).expect("seed"),
        );
        let handler: Arc<dyn RedisHandler> = Arc::new(RedisServices::new(store));
        Self {
            persona,
            handler,
            env: Arc::new(StepEnv {
                real: SystemEnv::new(),
                extra_ms: AtomicU64::new(0),
            }),
            port: 41000,
        }
    }

    async fn probe(&mut self, probe: &Probe) -> (Vec<Vec<u8>>, bool) {
        let (mut client, server) = tokio::io::duplex(1 << 22);
        let mut conn = ConnInfo::for_test();
        self.port = self.port.wrapping_add(1).max(41000);
        conn.peer = std::net::SocketAddr::new([10, 231, 12, 2].into(), self.port);
        conn.local = std::net::SocketAddr::new([10, 231, 12, 10].into(), 6379);
        let task = tokio::spawn(serve_connection(
            server,
            conn,
            Arc::clone(&self.persona),
            Arc::clone(&self.handler),
            Arc::clone(&self.env) as Arc<dyn Env>,
        ));
        let env = Arc::clone(&self.env);
        let advance = move |d: Duration| {
            let ms = u64::try_from(d.as_millis()).unwrap_or(u64::MAX);
            env.extra_ms.fetch_add(ms, Ordering::Relaxed);
        };
        let r = run(&mut client, probe, Duration::from_millis(40), &advance).await;
        drop(client);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
        r
    }
}

fn compare(
    file: &ProbeFile,
    probe: &Probe,
    want: &Recorded,
    got: &(Vec<Vec<u8>>, bool),
) -> Option<String> {
    let rules = rules_for(file, probe);
    let mut diffs = Vec::new();
    for (i, w) in want.steps.iter().enumerate() {
        let g = normalise(
            got.0.get(i).map_or(&[][..], Vec::as_slice),
            &rules,
            probe.sort_pairs,
        );
        let w = if w.starts_with("sha256:") {
            w.clone()
        } else {
            esc(&normalise(&unesc(w), &rules, probe.sort_pairs))
        };
        let g = digest(&g);
        if w != g {
            let at = w
                .bytes()
                .zip(g.bytes())
                .position(|(a, b)| a != b)
                .unwrap_or_else(|| w.len().min(g.len()));
            let from = at.saturating_sub(60);
            diffs.push(format!(
                "  step {i} differs at char {at}:\n    reference …{}\n    engine    …{}",
                w.get(from..(at + 120).min(w.len())).unwrap_or(""),
                g.get(from..(at + 120).min(g.len())).unwrap_or("")
            ));
        }
    }
    if want.closed != got.1 {
        diffs.push(format!(
            "  closed: reference {}, engine {}",
            want.closed, got.1
        ));
    }
    (!diffs.is_empty()).then(|| format!("{}:\n{}", probe.id, diffs.join("\n")))
}

/// Probes the engine does not reproduce, with the reason. Every other probe must match.
const KNOWN_DIFFERENCES: &[(&str, &str)] = &[
    (
        "m-config-set-memory",
        "CONFIG SET does not check a value against the parameter's type: the persona has no \
         per-parameter types (only `maxmemory`'s refusal was observed)",
    ),
    (
        "m-acl-setuser",
        "ACL users are not modelled: ACL SETUSER is recorded as an event and answered with \
         the persona's `miss` reply",
    ),
    ("m-acl-deluser", "ACL users are not modelled (ACL DELUSER)"),
    (
        "m-auth-after-setuser",
        "ACL users are not modelled: a user created with ACL SETUSER cannot log in",
    ),
    (
        "s4-flags-multi",
        "CLIENT INFO run by EXEC: the reference has already buffered the reply header \
         (obl=4), adds the transaction's allocations to tot-mem (170 bytes for one queued \
         command) and has not yet counted the queued command in tot-cmds; the engine shows \
         flags, multi, argv-mem and multi-mem as the reference does, not those three",
    ),
    (
        "s4-oom",
        "maxmemory is not enforced: CONFIG SET maxmemory changes only the value CONFIG GET \
         shows, and the OOM text is used only when the decoy's overlay is full",
    ),
];

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn engine_matches_reference_replies() {
    let file = load_probes();
    let want = load_responses();
    let mut failures = Vec::new();
    let mut compared = 0;
    for group in ["session", "mutating", "survey"] {
        // One store per reference session, as the reference had one server per session.
        let mut engine = Engine::new();
        for probe in file.probes.iter().filter(|p| p.group == group) {
            let Some(w) = want.probes.get(&probe.id) else {
                failures.push(format!("{}: no recorded reply", probe.id));
                continue;
            };
            let got = engine.probe(probe).await;
            compared += 1;
            if std::env::var("RSH_REDIS_DUMP").is_ok_and(|d| d == probe.id) {
                let rules = rules_for(&file, probe);
                for (i, w) in w.steps.iter().enumerate() {
                    let g = got.0.get(i).map_or(&[][..], Vec::as_slice);
                    eprintln!(
                        "step {i}\n  reference {}\n  engine    {}",
                        w,
                        esc(&normalise(g, &rules, probe.sort_pairs))
                    );
                }
            }
            let known = KNOWN_DIFFERENCES.iter().any(|(id, _)| *id == probe.id);
            match (compare(&file, probe, w, &got), known) {
                (Some(d), false) => failures.push(d),
                (None, true) => failures.push(format!(
                    "{}: listed as a known difference but matches; remove it from the list",
                    probe.id
                )),
                _ => {}
            }
        }
    }
    assert_eq!(
        compared,
        file.probes.len(),
        "every probe belongs to a replayed group"
    );
    assert!(
        failures.is_empty(),
        "{} of {compared} probes differ from Redis 8.12.2:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

fn reference_addr() -> Option<String> {
    std::env::var("RSH_REDIS_REFERENCE")
        .ok()
        .filter(|s| !s.is_empty())
}

#[tokio::test]
async fn live_reference_matches_fixtures() {
    let Some(addr) = reference_addr() else {
        eprintln!("skipped: set RSH_REDIS_REFERENCE=host:port to compare a live reference");
        return;
    };
    if std::env::var("RSH_REDIS_RECORD").is_ok() {
        return;
    }
    let file = load_probes();
    let want = load_responses();
    let mut failures = Vec::new();
    for probe in file
        .probes
        .iter()
        .filter(|p| p.group == "session" && p.stable)
    {
        let Ok(mut s) = tokio::net::TcpStream::connect(&addr).await else {
            eprintln!("skipped: reference {addr} unreachable");
            return;
        };
        let got = run(&mut s, probe, REFERENCE_IDLE, &|_| {}).await;
        if let Some(w) = want.probes.get(&probe.id)
            && let Some(d) = compare(&file, probe, w, &got)
        {
            failures.push(d);
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Records a group from the reference (opt-in, see the module documentation).
#[tokio::test]
async fn record() {
    let (Some(addr), Ok(group), Ok(out)) = (
        reference_addr(),
        std::env::var("RSH_REDIS_RECORD"),
        std::env::var("RSH_REDIS_RECORD_OUT"),
    ) else {
        return;
    };
    let file = load_probes();
    let mut dump: BTreeMap<String, serde_json::Value> = BTreeMap::new();
    let mut unstable = Vec::new();
    for probe in file.probes.iter().filter(|p| p.group == group) {
        let reps = if group == "mutating" { 1 } else { 3 };
        let mut runs = Vec::new();
        for _ in 0..reps {
            let mut s = tokio::net::TcpStream::connect(&addr)
                .await
                .expect("reference reachable");
            runs.push(run(&mut s, probe, REFERENCE_IDLE, &|_| {}).await);
        }
        let rules = rules_for(&file, probe);
        let norm = |r: &(Vec<Vec<u8>>, bool)| -> Vec<String> {
            r.0.iter()
                .map(|b| digest(&normalise(b, &rules, probe.sort_pairs)))
                .collect()
        };
        if let Some(first) = runs.first() {
            if runs
                .iter()
                .any(|r| norm(r) != norm(first) || r.1 != first.1)
            {
                unstable.push(probe.id.clone());
            }
            dump.insert(
                probe.id.clone(),
                serde_json::json!({
                    "steps": first.0.iter().map(|b| esc(b)).collect::<Vec<_>>(),
                    "closed": first.1,
                    "stable_across_reps": !unstable.contains(&probe.id),
                }),
            );
        }
    }
    std::fs::write(&out, serde_json::to_vec_pretty(&dump).expect("json")).expect("write dump");
    eprintln!(
        "recorded {} probes to {out}; unstable: {unstable:?}",
        dump.len()
    );
}

#[test]
fn normalisation_reencodes_lengths() {
    let rules = vec![Rule {
        after: None,
        re: Regex::new(r"^\d+$").expect("re"),
        with: b"N".to_vec(),
    }];
    assert_eq!(
        normalise(b"*2\r\n$5\r\n12345\r\n:77\r\n", &rules, false),
        b"*2\r\n$1\r\nN\r\n:N\r\n".to_vec()
    );
    assert_eq!(
        unesc(&esc(b"a\\b\r\n\x00\xff")),
        b"a\\b\r\n\x00\xff".to_vec()
    );
}
