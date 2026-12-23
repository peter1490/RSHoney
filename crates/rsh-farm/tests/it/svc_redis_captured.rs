//! The Redis 8.12.2 capture served by the farm.
//!
//! The catalogue loads the captured engine persona and seed of `rsh-proto-redis`
//! (`tests/fixtures/captured-redis-8.12.2`, read in place), the node serves them on a decoy
//! through the real session pipeline (frontend, actor keyspaces, credential guard, recorder),
//! and the `session` probes of `probes.yaml` are replayed in order over TCP against the farm
//! listener. Every reply must equal the reference's in `responses.yaml` byte for byte after
//! the normalisation each probe names (the engine's own replay applies the same rules) and
//! one more: the run id in `INFO server`, which belongs to the decoy, not to the product.
//!
//! Left out: replies recorded as digests (large `COMMAND` and `COMMAND DOCS` dumps, compared
//! by the engine's replay) and the probes the engine itself lists as known differences.
#![cfg(feature = "svc-redis")]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use regex::bytes::Regex;
use rsh_farm::NodeConfig;
use serde::Deserialize;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::common::*;
use crate::svc_redis_support::{
    REDIS_PORT, anomalies, db_commands, encode as request, fixtures, redis_surface,
};

/// The run id of the reference (persona `server.run_id`), never served by a decoy.
const REFERENCE_RUN_ID: &str = "0c560e6c22997731be124fad95d448a3baa65ea9";

/// Probes the engine's replay lists as not reproduced (`captured_reference.rs`).
const ENGINE_KNOWN_DIFFERENCES: &[&str] = &["s4-flags-multi"];

/// Shortest wait for more bytes of a reply that does not match yet.
const IDLE: Duration = Duration::from_millis(150);

/// Time the reference was given after each step. A client line (`CLIENT INFO`) depends on the
/// connection's age (Redis shrinks the reply buffer), so probes showing one keep this pace.
const REFERENCE_IDLE: Duration = Duration::from_millis(300);

fn captured() -> PathBuf {
    crate_dir().join("../rsh-proto-redis/tests/fixtures/captured-redis-8.12.2")
}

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

#[derive(Deserialize)]
struct Probe {
    id: String,
    group: String,
    #[serde(default)]
    #[allow(dead_code)]
    stable: Option<bool>,
    steps: Vec<Step>,
    #[serde(default)]
    normalise: Vec<String>,
    #[serde(default)]
    sort_pairs: bool,
}

#[derive(Deserialize)]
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

#[derive(Deserialize)]
struct Responses {
    probes: BTreeMap<String, Recorded>,
}

#[derive(Deserialize)]
struct Recorded {
    steps: Vec<String>,
    closed: bool,
}

fn load<T: for<'de> Deserialize<'de>>(name: &str) -> T {
    let text =
        std::fs::read_to_string(captured().join(name)).unwrap_or_else(|e| panic!("{name}: {e}"));
    serde_yaml_ng::from_str(&text).unwrap_or_else(|e| panic!("{name}: {e}"))
}

/// `\\ \r \n \t \xHH` escapes of the fixtures.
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
            Some(b'x') => {
                let h = b
                    .get(i + 2..i + 4)
                    .and_then(|h| std::str::from_utf8(h).ok())
                    .and_then(|h| u8::from_str_radix(h, 16).ok())
                    .unwrap_or(b'?');
                out.push(h);
                i += 2;
            }
            Some(&o) => out.push(o),
            None => out.push(b'\\'),
        }
        i += 2;
    }
    out
}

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

fn step_bytes(s: &Step) -> Vec<u8> {
    let mut out = Vec::new();
    if let Some(args) = &s.cmd {
        out.extend_from_slice(format!("*{}\r\n", args.len()).as_bytes());
        for a in args {
            out.extend_from_slice(format!("${}\r\n{a}\r\n", a.len()).as_bytes());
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

// ---------------------------------------------------------------------------------------------
// Normalisation: the rules of probes.yaml, applied per RESP value as the engine's replay does
// ---------------------------------------------------------------------------------------------

struct Rule {
    after: Option<Regex>,
    re: Regex,
    with: Vec<u8>,
}

fn rule(re: &str) -> Regex {
    Regex::new(re).unwrap_or_else(|e| panic!("{re}: {e}"))
}

fn rules_for(file: &ProbeFile, probe: &Probe) -> Vec<Rule> {
    let mut rules: Vec<Rule> = probe
        .normalise
        .iter()
        .map(|n| {
            let d = file
                .rules
                .get(n)
                .unwrap_or_else(|| panic!("{}: unknown rule {n}", probe.id));
            Rule {
                after: d.after.as_deref().map(rule),
                re: rule(&d.re),
                with: d.with.as_bytes().to_vec(),
            }
        })
        .collect();
    // The decoy's own run id (`INFO server`) and the address it listens on (`CLIENT INFO`,
    // `CLIENT LIST`): facts of the decoy and of its deployment, not of the product.
    rules.push(Rule {
        after: None,
        re: rule(r"(?m)^run_id:[0-9a-f]{40}\r$"),
        with: b"run_id:{decoy}\r".to_vec(),
    });
    rules.push(Rule {
        after: None,
        re: rule(r"laddr=[0-9.]+:"),
        with: b"laddr={decoy}:".to_vec(),
    });
    rules
}

enum Frame {
    Agg(u8, Vec<u8>),
    Line(u8, Vec<u8>),
    Blob(u8, Vec<u8>),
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

fn normalise(b: &[u8], rules: &[Rule], sort_pairs: bool) -> Vec<u8> {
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

// ---------------------------------------------------------------------------------------------
// The replay
// ---------------------------------------------------------------------------------------------

/// Reads one step's reply: until it equals the expected one (normalised), else until the
/// connection is idle for `idle`. Returns the bytes and whether the server closed.
async fn read_reply(
    s: &mut TcpStream,
    want: &[u8],
    rules: &[Rule],
    sort_pairs: bool,
    idle: Duration,
) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        if !want.is_empty() && normalise(&out, rules, sort_pairs) == want {
            return (out, false);
        }
        match tokio::time::timeout(idle, s.read(&mut buf)).await {
            Err(_) => return (out, false),
            Ok(Ok(0) | Err(_)) => return (out, true),
            Ok(Ok(n)) => out.extend_from_slice(&buf[..n]),
        }
    }
}

/// Waits for the server to close (`true`) or stay open for a while (`false`).
async fn closes(s: &mut TcpStream) -> bool {
    let mut buf = [0u8; 4096];
    loop {
        match tokio::time::timeout(Duration::from_secs(2), s.read(&mut buf)).await {
            Err(_) => return false,
            Ok(Ok(0) | Err(_)) => return true,
            Ok(Ok(_)) => continue,
        }
    }
}

async fn replay(farm: &Farm, file: &ProbeFile, probe: &Probe, rec: &Recorded) -> Vec<String> {
    let rules = rules_for(file, probe);
    let mut s = TcpStream::connect(farm.addr(DECOY_IP, REDIS_PORT))
        .await
        .unwrap_or_else(|e| panic!("connect: {e}"));
    let mut diffs = Vec::new();
    let mut closed = false;
    for (i, st) in probe.steps.iter().enumerate() {
        let want = rec
            .steps
            .get(i)
            .map(|w| normalise(&unesc(w), &rules, probe.sort_pairs))
            .unwrap_or_default();
        if closed {
            if !want.is_empty() {
                diffs.push(format!("step {i}: closed before the reply"));
            }
            continue;
        }
        if s.write_all(&step_bytes(st)).await.is_err() {
            closed = true;
            continue;
        }
        let paced = probe.normalise.iter().any(|n| n == "client_line");
        let floor = if paced { REFERENCE_IDLE } else { IDLE };
        let idle = st
            .idle_ms
            .map_or(floor, |ms| floor.max(Duration::from_millis(ms)));
        // A paced step reads until the connection is idle, not until the reply matches.
        let early: &[u8] = if paced { b"" } else { &want };
        let (got, eof) = read_reply(&mut s, early, &rules, probe.sort_pairs, idle).await;
        closed = eof;
        let got = normalise(&got, &rules, probe.sort_pairs);
        if got != want {
            let (w, g) = (esc(&want), esc(&got));
            let at = w
                .bytes()
                .zip(g.bytes())
                .position(|(a, b)| a != b)
                .unwrap_or_else(|| w.len().min(g.len()));
            let from = at.saturating_sub(60);
            diffs.push(format!(
                "step {i} differs at char {at}:\n    reference …{}\n    farm      …{}",
                w.get(from..(at + 120).min(w.len())).unwrap_or(""),
                g.get(from..(at + 120).min(g.len())).unwrap_or("")
            ));
        }
    }
    if rec.closed && !closed && !closes(&mut s).await {
        diffs.push("the reference closed the connection, the farm kept it".into());
    }
    if !rec.closed && closed {
        diffs.push("the farm closed the connection, the reference kept it".into());
    }
    diffs
}

fn configure(c: &mut NodeConfig) {
    let fx = fixtures();
    let cat = &mut c.catalog;
    for p in cat.personas.values_mut() {
        *p = fx.join("illustrative-persona-cache-01.yaml");
    }
    let mut put = |kind: &str, name: &str, path: PathBuf| {
        cat.descriptors
            .entry(kind.into())
            .or_default()
            .insert(name.into(), path);
    };
    put(
        "redis",
        "illustrative-gateway",
        fx.join("illustrative-redis-captured-service.yaml"),
    );
    put(
        "redis-persona",
        "captured-redis-8.12.2",
        captured().join("persona.yaml"),
    );
    put(
        "redis-seed",
        "captured-redis-8.12.2",
        captured().join("seed.yaml"),
    );
}

async fn farm() -> Farm {
    Farm::start(FarmOpts {
        configure: Some(Box::new(|c: &mut NodeConfig, _| configure(c))),
        decoys_from: Some(Box::new(|f: &Fleet| {
            vec![f.decoy_with(&f.decoy, DECOY_IP, vec![redis_surface()])]
        })),
        ..FarmOpts::default()
    })
    .await
}

/// `INFO server` of the farm, raw.
async fn info_server(farm: &Farm) -> String {
    let mut s = TcpStream::connect(farm.addr(DECOY_IP, REDIS_PORT))
        .await
        .unwrap_or_else(|e| panic!("connect: {e}"));
    s.write_all(b"*2\r\n$4\r\nINFO\r\n$6\r\nserver\r\n")
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let (b, _) = read_reply(&mut s, b"", &[], false, Duration::from_millis(500)).await;
    String::from_utf8_lossy(&b).into_owned()
}

fn run_id_of(info: &str) -> String {
    info.lines()
        .find_map(|l| l.strip_prefix("run_id:"))
        .map(|v| v.trim().to_owned())
        .unwrap_or_else(|| panic!("no run_id in {info:?}"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_farm_answers_the_redis_reference_probes_byte_for_byte() {
    let file: ProbeFile = load("probes.yaml");
    let want: Responses = load("responses.yaml");
    let mut farm = farm().await;

    let mut failures = Vec::new();
    let mut compared = 0;
    for probe in file.probes.iter().filter(|p| p.group == "session") {
        let rec = want
            .probes
            .get(&probe.id)
            .unwrap_or_else(|| panic!("{}: no recorded reply", probe.id));
        if rec.steps.iter().any(|s| s.starts_with("sha256:"))
            || ENGINE_KNOWN_DIFFERENCES.contains(&probe.id.as_str())
        {
            continue;
        }
        compared += 1;
        let diffs = replay(&farm, &file, probe, rec).await;
        if !diffs.is_empty() {
            failures.push(format!("{}:\n  {}", probe.id, diffs.join("\n  ")));
        }
    }
    assert!(compared >= 200, "only {compared} probes compared");
    assert!(
        failures.is_empty(),
        "{} of {compared} probes differ from Redis 8.12.2:\n{}",
        failures.len(),
        failures.join("\n")
    );

    // The run id is the decoy's: not the reference's, and the same on every connection.
    let info = info_server(&farm).await;
    let run_id = run_id_of(&info);
    assert_eq!(run_id.len(), 40, "{run_id}");
    assert!(run_id.bytes().all(|c| c.is_ascii_hexdigit()), "{run_id}");
    assert_ne!(run_id, REFERENCE_RUN_ID);
    assert_eq!(run_id_of(&info_server(&farm).await), run_id);

    // Credentials are credential events; the password given never reaches a command event.
    let v = farm.event_values();
    assert_events_valid(&v);
    let creds = of_dataset(&v, "rshoney.credential");
    assert!(
        creds
            .iter()
            .any(|e| e.pointer("/user/name") == Some(&Value::String("bob".into()))),
        "{creds:?}"
    );
    for e in of_dataset(&v, "rshoney.db") {
        let statement = e
            .pointer("/rshoney/db/statement")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if statement.to_ascii_uppercase().starts_with("AUTH") {
            assert!(!statement.contains("anything"), "{statement}");
        }
    }
    farm.stop().await;
}

/// Sends `commands` on one connection and returns every reply byte received.
async fn exchange(farm: &Farm, commands: &[&[&str]], replies: &[u8]) {
    let mut s = TcpStream::connect(farm.addr(DECOY_IP, REDIS_PORT))
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    s.write_all(&pipeline(commands))
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let got = read_exactly(&mut s, replies.len()).await;
    assert_eq!(
        String::from_utf8_lossy(&got),
        String::from_utf8_lossy(replies)
    );
}

fn pipeline(commands: &[&[&str]]) -> Vec<u8> {
    commands
        .iter()
        .flat_map(|c| request(&c.iter().map(|a| a.as_bytes()).collect::<Vec<_>>()))
        .collect()
}

async fn read_exactly(s: &mut TcpStream, len: usize) -> Vec<u8> {
    let mut got = vec![0u8; len];
    tokio::time::timeout(Duration::from_secs(15), s.read_exact(&mut got))
        .await
        .unwrap_or_else(|_| panic!("no reply of {len} bytes"))
        .unwrap_or_else(|e| panic!("{e}"));
    got
}

/// Sorted sets and streams are part of an actor's keyspace: they are saved when a session
/// ends and are there, scores, order and identifiers, on the next connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sorted_sets_and_streams_are_saved_between_sessions() {
    let mut farm = farm().await;
    exchange(
        &farm,
        &[
            &["ZADD", "board", "2", "two", "-inf", "low", "2", "also"],
            &["XADD", "log", "5-1", "cmd", "id"],
            &["XADD", "log", "6-0", "cmd", "whoami"],
            &["XDEL", "log", "6-0"],
            &["EXPIRE", "board", "3600"],
        ],
        b":3\r\n$3\r\n5-1\r\n$3\r\n6-0\r\n:1\r\n:1\r\n",
    )
    .await;
    farm.wait_summaries(1).await;
    exchange(
        &farm,
        &[
            &["ZRANGE", "board", "0", "-1", "WITHSCORES"],
            &["XRANGE", "log", "-", "+"],
            &["XLEN", "log"],
        ],
        b"*6\r\n$3\r\nlow\r\n$4\r\n-inf\r\n$4\r\nalso\r\n$1\r\n2\r\n$3\r\ntwo\r\n$1\r\n2\r\n\
          *1\r\n*2\r\n$3\r\n5-1\r\n*2\r\n$3\r\ncmd\r\n$2\r\nid\r\n:1\r\n",
    )
    .await;
    // The deleted entry's identifier is remembered: not above the last one, refused.
    let mut s = TcpStream::connect(farm.addr(DECOY_IP, REDIS_PORT))
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    s.write_all(&pipeline(&[&["XADD", "log", "6-0", "a", "b"]]))
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(read_exactly(&mut s, 5).await, b"-ERR ");
    drop(s);
    let events = farm.wait_summaries(3).await;
    assert!(anomalies(&events, "keyspace_not_saved").is_empty());
    assert!(anomalies(&events, "keyspace_not_loaded").is_empty());
    farm.stop().await;
}

/// Twenty each of `SET`, `ZADD` and `XADD`, written at once.
fn sixty_writes() -> Vec<u8> {
    (0..20)
        .flat_map(|i| {
            let n = i.to_string();
            let member = format!("m{i}");
            let key = format!("k{i}");
            [
                request(&[b"SET", key.as_bytes(), b"v"]),
                request(&[b"ZADD", b"zs", n.as_bytes(), member.as_bytes()]),
                request(&[b"XADD", b"xs", b"*", b"f", n.as_bytes()]),
            ]
            .concat()
        })
        .collect()
}

/// Every one of the sixty writes is in an event and in the saved keyspace.
async fn all_sixty_kept(farm: &Farm) {
    let events = farm.wait_summaries(1).await;
    for command in ["SET", "ZADD", "XADD"] {
        assert_eq!(db_commands(&events, command).len(), 20, "{command}");
    }
    assert!(anomalies(&events, "keyspace_not_saved").is_empty());
    exchange(
        farm,
        &[&["ZCARD", "zs"], &["XLEN", "xs"], &["EXISTS", "k0", "k19"]],
        b":20\r\n:20\r\n:2\r\n",
    )
    .await;
}

/// A client that sends everything and leaves at once, reading nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_that_sends_everything_and_leaves_loses_nothing() {
    let mut farm = farm().await;
    let mut s = TcpStream::connect(farm.addr(DECOY_IP, REDIS_PORT))
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    s.write_all(&sixty_writes())
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    drop(s);
    all_sixty_kept(&farm).await;
    farm.stop().await;
}

/// A client that resets the connection once the server has its commands.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_that_resets_loses_nothing() {
    let mut farm = farm().await;
    let mut s = TcpStream::connect(farm.addr(DECOY_IP, REDIS_PORT))
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    s.write_all(&sixty_writes())
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    // Sixty replies: the last one is the identifier of the last entry.
    let mut got = Vec::new();
    while got.windows(5).filter(|w| w == b"+OK\r\n").count() < 20 {
        let mut b = [0u8; 4096];
        let n = s.read(&mut b).await.unwrap_or_else(|e| panic!("{e}"));
        assert!(n > 0, "closed after {}", String::from_utf8_lossy(&got));
        got.extend_from_slice(&b[..n]);
    }
    s.set_zero_linger().unwrap_or_else(|e| panic!("{e}"));
    drop(s);
    all_sixty_kept(&farm).await;
    farm.stop().await;
}

/// A flood of commands and password guesses over a queue of eight events: commands may be
/// dropped (and are counted), no guess is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_flood_keeps_every_credential() {
    let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let path = dir.path().join("illustrative-redis-small-queue.yaml");
    let text = std::fs::read_to_string(fixtures().join("illustrative-redis-captured-service.yaml"))
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(text.contains("event_queue: 4096"));
    std::fs::write(&path, text.replace("event_queue: 4096", "event_queue: 8"))
        .unwrap_or_else(|e| panic!("{e}"));
    let mut farm = Farm::start(FarmOpts {
        configure: Some(Box::new(move |c: &mut NodeConfig, _| {
            configure(c);
            c.catalog
                .descriptors
                .entry("redis".into())
                .or_default()
                .insert("illustrative-gateway".into(), path);
        })),
        decoys_from: Some(Box::new(|f: &Fleet| {
            vec![f.decoy_with(&f.decoy, DECOY_IP, vec![redis_surface()])]
        })),
        ..FarmOpts::default()
    })
    .await;

    let mut flood = Vec::new();
    for i in 0..100 {
        let guess = format!("guess-{i:03}");
        for _ in 0..20 {
            flood.extend(request(&[b"PING"]));
        }
        flood.extend(request(&[b"AUTH", guess.as_bytes()]));
    }
    let mut s = TcpStream::connect(farm.addr(DECOY_IP, REDIS_PORT))
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    s.write_all(&flood).await.unwrap_or_else(|e| panic!("{e}"));
    drop(s);
    let events = farm.wait_summaries(1).await;
    let guesses = of_dataset(&events, "rshoney.credential");
    assert_eq!(guesses.len(), 100);
    farm.stop().await;
}
