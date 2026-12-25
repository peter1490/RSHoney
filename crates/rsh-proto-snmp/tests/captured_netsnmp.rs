//! Replay of the conversation captured from net-snmp snmpd (see
//! `tests/fixtures/captured-net-snmp-5.9.4/PROVENANCE.md`): the same request bytes go into
//! the decoy at the same times, and its answers are compared with the reference's.
//!
//! Compared exactly: the number of datagrams and every element of every answer (tags,
//! contents, order, minimal or long length forms), after decrypting SNMPv3 payloads.
//! Not exactly: values the tree declares dynamic (type only; uptimes, engine time and the
//! dates within a tolerance, traffic counters within two orders of magnitude), the digest
//! and salt of SNMPv3 (the digest is verified), USM counters in reports (same offset from
//! the reference throughout), and the statistics counters, of which the advance between two
//! reads of the counter probes is compared. Every exchange that differs beyond that is
//! listed in [`DIVERGENCES`] with its reason, and must differ.
//!
//! Two more replays: the conversations with the creatable tables, and the set survey (every
//! instance of the tree set to its own value, to a value of another type, and, where it is
//! writable, to a sweep of values), whose requests are rebuilt from the recorded values.

mod common;

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{Harness, community_msg, get, local, oid, pdu, peer};
use proptest::prelude::*;
use proptest::test_runner::{Config, TestRunner};
use rsh_base::{ConnInfo, Env, TestEnv};
use rsh_proto_snmp::persona::{
    ClockDesc, DelayDesc, EngineIdDesc, IndexPart, Overflow, RowColumnDesc, SnmpPersona,
    V1ErrorIndex, from_yaml,
};
use rsh_proto_snmp::store::InstanceDesc;
use rsh_proto_snmp::stream::serve_connection;
use rsh_proto_snmp::usm::{self, AuthProtocol, PrivProtocol};
use rsh_proto_snmp::{ObjectStore, Oid, TreeDescriptor, Value, ValueType};
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const DIR: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/captured-net-snmp-5.9.4"
);

/// Exchanges whose answers differ from the reference's, each with why.
const DIVERGENCES: &[(&str, &str, &str)] = &[];
/// Probes of the set survey the decoy answers otherwise, with why.
const SURVEY_DIVERGENCES: &[(&str, &str, &str)] = &[
    ("1.3.6.1.6.3.15.1.2.2.1.13.250", "own", BAD_INDEX),
    ("1.3.6.1.6.3.16.1.2.1.5.250", "own", BAD_INDEX),
    ("1.3.6.1.6.3.16.1.4.1.9.250", "own", BAD_INDEX),
    ("1.3.6.1.6.3.16.1.5.2.1.6.250", "own", BAD_INDEX),
];
const BAD_INDEX: &str = "the decoy does not check the shape of a row index: the reference \
                         answers inconsistentName or noCreation for one that cannot be";
/// The same for the conversations with the creatable tables.
const TABLE_DIVERGENCES: &[(&str, &str, &str)] = &[
    ("readback_target_params", "2_-2147483648_get", REFUSED_READ),
    ("readback_target_params", "2_-1_get", REFUSED_READ),
    ("readback_target_params", "3_-2147483648_get", REFUSED_READ),
    ("readback_target_params", "3_-1_get", REFUSED_READ),
    ("readback_target_params", "3_0_get", REFUSED_READ),
    ("readback_target_params", "5_-2147483648_get", REFUSED_READ),
    ("readback_target_params", "5_-1_get", REFUSED_READ),
    ("readback_target_params", "5_0_get", REFUSED_READ),
    ("readback_target_params", "6_-2147483648_get", REFUSED_READ),
    ("readback_target_params", "6_-1_get", REFUSED_READ),
    ("readback_target_params", "6_0_get", REFUSED_READ),
];
const REFUSED_READ: &str = "after a value the reference refuses, its new row of \
                            snmpTargetParamsTable reads another one; the decoy keeps the row as \
                            it was";

fn read(name: &str) -> String {
    std::fs::read_to_string(format!("{DIR}/{name}")).expect("captured fixture")
}

// ------------------------------------------------------------------------- fixture

#[derive(Deserialize)]
struct Fixture {
    start: f64,
    restart: f64,
    first: Vec<Exchange>,
    restarted: Vec<Exchange>,
    tables: Vec<Exchange>,
    /// Messages damaged inside the scoped PDU or a variable binding, on the second reference.
    damaged: Vec<Exchange>,
    /// Key changes on cloned users, and the users of a second reference they are cloned from.
    keys: Vec<Exchange>,
    key_instances: Vec<InstanceDesc>,
}

#[derive(Deserialize)]
struct Exchange {
    group: String,
    name: String,
    t: f64,
    req: Option<Packed>,
    #[serde(default)]
    resp: Vec<Packed>,
    #[serde(default)]
    tcp: Vec<BTreeMap<String, serde_json::Value>>,
}

#[derive(Deserialize, Clone)]
#[serde(untagged)]
enum Packed {
    Hex(String),
    Segments(Vec<Segment>),
}

#[derive(Deserialize, Clone)]
#[serde(untagged)]
enum Segment {
    Hex(String),
    Repeat(String, usize),
}

impl Packed {
    fn bytes(&self) -> Vec<u8> {
        match self {
            Packed::Hex(h) => hex::decode(h).expect("hex"),
            Packed::Segments(s) => s
                .iter()
                .flat_map(|s| match s {
                    Segment::Hex(h) => hex::decode(h).expect("hex"),
                    Segment::Repeat(h, n) => hex::decode(h).expect("hex").repeat(*n),
                })
                .collect(),
        }
    }
}

// ------------------------------------------------------------------------- BER tree

#[derive(Clone, Debug, PartialEq)]
struct Node {
    tag: u8,
    /// Whether the length was in its shortest form.
    minimal: bool,
    content: Vec<u8>,
    kids: Vec<Node>,
}

/// One element at the start of `b`: the node, its content offset and its total length.
fn element(b: &[u8]) -> Option<(Node, usize, usize)> {
    let tag = *b.first()?;
    let first = *b.get(1)?;
    let (len, head, minimal) = if first & 0x80 == 0 {
        (first as usize, 2, true)
    } else {
        let n = (first & 0x7F) as usize;
        let octets = b.get(2..2 + n)?;
        let len = octets.iter().fold(0usize, |a, &x| (a << 8) | x as usize);
        (len, 2 + n, len > 127 && octets.first() != Some(&0))
    };
    let content = b.get(head..head + len)?;
    let mut node = Node {
        tag,
        minimal,
        content: Vec::new(),
        kids: Vec::new(),
    };
    if tag & 0x20 != 0 {
        node.kids = sequence(content)?;
    } else {
        node.content = content.to_vec();
    }
    Some((node, head, head + len))
}

fn sequence(mut b: &[u8]) -> Option<Vec<Node>> {
    let mut out = Vec::new();
    while !b.is_empty() {
        let (n, _, len) = element(b)?;
        out.push(n);
        b = &b[len..];
    }
    Some(out)
}

fn whole(b: &[u8]) -> Option<Node> {
    let (n, _, len) = element(b)?;
    (len == b.len()).then_some(n)
}

fn uint(b: &[u8]) -> u64 {
    b.iter().fold(0, |a, &x| (a << 8) | u64::from(x))
}

fn arcs(content: &[u8]) -> Vec<u32> {
    let mut subs = Vec::new();
    let mut v = 0u64;
    for &b in content {
        v = (v << 7) | u64::from(b & 0x7F);
        if b & 0x80 == 0 {
            subs.push(v as u32);
            v = 0;
        }
    }
    let Some(&first) = subs.first() else {
        return subs;
    };
    let mut out = match first {
        0..40 => vec![0, first],
        40..80 => vec![1, first - 40],
        _ => vec![2, first - 80],
    };
    out.extend_from_slice(&subs[1..]);
    out
}

fn dotted(a: &[u32]) -> String {
    a.iter().map(u32::to_string).collect::<Vec<_>>().join(".")
}

// ------------------------------------------------------------------- normalisation

#[derive(Clone)]
struct UserKeys {
    auth: Option<(AuthProtocol, String)>,
    privacy: Option<(PrivProtocol, String)>,
}

/// Localized authentication and privacy keys.
type KeyPair = (Vec<u8>, Vec<u8>);

/// What a comparison needs to know about the decoy.
struct Rules {
    users: BTreeMap<Vec<u8>, UserKeys>,
    engine_id: Vec<u8>,
    /// Instances whose values the tree declares dynamic.
    volatile: BTreeSet<Vec<u32>>,
    /// Of those, the counters of a series.
    series: BTreeSet<Vec<u32>>,
    auth_keys: Mutex<BTreeMap<Vec<u8>, KeyPair>>,
}

impl Rules {
    fn new(persona: &SnmpPersona, tree: &TreeDescriptor) -> Self {
        let text: serde_json::Value = from_yaml(&read("persona.yaml")).expect("persona");
        let mut users = BTreeMap::new();
        for u in &persona.v3.as_ref().expect("v3").users {
            let name = u.name.to_bytes().expect("name");
            let json = text["v3"]["users"]
                .as_array()
                .expect("users")
                .iter()
                .find(|j| j["name"].as_str().map(str::as_bytes) == Some(&name[..]))
                .expect("user")
                .clone();
            let password = |part: &str| {
                json[part]["key"]["password"]
                    .as_str()
                    .map(str::to_owned)
                    .expect("password")
            };
            users.insert(
                name,
                UserKeys {
                    auth: u.auth.as_ref().map(|a| (a.protocol, password("auth"))),
                    privacy: u
                        .privacy
                        .as_ref()
                        .map(|p| (p.protocol, password("privacy"))),
                },
            );
        }
        let engine_id = hex::decode(
            text["v3"]["engine_id"]["literal"]["hex"]
                .as_str()
                .expect("id"),
        )
        .expect("hex");
        let volatile = tree
            .instances
            .iter()
            .filter(|i| i.dynamic.is_some())
            .map(|i| i.oid.arcs().to_vec())
            .collect();
        let series = tree
            .instances
            .iter()
            .filter(|i| {
                matches!(
                    i.dynamic,
                    Some(rsh_proto_snmp::store::DynamicRule::Series { .. })
                )
            })
            .map(|i| i.oid.arcs().to_vec())
            .collect();
        Rules {
            users,
            engine_id,
            volatile,
            series,
            auth_keys: Mutex::new(BTreeMap::new()),
        }
    }

    /// The user's localised authentication key and privacy key.
    fn keys(&self, user: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
        let mut cache = self.auth_keys.lock().expect("cache");
        if let Some(k) = cache.get(user) {
            return Some(k.clone());
        }
        let u = self.users.get(user)?;
        let (proto, pw) = u.auth.as_ref()?;
        let ku = usm::password_to_key(*proto, pw.as_bytes()).expect("ku");
        let auth = usm::localize_key(*proto, &ku, &self.engine_id);
        let privacy = match &u.privacy {
            Some((p, pw)) => {
                let ku = usm::password_to_key(*proto, pw.as_bytes()).expect("ku");
                let kul = usm::localize_key(*proto, &ku, &self.engine_id);
                usm::priv_key(*proto, *p, &kul, &self.engine_id).expect("priv key")
            }
            None => Vec::new(),
        };
        cache.insert(user.to_vec(), (auth.clone(), privacy.clone()));
        Some((auth, privacy))
    }
}

/// A message with what legitimately varies taken out of it.
#[derive(Debug)]
struct Canonical {
    tree: Node,
    engine_time: Option<i64>,
    /// Values of dynamic instances, by name.
    dynamic: Vec<(Vec<u32>, Vec<u8>)>,
}

fn canonical(bytes: &[u8], rules: &Rules) -> Result<Canonical, String> {
    let mut tree = whole(bytes).ok_or("not one BER element")?;
    let version = tree
        .kids
        .first()
        .map(|v| v.content.clone())
        .ok_or("empty")?;
    let mut engine_time = None;
    let mut dynamic = Vec::new();
    if version != [3] {
        let pdu = tree.kids.get_mut(2).ok_or("no pdu")?;
        strip_values(pdu, rules, &mut dynamic)?;
        return Ok(Canonical {
            tree,
            engine_time,
            dynamic,
        });
    }
    let [_, global, security, data] = &mut tree.kids[..] else {
        return Err("not four fields".into());
    };
    let flags = *global
        .kids
        .get(2)
        .and_then(|f| f.content.first())
        .ok_or("no flags")?;
    let mut usm_seq = whole(&security.content).ok_or("security parameters")?;
    let [_, boots, time, user, auth, privacy] = &mut usm_seq.kids[..] else {
        return Err("not six security fields".into());
    };
    let (boots_v, time_v) = (uint(&boots.content), uint(&time.content));
    engine_time = Some(time_v as i64);
    time.content.clear();
    let keys = rules.keys(&user.content);
    if flags & 1 != 0 {
        let (auth_key, _) = keys.clone().ok_or("authenticated for an unknown user")?;
        let proto = rules.users[&user.content].auth.as_ref().expect("auth").0;
        let needle = &auth.content;
        let at = bytes
            .windows(needle.len())
            .position(|w| w == needle.as_slice())
            .ok_or("digest not found")?;
        let mut zeroed = bytes.to_vec();
        zeroed[at..at + needle.len()].fill(0);
        if !usm::verify_digest(proto, &auth_key, &zeroed, needle) {
            return Err("wrong digest".into());
        }
    }
    auth.content = vec![0; auth.content.len()];
    let salt = privacy.content.clone();
    privacy.content = vec![0; salt.len()];
    security.content.clear();
    security.kids = vec![usm_seq];
    if flags & 2 != 0 && data.tag == 0x04 {
        let (_, priv_key) = keys.ok_or("encrypted for an unknown user")?;
        let proto = rules.users[&tree_user(security)]
            .privacy
            .as_ref()
            .ok_or("no privacy")?
            .0;
        let plain = usm::decrypt(
            proto,
            &priv_key,
            boots_v as u32,
            time_v as u32,
            &salt,
            &data.content,
        )
        .map_err(|e| format!("decrypt: {e}"))?;
        *data = whole(&plain).ok_or("plaintext is not one element")?;
        // Marks that it travelled encrypted.
        data.content = b"encrypted".to_vec();
    }
    let pdu = data.kids.get_mut(2).ok_or("no scoped pdu")?;
    strip_values(pdu, rules, &mut dynamic)?;
    Ok(Canonical {
        tree,
        engine_time,
        dynamic,
    })
}

fn tree_user(security: &Node) -> Vec<u8> {
    security.kids[0].kids[3].content.clone()
}

fn strip_values(
    pdu: &mut Node,
    rules: &Rules,
    out: &mut Vec<(Vec<u32>, Vec<u8>)>,
) -> Result<(), String> {
    let varbinds = pdu.kids.get_mut(3).ok_or("no variable bindings")?;
    for vb in &mut varbinds.kids {
        let [name, value] = &mut vb.kids[..] else {
            return Err("variable binding".into());
        };
        let name = arcs(&name.content);
        let exception = matches!(value.tag, 0x05 | 0x80..=0x82);
        if !exception && (rules.volatile.contains(&name) || name.starts_with(&NS_CACHE_STATUS)) {
            out.push((name, std::mem::take(&mut value.content)));
        }
    }
    Ok(())
}

/// nsCacheStatus: whether the reference's cache of a table happened to be loaded at that
/// moment. The decoy keeps the value of the capture's walk; only the type is compared.
const NS_CACHE_STATUS: [u32; 12] = [1, 3, 6, 1, 4, 1, 8072, 1, 5, 3, 1, 3];

/// Offsets (decoy minus reference) of the USM counters seen in reports, and the last read of
/// the counter probes (decoy, reference).
#[derive(Default)]
struct Counters(BTreeMap<Vec<u32>, i64>, Option<(Read, Read)>);

/// The values one answer holds, by name.
type Read = BTreeMap<Vec<u32>, u64>;

/// Whether this exchange reads the statistics between two messages of the counter probes.
fn counter_read(x: &Exchange) -> bool {
    x.group == "counters" && (x.name == "start" || x.name.starts_with("after_"))
}

/// The counters that advanced differently since the last read.
fn advances(ours: &[u8], theirs: &[u8], rules: &Rules, counters: &mut Counters) -> Option<String> {
    let read = |b: &[u8]| -> Read {
        canonical(b, rules)
            .map(|c| {
                c.dynamic
                    .iter()
                    .map(|(n, v)| (n.clone(), uint(v)))
                    .collect()
            })
            .unwrap_or_default()
    };
    let now = (read(ours), read(theirs));
    assert!(now.1.len() > 30, "a read of the counters");
    let before = counters.1.replace(now.clone())?;
    let step = |new: &Read, old: &Read, n: &Vec<u32>| {
        i64::try_from(new[n]).unwrap_or(0) - i64::try_from(old[n]).unwrap_or(0)
    };
    let wrong: Vec<String> = now
        .1
        .keys()
        .filter(|n| step(&now.0, &before.0, n) != step(&now.1, &before.1, n))
        .map(|n| {
            format!(
                "{} +{} (reference +{})",
                dotted(n),
                step(&now.0, &before.0, n),
                step(&now.1, &before.1, n)
            )
        })
        .collect();
    (!wrong.is_empty()).then(|| wrong.join(", "))
}

const USM_STATS: [u32; 9] = [1, 3, 6, 1, 6, 3, 15, 1, 1];

fn date_and_time(c: &[u8]) -> i64 {
    // Seconds within the day are enough for a tolerance check.
    c.get(4..7)
        .map(|t| i64::from(t[0]) * 3600 + i64::from(t[1]) * 60 + i64::from(t[2]))
        .unwrap_or(-1)
}

/// Why `ours` is not `theirs`, if it is not.
fn differs(ours: &[u8], theirs: &[u8], rules: &Rules, counters: &mut Counters) -> Option<String> {
    let a = match canonical(ours, rules) {
        Ok(a) => a,
        Err(e) => return Some(format!("decoy answer: {e}")),
    };
    let b = canonical(theirs, rules).expect("captured answer parses");
    if a.tree != b.tree {
        return Some(first_difference(&a.tree, &b.tree, String::new()));
    }
    if let (Some(x), Some(y)) = (a.engine_time, b.engine_time)
        && (x - y).abs() > 1
    {
        return Some(format!("engine time {x}, reference {y}"));
    }
    for ((name, x), (_, y)) in a.dynamic.iter().zip(&b.dynamic) {
        let text = dotted(name);
        let close = |tolerance: i64| (uint(x) as i64 - uint(y) as i64).abs() <= tolerance;
        let ok = match text.as_str() {
            "1.3.6.1.2.1.1.3.0" => close(100),
            "1.3.6.1.2.1.25.1.1.0" => close(200),
            "1.3.6.1.6.3.10.2.1.3.0" => close(1),
            "1.3.6.1.6.3.10.2.1.2.0" | "1.3.6.1.6.3.10.2.1.1.0" => x == y,
            "1.3.6.1.2.1.25.1.2.0" => {
                x.len() == y.len()
                    && x.get(..4) == y.get(..4)
                    && (date_and_time(x) - date_and_time(y)).abs() <= 3
            }
            "1.3.6.1.4.1.2021.100.4.0" => x.len() == y.len() && x.get(..10) == y.get(..10),
            _ if rules.series.contains(name) => {
                let (a, b) = (uint(x), uint(y));
                a.max(b) <= a.min(b).saturating_mul(100).saturating_add(10_000_000)
            }
            _ => true,
        };
        if !ok {
            return Some(format!(
                "dynamic value of {text}: {x:02x?}, reference {y:02x?}"
            ));
        }
        // A report's counter keeps the same distance from the reference's.
        // (A report names exactly one of the counters.)
        let is_report = b.dynamic.len() == 1 && name.starts_with(&USM_STATS);
        if is_report {
            let offset = uint(x) as i64 - uint(y) as i64;
            let first = *counters.0.entry(name.clone()).or_insert(offset);
            if first != offset {
                return Some(format!(
                    "counter {text} drifted: offset {offset}, before {first}"
                ));
            }
        }
    }
    None
}

fn first_difference(a: &Node, b: &Node, path: String) -> String {
    if a.tag != b.tag || a.minimal != b.minimal {
        return format!("at {path}: tag {:02x} vs reference {:02x}", a.tag, b.tag);
    }
    if a.content != b.content {
        let cut = |c: &[u8]| hex::encode(c.get(..c.len().min(24)).unwrap_or_default());
        return format!(
            "at {path}: content {} ({}) vs reference {} ({})",
            cut(&a.content),
            a.content.len(),
            cut(&b.content),
            b.content.len()
        );
    }
    for (i, (x, y)) in a.kids.iter().zip(&b.kids).enumerate() {
        if x != y {
            return first_difference(x, y, format!("{path}/{i}"));
        }
    }
    format!(
        "at {path}: {} elements vs reference {}",
        a.kids.len(),
        b.kids.len()
    )
}

// ------------------------------------------------------------------------- replay

/// One behaviour of the persona changed, and what it is called.
type Change = (&'static str, fn(&mut SnmpPersona));

/// The captured persona without what would pace or cap a replay (the platform's limits,
/// which the reference does not have; `the_captured_persona_keeps_its_cap` covers them).
fn replay_persona() -> SnmpPersona {
    let mut p = SnmpPersona::from_yaml(&read("persona.yaml")).expect("persona");
    p.timing.response = DelayDesc::Fixed { us: 0 };
    p.safety.amplification.allow_exceed = true;
    p.safety.rate.per_source.burst = 1_000_000;
    p.safety.rate.global.burst = 1_000_000;
    p
}

fn tree() -> TreeDescriptor {
    TreeDescriptor::from_yaml(&read("tree.yaml")).expect("tree")
}

fn fixture() -> Fixture {
    serde_json::from_str(&read("exchanges.json")).expect("exchanges")
}

/// Runs a stream conversation and lists what differed.
fn replay_tcp(
    exchange: &Exchange,
    harness: Harness,
    rules: &Rules,
    counters: &mut Counters,
) -> (Option<String>, Harness) {
    /// The captured time, then tokio's.
    struct At(Duration, tokio::time::Instant);
    impl Env for At {
        fn now(&self) -> std::time::SystemTime {
            std::time::SystemTime::UNIX_EPOCH + self.monotonic()
        }
        fn monotonic(&self) -> Duration {
            self.0 + self.1.elapsed()
        }
        fn fill_random(&self, buf: &mut [u8]) {
            buf.fill(0x5a);
        }
    }
    let Harness { agent, env, obs } = harness;
    let agent = Arc::new(Mutex::new(agent));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .expect("runtime");
    let difference = runtime.block_on(async {
        let clock: Arc<dyn Env> = Arc::new(At(
            Duration::from_secs_f64(exchange.t),
            tokio::time::Instant::now(),
        ));
        let (mut client, server) = tokio::io::duplex(1 << 21);
        let mut conn = ConnInfo::for_test();
        conn.peer = peer();
        conn.local = local();
        let task = tokio::spawn(serve_connection(server, conn, agent.clone(), clock));
        let mut theirs = Vec::new();
        let mut closed = false;
        for event in &exchange.tcp {
            let (kind, value) = event.iter().next().expect("event");
            match kind.as_str() {
                "send" => {
                    let packed: Packed = serde_json::from_value(value.clone()).expect("send");
                    // The agent may already have closed.
                    let _ = client.write_all(&packed.bytes()).await;
                }
                "recv" => {
                    let packed: Packed = serde_json::from_value(value.clone()).expect("recv");
                    theirs.extend(packed.bytes());
                }
                "sleep" => {
                    let secs = value.as_f64().expect("seconds");
                    tokio::time::sleep(Duration::from_secs_f64(secs)).await;
                }
                "half_close" => client.shutdown().await.expect("shutdown"),
                "close" => closed = true,
                other => panic!("unknown event {other}"),
            }
        }
        let mut ours = Vec::new();
        let mut we_closed = false;
        let mut buf = vec![0u8; 65536];
        loop {
            match tokio::time::timeout(Duration::from_secs(5), client.read(&mut buf)).await {
                Err(_) => break,
                Ok(Ok(0)) | Ok(Err(_)) => {
                    we_closed = true;
                    break;
                }
                Ok(Ok(n)) => ours.extend_from_slice(&buf[..n]),
            }
        }
        drop(client);
        task.await.expect("join").expect("no i/o error");
        if we_closed != closed {
            return Some(format!(
                "connection closed: {we_closed}, reference: {closed}"
            ));
        }
        let split = |mut b: &[u8]| {
            let mut out = Vec::new();
            while !b.is_empty() {
                let Some((_, _, n)) = element(b) else {
                    out.push(b.to_vec());
                    break;
                };
                out.push(b[..n].to_vec());
                b = &b[n..];
            }
            out
        };
        let (ours, theirs) = (split(&ours), split(&theirs));
        if ours.len() != theirs.len() {
            return Some(format!(
                "{} messages, reference {}",
                ours.len(),
                theirs.len()
            ));
        }
        ours.iter()
            .zip(&theirs)
            .find_map(|(a, b)| differs(a, b, rules, counters))
    });
    let agent = Arc::try_unwrap(agent)
        .ok()
        .expect("connection over")
        .into_inner()
        .expect("lock");
    (difference, Harness { agent, env, obs })
}

/// Replays `exchanges` into a fresh agent started at `start`; returns what differed.
fn replay(
    persona: SnmpPersona,
    start: f64,
    exchanges: &[Exchange],
) -> (Vec<(String, String, String)>, usize) {
    replay_on(persona, tree(), start, exchanges)
}

fn replay_on(
    persona: SnmpPersona,
    tree: TreeDescriptor,
    start: f64,
    exchanges: &[Exchange],
) -> (Vec<(String, String, String)>, usize) {
    let rules = Rules::new(&persona, &tree);
    let env = Arc::new(TestEnv::new(start as u64, 7));
    let mut harness = Harness::with_env(persona.clone(), &tree, env);
    let mut counters = Counters::default();
    let mut bad = Vec::new();
    let mut compared = 0;
    for x in exchanges {
        if !x.tcp.is_empty() {
            let (d, h) = replay_tcp(x, harness, &rules, &mut counters);
            harness = h;
            compared += 1;
            if let Some(d) = d {
                bad.push((x.group.clone(), x.name.clone(), d));
            }
            continue;
        }
        let now = Duration::from_secs_f64(x.t.max(0.0));
        let request = x.req.as_ref().expect("request").bytes();
        let ours: Vec<Vec<u8>> = harness
            .agent
            .handle_datagram(now, peer(), local(), &request)
            .into_iter()
            .map(|t| t.payload.to_vec())
            .collect();
        compared += 1;
        let theirs: Vec<Vec<u8>> = x.resp.iter().map(Packed::bytes).collect();
        let difference = if ours.len() != theirs.len() {
            Some(format!(
                "{} datagrams, reference {}",
                ours.len(),
                theirs.len()
            ))
        } else {
            ours.iter()
                .zip(&theirs)
                .find_map(|(a, b)| differs(a, b, &rules, &mut counters))
        };
        let difference = difference.or_else(|| {
            let (a, b) = (ours.first()?, theirs.first()?);
            counter_read(x).then(|| advances(a, b, &rules, &mut counters))?
        });
        if let Some(d) = difference {
            bad.push((x.group.clone(), x.name.clone(), d));
        }
    }
    (bad, compared)
}

fn check(bad: Vec<(String, String, String)>, expected: &[(&str, &str, &str)]) {
    let listed = |g: &str, n: &str| expected.iter().any(|(a, b, _)| *a == g && *b == n);
    let unexpected: Vec<_> = bad.iter().filter(|(g, n, _)| !listed(g, n)).collect();
    for (g, n, d) in unexpected.iter().take(60) {
        eprintln!("{g}/{n}: {d}");
    }
    assert!(
        unexpected.is_empty(),
        "{} exchanges differ from the reference",
        unexpected.len()
    );
    for (g, n, why) in expected {
        assert!(
            bad.iter().any(|(a, b, _)| a == g && b == n),
            "{g}/{n} no longer differs ({why}): remove it from the list"
        );
    }
}

#[test]
fn the_captured_conversation_is_answered_as_the_reference_answered() {
    let f = fixture();
    assert!(f.first.len() > 800, "fixture is incomplete");
    let (bad, compared) = replay(replay_persona(), f.start, &f.first);
    println!("compared {compared} exchanges, {} differ", bad.len());
    check(bad, DIVERGENCES);
}

#[test]
fn the_creatable_tables_are_answered_as_the_reference_answered() {
    let f = fixture();
    assert!(f.tables.len() > 500, "fixture is incomplete");
    let (bad, compared) = replay(replay_persona(), f.start, &f.tables);
    println!("compared {compared} exchanges, {} differ", bad.len());
    check(bad, TABLE_DIVERGENCES);

    // The replay must notice a row table that behaves differently.
    let changes: [Change; 13] = [
        ("a string that ends at its NUL", |p| {
            p.writes
                .rows
                .iter_mut()
                .flat_map(|r| &mut r.columns)
                .for_each(|c| c.ends_at_nul = false);
        }),
        ("a check that waits for the row", |p| {
            for c in p.writes.rows.iter_mut().flat_map(|r| &mut r.columns) {
                let late = std::mem::take(&mut c.row_checks);
                c.checks.extend(late);
            }
        }),
        ("a column that follows another", |p| {
            p.writes
                .rows
                .iter_mut()
                .flat_map(|r| &mut r.columns)
                .for_each(|c| c.copy_of = None);
        }),
        ("two statuses in one set", |p| {
            p.writes
                .rows
                .iter_mut()
                .for_each(|r| r.repeated_status = false);
        }),
        ("incomplete createAndGo", |p| {
            p.writes
                .rows
                .iter_mut()
                .for_each(|r| r.incomplete_create_and_go = false);
        }),
        ("cloned columns", |p| {
            p.writes.rows.iter_mut().for_each(|r| r.clone = None);
        }),
        ("cells of a missing row", |p| {
            p.writes
                .rows
                .iter_mut()
                .flat_map(|r| &mut r.columns)
                .for_each(|c| c.missing_row = None);
        }),
        ("status of createAndWait", |p| {
            p.writes.rows.iter_mut().for_each(|r| r.wait_status = None);
        }),
        ("notReady after the columns are set", |p| {
            p.writes
                .rows
                .iter_mut()
                .for_each(|r| r.stays_not_ready = false);
        }),
        ("notInService of an active row", |p| {
            p.writes
                .rows
                .iter_mut()
                .for_each(|r| r.active_not_in_service = None);
        }),
        ("destroy of a missing row", |p| {
            p.writes
                .rows
                .iter_mut()
                .for_each(|r| r.destroy_missing = None);
        }),
        ("which of two statuses counts", |p| {
            p.writes
                .rows
                .iter_mut()
                .for_each(|r| r.first_status_counts = false);
        }),
        ("cells of an active row", |p| {
            p.writes
                .rows
                .iter_mut()
                .flat_map(|r| &mut r.columns)
                .for_each(|c| c.cases.clear());
        }),
    ];
    for (what, change) in changes {
        let mut p = replay_persona();
        change(&mut p);
        let (bad, _) = replay(p, f.start, &f.tables);
        assert!(!bad.is_empty(), "changing the {what} went unnoticed");
    }
}

#[test]
fn key_changes_on_cloned_users_are_answered_as_the_reference_answered() {
    let f = fixture();
    assert!(f.keys.len() > 1000, "fixture is incomplete");
    assert!(
        !f.key_instances.is_empty(),
        "no users of the second reference"
    );
    let with_users = || {
        let mut tree = tree();
        tree.instances.extend(f.key_instances.iter().cloned());
        tree
    };
    let (bad, compared) = replay_on(replay_persona(), with_users(), f.start, &f.keys);
    println!("compared {compared} exchanges, {} differ", bad.len());
    check(bad, &[]);

    // The replay must notice a user table that takes keys or protocols differently.
    let changes: [Change; 2] = [
        ("answers that depend on what the row holds", |p| {
            p.writes
                .rows
                .iter_mut()
                .flat_map(|r| &mut r.columns)
                .for_each(|c| c.cases.clear());
        }),
        ("columns cloned from the source", |p| {
            p.writes.rows.iter_mut().for_each(|r| {
                if let Some(c) = r.clone.as_mut() {
                    c.copy.clear();
                }
            });
        }),
    ];
    for (what, change) in changes {
        let mut p = replay_persona();
        change(&mut p);
        let (bad, _) = replay_on(p, with_users(), f.start, &f.keys);
        assert!(!bad.is_empty(), "changing the {what} went unnoticed");
    }
}

#[test]
fn damaged_messages_are_answered_as_the_reference_answered() {
    let f = fixture();
    assert!(f.damaged.len() > 50, "fixture is incomplete");
    let (bad, compared) = replay(replay_persona(), f.start, &f.damaged);
    println!("compared {compared} exchanges, {} differ", bad.len());
    check(bad, DIVERGENCES);

    // The replay must notice each rule it rests on.
    let changes: [Change; 2] = [
        ("length of a variable binding", |p| {
            p.decoding.varbind_ends_with_value = false;
        }),
        ("context name holding a NUL", |p| {
            if let Some(v) = p.v3.as_mut() {
                v.context_name_ends_at_nul = false;
            }
        }),
    ];
    for (what, change) in changes {
        let mut p = replay_persona();
        change(&mut p);
        let (bad, _) = replay(p, f.start, &f.damaged);
        assert!(!bad.is_empty(), "changing the {what} went unnoticed");
    }
}

/// The variables of a request count although the answer to it cannot be sent: 1200 of them
/// make a response no datagram holds (net-snmp counted them, PROVENANCE.md).
#[test]
fn variables_of_an_unsendable_answer_are_counted() {
    let persona = replay_persona();
    let tree = tree();
    let mut h = Harness::with(persona, &tree);
    let total = "1.3.6.1.2.1.11.13.0";
    let read = |h: &mut Harness| {
        let answer = h.agent.handle_datagram(
            Duration::ZERO,
            peer(),
            local(),
            &get(1, "monitor", 1, &[total]),
        );
        let node = whole(&answer[0].payload).expect("answer");
        uint(&node.kids[2].kids[3].kids[0].kids[1].content)
    };
    let before = read(&mut h);
    let names = vec!["1.3.6.1.2.1.1.1.0"; 1200];
    let out = h.agent.handle_datagram(
        Duration::ZERO,
        peer(),
        local(),
        &get(1, "monitor", 2, &names),
    );
    assert!(out.is_empty(), "the response does not fit a datagram");
    // The second read counts its own variable.
    assert_eq!(read(&mut h) - before, 1201);
}

#[derive(Deserialize)]
struct Survey {
    /// Value elements by probe name.
    values: BTreeMap<String, String>,
    spin: BTreeMap<String, Spin>,
    groups: Vec<Group>,
}

#[derive(Deserialize)]
struct Spin {
    steps: Vec<(String, i32)>,
    advanced_by: i64,
}

#[derive(Deserialize)]
struct Group {
    /// Error-status by probe name; `own` sends the instance's own value.
    answers: BTreeMap<String, Option<i32>>,
    /// Instance and its own value element.
    instances: Vec<(String, String)>,
}

/// error-status and error-index of the answer to a set by the community `private`.
fn set_as(h: &mut Harness, from: u32, name: &str, value: &[u8]) -> Option<(i32, i64)> {
    let request = raw_request(0xA3, &[(name, value)]);
    let [a, b, c, d] = (0x0A00_0000 + from).to_be_bytes();
    let from = std::net::SocketAddr::from(([a, b, c, d], 40_000));
    let answer = h.ask_from(from, &request)?;
    let tree = whole(&answer).expect("BER");
    let pdu = &tree.kids[2];
    Some((
        i32::try_from(uint(&pdu.kids[1].content)).expect("status"),
        i64::try_from(uint(&pdu.kids[2].content)).expect("index"),
    ))
}

/// A v2c request by `private` whose values are given as whole elements.
fn raw_request(tag: u8, varbinds: &[(&str, &[u8])]) -> Vec<u8> {
    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        match content.len() {
            n @ 0..128 => out.push(n as u8),
            n => out.extend([0x82, (n >> 8) as u8, n as u8]),
        }
        out.extend_from_slice(content);
        out
    }
    let list: Vec<u8> = varbinds
        .iter()
        .flat_map(|(name, value)| {
            let mut vb = tlv(0x06, &rsh_proto_snmp_oid(name));
            vb.extend_from_slice(value);
            tlv(0x30, &vb)
        })
        .collect();
    let mut pdu = [0x02, 0x01, 0x09, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00].to_vec();
    pdu.extend(tlv(0x30, &list));
    let mut message = vec![0x02, 0x01, 0x01];
    message.extend(tlv(0x04, b"private"));
    message.extend(tlv(tag, &pdu));
    tlv(0x30, &message)
}

/// The content octets of an object identifier.
fn rsh_proto_snmp_oid(name: &str) -> Vec<u8> {
    let oid: Oid = name.parse().expect("oid");
    let a = oid.arcs();
    let mut out = Vec::new();
    let first = a[0] * 40 + a[1];
    for &sub in std::iter::once(&first).chain(&a[2..]) {
        let mut groups = vec![(sub & 0x7F) as u8];
        let mut rest = sub >> 7;
        while rest > 0 {
            groups.push((rest & 0x7F) as u8 | 0x80);
            rest >>= 7;
        }
        out.extend(groups.iter().rev());
    }
    out
}

/// Every probe of the set survey that the decoy answers otherwise than the reference did.
fn replay_survey(persona: SnmpPersona, survey: &Survey) -> (Vec<String>, usize) {
    let tree = tree();
    let mut h = Harness::with(persona, &tree);
    let mut wrong = Vec::new();
    let mut sent = 0;
    // One source for each probe: none sees what another set.
    let mut source = 0;
    for group in &survey.groups {
        for (name, own) in &group.instances {
            for (probe, &expected) in &group.answers {
                let value = if probe == "own" {
                    own
                } else {
                    &survey.values[probe]
                };
                source += 1;
                sent += 1;
                let got = set_as(&mut h, source, name, &hex::decode(value).expect("hex"));
                let expected = expected.map(|s| (s, i64::from(s != 0)));
                if got != expected {
                    wrong.push(format!("{name} {probe}: {got:?}, reference {expected:?}"));
                }
            }
        }
    }
    for (name, spin) in &survey.spin {
        source += 1;
        let [a, b, c, d] = (0x0A00_0000u32 + source).to_be_bytes();
        let from = std::net::SocketAddr::from(([a, b, c, d], 40_000));
        let read = |h: &mut Harness| {
            let request = raw_request(0xA0, &[(name, &[0x05, 0x00])]);
            let answer = whole(&h.ask_from(from, &request).expect("answer")).expect("BER");
            uint(&answer.kids[2].kids[3].kids[0].kids[1].content) as i64
        };
        let current = read(&mut h);
        for (step, expected) in &spin.steps {
            let integer = |v: i64| {
                let mut e = vec![0x02, 0x08];
                e.extend(v.to_be_bytes());
                e
            };
            let value = match step.as_str() {
                "str" => vec![0x04, 0x01, b'x'],
                "next" | "advanced" => integer(current + 1),
                _ => integer(current),
            };
            sent += 1;
            let got = set_as(&mut h, source, name, &value).map(|a| a.0);
            if got != Some(*expected) {
                wrong.push(format!("{name} {step}: {got:?}, reference {expected}"));
            }
        }
        let advanced = read(&mut h) - current;
        if advanced != spin.advanced_by {
            wrong.push(format!(
                "{name} advanced by {advanced}, reference {}",
                spin.advanced_by
            ));
        }
    }
    (wrong, sent)
}

#[test]
fn sets_are_answered_as_the_set_survey_of_the_reference_was() {
    let survey: Survey = serde_json::from_str(&read("set_survey.json")).expect("survey");
    let (wrong, sent) = replay_survey(replay_persona(), &survey);
    println!("{sent} sets, {} answered otherwise", wrong.len());
    assert!(sent > 15_000, "fixture is incomplete");
    let listed = |w: &str| {
        SURVEY_DIVERGENCES
            .iter()
            .position(|(o, p, _)| w.starts_with(&format!("{o} {p}:")))
    };
    let unexpected: Vec<&String> = wrong.iter().filter(|w| listed(w).is_none()).collect();
    assert!(
        unexpected.is_empty(),
        "{} of {sent} sets differ: {:#?}",
        unexpected.len(),
        unexpected.get(..unexpected.len().min(25))
    );
    for (i, (o, p, why)) in SURVEY_DIVERGENCES.iter().enumerate() {
        assert!(
            wrong.iter().any(|w| listed(w) == Some(i)),
            "{o} {p} no longer differs ({why}): remove it from the list"
        );
    }
    // The rules are what make it so.
    let mut bare = replay_persona();
    bare.writes.constraints.clear();
    bare.writes.fail.clear();
    let (wrong, _) = replay_survey(bare, &survey);
    assert!(wrong.len() > 500, "{}", wrong.len());
}

/// Sets of any shape into every table the manager may write, the creatable ones above all:
/// no panic, and the fields the persona added are checked when it is loaded.
#[test]
fn arbitrary_sets_of_writable_objects_never_panic() {
    let persona = replay_persona();
    let entries: Vec<Vec<u32>> = persona
        .writes
        .rows
        .iter()
        .map(|r| r.entry.arcs().to_vec())
        .chain(persona.writes.writable.iter().map(|o| o.arcs().to_vec()))
        .collect();
    let harness = RefCell::new(Harness::with(persona, &tree()));
    let value = prop_oneof![
        any::<i64>().prop_map(|v| (0x02u8, v.to_be_bytes().to_vec())),
        (-3i64..9).prop_map(|v| (0x02u8, vec![v as u8])),
        proptest::collection::vec(any::<u8>(), 0..1100).prop_map(|v| (0x04u8, v)),
        proptest::collection::vec(any::<u8>(), 0..200).prop_map(|v| (0x06u8, v)),
        (any::<u8>(), proptest::collection::vec(any::<u8>(), 0..12)),
    ];
    let name = (
        any::<prop::sample::Index>(),
        0u32..16,
        proptest::collection::vec(prop_oneof![0u32..40, any::<u32>()], 0..140),
    );
    let varbinds = proptest::collection::vec((name, value), 0..6);
    TestRunner::new(Config {
        cases: 2000,
        failure_persistence: None,
        ..Config::default()
    })
    .run(&(varbinds, 0u8..3), |(varbinds, source)| {
        let named: Vec<(String, Vec<u8>)> = varbinds
            .into_iter()
            .map(|((which, column, index), (tag, content))| {
                let mut arcs = entries[which.index(entries.len())].clone();
                arcs.push(column);
                arcs.extend(index);
                let mut element = vec![tag, 0x82];
                element.extend((content.len() as u16).to_be_bytes());
                element.extend(content);
                (dotted(&arcs), element)
            })
            .filter(|(name, _)| name.parse::<Oid>().is_ok())
            .collect();
        let borrowed: Vec<(&str, &[u8])> = named
            .iter()
            .map(|(n, v)| (n.as_str(), v.as_slice()))
            .collect();
        let from = std::net::SocketAddr::from(([10, 9, 9, source], 4000));
        let request = raw_request(0xA3, &borrowed);
        let mut h = harness.borrow_mut();
        h.env.advance(Duration::from_millis(10));
        h.ask_from(from, &request);
        Ok(())
    })
    .expect("no case fails");
    assert!(harness.borrow().agent.overlay_sources() <= 3);
}

fn columns(p: &mut SnmpPersona) -> impl Iterator<Item = &mut RowColumnDesc> {
    p.writes.rows.iter_mut().flat_map(|r| &mut r.columns)
}

#[test]
fn the_new_persona_fields_are_validated() {
    let changes: [Change; 10] = [
        ("cut integer", |p| {
            columns(p)
                .filter(|c| c.value_type == ValueType::Integer)
                .for_each(|c| c.ends_at_nul = true);
        }),
        ("implied index part before the last", |p| {
            for r in &mut p.writes.rows {
                if let Some(shape) = &mut r.index {
                    shape.parts.insert(0, IndexPart::Implied);
                }
            }
        }),
        ("waiting status", |p| p.writes.rows[0].wait_status = Some(4)),
        ("held column", |p| {
            for case in columns(p).flat_map(|c| &mut c.cases) {
                case.holds.iter_mut().for_each(|h| h.column = 4000);
            }
        }),
        ("case values", |p| {
            for case in columns(p).flat_map(|c| &mut c.cases) {
                case.values.iter_mut().for_each(|v| *v = (2, 1));
            }
        }),
        ("copied column", |p| {
            columns(p).for_each(|c| c.copy_of = c.copy_of.map(|_| 4000));
        }),
        ("length octets", |p| {
            p.safety.stream.max_length_octets = Some(9)
        }),
        ("stream msgMaxSize", |p| {
            p.v3.as_mut().unwrap().stream_max_message_size = Some(483)
        }),
        ("index arcs", |p| p.writes.rows[0].max_index_arcs = 129),
        ("cloned column", |p| {
            for r in &mut p.writes.rows {
                if let Some(c) = &mut r.clone {
                    c.column = 4000;
                }
            }
        }),
    ];
    for (what, change) in changes {
        let mut p = replay_persona();
        p.validate().expect("the captured persona is valid");
        change(&mut p);
        assert!(p.validate().is_err(), "{what} was accepted");
    }
}

/// The reference's UCD memory objects of 64 bits are gauges: taken for counters, they once
/// grew by 10^16 a second.
#[test]
fn memory_gauges_are_not_counters() {
    let (persona, tree) = (replay_persona(), tree());
    for (name, series) in &persona.series {
        assert!(
            series.rate_per_sec <= 1.25e9,
            "series {name}: {} a second",
            series.rate_per_sec
        );
    }
    let value = |sub: u32| {
        let name = oid(&format!("1.3.6.1.4.1.2021.4.{sub}.0"));
        let i = tree
            .instances
            .iter()
            .find(|i| i.oid == name)
            .unwrap_or_else(|| panic!("{sub} is in the tree"));
        assert!(i.dynamic.is_none(), "{sub} must not move");
        i.clone()
    };
    let octets = |sub: u32| {
        let i = value(sub);
        let (store, _) = ObjectStore::from_descriptor(&tree, &persona.encoding.values).expect("st");
        let at = store.find(i.oid.arcs()).expect("instance");
        uint(
            &element(store.at(at).expect("record").encoded)
                .expect("BER")
                .0
                .content,
        )
    };
    for (wide, narrow) in [
        (18, 3),
        (19, 4),
        (20, 5),
        (21, 6),
        (22, 11),
        (23, 12),
        (24, 13),
        (25, 14),
        (26, 15),
    ] {
        assert_eq!(octets(wide), octets(narrow), "{wide} and {narrow}");
    }
    // memSysAvail has no 32 bit twin: it only must not move.
    value(27);
}

/// What a restart changes: the boots counter; engine time and sysUpTime start again, the
/// host's uptime goes on.
fn restarted_persona(f: &Fixture) -> SnmpPersona {
    let mut p = replay_persona();
    p.v3.as_mut().expect("v3").engine_boots = 2;
    let Some(ClockDesc::UpForSecs(up)) = p.clocks.get_mut("host") else {
        panic!("host clock");
    };
    *up += (f.restart - f.start).round() as u64;
    p
}

#[test]
fn a_restart_is_answered_as_the_reference_answered() {
    let f = fixture();
    let (bad, compared) = replay(restarted_persona(&f), f.restart, &f.restarted);
    assert!(compared >= 6);
    check(bad, &[]);
}

/// Every name the discovery probes asked the reference for gets the same kind of answer:
/// no such object, no such instance, or a value.
#[test]
fn missing_objects_are_classified_as_the_reference_did() {
    let tree = tree();
    let persona = replay_persona();
    let (store, _) = ObjectStore::from_descriptor(&tree, &persona.encoding.values).expect("store");
    let packed: BTreeMap<String, serde_json::Value> =
        serde_json::from_str(&read("classify.json")).expect("classify");
    let mut names = Vec::new();
    for (parent, v) in &packed {
        if parent.starts_with('=') {
            let code = parent.chars().nth(1).expect("code");
            for n in v.as_array().expect("names") {
                names.push((n.as_str().expect("name").to_owned(), code));
            }
            continue;
        }
        for (i, code) in v.as_str().expect("codes").chars().enumerate() {
            if code != '-' {
                names.push((format!("{parent}.{i}"), code));
            }
        }
    }
    assert!(names.len() > 30_000);
    let mut wrong = Vec::new();
    for (name, reference) in &names {
        let oid: Oid = name.parse().expect("oid");
        let arcs = oid.arcs();
        let ours = if store.find(arcs).is_some() {
            'V'
        } else if store.is_known_object(arcs, persona.errors.missing.infer_from_instances) {
            'I'
        } else {
            'O'
        };
        if ours != *reference {
            wrong.push((name.clone(), *reference, ours));
        }
    }
    // Two instances of an interface that came and went during the capture.
    let transient = [
        ("1.3.6.1.2.1.28.2.1.4.1.26".to_owned(), 'I', 'V'),
        ("1.3.6.1.2.1.28.2.1.7.1.26".to_owned(), 'I', 'V'),
    ];
    wrong.retain(|w| !transient.contains(w));
    assert!(
        wrong.is_empty(),
        "{} of {} names: {:?}",
        wrong.len(),
        names.len(),
        wrong.get(..wrong.len().min(10))
    );
}

/// usmUserTable is indexed by the engine id: an operator who gives the decoy its own
/// must not find the captured one there.
#[test]
fn the_user_table_follows_the_engine_id() {
    let tree = tree();
    let mut persona = replay_persona();
    let v3 = persona.v3.as_mut().expect("v3");
    v3.engine_id = EngineIdDesc::Literal {
        hex: "80001f888001020304050607".to_owned(),
    };
    let mut h = Harness::with(persona, &tree);
    let reply = h
        .ask(&community_msg(
            1,
            b"monitor",
            &pdu(
                0xA1,
                7,
                0,
                0,
                &[(oid("1.3.6.1.6.3.15.1.2.2.1.3"), Value::Null)],
            ),
        ))
        .expect("answer");
    let reply = whole(&reply).expect("BER");
    let names = dotted(&arcs(&reply.kids[2].kids[3].kids[0].kids[0].content));
    assert!(
        names.starts_with("1.3.6.1.6.3.15.1.2.2.1.3.12.128.0.31.136.128.1.2.3.4.5.6.7."),
        "{names}"
    );
}

/// The engine id of a deployed decoy is not the captured one. The rules of `writes` that name
/// instances of usmUserTable must follow it, as the tree does: a set of a user under the new id
/// is answered as the reference answered the same set under its own.
#[test]
fn sets_of_the_user_table_follow_the_engine_id() {
    const USM: &str = "1.3.6.1.6.3.15.1.2.2.1.";
    let captured = tree().engine_id.expect("recorded engine id");
    let new = "80001f888001020304050607";
    let index = |id: &str| {
        let id = hex::decode(id).expect("hex");
        std::iter::once(id.len() as u32)
            .chain(id.iter().map(|&b| u32::from(b)))
            .collect::<Vec<_>>()
    };
    let (from, to) = (dotted(&index(&captured)), dotted(&index(new)));
    let mut survey: Survey = serde_json::from_str(&read("set_survey.json")).expect("survey");
    survey.spin.clear();
    let mut renamed = 0;
    for group in &mut survey.groups {
        group.instances.retain(|(name, _)| name.starts_with(USM));
        for (name, _) in &mut group.instances {
            if name.contains(&format!(".{from}.")) {
                *name = name.replace(&format!(".{from}."), &format!(".{to}."));
                renamed += 1;
            }
        }
    }
    assert!(
        renamed >= 40,
        "only {renamed} instances of the captured users"
    );
    let mut persona = replay_persona();
    persona.v3.as_mut().expect("v3").engine_id = EngineIdDesc::Literal {
        hex: new.to_owned(),
    };
    let (wrong, sent) = replay_survey(persona, &survey);
    println!(
        "{sent} sets of usmUserTable, {} answered otherwise",
        wrong.len()
    );
    assert!(sent > 500, "fixture is incomplete");
    let unexpected: Vec<&String> = wrong
        .iter()
        .filter(|w| {
            !SURVEY_DIVERGENCES
                .iter()
                .any(|(o, p, _)| w.starts_with(&format!("{o} {p}:")))
        })
        .collect();
    assert!(
        unexpected.is_empty(),
        "{} of {sent} sets differ: {:#?}",
        unexpected.len(),
        unexpected.get(..unexpected.len().min(12))
    );
}

/// The captured persona switches on behaviour the invented ones leave off: damaged copies
/// of the captured requests must not make it panic, and with its own reflection cap every
/// answer stays within it.
#[test]
fn damaged_captured_requests_never_panic_or_exceed_the_cap() {
    let f = fixture();
    let requests: Vec<(f64, Vec<u8>)> = f
        .first
        .iter()
        .filter_map(|x| Some((x.t, x.req.as_ref()?.bytes())))
        .collect();
    let mut persona = SnmpPersona::from_yaml(&read("persona.yaml")).expect("persona");
    persona.timing.response = DelayDesc::Fixed { us: 0 };
    persona.safety.rate.per_source.burst = 1_000_000;
    persona.safety.rate.global.burst = 1_000_000;
    let cap = persona.safety.amplification.clone();
    let env = Arc::new(TestEnv::new(f.start as u64, 7));
    let harness = RefCell::new(Harness::with_env(persona, &tree(), env));
    // Mostly replaced octets: an insertion or a deletion breaks a length and ends the
    // message in the decoder, a replaced octet often gets further.
    let kind = prop_oneof![5 => Just(0u8), 1 => Just(1u8), 1 => Just(2u8), 1 => Just(3u8)];
    let edits = proptest::collection::vec((any::<prop::sample::Index>(), any::<u8>(), kind), 0..6);
    let strategy = (any::<prop::sample::Index>(), edits, any::<bool>());
    let answers = RefCell::new(0usize);
    TestRunner::new(Config {
        cases: 3000,
        failure_persistence: None,
        ..Config::default()
    })
    .run(&strategy, |(which, edits, stream)| {
        let (t, mut bytes) = requests[which.index(requests.len())].clone();
        for (at, byte, kind) in edits {
            if bytes.is_empty() {
                break;
            }
            let i = at.index(bytes.len());
            match kind {
                0 => bytes[i] = byte,
                1 => bytes.insert(i, byte),
                2 => {
                    bytes.remove(i);
                }
                _ => bytes.truncate(i),
            }
        }
        let mut h = harness.borrow_mut();
        let now = Duration::from_secs_f64(t.max(0.0));
        let limit = ((cap.max_factor * bytes.len() as f64) as usize).max(cap.allowance_bytes);
        let out = if stream {
            h.agent
                .handle_stream_message(now, peer(), local(), &bytes)
                .0
        } else {
            h.agent.handle_datagram(now, peer(), local(), &bytes)
        };
        *answers.borrow_mut() += out.len();
        for o in out {
            prop_assert!(stream || o.payload.len() <= limit, "{}", o.payload.len());
        }
        Ok(())
    })
    .expect("no case fails");
    assert!(
        *answers.borrow() > 500,
        "the cases must reach the answering code"
    );
}

/// The replay is only worth something if a decoy that behaves differently fails it: each
/// of these single changes to the captured persona must be noticed.
#[test]
fn the_replay_notices_each_changed_behaviour() {
    let f = fixture();
    let changes: [Change; 24] = [
        ("v1 error index", |p| {
            p.errors.v1_error_index = V1ErrorIndex::First
        }),
        ("bulk end test", |p| {
            p.errors.bulk.stop_ignores_last_repeater = false
        }),
        ("repeater budget", |p| {
            p.errors.bulk.max_repeater_varbinds = Some(90)
        }),
        ("oversize silence", |p| {
            p.errors.too_big.community_overflow = Overflow::TooBig
        }),
        ("null set", |p| p.errors.null_set_value = None),
        ("empty set", |p| p.writes.empty_set_succeeds = false),
        ("printable names", |p| p.writes.constraints.clear()),
        ("row defaults", |p| {
            for r in &mut p.writes.rows {
                r.columns.iter_mut().for_each(|c| c.default = None);
            }
        }),
        ("class counting", |p| {
            p.v3.as_mut().unwrap().count_unreportable_classes = false;
        }),
        ("context engine echo", |p| {
            p.v3.as_mut().unwrap().echo_context_engine_id = false;
        }),
        ("reports without the flag", |p| {
            p.v3.as_mut().unwrap().reports.ignore_reportable_flag = false;
        }),
        ("wrong key report", |p| {
            p.v3.as_mut().unwrap().reports.garbled_plaintext = None;
        }),
        ("header ranges", |p| {
            p.v3.as_mut().unwrap().enforce_header_ranges = false
        }),
        ("time window", |p| {
            p.v3.as_mut().unwrap().time_window_secs = 155
        }),
        ("msgMaxSize on a stream", |p| {
            p.v3.as_mut().unwrap().stream_max_message_size = None
        }),
        ("request variables counted", |p| {
            p.counting.request_vars_when_answered = false
        }),
        ("reports counted as sent", |p| {
            p.counting.reports_not_counted_out = false
        }),
        ("unexpected PDUs counted", |p| {
            p.counting.unexpected_pdus_are_unknown_handlers = false
        }),
        ("other value types", |p| p.decoding.other_value_types = None),
        ("v3 header", |p| p.decoding.v3.closed_header = false),
        ("user name bound", |p| p.decoding.v3.max_user_name = None),
        ("order of v3 checks", |p| {
            p.decoding.v3.scoped_after_security = false
        }),
        ("salt length first", |p| {
            p.v3.as_mut().unwrap().reports.priv_params_length_first = false
        }),
        ("long lengths on a stream", |p| {
            p.safety.stream.max_length_octets = None
        }),
    ];
    // Unchanged, nothing differs: otherwise every change below would look noticed.
    let (bad, _) = replay(replay_persona(), f.start, &f.first);
    assert!(bad.is_empty(), "the captured persona differs: {bad:?}");
    for (what, change) in changes {
        let mut p = replay_persona();
        change(&mut p);
        let (bad, _) = replay(p, f.start, &f.first);
        assert!(!bad.is_empty(), "changing the {what} went unnoticed");
    }
}
