//! What the node keeps in its state store (here a key-value store given to the node): the
//! twin-first qualification memory, where a store that does not answer delays no event and
//! loses none and what an actor showed is known again after a restart of the node; and the
//! variables of a WASM handler that changes them and returns no response.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use base64::Engine as _;
use bytes::Bytes;
use ed25519_dalek::{Signer as _, SigningKey};
use futures::stream::BoxStream;
use parking_lot::Mutex;
use rsh_base::{Env, SystemEnv};
use rsh_bus::{BusError, KvEntry, KvEvent, KvStore};
use rsh_core::fleet::Decoy;
use rsh_farm::config::{BundleLocation, NodeConfig};
use rsh_farm::node::{Node, NodeOptions};
use rsh_profile::{
    HandlerValue, LoadOptions, ScopeKey, StateKey, build_manifest, manifest_yaml, read_dir_files,
};
use rsh_recorder::{MemorySink, ObjectSink};
use rsh_script::abi;
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::common::*;
use crate::twin::{POOL, pool_spec, twin_server, twins_section};

/// A key-value store that can stop answering, as a bus that is away does, for every key or
/// for one, and whose writes can be slow.
#[derive(Default)]
struct Kv {
    map: Mutex<HashMap<String, (u64, Bytes)>>,
    revision: AtomicU64,
    away: AtomicBool,
    /// When set, only this key is away.
    only: Mutex<Option<String>>,
    write_delay_ms: AtomicU64,
    /// Reads that were not answered.
    unanswered: AtomicU64,
}

impl Kv {
    /// The request timeout of rsh-bus (5 s), then the error it gives, when `key` is away.
    async fn answer(&self, key: &str) -> Result<(), BusError> {
        let this_one = self.only.lock().as_deref().is_none_or(|only| only == key);
        if this_one && self.away.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_secs(5)).await;
            return Err(BusError::Timeout("the store is away".into()));
        }
        Ok(())
    }

    async fn slow_write(&self) {
        let ms = self.write_delay_ms.load(Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(ms)).await;
    }

    fn store(&self, key: &str, value: Bytes) -> u64 {
        let revision = self.revision.fetch_add(1, Ordering::SeqCst) + 1;
        self.map.lock().insert(key.into(), (revision, value));
        revision
    }

    fn is_empty(&self) -> bool {
        self.map.lock().is_empty()
    }

    fn values(&self) -> Vec<Bytes> {
        self.map.lock().values().map(|(_, v)| v.clone()).collect()
    }
}

#[async_trait::async_trait]
impl KvStore for Kv {
    async fn get(&self, key: &str) -> Result<Option<KvEntry>, BusError> {
        let this_one = self.only.lock().as_deref().is_none_or(|only| only == key);
        if this_one && self.away.load(Ordering::SeqCst) {
            self.unanswered.fetch_add(1, Ordering::SeqCst);
        }
        self.answer(key).await?;
        Ok(self.map.lock().get(key).map(|(revision, value)| KvEntry {
            key: key.into(),
            value: value.clone(),
            revision: *revision,
        }))
    }

    async fn put(&self, key: &str, value: Bytes, _ttl: Option<Duration>) -> Result<u64, BusError> {
        self.answer(key).await?;
        self.slow_write().await;
        Ok(self.store(key, value))
    }

    async fn compare_and_set(
        &self,
        key: &str,
        value: Bytes,
        expected: Option<u64>,
        _ttl: Option<Duration>,
    ) -> Result<u64, BusError> {
        self.answer(key).await?;
        self.slow_write().await;
        if self.map.lock().get(key).map(|e| e.0) != expected {
            return Err(BusError::KvConflict(key.into()));
        }
        Ok(self.store(key, value))
    }

    async fn delete(&self, key: &str) -> Result<(), BusError> {
        self.answer(key).await?;
        self.map.lock().remove(key);
        Ok(())
    }

    async fn watch(
        &self,
        _pattern: &str,
    ) -> Result<BoxStream<'static, Result<KvEvent, BusError>>, BusError> {
        Err(BusError::Unsupported("watch".into()))
    }
}

/// A node over `kv` with the decoys `decoys` builds, after `configure` (which is given a
/// directory of the node).
async fn farm(
    kv: Arc<Kv>,
    configure: impl FnOnce(&mut NodeConfig, &Path),
    decoys: impl FnOnce(&Fleet) -> Vec<Decoy>,
) -> Farm {
    let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let mut fleet = Fleet::new();
    fleet.twin_pools = vec![pool_spec()];
    let mut config = base_config(dir.path(), &fleet);
    configure(&mut config, dir.path());
    let state_file = dir.path().join("desired.json");
    let decoys = decoys(&fleet);
    fleet.write(&state_file, &fleet.state(1, decoys));
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let publisher = Arc::new(TestPublisher::default());
    let sink = Arc::new(MemorySink::new());
    let mut options = NodeOptions::new(env);
    options.publisher = Some(publisher.clone());
    options.object_sink = Some(sink.clone() as Arc<dyn ObjectSink>);
    options.kv = Some(kv);
    let node = Node::start(config, options)
        .await
        .unwrap_or_else(|e| panic!("node start: {e}"));
    Farm {
        node: Some(node),
        publisher,
        sink,
        fleet,
        dir,
        state_file,
        generation: 1,
    }
}

/// Twins served by the in-memory driver at `twin`, under the node rules `rules` (`None`:
/// those of [`twins_section`]).
fn twins(twin: std::net::SocketAddr, rules: Option<&Value>) -> rsh_farm::config::TwinsSection {
    let mut section = twins_section(twin);
    if let Some(rules) = rules {
        section.node_rules =
            serde_json::from_value(rules.clone()).unwrap_or_else(|e| panic!("{e}"));
    }
    section
}

fn with_twins(mut d: Decoy) -> Decoy {
    d.twin_policy.enabled = true;
    d.twin_policy.pool = Some(POOL.into());
    d
}

fn close_reasons(events: &[Value]) -> Vec<&str> {
    summaries(events)
        .iter()
        .filter_map(|e| e.pointer("/rshoney/connection/close_reason")?.as_str())
        .collect()
}

async fn get_favicon(s: &mut TcpStream) {
    s.write_all(&get_request("/favicon.ico"))
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(read_response(s).await, golden("favicon.http"));
}

/// `n` requests on one connection, then the connection is closed by the client.
async fn favicons(farm: &Farm, n: usize) {
    let mut s = TcpStream::connect(farm.http_addr())
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    for _ in 0..n {
        get_favicon(&mut s).await;
    }
}

const REQUESTS: usize = 20;
/// Far above what publishing takes, far below the 2 s a store read may take for each event.
const PROMPT: Duration = Duration::from_secs(8);

/// Where the store keeps what the test's actor (127.0.0.1) showed on `decoy`.
fn memory_key(decoy: &str) -> String {
    let key = StateKey {
        decoy: decoy.into(),
        profile: String::new(),
        scope: ScopeKey::Actor("127.0.0.1".into()),
        name: "farm/twin-first".into(),
    };
    let raw = serde_json::to_vec(&key).unwrap_or_else(|e| panic!("{e}"));
    format!("st.{}", hex::encode(Sha256::digest(&raw)))
}

/// Every event of a decoy with twins reaches the publisher as fast with a state store that
/// does not answer for the actor's memory as without twins, and none is missing after the
/// node stops. (The HTTP profile keeps its counters there too: they stay answered, the
/// decoy could not serve without them.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_state_store_that_does_not_answer_delays_no_event() {
    let twin = twin_server().await;
    for twins in [false, true] {
        let kv = Arc::new(Kv::default());
        let section = self::twins(twin.addr, None);
        let mut farm = farm(
            kv.clone(),
            |c, _| c.twins = Some(section),
            |f| {
                let d = f.decoy();
                vec![if twins { with_twins(d) } else { d }]
            },
        )
        .await;
        *kv.only.lock() = Some(memory_key(&farm.fleet.decoy.to_string()));
        kv.away.store(true, Ordering::SeqCst);

        println!("twins={twins}: serving with the store away");
        let started = Instant::now();
        favicons(&farm, REQUESTS).await;
        farm.wait_for("the request events", |v| {
            of_dataset(v, "rshoney.http").len() >= REQUESTS && !summaries(v).is_empty()
        })
        .await;
        assert!(
            started.elapsed() < PROMPT,
            "twins={twins}: {:?} for {REQUESTS} events",
            started.elapsed()
        );

        // A second session, and the node stops as soon as the client has gone.
        favicons(&farm, REQUESTS).await;
        farm.stop().await;
        let events = farm.event_values();
        assert_events_valid(&events);
        assert_eq!(
            of_dataset(&events, "rshoney.http").len(),
            2 * REQUESTS,
            "twins={twins}"
        );
        assert_eq!(
            close_reasons(&events),
            ["client_closed", "client_closed"],
            "twins={twins}"
        );
        assert_eq!(
            kv.unanswered.load(Ordering::SeqCst) > 0,
            twins,
            "the memory was not asked for: the test shows nothing"
        );
    }
}

/// The same for a service that publishes one event after another from its own queue.
#[cfg(feature = "svc-redis")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_queue_of_events_is_not_held_up_by_a_state_store_that_does_not_answer() {
    use crate::svc_redis_support::*;

    let twin = twin_server().await;
    let kv = Arc::new(Kv::default());
    let section = twins(twin.addr, None);
    let mut farm = farm(
        kv.clone(),
        |c, _| {
            configure_redis(c, Some(ALPHA_SERVICE));
            c.twins = Some(section);
        },
        |f| {
            vec![with_twins(f.decoy_with(
                &f.decoy,
                DECOY_IP,
                vec![redis_surface()],
            ))]
        },
    )
    .await;
    kv.away.store(true, Ordering::SeqCst);
    let addr = farm.addr(DECOY_IP, REDIS_PORT);
    let mut c = Resp::new(
        TcpStream::connect(addr)
            .await
            .unwrap_or_else(|e| panic!("{e}")),
    );
    assert_eq!(text(&c.cmd(&["AUTH", HONEY.0, HONEY.1]).await), "OK");
    for i in 0..REQUESTS {
        let _ = c.cmd(&["ECHO", &i.to_string()]).await;
    }
    let replied = Instant::now();
    farm.wait_for("the command events", |v| {
        db_commands(v, "ECHO").len() >= REQUESTS
    })
    .await;
    assert!(replied.elapsed() < PROMPT, "{:?}", replied.elapsed());
    drop(c);
    // The session itself waits for the store as it ends, to save the actor's keys there.
    for _ in 0..800 {
        if !summaries(&farm.event_values()).is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    farm.stop().await;
    let events = farm.event_values();
    assert_events_valid(&events);
    assert_eq!(db_commands(&events, "ECHO").len(), REQUESTS);
    assert_eq!(close_reasons(&events), ["client_closed"]);
    assert!(kv.unanswered.load(Ordering::SeqCst) > 0);
}

/// What an actor showed on one node is known to the next one over the same state store: its
/// miss goes to the twin. Without that memory it does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_an_actor_showed_is_known_again_after_a_restart() {
    let twin = twin_server().await;
    // Only a honey login qualifies.
    let rules = serde_json::json!([{
        "name": "honey-login",
        "effect": "grant",
        "when": { "honey_credential_used": true },
    }]);
    let shared = Arc::new(Kv::default());
    // The memory is still being written when the node stops.
    shared.write_delay_ms.store(500, Ordering::SeqCst);
    let id = Fleet::new().decoy().id;
    let start = async |kv: Arc<Kv>| {
        let section = twins(twin.addr, Some(&rules));
        farm(
            kv,
            |c, _| c.twins = Some(section),
            |f| {
                let mut d = with_twins(f.decoy());
                d.id = id;
                vec![d]
            },
        )
        .await
    };

    let mut first = start(shared.clone()).await;
    let mut s = TcpStream::connect(first.http_addr())
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let basic = base64::engine::general_purpose::STANDARD.encode("admin:correct-horse");
    let login = format!(
        "GET /favicon.ico HTTP/1.1\r\nHost: {HOST}\r\nAuthorization: Basic {basic}\r\n\r\n"
    );
    s.write_all(login.as_bytes())
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let _ = read_response(&mut s).await;
    drop(s);
    let events = first.wait_summaries(1).await;
    let accepted = of_dataset(&events, "rshoney.credential").iter().any(|e| {
        e.pointer("/rshoney/credential/result")
            .and_then(Value::as_str)
            == Some("accepted")
    });
    assert!(accepted, "{events:?}");
    first.stop().await;
    assert!(
        !shared.is_empty(),
        "the memory was not written before the stop"
    );

    for (kv, expected) in [(shared.clone(), true), (Arc::new(Kv::default()), false)] {
        let mut next = start(kv).await;
        let mut s = TcpStream::connect(next.http_addr())
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        s.write_all(&get_request("/api/nope"))
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        let mut answer = vec![0u8; 4096];
        let n = tokio::time::timeout(Duration::from_secs(10), s.read(&mut answer))
            .await
            .unwrap_or_else(|_| panic!("no answer"))
            .unwrap_or_else(|e| panic!("{e}"));
        let answer = String::from_utf8_lossy(&answer[..n]).into_owned();
        assert_eq!(answer.ends_with("twin:/api/nope"), expected, "{answer}");
        drop(s);
        next.stop().await;
    }
}

/// Unsigned LEB128.
fn uleb(mut n: u64, out: &mut Vec<u8>) {
    loop {
        let byte = (n & 0x7f) as u8;
        n >>= 7;
        if n == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

/// Signed LEB128.
fn sleb(mut n: i64, out: &mut Vec<u8>) {
    loop {
        let byte = (n & 0x7f) as u8;
        n >>= 7;
        if (n == 0 && byte & 0x40 == 0) || (n == -1 && byte & 0x40 != 0) {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

fn bytes_of(data: &[u8], out: &mut Vec<u8>) {
    uleb(data.len() as u64, out);
    out.extend_from_slice(data);
}

/// A WASM handler module answering every call with `result`, whatever it is given: the ABI's
/// four exports over two constant data segments.
fn module(manifest: &[u8], result: &[u8]) -> Vec<u8> {
    const MANIFEST_AT: i64 = 1024;
    const RESULT_AT: i64 = 8192;
    const INPUT_AT: i64 = 65536;
    let mut wasm = b"\0asm\x01\0\0\0".to_vec();
    let mut section = |id: u8, body: &[u8]| {
        wasm.push(id);
        bytes_of(body, &mut wasm);
    };
    // Types: (i32) -> i32, () -> i64, (i32, i32) -> i64; one function of each.
    section(
        1,
        &[
            3, 0x60, 1, 0x7f, 1, 0x7f, 0x60, 0, 1, 0x7e, 0x60, 2, 0x7f, 0x7f, 1, 0x7e,
        ],
    );
    section(3, &[3, 0, 1, 2]);
    section(5, &[1, 0, 2]);
    let mut exports = vec![4];
    for (name, kind, index) in [
        ("memory", 2, 0),
        ("rsh_alloc", 0, 0),
        ("rsh_describe", 0, 1),
        ("rsh_invoke", 0, 2),
    ] {
        bytes_of(name.as_bytes(), &mut exports);
        exports.extend([kind, index]);
    }
    section(7, &exports);
    // Each function returns a constant: i32.const (0x41) or i64.const (0x42), end.
    let packed = |at: i64, len: usize| (at << 32) | len as i64;
    let mut code = vec![3];
    for (op, value) in [
        (0x41, INPUT_AT),
        (0x42, packed(MANIFEST_AT, manifest.len())),
        (0x42, packed(RESULT_AT, result.len())),
    ] {
        let mut body = vec![0, op];
        sleb(value, &mut body);
        body.push(0x0b);
        bytes_of(&body, &mut code);
    }
    section(10, &code);
    let mut data = vec![2];
    for (at, bytes) in [(MANIFEST_AT, manifest), (RESULT_AT, result)] {
        data.extend([0, 0x41]);
        sleb(at, &mut data);
        data.push(0x0b);
        bytes_of(bytes, &mut data);
    }
    section(11, &data);
    wasm
}

/// The `diag` handler changing a session and an actor variable and returning no response.
fn silent_handler() -> Vec<u8> {
    let add = |scope, key: &str| abi::StateMutation {
        scope,
        key: key.into(),
        op: abi::StateOp::Add(1),
    };
    let reply = abi::Reply {
        mutations: vec![
            add(abi::Scope::Session, "hits"),
            add(abi::Scope::Actor, "seen"),
        ],
        ..abi::Reply::default()
    };
    let result =
        abi::encode_result(&abi::HandlerResult::Respond(reply)).unwrap_or_else(|e| panic!("{e}"));
    let manifest = abi::encode_manifest(&abi::Manifest {
        sdk_version: "test".into(),
        handlers: vec!["diag".into()],
    })
    .unwrap_or_else(|e| panic!("{e}"));
    module(&manifest, &result)
}

/// The id of the key the bundle below is signed with: the node runs the modules of signed
/// releases only.
const RELEASE_KEY: &str = "release-test";

/// The illustrative bundle with [`silent_handler`] as its `diag` module, written to `dir`
/// and signed by `key`.
fn bundle_with_silent_handler(dir: &Path, key: &SigningKey) -> std::path::PathBuf {
    let mut files =
        read_dir_files(&bundle_dir(), &LoadOptions::default()).unwrap_or_else(|e| panic!("{e}"));
    files.remove("manifest.yaml");
    files.remove("signature.yaml");
    files.insert("handlers/diag.wasm".into(), silent_handler().into());
    let manifest = manifest_yaml(&build_manifest(&files));
    let signature =
        base64::engine::general_purpose::STANDARD.encode(key.sign(manifest.as_bytes()).to_bytes());
    files.insert("manifest.yaml".into(), manifest.into_bytes().into());
    files.insert(
        "signature.yaml".into(),
        format!("algorithm: ed25519\nkey_id: {RELEASE_KEY}\nsignature: {signature}\n")
            .into_bytes()
            .into(),
    );
    let out = dir.join("bundle");
    for (path, bytes) in files {
        let path = out.join(path);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap_or_else(|e| panic!("{e}"));
        }
        std::fs::write(path, bytes).unwrap_or_else(|e| panic!("{e}"));
    }
    out
}

/// A handler that changes its variables and returns no response: the changes are saved, over
/// what it read, and the request's event says so.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_state_a_handler_without_a_response_changes_is_kept() {
    let kv = Arc::new(Kv::default());
    let mut farm = farm(
        kv.clone(),
        |c, dir| {
            let key = SigningKey::from_bytes(&[42; 32]);
            let bundle = bundle_with_silent_handler(dir, &key);
            c.catalog.require_bundle_signature = true;
            c.catalog.bundle_keys.insert(
                RELEASE_KEY.into(),
                hex::encode(key.verifying_key().to_bytes()),
            );
            c.catalog
                .bundles
                .insert(PROFILE.into(), BundleLocation::Path(bundle));
        },
        |f| vec![f.decoy()],
    )
    .await;
    let mut s = TcpStream::connect(farm.http_addr())
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    for _ in 0..3 {
        s.write_all(&post_form("/api/diagnostics", "a=b"))
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        let answer = read_response(&mut s).await;
        assert!(!answer.is_empty(), "no degraded answer");
    }
    drop(s);
    let events = farm.wait_summaries(1).await;
    assert_events_valid(&events);
    let kept: Vec<_> = of_dataset(&events, "rshoney.http")
        .iter()
        .map(|e| {
            e.pointer("/rshoney/response/handler_state")
                .and_then(Value::as_str)
        })
        .collect();
    assert_eq!(kept, [Some("kept"); 3], "{events:?}");
    let stored: Vec<BTreeMap<String, HandlerValue>> = kv
        .values()
        .iter()
        .filter_map(|v| serde_json::from_slice(v).ok())
        .collect();
    for name in ["hits", "seen"] {
        let expected = BTreeMap::from([(name.to_owned(), HandlerValue::Int(3))]);
        assert!(stored.contains(&expected), "{name}: {stored:?}");
    }
    farm.stop().await;
}
