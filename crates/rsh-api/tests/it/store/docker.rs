//! The adapters on real stores, in throwaway containers: PostgreSQL and RustFS (S3) by
//! default, ClickHouse when `RSH_API_DOCKER_CLICKHOUSE=1` (it needs about 1 GB of memory).
//!
//! Containers are named `rsh-api-*`, publish one ephemeral loopback port, use only images
//! already present (pinned like `deploy/dev/compose.yaml`; tests never pull) and are removed on
//! drop, also on panic. Every test skips with a message when Docker or an image is missing, or
//! when `RSH_API_SKIP_DOCKER` is set.

use super::common;
use rsh_api::modules::sharing::taxii::TaxiiMount;

use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use common::{Harness, relaxed};
use http::{Method, StatusCode};
use rsh_api::backend::objects::{Bucket, Buckets};
use rsh_api::backend::{BackendLimits, StoreBackend};
use rsh_api::modules::sessions::model::{MemorySessionStore, SessionStore, record_from_events};
use rsh_base::{Env, SystemEnv, TestEnv};
use rsh_core::{SessionId, Timestamp, TransactionId};
use rsh_store::config::{ClickHouseConfig, PostgresConfig, QueryLimits, S3Config};
use rsh_store::events::{EventStore, MemoryEventStore};
use rsh_store::objects::{ObjectKind, S3ObjectStore};
use rsh_store::state::model::{ApiKey, Setting};
use rsh_store::state::{PgStateStore, StateStore};
use rsh_store::{RetentionPolicy, Secret};
use serde_json::json;

use super::adapters::{Ev, QUERIES, event_of, ids, query, rows};

/// Images by digest only (the same content as the tags pinned in `deploy/dev/compose.yaml`:
/// postgres 18.7-alpine, rustfs 1.0.7, clickhouse-server 26.8.65.19-alpine), so a local copy
/// tagged differently is found.
pub(crate) const POSTGRES_IMAGE: &str =
    "postgres@sha256:160c9d77c84f677c94b26bd4756374f9e5a482a2d225b727776e4d8ad864bf58";
pub(crate) const RUSTFS_IMAGE: &str =
    "rustfs/rustfs@sha256:69bd3c4d8d79b74723bfd68c9fbd9085155d4d4b44a5a136d87502f3075cc68c";
pub(crate) const CLICKHOUSE_IMAGE: &str = "clickhouse/clickhouse-server@sha256:50ed04185e5da1dde9199083a0056475842a552b92e877752330858bc7b92600";

pub(crate) const PASSWORD: &str = "rsh-api-test";
pub(crate) const S3_ACCESS: &str = "rsh-api-access";
pub(crate) const S3_SECRET: &str = "rsh-api-secret-key";

/// A running container, removed on drop.
pub(crate) struct Container {
    pub(crate) name: String,
    pub(crate) port: u16,
}

impl Container {
    /// Runs `args` inside the container; stdout on success.
    pub(crate) fn exec(&self, args: &[&str]) -> Option<String> {
        let out = Command::new("docker")
            .arg("exec")
            .arg(&self.name)
            .args(args)
            .output()
            .ok()?;
        out.status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
    }
}

/// Held by every test of this binary that starts containers: one stack at a time.
pub(crate) fn stack_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

/// Whether `image` is present locally (no message).
pub(crate) fn present(image: &str) -> bool {
    quiet(&["image", "inspect", image])
}

/// Whether Docker answers and `image` is present locally (tests never pull), with the reason
/// on stderr when not.
pub(crate) fn available(image: &str) -> bool {
    if std::env::var_os("RSH_API_SKIP_DOCKER").is_some() {
        eprintln!("skipping: RSH_API_SKIP_DOCKER is set");
        return false;
    }
    if !quiet(&["info", "--format", "{{.ServerVersion}}"]) {
        eprintln!("skipping: docker is not available");
        return false;
    }
    if !quiet(&["image", "inspect", image]) {
        eprintln!("skipping: image {image} is not present locally (tests do not pull)");
        return false;
    }
    true
}

impl Drop for Container {
    fn drop(&mut self) {
        let _ = Command::new("docker")
            .args(["rm", "-f", "-v", &self.name])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

fn quiet(args: &[&str]) -> bool {
    Command::new("docker")
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Starts `image` as `rsh-api-<suffix>-<pid>`, or `None` with the reason on stderr.
pub(crate) fn start(
    suffix: &str,
    image: &str,
    env: &[(&str, &str)],
    extra: &[&str],
    port: u16,
) -> Option<Container> {
    start_with(suffix, image, env, extra, &[], port)
}

/// [`start`] with arguments after the image (the container's command).
pub(crate) fn start_with(
    suffix: &str,
    image: &str,
    env: &[(&str, &str)],
    extra: &[&str],
    cmd: &[&str],
    port: u16,
) -> Option<Container> {
    if !available(image) {
        return None;
    }
    let name = format!("rsh-api-{suffix}-{}", std::process::id());
    let _ = quiet(&["rm", "-f", "-v", &name]);
    let mut args: Vec<String> = vec![
        "run".into(),
        "-d".into(),
        "--rm".into(),
        "--name".into(),
        name.clone(),
        "-p".into(),
        format!("127.0.0.1::{port}"),
    ];
    for (k, v) in env {
        args.push("-e".into());
        args.push(format!("{k}={v}"));
    }
    args.extend(extra.iter().map(|s| (*s).to_owned()));
    args.push(image.into());
    args.extend(cmd.iter().map(|s| (*s).to_owned()));
    let out = Command::new("docker").args(&args).output().ok()?;
    if !out.status.success() {
        eprintln!(
            "skipping: docker run failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        return None;
    }
    let mut c = Container {
        name: name.clone(),
        port: 0,
    };
    let out = Command::new("docker")
        .args(["port", &name, &format!("{port}/tcp")])
        .output()
        .ok()?;
    c.port = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| l.rsplit(':').next())
        .find_map(|p| p.trim().parse().ok())?;
    Some(c)
}

pub(crate) async fn wait_until<F, Fut>(timeout: Duration, mut check: F) -> bool
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let start = Instant::now();
    while start.elapsed() < timeout {
        if check().await {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    false
}

pub(crate) fn logs(c: &Container) -> String {
    Command::new("docker")
        .args(["logs", "--tail", "40", &c.name])
        .output()
        .map(|o| {
            format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            )
        })
        .unwrap_or_default()
}

fn s3_config(port: u16) -> S3Config {
    S3Config {
        endpoint: format!("http://127.0.0.1:{port}"),
        access_key_id: S3_ACCESS.into(),
        secret_access_key: Secret::new(S3_SECRET),
        request_timeout_ms: 30_000,
        ..S3Config::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn postgres_and_rustfs() {
    let _one = stack_lock().lock().await;
    let Some(pg) = start(
        "pg",
        POSTGRES_IMAGE,
        &[
            ("POSTGRES_USER", "rsh"),
            ("POSTGRES_PASSWORD", PASSWORD),
            ("POSTGRES_DB", "rsh"),
        ],
        &["--memory", "384m"],
        5432,
    ) else {
        return;
    };
    let Some(s3) = start(
        "s3",
        RUSTFS_IMAGE,
        &[
            ("RUSTFS_ACCESS_KEY", S3_ACCESS),
            ("RUSTFS_SECRET_KEY", S3_SECRET),
            ("RUSTFS_REGION", "us-east-1"),
            ("RUSTFS_VOLUMES", "/data"),
            ("RUSTFS_ADDRESS", "0.0.0.0:9000"),
            ("RUSTFS_CONSOLE_ENABLE", "false"),
            ("RUSTFS_OBS_LOGGER_LEVEL", "warn"),
        ],
        &["--memory", "512m", "-v", "/data"],
        9000,
    ) else {
        return;
    };
    // PostgreSQL: migrated, then connected.
    let pg_cfg = PostgresConfig {
        url: Secret::new(format!(
            "postgres://rsh:{PASSWORD}@127.0.0.1:{}/rsh?sslmode=disable",
            pg.port
        )),
        max_connections: 4,
        ..PostgresConfig::default()
    };
    let cfg = &pg_cfg;
    let migrated = wait_until(Duration::from_secs(60), || async move {
        rsh_store::state::migrate(cfg).await.is_ok()
    })
    .await;
    assert!(migrated, "postgres did not start:\n{}", logs(&pg));
    let harness_env = Arc::new(TestEnv::new(common::START, 11));
    let state: Arc<dyn StateStore> =
        Arc::new(PgStateStore::connect(&pg_cfg, harness_env.clone()).expect("pg pool"));
    // RustFS: one bucket per kind (signatures need the real clock).
    let sys: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let s3_cfg = s3_config(s3.port);
    let mut stores = Vec::new();
    for kind in [
        ObjectKind::Capture,
        ObjectKind::Artifact,
        ObjectKind::Sample,
        ObjectKind::Profile,
    ] {
        let st = Arc::new(S3ObjectStore::new(&s3_cfg, kind, sys.clone()).expect("s3 store"));
        let probe = st.clone();
        let up = wait_until(Duration::from_secs(60), || {
            let p = probe.clone();
            async move { p.ensure_bucket().await.is_ok() }
        })
        .await;
        assert!(up, "rustfs did not start:\n{}", logs(&s3));
        stores.push(st);
    }
    let b = |i: usize| stores[i].clone() as Arc<dyn Bucket>;
    let buckets = Buckets {
        captures: b(0),
        artifacts: b(1),
        samples: b(2),
        profiles: b(3),
    };
    let limits = QueryLimits::default();
    let events: Arc<dyn EventStore> =
        Arc::new(MemoryEventStore::new(harness_env.clone(), limits, 100_000));
    let backend = Arc::new(StoreBackend::new(
        state,
        events,
        limits,
        buckets,
        harness_env.clone(),
        BackendLimits::default(),
    ));
    let wired = backend.clone();
    let net = super::delivery::network().await;
    let delivery = net.delivery(false);
    let h = Harness::build_on(backend.clone(), relaxed(), move |x| {
        wired
            .install_engines(x)
            .with_delivery(delivery)
            .with_port::<TaxiiMount>(super::feeds::taxii_mount())
    })
    .await;
    super::delivery::round_trip(&h, &net).await;

    // An evidence package: the archive on S3, its job and registration on PostgreSQL, and
    // still there for a second application on the same stores.
    let exported = super::evidence::export_and_download(&h).await;
    let again = backend.clone();
    let second = Harness::build_on(backend.clone(), relaxed(), move |x| {
        again
            .install_engines(x)
            .with_port::<TaxiiMount>(super::feeds::taxii_mount())
    })
    .await;
    super::evidence::still_there(&second, &exported).await;
    super::feeds::round_trip(&h, &second).await;
    super::mod_fleet::templates_survive(&h, &second).await;
    super::mod_detection::a_backtest_is_shared(&h, &second, backend.events().as_ref()).await;
    drop(second);

    // Repositories, projections and revisions on PostgreSQL.
    let ada = h.token("ada", &["admin"]);
    let ann = h.token("ann", &["analyst"]);
    let r = h
        .post(
            "/api/v1/admin/api-keys",
            &ada,
            json!({"name": "soar", "roles": ["viewer"]}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let secret = r.json["token"].as_str().unwrap().to_owned();
    let keys: Vec<ApiKey> = rows(&backend).await;
    assert_eq!(keys.len(), 1);
    // The key authenticates (looked up in the document form, checked against the hash).
    let r = h.get("/api/v1/auth/whoami", &secret).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let body = json!({"name": "n", "operation_id": "searchSessions", "q": "vuln:*"});
    let before = rows::<Setting>(&backend).await.len();
    h.audit.set_failing(true);
    let r = h.post("/api/v1/saved-searches", &ann, body.clone()).await;
    assert_eq!(r.code(), "audit_unavailable", "{}", r.text());
    assert_eq!(
        rows::<Setting>(&backend).await.len(),
        before,
        "nothing written"
    );
    h.audit.set_failing(false);
    let r = h.post("/api/v1/saved-searches", &ann, body).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let id = r.json["id"].as_str().unwrap().to_owned();
    let etag = r.etag();
    let path = format!("/api/v1/saved-searches/{id}");
    let edit = json!({"id": id, "name": "n2", "operation_id": "searchSessions", "q": "vuln:*"});
    let r = h
        .call_with(
            Method::PUT,
            &path,
            Some(&ann),
            Some(edit.clone()),
            &[("if-match", &etag)],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let r = h
        .call_with(
            Method::PUT,
            &path,
            Some(&ann),
            Some(edit),
            &[("if-match", &etag)],
        )
        .await;
    assert_eq!(r.status, StatusCode::PRECONDITION_FAILED, "{}", r.text());

    // The download rule on S3.
    let get = |sha: rsh_core::Sha256Digest| {
        let h = &h;
        let ann = ann.clone();
        async move {
            h.get(&format!("/api/v1/objects/{}", sha.to_hex()), &ann)
                .await
        }
    };
    let body = backend
        .buckets()
        .artifacts
        .put(Bytes::from_static(b"<html><script>x</script>"))
        .await
        .unwrap()
        .sha256;
    assert_eq!(get(body).await.code(), "policy_violation");
    let pcap = backend
        .buckets()
        .captures
        .put(Bytes::from_static(b"\xd4\xc3\xb2\xa1\x02\x00\x04\x00rec"))
        .await
        .unwrap()
        .sha256;
    // No session is known for it, so only who reads clear passwords is given it.
    let r = get(pcap).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text());
    let r = h
        .post(
            "/api/v1/admin/grants",
            &ada,
            json!({"principal": "user:ivy", "permission": "credentials.cleartext", "reason": "INC-3: a capture"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let ivy = h.token("ivy", &["intel"]);
    let r = h
        .get(&format!("/api/v1/objects/{}", pcap.to_hex()), &ivy)
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(r.bytes, b"\xd4\xc3\xb2\xa1\x02\x00\x04\x00rec");

    // Readiness reflects the stores.
    let r = h.call(Method::GET, "/readyz", None, None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());

    // One chain, verified by PostgreSQL's own records; every write audited once.
    let v = backend.audit_log().verify().await.unwrap();
    assert!(v.broken.is_none(), "{:?}", v.broken);
    let recs = backend.audit_log().records().await.unwrap();
    for action in ["createApiKey", "createSavedSearch", "replaceSavedSearch"] {
        let n = recs
            .iter()
            .filter(|r| r.action == action && r.error.is_none())
            .count();
        assert_eq!(n, 1, "{action}");
    }
    drop(h);
    drop(s3);
    drop(pg);
}

/// The open files ClickHouse asks for, as arguments of `docker run`: none where the Docker
/// daemon may not grant that many, and the server then runs with the daemon's own limit.
pub(crate) fn clickhouse_files() -> &'static [&'static str] {
    const FILES: &[&str] = &["--ulimit", "nofile=262144:262144"];
    let probe = format!("rsh-api-ulimit-{}", std::process::id());
    let mut args = vec!["run", "--rm", "--pull", "never", "--name", &probe];
    args.extend_from_slice(FILES);
    args.extend_from_slice(&["--entrypoint", "true", CLICKHOUSE_IMAGE]);
    if quiet(&args) { FILES } else { &[] }
}

/// A ClickHouse server with the events schema, or `None` with the reason on stderr. Its TTL
/// goes by the real clock: `env` must tell the real time. Set `RSH_API_DOCKER_CLICKHOUSE=1`.
pub(crate) async fn clickhouse(
    env: Arc<TestEnv>,
) -> Option<(Container, Arc<rsh_store::events::ClickHouseEventStore>)> {
    if std::env::var("RSH_API_DOCKER_CLICKHOUSE").ok().as_deref() != Some("1") {
        eprintln!("skipping: set RSH_API_DOCKER_CLICKHOUSE=1 (ClickHouse needs about 1 GB)");
        return None;
    }
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
    let dev = format!(
        "{root}/deploy/dev/clickhouse/config.d/rsh-dev.xml:/etc/clickhouse-server/config.d/rsh-dev.xml:ro"
    );
    let mem = format!(
        "{root}/crates/rsh-store/tests/fixtures/clickhouse-test-memory.xml:/etc/clickhouse-server/config.d/zz-rsh-api-test.xml:ro"
    );
    let extra: Vec<&str> = ["--memory", "1g", "-v", &dev, "-v", &mem]
        .into_iter()
        .chain(clickhouse_files().iter().copied())
        .collect();
    let ch = start(
        "ch",
        CLICKHOUSE_IMAGE,
        &[
            ("CLICKHOUSE_DB", "rsh"),
            ("CLICKHOUSE_USER", "rsh"),
            ("CLICKHOUSE_PASSWORD", PASSWORD),
            ("CLICKHOUSE_DEFAULT_ACCESS_MANAGEMENT", "1"),
        ],
        &extra,
        8123,
    )?;
    let cfg = ClickHouseConfig {
        url: format!("http://127.0.0.1:{}", ch.port),
        database: "rsh".into(),
        user: "rsh".into(),
        password: Secret::new(PASSWORD),
        table: "events".into(),
        ..ClickHouseConfig::default()
    };
    let store = Arc::new(
        rsh_store::events::ClickHouseEventStore::new(cfg, RetentionPolicy::default(), env)
            .expect("clickhouse store"),
    );
    let s2 = store.clone();
    let up = wait_until(Duration::from_secs(90), || {
        let s = s2.clone();
        async move { s.ensure_schema().await.is_ok() }
    })
    .await;
    assert!(up, "clickhouse did not start:\n{}", logs(&ch));
    Some((ch, store))
}

/// Runs `query` on the server of [`clickhouse`]; its output.
pub(crate) fn clickhouse_query(ch: &Container, query: &str) -> String {
    ch.exec(&[
        "clickhouse-client",
        "--user",
        "rsh",
        "--password",
        PASSWORD,
        "--multiquery",
        "--query",
        query,
    ])
    .unwrap_or_else(|| panic!("{query}: refused"))
    .trim()
    .to_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn clickhouse_session_search() {
    let _one = stack_lock().lock().await;
    let now = rsh_base::unix_seconds(&SystemEnv::new());
    let env = Arc::new(TestEnv::new(now, 21));
    let Some((ch, store)) = clickhouse(env.clone()).await else {
        return;
    };
    let limits = QueryLimits::default();
    let events: Arc<dyn EventStore> = store;
    // A fixed population covering every predicate of the query list.
    let memory = MemorySessionStore::default();
    let pool = |i: usize| Ev {
        after_secs: (i as u64 * 37) % 3000,
        ip: ["203.0.113.1", "203.0.113.77", "198.51.100.5", "2001:db8::1"][i % 4],
        port: [22, 80, 443, 8443][i % 4 / 2 + i % 2],
        decoy: ["dcy-edge-a", "dcy-edge-b", "DCY-Files"][i % 3],
        url: [
            "/login",
            "/Admin/Panel",
            "/x?q=caf\u{e9}",
            "/remote/login?i=7",
        ][i % 4],
        ua: ["curl/8.5.0", "Mozilla/5.0 (X11)", "=HYPERLINK(\"x\")"][i % 3],
        vuln: [None, Some("CVE-2024-3400"), Some("cve-2021-44228")][i % 3],
        stage: [None, Some(rsh_core::vocab::AttackStage::Trigger)][i % 2],
        alert: [None, None, Some(rsh_core::vocab::Severity::High)][i % 3],
    };
    for s in 0..24usize {
        env.advance(Duration::from_secs(60));
        let sid = SessionId::generate(env.as_ref());
        let start = Timestamp::now(env.as_ref());
        let evs: Vec<(TransactionId, rsh_core::event::Event)> = (0..(1 + s % 3))
            .map(|k| {
                (
                    TransactionId::generate(env.as_ref()),
                    event_of(sid, start, &pool(s * 3 + k)),
                )
            })
            .collect();
        let mut evs = evs;
        evs.sort_by_key(|(_, e)| e.timestamp);
        let rec = record_from_events(sid, evs).unwrap();
        common::insert_events(events.as_ref(), &rec).await;
        memory.insert(rec).unwrap();
    }
    env.advance(Duration::from_secs(4000));
    let adapter = rsh_api::backend::sessions::EventSessionStore::new(
        events,
        env.clone(),
        BackendLimits::default(),
        limits,
    );
    for q in QUERIES {
        for sort in ["-started_at", "source.ip,-transactions"] {
            let lq = query(q, sort, 500);
            let want = ids(&memory, &lq).await;
            let got = ids(&adapter as &dyn SessionStore, &lq).await;
            assert_eq!(got, want, "query {q:?} sort {sort:?}");
        }
    }
    drop(ch);
}
