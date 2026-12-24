//! The profile registry and the stored asset inventory on a real PostgreSQL and RustFS, in
//! throwaway containers: a signed release and an inventory import written by one server are
//! read by another one, which has opened its own connections.
//!
//! The containers are those of `store::docker` (names `rsh-api-*`, one ephemeral loopback
//! port, removed on drop, images never pulled).

use std::sync::Arc;
use std::time::Duration;

use http::{Method, StatusCode};
use rsh_api::backend::objects::{Bucket, Buckets};
use rsh_api::backend::{BackendLimits, StoreBackend};
use rsh_api::modules::exploits::model::ExploitRecord;
use rsh_api::modules::exploits::stats::ExploitStats;
use rsh_base::{Env, SystemEnv, TestEnv};
use rsh_store::Secret;
use rsh_store::config::{PostgresConfig, QueryLimits, S3Config};
use rsh_store::events::{EventStore, MemoryEventStore};
use rsh_store::objects::{ObjectKind, S3ObjectStore};
use rsh_store::state::{PgStateStore, StateStore};
use serde_json::json;

use super::asset_imports::{IMPORTS, assets, put, row, set_mapping, stats};
use super::common::{self, Harness, relaxed};
use super::profile_registry::{CVE, key_pair, listed, signed_files, trust, upload};
use super::store::docker::{
    PASSWORD, POSTGRES_IMAGE, RUSTFS_IMAGE, S3_ACCESS, S3_SECRET, logs, present, stack_lock, start,
    wait_until,
};

/// The exposure report of the vulnerability the uploaded release's pack names.
fn exposure_path() -> String {
    format!("/api/v1/exploits/{CVE}/exposure")
}

/// One server's own connections to the stores.
async fn backend(pg_port: u16, s3_port: u16, env: Arc<TestEnv>) -> Arc<StoreBackend> {
    let pg = PostgresConfig {
        url: Secret::new(format!(
            "postgres://rsh:{PASSWORD}@127.0.0.1:{pg_port}/rsh?sslmode=disable"
        )),
        max_connections: 4,
        ..PostgresConfig::default()
    };
    let state: Arc<dyn StateStore> =
        Arc::new(PgStateStore::connect(&pg, env.clone()).expect("pg pool"));
    // Signatures need the real clock.
    let sys: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let s3 = S3Config {
        endpoint: format!("http://127.0.0.1:{s3_port}"),
        access_key_id: S3_ACCESS.into(),
        secret_access_key: Secret::new(S3_SECRET),
        request_timeout_ms: 30_000,
        ..S3Config::default()
    };
    let mut stores = Vec::new();
    for kind in [
        ObjectKind::Capture,
        ObjectKind::Artifact,
        ObjectKind::Sample,
        ObjectKind::Profile,
    ] {
        let store = Arc::new(S3ObjectStore::new(&s3, kind, sys.clone()).expect("s3 store"));
        let probe = store.clone();
        let up = wait_until(Duration::from_secs(60), || {
            let p = probe.clone();
            async move { p.ensure_bucket().await.is_ok() }
        })
        .await;
        assert!(up, "rustfs did not start");
        stores.push(store);
    }
    let bucket = |i: usize| stores[i].clone() as Arc<dyn Bucket>;
    let buckets = Buckets {
        captures: bucket(0),
        artifacts: bucket(1),
        samples: bucket(2),
        profiles: bucket(3),
    };
    let limits = QueryLimits::default();
    let events: Arc<dyn EventStore> = Arc::new(MemoryEventStore::new(env.clone(), limits, 100_000));
    Arc::new(StoreBackend::new(
        state,
        events,
        limits,
        buckets,
        env,
        BackendLimits::default(),
    ))
}

/// One server process on `backend`, with the sighting of the pack's vulnerability.
async fn server(backend: Arc<StoreBackend>, pair: &ring::signature::Ed25519KeyPair) -> Harness {
    let stats = stats();
    stats
        .upsert(
            serde_json::from_value::<ExploitRecord>(json!({
                "vuln": CVE, "first_seen": "2025-12-31T20:00:00Z",
                "last_seen": "2025-12-31T23:30:00Z", "sessions": 2, "sources": 1,
                "severity": "high"
            }))
            .expect("record"),
        )
        .expect("upsert");
    let trust = trust(pair);
    Harness::build_on(backend, relaxed(), move |b| {
        b.with_port::<rsh_api::modules::profiles::registry::BundleTrust>(trust)
            .with_port::<dyn ExploitStats>(stats)
    })
    .await
}

/// What the pages say of the release and the inventory.
async fn check(h: &Harness) {
    let v = listed(h).await;
    assert_eq!(v["signature"], "verified", "{v}");
    assert_eq!(v["gate"], "passed", "{v}");
    assert_eq!(v["digest_matches"], true, "{v}");
    let vic = h.token("vic", &["viewer"]);
    let r = h.get(&format!("/api/v1/exploits/{CVE}"), &vic).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(
        r.json["title"],
        "Illustrative path traversal in the download endpoint",
        "{}",
        r.text()
    );
    assert_eq!(
        r.json["affected"][0]["product"],
        "Demo Gateway",
        "{}",
        r.text()
    );
    let ann = h.token("ann", &["analyst"]);
    let r = h.get(&exposure_path(), &ann).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    h.contract().check("getExposure", &r);
    assert_eq!(
        assets(&r.json),
        vec![row("gw-old", "affected", "")],
        "{}",
        r.text()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_release_and_an_import_are_read_by_another_server_on_postgresql_and_rustfs() {
    if std::env::var_os("RSH_API_SKIP_DOCKER").is_some() {
        eprintln!("SKIPPED: RSH_API_SKIP_DOCKER is set");
        return;
    }
    let _one = stack_lock().lock().await;
    if !(present(POSTGRES_IMAGE) && present(RUSTFS_IMAGE)) {
        eprintln!(
            "SKIPPED: Docker or a container image is not available (PostgreSQL and RustFS; \
             tests do not pull)"
        );
        return;
    }
    let Some(pg) = start(
        "persist-pg",
        POSTGRES_IMAGE,
        &[
            ("POSTGRES_USER", "rsh"),
            ("POSTGRES_PASSWORD", PASSWORD),
            ("POSTGRES_DB", "rsh"),
        ],
        &["--memory", "384m"],
        5432,
    ) else {
        eprintln!("SKIPPED: the PostgreSQL container did not start");
        return;
    };
    let Some(s3) = start(
        "persist-s3",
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
        eprintln!("SKIPPED: the RustFS container did not start");
        return;
    };
    let cfg = PostgresConfig {
        url: Secret::new(format!(
            "postgres://rsh:{PASSWORD}@127.0.0.1:{}/rsh?sslmode=disable",
            pg.port
        )),
        max_connections: 2,
        ..PostgresConfig::default()
    };
    let cfg = &cfg;
    let migrated = wait_until(Duration::from_secs(60), || async move {
        rsh_store::state::migrate(cfg).await.is_ok()
    })
    .await;
    assert!(migrated, "postgres did not start:\n{}", logs(&pg));

    let env = Arc::new(TestEnv::new(common::START, 11));
    let pair = key_pair(1);
    let first = server(backend(pg.port, s3.port, env.clone()).await, &pair).await;
    upload(&first, &signed_files(&pair)).await;
    let admin = first.token("ada", &["admin"]);
    let document = json!({
        "generated_at": "2025-12-31T06:00:00Z",
        "assets": [
            {"id": "gw-old", "source": "inventory",
             "software": [{"name": "demogw", "version": "4.2.1"}]},
            {"id": "gw-new", "source": "inventory",
             "software": [{"name": "demogw", "version": "4.3.0"}]}
        ]
    });
    let r = put(&first, &format!("{IMPORTS}/cmdb"), &admin, document).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let mapping = json!({"products": [{"name": "demogw", "product": "Demo Gateway"}]});
    let r = set_mapping(&first, &admin, mapping).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    check(&first).await;
    drop(first);

    // Another server with its own connections, nothing carried over in memory.
    let second = server(backend(pg.port, s3.port, env).await, &pair).await;
    check(&second).await;
    // What was replaced or deleted is gone for the next one too.
    let admin = second.token("ada", &["admin"]);
    let r = second
        .call(
            Method::DELETE,
            &format!("{IMPORTS}/cmdb"),
            Some(&admin),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text());
    let ann = second.token("ann", &["analyst"]);
    let r = second.get(&exposure_path(), &ann).await;
    assert!(assets(&r.json).is_empty(), "{}", r.text());
}
