//! State store against a real PostgreSQL (the dev stack's image, in a throwaway container).
//! Skips when Docker or the image is missing.

mod common;
#[path = "../../rsh-core/tests/common/mod.rs"]
#[allow(dead_code, clippy::all)]
mod core_samples;
#[path = "common/misses.rs"]
mod miss_suite;

use std::io::Write as _;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rsh_base::{Env, TestEnv};
use rsh_core::ids::Id;
use rsh_store::config::PostgresConfig;
use rsh_store::conformance;
use rsh_store::state::model::{Setting, User};
use rsh_store::state::{PgStateStore, StateStore, StateStoreExt, migrate, migrations};
use rsh_store::{Secret, StoreError};

use common::docker::{self, Container, POSTGRES_IMAGE};

const PASSWORD: &str = "rsh-store-test";

type R<T> = Result<T, String>;

fn err<E: std::fmt::Display>(ctx: &str) -> impl FnOnce(E) -> String + '_ {
    move |e| format!("{ctx}: {e}")
}

fn config(port: u16, db: &str) -> PostgresConfig {
    PostgresConfig {
        url: Secret::new(format!(
            "postgres://rsh:{PASSWORD}@127.0.0.1:{port}/{db}?sslmode=disable"
        )),
        max_connections: 8,
        ..PostgresConfig::default()
    }
}

fn psql(c: &Container, db: &str, sql: &str) -> R<String> {
    let mut child = Command::new("docker")
        .args([
            "exec",
            "-i",
            &c.name,
            "psql",
            "-v",
            "ON_ERROR_STOP=1",
            "-U",
            "rsh",
            "-d",
            db,
            "-q",
            "-t",
            "-A",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(err("docker exec"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(sql.as_bytes()).map_err(err("stdin"))?;
    }
    let out = child.wait_with_output().map_err(err("wait"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).into_owned());
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_backend() {
    let container = match std::env::var("RSH_STORE_PG_CONTAINER") {
        Ok(spec) => Container::existing(&spec).expect("RSH_STORE_PG_CONTAINER=<name>:<port>"),
        Err(_) => match docker::start(
            "pg",
            POSTGRES_IMAGE,
            &[
                ("POSTGRES_USER", "rsh"),
                ("POSTGRES_PASSWORD", PASSWORD),
                ("POSTGRES_DB", "rsh"),
            ],
            &["--memory", "512m"],
            5432,
            &[],
        ) {
            Some(c) => c,
            None => return,
        },
    };
    let port = container.host_port;
    let c = &container;
    let ready = docker::wait_until(Duration::from_secs(60), || async move {
        psql(c, "rsh", "SELECT 1").is_ok() && sqlx_ping(port).await
    })
    .await;
    assert!(
        ready,
        "postgres did not start:\n{}",
        docker::logs(&container)
    );

    let steps = std::env::var("RSH_STORE_STEPS").ok();
    let wanted = |name: &str| {
        steps
            .as_deref()
            .is_none_or(|s| s.split(',').any(|x| x == name))
    };
    let mut failures = Vec::new();
    macro_rules! step {
        ($name:literal, $e:expr) => {{
            if wanted($name) {
                let t = Instant::now();
                match $e.await {
                    Ok(()) => eprintln!("ok   {} ({:?})", $name, t.elapsed()),
                    Err(e) => {
                        eprintln!("FAIL {}: {e}", $name);
                        failures.push(format!("{}: {e}", $name));
                    }
                }
            }
        }};
    }
    step!("init_sql_files_apply_twice", init_files(&container));
    step!("migrations_from_empty_twice", migrations_twice(port));
    step!(
        "upgrade_adds_later_indexes",
        upgrade_adds_indexes(&container)
    );
    step!("checksum_mismatch_detected", checksum_mismatch(&container));
    step!("conformance", conformance_suite(port));
    step!("actor_state_conformance", actor_state_suite(port));
    step!("audit_permissions", audit_permissions(&container));
    step!("concurrent_updates", concurrent_updates(port));
    step!("recording_jobs", recording_jobs(&container));
    step!("erasure_documents", erasure_documents(&container));
    step!("miss_records", miss_records(&container, port));
    step!("outage_is_retryable", outage_is_retryable(&container));
    step!("audit_tamper_detected", audit_tamper(&container));
    drop(container);
    assert!(
        failures.is_empty(),
        "{} step(s) failed:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

async fn sqlx_ping(port: u16) -> bool {
    let store = match PgStateStore::connect(
        &PostgresConfig {
            app_role: String::new(),
            ..config(port, "rsh")
        },
        Arc::new(TestEnv::default()),
    ) {
        Ok(s) => s,
        Err(_) => return false,
    };
    let h = store.health().await;
    store.close().await;
    h.reachable
}

/// The checked-in `deploy/dev/init/postgres/*.sql`, applied the way the image and
/// `just dev-migrate` apply them, twice; the migrator then recognises the database.
async fn init_files(c: &Container) -> R<()> {
    psql(c, "rsh", "CREATE DATABASE init_check")?;
    let dir = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../deploy/dev/init/postgres"
    );
    let mut files: Vec<_> = std::fs::read_dir(dir)
        .map_err(err("read init dir"))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "sql"))
        .collect();
    files.sort();
    if files.len() != migrations::MIGRATIONS.len() {
        return Err(format!("{} init files", files.len()));
    }
    for round in 0..2 {
        for f in &files {
            let sql = std::fs::read_to_string(f).map_err(err("read"))?;
            psql(c, "init_check", &sql)
                .map_err(|e| format!("round {round} {}: {e}", f.display()))?;
        }
    }
    let report = migrate(&config(c.host_port, "init_check"))
        .await
        .map_err(err("migrate after init"))?;
    if !report.applied.is_empty() || report.version != migrations::expected_version() {
        return Err(format!(
            "migrator did not recognise the init files: {report:?}"
        ));
    }
    Ok(())
}

async fn migrations_twice(port: u16) -> R<()> {
    let cfg = config(port, "rsh");
    let first = migrate(&cfg).await.map_err(err("migrate 1"))?;
    let all: Vec<i64> = migrations::MIGRATIONS.iter().map(|m| m.version).collect();
    if first.applied != all {
        return Err(format!("first run applied {:?}", first.applied));
    }
    let second = migrate(&cfg).await.map_err(err("migrate 2"))?;
    if !second.applied.is_empty() || second.version != first.version {
        return Err(format!("second run: {second:?}"));
    }
    let store =
        PgStateStore::connect(&cfg, Arc::new(TestEnv::default())).map_err(err("connect"))?;
    let h = store.health().await;
    store.close().await;
    if !h.is_healthy() || h.schema.as_ref() != Some(&migrations::expected_version()) {
        return Err(format!("health after migration: {h:?}"));
    }
    Ok(())
}

/// A database of the release before (migrations 1 to 4) gains the indexes of migration 5.
async fn upgrade_adds_indexes(c: &Container) -> R<()> {
    psql(c, "rsh", "CREATE DATABASE upgrade_check")?;
    for (_, sql) in migrations::render_init_files().iter().take(4) {
        psql(c, "upgrade_check", sql)?;
    }
    let report = migrate(&config(c.host_port, "upgrade_check"))
        .await
        .map_err(err("upgrade"))?;
    if report.applied != [5, 6, 7] || report.version != migrations::expected_version() {
        return Err(format!("upgrade applied {report:?}"));
    }
    let columns = psql(
        c,
        "upgrade_check",
        "SELECT column_name FROM information_schema.columns \
         WHERE table_name = 'alert_details' AND column_name LIKE 'sessions\\_%'",
    )?;
    if !(columns.contains("sessions_total") && columns.contains("sessions_cut")) {
        return Err(format!("columns not added: {columns}"));
    }
    let found = psql(
        c,
        "upgrade_check",
        "SELECT tablename || ':' || indexdef FROM pg_indexes WHERE indexname LIKE '%created_at_id_idx'",
    )?;
    for table in ["alert_details", "honeytoken_trips", "objects"] {
        let line = found.lines().find(|l| l.trim_start().starts_with(table));
        if !line.is_some_and(|l| l.contains("(created_at, id)")) {
            return Err(format!("no (created_at, id) index on {table}: {found}"));
        }
    }
    Ok(())
}

async fn checksum_mismatch(c: &Container) -> R<()> {
    psql(c, "rsh", "CREATE DATABASE mismatch_check")?;
    let cfg = config(c.host_port, "mismatch_check");
    migrate(&cfg).await.map_err(err("migrate"))?;
    psql(
        c,
        "mismatch_check",
        "UPDATE rsh_schema_migrations SET checksum = repeat('0', 64) WHERE version = 1",
    )?;
    match migrate(&cfg).await {
        Err(StoreError::Schema(m)) if m.contains("checksum mismatch for migration 1") => {}
        other => return Err(format!("tampered checksum: {other:?}")),
    }
    let store =
        PgStateStore::connect(&cfg, Arc::new(TestEnv::default())).map_err(err("connect"))?;
    let h = store.health().await;
    if h.schema_current {
        return Err(format!("health reports a tampered schema current: {h:?}"));
    }
    store.close().await;
    psql(
        c,
        "mismatch_check",
        &format!(
            "UPDATE rsh_schema_migrations SET checksum = '{}' WHERE version = 1; \
             INSERT INTO rsh_schema_migrations (version, name, checksum) VALUES (99, 'future', 'x')",
            migrations::MIGRATIONS[0].checksum()
        ),
    )?;
    match migrate(&cfg).await {
        Err(StoreError::Schema(m)) if m.contains("unknown to this build") => Ok(()),
        other => Err(format!("unknown migration: {other:?}")),
    }
}

async fn conformance_suite(port: u16) -> R<()> {
    let env = Arc::new(TestEnv::default());
    let store = PgStateStore::connect(&config(port, "rsh"), env.clone() as Arc<dyn Env>)
        .map_err(err("connect"))?;
    let clock_env = env.clone();
    let clock = move |d| clock_env.advance(d);
    let mut r = conformance::state::run(&store, env.as_ref(), &clock)
        .await
        .map_err(|e| e.to_string());
    if r.is_ok() {
        r = conformance::query::run(&store, env.as_ref())
            .await
            .map_err(|e| format!("sorted queries: {e}"));
    }
    store.close().await;
    r
}

async fn actor_state_suite(port: u16) -> R<()> {
    use rsh_store::actor_state::{ActorStateLimits, PgActorStateStore};
    let env = Arc::new(TestEnv::default());
    let store = PgStateStore::connect(&config(port, "rsh"), env.clone() as Arc<dyn Env>)
        .map_err(err("connect"))?;
    let actors = PgActorStateStore::from_state_store(&store).with_limits(ActorStateLimits {
        max_entries: 16,
        ..ActorStateLimits::default()
    });
    let clock_env = env.clone();
    let clock = move |d| clock_env.advance(d);
    let r = conformance::actor_state::run(&actors, env.as_ref(), &clock)
        .await
        .map_err(|e| e.to_string());
    store.close().await;
    r
}

/// What a failover leaves behind (a read-only server) and a schema in repair (a table away)
/// say "retry later" to port users, not "this value is wrong".
async fn outage_is_retryable(c: &Container) -> R<()> {
    use bytes::Bytes;
    use rsh_core::ports::{ActorStateStore, PortError};
    use rsh_store::actor_state::PgActorStateStore;

    psql(c, "rsh", "CREATE DATABASE outage_check")?;
    let cfg = config(c.host_port, "outage_check");
    migrate(&cfg).await.map_err(err("migrate"))?;
    // New connections take the database's settings.
    let put = || async {
        let store = PgStateStore::connect(&cfg, Arc::new(TestEnv::default()))
            .map_err(|e| PortError::Invalid(format!("connect: {e}")))?;
        let actors = PgActorStateStore::from_state_store(&store);
        let r = actors.put("ns", "k", Bytes::from_static(b"v"), None).await;
        store.close().await;
        r
    };
    put().await.map_err(err("healthy put"))?;
    for (broken, repaired) in [
        (
            "ALTER DATABASE outage_check SET default_transaction_read_only = on",
            "ALTER DATABASE outage_check RESET default_transaction_read_only",
        ),
        (
            "ALTER TABLE actor_state RENAME TO actor_state_away",
            "ALTER TABLE actor_state_away RENAME TO actor_state",
        ),
    ] {
        let db = if broken.starts_with("ALTER TABLE") {
            "outage_check"
        } else {
            "rsh"
        };
        psql(c, db, broken)?;
        let got = put().await;
        psql(c, db, repaired)?;
        if !matches!(got, Err(PortError::Unavailable(_))) {
            return Err(format!("after `{broken}`: {got:?}"));
        }
        put().await.map_err(err("put after repair"))?;
    }
    Ok(())
}

/// The application role may not change the audit log; nobody may, through the triggers.
async fn audit_permissions(c: &Container) -> R<()> {
    let store = PgStateStore::connect(&config(c.host_port, "rsh"), Arc::new(TestEnv::default()))
        .map_err(err("connect"))?;
    store
        .append_audit(
            "system:test",
            rsh_store::state::AuditInput::new("test.permission", "Test", "x"),
        )
        .await
        .map_err(err("append as rsh_app"))?;
    for sql in [
        "UPDATE audit_log SET actor = 'mallory'",
        "DELETE FROM audit_log",
        "TRUNCATE audit_log",
    ] {
        match sqlx::query(sql).execute(store.pool()).await {
            Err(sqlx::Error::Database(db)) if db.code().as_deref() == Some("42501") => {}
            other => return Err(format!("{sql} as rsh_app: {other:?}")),
        }
    }
    let role: String = sqlx::query_scalar("SELECT current_user::text")
        .fetch_one(store.pool())
        .await
        .map_err(err("current_user"))?;
    store.close().await;
    if role != "rsh_app" {
        return Err(format!("pooled connections run as {role}"));
    }
    // Even the owner (a superuser here) is stopped by the triggers.
    for sql in [
        "UPDATE audit_log SET actor = 'mallory'",
        "DELETE FROM audit_log",
        "TRUNCATE audit_log",
    ] {
        match psql(c, "rsh", sql) {
            Err(e) if e.contains("append-only") => {}
            other => return Err(format!("{sql} as owner: {other:?}")),
        }
    }
    Ok(())
}

async fn audit_tamper(c: &Container) -> R<()> {
    let store = PgStateStore::connect(&config(c.host_port, "rsh"), Arc::new(TestEnv::default()))
        .map_err(err("connect"))?;
    let before = store.verify_audit().await.map_err(err("verify"))?;
    if !before.is_intact() || before.checked < 3 {
        store.close().await;
        return Err(format!("chain before tampering: {before:?}"));
    }
    // Someone with owner rights bypasses the trigger and rewrites record 2.
    psql(
        c,
        "rsh",
        "ALTER TABLE audit_log DISABLE TRIGGER audit_log_no_change; \
         UPDATE audit_log SET details = '{\"forged\":true}' WHERE seq = 2; \
         ALTER TABLE audit_log ENABLE TRIGGER audit_log_no_change;",
    )?;
    let after = store.verify_audit().await.map_err(err("verify"))?;
    store.close().await;
    match after.broken {
        Some((2, _)) => Ok(()),
        other => Err(format!("tampering not located: {other:?}")),
    }
}

/// The miss records, concurrent writers included, on the real store.
async fn miss_records(container: &Container, port: u16) -> R<()> {
    let env = miss_suite::env();
    let store = Arc::new(
        PgStateStore::connect(&config(port, "rsh"), miss_suite::dynamic(&env))
            .map_err(err("connect"))?,
    );
    let r = miss_suite::suite(store.clone(), &env).await;
    store.close().await;
    r?;
    // Writers take their rows in one order.
    let log = docker::logs(container);
    match log.matches("deadlock detected").count() {
        0 => Ok(()),
        n => Err(format!("the server reports {n} deadlocks")),
    }
}

async fn concurrent_updates(port: u16) -> R<()> {
    let env = Arc::new(TestEnv::new(1_900_000_000, 7));
    let store = Arc::new(
        PgStateStore::connect(&config(port, "rsh"), env.clone() as Arc<dyn Env>)
            .map_err(err("connect"))?,
    );
    let s = Setting {
        id: Id::generate(env.as_ref()),
        key: "concurrency".into(),
        value: serde_json::json!(0),
    };
    store
        .create("system:test", &s)
        .await
        .map_err(err("create"))?;
    let mut tasks = Vec::new();
    for i in 0..10 {
        let store = store.clone();
        let mut s = s.clone();
        tasks.push(tokio::spawn(async move {
            s.value = serde_json::json!(i);
            store.update("system:test", &s, 1).await
        }));
    }
    let mut ok = 0;
    let mut conflicts = 0;
    for t in tasks {
        match t.await.map_err(err("join"))? {
            Ok(_) => ok += 1,
            Err(StoreError::Conflict { .. }) => conflicts += 1,
            Err(e) => return Err(format!("unexpected: {e}")),
        }
    }
    // The audit chain stays intact under concurrent appends.
    let mut tasks = Vec::new();
    for i in 0..20 {
        let store = store.clone();
        let env = env.clone();
        tasks.push(tokio::spawn(async move {
            let u = User {
                id: Id::generate(env.as_ref()),
                username: format!("concurrent-{i}"),
                display_name: None,
                email: None,
                disabled: false,
                auth_provider: "local".into(),
                external_id: None,
            };
            store.create("system:test", &u).await.map(|_| ())
        }));
    }
    for t in tasks {
        t.await.map_err(err("join"))?.map_err(err("create"))?;
    }
    let v = store.verify_audit().await.map_err(err("verify"))?;
    store.close().await;
    if ok != 1 || conflicts != 9 {
        return Err(format!("{ok} updates succeeded, {conflicts} conflicts"));
    }
    if !v.is_intact() {
        return Err(format!("chain after concurrent appends: {v:?}"));
    }
    Ok(())
}

/// Reads `<session> <digest>…`, one word each.
struct Words;

impl rsh_store::jobs::ManifestReader for Words {
    fn read(&self, manifest: &[u8]) -> Result<rsh_store::jobs::Manifest, String> {
        let text = std::str::from_utf8(manifest).map_err(|e| e.to_string())?;
        let mut words = text.split(' ');
        let session_id = words.next().unwrap_or_default().to_owned();
        let objects = words
            .map(|w| rsh_core::Sha256Digest::parse(w).map_err(|e| e.to_string()))
            .collect::<Result<_, _>>()?;
        Ok(rsh_store::jobs::Manifest {
            session_id,
            objects,
        })
    }
}

/// The recording tables and the queries of their jobs, as the application role: register,
/// list, keep what a late alert names, share an object, expire, hold and count.
async fn recording_jobs(c: &Container) -> R<()> {
    use bytes::Bytes;
    use rsh_core::Severity;
    use rsh_core::ports::ObjectStore;
    use rsh_store::config::QueryLimits;
    use rsh_store::events::MemoryEventStore;
    use rsh_store::jobs::{Buckets, Jobs, NewRecording, UnnamedWalk};
    use rsh_store::jobs::{recordings_since, register_recording};
    use rsh_store::objects::{MemoryObjects, ObjectKind, ObjectStoreExt};
    use rsh_store::state::AlertDetails;

    psql(c, "rsh", "CREATE DATABASE recordings_check")?;
    let admin = config(c.host_port, "recordings_check");
    migrate(&admin).await.map_err(err("migrate"))?;
    // The role the services use, which only the grants of the migrations serve.
    psql(
        c,
        "recordings_check",
        "ALTER ROLE rsh_app WITH LOGIN PASSWORD 'app'",
    )?;
    let app = PostgresConfig {
        url: Secret::new(format!(
            "postgres://rsh_app:app@127.0.0.1:{}/recordings_check?sslmode=disable",
            c.host_port
        )),
        ..admin
    };
    let env = Arc::new(TestEnv::default());
    let dyn_env: Arc<dyn Env> = env.clone();
    let state = PgStateStore::connect(&app, dyn_env.clone()).map_err(err("connect"))?;
    let events = MemoryEventStore::new(dyn_env.clone(), QueryLimits::default(), 1_000);
    let captures = MemoryObjects::new(dyn_env);
    let policy = rsh_store::retention::RetentionPolicy {
        captures_days: 30,
        ..Default::default()
    };
    let day = Duration::from_secs(86_400);
    recordings_since(&state, "t").await.map_err(err("since"))?;
    env.advance(day);

    let mut recorded = Vec::new();
    for bodies in [["shared", "one"], ["shared", "two"], ["alerted", "three"]] {
        let session = Id::<rsh_core::ids::kind::Session>::generate(env.as_ref()).to_string();
        let mut words = vec![session.clone()];
        let mut objects = Vec::new();
        for body in bodies {
            let put = captures
                .put(Bytes::from_static(body.as_bytes()))
                .await
                .map_err(err("put"))?;
            words.push(put.sha256.to_hex());
            objects.push(put.sha256);
        }
        let manifest = captures
            .put(Bytes::from(words.join(" ")))
            .await
            .map_err(err("put manifest"))?
            .sha256;
        let new = NewRecording {
            session_id: session.clone(),
            aggregate: false,
            manifest_sha256: manifest.to_hex(),
            last_event: rsh_core::Timestamp::now(env.as_ref()),
            source_ip: Some("203.0.113.7".parse().map_err(err("ip"))?),
            marks_reoffers: true,
        };
        for first in [true, false] {
            let done = register_recording(&state, "t", &new)
                .await
                .map_err(err("register"))?;
            if done != first {
                return Err(format!("register: {done} on attempt, expected {first}"));
            }
        }
        recorded.push((session, manifest, objects));
    }
    env.advance(40 * day);
    let jobs = Jobs {
        events: &events,
        state: &state,
        objects: Buckets::new()
            .with(ObjectKind::Capture, &captures)
            .reading(&Words),
        policy: &policy,
        actor: "system:retention",
    };
    let alerted = recorded.get(2).ok_or("three")?.0.clone();
    let now = rsh_core::Timestamp::now(env.as_ref());
    let alert = AlertDetails {
        id: Id::generate(env.as_ref()),
        rule: "r".into(),
        title: "t".into(),
        severity: Severity::High,
        status: "open".into(),
        raised_at: now,
        last_seen: now,
        occurrences: 1,
        sessions: vec![alerted],
        decoy_id: None,
        decoys: vec![],
        source_ip: None,
        sources: vec![],
        actor_id: None,
        actors: vec![],
        reasons: vec![],
        dedup_key: None,
        summary: None,
        decoy_exposure: None,
        exposure_correlation: None,
        assignee: None,
        acknowledged_by: None,
        acknowledged_at: None,
        closed_by: None,
        closed_at: None,
        close_reason: None,
        close_comment: None,
        case_id: None,
        suppressed_by: None,
        sessions_total: None,
        sessions_cut: Some(false),
    };
    state.create("t", &alert).await.map_err(err("alert"))?;

    let mut walk = jobs.listing_walk();
    while !walk.done() {
        jobs.list_recordings_step(&mut walk)
            .await
            .map_err(err("list"))?;
    }
    let preview = jobs.expiry_preview().await.map_err(err("preview"))?;
    if preview.captures != 2 {
        return Err(format!("preview counts {}", preview.captures));
    }
    let mut walk = jobs.recording_walk();
    while !walk.done() {
        jobs.expire_recordings_step(&mut walk, false, &Default::default(), None)
            .await
            .map_err(err("expire"))?;
    }
    let report = &walk.report;
    if (report.deleted, report.kept_severity, report.blocked_by) != (2, 1, 0) {
        return Err(format!("expiry: {report:?}"));
    }
    jobs.record_recording_expiry(report)
        .await
        .map_err(err("record"))?;
    for (i, (_, manifest, objects)) in recorded.iter().enumerate() {
        for object in objects.iter().chain([manifest]) {
            let there = captures.head(object).await.map_err(err("head"))?.is_some();
            if there != (i == 2) {
                return Err(format!("recording {i}: {object} there: {there}"));
            }
        }
    }
    let mut unnamed = UnnamedWalk::default();
    while !unnamed.done {
        jobs.count_unnamed_step(&mut unnamed)
            .await
            .map_err(err("unnamed"))?;
    }
    if unnamed.objects != 0 {
        return Err(format!("unnamed: {unnamed:?}"));
    }
    state.close().await;
    Ok(())
}

/// An erasure request as `rsh_app`: the documents that name the address are rewritten with
/// their history, or listed, as on the in-memory store.
async fn erasure_documents(c: &Container) -> R<()> {
    use rsh_store::events::MemoryEventStore;
    use rsh_store::jobs::{Buckets, Jobs, ListedWhy};
    use rsh_store::state::Entity;
    use rsh_store::state::model::{
        Approval, ApprovalStatus, Case, CaseItem, CaseItemKind, CaseStatus, ErasureRequest,
        ErasureStatus, Persona, RuleKind, SuppressionRule,
    };
    use rsh_store::state::{ChangeSet, OutboxInput};
    const ADDRESS: &str = "203.0.113.5";
    psql(c, "rsh", "CREATE DATABASE erasure_check")?;
    let cfg = config(c.host_port, "erasure_check");
    migrate(&cfg).await.map_err(err("migrate"))?;
    let env = Arc::new(TestEnv::default());
    let dyn_env: Arc<dyn Env> = env.clone();
    let state = PgStateStore::connect(&cfg, dyn_env.clone()).map_err(err("connect"))?;
    let events = MemoryEventStore::new(dyn_env, Default::default(), 1_000);
    let policy = Default::default();

    let analyst = User {
        id: Id::generate(env.as_ref()),
        username: "analyst".into(),
        display_name: None,
        email: None,
        disabled: false,
        auth_provider: "local".into(),
        external_id: Some("analyst".into()),
    };
    state.create("a", &analyst).await.map_err(err("user"))?;
    let case = |title: String, legal_hold| Case {
        id: Id::generate(env.as_ref()),
        title,
        status: CaseStatus::Open,
        severity: rsh_core::Severity::High,
        summary: Some(format!("first seen from {ADDRESS}")),
        assignee: None,
        legal_hold,
        closed_at: None,
        retain_until: None,
    };
    let mut open = case(format!("scan from {ADDRESS}"), false);
    let held = case(format!("incident {ADDRESS}"), true);
    for row in [&open, &held] {
        state.create("a", row).await.map_err(err("case"))?;
    }
    // A second revision, so that history holds the first.
    let current = state
        .get::<Case>(open.id)
        .await
        .map_err(err("get"))?
        .ok_or("no case")?;
    open.summary = Some("quiet since".into());
    state
        .update("a", &open, current.meta.revision)
        .await
        .map_err(err("update"))?;
    let note = CaseItem {
        id: Id::generate(env.as_ref()),
        case_id: open.id,
        item_kind: CaseItemKind::Note,
        item_ref: "note-1".into(),
        note: Some(format!("ran nmap, then {ADDRESS} again")),
        sha256: None,
        added_by: None,
    };
    state.create("a", &note).await.map_err(err("item"))?;
    let approval = Approval {
        id: Id::generate(env.as_ref()),
        action: "egress.allow".into(),
        subject: ADDRESS.into(),
        reason: format!("callback to {ADDRESS} seen"),
        requested_by: analyst.id,
        status: ApprovalStatus::Pending,
        decided_by: None,
        decided_at: None,
        expires_at: rsh_core::Timestamp::now(env.as_ref()),
        payload: serde_json::json!({ "target": format!("{ADDRESS}:4444"), "n": 1 }),
    };
    state
        .create("a", &approval)
        .await
        .map_err(err("approval"))?;
    let rule = SuppressionRule {
        id: Id::generate(env.as_ref()),
        kind: RuleKind::Suppress,
        name: format!("ignore {ADDRESS}"),
        matcher: serde_json::json!({ "filter": { "value": ADDRESS } }),
        reason: "our scanner 0313.0.0161.05".into(),
        expires_at: None,
        created_by: None,
        enabled: true,
    };
    state.create("a", &rule).await.map_err(err("rule"))?;
    let doc = Setting {
        id: Id::generate(env.as_ref()),
        key: "api/report/rpt_1".into(),
        value: serde_json::json!({
            "title": format!("Activity of {ADDRESS}"),
            "subject": ADDRESS,
            (ADDRESS): { "hits": 3 },
        }),
    };
    state.create("a", &doc).await.map_err(err("setting"))?;
    let alert_rule = Setting {
        id: Id::generate(env.as_ref()),
        key: "api/alert_rule/local.dropper".into(),
        value: serde_json::json!({ "spec": {
            "id": "local.dropper",
            "version": 3,
            "title": format!("dropper from {ADDRESS}"),
            "when": { "field": "process.command_line",
                      "contains": format!("wget http://{ADDRESS}/x.sh") },
        } }),
    };
    state
        .create("a", &alert_rule)
        .await
        .map_err(err("alert rule"))?;
    let persona = Persona {
        id: Id::generate(env.as_ref()),
        name: "fw-edge".into(),
        description: Some(format!("copied after {ADDRESS} scanned us")),
        descriptor: serde_json::json!({}),
    };
    state.create("a", &persona).await.map_err(err("persona"))?;
    // Two queued messages, one of them delivered already.
    let queued = |topic: &str| OutboxInput {
        topic: topic.into(),
        key: format!("source:{ADDRESS}"),
        payload: serde_json::json!({ "title": format!("scan from {ADDRESS}") }),
    };
    state
        .apply(&ChangeSet::new("a").outbox(queued("alert.created")))
        .await
        .map_err(err("queue"))?;
    let claimed = state
        .claim_outbox("forwarder", 10, Duration::from_secs(60))
        .await
        .map_err(err("claim"))?;
    let seqs: Vec<i64> = claimed.iter().map(|m| m.seq).collect();
    state
        .ack_outbox("forwarder", &seqs)
        .await
        .map_err(err("ack"))?;
    state
        .apply(&ChangeSet::new("a").outbox(queued("alert.updated")))
        .await
        .map_err(err("queue"))?;
    let request = ErasureRequest {
        id: Id::generate(env.as_ref()),
        subject: format!("{ADDRESS}/32").parse().map_err(err("subject"))?,
        requested_by: None,
        reason: "data subject request".into(),
        status: ErasureStatus::Pending,
        report: serde_json::json!({}),
        completed_at: None,
    };
    state.create("a", &request).await.map_err(err("request"))?;

    let jobs = Jobs {
        events: &events,
        state: &state,
        objects: Buckets::new(),
        policy: &policy,
        actor: "system:retention",
    };
    let report = jobs.erase_source(request.id).await.map_err(err("erase"))?;
    if report.more {
        return Err(format!("not finished: {report:?}"));
    }

    // Rewritten, history included.
    let case_now = state
        .get::<Case>(open.id)
        .await
        .map_err(err("get case"))?
        .ok_or("no case")?
        .record;
    let history = state
        .history(Case::TABLE, open.id.uuid())
        .await
        .map_err(err("history"))?;
    if case_now.title != "scan from [erased]"
        || history.is_empty()
        || history
            .iter()
            .any(|h| h.snapshot.to_string().contains(ADDRESS))
    {
        return Err(format!("case: {case_now:?} {history:?}"));
    }
    let note_now = state
        .get::<CaseItem>(note.id)
        .await
        .map_err(err("get item"))?
        .ok_or("no item")?
        .record;
    let rule_now = state
        .get::<SuppressionRule>(rule.id)
        .await
        .map_err(err("get rule"))?
        .ok_or("no rule")?
        .record;
    let doc_now = state
        .get::<Setting>(doc.id)
        .await
        .map_err(err("get setting"))?
        .ok_or("no setting")?
        .record;
    let held_now = state
        .get::<Case>(held.id)
        .await
        .map_err(err("get held"))?
        .ok_or("no held case")?
        .record;
    if note_now.note.as_deref() != Some("ran nmap, then [erased] again")
        || rule_now.reason != "our scanner [erased]"
        || rule_now.matcher != rule.matcher
        || doc_now.value["title"] != "Activity of [erased]"
        || doc_now.value["subject"] != ADDRESS
        || held_now != held
    {
        return Err(format!(
            "{note_now:?} {rule_now:?} {doc_now:?} {held_now:?}"
        ));
    }
    // A stored rule is as it was, the persona's description is rewritten, and no queued
    // message, delivered or not, keeps the address.
    let rule_doc = state
        .get::<Setting>(alert_rule.id)
        .await
        .map_err(err("get alert rule"))?
        .ok_or("no alert rule")?
        .record;
    let persona_now = state
        .get::<Persona>(persona.id)
        .await
        .map_err(err("get persona"))?
        .ok_or("no persona")?
        .record;
    let outbox = psql(
        c,
        "erasure_check",
        "SELECT count(*), count(*) FILTER (WHERE key LIKE '%203.0.113.5%' \
         OR payload::text LIKE '%203.0.113.5%') FROM outbox",
    )?;
    if rule_doc.value != alert_rule.value
        || persona_now.description.as_deref() != Some("copied after [erased] scanned us")
        || report.outbox_rewritten != 2
        || outbox.trim() != "2|0"
    {
        return Err(format!(
            "{rule_doc:?} {persona_now:?} {} rewritten, outbox {outbox}",
            report.outbox_rewritten
        ));
    }
    // Listed.
    for (table, field, why) in [
        ("settings", "value/spec/title", ListedWhy::Value),
        ("settings", "value/spec/when/contains", ListedWhy::Value),
        ("approvals", "subject", ListedWhy::Value),
        ("approvals", "payload/target", ListedWhy::Value),
        (
            "suppression_rules",
            "matcher/filter/value",
            ListedWhy::Value,
        ),
        ("settings", "value/subject", ListedWhy::Value),
        ("cases", "title", ListedWhy::LegalHold),
    ] {
        let found = report
            .documents_listed
            .iter()
            .any(|l| l.table == table && l.field == field && l.why == why);
        if !found {
            return Err(format!(
                "{table} {field} not listed: {:?}",
                report.documents_listed
            ));
        }
    }
    erasure_of_much(&state, env.as_ref(), &events).await?;
    let audit = state.verify_audit().await;
    state.close().await;
    let audit = audit.map_err(err("audit chain"))?;
    if audit.broken.is_some() || audit.checked == 0 {
        return Err(format!("audit chain: {audit:?}"));
    }
    Ok(())
}

/// A request that lists far more places than an audit record holds, with a field name of
/// 70,000 bytes, and keyed documents in the same database: completed, with one record of it.
async fn erasure_of_much(
    state: &PgStateStore,
    env: &dyn Env,
    events: &rsh_store::events::MemoryEventStore,
) -> R<()> {
    use rsh_store::actor_state::{CasActorStateStore, PgActorStateStore};
    use rsh_store::jobs::{Buckets, Jobs, MAX_LISTED};
    use rsh_store::state::model::{ErasureRequest, ErasureStatus};
    const ADDRESS: &str = "198.51.100.9";
    let setting = |key: String, value| Setting {
        id: Id::generate(env),
        key,
        value,
    };
    for i in 0..20 {
        let value: serde_json::Map<String, serde_json::Value> = (0..70)
            .map(|p| (format!("f{p:03}"), ADDRESS.into()))
            .collect();
        let row = setting(format!("api/many/{i:03}"), value.into());
        state.create("a", &row).await.map_err(err("many"))?;
    }
    let long = serde_json::json!({ "outer": { ("k".repeat(70_000)): ADDRESS } });
    state
        .create("a", &setting("api/long/one".into(), long))
        .await
        .map_err(err("long"))?;

    let actors = PgActorStateStore::from_state_store(state);
    let documents = [
        (
            "rsh-workers/session/0000",
            serde_json::json!({ "record": { "kind": "session", "body": { "summary": {
                "session_id": "s-1", "source": { "ip": ADDRESS } } } } }),
        ),
        (
            "rsh-workers/alert/0000",
            serde_json::json!({ "record": { "kind": "alert", "body": {
                "title": format!("scan from {ADDRESS}") } } }),
        ),
        (
            "cluster_ops",
            serde_json::json!({ "note": format!("block {ADDRESS}") }),
        ),
    ];
    for (namespace, document) in &documents {
        let value = serde_json::to_vec(document).map_err(err("document"))?;
        actors
            .compare_and_set(
                namespace,
                "much",
                None,
                value.into(),
                Some(Duration::from_secs(86_400)),
            )
            .await
            .map_err(err("keyed"))?;
    }
    let request = ErasureRequest {
        id: Id::generate(env),
        subject: format!("{ADDRESS}/32").parse().map_err(err("subject"))?,
        requested_by: None,
        reason: "data subject request".into(),
        status: ErasureStatus::Pending,
        report: serde_json::json!({}),
        completed_at: None,
    };
    state.create("a", &request).await.map_err(err("request"))?;
    let policy = Default::default();
    let jobs = Jobs {
        events,
        state,
        objects: Buckets::new().keyed(&actors),
        policy: &policy,
        actor: "system:retention",
    };
    let report = jobs.erase_source(request.id).await.map_err(err("erase"))?;
    if report.more
        || report.documents_listed.len() != MAX_LISTED
        || report.documents_listed_total < 1_401
        || !report.keyed_searched
        || (report.keyed_deleted, report.keyed_rewritten) != (1, 1)
    {
        return Err(format!(
            "listed {} of {}, keyed {} {} {}, more {}",
            report.documents_listed.len(),
            report.documents_listed_total,
            report.keyed_searched,
            report.keyed_deleted,
            report.keyed_rewritten,
            report.more
        ));
    }
    let stored = state
        .get::<ErasureRequest>(request.id)
        .await
        .map_err(err("get request"))?
        .ok_or("no request")?
        .record;
    if stored.status != ErasureStatus::Completed {
        return Err(format!("status {:?}", stored.status));
    }
    let id = request.id.to_string();
    let mut after = 0;
    let mut executed = Vec::new();
    loop {
        let page = state
            .audit_records(after, 1_000)
            .await
            .map_err(err("audit"))?;
        let Some(last) = page.last() else { break };
        after = last.seq;
        executed.extend(
            page.into_iter()
                .filter(|r| r.action == "erasure.execute" && r.subject_id == id),
        );
    }
    if executed.len() != 1 || executed.iter().any(|r| r.details.len() > 64 * 1024) {
        return Err(format!("{} records of the run", executed.len()));
    }
    Ok(())
}
