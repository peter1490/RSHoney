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
    if report.applied != [5, 6] || report.version != migrations::expected_version() {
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
