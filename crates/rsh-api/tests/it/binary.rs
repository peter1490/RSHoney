//! The `rsh-api` program itself, started with stores configured but unreachable: what it
//! demands before it serves outside development, and what it says about its stand-ins. No
//! store, network or Docker is needed (port 9 of the loopback interface refuses connections).
//! One test is the exception: the program on real stores, told to stop while its retention
//! pass deletes (`RSH_API_DOCKER_CLICKHOUSE=1`).

use std::io::{BufRead as _, BufReader, Read as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use rsh_base::{SystemEnv, TestEnv};

const WAIT: Duration = Duration::from_secs(120);

/// A fresh directory under the system's temporary directory, removed on drop.
struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "rsh-api-binary-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }

    /// A key file only its owner can read.
    fn key_file(&self, name: &str, text: &str) -> PathBuf {
        let p = self.0.join(name);
        std::fs::write(&p, text).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        p
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const SEAL: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
const SIGN: &str = "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff000102030405060708090a0b0c0d0e0f";

/// The program with unreachable stores and nothing inherited from the caller's environment.
fn program(vars: &[(&str, &Path)], extra: &[(&str, &str)]) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_rsh-api"));
    c.env_clear()
        .env("RSH_API_LISTEN", "127.0.0.1:0")
        .env("RSH_LOG_FORMAT", "json")
        .env("RSH_DATABASE_URL", "postgres://u:p@127.0.0.1:9/rsh")
        .env("RSH_CLICKHOUSE_URL", "http://127.0.0.1:9")
        .env("RSH_CLICKHOUSE_DATABASE", "rsh")
        .env("RSH_CLICKHOUSE_USER", "rsh")
        .env("RSH_CLICKHOUSE_PASSWORD", "p")
        .env("RSH_S3_ENDPOINT", "http://127.0.0.1:9")
        .env("RSH_S3_REGION", "us-east-1")
        .env("RSH_S3_ACCESS_KEY_ID", "k")
        .env("RSH_S3_SECRET_ACCESS_KEY", "s")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in vars {
        c.env(k, v);
    }
    for (k, v) in extra {
        c.env(k, v);
    }
    c
}

/// Runs to the end (the program refuses to start) and returns what it wrote.
fn refused(mut c: Command) -> String {
    let mut child = c.spawn().unwrap();
    let started = Instant::now();
    let status = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break s;
        }
        if started.elapsed() > WAIT {
            let _ = child.kill();
            panic!("the program served instead of refusing");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(!status.success());
    let mut text = String::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut text)
        .unwrap();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut text)
        .unwrap();
    text
}

/// Starts it, collects its log until it listens, then stops it.
fn listening(mut c: Command) -> String {
    let mut child = c.spawn().unwrap();
    let out = child.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    let reader = std::thread::spawn(move || {
        for line in BufReader::new(out).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let started = Instant::now();
    let mut log = String::new();
    let mut up = false;
    while started.elapsed() < WAIT && !up {
        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(line) => {
                up = line.contains("rsh-api listening");
                log.push_str(&line);
                log.push('\n');
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    drop(rx);
    let _ = reader.join();
    let mut errors = String::new();
    if let Some(mut e) = child.stderr.take() {
        let _ = e.read_to_string(&mut errors);
    }
    assert!(up, "never listened:\n{log}\n{errors}");
    log
}

#[test]
fn outside_development_it_refuses_to_start_without_its_keys() {
    let dir = Dir::new("refuse");
    let sealing = dir.key_file("sealing.keys", &format!("2026-01 {SEAL}\n"));
    let signing = dir.key_file("signing.key", SIGN);

    let text = refused(program(&[], &[]));
    assert!(text.contains("no sealing key"), "{text}");
    let text = refused(program(&[("RSH_API_SEALING_KEY_FILE", &sealing)], &[]));
    assert!(text.contains("no signing key"), "{text}");
    let text = refused(program(&[("RSH_API_SIGNING_KEY_FILE", &signing)], &[]));
    assert!(text.contains("no sealing key"), "{text}");

    // A key file that others can read is not used.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&sealing, std::fs::Permissions::from_mode(0o644)).unwrap();
        let text = refused(program(
            &[
                ("RSH_API_SEALING_KEY_FILE", &sealing),
                ("RSH_API_SIGNING_KEY_FILE", &signing),
            ],
            &[],
        ));
        assert!(text.contains("sealing.key_file"), "{text}");
        assert!(text.contains("0600"), "{text}");
        assert!(!text.contains(SEAL), "{text}");
    }
}

#[test]
fn with_its_keys_it_serves_and_names_every_stand_in() {
    let dir = Dir::new("serve");
    let sealing = dir.key_file("sealing.keys", &format!("2026-01 {SEAL}\n"));
    let signing = dir.key_file("signing.key", SIGN);
    let log = listening(program(
        &[
            ("RSH_API_SEALING_KEY_FILE", &sealing),
            ("RSH_API_SIGNING_KEY_FILE", &signing),
        ],
        &[],
    ));
    for capability in [
        "backups",
        "case_sync",
        "session_control",
        "retention",
        "single_sign_on",
    ] {
        assert!(
            log.lines().any(|l| l.contains("answers not_configured")
                && l.contains(&format!("\"capability\":\"{capability}\""))),
            "{capability} is not announced:\n{log}"
        );
    }
    // The audit forwarder comes with `[delivery]`, which is on unless it is turned off.
    assert!(!log.contains("audit_forwarding"), "{log}");
    // Lab replay has an adapter on the stores (it answers `not_configured` while no lab
    // worker key exists: `lab_worker`).
    assert!(!log.contains("\"capability\":\"lab_replay\""), "{log}");
    assert!(log.contains("reviewed stand-in"), "{log}");
    assert!(!log.contains("what it holds is lost on exit"), "{log}");
    assert!(
        !log.contains(SEAL) && !log.contains(SIGN),
        "a key was logged"
    );
}

#[test]
fn development_on_stores_starts_without_keys_and_says_what_that_costs() {
    let log = listening(program(&[], &[("RSH_API_DEV", "1")]));
    assert!(log.contains("no [sealing] key_file"), "{log}");
    assert!(log.contains("answers not_configured"), "{log}");
}

/// Events past every retention period: one a day, from 800 days ago back.
const OLD_DAYS: u64 = 150;

/// A server this test started.
struct Running(std::process::Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The program on PostgreSQL, ClickHouse and RustFS, told to stop (SIGTERM) while its
/// retention pass deletes: the delete under way is stopped, what had gone is counted, recorded
/// and audited, and the process exits within the grace period of compose (10 s). About two
/// minutes: a pass deletes one interval (a minute, the shortest) after the pass that counts.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sigterm_during_a_retention_pass_on_real_stores() {
    use rsh_api::backend::objects::Buckets;
    use rsh_api::backend::retention::PassRecord;
    use rsh_api::backend::{BackendLimits, StoreBackend};
    use rsh_api::inventory::StandInPolicy;
    use rsh_api::store::Repository;
    use rsh_core::event::{Dataset, Event};
    use rsh_store::Secret;
    use rsh_store::config::{PostgresConfig, QueryLimits};
    use rsh_store::events::{DeleteRequest, EventBatch, EventStore, Filter, TimeRange};
    use rsh_store::objects::MemoryObjects;
    use rsh_store::state::{PgStateStore, StateStore};
    use serde_json::Value;

    use crate::common::{Harness, relaxed};
    use crate::store::docker::{
        PASSWORD, POSTGRES_IMAGE, RUSTFS_IMAGE, S3_ACCESS, S3_SECRET, clickhouse, clickhouse_query,
        logs, stack_lock, start, wait_until,
    };

    if std::env::var("RSH_API_DOCKER_CLICKHOUSE").ok().as_deref() != Some("1") {
        eprintln!(
            "SKIPPED: set RSH_API_DOCKER_CLICKHOUSE=1 (starts PostgreSQL, ClickHouse and RustFS)"
        );
        return;
    }
    let _one = stack_lock().lock().await;
    let now = rsh_base::unix_seconds(&SystemEnv::new());
    let env = Arc::new(TestEnv::new(now, 61));
    let Some((ch, events)) = clickhouse(env.clone()).await else {
        return;
    };
    let Some(pg) = start(
        "term-pg",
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
        "term-s3",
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

    // What an attacker did long ago: days of events past the total period.
    let count = |events: Arc<dyn EventStore>, env: Arc<TestEnv>| async move {
        let now = rsh_core::Timestamp::now(env.as_ref() as &dyn rsh_base::Env);
        let back = now.checked_sub(Duration::from_secs(3650 * 86_400)).unwrap();
        events
            .count_matching(&DeleteRequest {
                range: TimeRange::new(back, now),
                filter: Filter::All,
            })
            .await
            .unwrap()
    };
    clickhouse_query(&ch, "SYSTEM STOP TTL MERGES rsh.events");
    let events: Arc<dyn EventStore> = events;
    let now = rsh_core::Timestamp::now(env.as_ref() as &dyn rsh_base::Env);
    // Few days per insert: one insert may not make more than 100 partitions.
    for chunk in (0..OLD_DAYS).collect::<Vec<_>>().chunks(50) {
        let old: Vec<Event> = chunk
            .iter()
            .map(|i| {
                let at = now
                    .checked_sub(Duration::from_secs((800 + i) * 86_400))
                    .unwrap();
                let mut e = Event::new(at, Dataset::Http);
                e.event.id = Some(format!("old-{i}"));
                e
            })
            .collect();
        let (batch, rejected) = EventBatch::from_events(&old, 1 << 20);
        assert!(rejected.is_empty());
        events.insert(&batch).await.unwrap();
    }
    assert_eq!(count(events.clone(), env.clone()).await, OLD_DAYS);

    let dir = Dir::new("term");
    let sealing = dir.key_file("sealing.keys", &format!("2026-01 {SEAL}\n"));
    let signing = dir.key_file("signing.key", SIGN);
    let config = dir.key_file(
        "api.toml",
        "[retention]\napply = true\ninterval_secs = 60\n",
    );
    let database = format!(
        "postgres://rsh:{PASSWORD}@127.0.0.1:{}/rsh?sslmode=disable",
        pg.port
    );
    let clickhouse_url = format!("http://127.0.0.1:{}", ch.port);
    let s3_url = format!("http://127.0.0.1:{}", s3.port);
    let keys = [
        ("RSH_API_SEALING_KEY_FILE", sealing.as_path()),
        ("RSH_API_SIGNING_KEY_FILE", signing.as_path()),
    ];
    let stores = [
        ("RSH_DATABASE_URL", database.as_str()),
        ("RSH_CLICKHOUSE_URL", clickhouse_url.as_str()),
        ("RSH_CLICKHOUSE_PASSWORD", PASSWORD),
        ("RSH_S3_ENDPOINT", s3_url.as_str()),
        ("RSH_S3_ACCESS_KEY_ID", S3_ACCESS),
        ("RSH_S3_SECRET_ACCESS_KEY", S3_SECRET),
    ];
    let migrated = wait_until(Duration::from_secs(120), || {
        let mut c = program(&keys, &stores);
        c.arg("--migrate");
        async move { c.output().is_ok_and(|o| o.status.success()) }
    })
    .await;
    assert!(
        migrated,
        "the stores were never migrated:\n{}\n{}",
        logs(&pg),
        logs(&s3)
    );

    let mut serve = program(&keys, &stores);
    serve.arg("--config").arg(&config);
    // Killed however the test ends: an assertion that fails leaves no server behind.
    let mut server = Running(serve.spawn().unwrap());
    let child = &mut server.0;
    let out = child.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    let reader = std::thread::spawn(move || {
        for line in BufReader::new(out).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let mut errors = child.stderr.take().unwrap();
    let complaints = std::thread::spawn(move || {
        let mut text = String::new();
        let _ = errors.read_to_string(&mut text);
        text
    });

    // The first pass counts and deletes nothing.
    let mut log = String::new();
    let started = Instant::now();
    let mut counted = false;
    while !counted && started.elapsed() < WAIT {
        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(line) => {
                counted = line.contains("retention counted and deleted nothing");
                log.push_str(&line);
                log.push('\n');
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    assert!(counted, "no counting pass:\n{log}");

    // The second deletes day by day. Once some days are gone, the delete under way is made to
    // wait in the server, and the program is told to stop.
    let under_way = wait_until(Duration::from_secs(150), || {
        let n = count(events.clone(), env.clone());
        async move { n.await < OLD_DAYS }
    })
    .await;
    assert!(under_way, "nothing was deleted:\n{log}");
    clickhouse_query(&ch, "SYSTEM STOP MERGES rsh.events");
    let pending = wait_until(Duration::from_secs(20), || {
        let e = events.clone();
        async move { e.pending_deletes().await.is_ok_and(|n| n > 0) }
    })
    .await;
    assert!(pending, "no delete under way");
    let term = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(term.success());
    let told = Instant::now();
    let mut status = None;
    while status.is_none() && told.elapsed() < Duration::from_secs(30) {
        status = child.try_wait().unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let took = told.elapsed();
    if status.is_none() {
        // Its output ends with it, which the readers wait for.
        let _ = child.kill();
        let _ = child.wait();
    }
    let _ = reader.join();
    log.extend(rx.try_iter().map(|l| l + "\n"));
    let errors = complaints.join().unwrap();
    let status = status.unwrap_or_else(|| panic!("did not exit:\n{log}\n{errors}"));
    eprintln!("stopped {took:?} after SIGTERM with a delete under way");
    assert!(status.success(), "{status}:\n{log}\n{errors}");
    assert!(
        took < Duration::from_secs(10),
        "{took:?} is longer than the grace period of compose:\n{log}"
    );
    assert!(log.contains("shutdown requested"), "{log}");
    assert!(!log.contains("did not stop in time"), "{log}");

    // No delete is left, and nothing of the stopped one commits afterwards.
    assert_eq!(events.pending_deletes().await.unwrap(), 0);
    let left = count(events.clone(), env.clone()).await;
    assert!(left > 0 && left < OLD_DAYS, "{left} of {OLD_DAYS} left");
    clickhouse_query(&ch, "SYSTEM START MERGES rsh.events");
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(count(events.clone(), env.clone()).await, left);

    // What went is in the pass record and in the audit log, with why the pass was cut short.
    let pg_cfg = PostgresConfig {
        url: Secret::new(database.clone()),
        max_connections: 4,
        ..PostgresConfig::default()
    };
    let state: Arc<dyn StateStore> =
        Arc::new(PgStateStore::connect(&pg_cfg, env.clone()).expect("pg pool"));
    let bucket = || Arc::new(MemoryObjects::new(env.clone()));
    let buckets = Buckets {
        captures: bucket(),
        artifacts: bucket(),
        samples: bucket(),
        profiles: bucket(),
    };
    let backend = Arc::new(StoreBackend::new(
        state.clone(),
        events.clone(),
        QueryLimits::default(),
        buckets,
        env.clone(),
        BackendLimits::default(),
    ));
    let h = Harness::build_on(backend, relaxed(), |b| {
        b.with_stand_ins(StandInPolicy::Development)
    })
    .await;
    let passes = h.app.port::<dyn Repository<PassRecord>>().unwrap();
    let record = passes.get("last").await.unwrap().unwrap().value;
    let gone = OLD_DAYS - left;
    assert_eq!(record.events_deleted, gone, "{record:?}");
    assert!(record.more, "{record:?}");
    assert!(
        record.problems.iter().any(|p| p.contains("shutting down")),
        "{record:?}"
    );
    // The pass recorded its own end: the next one has nothing unfinished to report.
    assert!(passes.get("under_way").await.unwrap().is_none());
    let audit = state.audit_records(0, 1000).await.unwrap();
    let detail = |action: &str, key: &str| -> Vec<Value> {
        audit
            .iter()
            .filter(|a| a.action == action)
            .map(|a| serde_json::from_str::<Value>(&a.details).unwrap()[key].clone())
            .collect()
    };
    assert_eq!(
        detail("retention.cut_short", "why"),
        ["the server is shutting down"]
    );
    let audited: u64 = detail("retention.downsample", "events_expired")
        .iter()
        .filter_map(Value::as_u64)
        .sum();
    assert_eq!(audited, gone);
    drop(h);
    drop(s3);
    drop(pg);
    drop(ch);
}
