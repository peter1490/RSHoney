//! Events store against a real ClickHouse (the dev stack's image, in a throwaway container
//! limited to 1 GB). Skips when Docker or the image is missing.
//!
//! The in-memory double is the oracle: every query runs on both and the results must be equal.

mod common;
#[path = "../../rsh-core/tests/common/mod.rs"]
#[allow(dead_code, clippy::all)]
mod core_samples;
#[path = "common/syn.rs"]
mod syn;

use std::collections::BTreeSet;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures::StreamExt;
use rsh_base::{Env, TestEnv};
use rsh_core::Timestamp;
use rsh_core::event::{Dataset, Event, FlatValue};
use rsh_store::config::{ClickHouseConfig, QueryLimits};
use rsh_store::events::pivot::layouts_query;
use rsh_store::events::schema::{EventsSchemaOptions, column_type, events_ddl};
use rsh_store::events::{
    AggregateQuery, AggregateResult, Aggregation, ClickHouseEventStore, ColumnRef, DeleteRequest,
    DimFilter, EventBatch, EventStore, ExportQuery, Filter, MemoryEventStore, Order, RefKind,
    RefScope, References, Rollup, RollupQuery, SearchQuery, SessionListQuery, SessionOrder, Spare,
    StoredEvent, SynFingerprint, SynMatch, TailQuery, TimeRange,
};
use rsh_store::retention::RetentionPolicy;
use rsh_store::{Secret, StoreError, StoreResult};

use common::docker::{self, CLICKHOUSE_IMAGE, Container};
use common::synth;

const PASSWORD: &str = "rsh-store-test";

type R<T> = Result<T, String>;

fn err<E: std::fmt::Display>(ctx: &str) -> impl FnOnce(E) -> String + '_ {
    move |e| format!("{ctx}: {e}")
}

fn start_clickhouse() -> Option<Container> {
    docker::start(
        "ch",
        CLICKHOUSE_IMAGE,
        &[
            ("CLICKHOUSE_DB", "rsh"),
            ("CLICKHOUSE_USER", "rsh"),
            ("CLICKHOUSE_PASSWORD", PASSWORD),
            ("CLICKHOUSE_DEFAULT_ACCESS_MANAGEMENT", "1"),
        ],
        &[
            "--memory",
            "1g",
            "--ulimit",
            "nofile=262144:262144",
            "-v",
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../deploy/dev/clickhouse/config.d/rsh-dev.xml:/etc/clickhouse-server/config.d/rsh-dev.xml:ro"
            ),
            "-v",
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/clickhouse-test-memory.xml:/etc/clickhouse-server/config.d/zz-rsh-store-test.xml:ro"
            ),
        ],
        8123,
        &[],
    )
}

fn config(port: u16, table: &str) -> ClickHouseConfig {
    ClickHouseConfig {
        url: format!("http://127.0.0.1:{port}"),
        database: "rsh".into(),
        user: "rsh".into(),
        password: Secret::new(PASSWORD),
        table: table.into(),
        ..ClickHouseConfig::default()
    }
}

fn day(d: u32) -> Timestamp {
    // 2026-12-01 + d days, 00:00 UTC.
    Timestamp::from_unix_seconds(1_796_083_200 + i64::from(d) * 86_400)
        .unwrap_or(Timestamp::UNIX_EPOCH)
}

async fn insert(store: &dyn EventStore, events: &[Event]) -> R<()> {
    let (batch, rejected) = EventBatch::from_events(events, 1 << 20);
    if !rejected.is_empty() {
        return Err(format!("rejected: {rejected:?}"));
    }
    for chunk in split(batch, 5_000) {
        store.insert(&chunk).await.map_err(err("insert"))?;
    }
    Ok(())
}

fn split(batch: EventBatch, max: usize) -> Vec<EventBatch> {
    let mut out = Vec::new();
    let mut todo = vec![batch];
    while let Some(b) = todo.pop() {
        if b.len() <= max {
            out.push(b);
        } else {
            let (a, c) = b.split();
            todo.push(c);
            todo.push(a);
        }
    }
    out
}

fn strip(rows: &[StoredEvent]) -> Vec<(String, Timestamp, rsh_core::event::FlatRow)> {
    rows.iter()
        .map(|r| (r.key.clone(), r.timestamp, r.row.clone()))
        .collect()
}

async fn search_all(store: &dyn EventStore, mut q: SearchQuery) -> StoreResult<Vec<StoredEvent>> {
    let mut out = Vec::new();
    loop {
        let page = store.search(&q).await?;
        out.extend(page.rows);
        match page.next {
            Some(c) => q.after = Some(c),
            None => return Ok(out),
        }
    }
}

/// Same outcome on both stores: equal rows, or an error of the same class.
async fn same_search(ch: &dyn EventStore, mem: &dyn EventStore, q: &SearchQuery) -> R<usize> {
    let a = search_all(ch, q.clone()).await;
    let b = search_all(mem, q.clone()).await;
    match (a, b) {
        (Ok(a), Ok(b)) => {
            let (sa, sb) = (strip(&a), strip(&b));
            if sa != sb {
                let first = sa.iter().zip(sb.iter()).position(|(x, y)| x != y);
                let detail = first.map(|i| {
                    format!(
                        "first difference at {i}:\n ch  {:?}\n mem {:?}",
                        sa.get(i),
                        sb.get(i)
                    )
                });
                return Err(format!(
                    "search differs for {q:?}: clickhouse {} rows, memory {} rows; {}",
                    sa.len(),
                    sb.len(),
                    detail.unwrap_or_else(|| "one is a prefix of the other".into())
                ));
            }
            Ok(sa.len())
        }
        (Err(a), Err(b)) if std::mem::discriminant(&a) == std::mem::discriminant(&b) => Ok(0),
        (a, b) => Err(format!(
            "outcome differs for {q:?}: clickhouse {:?} memory {:?}",
            a.map(|r| r.len()),
            b.map(|r| r.len())
        )),
    }
}

async fn same_aggregate(ch: &dyn EventStore, mem: &dyn EventStore, q: &AggregateQuery) -> R<()> {
    let a = ch.aggregate(q).await;
    let b = mem.aggregate(q).await;
    match (&a, &b) {
        (Ok(x), Ok(y)) if x == y => Ok(()),
        (Err(x), Err(y)) if std::mem::discriminant(x) == std::mem::discriminant(y) => Ok(()),
        _ => Err(format!(
            "aggregate differs for {q:?}:\n ch  {a:?}\n mem {b:?}"
        )),
    }
}

async fn same_rollup(ch: &dyn EventStore, mem: &dyn EventStore, q: &RollupQuery) -> R<usize> {
    let a = ch.rollup(q).await;
    let b = mem.rollup(q).await;
    match (&a, &b) {
        (Ok(x), Ok(y)) if x == y => Ok(x.len()),
        (Err(x), Err(y)) if std::mem::discriminant(x) == std::mem::discriminant(y) => Ok(0),
        _ => Err(format!("rollup differs for {q:?}:\n ch  {a:?}\n mem {b:?}")),
    }
}

fn filters() -> Vec<Filter> {
    use Filter as F;
    let s = |v: &str| v.to_owned();
    vec![
        F::All,
        F::eq("event_dataset", "rshoney.credential"),
        F::eq("source_ip", "203.0.113.5"),
        F::eq("source_ip", "2001:db8:0:7::1"),
        F::Cidr {
            column: s("source_ip"),
            value: s("203.0.113.0/28"),
        },
        F::Cidr {
            column: s("source_ip"),
            value: s("2001:db8::/32"),
        },
        F::Cidr {
            column: s("source_ip"),
            value: s("::ffff:203.0.113.0/124"),
        },
        F::Ne {
            column: s("user_name"),
            value: "root".into(),
        },
        F::Lt {
            column: s("source_port"),
            value: 20_000u64.into(),
        },
        F::Le {
            column: s("source_port"),
            value: 1_100u64.into(),
        },
        F::Gt {
            column: s("rshoney_novelty"),
            value: 0.5f64.into(),
        },
        F::Ge {
            column: s("rshoney_novelty"),
            value: 0.07f64.into(),
        },
        F::Lt {
            column: s("user_name"),
            value: "b".into(),
        },
        F::Ge {
            column: s("source_ip"),
            value: "203.0.113.30".into(),
        },
        F::Ge {
            column: s("timestamp"),
            value: "2026-12-02T00:30:00Z".into(),
        },
        F::is_in("user_name", ["root", "admin"]),
        F::is_in("destination_port", [443u64, 22]),
        F::is_in("source_ip", ["203.0.113.1", "2001:db8:0:e::1"]),
        F::IsNull {
            column: s("user_name"),
        },
        F::NotNull {
            column: s("rshoney_novelty"),
        },
        F::Contains {
            column: s("url_original"),
            value: s("login"),
            case_insensitive: false,
        },
        F::Contains {
            column: s("user_name"),
            value: s("ADMIN"),
            case_insensitive: true,
        },
        F::Contains {
            column: s("user_name"),
            value: s("ADMIN"),
            case_insensitive: false,
        },
        F::Prefix {
            column: s("url_path"),
            value: s("/cgi"),
        },
        F::Has {
            column: s("rshoney_attribution_vuln"),
            value: s("CVE-2024-21762"),
        },
        F::Has {
            column: s("related_user"),
            value: s("root"),
        },
        F::HasAny {
            column: s("event_category"),
            values: vec![s("authentication"), s("network")],
        },
        F::text("passwd"),
        F::text("LOGIN"),
        F::negate(F::eq("user_name", "root")),
        F::eq("tls_established", true),
        F::eq("event_id", "w-0000003"),
        F::and([
            F::eq("event_dataset", "rshoney.http"),
            F::or([
                F::text("wp-login"),
                F::Prefix {
                    column: s("url_path"),
                    value: s("/owa"),
                },
            ]),
        ]),
        F::or([]),
        F::and([]),
        F::negate(F::or([
            F::IsNull {
                column: s("source_ip"),
            },
            F::Cidr {
                column: s("source_ip"),
                value: s("203.0.113.0/26"),
            },
        ])),
    ]
}

fn aggregations() -> Vec<Aggregation> {
    use Aggregation as A;
    let s = |v: &str| v.to_owned();
    vec![
        A::Count,
        A::CountDistinct {
            column: s("source_ip"),
        },
        A::CountDistinct {
            column: s("user_name"),
        },
        A::CountDistinct {
            column: s("related_ip"),
        },
        A::TopN {
            column: s("user_name"),
            limit: 5,
        },
        A::TopN {
            column: s("source_ip"),
            limit: 10,
        },
        A::TopN {
            column: s("event_category"),
            limit: 5,
        },
        A::TopN {
            column: s("rshoney_novelty"),
            limit: 4,
        },
        A::TopN {
            column: s("destination_port"),
            limit: 3,
        },
        A::Histogram {
            interval_seconds: 60,
            split_by: None,
        },
        A::Histogram {
            interval_seconds: 3_600,
            split_by: Some(s("event_dataset")),
        },
        A::Histogram {
            interval_seconds: 86_400,
            split_by: Some(s("user_name")),
        },
    ]
}

fn rollup_queries(range: TimeRange) -> Vec<RollupQuery> {
    let mut out = Vec::new();
    for r in Rollup::ALL {
        let spec = r.spec();
        out.push(RollupQuery {
            rollup: r,
            range,
            filters: Vec::new(),
            group_by: Vec::new(),
            order_by: None,
            limit: 10,
        });
        out.push(RollupQuery {
            rollup: r,
            range,
            filters: Vec::new(),
            group_by: spec.dims.iter().map(|d| d.name.to_owned()).collect(),
            order_by: None,
            limit: 1_000,
        });
        if let Some(d) = spec.dims.first() {
            out.push(RollupQuery {
                rollup: r,
                range,
                filters: Vec::new(),
                group_by: vec![d.name.to_owned()],
                order_by: spec.metrics.get(1).map(|m| m.name.to_owned()),
                limit: 3,
            });
        }
    }
    out.push(RollupQuery {
        rollup: Rollup::SourceDaily,
        range,
        filters: vec![DimFilter {
            dim: "source_ip".into(),
            values: vec!["203.0.113.5".into(), "2001:db8:0:7::1".into()],
        }],
        group_by: vec!["source_ip".into()],
        order_by: None,
        limit: 10,
    });
    out.push(RollupQuery {
        rollup: Rollup::UsernameDaily,
        range,
        filters: vec![DimFilter {
            dim: "user_name".into(),
            values: vec!["root".into()],
        }],
        group_by: vec!["user_name".into()],
        order_by: Some("attempts".into()),
        limit: 10,
    });
    out
}

async fn total(store: &dyn EventStore, range: TimeRange) -> R<u64> {
    match store
        .aggregate(&AggregateQuery {
            range,
            filter: Filter::All,
            aggregation: Aggregation::Count,
        })
        .await
        .map_err(err("count"))?
    {
        AggregateResult::Count(n) => Ok(n),
        other => Err(format!("unexpected {other:?}")),
    }
}

/// Starts the server (or attaches to `RSH_STORE_CH_CONTAINER=<name>:<port>`) and waits until
/// the entrypoint has created the user and database. `None` when Docker is unavailable.
async fn ready_clickhouse() -> Option<Container> {
    let container = match std::env::var("RSH_STORE_CH_CONTAINER") {
        Ok(spec) => Container::existing(&spec).expect("RSH_STORE_CH_CONTAINER=<name>:<port>"),
        Err(_) => start_clickhouse()?,
    };
    let probe = ClickHouseEventStore::new(
        config(container.host_port, "events"),
        Default::default(),
        Arc::new(TestEnv::default()),
    )
    .expect("store");
    let probe = &probe;
    let ready = docker::wait_until(Duration::from_secs(90), || async move {
        probe.health().await.reachable
    })
    .await;
    assert!(
        ready,
        "clickhouse did not start:\n{}",
        docker::logs(&container)
    );
    // The entrypoint creates the user and database just after the server answers.
    tokio::time::sleep(Duration::from_secs(2)).await;
    Some(container)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clickhouse_backend() {
    // RSH_STORE_CH_CONTAINER=<name>:<port> reuses a running container (debugging);
    // RSH_STORE_STEPS=a,b runs only the named steps.
    let steps = std::env::var("RSH_STORE_STEPS").ok();
    let wanted = |name: &str| {
        steps
            .as_deref()
            .is_none_or(|s| s.split(',').any(|x| x == name))
    };
    let Some(container) = ready_clickhouse().await else {
        return;
    };
    let port = container.host_port;

    let mut failures = Vec::new();
    macro_rules! step {
        ($name:literal, $e:expr) => {{
            if !wanted($name) {
                eprintln!("skip {}", $name);
            } else {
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
    step!("init_sql_file_applies_twice", init_sql_file(&container));
    step!("schema_and_health", schema_and_health(port));
    step!("retention_changes", retention_changes(&container));
    step!("retention_read_back", retention_read_back(&container));
    step!(
        "retention_holds_and_migrations",
        retention_holds_and_migrations(&container)
    );
    step!(
        "retention_running_merge",
        retention_running_merge(&container)
    );
    step!("retention_delete_steps", retention_delete_steps(&container));
    step!("retention_grants", retention_grants(&container));
    step!("client_syn_columns", client_syn_columns(&container));
    step!("large_reference_sets", large_reference_sets(&container));
    step!("values_of_a_set", values_of_a_set(&container));
    step!("round_trip_every_dataset", round_trip(port));
    step!("idempotent_reinsert_and_rollups", idempotent(port));
    step!("differential_queries", differential(port));
    step!("hostile_strings", hostile(port));
    step!("pagination_under_concurrent_inserts", pagination(port));
    step!("tail_export_delete", tail_export_delete(port));
    step!("conformance", conformance_suite(port));
    // The load step measures one events table on a fresh server, as a node runs it. In the
    // container used above, ClickHouse 26 (memory_worker_dynamic_hard_limit) had lowered its
    // hard limit to about 500 MiB, just above the resident memory the earlier steps had left
    // in the allocator, and dropping their tables did not raise it. The first container is
    // removed before the second starts (one container at a time).
    let reused = std::env::var_os("RSH_STORE_CH_CONTAINER").is_some();
    drop(container);
    if wanted("load") {
        match ready_clickhouse().await {
            Some(c) => step!("load", async {
                if reused {
                    quiet_server(&c)?;
                }
                load(c.host_port).await?;
                failed_merges(&c)
            }),
            None => failures.push("load: second container did not start".into()),
        }
    } else {
        eprintln!("skip load");
    }
    assert!(
        failures.is_empty(),
        "{} step(s) failed:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// The checked-in `deploy/dev/init/clickhouse/*.sql` run the way `just dev-migrate` runs them,
/// twice, into a fresh database.
async fn init_sql_file(c: &Container) -> R<()> {
    let dir = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../deploy/dev/init/clickhouse"
    );
    let mut files: Vec<_> = std::fs::read_dir(dir)
        .map_err(err("read init dir"))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "sql"))
        .collect();
    files.sort();
    if files.is_empty() {
        return Err("no init files".into());
    }
    let run = |args: &[&str], input: Option<&[u8]>| -> R<String> {
        use std::io::Write;
        let mut child = Command::new("docker")
            .args(["exec", "-i", &c.name])
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(err("docker exec"))?;
        if let (Some(mut stdin), Some(data)) = (child.stdin.take(), input) {
            stdin.write_all(data).map_err(err("stdin"))?;
        }
        let out = child.wait_with_output().map_err(err("wait"))?;
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).into_owned());
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    };
    let client = ["clickhouse-client", "--user", "rsh", "--password", PASSWORD];
    let mut q = client.to_vec();
    q.extend(["--query", "CREATE DATABASE IF NOT EXISTS init_check"]);
    run(&q, None)?;
    for round in 0..2 {
        for f in &files {
            let sql = std::fs::read(f).map_err(err("read"))?;
            let mut a = client.to_vec();
            a.extend(["--database", "init_check", "--multiquery"]);
            run(&a, Some(&sql)).map_err(|e| format!("round {round} {}: {e}", f.display()))?;
        }
    }
    let mut q = client.to_vec();
    q.extend([
        "--query",
        "SELECT name FROM system.tables WHERE database = 'init_check' ORDER BY name",
    ]);
    let got: Vec<String> = run(&q, None)?.lines().map(str::to_owned).collect();
    // Every table and view the schema's statements create, so that a new one is expected
    // here without anybody changing this step.
    let mut want: Vec<String> = events_ddl(&EventsSchemaOptions::default())
        .iter()
        .filter_map(|s| {
            let rest = s
                .sql
                .strip_prefix("CREATE TABLE IF NOT EXISTS ")
                .or_else(|| {
                    s.sql
                        .strip_prefix("CREATE MATERIALIZED VIEW IF NOT EXISTS ")
                })?;
            rest.split('`').nth(1).map(str::to_owned)
        })
        .collect();
    want.sort();
    if !want.iter().any(|t| t == "events") || got != want {
        return Err(format!("expected {want:?} in init_check, found {got:?}"));
    }
    let mut q = client.to_vec();
    q.extend(["--query", "DROP DATABASE init_check SYNC"]);
    run(&q, None)?;
    Ok(())
}

/// Fails when a background merge of the load table failed. Inserts keep succeeding while
/// merges fail and retry, so this is the only symptom of a merge that does not fit in memory
/// (horizontal merges of the wide events table did not, before vertical merges were forced).
fn failed_merges(c: &Container) -> R<()> {
    let q = "SYSTEM FLUSH LOGS; SELECT count(), countIf(error != 0), \
             anyIf(substring(exception, 1, 200), error != 0) FROM system.part_log \
             WHERE event_type = 'MergeParts' AND table = 'events_load'";
    let out = Command::new("docker")
        .args(["exec", &c.name, "clickhouse-client", "--user", "rsh"])
        .args(["--password", PASSWORD, "--multiquery", "--query", q])
        .output()
        .map_err(err("docker exec"))?;
    if !out.status.success() {
        return Err(format!(
            "part_log: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let mut cols = text.trim().splitn(3, '\t');
    let merges: u64 = cols.next().unwrap_or("").parse().map_err(err("merges"))?;
    let failed: u64 = cols.next().unwrap_or("").parse().map_err(err("failed"))?;
    eprintln!("load: {merges} merges of the events table, {failed} failed");
    if failed > 0 {
        return Err(format!(
            "{failed} of {merges} merges failed: {}",
            cols.next().unwrap_or("")
        ));
    }
    Ok(())
}

/// Drops what earlier steps left behind when the load step runs on a reused container
/// (`RSH_STORE_CH_CONTAINER`), so it measures one events table.
fn quiet_server(c: &Container) -> R<()> {
    for q in ["DROP DATABASE IF EXISTS rsh SYNC", "CREATE DATABASE rsh"] {
        let out = Command::new("docker")
            .args(["exec", &c.name, "clickhouse-client", "--user", "rsh"])
            .args(["--password", PASSWORD, "--query", q])
            .output()
            .map_err(err("docker exec"))?;
        if !out.status.success() {
            return Err(format!("{q}: {}", String::from_utf8_lossy(&out.stderr)));
        }
    }
    Ok(())
}

async fn schema_and_health(port: u16) -> R<()> {
    let env: Arc<dyn Env> = Arc::new(TestEnv::default());
    let store = ClickHouseEventStore::new(config(port, "events"), Default::default(), env)
        .map_err(err("new"))?;
    let before = store.health().await;
    if before.schema_current {
        return Err("schema reported current before ensure_schema".into());
    }
    let v1 = store
        .ensure_schema()
        .await
        .map_err(err("ensure_schema 1"))?;
    let v2 = store
        .ensure_schema()
        .await
        .map_err(err("ensure_schema 2"))?;
    if v1 != v2 || v1.checksum != store.expected_checksum() {
        return Err(format!("schema versions differ: {v1:?} {v2:?}"));
    }
    let recorded = store
        .schema_version()
        .await
        .map_err(err("schema_version"))?
        .ok_or("no recorded version")?;
    if recorded != v1 {
        return Err(format!("recorded {recorded:?} expected {v1:?}"));
    }
    let h = store.health().await;
    if !h.is_healthy() {
        return Err(format!("unhealthy: {h:?}"));
    }
    // Wrong password: a typed, non-retryable error.
    let mut bad = config(port, "events");
    bad.password = Secret::new("wrong");
    let bad = ClickHouseEventStore::new(bad, Default::default(), Arc::new(TestEnv::default()))
        .map_err(err("new"))?;
    match bad.health().await {
        h if h.reachable && h.detail.is_some() && !h.is_healthy() => {}
        h => return Err(format!("bad password health: {h:?}")),
    }
    match bad.ensure_schema().await {
        Err(StoreError::Forbidden(_)) => Ok(()),
        other => Err(format!("bad password ensure_schema: {other:?}")),
    }
}

/// The server expires rows by event date on its own clock, and these tests write fixed dates:
/// without this, credential events would be deleted 90 days after them and the server would
/// disagree with the double from then on.
fn keep_everything() -> RetentionPolicy {
    RetentionPolicy {
        events_hot_days: 20_000,
        events_total_days: 20_000,
        credentials_days: 20_000,
        source_rollup_days: 20_000,
        aggregates_days: None,
        ..RetentionPolicy::default()
    }
}

async fn fresh(
    port: u16,
    table: &str,
) -> R<(ClickHouseEventStore, MemoryEventStore, Arc<TestEnv>)> {
    let env = Arc::new(TestEnv::default());
    let dyn_env: Arc<dyn Env> = env.clone();
    let ch = ClickHouseEventStore::new(config(port, table), keep_everything(), dyn_env.clone())
        .map_err(err("new"))?;
    ch.ensure_schema().await.map_err(err("ensure_schema"))?;
    let mem = MemoryEventStore::new(dyn_env, QueryLimits::default(), 2_000_000);
    Ok((ch, mem, env))
}

/// Every table of one events store: the events table and its roll-ups.
fn all_tables(table: &str) -> Vec<String> {
    let mut tables = vec![table.to_owned()];
    tables.extend(Rollup::ALL.map(|r| r.spec().table(table)));
    tables
}

/// No period makes a rule that deletes rows: migrations and tier moves leave every table
/// without one.
async fn retention_changes(c: &Container) -> R<()> {
    let bounded = RetentionPolicy::default();
    let forever = RetentionPolicy {
        aggregates_days: None,
        ..RetentionPolicy::default()
    };
    for (what, retention) in [
        ("new, indefinite", &forever),
        ("bounded", &bounded),
        ("indefinite again", &forever),
    ] {
        let ch = ClickHouseEventStore::new(
            config(c.host_port, "events_ret"),
            retention.clone(),
            Arc::new(TestEnv::default()),
        )
        .map_err(err("new"))?;
        for round in 0..2 {
            ch.ensure_schema()
                .await
                .map_err(|e| format!("{what}, round {round}: {e}"))?;
            ch.apply_retention(retention)
                .await
                .map_err(|e| format!("{what}, apply {round}: {e}"))?;
        }
        for table in all_tables("events_ret") {
            let clause = table_clause(c, &table)?;
            if !clause.is_empty() {
                return Err(format!("{what}: {table} has a rule: {clause}"));
            }
        }
    }
    Ok(())
}

/// Rules are read back from the server's own table definitions: a tier move that is not in
/// place and a rule that deletes rows are told, and the latter can be removed.
async fn retention_read_back(c: &Container) -> R<()> {
    let store = ClickHouseEventStore::new(
        config(c.host_port, "events_apply"),
        RetentionPolicy::default(),
        Arc::new(TestEnv::default()),
    )
    .map_err(err("new"))?;
    store.ensure_schema().await.map_err(err("ensure_schema"))?;
    let policy = RetentionPolicy::default();
    store.apply_retention(&policy).await.map_err(err("apply"))?;
    let drift = store.retention_drift(&policy).await.map_err(err("drift"))?;
    if !drift.is_empty() {
        return Err(format!("drift after applying: {drift:?}"));
    }

    // A move to a volume the server does not have is refused, and told.
    let cold = RetentionPolicy {
        events_cold_volume: Some("nowhere".into()),
        ..policy.clone()
    };
    if store.apply_retention(&cold).await.is_ok() {
        return Err("a move to a volume that does not exist was taken".into());
    }
    let drift = store
        .retention_drift(&cold)
        .await
        .map_err(err("drift cold"))?;
    if !drift.iter().any(|d| d.contains("has no rule to")) {
        return Err(format!("{drift:?}"));
    }

    // Rules set behind the store's back, on the events table and on a roll-up.
    client(
        c,
        "ALTER TABLE rsh.events_apply MODIFY TTL toDateTime(timestamp) + INTERVAL 7 DAY",
    )?;
    client(
        c,
        "ALTER TABLE rsh.events_apply_hourly MODIFY TTL bucket + INTERVAL 7 DAY",
    )?;
    let drift = store
        .retention_drift(&policy)
        .await
        .map_err(err("drift tampered"))?;
    let told: Vec<&String> = drift
        .iter()
        .filter(|d| d.contains("deletes rows by itself"))
        .collect();
    if told.len() != 2 {
        return Err(format!("{drift:?}"));
    }
    store
        .remove_delete_rules(Duration::from_secs(60))
        .await
        .map_err(err("remove"))?;
    for table in ["events_apply", "events_apply_hourly"] {
        let clause = table_clause(c, table)?;
        if !clause.is_empty() {
            return Err(format!("{table} keeps its rule: {clause}"));
        }
    }
    let drift = store.retention_drift(&policy).await.map_err(err("drift"))?;
    if !drift.is_empty() {
        return Err(format!("drift after removing: {drift:?}"));
    }
    Ok(())
}

/// Rows `days` old.
fn aged(days: u64, n: u64, tag: &str) -> R<Vec<Event>> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(err("clock"))?
        .as_secs();
    (0..n)
        .map(|i| {
            let at = i64::try_from(now.saturating_sub(days * 86_400 + i)).map_err(err("time"))?;
            let at = Timestamp::from_unix_seconds(at).ok_or("time out of range")?;
            let mut e = Event::new(at, Dataset::Http);
            e.event.id = Some(format!("{tag}-{i}"));
            Ok(e)
        })
        .collect()
}

/// `n` rows of one day, 400 days ago, around its noon: one partition whatever the hour.
fn one_day(n: i64, tag: &str) -> R<Vec<Event>> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(err("clock"))?
        .as_secs();
    let noon = i64::try_from((now / 86_400 - 400) * 86_400 + 43_200).map_err(err("noon"))?;
    Ok((0..n)
        .map(|i| {
            let at = Timestamp::from_unix_seconds(noon + i % 3600).unwrap_or(Timestamp::UNIX_EPOCH);
            let mut e = Event::new(at, Dataset::Http);
            e.event.id = Some(format!("{tag}-{i}"));
            e
        })
        .collect())
}

/// The TTL clause of `table` as the server writes it, empty when it has none.
fn table_clause(c: &Container, table: &str) -> R<String> {
    let create = client(
        c,
        &format!(
            "SELECT substring(create_table_query, position(create_table_query, ' ORDER BY ')) \
             FROM system.tables WHERE database = 'rsh' AND name = '{table}'"
        ),
    )?;
    let clause = create.split(" SETTINGS ").next().unwrap_or_default();
    Ok(clause
        .split_once(" TTL ")
        .map(|(_, ttl)| ttl.to_owned())
        .unwrap_or_default())
}

/// The rows of `table` once merges have had their way with it.
fn merged_rows(c: &Container, table: &str) -> R<String> {
    client(c, &format!("OPTIMIZE TABLE rsh.{table} FINAL"))?;
    client(c, &format!("SELECT count() FROM rsh.{table} FINAL"))
}

/// A table with the rules an older version set, expiry merges stopped, and rows past them.
fn old_table(c: &Container, table: &str) -> R<()> {
    client(c, &format!("SYSTEM STOP TTL MERGES rsh.{table}"))?;
    client(
        c,
        &format!(
            "ALTER TABLE rsh.{table} MODIFY TTL \
             toDateTime(timestamp) + INTERVAL 30 DAY DELETE, \
             toDateTime(timestamp) + INTERVAL 7 DAY DELETE WHERE rshoney_decoy_id = 'int'"
        ),
    )
    .map(drop)
}

/// An older version's delete rules are removed by a migration, rows already dated included,
/// and nothing deletes by itself afterwards, whatever state the merges were left in.
async fn retention_holds_and_migrations(c: &Container) -> R<()> {
    let policy = RetentionPolicy::default();
    let store = ClickHouseEventStore::new(
        config(c.host_port, "events_hold"),
        policy.clone(),
        Arc::new(TestEnv::default()),
    )
    .map_err(err("new"))?;
    store.ensure_schema().await.map_err(err("ensure_schema"))?;
    insert(&store, &aged(400, 10, "old")?).await?;
    let rows = merged_rows(c, "events_hold")?;
    if rows != "10" {
        return Err(format!("{rows} old rows left of 10 without any rule"));
    }

    // Rows dated by delete rules, not yet merged away.
    client(c, "TRUNCATE TABLE rsh.events_hold")?;
    old_table(c, "events_hold")?;
    insert(&store, &aged(400, 10, "dated")?).await?;
    // The migration of a new deployment.
    store.ensure_schema().await.map_err(err("migrate"))?;
    for table in all_tables("events_hold") {
        let clause = table_clause(c, &table)?;
        if !clause.is_empty() {
            return Err(format!("{table} keeps a rule: {clause}"));
        }
    }
    client(c, "SYSTEM START TTL MERGES rsh.events_hold")?;
    let rows = merged_rows(c, "events_hold")?;
    if rows != "10" {
        return Err(format!("{rows} rows left of 10 after the rules went"));
    }
    // The same without a migration: the first protection removes them.
    client(
        c,
        "ALTER TABLE rsh.events_hold_hourly MODIFY TTL bucket + INTERVAL 1 DAY",
    )?;
    store
        .remove_delete_rules(Duration::from_secs(60))
        .await
        .map_err(err("remove"))?;
    let clause = table_clause(c, "events_hold_hourly")?;
    if !clause.is_empty() {
        return Err(format!("the roll-up keeps its rule: {clause}"));
    }
    Ok(())
}

/// A merge that started under a delete rule is waited for after the rule is gone: a
/// protection that follows is not overtaken by it.
async fn retention_running_merge(c: &Container) -> R<()> {
    let store = ClickHouseEventStore::new(
        config(c.host_port, "events_merge"),
        RetentionPolicy::default(),
        Arc::new(TestEnv::default()),
    )
    .map_err(err("new"))?;
    store.ensure_schema().await.map_err(err("ensure_schema"))?;
    client(c, "SYSTEM STOP MERGES rsh.events_merge")?;
    for n in 0..4 {
        insert(&store, &one_day(15_000, &format!("m{n}"))?).await?;
    }
    // A rule that deletes a tenth of the rows and takes seconds to evaluate, a small block at
    // a time, so that the merge that applies it can be caught running.
    client(
        c,
        "ALTER TABLE rsh.events_merge MODIFY SETTING merge_max_block_size = 64",
    )?;
    client(
        c,
        "ALTER TABLE rsh.events_merge MODIFY TTL toDateTime(timestamp) + INTERVAL 30 DAY DELETE \
         WHERE sipHash64(repeat(assumeNotNull(event_id), 20000)) % 10 = 0 \
         SETTINGS materialize_ttl_after_modify = 0",
    )?;
    client(c, "SYSTEM START MERGES rsh.events_merge")?;
    let name = c.name.clone();
    let merging = std::thread::spawn(move || {
        Command::new("docker")
            .args(["exec", &name, "clickhouse-client", "--user", "rsh"])
            .args(["--password", PASSWORD, "--query"])
            .arg("OPTIMIZE TABLE rsh.events_merge FINAL")
            .output()
    });
    let running = "SELECT count() FROM system.merges WHERE database = 'rsh' \
                   AND table = 'events_merge' AND NOT is_mutation";
    let mut seen = false;
    for _ in 0..100 {
        if client(c, running)? != "0" {
            seen = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    if !seen {
        return Err("no merge ran".into());
    }
    let removed = Instant::now();
    let busy = store.remove_delete_rules(Duration::from_millis(100)).await;
    let still = client(c, running)?;
    match busy {
        Err(StoreError::Unavailable(_)) if still != "0" => {}
        other => return Err(format!("merge running ({still}), answer {other:?}")),
    }
    if !table_clause(c, "events_merge")?.is_empty() {
        return Err("the rule stays while the merge is waited for".into());
    }
    store
        .remove_delete_rules(Duration::from_secs(240))
        .await
        .map_err(err("waited"))?;
    // No merge that began before the rule went is left (later ones have no rule).
    let older = format!(
        "{running} AND elapsed > {}",
        removed.elapsed().as_secs_f64()
    );
    if client(c, &older)? != "0" {
        return Err("a merge that began under the rule still runs after the wait".into());
    }
    let out = merging
        .join()
        .map_err(|_| "merge thread".to_owned())?
        .map_err(err("optimize"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).into_owned());
    }
    // What the merge did under the old rule is done: what is left now stays.
    let left = client(c, "SELECT count() FROM rsh.events_merge FINAL")?;
    if left == "60000" {
        return Err("the merge applied no rule: it proves nothing".into());
    }
    let after = merged_rows(c, "events_merge")?;
    if left != after {
        return Err(format!("{left} rows after the wait, {after} after merging"));
    }
    Ok(())
}

fn whole_day(events: &[Event]) -> R<(DeleteRequest, Timestamp)> {
    let first = events.first().ok_or("no events")?.timestamp;
    let day = first.unix_seconds().div_euclid(86_400) * 86_400;
    let from = Timestamp::from_unix_seconds(day - 2 * 86_400).ok_or("day")?;
    let to = Timestamp::from_unix_seconds(day + 2 * 86_400).ok_or("day")?;
    Ok((
        DeleteRequest {
            range: TimeRange { from, to },
            filter: Filter::All,
        },
        Timestamp::from_unix_seconds(day).ok_or("day")?,
    ))
}

async fn until_no_delete(store: &ClickHouseEventStore) -> R<()> {
    for _ in 0..600 {
        if store.pending_deletes().await.map_err(err("pending"))? == 0 {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Err("a delete never finished".into())
}

/// A delete reads what it spares when it runs: what is protected after it was sent survives
/// it, a delete that waits is seen and can be stopped, and 20 000 references are one request.
async fn retention_delete_steps(c: &Container) -> R<()> {
    let store = ClickHouseEventStore::new(
        config(c.host_port, "events_step"),
        RetentionPolicy::default(),
        Arc::new(TestEnv::default()),
    )
    .map_err(err("new"))?;
    store.ensure_schema().await.map_err(err("ensure_schema"))?;
    let events = one_day(30_000, "step")?;
    insert(&store, &events).await?;
    let (request, day) = whole_day(&events)?;
    let referred = References {
        event_ids: (0..20_000).map(|i| format!("step-{i}")).collect(),
        ..References::default()
    };
    let mark = store.reference_mark().await.map_err(err("mark"))?;
    store
        .set_references(&RefScope::Retention, &referred)
        .await
        .map_err(err("references"))?;
    let spare = Spare {
        scope: RefScope::Retention,
        since: mark,
    };
    let taken = store
        .count_sparing(&request, &spare)
        .await
        .map_err(err("count"))?;
    if taken != 10_000 {
        return Err(format!("{taken} counted of 10000"));
    }
    let days = store
        .days_sparing(&request, &spare, 10)
        .await
        .map_err(err("days"))?;
    if days != vec![day] {
        return Err(format!("{days:?}, expected {day}"));
    }

    // The delete is sent and waits: a client would have given up long ago.
    client(c, "SYSTEM STOP MERGES rsh.events_step")?;
    store
        .start_delete(&request, &spare, day)
        .await
        .map_err(err("start"))?;
    if store.pending_deletes().await.map_err(err("pending"))? != 1 {
        return Err("the waiting delete is not seen".into());
    }
    // A case takes 100 of the rows the delete was going to take.
    let late = References {
        event_ids: (20_000..20_100).map(|i| format!("step-{i}")).collect(),
        ..References::default()
    };
    store.add_protected(&late).await.map_err(err("protect"))?;
    client(c, "SYSTEM START MERGES rsh.events_step")?;
    until_no_delete(&store).await?;
    let left = client(c, "SELECT count() FROM rsh.events_step FINAL")?;
    if left != "20100" {
        return Err(format!("{left} rows left, expected 20100"));
    }

    // Stopped before it ran, it removes nothing and is gone.
    client(c, "SYSTEM STOP MERGES rsh.events_step")?;
    let nothing = References::default();
    let mark = store.reference_mark().await.map_err(err("mark"))?;
    store
        .set_references(&RefScope::Retention, &nothing)
        .await
        .map_err(err("references"))?;
    let spare = Spare {
        scope: RefScope::Retention,
        since: mark,
    };
    store
        .start_delete(&request, &spare, day)
        .await
        .map_err(err("start"))?;
    store.cancel_deletes().await.map_err(err("cancel"))?;
    let pending = store.pending_deletes().await.map_err(err("pending"))?;
    client(c, "SYSTEM START MERGES rsh.events_step")?;
    if pending != 0 {
        return Err(format!("{pending} deletes left after the kill"));
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    let left = client(c, "SELECT count() FROM rsh.events_step FINAL")?;
    if left != "20100" {
        return Err(format!("{left} rows left after the stopped delete"));
    }

    // A delete whose set is not whole when it runs takes nothing: emptied, or one row short.
    let refs = "rsh.events_step_refs";
    for damage in [
        format!("TRUNCATE TABLE {refs}"),
        format!("ALTER TABLE {refs} DELETE WHERE value = 'step-7' SETTINGS mutations_sync = 2"),
        format!("ALTER TABLE {refs} DELETE WHERE kind = 'seal' SETTINGS mutations_sync = 2"),
    ] {
        store
            .set_references(&RefScope::Retention, &referred)
            .await
            .map_err(err("references"))?;
        let spare = Spare {
            scope: RefScope::Retention,
            since: store.reference_mark().await.map_err(err("mark"))?,
        };
        client(c, "SYSTEM STOP MERGES rsh.events_step")?;
        store
            .start_delete(&request, &spare, day)
            .await
            .map_err(err("start"))?;
        if store
            .delete_refusal()
            .await
            .map_err(err("refusal"))?
            .is_some()
        {
            return Err("refused before it ran".into());
        }
        client(c, &damage)?;
        client(c, "SYSTEM START MERGES rsh.events_step")?;
        let mut refused = None;
        for _ in 0..100 {
            refused = store.delete_refusal().await.map_err(err("refusal"))?;
            if refused.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let left = client(c, "SELECT count() FROM rsh.events_step FINAL")?;
        store.cancel_deletes().await.map_err(err("cancel"))?;
        until_no_delete(&store).await?;
        if refused.is_none() || left != "20100" {
            return Err(format!("{damage}: refusal {refused:?}, {left} rows left"));
        }
    }
    // The table is dropped: the next use makes it again, with no restart.
    client(c, &format!("DROP TABLE {refs} SYNC"))?;
    store
        .add_protected(&late)
        .await
        .map_err(err("protect after a drop"))?;
    // Sent with no set at all: it is not sent.
    client(c, &format!("TRUNCATE TABLE {refs}"))?;
    let spare = Spare {
        scope: RefScope::Retention,
        since: store.reference_mark().await.map_err(err("mark"))?,
    };
    if store.start_delete(&request, &spare, day).await.is_ok() {
        return Err("sent with no set of references".into());
    }

    // A count writes its own set: what a delete under way reads stays.
    store
        .set_references(&RefScope::Retention, &referred)
        .await
        .map_err(err("references"))?;
    store
        .set_references(&RefScope::Preview, &nothing)
        .await
        .map_err(err("preview"))?;
    let preview = Spare {
        scope: RefScope::Preview,
        since: store.reference_mark().await.map_err(err("mark"))?,
    };
    let all = store
        .count_sparing(&request, &preview)
        .await
        .map_err(err("count"))?;
    let kept = client(
        c,
        "SELECT count() FROM rsh.events_step_refs WHERE scope = 'retention' AND kind != 'seal'",
    )?;
    if all != 20_100 || kept != "20000" {
        return Err(format!("preview {all}, retention references {kept}"));
    }
    // An erasure reads its own set and leaves nothing behind.
    let erasure = RefScope::Erasure("r1".into());
    store
        .set_references(&erasure, &late)
        .await
        .map_err(err("references"))?;
    let spare = Spare {
        scope: erasure.clone(),
        since: store.reference_mark().await.map_err(err("mark"))?,
    };
    let gone = store
        .delete_sparing(&request, &spare)
        .await
        .map_err(err("erase"))?;
    store.drop_references(&erasure).await.map_err(err("drop"))?;
    let left = client(c, "SELECT count() FROM rsh.events_step FINAL")?;
    let scoped = client(
        c,
        "SELECT count() FROM rsh.events_step_refs WHERE scope = 'erasure:r1'",
    )?;
    if gone != 20_000 || left != "100" || scoped != "0" {
        return Err(format!(
            "erased {gone}, {left} left, {scoped} references kept"
        ));
    }
    // A statement the server still works on has registered nothing, and is counted. Here a
    // scalar subquery is slow: the server answers it before it registers the mutation.
    let sender = Command::new("docker")
        .args(["exec", &c.name, "clickhouse-client", "--user", "rsh"])
        .args(["--password", PASSWORD, "--query"])
        .arg(
            "ALTER TABLE rsh.events_step DELETE WHERE rshoney_session_id = \
             (SELECT toString(sum(sleepEachRow(1))) FROM numbers(3) SETTINGS max_block_size = 1) \
             SETTINGS mutations_sync = 0",
        )
        .spawn()
        .map_err(err("send by hand"))?;
    tokio::time::sleep(Duration::from_millis(1_000)).await;
    let arriving = store.pending_deletes().await.map_err(err("pending"))?;
    let registered = client(
        c,
        "SELECT count() FROM system.mutations WHERE table = 'events_step' AND NOT is_done",
    )?;
    let sent = sender.wait_with_output().map_err(err("sent by hand"))?;
    if arriving != 1 || registered != "0" || !sent.status.success() {
        return Err(format!(
            "arriving {arriving}, registered {registered}, sent {:?}",
            sent.status
        ));
    }
    Ok(())
}

/// What the store's user needs: the grants the README lists, and no more, carry a migration,
/// the tier moves and every retention step.
async fn retention_grants(c: &Container) -> R<()> {
    client(
        c,
        "CREATE DATABASE IF NOT EXISTS limited; DROP USER IF EXISTS limited; \
         CREATE USER limited IDENTIFIED BY 'limited-test'; \
         GRANT SELECT, INSERT, ALTER, CREATE TABLE, CREATE VIEW ON limited.* TO limited; \
         GRANT SELECT ON system.mutations TO limited; \
         GRANT SELECT ON system.merges TO limited; \
         GRANT SELECT ON system.processes TO limited; \
         GRANT SELECT ON system.server_settings TO limited; \
         GRANT SELECT ON system.merge_tree_settings TO limited; \
         GRANT SELECT ON system.metrics TO limited",
    )?;
    let cfg = ClickHouseConfig {
        database: "limited".into(),
        user: "limited".into(),
        password: Secret::new("limited-test"),
        ..config(c.host_port, "events")
    };
    let policy = RetentionPolicy::default();
    let store = ClickHouseEventStore::new(cfg, policy.clone(), Arc::new(TestEnv::default()))
        .map_err(err("new"))?;
    store.ensure_schema().await.map_err(err("ensure_schema"))?;
    let events = aged(400, 100, "g")?;
    insert(&store, &events).await?;
    store.apply_retention(&policy).await.map_err(err("apply"))?;
    let drift = store.retention_drift(&policy).await.map_err(err("drift"))?;
    if !drift.is_empty() {
        return Err(format!("{drift:?}"));
    }
    let (request, day) = whole_day(&events)?;
    let mark = store.reference_mark().await.map_err(err("mark"))?;
    let kept = References {
        event_ids: (0..10).map(|i| format!("g-{i}")).collect(),
        ..References::default()
    };
    for set in [&kept, &References::default(), &kept] {
        store
            .set_references(&RefScope::Retention, set)
            .await
            .map_err(err("references"))?;
    }
    store.add_protected(&kept).await.map_err(err("protect"))?;
    let spare = Spare {
        scope: RefScope::Retention,
        since: mark,
    };
    client(c, "SYSTEM STOP MERGES limited.events")?;
    store
        .start_delete(&request, &spare, day)
        .await
        .map_err(err("start"))?;
    let pending = store.pending_deletes().await.map_err(err("pending"))?;
    store
        .delete_preconditions()
        .await
        .map_err(err("preconditions"))?;
    store.cancel_deletes().await.map_err(err("cancel"))?;
    client(c, "SYSTEM START MERGES limited.events")?;
    if pending == 0 {
        return Err("the waiting delete was not seen".into());
    }
    store
        .remove_delete_rules(Duration::from_secs(60))
        .await
        .map_err(err("remove"))?;
    store
        .start_delete(&request, &spare, day)
        .await
        .map_err(err("start again"))?;
    until_no_delete(&store).await?;
    let left = store
        .count_sparing(&request, &spare)
        .await
        .map_err(err("count"))?;
    let rows = client(c, "SELECT count() FROM limited.events FINAL")?;
    if left != 0 || rows != "10" {
        return Err(format!("{left} left to delete, {rows} rows"));
    }
    Ok(())
}

/// `event_json` as an SQL string literal.
fn literal(text: &str) -> String {
    format!("'{}'", text.replace('\\', "\\\\").replace('\'', "\\'"))
}

/// Inserts a row the way the layout before the client SYN columns had it: the event's time,
/// key, source and document, and nothing for the columns that did not exist.
fn insert_old(c: &Container, table: &str, id: &str, at: Timestamp, json: &str) -> R<()> {
    client(
        c,
        &format!(
            "INSERT INTO rsh.{table} (timestamp, event_id, store_event_key, event_json) VALUES \
             (fromUnixTimestamp64Milli({}), '{id}', '{id}', {})",
            at.unix_millis(),
            literal(json)
        ),
    )
    .map(drop)
}

const SYN_LIKE: &str = "name LIKE 'rshoney_connection_client_syn_%'";

fn syn_columns(c: &Container, table: &str, extra: &str) -> R<String> {
    client(
        c,
        &format!(
            "SELECT count() FROM system.columns WHERE database = 'rsh' AND table = '{table}' \
             AND {SYN_LIKE}{extra}"
        ),
    )
}

/// An upgrade from the schema before the client SYN columns, with rows: the columns are added
/// with their default, the rows written before read their SYN from their own document, a
/// second run changes nothing, and no row is lost. New rows read, filter and pivot as in the
/// double. A table whose columns an earlier build added without a default gets it.
async fn client_syn_columns(c: &Container) -> R<()> {
    let (ch, mem, _env) = fresh(c.host_port, "events_syn").await?;
    let names: Vec<&str> = syn::expected().iter().map(|(n, _)| *n).collect();
    let drops: Vec<String> = names.iter().map(|n| format!("DROP COLUMN `{n}`")).collect();
    let previous = format!("ALTER TABLE rsh.events_syn {}", drops.join(", "));
    client(c, &previous)?;
    if syn_columns(c, "events_syn", "")? != "0" {
        return Err("columns not dropped".into());
    }

    let mut old = syn::event();
    old.event.id = Some("syn-old".into());
    let old_json = old.to_flat_row();
    let Some(FlatValue::String(old_json)) = old_json.get("event_json") else {
        return Err("no document".into());
    };
    let at = old.timestamp;
    insert_old(c, "events_syn", "syn-old", at, old_json)?;
    insert_old(c, "events_syn", "syn-old-none", at, "{}")?;
    insert_old(c, "events_syn", "syn-old-junk", at, "not a document \\ ' {")?;
    let count = "SELECT count() FROM rsh.events_syn";

    let n = names.len().to_string();
    for run in ["upgrade", "again"] {
        ch.ensure_schema().await.map_err(err(run))?;
        if syn_columns(c, "events_syn", "")? != n
            || syn_columns(c, "events_syn", " AND default_kind = 'DEFAULT'")? != n
        {
            return Err(format!("{run}: columns not added with their defaults"));
        }
        if client(c, count)? != "3" {
            return Err(format!("{run}: rows lost: {}", client(c, count)?));
        }
    }
    let health = ch.health().await;
    if !health.schema_current {
        return Err(format!("schema not current: {health:?}"));
    }

    let with = syn::event();
    let mut without = syn::event();
    without.event.id = Some("syn-none".into());
    without
        .rshoney
        .connection
        .as_mut()
        .ok_or("no connection section")?
        .client_syn = None;
    insert(&ch, &[with.clone(), without.clone()]).await?;
    // The double holds what the table now says it holds.
    let mut old_none = without.clone();
    old_none.event.id = Some("syn-old-none".into());
    insert(&mem, &[with.clone(), without, old.clone(), old_none]).await?;

    let range = TimeRange::new(
        core_samples::ts()
            .checked_sub(Duration::from_secs(60))
            .ok_or("ts")?,
        core_samples::ts()
            .checked_add(Duration::from_secs(60))
            .ok_or("ts")?,
    );
    let columns: Vec<String> = names.iter().map(|n| (*n).to_owned()).collect();
    // Parts merged afterwards keep the values they computed.
    for merged in [false, true] {
        if merged {
            client(c, "OPTIMIZE TABLE rsh.events_syn FINAL")?;
        }
        for filter in [
            Filter::eq("rshoney_connection_client_syn_layout", "M,S,T,N,W"),
            Filter::eq("rshoney_connection_client_syn_ip_ttl", 64u64),
            Filter::eq("rshoney_connection_client_syn_ip_df", true),
        ] {
            let mut q = SearchQuery::new(range, filter, 100);
            q.columns = Some(columns.clone());
            let rows = search_all(&ch, q.clone()).await.map_err(err("search"))?;
            if rows.len() != 2 || rows.iter().any(|r| r.row.0 != syn::expected()) {
                return Err(format!("merged {merged}, {:?}: {rows:?}", q.filter));
            }
            let double = search_all(&mem, q).await.map_err(err("double"))?;
            if strip(&rows) != strip(&double) {
                return Err(format!("differs from the double: {double:?}"));
            }
        }
    }
    let mut q = SearchQuery::new(
        range,
        Filter::IsNull {
            column: "rshoney_connection_client_syn_window".into(),
        },
        100,
    );
    q.columns = Some(columns);
    let rows = search_all(&ch, q).await.map_err(err("search nulls"))?;
    let all_null = rows
        .iter()
        .all(|r| r.row.0.iter().all(|(_, v)| *v == FlatValue::Null));
    if rows.len() != 3 || !all_null {
        return Err(format!("rows without a SYN: {rows:?}"));
    }

    // The pivot helpers, on both.
    let fingerprint = SynFingerprint::from_event(&with).ok_or("no fingerprint")?;
    let q = fingerprint.events_query(range, SynMatch::default(), 100);
    let real = search_all(&ch, q.clone()).await.map_err(err("pivot"))?;
    let keys: BTreeSet<&str> = real.iter().map(|r| r.key.as_str()).collect();
    if keys != BTreeSet::from(["syn-1", "syn-old"]) {
        return Err(format!("pivot found {keys:?}"));
    }
    let mut q = q;
    q.columns = Some(SynFingerprint::columns());
    let real = search_all(&ch, q).await.map_err(err("pivot columns"))?;
    if real
        .iter()
        .any(|r| SynFingerprint::from_row(&r.row).as_ref() != Some(&fingerprint))
    {
        return Err(format!("a row gives another fingerprint: {real:?}"));
    }
    let q = layouts_query(range, 10);
    let real = ch.aggregate(&q).await.map_err(err("layouts"))?;
    let double = mem.aggregate(&q).await.map_err(err("layouts, double"))?;
    if real != double {
        return Err(format!("layouts: {real:?} / {double:?}"));
    }

    // Columns an earlier build added bare, over rows written before them, and a merge of
    // those with a row written since, which puts null where the old part had no column.
    let (ch, _, _env) = fresh(c.host_port, "events_syn_bare").await?;
    client(c, &previous.replace("events_syn", "events_syn_bare"))?;
    insert_old(c, "events_syn_bare", "syn-old", at, old_json)?;
    let adds: Vec<String> = names
        .iter()
        .filter_map(|n| ColumnRef::by_name(n))
        .map(|col| format!("ADD COLUMN `{}` {}", col.name(), column_type(col.info())))
        .collect();
    client(
        c,
        &format!("ALTER TABLE rsh.events_syn_bare {}", adds.join(", ")),
    )?;
    client(
        c,
        &format!(
            "INSERT INTO rsh.events_syn_bare (timestamp, event_id, store_event_key, event_json, \
             rshoney_connection_client_syn_ip_ttl) VALUES \
             (fromUnixTimestamp64Milli({}), 'syn-new', 'syn-new', {}, 64)",
            at.unix_millis(),
            literal(old_json)
        ),
    )?;
    client(c, "OPTIMIZE TABLE rsh.events_syn_bare FINAL")?;
    let ttl = "SELECT arrayStringConcat(groupArray(ifNull(toString(v), 'null')), ',') FROM \
               (SELECT rshoney_connection_client_syn_ip_ttl AS v FROM rsh.events_syn_bare \
               ORDER BY event_id)";
    if client(c, ttl)? != "64,null" {
        return Err(format!("before the upgrade: {}", client(c, ttl)?));
    }
    let mutations = "SELECT countIf(NOT is_done), count() FROM system.mutations \
                     WHERE database = 'rsh' AND table = 'events_syn_bare'";
    ch.ensure_schema().await.map_err(err("upgrade bare"))?;
    let mut waited = 0;
    while !client(c, mutations)?.starts_with('0') {
        waited += 1;
        if waited > 100 {
            return Err("the columns are still being cleared".into());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    if syn_columns(c, "events_syn_bare", " AND default_kind = 'DEFAULT'")? != n
        || client(c, ttl)? != "64,64"
    {
        return Err(format!("bare columns: {}", client(c, ttl)?));
    }
    // A second run finds nothing bare and clears nothing.
    let before = client(c, mutations)?;
    ch.ensure_schema().await.map_err(err("again, bare"))?;
    if client(c, mutations)? != before {
        return Err(format!(
            "cleared twice: {before} then {}",
            client(c, mutations)?
        ));
    }
    Ok(())
}

/// What the passes of an erasure ask of a set that left their memory: which of some values it
/// names, and its values in byte order. A set that lost a row answers neither.
async fn values_of_a_set(c: &Container) -> R<()> {
    let (store, mem, _) = fresh(c.host_port, "asked_refs").await?;
    let scope = RefScope::Erasure("asked".into());
    let mut references = References::default();
    references.sessions.extend(
        (0..1_200)
            .map(|i| format!("s-{i:04}"))
            .chain(["o'brien", "a\\b", "é", "Z", "%", "{p0:String}", ""].map(str::to_owned)),
    );
    references.sha256.insert("f".repeat(64));
    for events in [&store as &dyn EventStore, &mem as &dyn EventStore] {
        events
            .set_references(&scope, &references)
            .await
            .map_err(err("set"))?;
    }
    // More than one question's worth, with what is not there.
    let asked: Vec<String> = references
        .sessions
        .iter()
        .cloned()
        .chain((0..600).map(|i| format!("absent-{i}")))
        .collect();
    for events in [&store as &dyn EventStore, &mem as &dyn EventStore] {
        let named = events
            .referenced(&scope, RefKind::Session, &asked)
            .await
            .map_err(err("referenced"))?;
        if named != references.sessions {
            return Err(format!("{} named of {}", named.len(), asked.len()));
        }
        let other = events
            .referenced(&scope, RefKind::Sha256, &asked)
            .await
            .map_err(err("referenced files"))?;
        if !other.is_empty() {
            return Err(format!("sessions named as files: {other:?}"));
        }
        let mut walked = Vec::new();
        loop {
            let page = events
                .referenced_page(
                    &scope,
                    RefKind::Session,
                    walked.last().map(String::as_str),
                    500,
                )
                .await
                .map_err(err("page"))?;
            let done = page.len() < 500;
            walked.extend(page);
            if done {
                break;
            }
        }
        if !walked.iter().eq(references.sessions.iter()) {
            return Err(format!("{} walked", walked.len()));
        }
    }
    client(
        c,
        "ALTER TABLE rsh.asked_refs_refs DELETE WHERE value = 's-0007' \
         SETTINGS mutations_sync = 2",
    )?;
    let asked = ["s-0001".to_owned()];
    if store
        .referenced(&scope, RefKind::Session, &asked)
        .await
        .is_ok()
        || store
            .referenced_page(&scope, RefKind::Session, None, 5)
            .await
            .is_ok()
    {
        return Err("a set that lost a row answered".into());
    }
    Ok(())
}

/// A set of a million references, written in parts as the jobs write one that does not fit in
/// memory: a delete spares exactly what it names, a set with a part missing takes nothing.
async fn large_reference_sets(c: &Container) -> R<()> {
    const PARTS: u64 = 20;
    const PART: u64 = 50_000;
    let (store, _, _) = fresh(c.host_port, "large_refs").await?;
    let events = one_day(100, "r")?;
    insert(&store, &events).await?;
    let (request, _) = whole_day(&events)?;
    let mark = store.reference_mark().await.map_err(err("mark"))?;
    let scope = RefScope::Erasure("large".into());
    let started = std::time::Instant::now();
    let set = store.open_references(&scope).await.map_err(err("open"))?;
    let mut count = 0u64;
    for part in 0..PARTS {
        let mut references = References {
            event_ids: (0..PART)
                .map(|i| format!("evt_{part:04}_{i:022}"))
                .collect(),
            ..References::default()
        };
        if part + 1 == PARTS {
            references
                .event_ids
                .extend((0..10).map(|i| format!("r-{i}")));
        }
        count += references.len() as u64;
        store
            .append_references(&scope, set, &references)
            .await
            .map_err(err("append"))?;
    }
    let spare = Spare {
        scope: scope.clone(),
        since: mark,
    };
    // Not sealed: nothing says it is whole.
    if store.count_sparing(&request, &spare).await.is_ok() {
        return Err("a set without its seal was read".into());
    }
    store
        .seal_references(&scope, set, count)
        .await
        .map_err(err("seal"))?;
    let written = started.elapsed();
    let started = std::time::Instant::now();
    let due = store
        .count_sparing(&request, &spare)
        .await
        .map_err(err("count"))?;
    let counted = started.elapsed();
    let started = std::time::Instant::now();
    let deleted = store
        .delete_sparing(&request, &spare)
        .await
        .map_err(err("delete"))?;
    let deleted_in = started.elapsed();
    let rows = client(c, "SELECT count() FROM rsh.large_refs FINAL")?;
    if (due, deleted, rows.as_str()) != (90, 90, "10") {
        return Err(format!("{due} due, {deleted} deleted, {rows} rows left"));
    }
    client(c, "SYSTEM FLUSH LOGS")?;
    let memory = client(
        c,
        "SELECT formatReadableSize(max(memory_usage)) FROM system.query_log \
         WHERE type = 'QueryFinish' AND has(tables, 'rsh.large_refs_refs') \
         AND query_kind = 'Select'",
    )?;
    println!(
        "large_reference_sets: {count} references written in {written:?}, counted in \
         {counted:?}, deleted in {deleted_in:?}, largest read {memory}"
    );
    // A part that goes missing after the seal: the delete takes nothing.
    client(
        c,
        "ALTER TABLE rsh.large_refs_refs DELETE WHERE value LIKE 'evt_0001_%' \
         SETTINGS mutations_sync = 2",
    )?;
    let again = store.delete_sparing(&request, &spare).await;
    let rows = client(c, "SELECT count() FROM rsh.large_refs FINAL")?;
    if again.is_ok() || rows != "10" {
        return Err(format!("{again:?} with a part missing, {rows} rows left"));
    }
    store.drop_references(&scope).await.map_err(err("drop"))?;

    // What was protected long ago is dropped also when the retention pass writes its set in
    // parts.
    let protected = "SELECT count() FROM rsh.large_refs_refs WHERE scope = 'protected'";
    store
        .add_protected(&References {
            event_ids: ["protected-now".to_owned()].into(),
            ..References::default()
        })
        .await
        .map_err(err("protect"))?;
    // As if written two days ago.
    client(
        c,
        "INSERT INTO rsh.large_refs_refs (scope, kind, value, generation) \
         SELECT 'protected', 'event', 'protected-long-ago', \
         toUInt64(toUnixTimestamp64Micro(now64(6)) - 172800000000)",
    )?;
    if client(c, protected)? != "2" {
        return Err(format!("{} protected rows", client(c, protected)?));
    }
    let retention = RefScope::Retention;
    let set = store
        .open_references(&retention)
        .await
        .map_err(err("open"))?;
    let part = References {
        event_ids: ["kept".to_owned()].into(),
        ..References::default()
    };
    store
        .append_references(&retention, set, &part)
        .await
        .map_err(err("append"))?;
    store
        .seal_references(&retention, set, 1)
        .await
        .map_err(err("seal"))?;
    let left = client(
        c,
        "SELECT value FROM rsh.large_refs_refs WHERE scope = 'protected'",
    )?;
    if left != "protected-now" {
        return Err(format!("protected after the pass: {left:?}"));
    }
    Ok(())
}

/// Runs `query` with the server's own client inside the container.
fn client(c: &Container, query: &str) -> R<String> {
    let out = Command::new("docker")
        .args(["exec", &c.name, "clickhouse-client", "--user", "rsh"])
        .args(["--password", PASSWORD, "--multiquery", "--query", query])
        .output()
        .map_err(err("docker exec"))?;
    if !out.status.success() {
        return Err(format!("{query}: {}", String::from_utf8_lossy(&out.stderr)));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

/// The shared events suite, on the real clock (the suite writes two days before now, inside
/// the table's TTL).
async fn conformance_suite(port: u16) -> R<()> {
    let env: Arc<dyn Env> = Arc::new(rsh_base::SystemEnv::new());
    let ch = ClickHouseEventStore::new(
        config(port, "events_conformance"),
        Default::default(),
        env.clone(),
    )
    .map_err(err("new"))?;
    ch.ensure_schema().await.map_err(err("ensure_schema"))?;
    rsh_store::conformance::events::run(&ch, env.as_ref(), Timestamp::now(env.as_ref()))
        .await
        .map_err(|e| e.to_string())
}

async fn round_trip(port: u16) -> R<()> {
    let (ch, _mem, _env) = fresh(port, "events").await?;
    let samples = synth::samples();
    insert(&ch, &samples).await?;
    let range = TimeRange::new(
        core_samples::ts()
            .checked_sub(Duration::from_secs(60))
            .ok_or("ts")?,
        core_samples::ts()
            .checked_add(Duration::from_secs(60))
            .ok_or("ts")?,
    );
    let rows = search_all(&ch, SearchQuery::new(range, Filter::All, 1_000))
        .await
        .map_err(err("search"))?;
    if rows.len() != samples.len() {
        return Err(format!("{} rows for {} samples", rows.len(), samples.len()));
    }
    for e in &samples {
        let prepared = rsh_store::events::PreparedEvent::prepare(e, 1 << 20)?;
        let stored = rows
            .iter()
            .find(|r| r.key == prepared.key)
            .ok_or_else(|| format!("{} missing", prepared.key))?;
        if stored.row != prepared.row {
            let diff: Vec<_> = stored
                .row
                .0
                .iter()
                .zip(prepared.row.0.iter())
                .filter(|(a, b)| a != b)
                .collect();
            return Err(format!("{}: values differ: {diff:?}", prepared.key));
        }
        let back = stored.event().map_err(err("event()"))?;
        if back.to_flat_row() != e.to_flat_row() {
            return Err(format!(
                "{}: event_json does not decode to the same event",
                prepared.key
            ));
        }
    }
    Ok(())
}

async fn idempotent(port: u16) -> R<()> {
    let (ch, mem, _env) = fresh(port, "events_idem").await?;
    let events = synth::events(300, day(1), 1_000, "i");
    let (batch, _) = EventBatch::from_events(&events, 1 << 20);
    let range = TimeRange::new(day(1), day(2));
    for store in [&ch as &dyn EventStore, &mem] {
        store.insert(&batch).await.map_err(err("insert"))?;
        // Same batch again (a retry): deduplicated by the batch token, roll-ups too.
        store.insert(&batch).await.map_err(err("retry"))?;
        if total(store, range).await? != 300 {
            return Err("retry was not deduplicated".into());
        }
    }
    let q = RollupQuery {
        rollup: Rollup::EventsHourly,
        range,
        filters: Vec::new(),
        group_by: Vec::new(),
        order_by: None,
        limit: 1,
    };
    let count =
        |rows: Vec<rsh_store::events::RollupRow>| rows.first().map_or(0, |r| r.count("events"));
    if count(ch.rollup(&q).await.map_err(err("rollup"))?) != 300 {
        return Err("roll-up counted the retried batch".into());
    }
    // The same events in a different batch (re-delivery): the table deduplicates, the roll-up
    // counts them again until it is rebuilt — on both backends.
    let (other, _) = EventBatch::from_events(&events[..100], 1 << 20);
    for store in [&ch as &dyn EventStore, &mem] {
        store.insert(&other).await.map_err(err("redeliver"))?;
        if total(store, range).await? != 300 {
            return Err("re-delivered events were not deduplicated".into());
        }
    }
    same_rollup(&ch, &mem, &q).await?;
    if count(ch.rollup(&q).await.map_err(err("rollup"))?) != 400 {
        return Err("expected the roll-up to count re-delivered events before rebuild".into());
    }
    for store in [&ch as &dyn EventStore, &mem] {
        store
            .rebuild_rollups(&range)
            .await
            .map_err(err("rebuild"))?;
    }
    if count(ch.rollup(&q).await.map_err(err("rollup"))?) != 300 {
        return Err("rebuild did not restore exact roll-up counts".into());
    }
    for q in rollup_queries(range) {
        same_rollup(&ch, &mem, &q).await?;
    }
    Ok(())
}

/// Every order both ways, plain and filtered: the two stores give the same pages with the
/// same cursors.
async fn same_session_lists(
    ch: &ClickHouseEventStore,
    mem: &MemoryEventStore,
    range: TimeRange,
    events: &[Event],
) -> R<()> {
    let address = events
        .iter()
        .find_map(|e| e.source.as_ref().and_then(|s| s.ip))
        .ok_or("no source")?;
    let bits = if address.is_ipv4() { 16 } else { 32 };
    let network = format!("{address}/{bits}")
        .parse()
        .map_err(err("network"))?;
    let orders = [
        SessionOrder::LastSeen,
        SessionOrder::Events,
        SessionOrder::CredentialAttempts,
        SessionOrder::Commands,
        SessionOrder::Novelty,
    ];
    let (mut listed, mut filtered) = (0usize, 0usize);
    for order in orders {
        for ascending in [false, true] {
            let mut plain = SessionListQuery::new(range, 97);
            plain.order = order;
            plain.ascending = ascending;
            let mut narrow = plain.clone();
            narrow.source = Some(network);
            let mut active = plain.clone();
            active.at_least.events = 2;
            active.active_before = Some(day(3));
            for (kind, mut q) in [(0, plain), (1, narrow), (1, active)] {
                for page in 0.. {
                    let a = ch.session_list(&q).await.map_err(err("clickhouse list"))?;
                    let b = mem.session_list(&q).await.map_err(err("memory list"))?;
                    if a != b {
                        let at = a.items.iter().zip(&b.items).position(|(x, y)| x != y);
                        return Err(format!(
                            "{order:?} ascending={ascending} {q:?} page {page}: {} and {} \
                             items, first difference {at:?}: {:?} / {:?}, next {:?} / {:?}",
                            a.items.len(),
                            b.items.len(),
                            at.and_then(|i| a.items.get(i)),
                            at.and_then(|i| b.items.get(i)),
                            a.next,
                            b.next
                        ));
                    }
                    if kind == 0 {
                        listed += a.items.len();
                    } else {
                        filtered += a.items.len();
                    }
                    match a.next {
                        Some(next) => q.after = Some(next),
                        None => break,
                    }
                }
            }
        }
    }
    println!("session lists: {listed} rows paged alike, {filtered} with filters");
    if listed == 0 || filtered == 0 {
        return Err(format!("nothing compared: {listed} {filtered}"));
    }
    Ok(())
}

async fn differential(port: u16) -> R<()> {
    let (ch, mem, _env) = fresh(port, "events_diff").await?;
    let events = synth::events(4_000, day(2), 1_800, "w");
    insert(&ch, &events).await?;
    insert(&mem, &events).await?;
    let range = TimeRange::new(day(2), day(4));
    let mut checked = 0usize;
    for f in filters() {
        for order in [Order::NewestFirst, Order::OldestFirst] {
            let mut q = SearchQuery::new(range, f.clone(), 500);
            q.order = order;
            checked += same_search(&ch, &mem, &q).await?;
        }
        let mut q = SearchQuery::new(range, f.clone(), 333);
        q.columns = Some(vec![
            "source_ip".into(),
            "user_name".into(),
            "rshoney_novelty".into(),
        ]);
        same_search(&ch, &mem, &q).await?;
        same_aggregate(
            &ch,
            &mem,
            &AggregateQuery {
                range,
                filter: f.clone(),
                aggregation: Aggregation::Count,
            },
        )
        .await?;
    }
    for a in aggregations() {
        for f in [
            Filter::All,
            Filter::eq("event_dataset", "rshoney.credential"),
            Filter::text("login"),
        ] {
            same_aggregate(
                &ch,
                &mem,
                &AggregateQuery {
                    range,
                    filter: f,
                    aggregation: a.clone(),
                },
            )
            .await?;
        }
    }
    for q in rollup_queries(range) {
        same_rollup(&ch, &mem, &q).await?;
    }
    same_session_lists(&ch, &mem, range, &events).await?;
    // A few absolute expectations, so that agreeing on a wrong answer is not enough.
    let n = total(&ch, range).await?;
    if n != 4_000 {
        return Err(format!("expected 4000 rows, counted {n}"));
    }
    let creds = events
        .iter()
        .filter(|e| e.event.dataset == rsh_core::Dataset::Credential)
        .count() as u64;
    match ch
        .aggregate(&AggregateQuery {
            range,
            filter: Filter::eq("event_dataset", "rshoney.credential"),
            aggregation: Aggregation::Count,
        })
        .await
        .map_err(err("count"))?
    {
        AggregateResult::Count(c) if c == creds => {}
        other => return Err(format!("credential count {other:?}, expected {creds}")),
    }
    if checked == 0 {
        return Err("no rows compared".into());
    }
    Ok(())
}

async fn hostile(port: u16) -> R<()> {
    let (ch, mem, _env) = fresh(port, "events_hostile").await?;
    let start = day(5);
    let events = synth::hostile_events(start);
    insert(&ch, &events).await?;
    insert(&mem, &events).await?;
    let range = TimeRange::new(start, day(6));
    let before = total(&ch, range).await?;
    use Filter as F;
    for (i, h) in synth::HOSTILE.iter().enumerate() {
        let s = (*h).to_owned();
        let filters = vec![
            F::eq("user_name", s.as_str()),
            F::Ne {
                column: "user_name".into(),
                value: s.as_str().into(),
            },
            F::Lt {
                column: "user_name".into(),
                value: s.as_str().into(),
            },
            F::is_in("url_path", [s.as_str(), "x"]),
            F::Contains {
                column: "url_original".into(),
                value: s.clone(),
                case_insensitive: false,
            },
            F::Contains {
                column: "url_original".into(),
                value: s.clone(),
                case_insensitive: true,
            },
            F::Prefix {
                column: "url_path".into(),
                value: s.clone(),
            },
            F::Has {
                column: "related_user".into(),
                value: s.clone(),
            },
            F::HasAny {
                column: "related_user".into(),
                values: vec![s.clone()],
            },
            F::text(s.as_str()),
            // Invalid positions: must be rejected as Invalid, never reach SQL.
            F::eq(s.as_str(), "x"),
            F::Cidr {
                column: "source_ip".into(),
                value: s.clone(),
            },
            F::eq("source_ip", s.as_str()),
            F::eq("source_port", s.as_str()),
            F::eq("timestamp", s.as_str()),
        ];
        for f in filters {
            let q = SearchQuery::new(range, f, 100);
            same_search(&ch, &mem, &q)
                .await
                .map_err(|e| format!("hostile #{i}: {e}"))?;
        }
        // Exact match finds exactly the event carrying it.
        let rows = search_all(
            &ch,
            SearchQuery::new(range, F::eq("user_name", s.as_str()), 100),
        )
        .await
        .map_err(err("search"))?;
        let want = synth::HOSTILE.iter().filter(|x| **x == *h).count();
        if rows.len() != want {
            return Err(format!(
                "hostile #{i} {h:?}: {} rows, expected {want}",
                rows.len()
            ));
        }
        for agg in [
            Aggregation::CountDistinct { column: s.clone() },
            Aggregation::TopN {
                column: s.clone(),
                limit: 3,
            },
            Aggregation::Histogram {
                interval_seconds: 60,
                split_by: Some(s.clone()),
            },
        ] {
            let q = AggregateQuery {
                range,
                filter: Filter::All,
                aggregation: agg,
            };
            match ch.aggregate(&q).await {
                Err(StoreError::Invalid(_)) => {}
                other => return Err(format!("hostile column accepted: {other:?}")),
            }
        }
        let q = RollupQuery {
            rollup: Rollup::UsernameDaily,
            range: TimeRange::new(day(5), day(6)),
            filters: vec![DimFilter {
                dim: "user_name".into(),
                values: vec![s.clone()],
            }],
            group_by: vec!["user_name".into()],
            order_by: None,
            limit: 10,
        };
        same_rollup(&ch, &mem, &q)
            .await
            .map_err(|e| format!("hostile #{i}: {e}"))?;
    }
    let after = total(&ch, range).await?;
    if before != after || after != events.len() as u64 {
        return Err(format!("row count changed: {before} -> {after}"));
    }
    Ok(())
}

async fn pagination(port: u16) -> R<()> {
    let (ch, _mem, _env) = fresh(port, "events_page").await?;
    let ch = Arc::new(ch);
    let initial = synth::events(3_000, day(7), 10_000, "p");
    insert(ch.as_ref(), &initial).await?;
    let range = TimeRange::new(day(7), day(8));
    let expected: BTreeSet<String> = initial
        .iter()
        .filter_map(|e| rsh_store::events::PreparedEvent::prepare(e, 1 << 20).ok())
        .map(|p| p.key)
        .collect();
    // Concurrent writer: new events interleaved in the same range.
    let writer = {
        let ch = ch.clone();
        tokio::spawn(async move {
            for round in 0..10 {
                let extra = synth::events(200, day(7), 7_919 + round, &format!("c{round}"));
                if insert(ch.as_ref(), &extra).await.is_err() {
                    return false;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            true
        })
    };
    let mut seen = BTreeSet::new();
    let mut q = SearchQuery::new(range, Filter::All, 97);
    let mut last: Option<(Timestamp, String)> = None;
    loop {
        let page = ch.search(&q).await.map_err(err("page"))?;
        for r in &page.rows {
            let k = (r.timestamp, r.key.clone());
            if let Some(prev) = &last
                && k >= *prev
            {
                return Err(format!("order broken: {k:?} after {prev:?}"));
            }
            last = Some(k);
            if !seen.insert(r.key.clone()) {
                return Err(format!("duplicate {}", r.key));
            }
        }
        match page.next {
            Some(c) => q.after = Some(c),
            None => break,
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    if !writer.await.unwrap_or(false) {
        return Err("concurrent writer failed".into());
    }
    let missing = expected.difference(&seen).count();
    if missing != 0 {
        return Err(format!("{missing} pre-existing rows skipped"));
    }
    Ok(())
}

async fn tail_export_delete(port: u16) -> R<()> {
    let (ch, mem, env) = fresh(port, "events_tail").await?;
    let first = synth::events(50, day(9), 1_000, "t1");
    insert(&ch, &first).await?;
    insert(&mem, &first).await?;
    let mut tq = TailQuery {
        filter: Filter::All,
        after: None,
        limit: 20,
        window_seconds: 400 * 86_400,
        columns: Some(vec!["user_name".into()]),
    };
    let a = ch.tail(&tq).await.map_err(err("tail"))?;
    let b = mem.tail(&tq).await.map_err(err("tail"))?;
    if strip(&a.rows) != strip(&b.rows) || a.cursor != b.cursor || a.rows.len() != 20 {
        return Err(format!(
            "tail differs: {} vs {} rows",
            a.rows.len(),
            b.rows.len()
        ));
    }
    // Later inserts appear after the cursor, whatever their event time.
    env.advance(Duration::from_secs(5));
    let second = synth::events(7, day(3), 1_000, "t2");
    insert(&ch, &second).await?;
    insert(&mem, &second).await?;
    tq.after = a.cursor.clone();
    let a = ch.tail(&tq).await.map_err(err("tail"))?;
    let b = mem.tail(&tq).await.map_err(err("tail"))?;
    if strip(&a.rows) != strip(&b.rows) || a.rows.len() != 7 {
        return Err(format!(
            "tail after cursor: {} vs {} rows",
            a.rows.len(),
            b.rows.len()
        ));
    }
    // Export streams everything, in order.
    let range = TimeRange::new(day(1), day(20));
    let eq = ExportQuery {
        range,
        filter: Filter::All,
        columns: None,
        order: Order::OldestFirst,
    };
    let (xa, xb) = (export_all(&ch, &eq).await?, export_all(&mem, &eq).await?);
    if xa != xb || xa.len() != 57 {
        return Err(format!("export differs: {} vs {}", xa.len(), xb.len()));
    }
    // Delete by filter.
    let del = DeleteRequest {
        range,
        filter: Filter::Cidr {
            column: "source_ip".into(),
            value: "203.0.113.0/29".into(),
        },
    };
    let na = ch.delete(&del).await.map_err(err("delete"))?;
    let nb = mem.delete(&del).await.map_err(err("delete"))?;
    if na != nb || na == 0 {
        return Err(format!("deleted {na} vs {nb}"));
    }
    let q = SearchQuery::new(range, Filter::All, 1_000);
    same_search(&ch, &mem, &q).await?;
    Ok(())
}

async fn export_all(
    s: &dyn EventStore,
    q: &ExportQuery,
) -> R<Vec<(String, Timestamp, rsh_core::event::FlatRow)>> {
    let mut out = Vec::new();
    let mut stream = s.export(q).await.map_err(err("export"))?;
    while let Some(r) = stream.next().await {
        out.push(r.map_err(err("export row"))?);
    }
    Ok(strip(&out))
}

async fn load(port: u16) -> R<()> {
    let (ch, _mem, _env) = fresh(port, "events_load").await?;
    let n = 300_000usize;
    let events = synth::events(n, day(10), 250, "l");
    let (batch, rejected) = EventBatch::from_events(&events, 1 << 20);
    drop(events);
    if !rejected.is_empty() {
        return Err("rejected".into());
    }
    let started = Instant::now();
    for chunk in split(batch, 10_000) {
        ch.insert(&chunk).await.map_err(err("insert"))?;
    }
    let elapsed = started.elapsed();
    let rate = n as f64 / elapsed.as_secs_f64();
    eprintln!("load: inserted {n} events in {elapsed:?} ({rate:.0} events/s)");
    let end = Timestamp::from_unix_millis(day(10).unix_millis() + (n as i64) * 250).ok_or("end")?;
    let last_hour = TimeRange::last(end, Duration::from_secs(3_600));
    let whole = TimeRange::new(
        day(10),
        end.checked_add(Duration::from_secs(1)).ok_or("end")?,
    );
    let mut timings = Vec::new();
    let t = Instant::now();
    let page = ch
        .search(&SearchQuery::new(last_hour, Filter::All, 100))
        .await
        .map_err(err("search"))?;
    timings.push(("newest 100, last hour", t.elapsed(), page.rows.len()));
    let t = Instant::now();
    let page = ch
        .search(&SearchQuery::new(
            whole,
            Filter::eq("source_ip", "203.0.113.5"),
            100,
        ))
        .await
        .map_err(err("search"))?;
    timings.push(("by source, whole range", t.elapsed(), page.rows.len()));
    let t = Instant::now();
    let page = ch
        .search(&SearchQuery::new(whole, Filter::text("wp-login"), 100))
        .await
        .map_err(err("search"))?;
    timings.push(("full text, whole range", t.elapsed(), page.rows.len()));
    let t = Instant::now();
    let _ = ch
        .aggregate(&AggregateQuery {
            range: whole,
            filter: Filter::All,
            aggregation: Aggregation::TopN {
                column: "source_ip".into(),
                limit: 10,
            },
        })
        .await
        .map_err(err("top"))?;
    timings.push(("top 10 sources", t.elapsed(), 10));
    let t = Instant::now();
    let _ = ch
        .aggregate(&AggregateQuery {
            range: whole,
            filter: Filter::All,
            aggregation: Aggregation::Histogram {
                interval_seconds: 3_600,
                split_by: Some("event_dataset".into()),
            },
        })
        .await
        .map_err(err("histogram"))?;
    timings.push(("hourly histogram by dataset", t.elapsed(), 0));
    let t = Instant::now();
    let rows = ch
        .rollup(&RollupQuery {
            rollup: Rollup::EventsHourly,
            range: whole,
            filters: Vec::new(),
            group_by: vec!["event_dataset".into()],
            order_by: None,
            limit: 100,
        })
        .await
        .map_err(err("rollup"))?;
    timings.push(("overview roll-up", t.elapsed(), rows.len()));
    for (name, d, rows) in &timings {
        eprintln!("load: {name}: {d:?} ({rows} rows)");
    }
    if rate < 2_000.0 {
        return Err(format!("insert rate {rate:.0}/s below 2000/s"));
    }
    if let Some((name, d, _)) = timings
        .iter()
        .find(|(_, d, _)| *d > Duration::from_secs(10))
    {
        return Err(format!("{name} took {d:?}"));
    }
    Ok(())
}
