//! ClickHouse backend over the HTTP interface.
//!
//! Selects go in the request body with their parameters as `param_*` URL arguments and run
//! with `readonly = 2` and per-query limits; inserts use `JSONCompactEachRow` with an
//! `insert_deduplication_token` derived from the batch, so a retried batch is written once
//! (including into the materialised views).

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures::{Stream, StreamExt};
use rsh_base::{BoxFuture, Env};
use rsh_core::Timestamp;
use rsh_core::event::{ColumnType, FlatRow, FlatValue};
use serde_json::Value as Json;

use crate::config::{ClickHouseConfig, QueryLimits};
use crate::error::{StoreError, StoreResult};
use crate::events::NOT_WHOLE;
use crate::events::columns::{ColumnOrigin, ColumnRef, canonical_ip, ip_to_v6};
use crate::events::expiry::{
    REFERENCE_KINDS, RefKind, RefMark, RefScope, RefSet, References, Spare,
};
use crate::events::query::{
    self, AggregateQuery, AggregateResult, ExportQuery, Filter, HistogramBucket, RAggregation,
    SearchPage, SearchQuery, StoredEvent, TailPage, TailQuery, TermBucket, TimeRange,
};
use crate::events::rollup::{
    DimFilter, DimType, MetricKind, MetricValue, RRollupQuery, Rollup, RollupQuery, RollupRow,
    SessionSummary, validate_rollup,
};
use crate::events::schema::{
    self, EVENTS_SCHEMA_VERSION, EventsSchemaOptions, SCHEMA_VERSION_TABLE,
};
use crate::events::sql::{self, Builder, Sql, ident};
use crate::events::{
    DeleteRequest, EventBatch, EventStore, EventStream, InsertReport, PreparedEvent,
    SessionListQuery, SessionPage, require_whole_days,
};
use crate::health::{HealthReport, SchemaVersion};
use crate::http::{bounded_text, transport_error};
use crate::observer::{Backend, NoopObserver, StoreObserver};
use crate::retention::RetentionPolicy;

type ByteStream = std::pin::Pin<Box<dyn Stream<Item = reqwest::Result<Bytes>> + Send>>;

/// The ClickHouse events store.
pub struct ClickHouseEventStore {
    http: reqwest::Client,
    base: url::Url,
    cfg: ClickHouseConfig,
    retention: RetentionPolicy,
    env: Arc<dyn Env>,
    observer: Arc<dyn StoreObserver>,
    /// One change of the TTL rules at a time.
    rule_change: tokio::sync::Mutex<()>,
    /// Since when this process waits for the merges a removed delete rule may still be
    /// running in.
    merges_since: tokio::sync::Mutex<Option<tokio::time::Instant>>,
    /// The sets of references this process wrote last, by scope.
    written: tokio::sync::Mutex<HashMap<String, Written>>,
}

/// The set a delete was sent with: when it was written, and how many rows it has with its seal.
#[derive(Clone, Copy)]
struct Seal {
    generation: u64,
    rows: u64,
}

/// What a set of references looked like when it was written.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Written {
    digest: [u8; 32],
    rows: u64,
    generation: u64,
}

impl std::fmt::Debug for ClickHouseEventStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClickHouseEventStore")
            .field("url", &self.base.as_str())
            .field("database", &self.cfg.database)
            .field("table", &self.cfg.table)
            .finish_non_exhaustive()
    }
}

/// How long a migration waits for the merges a removed delete rule started.
const MIGRATE_WAIT: Duration = Duration::from_secs(300);
/// How long applying the tier moves waits for the same.
const MOVES_WAIT: Duration = Duration::from_secs(30);
/// Most time one request that only sends a delete may take.
const SEND_DELETE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long what was protected stays in the references table beside the sets: far longer than
/// any delete can take to reach the server.
const PROTECTED_KEPT_MICROS: u64 = 24 * 3_600 * 1_000_000;
/// Rows per insert into the references table.
const REFERENCES_PER_INSERT: usize = 20_000;
/// The scope of what was protected beside the sets.
const PROTECTED: &str = "protected";
/// Values asked about in one query: each is a parameter of the request.
const REFERENCES_PER_QUESTION: usize = 500;
/// The kind of the row written after a set: its value is how many references the set has.
const SEAL: &str = "seal";
/// The pause between the two looks that must both find no delete. It is for a part a delete
/// has been given and whose task is not listed yet, and is far longer than that takes, on one
/// condition: the server gives a part to a mutation only when a thread is free to run it, whose
/// first act is to list itself. [`may_wait_unlisted`] says when that does not hold.
const UNLISTED_PAUSE: Duration = Duration::from_millis(100);
/// The merge tree setting that keeps mutations from a pool without a free thread.
const FREE_ENTRIES: &str = "number_of_free_entries_in_pool_to_execute_mutation";

/// Whether a server with `threads` for merges and mutations and `tasks` slots for them can
/// choose a mutation that then waits for a thread. It chooses one while at most one slot is
/// taken, or while `free` slots or more are free.
fn may_wait_unlisted(threads: u64, tasks: u64, free: u64) -> bool {
    tasks > threads && tasks.saturating_sub(free).max(1) >= threads
}

/// The value of [`FREE_ENTRIES`] a table sets for itself, as its engine text has it.
fn free_entries_of_table(engine: &str) -> Option<u64> {
    let (_, after) = engine.split_once(FREE_ENTRIES)?;
    let digits: String = after
        .trim_start()
        .strip_prefix('=')?
        .trim_start()
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    digits.parse().ok()
}

/// The unfinished mutations that delete rows.
const DELETING: &str = "(`command` LIKE '%DELETE%' OR `command` LIKE '%_row_exists%')";

/// What [`ClickHouseEventStore::table_ttls`] says of a table that does not exist.
const NO_TABLE: &str = "the table is missing";

/// Settings value list.
type Settings = Vec<(&'static str, String)>;

impl ClickHouseEventStore {
    /// Connects lazily (no request is made until the first operation).
    pub fn new(
        cfg: ClickHouseConfig,
        retention: RetentionPolicy,
        env: Arc<dyn Env>,
    ) -> StoreResult<Self> {
        let base = url::Url::parse(&cfg.url)
            .map_err(|e| StoreError::invalid(format!("clickhouse.url: {e}")))?;
        if !matches!(base.scheme(), "http" | "https") {
            return Err(StoreError::invalid("clickhouse.url must be http(s)"));
        }
        if !crate::config::is_identifier(&cfg.table) || !crate::config::is_identifier(&cfg.database)
        {
            return Err(StoreError::invalid(
                "clickhouse database and table must be plain identifiers",
            ));
        }
        retention.validate().map_err(StoreError::Invalid)?;
        let http = crate::http::client(
            cfg.ca_pem.as_deref(),
            Duration::from_millis(cfg.connect_timeout_ms),
            cfg.max_idle_connections,
        )?;
        Ok(Self {
            http,
            base,
            cfg,
            retention,
            env,
            observer: Arc::new(NoopObserver),
            rule_change: tokio::sync::Mutex::new(()),
            merges_since: tokio::sync::Mutex::new(None),
            written: tokio::sync::Mutex::new(HashMap::new()),
        })
    }

    /// Sets the metrics observer.
    pub fn with_observer(mut self, observer: Arc<dyn StoreObserver>) -> Self {
        self.observer = observer;
        self
    }

    /// Configuration in use.
    pub fn config(&self) -> &ClickHouseConfig {
        &self.cfg
    }

    fn table(&self) -> &str {
        &self.cfg.table
    }

    fn schema_options(&self) -> EventsSchemaOptions {
        EventsSchemaOptions {
            table: self.cfg.table.clone(),
            retention: self.retention.clone(),
            storage_policy: self.cfg.storage_policy.clone(),
            ..EventsSchemaOptions::default()
        }
    }

    fn read_settings(&self, limits: &QueryLimits, wait_end: bool) -> Settings {
        let secs = limits.max_execution_ms.div_ceil(1000).max(1);
        vec![
            ("readonly", "2".into()),
            ("max_execution_time", secs.to_string()),
            (
                "max_result_rows",
                limits.max_result_rows.saturating_add(1).to_string(),
            ),
            ("result_overflow_mode", "throw".into()),
            ("use_skip_indexes_if_final", "1".into()),
            ("do_not_merge_across_partitions_select_final", "1".into()),
            ("output_format_json_quote_64bit_integers", "0".into()),
            ("output_format_json_quote_64bit_floats", "0".into()),
            ("wait_end_of_query", if wait_end { "1" } else { "0" }.into()),
        ]
    }

    fn request(
        &self,
        query_in_url: Option<&str>,
        params: &[(String, String)],
        settings: &Settings,
        timeout: Option<Duration>,
    ) -> reqwest::RequestBuilder {
        let mut pairs: Vec<(String, String)> =
            Vec::with_capacity(params.len() + settings.len() + 3);
        pairs.push(("database".into(), self.cfg.database.clone()));
        pairs.push(("default_format".into(), "JSONCompactEachRow".into()));
        if let Some(q) = query_in_url {
            pairs.push(("query".into(), q.to_owned()));
        }
        for (k, v) in settings {
            pairs.push(((*k).to_owned(), v.clone()));
        }
        for (k, v) in params {
            pairs.push((format!("param_{k}"), v.clone()));
        }
        let mut password = reqwest::header::HeaderValue::from_str(self.cfg.password.expose())
            .unwrap_or_else(|_| reqwest::header::HeaderValue::from_static(""));
        password.set_sensitive(true);
        let mut rb = self
            .http
            .post(self.base.clone())
            .query(&pairs)
            .header("X-ClickHouse-User", self.cfg.user.as_str())
            .header("X-ClickHouse-Key", password);
        if let Some(t) = timeout {
            rb = rb.timeout(t);
        }
        rb
    }

    async fn send(
        &self,
        rb: reqwest::RequestBuilder,
        op: &'static str,
    ) -> StoreResult<reqwest::Response> {
        let start = self.env.monotonic();
        let result = match rb.send().await {
            Err(e) => Err(transport_error(&e)),
            Ok(resp) if resp.status().is_success() => Ok(resp),
            Ok(resp) => {
                let status = resp.status().as_u16();
                let code = resp
                    .headers()
                    .get("X-ClickHouse-Exception-Code")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.parse::<u32>().ok());
                let msg = bounded_text(resp, 2048).await;
                Err(map_exception(code, status, msg.trim()))
            }
        };
        let elapsed = self.env.monotonic().saturating_sub(start);
        self.observer
            .operation(Backend::ClickHouse, op, elapsed, result.is_ok());
        result
    }

    /// Runs a statement that returns no rows (DDL, mutation, insert-select).
    pub(crate) async fn execute(
        &self,
        sql: &Sql,
        extra: Settings,
        op: &'static str,
    ) -> StoreResult<()> {
        let timeout = Duration::from_millis(self.cfg.request_timeout_ms);
        self.execute_within(sql, extra, op, timeout).await
    }

    async fn execute_within(
        &self,
        sql: &Sql,
        extra: Settings,
        op: &'static str,
        timeout: Duration,
    ) -> StoreResult<()> {
        let mut settings: Settings = vec![("wait_end_of_query", "1".into())];
        settings.extend(extra);
        let rb = self
            .request(None, &sql.params, &settings, Some(timeout))
            .body(sql.text.clone());
        let resp = self.send(rb, op).await?;
        let _ = bounded_text(resp, 4096).await;
        Ok(())
    }

    /// Runs a select and returns at most `max_rows` rows.
    async fn select(
        &self,
        sql: &Sql,
        limits: &QueryLimits,
        max_rows: usize,
        op: &'static str,
    ) -> StoreResult<Vec<Vec<Json>>> {
        let settings = self.read_settings(limits, true);
        let timeout = Duration::from_millis(limits.max_execution_ms.saturating_add(5_000));
        let rb = self
            .request(None, &sql.params, &settings, Some(timeout))
            .body(sql.text.clone());
        let resp = self.send(rb, op).await?;
        let mut reader = LineReader::new(Box::pin(resp.bytes_stream()), limits.max_row_bytes);
        let mut rows = Vec::new();
        while let Some(line) = reader.next_line().await? {
            if rows.len() >= max_rows {
                return Err(StoreError::LimitExceeded {
                    what: "result rows",
                    limit: u64::try_from(max_rows).unwrap_or(u64::MAX),
                });
            }
            rows.push(parse_line(&line)?);
        }
        self.observer.rows_read(
            Backend::ClickHouse,
            op,
            u64::try_from(rows.len()).unwrap_or(u64::MAX),
        );
        Ok(rows)
    }

    /// Creates or updates the schema (idempotent) and records its version.
    pub async fn ensure_schema(&self) -> StoreResult<SchemaVersion> {
        // Before anything else touches the merges: an older version let the store delete.
        self.settle_rules(MIGRATE_WAIT).await?;
        let o = self.schema_options();
        let stmts = schema::events_ddl(&o);
        let checksum = schema::ddl_checksum(&stmts);
        for st in &stmts {
            self.execute(
                &Sql {
                    text: st.sql.clone(),
                    params: Vec::new(),
                },
                Vec::new(),
                "ddl",
            )
            .await
            .map_err(|e| schema_error(&st.label, e))?;
        }
        self.add_derived_defaults().await?;
        self.execute(
            &Sql {
                text: schema::version_insert(self.table(), &checksum),
                params: Vec::new(),
            },
            vec![("insert_deduplicate", "0".into())],
            "ddl",
        )
        .await?;
        Ok(SchemaVersion {
            component: self.table().to_owned(),
            version: i64::from(EVENTS_SCHEMA_VERSION),
            checksum,
        })
    }

    /// Gives every derived column that has none its default ([`schema::derived_default_alter`]),
    /// after dropping what such a column stores: an earlier build added these columns bare,
    /// and a merge since then wrote null for the rows it had no value for. The values written
    /// come back from the documents. The clearing is queued before the default is set, so a
    /// process that stops in between does both again.
    async fn add_derived_defaults(&self) -> StoreResult<()> {
        let mut b = Builder::new();
        let table = b.string(self.table());
        let sql = b.finish(format!(
            "SELECT `name` FROM system.columns WHERE `database` = currentDatabase() \
             AND `table` = {table} AND `default_kind` = '' ORDER BY `position`"
        ));
        let limits = QueryLimits {
            max_result_rows: 4096,
            ..self.cfg.limits
        };
        let bare: Vec<ColumnRef> = self
            .select(&sql, &limits, 4096, "columns")
            .await?
            .iter()
            .filter_map(|row| row.first().and_then(Json::as_str))
            .filter_map(ColumnRef::by_name)
            .filter(|c| c.info().origin == ColumnOrigin::Derived)
            .collect();
        if bare.is_empty() {
            return Ok(());
        }
        let infos: Vec<_> = bare.iter().map(|c| c.info()).collect();
        let clear = schema::derived_clear(self.table(), &infos);
        self.alter_rules(&clear, Vec::new()).await?;
        for column in infos {
            let st = schema::derived_default_alter(self.table(), column);
            self.alter_rules(&st, Vec::new()).await?;
        }
        Ok(())
    }

    /// The events table, then the roll-up tables.
    fn tables(&self) -> Vec<String> {
        let mut tables = vec![self.table().to_owned()];
        tables.extend(Rollup::ALL.map(|r| r.spec().table(self.table())));
        tables
    }

    async fn alter_rules(&self, st: &schema::DdlStatement, extra: Settings) -> StoreResult<()> {
        self.execute(
            &Sql {
                text: st.sql.clone(),
                params: Vec::new(),
            },
            extra,
            "ddl",
        )
        .await
        .map_err(|e| schema_error(&st.label, e))
    }

    /// The rules of each of `tables` as the server gives them back; a table that is missing or
    /// whose rules cannot be read says why.
    async fn table_ttls(
        &self,
        tables: &[String],
    ) -> StoreResult<Vec<Result<Vec<schema::TtlRule>, String>>> {
        let mut b = Builder::new();
        let names: Vec<String> = tables.iter().map(|t| b.string(t)).collect();
        let sql = b.finish(format!(
            "SELECT `name`, `create_table_query` FROM system.tables \
             WHERE `database` = currentDatabase() AND `name` IN ({})",
            names.join(", ")
        ));
        let rows = self
            .select(&sql, &self.cfg.limits, tables.len(), "table_ttl")
            .await?;
        Ok(tables
            .iter()
            .map(|name| {
                rows.iter()
                    .find(|r| r.first().and_then(Json::as_str) == Some(name.as_str()))
                    .and_then(|r| r.get(1))
                    .and_then(Json::as_str)
                    .ok_or_else(|| NO_TABLE.to_owned())
                    .and_then(schema::parse_table_ttl)
            })
            .collect())
    }

    /// The component of the schema table that says whether the merges of the delete rules
    /// removed last have been waited for.
    fn rules_marker(&self) -> String {
        format!("{}.delete_rules", self.table())
    }

    async fn rules_waited_for(&self) -> StoreResult<bool> {
        let mut b = Builder::new();
        let component = b.string(&self.rules_marker());
        let sql = b.finish(format!(
            "SELECT `version` FROM {} FINAL WHERE `component` = {component}",
            ident(SCHEMA_VERSION_TABLE)
        ));
        match self.select(&sql, &self.cfg.limits, 1, "rules_marker").await {
            Ok(rows) => Ok(rows.first().and_then(|r| r.first()).and_then(json_u64) == Some(1)),
            Err(StoreError::Schema(_)) => Ok(false),
            Err(e) => Err(e),
        }
    }

    async fn mark_rules_waited_for(&self, done: bool) -> StoreResult<()> {
        self.execute(
            &Sql {
                text: schema::version_table(),
                params: Vec::new(),
            },
            Vec::new(),
            "ddl",
        )
        .await?;
        let mut b = Builder::new();
        let component = b.string(&self.rules_marker());
        let sql = b.finish(format!(
            "INSERT INTO {} (`component`, `version`, `checksum`) VALUES ({component}, {}, '')",
            ident(SCHEMA_VERSION_TABLE),
            u8::from(done)
        ));
        self.execute(
            &sql,
            vec![("insert_deduplicate", "0".into())],
            "rules_marker",
        )
        .await
    }

    /// How many merges of the events table could delete rows under a rule that is gone: those
    /// started for a TTL, and, with `older_than`, any that already ran that long.
    async fn deleting_merges(&self, older_than: Option<Duration>) -> StoreResult<u64> {
        let mut b = Builder::new();
        let name = b.string(self.table());
        let older = older_than.map_or_else(String::new, |age| {
            format!(
                " OR `elapsed` > {}",
                b.param("Float64", age.as_secs_f64().to_string())
            )
        });
        let sql = b.finish(format!(
            "SELECT count() FROM system.merges WHERE `database` = currentDatabase() \
             AND `table` = {name} AND NOT `is_mutation` AND (`merge_type` != 'Regular'{older})"
        ));
        Ok(first_count(
            &self.select(&sql, &self.cfg.limits, 1, "merges").await?,
        ))
    }

    /// Removes every rule that deletes rows by age from the tables, and waits, at most
    /// `limit`, until no merge can still delete by one of them.
    async fn settle_rules(&self, limit: Duration) -> StoreResult<()> {
        let _one = self.rule_change.lock().await;
        let tables = self.tables();
        let found = self.table_ttls(&tables).await?;
        if found
            .first()
            .is_some_and(|f| f.as_ref().is_err_and(|e| e == NO_TABLE))
        {
            return Ok(());
        }
        let mut removals = Vec::new();
        for (table, found) in tables.iter().zip(found) {
            let keep = match found {
                Ok(rules) => {
                    let (delete, keep): (Vec<_>, Vec<_>) = rules
                        .into_iter()
                        .partition(|r| r.action == schema::TtlAction::Delete);
                    if delete.is_empty() {
                        continue;
                    }
                    keep
                }
                // No table, so nothing that could expire.
                Err(e) if e == NO_TABLE => continue,
                // Rules this module does not read (set by hand): none of them stays.
                Err(_) => Vec::new(),
            };
            removals.push(schema::set_ttl_statement(table, &keep));
        }
        let mut since = self.merges_since.lock().await;
        if !removals.is_empty() {
            // Recorded first: a process that dies in between leaves the next one to wait.
            self.mark_rules_waited_for(false).await?;
            for statement in &removals {
                self.alter_rules(
                    statement,
                    vec![("materialize_ttl_after_modify", "0".into())],
                )
                .await?;
            }
            *since = Some(tokio::time::Instant::now());
        }
        // A merge that started before a rule went away still has it, whatever it was
        // started for.
        let waited = removals.is_empty() && self.rules_waited_for().await?;
        let since_when = (!waited).then(|| *since.get_or_insert_with(tokio::time::Instant::now));
        let deadline = tokio::time::Instant::now() + limit;
        loop {
            let running = self
                .deleting_merges(since_when.map(|s| s.elapsed()))
                .await?;
            if running == 0 {
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(StoreError::Unavailable(format!(
                    "{running} merge(s) of {} that may still delete rows by a removed rule are \
                     running after {limit:?}",
                    self.table()
                )));
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        if !waited {
            self.mark_rules_waited_for(true).await?;
            *since = None;
        }
        Ok(())
    }

    async fn apply_moves(&self, policy: &RetentionPolicy) -> StoreResult<()> {
        policy.validate().map_err(StoreError::invalid)?;
        self.settle_rules(MOVES_WAIT).await?;
        let _one = self.rule_change.lock().await;
        let expected = schema::events_ttl_rules(policy);
        let table = self.table().to_owned();
        let found = self.table_ttls(std::slice::from_ref(&table)).await?;
        let held = found
            .into_iter()
            .next()
            .unwrap_or_else(|| Err(NO_TABLE.to_owned()))
            .map_err(|e| StoreError::invalid(format!("{table}: {e}")))?;
        if schema::ttl_differences(&table, &expected, &held).is_empty() {
            return Ok(());
        }
        // The stored parts are dated by the new moves without being rewritten.
        self.alter_rules(
            &schema::DdlStatement {
                label: format!("{table}.recalculate"),
                sql: format!(
                    "ALTER TABLE {} MODIFY SETTING materialize_ttl_recalculate_only = 1",
                    ident(&table)
                ),
            },
            Vec::new(),
        )
        .await?;
        self.alter_rules(&schema::set_ttl_statement(&table, &expected), Vec::new())
            .await
    }

    async fn ttl_drift(&self, policy: &RetentionPolicy) -> StoreResult<Vec<String>> {
        let tables = self.tables();
        let found = self.table_ttls(&tables).await?;
        let mut out = Vec::new();
        for (i, (table, found)) in tables.iter().zip(found).enumerate() {
            let expected = if i == 0 {
                schema::events_ttl_rules(policy)
            } else {
                Vec::new()
            };
            match found {
                Ok(held) => out.extend(schema::ttl_differences(table, &expected, &held)),
                Err(e) => out.push(format!("{table}: {e}")),
            }
        }
        Ok(out)
    }

    /// The references table, with its database: a mutation runs without one of its own.
    fn references(&self) -> String {
        format!(
            "{}.{}",
            ident(&self.cfg.database),
            ident(&schema::references_table_name(self.table()))
        )
    }

    /// Creates the references table if it is not there: a migration has not yet, or somebody
    /// dropped it. Asked before every use, so that nothing stays broken until a restart.
    async fn ensure_references(&self) -> StoreResult<()> {
        let st = schema::references_table(self.table());
        self.alter_rules(&st, Vec::new()).await
    }

    /// The server's clock, in microseconds: the order of the references.
    async fn server_order(&self) -> StoreResult<u64> {
        let sql = Sql {
            text: "SELECT toUnixTimestamp64Micro(now64(6))".into(),
            params: Vec::new(),
        };
        self.select(&sql, &self.cfg.limits, 1, "server_time")
            .await?
            .first()
            .and_then(|r| r.first())
            .and_then(json_u64)
            .ok_or_else(|| StoreError::Rejected("the server gave no time".into()))
    }

    async fn scope_rows(&self, scope: &str) -> StoreResult<(u64, u64)> {
        let mut b = Builder::new();
        let scope = b.string(scope);
        let sql = b.finish(format!(
            "SELECT count(), max(`generation`) FROM {} WHERE `scope` = {scope}",
            self.references()
        ));
        let rows = self.select(&sql, &self.cfg.limits, 1, "references").await?;
        let of = |i: usize| rows.first().and_then(|r| r.get(i)).and_then(json_u64);
        Ok((of(0).unwrap_or(0), of(1).unwrap_or(0)))
    }

    /// Writes `references` under `scope`, dated `generation` or, without one, by the server
    /// as the rows arrive. They go in the request body, however many there are.
    async fn insert_references(
        &self,
        scope: &str,
        references: &References,
        generation: Option<u64>,
    ) -> StoreResult<()> {
        let columns = if generation.is_some() {
            "`scope`, `kind`, `value`, `generation`"
        } else {
            "`scope`, `kind`, `value`"
        };
        let query = format!(
            "INSERT INTO {} ({columns}) FORMAT JSONCompactEachRow",
            self.references()
        );
        let mut rows: Vec<(&str, &str)> = Vec::with_capacity(references.len());
        for (kind, _) in REFERENCE_KINDS {
            let values = references.of(kind).into_iter().flatten();
            rows.extend(values.map(|v| (kind, v.as_str())));
        }
        for batch in rows.chunks(REFERENCES_PER_INSERT) {
            let mut body = Vec::new();
            for &(kind, value) in batch {
                let mut row = vec![Json::from(scope), Json::from(kind), Json::from(value)];
                row.extend(generation.map(Json::from));
                serde_json::to_writer(&mut body, &row)
                    .map_err(|e| StoreError::invalid(format!("encoding a reference: {e}")))?;
                body.push(b'\n');
            }
            let settings: Settings = vec![
                ("insert_deduplicate", "0".into()),
                ("async_insert", "0".into()),
                ("wait_end_of_query", "1".into()),
            ];
            let rb = self
                .request(
                    Some(&query),
                    &[],
                    &settings,
                    Some(Duration::from_millis(self.cfg.request_timeout_ms)),
                )
                .body(body);
            let resp = self.send(rb, "references").await?;
            let _ = bounded_text(resp, 4096).await;
        }
        Ok(())
    }

    /// Says that the set of `scope` dated `generation` has `count` references.
    async fn insert_seal(&self, scope: &str, count: u64, generation: u64) -> StoreResult<()> {
        let mut b = Builder::new();
        let scope = b.string(scope);
        let kind = b.string(SEAL);
        let value = b.string(&count.to_string());
        let generation = b.param("UInt64", generation.to_string());
        let sql = b.finish(format!(
            "INSERT INTO {} (`scope`, `kind`, `value`, `generation`) \
             VALUES ({scope}, {kind}, {value}, {generation})",
            self.references()
        ));
        let settings = vec![
            ("insert_deduplicate", "0".into()),
            ("async_insert", "0".into()),
        ];
        self.execute(&sql, settings, "references").await
    }

    /// The set of `scope` written last, as its seal describes it.
    async fn seal(&self, scope: &str) -> StoreResult<Seal> {
        let mut b = Builder::new();
        let name = b.string(scope);
        let kind = b.string(SEAL);
        let sql = b.finish(format!(
            "SELECT `generation`, `value` FROM {} WHERE `scope` = {name} AND `kind` = {kind} \
             ORDER BY `generation` DESC LIMIT 1",
            self.references()
        ));
        let rows = self.select(&sql, &self.cfg.limits, 1, "references").await?;
        let of = |i: usize| rows.first().and_then(|r| r.get(i)).and_then(json_u64);
        match (of(0), of(1)) {
            (Some(generation), Some(count)) => Ok(Seal {
                generation,
                rows: count.saturating_add(1),
            }),
            _ => Err(StoreError::Unavailable(format!(
                "{NOT_WHOLE}: nothing says what the set of {scope} holds"
            ))),
        }
    }

    /// Removes the references of `scope` dated before `before`.
    async fn delete_references(&self, scope: &str, before: u64) -> StoreResult<()> {
        let mut b = Builder::new();
        let scope = b.string(scope);
        let before = b.param("UInt64", before.to_string());
        let sql = b.finish(format!(
            "ALTER TABLE {} DELETE WHERE `scope` = {scope} AND `generation` < {before}",
            self.references()
        ));
        self.execute(
            &sql,
            vec![("mutations_sync", "2".into())],
            "references_delete",
        )
        .await
    }

    async fn replace_references(
        &self,
        scope: &RefScope,
        references: &References,
    ) -> StoreResult<()> {
        self.ensure_references().await?;
        let name = scope.name();
        let digest = references.digest();
        let mut written = self.written.lock().await;
        let (rows, generation) = self.scope_rows(&name).await?;
        // The set in the table is the one written last and nobody touched it since.
        let unchanged = written.get(&name).is_some_and(|w| {
            *w == Written {
                digest,
                rows,
                generation,
            }
        });
        if !unchanged {
            let now = self.server_order().await?;
            self.insert_references(&name, references, Some(now)).await?;
            let count = u64::try_from(references.len()).unwrap_or(u64::MAX);
            // Written last: a set without its seal is not one a delete is sent with.
            self.insert_seal(&name, count, now).await?;
            // The new set is in place before the old one goes: never a moment with neither.
            if rows > 0 {
                self.delete_references(&name, now).await?;
            }
            written.insert(
                name,
                Written {
                    digest,
                    rows: count.saturating_add(1),
                    generation: now,
                },
            );
        }
        if *scope == RefScope::Retention {
            self.prune_protected().await?;
        }
        Ok(())
    }

    /// Drops what was protected too long ago to matter to a delete still under way. Done as
    /// the set of the retention pass is written, whole or in parts.
    async fn prune_protected(&self) -> StoreResult<()> {
        let stale = self
            .server_order()
            .await?
            .saturating_sub(PROTECTED_KEPT_MICROS);
        let mut b = Builder::new();
        let protected = b.string(PROTECTED);
        let stale_param = b.param("UInt64", stale.to_string());
        let sql = b.finish(format!(
            "SELECT count() FROM {} WHERE `scope` = {protected} AND `generation` < {stale_param}",
            self.references()
        ));
        if first_count(&self.select(&sql, &self.cfg.limits, 1, "references").await?) > 0 {
            self.delete_references(PROTECTED, stale).await?;
        }
        Ok(())
    }

    async fn open_set(&self) -> StoreResult<RefSet> {
        self.ensure_references().await?;
        self.server_order().await.map(RefSet)
    }

    async fn append_set(
        &self,
        scope: &RefScope,
        set: RefSet,
        references: &References,
    ) -> StoreResult<()> {
        self.insert_references(&scope.name(), references, Some(set.0))
            .await
    }

    async fn seal_set(&self, scope: &RefScope, set: RefSet, count: u64) -> StoreResult<()> {
        let name = scope.name();
        let mut written = self.written.lock().await;
        // What was written last is not this set: the next set of this scope is written anew.
        written.remove(&name);
        self.insert_seal(&name, count, set.0).await?;
        self.delete_references(&name, set.0).await?;
        if *scope == RefScope::Retention {
            self.prune_protected().await?;
        }
        Ok(())
    }

    /// Fails unless the set of `seal` is whole. Asked after a read of it: rows only leave a
    /// set, so one that is whole afterwards was whole while it was read.
    async fn whole(&self, scope: &str, seal: Seal) -> StoreResult<()> {
        let mut b = Builder::new();
        let name = b.string(scope);
        let generation = b.param("UInt64", seal.generation.to_string());
        let sql = b.finish(format!(
            "SELECT count() FROM {} WHERE `scope` = {name} AND `generation` = {generation}",
            self.references()
        ));
        if first_count(&self.select(&sql, &self.cfg.limits, 1, "references").await?) == seal.rows {
            Ok(())
        } else {
            Err(StoreError::Unavailable(NOT_WHOLE.to_owned()))
        }
    }

    /// The values of the first column of the rows of `sql`, at most `max`.
    async fn values(&self, sql: &Sql, max: usize) -> StoreResult<Vec<String>> {
        let limits = QueryLimits {
            max_result_rows: u64::try_from(max).unwrap_or(u64::MAX),
            ..self.cfg.limits
        };
        self.select(sql, &limits, max, "references")
            .await?
            .iter()
            .map(|r| {
                r.first()
                    .and_then(Json::as_str)
                    .map(str::to_owned)
                    .ok_or_else(|| StoreError::Rejected("unreadable reference".into()))
            })
            .collect()
    }

    async fn referenced_in_set(
        &self,
        scope: &RefScope,
        kind: RefKind,
        values: &[String],
    ) -> StoreResult<BTreeSet<String>> {
        self.ensure_references().await?;
        let name = scope.name();
        let seal = self.seal(&name).await?;
        let mut named = BTreeSet::new();
        for chunk in values.chunks(REFERENCES_PER_QUESTION) {
            let mut b = Builder::new();
            let scope = b.string(&name);
            let generation = b.param("UInt64", seal.generation.to_string());
            let kind = b.string(kind.name());
            let list: Vec<String> = chunk.iter().map(|v| b.string(v)).collect();
            let sql = b.finish(format!(
                "SELECT DISTINCT `value` FROM {} WHERE `scope` = {scope} AND \
                 `generation` = {generation} AND `kind` = {kind} AND `value` IN ({})",
                self.references(),
                list.join(", ")
            ));
            named.extend(self.values(&sql, chunk.len()).await?);
        }
        self.whole(&name, seal).await?;
        Ok(named)
    }

    async fn page_of_set(
        &self,
        scope: &RefScope,
        kind: RefKind,
        after: Option<&str>,
        limit: usize,
    ) -> StoreResult<Vec<String>> {
        self.ensure_references().await?;
        let name = scope.name();
        let seal = self.seal(&name).await?;
        let mut b = Builder::new();
        let scope = b.string(&name);
        let generation = b.param("UInt64", seal.generation.to_string());
        let kind = b.string(kind.name());
        let past = after.map_or_else(String::new, |a| format!(" AND `value` > {}", b.string(a)));
        let most = b.param("UInt64", limit.to_string());
        let sql = b.finish(format!(
            "SELECT DISTINCT `value` FROM {} WHERE `scope` = {scope} AND \
             `generation` = {generation} AND `kind` = {kind}{past} ORDER BY `value` LIMIT {most}",
            self.references()
        ));
        let page = self.values(&sql, limit).await?;
        self.whole(&name, seal).await?;
        Ok(page)
    }

    /// The condition under which `spare` names a row in none of the four ways. It is read when
    /// the statement runs, not when it is sent, and it fails, taking nothing, unless the set
    /// of `seal` is then whole. Each look at the references checks what itself has read, so
    /// nothing can go between the check and the read. The row added to what is read makes the
    /// check run when the table is empty, whatever the server's settings.
    fn sparing(&self, b: &mut Builder, spare: &Spare, seal: Seal) -> String {
        let scope = b.string(&spare.scope.name());
        let protected = b.string(PROTECTED);
        let since = b.param("UInt64", spare.since.0.to_string());
        let generation = b.param("UInt64", seal.generation.to_string());
        let rows = seal.rows;
        let conditions: Vec<String> = REFERENCE_KINDS
            .iter()
            .map(|(kind, column)| {
                let kind = b.string(kind);
                let column = ident(column);
                format!(
                    "(isNull({column}) OR {column} NOT IN (SELECT arrayJoin(groupArrayIf(`value`, \
                     `kind` = {kind} AND (`scope` = {scope} OR `generation` > {since}))) FROM \
                     (SELECT `scope`, `kind`, `value`, `generation` FROM {} WHERE `scope` = \
                     {scope} OR `scope` = {protected} UNION ALL SELECT '', '', '', 0) \
                     HAVING throwIf(countIf(`scope` = {scope} AND `generation` = {generation}) != \
                     {rows}, '{NOT_WHOLE}') = 0))",
                    self.references()
                )
            })
            .collect();
        conditions.join(" AND ")
    }

    /// `WHERE` of the rows of `req` that `spare` does not name.
    fn taken(
        &self,
        b: &mut Builder,
        req: &DeleteRequest,
        spare: &Spare,
        seal: Seal,
    ) -> StoreResult<String> {
        req.range.validate(u32::MAX / 86_400)?;
        let filter = query::validate_filter(&req.filter, &self.cfg.limits)?;
        let from = b.ts(req.range.from);
        let to = b.ts(req.range.to);
        let matching = sql::filter_expr(b, &filter);
        let sparing = self.sparing(b, spare, seal);
        Ok(format!(
            "`timestamp` >= {from} AND `timestamp` < {to} AND {matching} AND {sparing}"
        ))
    }

    async fn count_taken(&self, req: &DeleteRequest, spare: &Spare) -> StoreResult<u64> {
        self.ensure_references().await?;
        let seal = self.seal(&spare.scope.name()).await?;
        let mut b = Builder::new();
        let wh = self.taken(&mut b, req, spare, seal)?;
        let final_ = if self.final_() { " FINAL" } else { "" };
        let sql = b.finish(format!(
            "SELECT count() FROM {}{final_} WHERE {wh}",
            ident(self.table())
        ));
        Ok(first_count(
            &self
                .select(&sql, &self.cfg.limits, 1, "delete_count")
                .await?,
        ))
    }

    async fn days_taken(
        &self,
        req: &DeleteRequest,
        spare: &Spare,
        max: usize,
    ) -> StoreResult<Vec<Timestamp>> {
        self.ensure_references().await?;
        let seal = self.seal(&spare.scope.name()).await?;
        let mut b = Builder::new();
        let wh = self.taken(&mut b, req, spare, seal)?;
        let limit = b.param("UInt64", max.to_string());
        let sql = b.finish(format!(
            "SELECT intDiv(toUnixTimestamp(`timestamp`), 86400) * 86400 AS `day` FROM {} \
             WHERE {wh} GROUP BY `day` ORDER BY `day` LIMIT {limit}",
            ident(self.table())
        ));
        let limits = QueryLimits {
            max_result_rows: u64::try_from(max).unwrap_or(u64::MAX),
            ..self.cfg.limits
        };
        self.select(&sql, &limits, max, "delete_days")
            .await?
            .iter()
            .map(|r| {
                r.first()
                    .and_then(json_i64)
                    .and_then(Timestamp::from_unix_seconds)
                    .ok_or_else(|| StoreError::Rejected("unreadable day".into()))
            })
            .collect()
    }

    async fn send_delete(
        &self,
        req: &DeleteRequest,
        spare: &Spare,
        day: Timestamp,
    ) -> StoreResult<()> {
        self.ensure_references().await?;
        let seal = self.seal(&spare.scope.name()).await?;
        let mut b = Builder::new();
        let wh = self.taken(&mut b, req, spare, seal)?;
        // The events table is partitioned by day.
        let date = day.as_offset_date_time().date();
        let partition = format!(
            "{:04}{:02}{:02}",
            date.year(),
            u8::from(date.month()),
            date.day()
        );
        let sql = b.finish(format!(
            "ALTER TABLE {} DELETE IN PARTITION ID '{partition}' WHERE {wh}",
            ident(self.table())
        ));
        let timeout = SEND_DELETE_TIMEOUT.min(Duration::from_millis(self.cfg.request_timeout_ms));
        self.execute_within(
            &sql,
            vec![("mutations_sync", "0".into())],
            "delete",
            timeout,
        )
        .await
    }

    async fn delete_taken(&self, req: &DeleteRequest, spare: &Spare) -> StoreResult<u64> {
        let n = self.count_taken(req, spare).await?;
        if n == 0 {
            return Ok(0);
        }
        let seal = self.seal(&spare.scope.name()).await?;
        let mut b = Builder::new();
        let wh = self.taken(&mut b, req, spare, seal)?;
        let sql = b.finish(format!(
            "ALTER TABLE {} DELETE WHERE {wh}",
            ident(self.table())
        ));
        self.execute(&sql, vec![("mutations_sync", "2".into())], "delete")
            .await?;
        Ok(n)
    }

    /// One look for deletes that can still remove a row: the unfinished delete mutations,
    /// else the mutation tasks still running. A killed mutation leaves the first list at once
    /// while its task runs on and commits, and nothing says afterwards whose a task was: every
    /// mutation task of the table counts. In that order: what has left the first list by the
    /// time it is read is in the second until it is over.
    async fn deletes_seen(&self) -> StoreResult<u64> {
        // A statement still inside the server may have registered nothing yet. Read first:
        // one that ends meanwhile is in the next list.
        let mut b = Builder::new();
        let table = b.string(&format!("(?i)(^|[^0-9a-z_]){}([^0-9a-z_]|$)", self.table()));
        let sql = b.finish(format!(
            "SELECT count() FROM system.processes WHERE `query_kind` IN ('Alter', 'Delete') \
             AND (`current_database` = currentDatabase() \
             OR position(`query`, currentDatabase()) > 0) AND match(`query`, {table}) \
             AND (positionCaseInsensitive(`query`, 'DELETE') > 0 \
             OR position(`query`, '_row_exists') > 0)"
        ));
        let arriving = first_count(
            &self
                .select(&sql, &self.cfg.limits, 1, "arriving_deletes")
                .await?,
        );
        if arriving > 0 {
            return Ok(arriving);
        }
        let mut b = Builder::new();
        let name = b.string(self.table());
        let sql = b.finish(format!(
            "SELECT count() FROM system.mutations WHERE `database` = currentDatabase() \
             AND `table` = {name} AND NOT `is_done` AND {DELETING}"
        ));
        let unfinished = first_count(
            &self
                .select(&sql, &self.cfg.limits, 1, "pending_deletes")
                .await?,
        );
        if unfinished > 0 {
            return Ok(unfinished);
        }
        let mut b = Builder::new();
        let name = b.string(self.table());
        let sql = b.finish(format!(
            "SELECT count() FROM system.merges WHERE `database` = currentDatabase() \
             AND `table` = {name} AND `is_mutation`"
        ));
        Ok(first_count(
            &self
                .select(&sql, &self.cfg.limits, 1, "running_deletes")
                .await?,
        ))
    }

    /// Fails when this server could leave a delete unseen: a grant to one of the lists is
    /// missing, or a mutation can be chosen while no thread is free to list it.
    async fn deletes_can_be_seen(&self) -> StoreResult<()> {
        self.deletes_seen().await?;
        let mut b = Builder::new();
        let name = b.string(self.table());
        let sql = b.finish(format!(
            "SELECT \
             (SELECT toUInt64(`value`) FROM system.server_settings \
              WHERE `name` = 'background_pool_size'), \
             (SELECT toUInt64(`value`) FROM system.metrics \
              WHERE `metric` = 'BackgroundMergesAndMutationsPoolSize'), \
             (SELECT toUInt64(`value`) FROM system.merge_tree_settings \
              WHERE `name` = '{FREE_ENTRIES}'), \
             (SELECT `engine_full` FROM system.tables \
              WHERE `database` = currentDatabase() AND `name` = {name})"
        ));
        let rows = self
            .select(&sql, &self.cfg.limits, 1, "delete_conditions")
            .await?;
        let row = rows.first().map(Vec::as_slice).unwrap_or_default();
        let number = |i: usize| row.get(i).and_then(json_u64);
        let own = row
            .get(3)
            .and_then(Json::as_str)
            .and_then(free_entries_of_table);
        let (Some(threads), Some(tasks), Some(free)) = (number(0), number(1), own.or(number(2)))
        else {
            return Err(StoreError::Unavailable(
                "the size of the pool that runs deletes is not known".into(),
            ));
        };
        if may_wait_unlisted(threads, tasks, free) {
            return Err(StoreError::Unavailable(format!(
                "the server can choose a delete when no thread is free to start it, and nothing \
                 would tell when it is over: background_pool_size is {threads}, with {tasks} task \
                 slots, and {FREE_ENTRIES} is {free}. Set it above the {spare} slots the pool has \
                 beyond its threads, or lower the pool",
                spare = tasks.saturating_sub(threads)
            )));
        }
        Ok(())
    }

    /// How many deletes can still remove a row; zero only after two looks in a row.
    async fn unfinished_deletes(&self) -> StoreResult<u64> {
        let seen = self.deletes_seen().await?;
        if seen > 0 {
            return Ok(seen);
        }
        tokio::time::sleep(UNLISTED_PAUSE).await;
        self.deletes_seen().await
    }

    /// Why a delete under way takes nothing: the set it was sent with is not whole.
    async fn refused_delete(&self) -> StoreResult<Option<String>> {
        let mut b = Builder::new();
        let name = b.string(self.table());
        let marker = b.string(NOT_WHOLE);
        let sql = b.finish(format!(
            "SELECT count() FROM system.mutations WHERE `database` = currentDatabase() \
             AND `table` = {name} AND NOT `is_done` AND {DELETING} \
             AND position(`latest_fail_reason`, {marker}) > 0"
        ));
        let rows = self
            .select(&sql, &self.cfg.limits, 1, "refused_deletes")
            .await?;
        Ok((first_count(&rows) > 0).then(|| NOT_WHOLE.to_owned()))
    }

    async fn kill_deletes(&self) -> StoreResult<()> {
        let mut b = Builder::new();
        let name = b.string(self.table());
        let sql = b.finish(format!(
            "KILL MUTATION WHERE `database` = currentDatabase() AND `table` = {name} \
             AND NOT `is_done` AND {DELETING} SYNC"
        ));
        self.execute(&sql, Vec::new(), "kill_delete").await
    }

    async fn distinct_sessions(
        &self,
        range: &TimeRange,
        filter: &Filter,
        max: usize,
    ) -> StoreResult<(Vec<String>, bool)> {
        range.validate(u32::MAX / 86_400)?;
        let filter = query::validate_filter(filter, &self.cfg.limits)?;
        let mut b = Builder::new();
        let from = b.ts(range.from);
        let to = b.ts(range.to);
        let matching = sql::filter_expr(&mut b, &filter);
        let most = max.saturating_add(1);
        let limit = b.param("UInt64", most.to_string());
        let sql = b.finish(format!(
            "SELECT DISTINCT `rshoney_session_id` FROM {} WHERE `timestamp` >= {from} AND \
             `timestamp` < {to} AND {matching} AND isNotNull(`rshoney_session_id`) LIMIT {limit}",
            ident(self.table())
        ));
        let limits = QueryLimits {
            max_result_rows: u64::try_from(most).unwrap_or(u64::MAX),
            ..self.cfg.limits
        };
        let mut sessions: Vec<String> = self
            .select(&sql, &limits, most, "sessions")
            .await?
            .iter()
            .filter_map(|r| r.first().and_then(Json::as_str).map(str::to_owned))
            .collect();
        let more = sessions.len() > max;
        sessions.truncate(max);
        Ok((sessions, more))
    }

    /// The recorded schema version, if any.
    pub async fn schema_version(&self) -> StoreResult<Option<SchemaVersion>> {
        let mut b = Builder::new();
        let comp = b.string(self.table());
        let sql = b.finish(format!(
            "SELECT `version`, `checksum` FROM {} FINAL WHERE `component` = {comp}",
            ident(SCHEMA_VERSION_TABLE)
        ));
        let rows = match self
            .select(&sql, &self.cfg.limits, 1, "schema_version")
            .await
        {
            Ok(r) => r,
            Err(StoreError::Schema(_)) => return Ok(None),
            Err(e) => return Err(e),
        };
        Ok(rows.first().map(|r| SchemaVersion {
            component: self.table().to_owned(),
            version: r.first().and_then(Json::as_i64).unwrap_or(0),
            checksum: r
                .get(1)
                .and_then(Json::as_str)
                .unwrap_or_default()
                .to_owned(),
        }))
    }

    /// The checksum this code would apply.
    pub fn expected_checksum(&self) -> String {
        schema::ddl_checksum(&schema::events_ddl(&self.schema_options()))
    }

    async fn ping(&self) -> StoreResult<()> {
        let mut url = self.base.clone();
        url.set_path("/ping");
        let rb = self.http.get(url).timeout(Duration::from_secs(5));
        let resp = self.send(rb, "ping").await?;
        let _ = bounded_text(resp, 64).await;
        Ok(())
    }

    fn decode_stored(&self, row: &[Json], cols: &[ColumnRef]) -> StoreResult<StoredEvent> {
        let bad = |what: &str| StoreError::Integrity(format!("unexpected row shape: {what}"));
        if row.len() != cols.len() + 3 {
            return Err(bad("column count"));
        }
        let key = row
            .first()
            .and_then(Json::as_str)
            .ok_or_else(|| bad("key"))?
            .to_owned();
        let ts_of = |v: Option<&Json>| -> StoreResult<Timestamp> {
            v.and_then(Json::as_i64)
                .and_then(|n| Timestamp::from_unix_nanos(i128::from(n)))
                .ok_or_else(|| bad("timestamp"))
        };
        let inserted_at = ts_of(row.get(1))?;
        let timestamp = ts_of(row.get(2))?;
        let mut values = Vec::with_capacity(cols.len());
        for (c, v) in cols.iter().zip(row.iter().skip(3)) {
            values.push((c.name(), decode_value(*c, v)?));
        }
        Ok(StoredEvent {
            key,
            inserted_at,
            timestamp,
            row: FlatRow(values),
        })
    }

    fn final_(&self) -> bool {
        self.cfg.dedup_on_read
    }
}

/// The number a one-row count query answers.
fn first_count(rows: &[Vec<Json>]) -> u64 {
    rows.first()
        .and_then(|r| r.first())
        .and_then(json_u64)
        .unwrap_or(0)
}

/// Maps a ClickHouse exception code to an error class.
fn map_exception(code: Option<u32>, status: u16, msg: &str) -> StoreError {
    let msg: String = msg.chars().take(1024).collect();
    match code {
        Some(159 | 160 | 209) => StoreError::Timeout(msg),
        Some(32 | 202 | 210 | 236 | 241 | 242 | 252 | 319 | 394 | 425 | 439 | 999 | 1000) => {
            StoreError::Unavailable(msg)
        }
        Some(158 | 307 | 396) => StoreError::LimitExceeded {
            what: "rows or bytes read",
            limit: 0,
        },
        Some(192 | 193 | 194 | 497 | 516) => StoreError::Forbidden(msg),
        Some(60 | 81) => StoreError::Schema(msg),
        Some(_) => StoreError::Rejected(msg),
        None if matches!(status, 502..=504) || status == 429 => StoreError::Unavailable(msg),
        None if status == 401 || status == 403 => StoreError::Forbidden(msg),
        None => StoreError::Rejected(format!("HTTP {status}: {msg}")),
    }
}

fn parse_line(line: &[u8]) -> StoreResult<Vec<Json>> {
    match serde_json::from_slice::<Json>(line) {
        Ok(Json::Array(a)) => Ok(a),
        Ok(Json::Object(o)) => Err(StoreError::Rejected(
            o.get("exception")
                .and_then(Json::as_str)
                .unwrap_or("unexpected object in result")
                .chars()
                .take(1024)
                .collect(),
        )),
        _ => Err(StoreError::Rejected(
            String::from_utf8_lossy(line.get(..line.len().min(1024)).unwrap_or_default())
                .into_owned(),
        )),
    }
}

/// Splits a byte stream into lines, each at most `max` bytes.
struct LineReader {
    stream: ByteStream,
    buf: Vec<u8>,
    max: usize,
    done: bool,
}

impl LineReader {
    fn new(stream: ByteStream, max: usize) -> Self {
        Self {
            stream,
            buf: Vec::new(),
            max,
            done: false,
        }
    }

    async fn next_line(&mut self) -> StoreResult<Option<Vec<u8>>> {
        loop {
            if let Some(pos) = self.buf.iter().position(|b| *b == b'\n') {
                let mut line: Vec<u8> = self.buf.drain(..=pos).collect();
                line.pop();
                if line.is_empty() {
                    continue;
                }
                return Ok(Some(line));
            }
            if self.buf.len() > self.max {
                return Err(StoreError::LimitExceeded {
                    what: "row bytes",
                    limit: u64::try_from(self.max).unwrap_or(u64::MAX),
                });
            }
            if self.done {
                if self.buf.is_empty() {
                    return Ok(None);
                }
                return Ok(Some(std::mem::take(&mut self.buf)));
            }
            match self.stream.next().await {
                Some(Ok(chunk)) => self.buf.extend_from_slice(&chunk),
                Some(Err(e)) => return Err(transport_error(&e)),
                None => self.done = true,
            }
        }
    }
}

/// Decodes one JSON value of a result row into the column's flat value.
pub(crate) fn decode_value(c: ColumnRef, v: &Json) -> StoreResult<FlatValue> {
    let bad =
        || StoreError::Integrity(format!("value of {} does not match {:?}", c.name(), c.ty()));
    if v.is_null() {
        return if c.info().nullable {
            Ok(FlatValue::Null)
        } else {
            Err(bad())
        };
    }
    Ok(match c.ty() {
        ColumnType::String | ColumnType::Json => {
            FlatValue::String(v.as_str().ok_or_else(bad)?.to_owned())
        }
        ColumnType::Ip => {
            let ip: std::net::IpAddr = v.as_str().ok_or_else(bad)?.parse().map_err(|_| bad())?;
            FlatValue::String(canonical_ip(ip).to_string())
        }
        ColumnType::UInt16 | ColumnType::UInt32 | ColumnType::UInt64 => {
            FlatValue::UInt(json_u64(v).ok_or_else(bad)?)
        }
        ColumnType::Int64 => FlatValue::Int(json_i64(v).ok_or_else(bad)?),
        ColumnType::Float64 => FlatValue::Float(json_f64(v).ok_or_else(bad)?),
        ColumnType::Bool => FlatValue::Bool(match v {
            Json::Bool(b) => *b,
            Json::Number(n) => n.as_u64().ok_or_else(bad)? != 0,
            _ => return Err(bad()),
        }),
        ColumnType::Timestamp => FlatValue::Timestamp(
            json_i64(v)
                .and_then(|n| Timestamp::from_unix_nanos(i128::from(n)))
                .ok_or_else(bad)?,
        ),
        ColumnType::StringArray => FlatValue::StringArray(
            v.as_array()
                .ok_or_else(bad)?
                .iter()
                .map(|x| x.as_str().map(str::to_owned).ok_or_else(bad))
                .collect::<StoreResult<_>>()?,
        ),
    })
}

fn json_u64(v: &Json) -> Option<u64> {
    match v {
        Json::Number(n) => n.as_u64(),
        Json::String(s) => s.parse().ok(),
        _ => None,
    }
}

fn json_i64(v: &Json) -> Option<i64> {
    match v {
        Json::Number(n) => n.as_i64(),
        Json::String(s) => s.parse().ok(),
        _ => None,
    }
}

fn json_f64(v: &Json) -> Option<f64> {
    match v {
        Json::Number(n) => n.as_f64(),
        Json::String(s) => s.parse().ok(),
        _ => None,
    }
}

/// `YYYY-MM-DD hh:mm:ss.nnnnnnnnn` in UTC, the `DateTime64(9, 'UTC')` text input.
pub(crate) fn datetime_text(t: Timestamp) -> String {
    let d = t.as_offset_date_time();
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}.{:09}",
        d.year(),
        u8::from(d.month()),
        d.day(),
        d.hour(),
        d.minute(),
        d.second(),
        d.nanosecond()
    )
}

fn encode_value(c: ColumnRef, v: &FlatValue) -> Json {
    match v {
        FlatValue::Null => Json::Null,
        FlatValue::Bool(b) => Json::Bool(*b),
        FlatValue::UInt(u) => Json::from(*u),
        FlatValue::Int(i) => Json::from(*i),
        FlatValue::Float(f) => serde_json::Number::from_f64(*f).map_or(Json::Null, Json::Number),
        FlatValue::String(s) if c.ty() == ColumnType::Ip => match s.parse::<std::net::IpAddr>() {
            Ok(ip) => Json::String(ip_to_v6(ip).to_string()),
            Err(_) => Json::String(s.clone()),
        },
        FlatValue::String(s) => Json::String(s.clone()),
        FlatValue::Timestamp(t) => Json::String(datetime_text(*t)),
        FlatValue::StringArray(a) => Json::Array(a.iter().cloned().map(Json::String).collect()),
    }
}

fn encode_row(out: &mut Vec<u8>, p: &PreparedEvent, inserted_at: Timestamp) -> StoreResult<()> {
    // In registry order: the event's columns, the store's, the derived ones.
    let mut arr: Vec<Json> = Vec::with_capacity(p.row.0.len() + 3);
    for (c, (_, v)) in ColumnRef::event_columns().zip(p.row.0.iter()) {
        arr.push(encode_value(c, v));
    }
    arr.push(Json::String(p.key.clone()));
    arr.push(Json::String(datetime_text(inserted_at)));
    arr.push(Json::String(p.text.clone()));
    for (c, v) in ColumnRef::derived_columns().zip(p.derived.iter()) {
        arr.push(encode_value(c, v));
    }
    serde_json::to_writer(&mut *out, &arr)
        .map_err(|e| StoreError::invalid(format!("encoding row: {e}")))?;
    out.push(b'\n');
    Ok(())
}

fn insert_sql(table: &str) -> String {
    let cols = ColumnRef::all()
        .map(|c| ident(c.name()))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "INSERT INTO {} ({cols}) FORMAT JSONCompactEachRow",
        ident(table)
    )
}

/// The rows of a roll-up read: its dimensions, then its metrics.
fn rollup_rows(rq: &RRollupQuery, raw: &[Vec<Json>]) -> StoreResult<Vec<RollupRow>> {
    let ng = rq.group_by.len();
    let bad = || StoreError::Integrity("unexpected rollup row".into());
    raw.iter()
        .map(|r| {
            let mut dims = Vec::with_capacity(ng);
            for (i, d) in rq.group_by.iter().enumerate() {
                let v = r.get(i).and_then(Json::as_str).ok_or_else(bad)?;
                let v = if d.ty == DimType::Ip {
                    v.parse::<std::net::IpAddr>()
                        .map(|ip| canonical_ip(ip).to_string())
                        .map_err(|_| bad())?
                } else {
                    v.to_owned()
                };
                dims.push((d.name, v));
            }
            let metrics = rq
                .spec
                .metrics
                .iter()
                .enumerate()
                .map(|(i, m)| Ok((m.name, metric_value(m.kind, r.get(ng + i))?)))
                .collect::<StoreResult<_>>()?;
            Ok(RollupRow { dims, metrics })
        })
        .collect()
}

fn metric_value(kind: MetricKind, v: Option<&Json>) -> StoreResult<MetricValue> {
    let v = v.unwrap_or(&Json::Null);
    Ok(match kind {
        MetricKind::FirstSeen | MetricKind::LastSeen => {
            MetricValue::Time(json_i64(v).and_then(|n| Timestamp::from_unix_nanos(i128::from(n))))
        }
        MetricKind::MaxFloat(_) => MetricValue::Float(json_f64(v)),
        _ => MetricValue::Count(json_u64(v).unwrap_or(0)),
    })
}

impl EventStore for ClickHouseEventStore {
    fn apply_retention<'a>(
        &'a self,
        policy: &'a RetentionPolicy,
    ) -> BoxFuture<'a, StoreResult<()>> {
        Box::pin(self.apply_moves(policy))
    }

    fn retention_drift<'a>(
        &'a self,
        policy: &'a RetentionPolicy,
    ) -> BoxFuture<'a, StoreResult<Vec<String>>> {
        Box::pin(self.ttl_drift(policy))
    }

    fn remove_delete_rules<'a>(&'a self, limit: Duration) -> BoxFuture<'a, StoreResult<()>> {
        Box::pin(self.settle_rules(limit))
    }

    fn reference_mark<'a>(&'a self) -> BoxFuture<'a, StoreResult<RefMark>> {
        Box::pin(async move { self.server_order().await.map(RefMark) })
    }

    fn set_references<'a>(
        &'a self,
        scope: &'a RefScope,
        references: &'a References,
    ) -> BoxFuture<'a, StoreResult<()>> {
        Box::pin(self.replace_references(scope, references))
    }

    fn open_references<'a>(&'a self, _scope: &'a RefScope) -> BoxFuture<'a, StoreResult<RefSet>> {
        Box::pin(self.open_set())
    }

    fn append_references<'a>(
        &'a self,
        scope: &'a RefScope,
        set: RefSet,
        references: &'a References,
    ) -> BoxFuture<'a, StoreResult<()>> {
        Box::pin(self.append_set(scope, set, references))
    }

    fn seal_references<'a>(
        &'a self,
        scope: &'a RefScope,
        set: RefSet,
        count: u64,
    ) -> BoxFuture<'a, StoreResult<()>> {
        Box::pin(self.seal_set(scope, set, count))
    }

    fn add_protected<'a>(&'a self, references: &'a References) -> BoxFuture<'a, StoreResult<()>> {
        Box::pin(async move {
            self.ensure_references().await?;
            self.insert_references(PROTECTED, references, None).await
        })
    }

    fn referenced<'a>(
        &'a self,
        scope: &'a RefScope,
        kind: RefKind,
        values: &'a [String],
    ) -> BoxFuture<'a, StoreResult<BTreeSet<String>>> {
        Box::pin(self.referenced_in_set(scope, kind, values))
    }

    fn referenced_page<'a>(
        &'a self,
        scope: &'a RefScope,
        kind: RefKind,
        after: Option<&'a str>,
        limit: usize,
    ) -> BoxFuture<'a, StoreResult<Vec<String>>> {
        Box::pin(self.page_of_set(scope, kind, after, limit))
    }

    fn drop_references<'a>(&'a self, scope: &'a RefScope) -> BoxFuture<'a, StoreResult<()>> {
        Box::pin(async move {
            self.ensure_references().await?;
            let name = scope.name();
            self.written.lock().await.remove(&name);
            self.delete_references(&name, u64::MAX).await
        })
    }

    fn count_sparing<'a>(
        &'a self,
        req: &'a DeleteRequest,
        spare: &'a Spare,
    ) -> BoxFuture<'a, StoreResult<u64>> {
        Box::pin(self.count_taken(req, spare))
    }

    fn days_sparing<'a>(
        &'a self,
        req: &'a DeleteRequest,
        spare: &'a Spare,
        max: usize,
    ) -> BoxFuture<'a, StoreResult<Vec<Timestamp>>> {
        Box::pin(self.days_taken(req, spare, max))
    }

    fn start_delete<'a>(
        &'a self,
        req: &'a DeleteRequest,
        spare: &'a Spare,
        day: Timestamp,
    ) -> BoxFuture<'a, StoreResult<()>> {
        Box::pin(self.send_delete(req, spare, day))
    }

    fn delete_sparing<'a>(
        &'a self,
        req: &'a DeleteRequest,
        spare: &'a Spare,
    ) -> BoxFuture<'a, StoreResult<u64>> {
        Box::pin(self.delete_taken(req, spare))
    }

    fn pending_deletes<'a>(&'a self) -> BoxFuture<'a, StoreResult<u64>> {
        Box::pin(self.unfinished_deletes())
    }

    fn delete_preconditions<'a>(&'a self) -> BoxFuture<'a, StoreResult<()>> {
        Box::pin(self.deletes_can_be_seen())
    }

    fn delete_refusal<'a>(&'a self) -> BoxFuture<'a, StoreResult<Option<String>>> {
        Box::pin(self.refused_delete())
    }

    fn cancel_deletes<'a>(&'a self) -> BoxFuture<'a, StoreResult<()>> {
        Box::pin(self.kill_deletes())
    }

    fn sessions_matching<'a>(
        &'a self,
        range: &'a TimeRange,
        filter: &'a Filter,
        max: usize,
    ) -> BoxFuture<'a, StoreResult<(Vec<String>, bool)>> {
        Box::pin(self.distinct_sessions(range, filter, max))
    }

    fn insert<'a>(&'a self, batch: &'a EventBatch) -> BoxFuture<'a, StoreResult<InsertReport>> {
        Box::pin(async move {
            let rows = u64::try_from(batch.len()).unwrap_or(u64::MAX);
            if batch.is_empty() {
                return Ok(InsertReport { rows });
            }
            let inserted_at = Timestamp::now(&*self.env);
            let mut body = Vec::with_capacity(batch.bytes().saturating_mul(2));
            for p in batch.rows() {
                encode_row(&mut body, p, inserted_at)?;
            }
            let bytes = u64::try_from(body.len()).unwrap_or(u64::MAX);
            let settings: Settings = vec![
                ("insert_deduplicate", "1".into()),
                ("insert_deduplication_token", batch.token().to_owned()),
                (
                    "deduplicate_blocks_in_dependent_materialized_views",
                    "1".into(),
                ),
                ("max_partitions_per_insert_block", "1000".into()),
                ("async_insert", "0".into()),
                ("input_format_null_as_default", "0".into()),
                // One block per batch (batches are already bounded): retries produce the same
                // blocks for deduplication, and memory stays proportional to the batch.
                ("input_format_parallel_parsing", "0".into()),
            ];
            let q = insert_sql(self.table());
            let rb = self
                .request(
                    Some(&q),
                    &[],
                    &settings,
                    Some(Duration::from_millis(self.cfg.request_timeout_ms)),
                )
                .body(body);
            let resp = self.send(rb, "insert").await?;
            let _ = bounded_text(resp, 4096).await;
            self.observer.rows_written(Backend::ClickHouse, rows, bytes);
            Ok(InsertReport { rows })
        })
    }

    fn search<'a>(&'a self, q: &'a SearchQuery) -> BoxFuture<'a, StoreResult<SearchPage>> {
        Box::pin(async move {
            let limits = &self.cfg.limits;
            q.range.validate(limits.max_range_days)?;
            if q.limit == 0 || u64::from(q.limit) > limits.max_result_rows {
                return Err(StoreError::LimitExceeded {
                    what: "search page rows",
                    limit: limits.max_result_rows,
                });
            }
            let filter = query::validate_filter(&q.filter, limits)?;
            let cols = query::resolve_columns(q.columns.as_ref())?;
            let sql = sql::search(
                self.table(),
                self.final_(),
                &q.range,
                &filter,
                &cols,
                q.order,
                q.after.as_ref(),
                q.limit,
            );
            let limit = usize::try_from(q.limit).unwrap_or(usize::MAX);
            let raw = self
                .select(&sql, limits, limit.saturating_add(1), "search")
                .await?;
            let mut rows = raw
                .iter()
                .map(|r| self.decode_stored(r, &cols))
                .collect::<StoreResult<Vec<_>>>()?;
            let next = if rows.len() > limit {
                rows.truncate(limit);
                rows.last().map(StoredEvent::cursor)
            } else {
                None
            };
            Ok(SearchPage { rows, next })
        })
    }

    fn aggregate<'a>(
        &'a self,
        q: &'a AggregateQuery,
    ) -> BoxFuture<'a, StoreResult<AggregateResult>> {
        Box::pin(async move {
            let limits = &self.cfg.limits;
            q.range.validate(limits.max_range_days)?;
            let filter = query::validate_filter(&q.filter, limits)?;
            let agg = query::validate_aggregation(q, limits)?;
            let sql = sql::aggregate(
                self.table(),
                self.final_(),
                &q.range,
                &filter,
                &agg,
                limits.max_buckets,
            );
            let max_rows = usize::try_from(limits.max_buckets.max(limits.max_result_rows))
                .unwrap_or(usize::MAX)
                .saturating_add(1);
            let rows = self.select(&sql, limits, max_rows, "aggregate").await?;
            let bad = || StoreError::Integrity("unexpected aggregate row".into());
            let first_u64 = |rows: &[Vec<Json>]| -> StoreResult<u64> {
                rows.first()
                    .and_then(|r| r.first())
                    .and_then(json_u64)
                    .ok_or_else(bad)
            };
            Ok(match agg {
                RAggregation::Count => AggregateResult::Count(first_u64(&rows)?),
                RAggregation::CountDistinct(_) => AggregateResult::Distinct(first_u64(&rows)?),
                RAggregation::TopN(c, _) => AggregateResult::Terms(
                    rows.iter()
                        .map(|r| {
                            Ok(TermBucket {
                                key: decode_group_key(c, r.first().ok_or_else(bad)?)?,
                                count: r.get(1).and_then(json_u64).ok_or_else(bad)?,
                            })
                        })
                        .collect::<StoreResult<_>>()?,
                ),
                RAggregation::Histogram { split, .. } => {
                    let mut buckets = Vec::with_capacity(rows.len());
                    for r in &rows {
                        let start = r
                            .first()
                            .and_then(json_i64)
                            .and_then(Timestamp::from_unix_millis)
                            .ok_or_else(bad)?;
                        let (key, count) = match split {
                            None => (None, r.get(1).and_then(json_u64).ok_or_else(bad)?),
                            Some(c) => (
                                Some(decode_group_key(c, r.get(1).ok_or_else(bad)?)?),
                                r.get(2).and_then(json_u64).ok_or_else(bad)?,
                            ),
                        };
                        buckets.push(HistogramBucket { start, key, count });
                    }
                    let max = usize::try_from(limits.max_buckets).unwrap_or(usize::MAX);
                    let truncated = buckets.len() > max;
                    buckets.truncate(max);
                    AggregateResult::Histogram { buckets, truncated }
                }
            })
        })
    }

    fn export<'a>(&'a self, q: &'a ExportQuery) -> BoxFuture<'a, StoreResult<EventStream<'a>>> {
        Box::pin(async move {
            let limits = &self.cfg.limits;
            q.range.validate(limits.max_range_days)?;
            let filter = query::validate_filter(&q.filter, limits)?;
            let cols = query::resolve_columns(q.columns.as_ref())?;
            let sql = sql::export(
                self.table(),
                self.final_(),
                &q.range,
                &filter,
                &cols,
                q.order,
            );
            let mut settings = self.read_settings(limits, false);
            // Exports stream for longer than interactive queries.
            for (k, v) in &mut settings {
                if *k == "max_execution_time" {
                    *v = limits.max_execution_ms.div_ceil(1000).max(600).to_string();
                }
                if *k == "max_result_rows" {
                    *v = limits.max_export_rows.saturating_add(1).to_string();
                }
            }
            let rb = self
                .request(None, &sql.params, &settings, None)
                .body(sql.text.clone());
            let resp = self.send(rb, "export").await?;
            let reader = LineReader::new(Box::pin(resp.bytes_stream()), limits.max_row_bytes);
            let max = limits.max_export_rows;
            let state = (reader, cols, 0u64, false);
            let stream =
                futures::stream::unfold(state, move |(mut reader, cols, n, stop)| async move {
                    if stop {
                        return None;
                    }
                    match reader.next_line().await {
                        Ok(None) => None,
                        Err(e) => Some((Err(e), (reader, cols, n, true))),
                        Ok(Some(_)) if n >= max => Some((
                            Err(StoreError::LimitExceeded {
                                what: "export rows",
                                limit: max,
                            }),
                            (reader, cols, n, true),
                        )),
                        Ok(Some(line)) => {
                            let item =
                                parse_line(&line).and_then(|r| self.decode_stored(&r, &cols));
                            let stop = item.is_err();
                            Some((item, (reader, cols, n.saturating_add(1), stop)))
                        }
                    }
                });
            let stream: EventStream<'a> = Box::pin(stream);
            Ok(stream)
        })
    }

    fn tail<'a>(&'a self, q: &'a TailQuery) -> BoxFuture<'a, StoreResult<TailPage>> {
        Box::pin(async move {
            let limits = &self.cfg.limits;
            if q.limit == 0 || u64::from(q.limit) > limits.max_result_rows {
                return Err(StoreError::LimitExceeded {
                    what: "tail rows",
                    limit: limits.max_result_rows,
                });
            }
            let filter = query::validate_filter(&q.filter, limits)?;
            let cols = query::resolve_columns(q.columns.as_ref())?;
            let now = Timestamp::now(&*self.env);
            let since = now
                .checked_sub(Duration::from_secs(q.window_seconds))
                .unwrap_or(query::min_timestamp())
                .max(query::min_timestamp());
            let sql = sql::tail(
                self.table(),
                self.final_(),
                since,
                &filter,
                &cols,
                q.after.as_ref(),
                q.limit,
            );
            let limit = usize::try_from(q.limit).unwrap_or(usize::MAX);
            let raw = self.select(&sql, limits, limit, "tail").await?;
            let mut rows = raw
                .iter()
                .map(|r| self.decode_stored(r, &cols))
                .collect::<StoreResult<Vec<_>>>()?;
            if q.after.is_none() {
                rows.reverse();
            }
            let cursor = rows
                .last()
                .map(StoredEvent::tail_cursor)
                .or_else(|| q.after.clone());
            Ok(TailPage { rows, cursor })
        })
    }

    fn rollup<'a>(&'a self, q: &'a RollupQuery) -> BoxFuture<'a, StoreResult<Vec<RollupRow>>> {
        Box::pin(async move {
            let limits = &self.cfg.limits;
            let rq = validate_rollup(
                q,
                limits.max_result_rows,
                limits.max_list_values,
                limits.max_range_days,
            )?;
            let sql = sql::rollup(&rq, self.table());
            let limit = usize::try_from(rq.limit).unwrap_or(usize::MAX);
            let raw = self.select(&sql, limits, limit, "rollup").await?;
            rollup_rows(&rq, &raw)
        })
    }

    fn session_list<'a>(
        &'a self,
        q: &'a SessionListQuery,
    ) -> BoxFuture<'a, StoreResult<SessionPage>> {
        Box::pin(async move {
            let limits = &self.cfg.limits;
            let q = q.validate(limits)?;
            let sql = sql::session_list(&q, self.table());
            // One row past the limit says whether there is a next page.
            let limit = usize::try_from(q.limit)
                .unwrap_or(usize::MAX)
                .saturating_add(1);
            let raw = self.select(&sql, limits, limit, "session_list").await?;
            let sessions = rollup_rows(&q.rollup, &raw)?
                .iter()
                .filter_map(SessionSummary::from_row)
                .collect();
            Ok(q.cut(sessions))
        })
    }

    fn delete<'a>(&'a self, req: &'a DeleteRequest) -> BoxFuture<'a, StoreResult<u64>> {
        Box::pin(async move {
            let n = self.count_matching(req).await?;
            if n == 0 {
                return Ok(0);
            }
            let filter = query::validate_filter(&req.filter, &self.cfg.limits)?;
            let del = sql::delete(self.table(), &req.range, &filter);
            self.execute(&del, vec![("mutations_sync", "2".into())], "delete")
                .await?;
            Ok(n)
        })
    }

    fn count_matching<'a>(&'a self, req: &'a DeleteRequest) -> BoxFuture<'a, StoreResult<u64>> {
        Box::pin(async move {
            let limits = &self.cfg.limits;
            req.range.validate(u32::MAX / 86_400)?;
            let filter = query::validate_filter(&req.filter, limits)?;
            let count = sql::count_matching(self.table(), self.final_(), &req.range, &filter);
            Ok(self
                .select(&count, limits, 1, "delete_count")
                .await?
                .first()
                .and_then(|r| r.first())
                .and_then(json_u64)
                .unwrap_or(0))
        })
    }

    fn rebuild_rollups<'a>(&'a self, range: &'a TimeRange) -> BoxFuture<'a, StoreResult<()>> {
        Box::pin(async move {
            require_whole_days(range)?;
            for r in Rollup::ALL {
                let spec = r.spec();
                let day = spec.bucket == crate::events::rollup::Bucket::Day;
                let mut b = Builder::new();
                let lo = sql::bucket_bound(&mut b, day, range.from.unix_seconds());
                let hi = sql::bucket_bound(&mut b, day, range.to.unix_seconds());
                let del = b.finish(format!(
                    "ALTER TABLE {} DELETE WHERE `bucket` >= {lo} AND `bucket` < {hi}",
                    ident(&spec.table(self.table()))
                ));
                self.execute(&del, vec![("mutations_sync", "2".into())], "rollup_rebuild")
                    .await?;
                let mut b = Builder::new();
                let from = b.ts(range.from);
                let to = b.ts(range.to);
                let source = if self.final_() {
                    format!("{} FINAL", ident(self.table()))
                } else {
                    ident(self.table())
                };
                let select = schema::rollup_select(
                    spec,
                    &source,
                    Some(&format!("`timestamp` >= {from} AND `timestamp` < {to}")),
                );
                let mut cols = vec!["`bucket`".to_string()];
                cols.extend(spec.dims.iter().map(|d| ident(d.name)));
                cols.extend(spec.metrics.iter().map(|m| ident(m.name)));
                let ins = b.finish(format!(
                    "INSERT INTO {} ({}) {select}",
                    ident(&spec.table(self.table())),
                    cols.join(", ")
                ));
                self.execute(
                    &ins,
                    vec![
                        ("insert_deduplicate", "0".into()),
                        ("do_not_merge_across_partitions_select_final", "1".into()),
                    ],
                    "rollup_rebuild",
                )
                .await?;
            }
            Ok(())
        })
    }

    fn delete_rollup_rows<'a>(
        &'a self,
        rollup: Rollup,
        before: Option<Timestamp>,
        filter: Option<&'a DimFilter>,
    ) -> BoxFuture<'a, StoreResult<()>> {
        Box::pin(async move {
            let spec = rollup.spec();
            let day = spec.bucket == crate::events::rollup::Bucket::Day;
            let mut b = Builder::new();
            let mut wh = Vec::new();
            if let Some(t) = before {
                let bound = sql::bucket_bound(&mut b, day, spec.bucket.floor(t));
                wh.push(format!("`bucket` < {bound}"));
            }
            if let Some(f) = filter {
                let d = spec
                    .dim(&f.dim)
                    .ok_or_else(|| StoreError::invalid("unknown rollup dimension"))?;
                if f.values.is_empty() || f.values.len() > self.cfg.limits.max_list_values {
                    return Err(StoreError::invalid("rollup delete needs 1..=max values"));
                }
                let mut list = Vec::with_capacity(f.values.len());
                for v in &f.values {
                    list.push(if d.ty == DimType::Ip {
                        let ip: std::net::IpAddr = v
                            .trim()
                            .parse()
                            .map_err(|_| StoreError::invalid("not an address"))?;
                        b.param("IPv6", ip_to_v6(ip).to_string())
                    } else {
                        b.string(v)
                    });
                }
                wh.push(format!("{} IN ({})", ident(d.name), list.join(", ")));
            }
            if wh.is_empty() {
                return Err(StoreError::invalid(
                    "refusing to delete a whole roll-up without a condition",
                ));
            }
            let sql = b.finish(format!(
                "ALTER TABLE {} DELETE WHERE {}",
                ident(&spec.table(self.table())),
                wh.join(" AND ")
            ));
            self.execute(&sql, vec![("mutations_sync", "2".into())], "rollup_delete")
                .await
        })
    }

    fn delete_rollup_network<'a>(
        &'a self,
        rollup: Rollup,
        dim: &'a str,
        network: ipnet::IpNet,
    ) -> BoxFuture<'a, StoreResult<()>> {
        Box::pin(async move {
            let spec = rollup.spec();
            let d = spec
                .dim(dim)
                .filter(|d| d.ty == DimType::Ip)
                .ok_or_else(|| StoreError::invalid("unknown rollup address dimension"))?;
            let net = network.trunc();
            let mut b = Builder::new();
            let lo = b.param("IPv6", ip_to_v6(net.network()).to_string());
            let hi = b.param("IPv6", ip_to_v6(net.broadcast()).to_string());
            let sql = b.finish(format!(
                "ALTER TABLE {} DELETE WHERE {col} >= {lo} AND {col} <= {hi}",
                ident(&spec.table(self.table())),
                col = ident(d.name),
            ));
            self.execute(&sql, vec![("mutations_sync", "2".into())], "rollup_delete")
                .await
        })
    }

    fn health(&self) -> BoxFuture<'_, HealthReport> {
        Box::pin(async move {
            let start = self.env.monotonic();
            let ping = self.ping().await;
            let mut report = HealthReport::new(
                Backend::ClickHouse,
                self.env.monotonic().saturating_sub(start),
            );
            match ping {
                Err(e) => report.detail = Some(e.to_string()),
                Ok(()) => {
                    report.reachable = true;
                    match self.schema_version().await {
                        Ok(v) => {
                            report.schema_current = v
                                .as_ref()
                                .is_some_and(|v| v.checksum == self.expected_checksum());
                            if v.is_none() {
                                report.detail = Some("schema not applied".into());
                            } else if !report.schema_current {
                                report.detail = Some("schema differs from this code's DDL".into());
                            }
                            report.schema = v;
                        }
                        Err(e) => report.detail = Some(e.to_string()),
                    }
                }
            }
            report
        })
    }
}

/// A DDL statement failed: transport and permission errors keep their class; anything the
/// server rejected becomes a schema error naming the statement.
fn schema_error(label: &str, e: StoreError) -> StoreError {
    match e {
        StoreError::Rejected(m) | StoreError::Invalid(m) | StoreError::Schema(m) => {
            StoreError::Schema(format!("{label}: {m}"))
        }
        other => other,
    }
}

fn decode_group_key(c: ColumnRef, v: &Json) -> StoreResult<FlatValue> {
    // Group keys of array columns are elements (text); of nullable columns may be null.
    if c.ty() == ColumnType::StringArray {
        return v
            .as_str()
            .map(|s| FlatValue::String(s.to_owned()))
            .ok_or_else(|| StoreError::Integrity("array element".into()));
    }
    if v.is_null() {
        return Ok(FlatValue::Null);
    }
    decode_value(c, v)
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_pool_that_can_leave_a_mutation_waiting_is_told_apart() {
        // threads, task slots, number_of_free_entries_in_pool_to_execute_mutation.
        for safe in [
            (16, 32, 20),
            (1, 1, 20),
            (3, 3, 20),
            (19, 38, 20),
            (24, 48, 25),
        ] {
            assert!(
                !super::may_wait_unlisted(safe.0, safe.1, safe.2),
                "{safe:?}"
            );
        }
        for unsafe_ in [
            (24, 48, 20),
            (24, 48, 24),
            (20, 40, 20),
            (1, 2, 20),
            (16, 32, 16),
        ] {
            assert!(
                super::may_wait_unlisted(unsafe_.0, unsafe_.1, unsafe_.2),
                "{unsafe_:?}"
            );
        }
        let engine = "MergeTree ORDER BY a SETTINGS \
                      number_of_free_entries_in_pool_to_execute_mutation = 30, index_granularity = 8192";
        assert_eq!(super::free_entries_of_table(engine), Some(30));
        assert_eq!(super::free_entries_of_table("MergeTree ORDER BY a"), None);
    }

    use super::*;

    #[test]
    fn datetime_text_has_nanoseconds() {
        let t = Timestamp::parse("2026-12-14T03:12:44.218Z").unwrap();
        assert_eq!(datetime_text(t), "2026-12-14 03:12:44.218000000");
    }

    #[test]
    fn exception_mapping() {
        assert!(map_exception(Some(159), 500, "slow").is_retryable());
        assert!(map_exception(Some(252), 500, "parts").is_retryable());
        assert!(!map_exception(Some(62), 500, "syntax").is_retryable());
        assert!(matches!(
            map_exception(Some(516), 500, "auth"),
            StoreError::Forbidden(_)
        ));
        assert!(map_exception(None, 503, "").is_retryable());
    }

    #[test]
    fn parse_lines() {
        assert_eq!(parse_line(b"[1,\"a\"]").unwrap().len(), 2);
        assert!(parse_line(br#"{"exception":"Code: 241"}"#).is_err());
        assert!(parse_line(b"Code: 159. DB::Exception").is_err());
    }

    #[test]
    fn decode_values() {
        let c = |n: &str| ColumnRef::by_name(n).unwrap();
        assert_eq!(
            decode_value(c("source_ip"), &Json::String("::ffff:203.0.113.5".into())).unwrap(),
            FlatValue::String("203.0.113.5".into())
        );
        assert!(decode_value(c("timestamp"), &Json::Null).is_err());
        assert_eq!(
            decode_value(c("source_port"), &Json::from(443)).unwrap(),
            FlatValue::UInt(443)
        );
        assert!(decode_value(c("source_port"), &Json::String("x".into())).is_err());
    }
}
