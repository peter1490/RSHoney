//! ClickHouse backend over the HTTP interface.
//!
//! Selects go in the request body with their parameters as `param_*` URL arguments and run
//! with `readonly = 2` and per-query limits; inserts use `JSONCompactEachRow` with an
//! `insert_deduplication_token` derived from the batch, so a retried batch is written once
//! (including into the materialised views).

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
use crate::events::columns::{ColumnRef, canonical_ip, ip_to_v6};
use crate::events::query::{
    self, AggregateQuery, AggregateResult, ExportQuery, HistogramBucket, RAggregation, SearchPage,
    SearchQuery, StoredEvent, TailPage, TailQuery, TermBucket, TimeRange,
};
use crate::events::rollup::{
    DimFilter, DimType, MetricKind, MetricValue, Rollup, RollupQuery, RollupRow, validate_rollup,
};
use crate::events::schema::{
    self, EVENTS_SCHEMA_VERSION, EventsSchemaOptions, SCHEMA_VERSION_TABLE,
};
use crate::events::sql::{self, Builder, Sql, ident};
use crate::events::{
    DeleteRequest, EventBatch, EventStore, EventStream, InsertReport, PreparedEvent,
    RetentionDrift, require_whole_days,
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
    /// One TTL change at a time: each stops the expiry merges and starts them again.
    ttl_change: tokio::sync::Mutex<()>,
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

/// How long a rule change waits for the stored rows to be dated by the new rules before the
/// expiry merges run again.
const MATERIALIZE_WAIT: Duration = Duration::from_secs(30);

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
            ttl_change: tokio::sync::Mutex::new(()),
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
        let mut settings: Settings = vec![("wait_end_of_query", "1".into())];
        settings.extend(extra);
        let rb = self
            .request(
                None,
                &sql.params,
                &settings,
                Some(Duration::from_millis(self.cfg.request_timeout_ms)),
            )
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
        // The DDL sets no rule that deletes, and an existing table keeps the rules it has: what
        // may expire depends on the cases, which the retention pass knows.
        {
            let _one = self.ttl_change.lock().await;
            for table in self.tables(&o, true) {
                self.expiry_merges(&table, "START").await?;
            }
        }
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

    /// The events table and, with `rollups`, the roll-up tables, under `o`.
    fn tables(&self, o: &EventsSchemaOptions, rollups: bool) -> Vec<String> {
        let mut tables = vec![o.table.clone()];
        if rollups {
            tables.extend(Rollup::ALL.map(|r| r.spec().table(&o.table)));
        }
        tables
    }

    /// `SYSTEM STOP|START TTL MERGES`: while stopped, no merge of `table` (a running one is
    /// cancelled) deletes or moves a row by age.
    async fn expiry_merges(&self, table: &str, verb: &str) -> StoreResult<()> {
        self.alter_ttl(&schema::DdlStatement {
            label: format!("{table}.ttl_merges"),
            sql: format!("SYSTEM {verb} TTL MERGES {}", ident(table)),
        })
        .await
    }

    /// Runs `work` with the expiry merges of `table` stopped, and starts them again whatever it
    /// answered.
    async fn with_expiry_stopped(
        &self,
        table: &str,
        work: impl std::future::Future<Output = StoreResult<()>> + Send,
    ) -> StoreResult<()> {
        self.expiry_merges(table, "STOP").await?;
        let done = work.await;
        let started = self.expiry_merges(table, "START").await;
        done?;
        started
    }

    async fn remove_delete_ttl(&self, rollups: bool) -> StoreResult<()> {
        let _one = self.ttl_change.lock().await;
        let o = self.schema_options();
        let tables: Vec<(String, Vec<schema::TtlRule>)> = self
            .tables(&o, rollups)
            .into_iter()
            .map(|t| (t, Vec::new()))
            .collect();
        let found = self.table_ttls(&tables).await?;
        for ((table, _), found) in tables.iter().zip(found) {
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
            let statement = schema::set_ttl_statement(table, &keep);
            self.with_expiry_stopped(table, self.alter_ttl(&statement))
                .await?;
        }
        Ok(())
    }

    async fn start_expiry(&self) -> StoreResult<()> {
        let _one = self.ttl_change.lock().await;
        for table in self.tables(&self.schema_options(), true) {
            self.expiry_merges(&table, "START").await?;
        }
        Ok(())
    }

    /// Waits, a bounded time, until the stored rows of `table` carry its rules.
    async fn await_materialized(&self, table: &str) -> StoreResult<()> {
        let deadline = tokio::time::Instant::now() + MATERIALIZE_WAIT;
        loop {
            let (running, failure) = self.ttl_mutations(table).await?;
            if running == 0 || failure.is_some() || tokio::time::Instant::now() >= deadline {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    async fn alter_ttl(&self, st: &schema::DdlStatement) -> StoreResult<()> {
        self.execute(
            &Sql {
                text: st.sql.clone(),
                params: Vec::new(),
            },
            vec![("materialize_ttl_after_modify", "0".into())],
            "ddl",
        )
        .await
        .map(drop)
        .map_err(|e| schema_error(&st.label, e))
    }

    /// The TTL rules each table holds under `o`: the events table, then the roll-ups.
    fn expected_ttls(
        &self,
        o: &EventsSchemaOptions,
        delete_events: bool,
    ) -> Vec<(String, Vec<schema::TtlRule>)> {
        let table = o.table.clone();
        let mut expected = vec![(
            table.clone(),
            schema::events_ttl_rules(&o.retention, delete_events),
        )];
        for r in Rollup::ALL {
            let spec = r.spec();
            let rules = spec
                .retention
                .days(&o.retention)
                .map(|days| {
                    vec![schema::TtlRule {
                        days,
                        action: schema::TtlAction::Delete,
                        only: None,
                    }]
                })
                .unwrap_or_default();
            expected.push((spec.table(&table), rules));
        }
        expected
    }

    /// The rules of each of `tables` as the server gives them back; a table that is missing or
    /// whose rules cannot be read says why.
    async fn table_ttls(
        &self,
        tables: &[(String, Vec<schema::TtlRule>)],
    ) -> StoreResult<Vec<Result<Vec<schema::TtlRule>, String>>> {
        let mut b = Builder::new();
        let names: Vec<String> = tables.iter().map(|(t, _)| b.string(t)).collect();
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
            .map(|(name, _)| {
                rows.iter()
                    .find(|r| r.first().and_then(Json::as_str) == Some(name.as_str()))
                    .and_then(|r| r.get(1))
                    .and_then(Json::as_str)
                    .ok_or_else(|| NO_TABLE.to_owned())
                    .and_then(schema::parse_table_ttl)
            })
            .collect())
    }

    /// Whether rows already stored in `table` are dated by other rules than `rules`: the server
    /// acts on what each part records, which `MODIFY TTL` alone does not rewrite.
    async fn parts_are_stale(&self, table: &str, rules: &[schema::TtlRule]) -> StoreResult<bool> {
        let mut b = Builder::new();
        let name = b.string(table);
        let sql = b.finish(format!(
            "SELECT count() FROM system.parts WHERE `database` = currentDatabase() \
             AND `table` = {name} AND `active` AND `rows` > 0 AND ({})",
            schema::stale_part_condition(rules)
        ));
        let rows = self.select(&sql, &self.cfg.limits, 1, "part_ttl").await?;
        Ok(first_count(&rows) > 0)
    }

    /// The unfinished `MATERIALIZE TTL` mutations of `table`: how many, and why one fails.
    async fn ttl_mutations(&self, table: &str) -> StoreResult<(u64, Option<String>)> {
        let mut b = Builder::new();
        let name = b.string(table);
        let sql = b.finish(format!(
            "SELECT count(), anyIf(`latest_fail_reason`, `latest_fail_reason` != '') \
             FROM system.mutations WHERE `database` = currentDatabase() AND `table` = {name} \
             AND NOT `is_done` AND `command` LIKE '%MATERIALIZE TTL%'"
        ));
        let rows = self
            .select(&sql, &self.cfg.limits, 1, "ttl_mutations")
            .await?;
        let reason = rows
            .first()
            .and_then(|r| r.get(1))
            .and_then(Json::as_str)
            .filter(|r| !r.is_empty())
            .map(|r| r.chars().take(200).collect());
        Ok((first_count(&rows), reason))
    }

    /// Dates the stored rows of `table` by its present rules, in the background. Only what each
    /// part records is rewritten; rows then expire in the ordinary merges.
    async fn materialize_ttl(&self, table: &str) -> StoreResult<()> {
        for sql in [
            format!(
                "ALTER TABLE {} MODIFY SETTING materialize_ttl_recalculate_only = 1",
                ident(table)
            ),
            format!("ALTER TABLE {} MATERIALIZE TTL", ident(table)),
        ] {
            self.alter_ttl(&schema::DdlStatement {
                label: format!("{table}.materialize_ttl"),
                sql,
            })
            .await?;
        }
        Ok(())
    }

    async fn apply_ttl(&self, policy: &RetentionPolicy, delete_events: bool) -> StoreResult<()> {
        policy.validate().map_err(StoreError::invalid)?;
        let _one = self.ttl_change.lock().await;
        let mut o = self.schema_options();
        o.retention = policy.clone();
        let expected = self.expected_ttls(&o, delete_events);
        let found = self.table_ttls(&expected).await?;
        let rollups = schema::rollup_ttl_statements(&o);
        for (i, ((table, rules), found)) in expected.iter().zip(found).enumerate() {
            let held = found.map_err(|e| StoreError::invalid(format!("{table}: {e}")))?;
            let changed = !schema::ttl_differences(table, rules, &held).is_empty();
            // Also when nothing changed: an earlier application may have stopped half way.
            let materialize = !rules.is_empty()
                && (changed
                    || (self.ttl_mutations(table).await?.0 == 0
                        && self.parts_are_stale(table, rules).await?));
            if !changed && !materialize {
                continue;
            }
            let statement = match (changed, i) {
                (false, _) => None,
                (true, 0) => Some(schema::set_ttl_statement(table, rules)),
                // The roll-up statements follow the events table in the same order.
                (true, _) => rollups.get(i.saturating_sub(1)).cloned(),
            };
            self.with_expiry_stopped(table, async {
                if let Some(st) = &statement {
                    self.alter_ttl(st).await?;
                }
                if materialize {
                    self.materialize_ttl(table).await?;
                    self.await_materialized(table).await?;
                }
                Ok(())
            })
            .await?;
        }
        Ok(())
    }

    async fn ttl_drift(
        &self,
        policy: &RetentionPolicy,
        delete_events: bool,
    ) -> StoreResult<RetentionDrift> {
        let mut o = self.schema_options();
        o.retention = policy.clone();
        let expected = self.expected_ttls(&o, delete_events);
        let found = self.table_ttls(&expected).await?;
        let mut out = RetentionDrift::default();
        for ((name, rules), found) in expected.iter().zip(found) {
            let differences = match found {
                Ok(held) => schema::ttl_differences(name, rules, &held),
                Err(e) => vec![format!("{name}: {e}")],
            };
            if !differences.is_empty() || rules.is_empty() {
                out.rules.extend(differences);
                continue;
            }
            let (running, failure) = self.ttl_mutations(name).await?;
            if let Some(reason) = failure {
                out.rules.push(format!(
                    "{name}: applying the periods to the stored rows fails: {reason}"
                ));
            } else if running > 0 {
                out.pending.push(format!(
                    "{name}: the periods are still being applied to the stored rows"
                ));
            } else if self.parts_are_stale(name, rules).await? {
                out.pending.push(format!(
                    "{name}: rows already stored do not carry these periods"
                ));
            }
        }
        Ok(out)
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
    fn remove_delete_rules<'a>(&'a self, rollups: bool) -> BoxFuture<'a, StoreResult<()>> {
        Box::pin(self.remove_delete_ttl(rollups))
    }

    fn resume_expiry<'a>(&'a self) -> BoxFuture<'a, StoreResult<()>> {
        Box::pin(self.start_expiry())
    }

    fn apply_retention<'a>(
        &'a self,
        policy: &'a RetentionPolicy,
        delete_events: bool,
    ) -> BoxFuture<'a, StoreResult<()>> {
        Box::pin(self.apply_ttl(policy, delete_events))
    }

    fn retention_drift<'a>(
        &'a self,
        policy: &'a RetentionPolicy,
        delete_events: bool,
    ) -> BoxFuture<'a, StoreResult<RetentionDrift>> {
        Box::pin(self.ttl_drift(policy, delete_events))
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
