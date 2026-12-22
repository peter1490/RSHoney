//! What analysts set in the console, loaded from the state store beside the worker's files,
//! and the report of what each engine instance runs.
//!
//! **Records.** Alert rules, notification routes, maintenance windows, the known-scanner
//! list and the allow-list are the API's records in the generic form
//! ([`rsh_store::state::api_records`]); suppressions are read from their typed table, where
//! the API writes the filter as a matcher.
//!
//! **One snapshot.** [`ConsoleFeed::refresh`] reads everything and, when something changed,
//! publishes a new [`ConsoleSnapshot`] with the next generation. Stages take the snapshot
//! between two items and apply what changed. The binary refreshes once before the pipeline
//! starts and then every `poll_interval_ms`; a failed read keeps the last snapshot.
//!
//! **Report.** The alert stage writes, per engine instance, the revision of each rule it
//! runs ([`rsh_alert::console::RunReport`]), with a time to live. The API says a rule is
//! enforced when every live instance runs its revision.

mod engine;
mod lists;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::Bytes;
use parking_lot::RwLock;
use rsh_alert::console::{
    Matcher, REPORT_FORMAT, REPORT_NAMESPACE, RunReport, destination_of, values,
};
use rsh_base::Env;
use rsh_store::StoreError;
use rsh_store::actor_state::CasActorStateStore;
use rsh_store::state::model::SuppressionRule;
use rsh_store::state::{ApiRecord, ListQuery, StateStore, StateStoreExt, api_records};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio_util::sync::CancellationToken;

pub use engine::{Built, build, refusal_of};
pub use lists::{Allowed, Holds, Lists, Scanner};

/// `store.console`: the console's configuration and lists.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConsoleSettings {
    /// Load what the console stores. Off: the stages run their files only, and the engine
    /// instances report that they run no console rule.
    pub enabled: bool,
    /// Time between two reads of the store, milliseconds.
    pub poll_interval_ms: u64,
    /// Time between two reports of an engine instance that did not change, milliseconds.
    pub report_interval_ms: u64,
    /// Time to live of a report, seconds: an instance silent for this long no longer counts.
    pub report_ttl_secs: u64,
    /// Deadline of one read of everything, milliseconds.
    pub load_timeout_ms: u64,
    /// Most records read per collection; more refuses the set. Not the allow-list and the
    /// known scanners, whose bound is [`ConsoleSettings::list_bound`].
    pub max_records: usize,
    /// Most allow-list entries, and most known scanners, read. The API refuses a write
    /// beyond [`values::MAX_LIST_ENTRIES`]; twice that is read, so that writes made at once
    /// and records kept from before stop nothing. Not configurable.
    #[serde(skip, default = "list_bound")]
    pub list_bound: usize,
}

fn list_bound() -> usize {
    values::MAX_LIST_ENTRIES.saturating_mul(2)
}

impl Default for ConsoleSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            poll_interval_ms: 5_000,
            report_interval_ms: 5_000,
            report_ttl_secs: 30,
            load_timeout_ms: 10_000,
            max_records: 10_000,
            list_bound: list_bound(),
        }
    }
}

impl ConsoleSettings {
    /// Checks the ranges.
    pub fn validate(&self) -> Result<(), String> {
        let ranges: [(&str, u64, u64, u64); 5] = [
            ("poll_interval_ms", self.poll_interval_ms, 100, 600_000),
            ("report_interval_ms", self.report_interval_ms, 100, 600_000),
            ("report_ttl_secs", self.report_ttl_secs, 2, 3600),
            ("load_timeout_ms", self.load_timeout_ms, 100, 120_000),
            (
                "max_records",
                u64::try_from(self.max_records).unwrap_or(u64::MAX),
                1,
                100_000,
            ),
        ];
        for (name, v, lo, hi) in ranges {
            if v < lo || v > hi {
                return Err(format!(
                    "store.console.{name} must be between {lo} and {hi}"
                ));
            }
        }
        // A report must outlive the interval at which it is written again.
        if self.report_ttl_secs.saturating_mul(1000) < self.report_interval_ms.saturating_mul(2) {
            return Err(
                "store.console.report_ttl_secs must be at least twice report_interval_ms".into(),
            );
        }
        Ok(())
    }
}

/// A console alert rule.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RuleRecord {
    /// Rule id.
    pub id: String,
    /// Stored revision.
    pub revision: u64,
    /// The rule, in the form of a pack's rule.
    pub spec: Value,
}

/// A console notification route.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RouteRecord {
    /// Destination name.
    pub name: String,
    /// The route as stored.
    pub spec: Value,
}

/// A console maintenance window.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WindowRecord {
    /// Record id.
    pub id: String,
    /// The window as stored.
    pub spec: Value,
}

/// A console suppression or mute.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SuppressionRecord {
    /// Record id.
    pub id: String,
    /// Why.
    pub reason: String,
    /// Author.
    pub created_by: Option<String>,
    /// Raised but not notified (`mute`), rather than not raised (`suppress`).
    pub silent: bool,
    /// Expiry, Unix milliseconds.
    pub expires_at_ms: i64,
    /// Whether it applies.
    pub enabled: bool,
    /// What it applies to.
    pub matcher: Matcher,
}

/// Everything read from the store at one time.
#[derive(Clone, Debug, Default)]
pub struct ConsoleSnapshot {
    /// Counts the changes: 0 before the first read, then one more each time something
    /// differs.
    pub generation: u64,
    /// Alert rules.
    pub rules: Vec<RuleRecord>,
    /// Notification routes.
    pub routes: Vec<RouteRecord>,
    /// Maintenance windows.
    pub windows: Vec<WindowRecord>,
    /// Suppressions and mutes.
    pub suppressions: Vec<SuppressionRecord>,
    /// Known scanners and allow-list.
    pub lists: Arc<Lists>,
    /// Rules, routes, windows and suppressions that cannot be read, or too many of them: the
    /// engine's set is then refused as a whole. The lists are applied all the same.
    pub problems: Vec<String>,
    /// What of the lists cannot be read (a record, or more records than are read), and what
    /// is therefore not published ([`Lists::holds`]).
    pub lists_problem: Option<String>,
}

/// The records the engine's configuration is made of, as they are kept with the engine's
/// state. A route is reduced to the fields a destination is made of: nothing else of a record,
/// and so no secret, goes into a checkpoint.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct AlertSet {
    /// Alert rules.
    pub rules: Vec<RuleRecord>,
    /// Notification routes.
    pub routes: Vec<RouteRecord>,
    /// Maintenance windows.
    pub windows: Vec<WindowRecord>,
    /// Suppressions and mutes.
    pub suppressions: Vec<SuppressionRecord>,
}

impl ConsoleSnapshot {
    /// The engine's part of the snapshot.
    pub fn alert_set(&self) -> AlertSet {
        AlertSet {
            rules: self.rules.clone(),
            routes: self
                .routes
                .iter()
                .map(|r| RouteRecord {
                    name: r.name.clone(),
                    spec: destination_of(&r.spec),
                })
                .collect(),
            windows: self.windows.clone(),
            suppressions: self.suppressions.clone(),
        }
    }
}

impl AlertSet {
    /// A snapshot holding this set and no list, for [`build`].
    pub fn into_snapshot(self) -> ConsoleSnapshot {
        ConsoleSnapshot {
            rules: self.rules,
            routes: self.routes,
            windows: self.windows,
            suppressions: self.suppressions,
            ..ConsoleSnapshot::default()
        }
    }
}

/// The records of one collection, or why they are more than this instance takes.
type Collection<T> = Result<Vec<T>, String>;

/// What one read of the store gave.
struct Read {
    snapshot: ConsoleSnapshot,
    fingerprint: [u8; 32],
    /// There were too many of a list to read: the one read before stays.
    keep_scanners: bool,
    keep_allow: bool,
}

struct Current {
    snapshot: Arc<ConsoleSnapshot>,
    confirmed_at_ms: i64,
    fingerprint: [u8; 32],
}

struct Inner {
    state: Arc<dyn StateStore>,
    docs: Arc<dyn CasActorStateStore>,
    env: Arc<dyn Env>,
    settings: ConsoleSettings,
    instance: String,
    current: RwLock<Current>,
    refreshing: tokio::sync::Mutex<()>,
    reporting: AtomicBool,
    channels: std::sync::OnceLock<BTreeMap<String, String>>,
}

/// The console's records, shared by the stages through [`crate::stage::Services`].
#[derive(Clone)]
pub struct ConsoleFeed(Arc<Inner>);

impl std::fmt::Debug for ConsoleFeed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConsoleFeed")
            .field("instance", &self.0.instance)
            .finish_non_exhaustive()
    }
}

fn unix_ms(env: &dyn Env) -> i64 {
    env.now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// Feeds a part of the change detection.
fn mark(h: &mut Sha256, collection: &str, key: &str, revision: u64, at_ms: i64) {
    for part in [collection.as_bytes(), key.as_bytes()] {
        h.update(u64::try_from(part.len()).unwrap_or(u64::MAX).to_le_bytes());
        h.update(part);
    }
    h.update(revision.to_le_bytes());
    h.update(at_ms.to_le_bytes());
}

impl ConsoleFeed {
    /// A feed reading `state` and reporting into `docs`. Nothing is read until
    /// [`ConsoleFeed::refresh`], nothing reported until [`ConsoleFeed::start_reporting`].
    pub fn new(
        state: Arc<dyn StateStore>,
        docs: Arc<dyn CasActorStateStore>,
        env: Arc<dyn Env>,
        settings: ConsoleSettings,
    ) -> Self {
        let id: [u8; 8] = rsh_base::random_array(env.as_ref());
        Self(Arc::new(Inner {
            state,
            docs,
            env,
            settings,
            instance: format!("wk-{}", hex::encode(id)),
            current: RwLock::new(Current {
                snapshot: Arc::default(),
                confirmed_at_ms: 0,
                fingerprint: [0; 32],
            }),
            refreshing: tokio::sync::Mutex::new(()),
            reporting: AtomicBool::new(false),
            channels: std::sync::OnceLock::new(),
        }))
    }

    /// The settings.
    pub fn settings(&self) -> &ConsoleSettings {
        &self.0.settings
    }

    /// The identifier of this process in the reports.
    pub fn instance(&self) -> &str {
        &self.0.instance
    }

    /// Unix milliseconds by the feed's clock (the one the API's writes are compared with).
    pub fn now_ms(&self) -> i64 {
        unix_ms(self.0.env.as_ref())
    }

    /// The latest snapshot and the latest time it was seen to be what the store holds.
    pub fn current(&self) -> (Arc<ConsoleSnapshot>, i64) {
        let c = self.0.current.read();
        (c.snapshot.clone(), c.confirmed_at_ms)
    }

    /// The lists in force (empty before the first read).
    pub fn lists(&self) -> Arc<Lists> {
        self.0.current.read().snapshot.lists.clone()
    }

    /// Whether a read has succeeded.
    pub fn loaded(&self) -> bool {
        self.0.current.read().snapshot.generation > 0
    }

    /// Puts `snapshot` in force, as a read of the store would.
    #[cfg(test)]
    pub(crate) fn put(&self, snapshot: ConsoleSnapshot) {
        self.0.current.write().snapshot = Arc::new(snapshot);
    }

    /// Reads the store. `true` when something changed (a new generation).
    pub async fn refresh(&self) -> Result<bool, String> {
        let _one = self.0.refreshing.lock().await;
        let read_at = self.now_ms();
        if !self.0.settings.enabled {
            return Ok(false);
        }
        let deadline = Duration::from_millis(self.0.settings.load_timeout_ms);
        let Read {
            mut snapshot,
            fingerprint,
            keep_scanners,
            keep_allow,
        } = tokio::time::timeout(deadline, self.read())
            .await
            .map_err(|_| "reading the console's records timed out".to_owned())??;
        let mut c = self.0.current.write();
        if c.snapshot.generation > 0 && c.fingerprint == fingerprint {
            c.confirmed_at_ms = read_at;
            return Ok(false);
        }
        snapshot.generation = c.snapshot.generation.saturating_add(1);
        if keep_scanners || keep_allow {
            let lists = Arc::make_mut(&mut snapshot.lists);
            if keep_scanners {
                lists.scanners.clone_from(&c.snapshot.lists.scanners);
            }
            if keep_allow {
                lists.allow.clone_from(&c.snapshot.lists.allow);
            }
        }
        if let Some(why) = &snapshot.lists_problem {
            tracing::error!(reason = %why, "the console's lists cannot be read whole");
        }
        c.snapshot = Arc::new(snapshot);
        c.confirmed_at_ms = read_at;
        c.fingerprint = fingerprint;
        Ok(true)
    }

    /// `Err` when the store did not give them; the inner `Err` when there are too many.
    async fn collection(&self, name: &str) -> Result<Collection<ApiRecord>, String> {
        let max = self.0.settings.max_records;
        self.up_to(name, max, " (store.console.max_records)").await
    }

    /// The routes, read past the set's bound ([`Self::read`] then refuses the set).
    async fn route_names(&self) -> Result<Collection<ApiRecord>, String> {
        let bound = self.0.settings.max_records.max(self.0.settings.list_bound);
        self.up_to("notification_route", bound, " (store.console.max_records)")
            .await
    }

    /// The same for the allow-list and the known scanners, which have their own bound.
    async fn list(&self, name: &str) -> Result<Collection<ApiRecord>, String> {
        self.up_to(name, self.0.settings.list_bound, "").await
    }

    async fn up_to(
        &self,
        name: &str,
        max: usize,
        setting: &str,
    ) -> Result<Collection<ApiRecord>, String> {
        match api_records(self.0.state.as_ref(), name, max).await {
            Ok(records) => Ok(Ok(records)),
            Err(StoreError::LimitExceeded { .. }) => {
                Ok(Err(format!("{name}: more than {max} records{setting}")))
            }
            Err(e) => Err(format!("{name}: {e}")),
        }
    }

    async fn suppressions(
        &self,
    ) -> Result<Collection<(String, u64, i64, SuppressionRule)>, String> {
        let max = self.0.settings.max_records;
        let mut query = ListQuery::new(self.0.state.limits().max_list_rows.max(1));
        let mut out = Vec::new();
        loop {
            let page = self
                .0
                .state
                .list::<SuppressionRule>(&query)
                .await
                .map_err(|e| format!("suppression_rules: {e}"))?;
            for v in page.items {
                if out.len() >= max {
                    return Ok(Err(format!(
                        "suppression_rules: more than {max} records (store.console.max_records)"
                    )));
                }
                out.push((
                    v.record.id.to_string(),
                    u64::try_from(v.meta.revision).unwrap_or(0),
                    v.meta.updated_at.unix_millis(),
                    v.record,
                ));
            }
            match page.next {
                Some(n) => query.after = Some(n),
                None => return Ok(Ok(out)),
            }
        }
    }

    async fn read(&self) -> Result<Read, String> {
        let mut h = Sha256::new();
        let mut out = ConsoleSnapshot::default();
        let mark_all = |h: &mut Sha256, c: &str, records: &[ApiRecord]| {
            for r in records {
                mark(h, c, &r.key, r.revision, r.updated_at.unix_millis());
            }
        };

        // Too many records of a kind refuses the engine's set, or the lists; it does not
        // stop the rest from being read.
        let taken = |c: Collection<ApiRecord>, problems: &mut Vec<String>| {
            c.unwrap_or_else(|why| {
                problems.push(why);
                Vec::new()
            })
        };
        let rules = taken(self.collection("alert_rule").await?, &mut out.problems);
        mark_all(&mut h, "alert_rule", &rules);
        for r in rules {
            match r.value.get("spec") {
                Some(spec) if spec.get("id").and_then(Value::as_str) == Some(r.key.as_str()) => {
                    out.rules.push(RuleRecord {
                        id: r.key,
                        revision: r.revision,
                        spec: spec.clone(),
                    });
                }
                _ => out
                    .problems
                    .push(format!("rule {}: not a rule record", r.key)),
            }
        }

        // Read past the set's bound: the names say which destinations have a stored route,
        // also while the set is refused.
        let max = self.0.settings.max_records;
        let routes = taken(self.route_names().await?, &mut out.problems);
        if routes.len() > max {
            out.problems.push(format!(
                "notification_route: more than {max} records (store.console.max_records)"
            ));
        }
        mark_all(&mut h, "notification_route", &routes);
        for r in routes {
            match r.value.get("spec") {
                Some(spec) => match spec.get("name").and_then(Value::as_str) {
                    Some(name) => out.routes.push(RouteRecord {
                        name: name.to_owned(),
                        spec: spec.clone(),
                    }),
                    None => out.problems.push(format!("route {}: no name", r.key)),
                },
                None => out.problems.push(format!("route {}: not a record", r.key)),
            }
        }

        let windows = taken(
            self.collection("maintenance_window").await?,
            &mut out.problems,
        );
        mark_all(&mut h, "maintenance_window", &windows);
        for r in windows {
            match r.value.get("spec") {
                Some(spec) => out.windows.push(WindowRecord {
                    id: r.key,
                    spec: spec.clone(),
                }),
                None => out.problems.push(format!("window {}: not a record", r.key)),
            }
        }

        let mut lists = Lists::default();
        let mut unloaded = Vec::new();
        let (mut keep_scanners, mut keep_allow) = (false, false);
        match self.list("known_scanner").await? {
            Ok(records) => {
                mark_all(&mut h, "known_scanner", &records);
                for r in &records {
                    let spec = r.value.get("spec").unwrap_or(&Value::Null);
                    if let Err(e) = lists.add_scanner(spec) {
                        unloaded.push(format!("known_scanner {}: {e}", r.key));
                    }
                }
            }
            Err(why) => {
                keep_scanners = true;
                lists.holds.all_scanners();
                unloaded.push(why);
            }
        }
        // Allow-list records are the entry itself (no `spec`/`meta` wrapping).
        match self.list("allow_entry").await? {
            Ok(records) => {
                mark_all(&mut h, "allow_entry", &records);
                for r in &records {
                    if let Err(e) = lists.add_allow(&r.value) {
                        unloaded.push(format!("allow_entry {}: {e}", r.key));
                    }
                }
            }
            Err(why) => {
                keep_allow = true;
                lists.holds.everything = true;
                unloaded.push(why);
            }
        }
        out.lists_problem = (!unloaded.is_empty()).then(|| {
            let held = lists.holds.describe().map(|what| format!("{what}: "));
            format!("{}{}", held.unwrap_or_default(), engine::message(&unloaded))
        });
        out.lists = Arc::new(lists);

        let suppressions = match self.suppressions().await? {
            Ok(s) => s,
            Err(why) => {
                out.problems.push(why);
                Vec::new()
            }
        };
        for (id, revision, at, record) in suppressions {
            mark(&mut h, "suppression_rules", &id, revision, at);
            let matcher = record
                .matcher
                .get("compiled")
                .ok_or_else(|| "no compiled matcher".to_owned())
                .and_then(|m| Matcher::deserialize(m).map_err(|e| e.to_string()));
            match (matcher, record.expires_at) {
                (Ok(matcher), Some(expires)) => out.suppressions.push(SuppressionRecord {
                    id,
                    reason: record.reason,
                    created_by: record.created_by.map(|u| u.to_string()),
                    silent: record.kind == rsh_store::state::model::RuleKind::Mute,
                    expires_at_ms: expires.unix_millis(),
                    enabled: record.enabled,
                    matcher,
                }),
                (Err(e), _) => out.problems.push(format!("suppression {id}: {e}")),
                (_, None) => out.problems.push(format!("suppression {id}: no expiry")),
            }
        }
        for problem in out.problems.iter().chain(&out.lists_problem) {
            mark(&mut h, "problem", problem, 0, 0);
        }
        Ok(Read {
            snapshot: out,
            fingerprint: h.finalize().into(),
            keep_scanners,
            keep_allow,
        })
    }

    /// The destinations of this instance that alerts are delivered to (name → kind of sink),
    /// for the reports. Set by the publish stage; the first caller wins.
    pub fn set_channels(&self, channels: BTreeMap<String, String>) {
        let _ = self.0.channels.set(channels);
    }

    /// Reports are written from now on (the binary's running pipeline; not a replay or a
    /// check, which raise nothing).
    pub fn start_reporting(&self) {
        self.0.reporting.store(true, Ordering::SeqCst);
    }

    /// Whether reports are written.
    pub fn reporting(&self) -> bool {
        self.0.reporting.load(Ordering::SeqCst)
    }

    fn report_key(&self, lane: usize) -> String {
        format!("{}-{lane}", self.0.instance)
    }

    /// Writes what the engine of `lane` runs, unless reporting is off.
    pub async fn report(
        &self,
        lane: usize,
        loaded_at_ms: i64,
        rules: &BTreeMap<String, u64>,
        refused: Option<&str>,
        lists_refused: Option<&str>,
    ) -> Result<(), String> {
        if !self.reporting() {
            return Ok(());
        }
        let report = RunReport {
            format: REPORT_FORMAT,
            instance: self.report_key(lane),
            loaded_at_ms,
            rules: rules.clone(),
            // An instance that does not load the console applies no route: it advertises no
            // destination for one.
            channels: self
                .0
                .channels
                .get()
                .filter(|_| self.0.settings.enabled)
                .cloned()
                .unwrap_or_default(),
            refused: refused.map(str::to_owned),
            lists_refused: lists_refused.map(str::to_owned),
        };
        let body = serde_json::to_vec(&report).map_err(|e| e.to_string())?;
        self.0
            .docs
            .put(
                REPORT_NAMESPACE,
                &self.report_key(lane),
                Bytes::from(body),
                Some(Duration::from_secs(self.0.settings.report_ttl_secs)),
            )
            .await
            .map_err(|e| e.to_string())
    }

    /// Removes the report of `lane` (a stopping instance no longer counts).
    pub async fn withdraw(&self, lane: usize) {
        if !self.reporting() {
            return;
        }
        if let Err(e) = self
            .0
            .docs
            .delete(REPORT_NAMESPACE, &self.report_key(lane))
            .await
        {
            tracing::warn!(error = %e, "the engine's report could not be removed: it expires by itself");
        }
    }

    /// Refreshes every `poll_interval_ms` until `cancel`.
    pub fn spawn_poller(&self, cancel: CancellationToken) -> tokio::task::JoinHandle<()> {
        let feed = self.clone();
        tokio::spawn(async move {
            let every = Duration::from_millis(feed.0.settings.poll_interval_ms);
            let mut failing = false;
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => return,
                    _ = tokio::time::sleep(every) => {}
                }
                match feed.refresh().await {
                    Ok(changed) => {
                        if failing {
                            tracing::info!("the console's records are read again");
                            failing = false;
                        }
                        if changed {
                            tracing::info!("the console's records changed");
                        }
                    }
                    Err(e) => {
                        if !failing {
                            tracing::warn!(error = %e, "the console's records cannot be read: the last ones stay");
                            failing = true;
                        }
                    }
                }
            }
        })
    }
}
