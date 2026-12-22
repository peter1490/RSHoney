//! The console's configuration in one lane's engine: applied between two items, the last
//! good set kept when a new one is refused, and reported.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use rsh_alert::{AlertAction, Engine, EngineConfig, ReloadReport};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use tokio::task::JoinHandle;

use crate::console::{AlertSet, Built, ConsoleFeed, ConsoleSnapshot, Lists, build};
use crate::stage::StageContext;

/// Longest a report waits for the store.
const REPORT_TIMEOUT: Duration = Duration::from_secs(1);

/// Puts what the console's lists say about a document's source into `rshoney.source`
/// (`known_scanner`, `known_scanner_name`, `allow_listed`), for rules and suppression lists.
pub(super) fn mark_lists(docs: &mut [(Option<i64>, Value)], lists: &Lists, now_ms: i64) {
    if lists.scanners.is_empty() && lists.allow.is_empty() {
        return;
    }
    for (_, doc) in docs {
        let Some(ip) = doc
            .get("source")
            .and_then(|s| s.get("ip"))
            .or_else(|| doc.get("source.ip"))
            .and_then(Value::as_str)
            .and_then(|s| s.parse::<IpAddr>().ok())
        else {
            continue;
        };
        let scanner = lists.scanner_of(ip, now_ms).map(|s| s.name.clone());
        let allowed = lists.allow_of(ip).map(str::to_owned);
        if scanner.is_none() && allowed.is_none() {
            continue;
        }
        let Some(o) = doc.as_object_mut() else {
            continue;
        };
        let rshoney = o.entry("rshoney").or_insert_with(|| json!({}));
        if !rshoney.is_object() {
            *rshoney = json!({});
        }
        let Some(rshoney) = rshoney.as_object_mut() else {
            continue;
        };
        let source = rshoney.entry("source").or_insert_with(|| json!({}));
        if !source.is_object() {
            *source = json!({});
        }
        let Some(source) = source.as_object_mut() else {
            continue;
        };
        if let Some(name) = scanner {
            source.insert("known_scanner".into(), Value::Bool(true));
            source.insert("known_scanner_name".into(), Value::String(name));
        }
        // A label and no more: the default suppression lists do not look at it.
        if let Some(category) = allowed {
            source.insert("allow_listed".into(), Value::String(category));
        }
    }
}

/// What the engine runs.
struct Applied {
    generation: u64,
    loaded_at_ms: i64,
    rules: BTreeMap<String, u64>,
    routes: BTreeSet<String>,
    disabled: BTreeSet<String>,
    /// Every destination the applied configuration has, routed or not.
    destinations: BTreeSet<String>,
    /// What it was made of, kept with the engine's state.
    set: Arc<AlertSet>,
}

/// The last set of the console that the engine took, as the engine's snapshot keeps it, so
/// that a restart runs it again while the store's is refused or cannot be read.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct Saved {
    set: AlertSet,
    loaded_at_ms: i64,
    #[serde(default)]
    ever_routed: BTreeSet<String>,
}

/// Gives `engine` the configuration `snapshot` makes with the files; `Err` says why it is
/// refused.
fn load(
    engine: &mut Engine,
    file_pack: Option<&Value>,
    config: &EngineConfig,
    snapshot: &ConsoleSnapshot,
    now_ms: i64,
) -> Result<(ReloadReport, Built), String> {
    let built = build(file_pack, config, snapshot, now_ms)?;
    let report = engine
        .reload(&built.document)
        .map_err(|e| crate::console::refusal_of(&e))?;
    for r in &report.rejected {
        tracing::warn!(
            location = %r.location,
            reason = %r.message,
            "console configuration: an entry was left out"
        );
    }
    Ok((report, built))
}

/// One lane's view of the console.
pub(super) struct Console {
    feed: ConsoleFeed,
    /// The latest generation looked at.
    seen: u64,
    applied: Option<Applied>,
    /// Every destination a route was applied for since the start.
    ever_routed: BTreeSet<String>,
    refused: Option<String>,
    /// When a report was last attempted, whatever came of it.
    reported_at_ms: Option<i64>,
    /// Something changed since the last attempt.
    changed: bool,
    /// The report being written, away from the lane: a store that does not answer holds back
    /// the reports and nothing else.
    writing: Option<JoinHandle<Result<(), String>>>,
}

impl Console {
    pub(super) fn new(feed: ConsoleFeed) -> Self {
        Self {
            feed,
            seen: 0,
            applied: None,
            ever_routed: BTreeSet::new(),
            refused: None,
            reported_at_ms: None,
            changed: true,
            writing: None,
        }
    }

    /// The destinations the applied configuration has a console route for.
    pub(super) fn routes(&self) -> BTreeSet<String> {
        self.applied
            .as_ref()
            .map(|a| a.routes.clone())
            .unwrap_or_default()
    }

    /// Whether what `destination` was held is still its own although it has no route now:
    /// it had one, or the engine no longer has it at all.
    pub(super) fn orphaned(&self, destination: &str) -> bool {
        match &self.applied {
            Some(a) => {
                !a.routes.contains(destination)
                    && (self.ever_routed.contains(destination)
                        || !a.destinations.contains(destination))
            }
            None => self.ever_routed.contains(destination),
        }
    }

    /// The destinations nothing may be sent to: those of disabled routes and, while no set of
    /// the console was ever taken, those of every stored route, since what a route asks is
    /// then not known.
    pub(super) fn closed(&self) -> BTreeSet<String> {
        match &self.applied {
            Some(a) => a.disabled.clone(),
            None => {
                let (snapshot, _) = self.feed.current();
                snapshot.routes.iter().map(|r| r.name.clone()).collect()
            }
        }
    }

    pub(super) fn lists(&self) -> Arc<Lists> {
        self.feed.lists()
    }

    /// Now, by the clock the console's writes are stamped with.
    pub(super) fn now_ms(&self) -> i64 {
        self.feed.now_ms()
    }

    /// What the engine's snapshot keeps of the console.
    pub(super) fn saved(&self) -> Option<Saved> {
        self.applied.as_ref().map(|a| Saved {
            set: (*a.set).clone(),
            loaded_at_ms: a.loaded_at_ms,
            ever_routed: self.ever_routed.clone(),
        })
    }

    /// Runs the set `saved` again, before the engine's state is restored over it. What the
    /// store holds now is then looked at again, between two items as always: a set it takes
    /// replaces this one, closing the alerts of the rules it no longer has. With the console
    /// switched off nothing of it is run, and so nothing of it is kept again.
    pub(super) fn restore(
        &mut self,
        saved: Saved,
        engine: &mut Engine,
        file_pack: Option<&Value>,
        config: &EngineConfig,
    ) {
        if !self.feed.settings().enabled {
            return;
        }
        self.ever_routed.extend(saved.ever_routed);
        let set = Arc::new(saved.set);
        let snapshot = (*set).clone().into_snapshot();
        match load(engine, file_pack, config, &snapshot, self.feed.now_ms()) {
            // No generation: the report keeps the time the set was loaded.
            Ok((_, built)) => self.take(built, u64::MAX, saved.loaded_at_ms, set),
            Err(why) => tracing::error!(
                reason = %why,
                "the console's last configuration cannot be run again with these files"
            ),
        }
        self.seen = 0;
        self.changed = true;
    }

    /// Records that the engine runs `built`.
    fn take(&mut self, built: Built, generation: u64, loaded_at_ms: i64, set: Arc<AlertSet>) {
        let destinations = built
            .document
            .destinations
            .iter()
            .map(|d| d.name.clone())
            .collect();
        let (rules, routes, disabled) = (built.rules, built.routes, built.disabled);
        self.ever_routed.extend(routes.iter().cloned());
        self.applied = Some(Applied {
            generation,
            loaded_at_ms,
            rules,
            routes,
            disabled,
            destinations,
            set,
        });
    }

    /// Gives `engine` the latest snapshot when it is new. A refused set changes nothing;
    /// the returned actions are the engine's (alerts of removed rules closing).
    pub(super) fn apply(
        &mut self,
        engine: &mut Engine,
        file_pack: Option<&Value>,
        config: &EngineConfig,
    ) -> Vec<AlertAction> {
        let (snapshot, confirmed) = self.feed.current();
        if snapshot.generation == self.seen {
            return Vec::new();
        }
        self.seen = snapshot.generation;
        self.changed = true;
        match load(engine, file_pack, config, &snapshot, self.feed.now_ms()) {
            Ok((report, built)) => {
                tracing::info!(
                    generation = snapshot.generation,
                    rules = built.rules.len(),
                    "console configuration applied"
                );
                let set = Arc::new(snapshot.alert_set());
                self.take(built, snapshot.generation, confirmed, set);
                self.refused = None;
                report.actions
            }
            Err(why) => {
                tracing::error!(
                    generation = snapshot.generation,
                    reason = %why,
                    "console configuration refused: the last good one stays"
                );
                self.refused = Some(why);
                Vec::new()
            }
        }
    }

    /// Has the report written when something changed or its interval passed. One is written
    /// at a time, and the lane does not wait for it.
    pub(super) async fn report(&mut self, lane: usize, cx: &StageContext<'_>) {
        let (snapshot, confirmed) = self.feed.current();
        if let Some(a) = self.applied.as_mut()
            && a.generation == snapshot.generation
        {
            a.loaded_at_ms = confirmed;
        }
        // What cannot be taken of the console's records, in one reason: the lists first.
        let lists_refused = snapshot.lists_problem.clone();
        let refused = match &lists_refused {
            Some(lists) => Some(
                [Some(lists.clone()), self.refused.clone()]
                    .into_iter()
                    .flatten()
                    .collect::<Vec<_>>()
                    .join("; "),
            ),
            None => self.refused.clone(),
        };
        cx.gauge("console_refused", f64::from(u8::from(refused.is_some())));
        if let Some(done) = self.writing.take_if(|w| w.is_finished()) {
            match done.await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    cx.count("console_report_errors", 1);
                    tracing::warn!(error = %e, "what the engine runs could not be reported");
                }
                Err(_) => cx.count("console_report_errors", 1),
            }
        }
        if self.writing.is_some() {
            return;
        }
        let now = self.feed.now_ms();
        let every = i64::try_from(self.feed.settings().report_interval_ms).unwrap_or(i64::MAX);
        let due = self.changed
            || self
                .reported_at_ms
                .is_none_or(|t| now.saturating_sub(t) >= every);
        if !due {
            return;
        }
        self.reported_at_ms = Some(now);
        self.changed = false;
        let (loaded_at, rules) = self
            .applied
            .as_ref()
            .map_or_else(Default::default, |a| (a.loaded_at_ms, a.rules.clone()));
        let feed = self.feed.clone();
        self.writing = Some(tokio::spawn(async move {
            let write = feed.report(
                lane,
                loaded_at,
                &rules,
                refused.as_deref(),
                lists_refused.as_deref(),
            );
            tokio::time::timeout(REPORT_TIMEOUT, write)
                .await
                .unwrap_or_else(|_| Err("the store did not answer".to_owned()))
        }));
    }

    /// Withdraws the report of a stopping lane.
    pub(super) async fn withdraw(&mut self, lane: usize) {
        // The one being written ends first, so that it does not come back afterwards.
        if let Some(w) = self.writing.take() {
            let _ = w.await;
        }
        if tokio::time::timeout(REPORT_TIMEOUT, self.feed.withdraw(lane))
            .await
            .is_err()
        {
            tracing::warn!("the engine's report could not be removed in time");
        }
    }
}
