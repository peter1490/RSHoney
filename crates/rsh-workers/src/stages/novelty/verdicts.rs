//! Analyst verdicts for the engine: the documents rsh-api writes in namespace
//! `novelty_verdicts`, applied to each lane's engine with [`Engine::apply_verdict`].
//!
//! **Contract** (rsh-api `backend/novelty.rs`, `VerdictFeed`): for every verdict an analyst
//! records on a novelty candidate, the API writes one keyed document in the actor-state store
//! the workers share (rsh-store's keyed documents, the store of the cluster stage's
//! `cluster_ops` queue), namespace `novelty_verdicts` (configurable here), key the verdict's
//! identifier (`nvd_…`), value the JSON of [`rsh_novelty::Verdict`]: `id` (the key),
//! `candidate` (the engine's candidate id), `analyst`, `at` (Unix milliseconds), `label` and
//! its fields (`of`, `tool`), `note`, `suppress`. It writes a document once (it looks the key
//! up first) and never changes or deletes it.
//!
//! **Applying.** Each lane polls the namespace on its tick, every `poll_interval_ms`, bounded:
//! keys listed, documents read, verdicts held and verdicts applied per poll, a deadline per
//! store call and per poll. A namespace holding more than one poll covers is walked in key
//! order, each poll going on where the last one stopped. A verdict is applied by every lane whose engine holds its
//! candidate ([`Engine::resolve_candidate`], which follows family merges): lanes partition by
//! source, and candidate identifiers come from the payload's content, so lanes that saw the
//! same payload cluster share one and the verdict reaches each of them, never a different
//! cluster. (Candidates of an older checkpoint are numbered per engine and two lanes may
//! share a number for different clusters.) A lane whose engine
//! does not hold the candidate keeps the verdict for `unknown_retry_secs` (after a restart the
//! candidate may come back with the replay), then settles it as not held. What a verdict does
//! is rsh-novelty's: the candidate moves to the label's state; the label's prior steps
//! (`engine.priors`) are added to the template prior and to the priors of the candidate's
//! features, so `known_variant`, `broken_scanner` and `dismissed` lower later scores of that
//! template and `confirmed_new` raises them; a suppression request discounts matching
//! observations and closes matching `new` candidates; every candidate is rescored. A verdict
//! the engine refuses (state change not allowed, invalid suppression) is skipped.
//!
//! **Reverting.** A second namespace, `novelty_reverts` (configurable), takes a verdict back:
//! key the verdict's identifier, value `{"verdict": "<the same id>", "analyst": "…", "at":
//! <Unix ms>}`, written once. A lane whose engine logged the verdict calls
//! [`Engine::revert_verdict`] (its prior steps and suppression are taken away, the candidate
//! returns to its previous state if nothing changed it since); a revert of a verdict this lane
//! has read and not applied drops both; one of a verdict the engine never logs is settled as
//! not held after `unknown_retry_secs`. A verdict older than the engine's log
//! (`engine.priors.max_log`) can no longer be reverted.
//!
//! **Once.** The keys a lane settled (applied, already in the engine, refused, malformed, not
//! held) are kept in its snapshot, next to the engine state that holds their effect, so both
//! come back together: after a restart from a checkpoint, verdicts applied after it are
//! applied again (their effect was lost with the state) and the others are not read again.
//! The engine also refuses a verdict id its log still holds (`verdicts_duplicate`). The set
//! is bounded (`max_tracked`): beyond, its lowest keys leave it and the highest key that left
//! becomes a floor at or below which every key counts as settled.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use rsh_core::ports::PortError;
use rsh_novelty::{CandidateUpdate, Engine, Millis, NoveltyError, Verdict, VerdictLabel};
use rsh_store::actor_state::CasActorStateStore;
use serde::{Deserialize, Serialize};

use super::NAME;
use crate::item::sanitize_detail;
use crate::stage::StageContext;

/// Default namespace of the verdict documents (rsh-api's `NOVELTY_VERDICTS_NAMESPACE`).
pub const VERDICTS_NAMESPACE: &str = "novelty_verdicts";

/// Default namespace of the documents that take a verdict back.
pub const REVERTS_NAMESPACE: &str = "novelty_reverts";

/// Longest document key (and verdict id) accepted, bytes.
const MAX_KEY_BYTES: usize = 256;
/// Longest candidate id accepted, bytes.
const MAX_CANDIDATE_BYTES: usize = 512;
/// Longest analyst, reference, tool or suppression label accepted, bytes.
const MAX_LABEL_BYTES: usize = 1024;
/// Most a poll may take: the stage's tick runs under four times its budget (2 s).
const MAX_POLL_BUDGET_MS: u64 = 1500;

/// The store holding the verdict documents, handed to the novelty stage through
/// [`crate::stage::Services`]. The binary inserts rsh-store's keyed documents (the store of the
/// cluster stage's operation queue) when the store is in use. Only listing and `get` are used:
/// nothing is written.
#[derive(Clone)]
pub struct NoveltyVerdictStore(pub Arc<dyn CasActorStateStore>);

impl std::fmt::Debug for NoveltyVerdictStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NoveltyVerdictStore")
            .finish_non_exhaustive()
    }
}

/// `stages.novelty.verdicts`: polling the analysts' verdicts (on by default; needs a
/// [`NoveltyVerdictStore`], without one nothing is polled).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct VerdictFeedConfig {
    /// Poll the namespace.
    pub enabled: bool,
    /// Namespace of the verdict documents.
    pub namespace: String,
    /// Namespace of the documents that take a verdict back (another than `namespace`).
    pub revert_namespace: String,
    /// Time between two polls of a lane (ticks in between do nothing), milliseconds.
    pub poll_interval_ms: u64,
    /// Keys listed per poll, in key order; the next poll goes on after them.
    pub max_keys_per_poll: usize,
    /// Documents read per poll.
    pub max_reads_per_poll: usize,
    /// Verdicts handed to the engine per poll (the batch size).
    pub max_applies_per_poll: usize,
    /// Largest document read, bytes (a larger one is skipped as malformed).
    pub max_doc_bytes: usize,
    /// Verdicts read and not applied yet that a lane keeps (beyond, it reads no more).
    pub max_held: usize,
    /// How long a lane keeps a verdict whose candidate its engine does not hold, seconds.
    pub unknown_retry_secs: u64,
    /// Settled keys a lane remembers (see the module documentation for what lies beyond).
    pub max_tracked: usize,
    /// Deadline of one store call, milliseconds.
    pub store_timeout_ms: u64,
    /// Deadline of the store calls of one poll, milliseconds (at most 1500: the tick's own
    /// deadline is 2 s).
    pub poll_budget_ms: u64,
}

impl Default for VerdictFeedConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            namespace: VERDICTS_NAMESPACE.to_owned(),
            revert_namespace: REVERTS_NAMESPACE.to_owned(),
            poll_interval_ms: 10_000,
            // rsh-store's default cap on a namespace's entries.
            max_keys_per_poll: 100_000,
            max_reads_per_poll: 256,
            max_applies_per_poll: 64,
            max_doc_bytes: 65_536,
            max_held: 4096,
            unknown_retry_secs: 3600,
            max_tracked: 100_000,
            store_timeout_ms: 500,
            poll_budget_ms: 1000,
        }
    }
}

impl VerdictFeedConfig {
    /// Checks the ranges.
    pub fn validate(&self) -> Result<(), String> {
        for (name, ns) in [
            ("namespace", &self.namespace),
            ("revert_namespace", &self.revert_namespace),
        ] {
            if ns.is_empty() || ns.len() > 128 {
                return Err(format!("verdicts.{name} must be 1 to 128 bytes"));
            }
        }
        if self.namespace == self.revert_namespace {
            return Err("verdicts.revert_namespace must differ from verdicts.namespace".into());
        }
        let ranges: [(&str, u64, u64, u64); 10] = [
            ("poll_interval_ms", self.poll_interval_ms, 100, 3_600_000),
            (
                "max_keys_per_poll",
                as_u64(self.max_keys_per_poll),
                1,
                1_000_000,
            ),
            (
                "max_reads_per_poll",
                as_u64(self.max_reads_per_poll),
                1,
                100_000,
            ),
            (
                "max_applies_per_poll",
                as_u64(self.max_applies_per_poll),
                1,
                10_000,
            ),
            ("max_doc_bytes", as_u64(self.max_doc_bytes), 256, 1 << 20),
            ("max_held", as_u64(self.max_held), 1, 1_000_000),
            (
                "unknown_retry_secs",
                self.unknown_retry_secs,
                0,
                30 * 86_400,
            ),
            ("max_tracked", as_u64(self.max_tracked), 1, 10_000_000),
            (
                "store_timeout_ms",
                self.store_timeout_ms,
                10,
                MAX_POLL_BUDGET_MS,
            ),
            (
                "poll_budget_ms",
                self.poll_budget_ms,
                10,
                MAX_POLL_BUDGET_MS,
            ),
        ];
        for (name, v, lo, hi) in ranges {
            if v < lo || v > hi {
                return Err(format!("verdicts.{name} must be between {lo} and {hi}"));
            }
        }
        Ok(())
    }
}

fn as_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// The verdict documents a lane has settled, kept in its snapshot.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct SettledVerdicts {
    /// Every key at or below it counts as settled (set once `keys` overflowed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    floor: Option<String>,
    /// Settled keys above the floor.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    keys: BTreeSet<String>,
    /// Settled revert documents. No floor: reverts come long after their verdict, so their
    /// keys are not in the order they are written; beyond the bound the lowest is read again
    /// (and settled again: the engine reverts a verdict once).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    reverts: BTreeSet<String>,
}

impl SettledVerdicts {
    fn contains(&self, key: &str) -> bool {
        self.floor.as_deref().is_some_and(|f| key <= f) || self.keys.contains(key)
    }

    fn insert(&mut self, key: &str, max: usize) {
        if self.contains(key) {
            return;
        }
        self.keys.insert(key.to_owned());
        self.trim(max);
    }

    fn settle_revert(&mut self, key: &str, max: usize) {
        self.reverts.insert(key.to_owned());
        while self.reverts.len() > max.max(1) {
            self.reverts.pop_first();
        }
    }

    /// Moves the lowest keys under the floor until at most `max` remain.
    fn trim(&mut self, max: usize) {
        while self.keys.len() > max.max(1) {
            match self.keys.pop_first() {
                Some(low) => self.floor = Some(low),
                None => break,
            }
        }
    }

    /// Restores the invariants on a set read from a checkpoint.
    fn normalised(mut self, max: usize) -> Self {
        if let Some(f) = self.floor.clone() {
            self.keys.retain(|k| *k > f);
        }
        self.trim(max);
        while self.reverts.len() > max.max(1) {
            self.reverts.pop_first();
        }
        self
    }
}

/// A verdict read and not applied yet.
struct Held {
    verdict: Verdict,
    /// Pipeline time it was read, milliseconds.
    since_ms: i64,
}

/// A revert read and not applied yet.
struct HeldRevert {
    /// The analyst's time, Unix milliseconds.
    at: u64,
    /// Pipeline time it was read, milliseconds.
    since_ms: i64,
}

/// A revert document.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevertDoc {
    verdict: String,
    analyst: String,
    at: u64,
}

/// Counters of one poll, reported as the stage's counters.
#[derive(Default, Debug)]
pub(super) struct VerdictTally {
    /// Applied to this lane's engine.
    pub applied: u64,
    /// Verdicts taken back.
    pub reverted: u64,
    /// Not applied: malformed, or refused by the engine.
    pub skipped: u64,
    /// The malformed part of `skipped`.
    pub malformed: u64,
    /// Already in the engine (its verdict log holds the id).
    pub duplicate: u64,
    /// This lane's engine did not hold the candidate within `unknown_retry_secs`.
    pub not_held: u64,
    /// Store calls that failed or ran out of time.
    pub store_errors: u64,
    /// The listing reached `max_keys_per_poll`.
    pub listing_truncated: bool,
}

impl VerdictTally {
    /// Whether the settled set changed.
    pub fn settled_any(&self) -> bool {
        self.applied > 0
            || self.reverted > 0
            || self.skipped > 0
            || self.duplicate > 0
            || self.not_held > 0
    }

    /// Adds the counters to the stage's metrics.
    pub fn report(&self, cx: &StageContext<'_>) {
        for (name, n) in [
            ("verdicts_applied", self.applied),
            ("verdicts_reverted", self.reverted),
            ("verdicts_skipped", self.skipped),
            ("verdicts_malformed", self.malformed),
            ("verdicts_duplicate", self.duplicate),
            ("verdicts_not_held", self.not_held),
            ("verdicts_store_errors", self.store_errors),
            (
                "verdicts_listings_truncated",
                u64::from(self.listing_truncated),
            ),
        ] {
            if n > 0 {
                cx.count(name, n);
            }
        }
    }
}

/// A lane's side of the verdict feed.
pub(super) struct VerdictFeed {
    cfg: VerdictFeedConfig,
    /// `None`: the feed is off (disabled or no store); the settled set is still kept.
    store: Option<Arc<dyn CasActorStateStore>>,
    settled: SettledVerdicts,
    /// Read and not applied yet, by key (not persisted: read again after a restart).
    held: BTreeMap<String, Held>,
    /// Reverts read and not applied yet, by the verdict's identifier.
    held_reverts: BTreeMap<String, HeldRevert>,
    /// Where the next poll lists from (`None`: the first key above the floor).
    cursor: Option<String>,
    /// The same for reverts.
    revert_cursor: Option<String>,
    last_poll_ms: Option<i64>,
}

impl VerdictFeed {
    pub(super) fn new(cfg: VerdictFeedConfig, store: Option<Arc<dyn CasActorStateStore>>) -> Self {
        let store = store.filter(|_| cfg.enabled);
        Self {
            cfg,
            store,
            settled: SettledVerdicts::default(),
            held: BTreeMap::new(),
            held_reverts: BTreeMap::new(),
            cursor: None,
            revert_cursor: None,
            last_poll_ms: None,
        }
    }

    /// Whether the feed polls.
    pub(super) fn active(&self) -> bool {
        self.store.is_some()
    }

    /// The settled keys (for the lane snapshot).
    pub(super) fn snapshot(&self) -> SettledVerdicts {
        self.settled.clone()
    }

    /// Restores the settled keys from a checkpoint.
    pub(super) fn restore(&mut self, settled: SettledVerdicts) {
        self.settled = settled.normalised(self.cfg.max_tracked);
        self.held.clear();
        self.held_reverts.clear();
        self.cursor = None;
        self.revert_cursor = None;
        self.last_poll_ms = None;
    }

    /// Deadline of one poll's store calls.
    pub(super) fn poll_budget(&self) -> Duration {
        Duration::from_millis(self.cfg.poll_budget_ms)
    }

    fn store_timeout(&self) -> Duration {
        Duration::from_millis(self.cfg.store_timeout_ms)
    }

    fn settle(&mut self, key: &str) {
        self.settled.insert(key, self.cfg.max_tracked);
    }

    /// Whether a poll is due at `now_ms` (and starts its interval).
    pub(super) fn poll_due(&mut self, now_ms: i64) -> bool {
        if self.store.is_none() {
            return false;
        }
        let every = i64::try_from(self.cfg.poll_interval_ms).unwrap_or(i64::MAX);
        let due = self
            .last_poll_ms
            .is_none_or(|l| now_ms.saturating_sub(l) >= every || now_ms < l);
        if due {
            self.last_poll_ms = Some(now_ms);
        }
        due
    }

    fn skip_malformed(&mut self, key: &str, reason: &str, t: &mut VerdictTally) {
        tracing::warn!(
            stage = NAME,
            key = %sanitize_detail(key),
            reason = %sanitize_detail(reason),
            "novelty verdict document malformed; skipped"
        );
        t.malformed = t.malformed.saturating_add(1);
        t.skipped = t.skipped.saturating_add(1);
        self.settle(key);
    }

    /// Reads the documents not settled or held yet, in key order, into the held verdicts. No
    /// engine access. Cancel-safe: what was read before a cancellation stays held.
    pub(super) async fn poll(&mut self, now_ms: i64, t: &mut VerdictTally) {
        let Some(store) = self.store.clone() else {
            return;
        };
        let ns = self.cfg.namespace.clone();
        // Every key up to the floor is settled: nothing to list there.
        let after = self.cursor.clone().max(self.settled.floor.clone());
        let keys = match tokio::time::timeout(
            self.store_timeout(),
            store.keys_after(&ns, after.as_deref(), self.cfg.max_keys_per_poll),
        )
        .await
        {
            Ok(Ok(k)) => k,
            Ok(Err(e)) => {
                t.store_errors = t.store_errors.saturating_add(1);
                tracing::warn!(stage = NAME, error = %e, "novelty verdicts: listing failed");
                return;
            }
            Err(_) => {
                t.store_errors = t.store_errors.saturating_add(1);
                tracing::warn!(stage = NAME, "novelty verdicts: listing timed out");
                return;
            }
        };
        let page = self.cfg.max_keys_per_poll.min(store.limits().max_entries);
        t.listing_truncated = keys.len() >= page;
        let mut reads = 0usize;
        let mut stopped = false;
        for key in keys {
            if reads >= self.cfg.max_reads_per_poll || self.held.len() >= self.cfg.max_held {
                stopped = true;
                break;
            }
            // Moved as the walk goes, so that a cancelled poll resumes where it was and a key
            // that cannot be read holds up no other; only a store that does not answer keeps
            // it where it was.
            let before = self.cursor.replace(key.clone());
            if self.settled.contains(&key) || self.held.contains_key(&key) {
                continue;
            }
            if key.is_empty() || key.len() > MAX_KEY_BYTES {
                self.skip_malformed(&key, "key empty or longer than 256 bytes", t);
                continue;
            }
            reads = reads.saturating_add(1);
            let doc = match tokio::time::timeout(self.store_timeout(), store.get(&ns, &key)).await {
                Ok(Ok(Some(d))) => d,
                Ok(Ok(None)) => continue,
                Ok(Err(e)) => {
                    t.store_errors = t.store_errors.saturating_add(1);
                    tracing::warn!(stage = NAME, error = %e, "novelty verdicts: read failed");
                    if matches!(e, PortError::Unavailable(_)) {
                        self.cursor = before;
                        stopped = true;
                        break;
                    }
                    continue;
                }
                Err(_) => {
                    t.store_errors = t.store_errors.saturating_add(1);
                    tracing::warn!(stage = NAME, "novelty verdicts: read timed out");
                    self.cursor = before;
                    stopped = true;
                    break;
                }
            };
            match verdict_of(&key, &doc, self.cfg.max_doc_bytes) {
                Ok(verdict) => {
                    self.held.insert(
                        key,
                        Held {
                            verdict,
                            since_ms: now_ms,
                        },
                    );
                }
                Err(reason) => self.skip_malformed(&key, &reason, t),
            }
        }
        // The end of the namespace: the next poll starts over.
        if !stopped && !t.listing_truncated {
            self.cursor = None;
        }
        self.poll_reverts(now_ms, t).await;
    }

    /// The same walk over the revert documents.
    async fn poll_reverts(&mut self, now_ms: i64, t: &mut VerdictTally) {
        let Some(store) = self.store.clone() else {
            return;
        };
        let ns = self.cfg.revert_namespace.clone();
        let keys = match tokio::time::timeout(
            self.store_timeout(),
            store.keys_after(
                &ns,
                self.revert_cursor.as_deref(),
                self.cfg.max_keys_per_poll,
            ),
        )
        .await
        {
            Ok(Ok(k)) => k,
            Ok(Err(e)) => {
                t.store_errors = t.store_errors.saturating_add(1);
                tracing::warn!(stage = NAME, error = %e, "novelty reverts: listing failed");
                return;
            }
            Err(_) => {
                t.store_errors = t.store_errors.saturating_add(1);
                tracing::warn!(stage = NAME, "novelty reverts: listing timed out");
                return;
            }
        };
        let page = self.cfg.max_keys_per_poll.min(store.limits().max_entries);
        let truncated = keys.len() >= page;
        let mut reads = 0usize;
        let mut stopped = false;
        for key in keys {
            if reads >= self.cfg.max_reads_per_poll || self.held_reverts.len() >= self.cfg.max_held
            {
                stopped = true;
                break;
            }
            let before = self.revert_cursor.replace(key.clone());
            if self.settled.reverts.contains(&key) || self.held_reverts.contains_key(&key) {
                continue;
            }
            if key.is_empty() || key.len() > MAX_KEY_BYTES {
                self.skip_malformed_revert(&key, "key empty or longer than 256 bytes", t);
                continue;
            }
            reads = reads.saturating_add(1);
            match tokio::time::timeout(self.store_timeout(), store.get(&ns, &key)).await {
                Ok(Ok(Some(doc))) => match revert_of(&key, &doc, self.cfg.max_doc_bytes) {
                    Ok(at) => {
                        self.held_reverts.insert(
                            key,
                            HeldRevert {
                                at,
                                since_ms: now_ms,
                            },
                        );
                    }
                    Err(reason) => self.skip_malformed_revert(&key, &reason, t),
                },
                Ok(Ok(None)) => {}
                Ok(Err(e)) => {
                    t.store_errors = t.store_errors.saturating_add(1);
                    tracing::warn!(stage = NAME, error = %e, "novelty reverts: read failed");
                    if matches!(e, PortError::Unavailable(_)) {
                        self.revert_cursor = before;
                        stopped = true;
                        break;
                    }
                }
                Err(_) => {
                    t.store_errors = t.store_errors.saturating_add(1);
                    tracing::warn!(stage = NAME, "novelty reverts: read timed out");
                    self.revert_cursor = before;
                    stopped = true;
                    break;
                }
            }
        }
        if !stopped && !truncated {
            self.revert_cursor = None;
        }
    }

    fn skip_malformed_revert(&mut self, key: &str, reason: &str, t: &mut VerdictTally) {
        tracing::warn!(
            stage = NAME,
            key = %sanitize_detail(key),
            reason = %sanitize_detail(reason),
            "novelty revert document malformed; skipped"
        );
        t.malformed = t.malformed.saturating_add(1);
        t.skipped = t.skipped.saturating_add(1);
        self.settled.settle_revert(key, self.cfg.max_tracked);
    }

    /// Takes back the verdicts the held reverts name, after the verdicts of this poll.
    fn apply_reverts(
        &mut self,
        engine: &mut Engine,
        now_ms: i64,
        t: &mut VerdictTally,
        updates: &mut Vec<CandidateUpdate>,
    ) {
        let retry_ms =
            i64::try_from(self.cfg.unknown_retry_secs.saturating_mul(1000)).unwrap_or(i64::MAX);
        let ids: Vec<String> = self.held_reverts.keys().cloned().collect();
        let mut attempts = 0usize;
        for id in ids {
            if attempts >= self.cfg.max_applies_per_poll {
                break;
            }
            let Some(h) = self.held_reverts.get(&id) else {
                continue;
            };
            let at = Millis(h.at);
            match engine.verdict(&id).map(|e| e.reverted_at.is_some()) {
                Some(true) => t.duplicate = t.duplicate.saturating_add(1),
                Some(false) => {
                    attempts = attempts.saturating_add(1);
                    match engine.revert_verdict(&id, at) {
                        Ok(u) => {
                            t.reverted = t.reverted.saturating_add(1);
                            updates.extend(u);
                        }
                        Err(e) => {
                            t.skipped = t.skipped.saturating_add(1);
                            tracing::warn!(
                                stage = NAME,
                                key = %sanitize_detail(&id),
                                error = %sanitize_detail(&e.to_string()),
                                "novelty revert refused by the engine; skipped"
                            );
                        }
                    }
                }
                None => {
                    let since = h.since_ms;
                    if self.held.remove(&id).is_some() {
                        // Read and not applied: taken back before it did anything.
                        self.settle(&id);
                        t.reverted = t.reverted.saturating_add(1);
                    } else if now_ms.saturating_sub(since) < retry_ms {
                        continue;
                    } else {
                        t.not_held = t.not_held.saturating_add(1);
                    }
                }
            }
            self.held_reverts.remove(&id);
            self.settled.settle_revert(&id, self.cfg.max_tracked);
        }
    }

    /// Hands the held verdicts whose candidate the engine holds to the engine, oldest verdict
    /// first, at most `max_applies_per_poll`; settles those it applied or refused and those
    /// held past `unknown_retry_secs`. Returns the engine's updates.
    pub(super) fn apply(
        &mut self,
        engine: &mut Engine,
        now_ms: i64,
        t: &mut VerdictTally,
    ) -> Vec<CandidateUpdate> {
        let mut updates = Vec::new();
        if self.held.is_empty() {
            self.apply_reverts(engine, now_ms, t, &mut updates);
            return updates;
        }
        // Analyst time, then key: of two verdicts on one candidate, the later one wins.
        let mut order: Vec<(u64, String)> = self
            .held
            .iter()
            .map(|(k, h)| (h.verdict.at.0, k.clone()))
            .collect();
        order.sort_unstable();
        let retry_ms =
            i64::try_from(self.cfg.unknown_retry_secs.saturating_mul(1000)).unwrap_or(i64::MAX);
        let mut attempts = 0usize;
        for (_, key) in order {
            if attempts >= self.cfg.max_applies_per_poll {
                break;
            }
            let Some(h) = self.held.get(&key) else {
                continue;
            };
            if engine.resolve_candidate(&h.verdict.candidate).is_none() {
                if now_ms.saturating_sub(h.since_ms) >= retry_ms {
                    self.held.remove(&key);
                    self.settle(&key);
                    t.not_held = t.not_held.saturating_add(1);
                }
                continue;
            }
            let Some(h) = self.held.remove(&key) else {
                continue;
            };
            attempts = attempts.saturating_add(1);
            match engine.apply_verdict(h.verdict) {
                Ok(u) => {
                    t.applied = t.applied.saturating_add(1);
                    updates.extend(u);
                }
                Err(NoveltyError::DuplicateVerdict(_)) => {
                    t.duplicate = t.duplicate.saturating_add(1);
                }
                Err(e) => {
                    t.skipped = t.skipped.saturating_add(1);
                    tracing::warn!(
                        stage = NAME,
                        key = %sanitize_detail(&key),
                        error = %sanitize_detail(&e.to_string()),
                        "novelty verdict refused by the engine; skipped"
                    );
                }
            }
            self.settle(&key);
        }
        self.apply_reverts(engine, now_ms, t, &mut updates);
        updates
    }
}

/// Text field within `max` bytes.
fn bounded(name: &str, s: &str, max: usize, empty_ok: bool) -> Result<(), String> {
    if (!empty_ok && s.is_empty()) || s.len() > max {
        let lo = if empty_ok { 0 } else { 1 };
        return Err(format!("`{name}` must be {lo} to {max} bytes"));
    }
    Ok(())
}

/// Parses and checks a revert document stored under `key`; returns the analyst's time.
fn revert_of(key: &str, doc: &[u8], max_doc_bytes: usize) -> Result<u64, String> {
    if doc.len() > max_doc_bytes {
        return Err(format!(
            "document of {} bytes, the limit is {max_doc_bytes}",
            doc.len()
        ));
    }
    let r: RevertDoc = serde_json::from_slice(doc).map_err(|e| {
        format!(
            "not a revert ({:?} error at line {}, column {})",
            e.classify(),
            e.line(),
            e.column()
        )
    })?;
    if r.verdict != key {
        return Err("`verdict` differs from the document key".into());
    }
    bounded("analyst", &r.analyst, MAX_LABEL_BYTES, true)?;
    Ok(r.at)
}

/// Parses and checks a verdict document stored under `key`.
fn verdict_of(key: &str, doc: &[u8], max_doc_bytes: usize) -> Result<Verdict, String> {
    if doc.len() > max_doc_bytes {
        return Err(format!(
            "document of {} bytes, the limit is {max_doc_bytes}",
            doc.len()
        ));
    }
    // The error's category and position only: its message may quote the document.
    let v: Verdict = serde_json::from_slice(doc).map_err(|e| {
        format!(
            "not an rsh-novelty verdict ({:?} error at line {}, column {})",
            e.classify(),
            e.line(),
            e.column()
        )
    })?;
    if v.id != key {
        return Err("`id` differs from the document key".into());
    }
    bounded("candidate", &v.candidate, MAX_CANDIDATE_BYTES, false)?;
    bounded("analyst", &v.analyst, MAX_LABEL_BYTES, true)?;
    match &v.label {
        VerdictLabel::KnownVariant { of: Some(of) } => bounded("of", of, MAX_LABEL_BYTES, true)?,
        VerdictLabel::BrokenScanner { tool: Some(tool) } => {
            bounded("tool", tool, MAX_LABEL_BYTES, true)?;
        }
        _ => {}
    }
    if let Some(s) = &v.suppress {
        bounded("suppress.label", &s.label, MAX_LABEL_BYTES, false)?;
        if !s.factor.is_finite() || !(0.0..=1.0).contains(&s.factor) {
            return Err("`suppress.factor` must be a number from 0 to 1".into());
        }
    }
    Ok(v)
}
