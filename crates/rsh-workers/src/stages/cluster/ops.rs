//! The analyst operation queue: actor operations the API requested, applied by the clustering
//! engine that owns the actor.
//!
//! The API writes one keyed document per request in rsh-store namespace `cluster_ops`
//! (configurable), JSON:
//!
//! ```json
//! {"id": "…", "actor": "act_…", "expected_revision": 3, "action": {"action": "merge", …},
//!  "requested_by": "…", "requested_at": "2026-12-17T10:00:00Z", "status": "pending",
//!  "detail": null, "new_actors": []}
//! ```
//!
//! `action` is the serde form of [`rsh_cluster::AnalystAction`]. The lane polls the namespace
//! on its tick (bounded: keys listed, documents read and operations applied per poll; a
//! namespace holding more is walked page by page, in key order, one poll after the other, and
//! requests are ordered by `requested_at` within a poll), applies
//! each `pending` request it owns with [`Clusterer::apply_expecting`] (or
//! [`Clusterer::apply`] when `expected_revision` is null; an `undo` goes through
//! [`Clusterer::undo`] after the same revision check), and writes the document back with
//! `status` `applied`, the engine's operation id in `detail` and `new_actors`, or `refused`
//! and the reason in `detail` (for a stale revision, the actor's current revision as a
//! decimal string). Every other field is kept as the API wrote it.
//!
//! **Undo.** `{"action": "undo", "op": …}` names either an engine operation id or the `id` of
//! an earlier request of the queue. An engine operation id is undone as such. Otherwise the
//! earlier request is looked up (this lane's outcomes not yet written back, then its document,
//! keyed by its `id`): when it was applied, the engine operation it produced (its `detail`) is
//! undone; when it was refused, the undo is refused; while it is still pending, or the store
//! cannot be read, the undo stays pending for a later poll. A name that is neither is handed
//! to the engine, which refuses an unknown operation.
//!
//! **At most once.** The outcome of an applied request is kept in the lane's checkpoint next
//! to the engine state that contains its effect, and the document is written back only once
//! a committed checkpoint holds both. A request whose outcome the lane holds is never applied
//! again: after a restart from a checkpoint that covers it, the lane writes the stored outcome
//! back instead; after a restart from an older checkpoint, the effect was lost with the engine
//! state, the document is still `pending`, and the request is applied once more. Write-backs
//! are compare-and-swap on the revision read, so a document the API changed or removed
//! meanwhile is left alone. The stage runs on a single lane (`Partition::Single`), which owns
//! every actor; with several lanes a request belongs to the lane its actor hashes to.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use rsh_cluster::{
    ActorId, AnalystAction, AnalystOp, ChangeEvent, Clusterer, OpError, OpId, OpOutcome,
};
use rsh_core::ports::{PortError, SwapOutcome};
use rsh_store::actor_state::CasActorStateStore;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::partition::stable_hash;
use crate::stage::LaneInfo;

/// The store holding the operation queue, handed to the cluster stage through
/// [`crate::stage::Services`]. The binary inserts rsh-store's keyed documents when the store
/// is in use; the store must support revisions
/// ([`rsh_core::ports::ActorStateStore::supports_revisions`]).
#[derive(Clone)]
pub struct ClusterOpsStore(pub Arc<dyn CasActorStateStore>);

impl std::fmt::Debug for ClusterOpsStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClusterOpsStore")
            .field("revisions", &self.0.supports_revisions())
            .finish()
    }
}

/// Default namespace of the queue.
pub const OPS_NAMESPACE: &str = "cluster_ops";

/// `stages.cluster.ops`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OpsQueueConfig {
    /// Poll the queue (needs a [`ClusterOpsStore`]; without one the queue is off).
    pub enabled: bool,
    /// rsh-store namespace of the request documents.
    pub namespace: String,
    /// Time between polls (lane ticks in between do nothing).
    pub poll_interval_ms: u64,
    /// Keys listed per poll, in key order; the next poll goes on after them.
    pub max_keys_per_poll: usize,
    /// Documents read per poll.
    pub max_reads_per_poll: usize,
    /// Requests applied per poll.
    pub max_ops_per_poll: usize,
    /// Largest request document read, bytes (larger ones are refused).
    pub max_doc_bytes: usize,
    /// Keys remembered as settled (not read again), and most outcomes awaiting write-back.
    pub max_tracked: usize,
    /// Expiry of a document once written back (`applied` or `refused`); 0 keeps it.
    pub settled_ttl_secs: u64,
    /// Deadline of one store call.
    pub store_timeout_ms: u64,
}

impl Default for OpsQueueConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            namespace: OPS_NAMESPACE.to_owned(),
            poll_interval_ms: 5000,
            max_keys_per_poll: 10_000,
            max_reads_per_poll: 256,
            max_ops_per_poll: 64,
            max_doc_bytes: 65_536,
            max_tracked: 100_000,
            settled_ttl_secs: 30 * 86_400,
            store_timeout_ms: 5000,
        }
    }
}

impl OpsQueueConfig {
    /// Checks the ranges.
    pub fn validate(&self) -> Result<(), String> {
        if self.namespace.is_empty() || self.namespace.len() > 128 {
            return Err("ops.namespace must be 1 to 128 bytes".into());
        }
        let ranges: [(&str, u64, u64, u64); 7] = [
            ("poll_interval_ms", self.poll_interval_ms, 100, 3_600_000),
            (
                "max_keys_per_poll",
                self.max_keys_per_poll as u64,
                1,
                1_000_000,
            ),
            (
                "max_reads_per_poll",
                self.max_reads_per_poll as u64,
                1,
                100_000,
            ),
            ("max_ops_per_poll", self.max_ops_per_poll as u64, 1, 10_000),
            ("max_doc_bytes", self.max_doc_bytes as u64, 256, 1 << 20),
            ("max_tracked", self.max_tracked as u64, 1, 10_000_000),
            ("store_timeout_ms", self.store_timeout_ms, 100, 600_000),
        ];
        for (name, v, lo, hi) in ranges {
            if v < lo || v > hi {
                return Err(format!("ops.{name} must be between {lo} and {hi}"));
            }
        }
        Ok(())
    }
}

/// Final status of a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpStatus {
    /// Applied by the engine.
    Applied,
    /// Refused (reason in `detail`).
    Refused,
}

impl OpStatus {
    fn as_str(self) -> &'static str {
        match self {
            OpStatus::Applied => "applied",
            OpStatus::Refused => "refused",
        }
    }
}

/// The outcome of one request, kept in the checkpoint until written back.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpResult {
    /// Document key.
    pub key: String,
    /// The request's `id` (empty when the document had none).
    pub id: String,
    /// Status written back.
    pub status: OpStatus,
    /// On `applied`, the engine's operation id; on `refused`, the reason.
    pub detail: Option<String>,
    /// Actors the operation created or revived.
    pub new_actors: Vec<String>,
    /// Checkpoint barrier that covers it (not persisted: a restored outcome is covered).
    #[serde(skip)]
    barrier: Option<u64>,
    /// A committed checkpoint holds it.
    #[serde(skip)]
    covered: bool,
    /// Failed write-backs since start: those that failed are tried after the others.
    #[serde(skip)]
    failures: u32,
}

/// A request document, validated.
struct Request {
    key: String,
    id: String,
    actor: ActorId,
    expected_revision: Option<u64>,
    action: AnalystAction,
    author: String,
    reason: String,
    requested_at: i128,
    /// For an undo naming an earlier request: the engine operation that request produced.
    undo_target: Option<OpId>,
}

/// What an undo's operation reference resolved to.
enum UndoRef {
    /// The engine operation an earlier, applied request produced.
    Engine(OpId),
    /// Not a request of the queue: the reference is taken as an engine operation id.
    Unresolved,
    /// The earlier request is not settled yet, or the store could not be read: later.
    Wait,
    /// The undo cannot be applied (reason).
    Refuse(String),
}

/// What a poll found.
pub(super) struct Polled {
    requests: Vec<Request>,
    /// Requests refused before the engine saw them (malformed).
    refused: Vec<OpResult>,
}

/// Counters of one poll or write-back round.
#[derive(Default, Debug)]
pub(super) struct OpsTally {
    pub applied: u64,
    pub refused: u64,
    pub written_back: u64,
    pub write_conflicts: u64,
    pub store_errors: u64,
    pub malformed: u64,
    pub listing_truncated: bool,
}

/// The lane's queue state.
pub(super) struct OpsQueue {
    cfg: OpsQueueConfig,
    store: Arc<dyn CasActorStateStore>,
    lane: LaneInfo,
    /// Outcomes not yet written back, by document key (persisted).
    done: BTreeMap<String, OpResult>,
    /// Keys known settled (not read again), oldest first.
    settled: VecDeque<String>,
    settled_set: BTreeSet<String>,
    /// Where the next poll lists from (`None`: the first key).
    cursor: Option<String>,
    last_poll_ms: Option<i64>,
    /// Counts of the write-backs made where nothing can be reported (after a checkpoint), for
    /// the next tick.
    pub(super) carried: OpsTally,
}

fn invalid(what: &str) -> String {
    format!("invalid request: {what}")
}

fn str_field<'a>(o: &'a serde_json::Map<String, Value>, name: &str) -> Result<&'a str, String> {
    o.get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| invalid(&format!("`{name}` must be a string")))
}

/// Parses an RFC 3339 timestamp to Unix nanoseconds.
fn rfc3339_nanos(s: &str) -> Option<i128> {
    time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339)
        .ok()
        .map(time::OffsetDateTime::unix_timestamp_nanos)
}

/// Validates a pending request document (already known to be an object with `status`
/// `pending`).
fn request_of(key: &str, o: &serde_json::Map<String, Value>) -> Result<Request, String> {
    let id = str_field(o, "id")?;
    if id.is_empty() || id.len() > 256 {
        return Err(invalid("`id` must be 1 to 256 bytes"));
    }
    let actor =
        ActorId::new(str_field(o, "actor")?).map_err(|e| invalid(&format!("`actor`: {e}")))?;
    let expected_revision = match o.get("expected_revision") {
        None | Some(Value::Null) => None,
        Some(v) => Some(v.as_u64().ok_or_else(|| {
            invalid("`expected_revision` must be a non-negative integer or null")
        })?),
    };
    let action: AnalystAction = o
        .get("action")
        .cloned()
        .ok_or_else(|| invalid("`action` is missing"))
        .and_then(|v| serde_json::from_value(v).map_err(|e| invalid(&format!("`action`: {e}"))))?;
    let author = str_field(o, "requested_by")?;
    let requested_at = rfc3339_nanos(str_field(o, "requested_at")?)
        .ok_or_else(|| invalid("`requested_at` must be an RFC 3339 time"))?;
    let reason = match o.get("reason").and_then(Value::as_str) {
        Some(r) if !r.is_empty() => r.to_owned(),
        _ => format!("analyst request {id}"),
    };
    Ok(Request {
        key: key.to_owned(),
        id: id.to_owned(),
        actor,
        expected_revision,
        action,
        author: author.to_owned(),
        reason,
        requested_at,
        undo_target: None,
    })
}

/// Runs one request on the engine.
fn run(engine: &mut Clusterer, r: &Request) -> Result<OpOutcome, OpError> {
    if let AnalystAction::Undo { op } = &r.action {
        if let Some(expected) = r.expected_revision {
            let current = engine
                .actor(&r.actor)
                .map(|a| a.revision)
                .ok_or_else(|| OpError::UnknownActor(r.actor.clone()))?;
            if current != expected {
                return Err(OpError::Stale {
                    actor: r.actor.clone(),
                    expected,
                    current,
                });
            }
        }
        // An engine operation id is taken as such; otherwise the operation the named
        // request produced.
        let target = if engine.op(op).is_some() {
            op
        } else {
            r.undo_target.as_ref().unwrap_or(op)
        };
        return engine.undo(target, &r.author, &r.reason);
    }
    let op = AnalystOp::new(r.author.clone(), r.reason.clone(), r.action.clone());
    match r.expected_revision {
        Some(rev) => engine.apply_expecting(op, &r.actor, rev),
        None => engine.apply(op),
    }
}

impl OpsQueue {
    pub(super) fn new(
        cfg: OpsQueueConfig,
        store: Arc<dyn CasActorStateStore>,
        lane: LaneInfo,
    ) -> Self {
        Self {
            cfg,
            store,
            lane,
            done: BTreeMap::new(),
            settled: VecDeque::new(),
            settled_set: BTreeSet::new(),
            cursor: None,
            last_poll_ms: None,
            carried: OpsTally::default(),
        }
    }

    /// Outcomes awaiting write-back (for the checkpoint).
    pub(super) fn snapshot(&self) -> Vec<OpResult> {
        self.done.values().cloned().collect()
    }

    /// Restores outcomes from a committed checkpoint: they are covered.
    pub(super) fn restore(&mut self, results: Vec<OpResult>) {
        self.done.clear();
        for mut r in results {
            r.covered = true;
            r.barrier = None;
            self.done.insert(r.key.clone(), r);
        }
    }

    /// Outcomes awaiting write-back.
    pub(super) fn backlog(&self) -> usize {
        self.done.len()
    }

    /// Marks the outcomes the coming snapshot at `checkpoint` holds.
    pub(super) fn before_snapshot(&mut self, checkpoint: u64) {
        for r in self.done.values_mut() {
            if r.barrier.is_none() && !r.covered {
                r.barrier = Some(checkpoint);
            }
        }
    }

    /// Checkpoint `checkpoint` is committed: what it holds may be written back.
    pub(super) fn committed(&mut self, checkpoint: u64) {
        for r in self.done.values_mut() {
            if r.barrier.is_some_and(|b| b <= checkpoint) {
                r.covered = true;
            }
        }
    }

    fn owns(&self, actor: &ActorId) -> bool {
        self.lane.lanes <= 1
            || usize::try_from(
                stable_hash(0, actor.as_str().as_bytes())
                    % u64::try_from(self.lane.lanes).unwrap_or(1),
            )
            .ok()
                == Some(self.lane.lane)
    }

    fn settle(&mut self, key: &str) {
        if self.settled_set.contains(key) {
            return;
        }
        self.settled_set.insert(key.to_owned());
        self.settled.push_back(key.to_owned());
        while self.settled.len() > self.cfg.max_tracked {
            if let Some(old) = self.settled.pop_front() {
                self.settled_set.remove(&old);
            }
        }
    }

    /// Counts a failed write-back of the outcome under `key`.
    fn failed(&mut self, key: &str) {
        if let Some(r) = self.done.get_mut(key) {
            r.failures = r.failures.saturating_add(1);
        }
    }

    fn timeout(&self) -> Duration {
        Duration::from_millis(self.cfg.store_timeout_ms)
    }

    /// Whether a poll is due at `now_ms` (and starts its interval).
    pub(super) fn poll_due(&mut self, now_ms: i64) -> bool {
        let every = i64::try_from(self.cfg.poll_interval_ms).unwrap_or(i64::MAX);
        let due = self
            .last_poll_ms
            .is_none_or(|l| now_ms.saturating_sub(l) >= every || now_ms < l);
        if due {
            self.last_poll_ms = Some(now_ms);
        }
        due
    }

    /// Reads the queue: pending requests this lane owns and has not applied yet, oldest
    /// request first. No engine access (no lock held across the store calls).
    pub(super) async fn poll(&mut self, t: &mut OpsTally) -> Polled {
        let mut out = Polled {
            requests: Vec::new(),
            refused: Vec::new(),
        };
        let ns = self.cfg.namespace.clone();
        let keys = match tokio::time::timeout(
            self.timeout(),
            self.store
                .keys_after(&ns, self.cursor.as_deref(), self.cfg.max_keys_per_poll),
        )
        .await
        {
            Ok(Ok(k)) => k,
            Ok(Err(e)) => {
                t.store_errors += 1;
                tracing::warn!(stage = super::NAME, error = %e, "analyst operation queue: listing failed");
                return out;
            }
            Err(_) => {
                t.store_errors += 1;
                tracing::warn!(
                    stage = super::NAME,
                    "analyst operation queue: listing timed out"
                );
                return out;
            }
        };
        let page = self
            .cfg
            .max_keys_per_poll
            .min(self.store.limits().max_entries);
        t.listing_truncated = keys.len() >= page;
        let mut reads = 0usize;
        let mut stopped = false;
        for key in keys {
            if out.requests.len() + out.refused.len() >= self.cfg.max_ops_per_poll
                || reads >= self.cfg.max_reads_per_poll
            {
                stopped = true;
                break;
            }
            // The cursor passes a key that cannot be read, so that it holds up no other; only
            // a store that does not answer keeps it where it was.
            let before = self.cursor.replace(key.clone());
            if self.settled_set.contains(&key) || self.done.contains_key(&key) {
                continue;
            }
            reads += 1;
            let doc = match tokio::time::timeout(self.timeout(), self.store.get(&ns, &key)).await {
                Ok(Ok(Some(d))) => d,
                Ok(Ok(None)) => continue,
                Ok(Err(e)) => {
                    t.store_errors += 1;
                    tracing::warn!(stage = super::NAME, error = %e, "analyst operation queue: read failed");
                    if matches!(e, PortError::Unavailable(_)) {
                        self.cursor = before;
                        stopped = true;
                        break;
                    }
                    continue;
                }
                Err(_) => {
                    t.store_errors += 1;
                    self.cursor = before;
                    stopped = true;
                    break;
                }
            };
            // The store bounds a value, so parsing one is bounded work.
            let Ok(Value::Object(o)) = serde_json::from_slice::<Value>(&doc) else {
                // Not a request document at all: nothing to write back into.
                t.malformed += 1;
                self.settle(&key);
                continue;
            };
            if o.get("status").and_then(Value::as_str) != Some("pending") {
                self.settle(&key);
                continue;
            }
            if doc.len() > self.cfg.max_doc_bytes {
                // Too large to trust: refused at write-back, under its own `id`.
                let id = o.get("id").and_then(Value::as_str).unwrap_or("").to_owned();
                t.malformed += 1;
                out.refused
                    .push(self.refusal(&key, &id, invalid("document too large")));
                continue;
            }
            match request_of(&key, &o) {
                Ok(mut r) if self.owns(&r.actor) => {
                    let reference = match &r.action {
                        AnalystAction::Undo { op } => Some(op.as_str().to_owned()),
                        _ => None,
                    };
                    match reference {
                        None => out.requests.push(r),
                        Some(reference) => {
                            reads += 1;
                            match self.resolve_undo(&ns, &r.id, &reference, t).await {
                                UndoRef::Engine(target) => {
                                    r.undo_target = Some(target);
                                    out.requests.push(r);
                                }
                                UndoRef::Unresolved => out.requests.push(r),
                                UndoRef::Wait => {}
                                UndoRef::Refuse(reason) => {
                                    out.refused.push(self.refusal(&key, &r.id, reason));
                                }
                            }
                        }
                    }
                }
                Ok(_) => {}
                Err(reason) => {
                    t.malformed += 1;
                    let id = o.get("id").and_then(Value::as_str).unwrap_or("").to_owned();
                    out.refused.push(self.refusal(&key, &id, reason));
                }
            }
        }
        // The end of the namespace: the next poll starts over.
        if !stopped && !t.listing_truncated {
            self.cursor = None;
        }
        out.requests
            .sort_by(|a, b| (a.requested_at, &a.id, &a.key).cmp(&(b.requested_at, &b.id, &b.key)));
        out
    }

    /// Resolves the operation reference of an undo (`own` is the undo's own request id).
    async fn resolve_undo(
        &self,
        ns: &str,
        own: &str,
        reference: &str,
        t: &mut OpsTally,
    ) -> UndoRef {
        if reference == own {
            return UndoRef::Unresolved;
        }
        let engine_op = |detail: Option<&str>| match detail.map(OpId::new) {
            Some(Ok(op)) => UndoRef::Engine(op),
            _ => UndoRef::Refuse(format!(
                "request {reference} was applied without a recorded engine operation id: \
                 undo it by the engine operation id"
            )),
        };
        let refused =
            || UndoRef::Refuse(format!("request {reference} was refused: nothing to undo"));
        // Outcomes this lane holds and has not written back yet.
        if let Some(d) = self.done.values().find(|d| d.id == reference) {
            return match d.status {
                OpStatus::Applied => engine_op(d.detail.as_deref()),
                OpStatus::Refused => refused(),
            };
        }
        let doc = match tokio::time::timeout(self.timeout(), self.store.get(ns, reference)).await {
            Ok(Ok(Some(d))) => d,
            Ok(Ok(None)) => return UndoRef::Unresolved,
            // Not a usable key at all: not a request of the queue.
            Ok(Err(PortError::Invalid(_) | PortError::LimitExceeded { .. })) => {
                return UndoRef::Unresolved;
            }
            Ok(Err(e)) => {
                t.store_errors += 1;
                tracing::warn!(stage = super::NAME, error = %e, "analyst operation queue: undo lookup failed");
                return UndoRef::Wait;
            }
            Err(_) => {
                t.store_errors += 1;
                return UndoRef::Wait;
            }
        };
        if doc.len() > self.cfg.max_doc_bytes {
            return UndoRef::Unresolved;
        }
        let Ok(Value::Object(o)) = serde_json::from_slice::<Value>(&doc) else {
            return UndoRef::Unresolved;
        };
        if o.get("id").and_then(Value::as_str) != Some(reference) {
            return UndoRef::Unresolved;
        }
        match o.get("status").and_then(Value::as_str) {
            Some("applied") => engine_op(o.get("detail").and_then(Value::as_str)),
            Some("refused") => refused(),
            Some("pending") => UndoRef::Wait,
            _ => UndoRef::Unresolved,
        }
    }

    fn refusal(&self, key: &str, id: &str, detail: String) -> OpResult {
        OpResult {
            key: key.to_owned(),
            id: id.to_owned(),
            status: OpStatus::Refused,
            detail: Some(detail),
            new_actors: Vec::new(),
            barrier: None,
            covered: false,
            failures: 0,
        }
    }

    /// Applies what [`OpsQueue::poll`] found, in order; returns the engine's changes. Every
    /// outcome is held until a committed checkpoint covers it.
    pub(super) fn apply(
        &mut self,
        engine: &mut Clusterer,
        polled: Polled,
        t: &mut OpsTally,
    ) -> Vec<ChangeEvent> {
        let mut changes = Vec::new();
        for r in polled.refused {
            if self.done.len() >= self.cfg.max_tracked {
                break;
            }
            t.refused += 1;
            self.done.insert(r.key.clone(), r);
        }
        for r in polled.requests {
            if self.done.len() >= self.cfg.max_tracked {
                // Left pending for a later poll, once write-backs drain.
                break;
            }
            let result = match run(engine, &r) {
                Ok(outcome) => {
                    t.applied += 1;
                    let new_actors = outcome
                        .new_actors()
                        .into_iter()
                        .map(|a| a.as_str().to_owned())
                        .collect();
                    let op = outcome.op.as_str().to_owned();
                    changes.extend(outcome.changes);
                    OpResult {
                        key: r.key.clone(),
                        id: r.id.clone(),
                        status: OpStatus::Applied,
                        detail: Some(op),
                        new_actors,
                        barrier: None,
                        covered: false,
                        failures: 0,
                    }
                }
                Err(e) => {
                    t.refused += 1;
                    let detail = match &e {
                        OpError::Stale { current, .. } => current.to_string(),
                        other => other.to_string(),
                    };
                    self.refusal(&r.key, &r.id, detail)
                }
            };
            self.done.insert(r.key.clone(), result);
        }
        changes
    }

    /// Writes back the outcomes a committed checkpoint covers (bounded per call).
    pub(super) async fn write_back(&mut self, t: &mut OpsTally) {
        let ns = self.cfg.namespace.clone();
        let ttl =
            (self.cfg.settled_ttl_secs > 0).then(|| Duration::from_secs(self.cfg.settled_ttl_secs));
        // Those that failed before go last, so that one the store keeps refusing does not
        // hold up the others. It is kept: dropping its outcome would let the request be
        // applied a second time.
        let mut order: Vec<(u32, &String)> = self
            .done
            .values()
            .filter(|r| r.covered)
            .map(|r| (r.failures, &r.key))
            .collect();
        order.sort_unstable();
        let ready: Vec<String> = order
            .into_iter()
            .take(self.cfg.max_ops_per_poll)
            .map(|(_, k)| k.clone())
            .collect();
        for key in ready {
            let Some(result) = self.done.get(&key).cloned() else {
                continue;
            };
            let current = match tokio::time::timeout(
                self.timeout(),
                self.store.get_revisioned(&ns, &key),
            )
            .await
            {
                Ok(Ok(c)) => c,
                Ok(Err(e)) => {
                    t.store_errors += 1;
                    tracing::warn!(stage = super::NAME, error = %e, "analyst operation queue: read before write-back failed");
                    self.failed(&key);
                    if matches!(e, PortError::Unavailable(_)) {
                        return;
                    }
                    continue;
                }
                Err(_) => {
                    t.store_errors += 1;
                    self.failed(&key);
                    return;
                }
            };
            let Some(current) = current else {
                // The request was withdrawn.
                self.done.remove(&key);
                continue;
            };
            let mut doc = match serde_json::from_slice::<Value>(&current.value) {
                Ok(Value::Object(o)) => o,
                _ => {
                    self.done.remove(&key);
                    self.settle(&key);
                    continue;
                }
            };
            let same_request = doc.get("id").and_then(Value::as_str).unwrap_or("") == result.id;
            if doc.get("status").and_then(Value::as_str) != Some("pending") || !same_request {
                // Settled by someone else, or replaced by another request.
                self.done.remove(&key);
                if same_request {
                    self.settle(&key);
                }
                continue;
            }
            doc.insert("status".into(), Value::from(result.status.as_str()));
            doc.insert(
                "detail".into(),
                result.detail.clone().map_or(Value::Null, Value::from),
            );
            doc.insert(
                "new_actors".into(),
                Value::Array(result.new_actors.iter().cloned().map(Value::from).collect()),
            );
            let bytes = match serde_json::to_vec(&Value::Object(doc)) {
                Ok(b) => Bytes::from(b),
                Err(_) => continue,
            };
            match tokio::time::timeout(
                self.timeout(),
                self.store
                    .compare_and_swap(&ns, &key, Some(current.revision), bytes, ttl),
            )
            .await
            {
                Ok(Ok(SwapOutcome::Applied { .. })) => {
                    t.written_back += 1;
                    self.done.remove(&key);
                    self.settle(&key);
                }
                // Changed between the read and the write: read again next time.
                Ok(Ok(SwapOutcome::Conflict { .. })) => t.write_conflicts += 1,
                Ok(Err(e)) => {
                    t.store_errors += 1;
                    tracing::warn!(stage = super::NAME, error = %e, "analyst operation queue: write-back failed");
                    self.failed(&key);
                    if matches!(e, PortError::Unavailable(_)) {
                        return;
                    }
                }
                Err(_) => {
                    t.store_errors += 1;
                    self.failed(&key);
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
