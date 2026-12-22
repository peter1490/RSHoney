//! Converging on the desired state, decoy by decoy.
//!
//! For each decoy assigned to this node, exposed by its lifecycle and free of blocking fleet
//! issues, the reconciler keeps the running version when nothing it depends on changed,
//! otherwise builds the new version. A version that fails to build is refused and the
//! previous one keeps running (rollback); a decoy that is no longer wanted is stopped and its
//! sessions cancelled. The routing table is then swapped in one step and the frontend's
//! endpoints are updated to match.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use parking_lot::{Mutex, RwLock};
use rsh_core::fleet::catalogue::{
    DecoyFailure, DecoyFailureCode, MAX_REPORT_ENTRIES, ReleaseInUse,
};
use rsh_core::fleet::{Decoy, DesiredState, FleetIssue, FleetIssueCode, NodeState};
use rsh_core::ids::DecoyId;
use rsh_profile::SignatureStatus;
use serde::Serialize;
use tokio_util::sync::CancellationToken;

use crate::catalog::{Catalog, DocRef, ReadScope, ReleasesRead, releases_read};
use crate::config::{Assignment, FARM_NODE_LABEL};
use crate::decoy::{BuildInputs, BuiltDecoy, Route, build, input_fingerprint};
use crate::error::FarmError;
use crate::frontend::{Endpoint, Frontend};
use crate::metrics::Metrics;
use crate::services::SharedDeps;
use crate::services::registry::Registry;

/// Endpoint → (decoy version, route index).
#[derive(Debug, Default)]
pub struct RoutingTable {
    routes: HashMap<Endpoint, (Arc<BuiltDecoy>, usize)>,
    decoys: BTreeMap<String, Arc<BuiltDecoy>>,
}

impl RoutingTable {
    /// The decoy and route serving `endpoint`.
    pub fn lookup(&self, endpoint: &Endpoint) -> Option<(&Arc<BuiltDecoy>, &Route)> {
        let (d, i) = self.routes.get(endpoint)?;
        Some((d, d.routes.get(*i)?))
    }

    /// The decoy and route index serving `endpoint`.
    pub fn route_of(&self, endpoint: &Endpoint) -> Option<(Arc<BuiltDecoy>, usize)> {
        self.routes.get(endpoint).map(|(d, i)| (d.clone(), *i))
    }

    /// Every routed endpoint.
    pub fn endpoints(&self) -> Vec<Endpoint> {
        let mut v: Vec<Endpoint> = self.routes.keys().copied().collect();
        v.sort_by_key(|e| (e.addr, matches!(e.transport, rsh_base::Transport::Udp)));
        v
    }

    /// Running decoy versions by id.
    pub fn decoys(&self) -> &BTreeMap<String, Arc<BuiltDecoy>> {
        &self.decoys
    }
}

/// What a reconcile did.
#[derive(Clone, Debug, Default, Serialize, PartialEq, Eq)]
pub struct ReconcileReport {
    /// Desired-state generation.
    pub generation: u64,
    /// New decoys started.
    pub added: Vec<String>,
    /// Decoys reloaded with a new version.
    pub changed: Vec<String>,
    /// Decoys kept as they were.
    pub unchanged: Vec<String>,
    /// Decoys stopped.
    pub removed: Vec<String>,
    /// Decoys whose new version was refused while the previous one keeps running.
    pub rolled_back: Vec<String>,
    /// Decoys that could not be built (id, reason).
    pub failed: Vec<(String, String)>,
    /// Decoys not served here (id, reason).
    pub skipped: Vec<(String, String)>,
    /// Endpoints that could not be bound (endpoint, error).
    pub unbound: Vec<(String, String)>,
    /// Whether the node itself is stopped by the desired state.
    pub node_stopped: bool,
}

/// Fleet issues that keep a decoy from being served.
pub fn blocking(code: FleetIssueCode) -> bool {
    matches!(
        code,
        FleetIssueCode::Duplicate
            | FleetIssueCode::AddressConflict
            | FleetIssueCode::AddressNotOwned
            | FleetIssueCode::Empty
            | FleetIssueCode::SurfaceConflict
            | FleetIssueCode::ExposureNotApproved
            | FleetIssueCode::CallbackNotApproved
            | FleetIssueCode::EgressNotApproved
            | FleetIssueCode::CallbackOnInternalDecoy
            | FleetIssueCode::CallbackExpired
    )
}

fn issue_for(issues: &[FleetIssue], index: usize) -> Option<&FleetIssue> {
    let prefix = format!("decoys.{index}");
    issues.iter().find(|i| {
        blocking(i.code)
            && i.path.strip_prefix(&prefix).is_some_and(|rest| {
                rest.is_empty() || rest.starts_with('.') || rest.starts_with('[')
            })
    })
}

/// This node's entry in the desired state, if any.
pub fn node_entry<'a>(
    state: &'a DesiredState,
    node: &str,
) -> Option<&'a rsh_core::fleet::FarmNode> {
    state.farm_nodes.iter().find(|n| n.name == node)
}

/// Whether the desired state stops this node (draining, down or retired).
pub fn node_stopped(state: &DesiredState, node: &str) -> Option<String> {
    node_entry(state, node).and_then(|n| match n.state {
        NodeState::Draining | NodeState::Down | NodeState::Retired => {
            Some(format!("node state {}", n.state.as_str()))
        }
        _ => None,
    })
}

/// The decoys this node serves, and the others with the reason.
pub fn select<'a>(
    state: &'a DesiredState,
    issues: &[FleetIssue],
    node: &str,
    assignment: Assignment,
) -> (Vec<&'a Decoy>, Vec<(String, String)>) {
    let mut served = Vec::new();
    let mut skipped = Vec::new();
    for (i, d) in state.decoys.iter().enumerate() {
        let id = d.id.to_string();
        // A label naming another node wins over the assignment: that decoy is not this
        // node's, and nothing of it is fetched.
        let ours = match d.labels.get(FARM_NODE_LABEL) {
            Some(label) => label == node,
            None => assignment == Assignment::All,
        };
        if !ours {
            continue;
        }
        if !d.lifecycle.is_exposed() {
            skipped.push((id, format!("lifecycle {}", d.lifecycle.as_str())));
            continue;
        }
        if let Some(issue) = issue_for(issues, i) {
            skipped.push((id, format!("{}: {}", issue.code.as_str(), issue.message)));
            continue;
        }
        served.push(d);
    }
    (served, skipped)
}

/// What the report says of one decoy of the last reconcile.
#[derive(Clone, Debug)]
struct Outcome {
    decoy: DecoyId,
    /// The releases of the version that is running (none when nothing runs).
    releases: ReleasesRead,
    /// Why the published version is not the one running.
    failure: Option<DecoyFailureCode>,
    /// The running version was built without the handler host ([`unverified`]).
    unverified: bool,
    /// The version that was refused, so that it is not built again for nothing.
    refused: Option<Arc<Refused>>,
}

/// A version that failed to build. It is not built again for the same desired state while
/// its inputs are the ones it failed with.
#[derive(Debug)]
struct Refused {
    generation: u64,
    decoy: Decoy,
    /// The catalogue documents the failed build read or looked for.
    documents: Vec<DocRef>,
    /// Digest of the inputs, or why they could not be read.
    inputs: String,
    reason: String,
}

/// A build with what it read, and why it failed.
struct Built {
    decoy: Result<BuiltDecoy, FarmError>,
    releases: ReleasesRead,
    documents: Vec<DocRef>,
    unverified: bool,
    failure: Option<DecoyFailureCode>,
}

/// Whether `decoy` uses a release whose signature this node did not verify. Its handler
/// modules are WebAssembly: such a decoy gets no handler host, so none of it runs.
fn unverified(catalog: &Catalog, decoy: &Decoy) -> bool {
    decoy.profiles.iter().any(|b| {
        catalog
            .bundle(&b.profile)
            .is_ok_and(|bundle| !matches!(bundle.signature(), SignatureStatus::Verified { .. }))
    })
}

/// Owns the running decoy versions and the routing table.
pub struct Reconciler {
    node: String,
    assignment: Assignment,
    catalog: Arc<Catalog>,
    registry: Arc<Registry>,
    shared: SharedDeps,
    frontend: Arc<dyn Frontend>,
    parent: CancellationToken,
    metrics: Arc<Metrics>,
    running: tokio::sync::Mutex<BTreeMap<String, Arc<BuiltDecoy>>>,
    table: RwLock<Arc<RoutingTable>>,
    last: Mutex<Option<ReconcileReport>>,
    outcomes: Mutex<BTreeMap<String, Outcome>>,
}

impl std::fmt::Debug for Reconciler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Reconciler")
            .field("node", &self.node)
            .finish_non_exhaustive()
    }
}

impl Reconciler {
    /// A reconciler with nothing running.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        node: impl Into<String>,
        assignment: Assignment,
        catalog: Arc<Catalog>,
        registry: Registry,
        shared: SharedDeps,
        frontend: Arc<dyn Frontend>,
        parent: CancellationToken,
        metrics: Arc<Metrics>,
    ) -> Self {
        Self {
            node: node.into(),
            assignment,
            catalog,
            registry: Arc::new(registry),
            shared,
            frontend,
            parent,
            metrics,
            running: tokio::sync::Mutex::new(BTreeMap::new()),
            table: RwLock::new(Arc::new(RoutingTable::default())),
            last: Mutex::new(None),
            outcomes: Mutex::new(BTreeMap::new()),
        }
    }

    /// The current routing table.
    pub fn table(&self) -> Arc<RoutingTable> {
        self.table.read().clone()
    }

    /// The last report.
    pub fn last_report(&self) -> Option<ReconcileReport> {
        self.last.lock().clone()
    }

    /// The catalogue.
    pub fn catalog(&self) -> &Arc<Catalog> {
        &self.catalog
    }

    /// Converges on `state`.
    pub async fn apply(&self, state: &DesiredState, issues: &[FleetIssue]) -> ReconcileReport {
        Metrics::inc(&self.metrics.reconcile_runs);
        let mut running = self.running.lock().await;
        let mut report = ReconcileReport {
            generation: state.generation,
            ..ReconcileReport::default()
        };
        let stopped = node_stopped(state, &self.node);
        report.node_stopped = stopped.is_some();
        let (wanted, skipped) = if let Some(reason) = &stopped {
            tracing::warn!(node = %self.node, %reason, "desired state stops this node");
            (Vec::new(), Vec::new())
        } else {
            select(state, issues, &self.node, self.assignment)
        };
        report.skipped = skipped;
        let previous = self.outcomes.lock().clone();
        let mut outcomes: BTreeMap<String, Outcome> = BTreeMap::new();
        let mut next: BTreeMap<String, Arc<BuiltDecoy>> = BTreeMap::new();
        for decoy in wanted {
            let id = decoy.id.to_string();
            let old = running.get(&id).cloned();
            let built_unverified = previous.get(&id).is_some_and(|o| o.unverified);
            // A signature added or taken away leaves the release's digest as it was.
            let same = old.as_ref().is_some_and(|o| {
                input_fingerprint(decoy, &self.catalog, &o.documents)
                    .is_ok_and(|fp| o.fingerprint == fp)
            }) && built_unverified == unverified(&self.catalog, decoy);
            let kept = previous.get(&id).map(|o| o.releases.clone());
            let mut outcome = Outcome {
                decoy: decoy.id,
                releases: kept.unwrap_or_default(),
                failure: None,
                unverified: built_unverified,
                refused: None,
            };
            if same {
                if let Some(o) = old {
                    report.unchanged.push(id.clone());
                    outcomes.insert(id.clone(), outcome);
                    next.insert(id, o);
                }
                continue;
            }
            // The same version with the same inputs fails the same way.
            if let Some(before) = previous.get(&id)
                && let Some(refused) = &before.refused
                && refused.generation == state.generation
                && refused.decoy == *decoy
                && self.still(refused)
            {
                outcomes.insert(id.clone(), before.clone());
                report.failed.push((id.clone(), refused.reason.clone()));
                if let Some(o) = old {
                    report.rolled_back.push(id.clone());
                    next.insert(id, o);
                }
                continue;
            }
            let built = self.build_off_thread(decoy).await;
            match built.decoy {
                Ok(mut built_decoy) => {
                    outcome.releases = built.releases;
                    outcome.unverified = built.unverified;
                    if let Some(o) = &old {
                        built_decoy.succeed(o);
                    }
                    if old.is_some() {
                        report.changed.push(id.clone());
                    } else {
                        report.added.push(id.clone());
                    }
                    outcomes.insert(id.clone(), outcome);
                    next.insert(id, Arc::new(built_decoy));
                }
                Err(e) => {
                    outcome.failure = built.failure;
                    if old.is_none() {
                        outcome.releases.clear();
                    }
                    outcome.refused = Some(Arc::new(Refused {
                        generation: state.generation,
                        decoy: decoy.clone(),
                        inputs: self.inputs(decoy, &built.documents),
                        documents: built.documents,
                        reason: e.to_string(),
                    }));
                    outcomes.insert(id.clone(), outcome);
                    Metrics::inc(&self.metrics.reconcile_failures);
                    tracing::warn!(decoy = %id, error = %e, "decoy version refused");
                    report.failed.push((id.clone(), e.to_string()));
                    if let Some(o) = old {
                        report.rolled_back.push(id.clone());
                        next.insert(id, o);
                    }
                }
            }
        }
        // Routing table; a decoy whose endpoint is already taken is refused.
        let mut table = RoutingTable::default();
        let mut refused = Vec::new();
        for (id, d) in &next {
            let clash = d
                .routes
                .iter()
                .find(|r| table.routes.contains_key(&r.endpoint));
            if let Some(r) = clash {
                refused.push((
                    id.clone(),
                    format!("endpoint {} already served", r.endpoint),
                ));
                continue;
            }
            for (i, r) in d.routes.iter().enumerate() {
                table.routes.insert(r.endpoint, (d.clone(), i));
            }
            table.decoys.insert(id.clone(), d.clone());
        }
        for (id, reason) in refused {
            next.remove(&id);
            if let Some(o) = outcomes.get_mut(&id) {
                o.releases.clear();
                o.failure = Some(DecoyFailureCode::BuildFailed);
            }
            report.failed.push((id, reason));
        }
        *self.outcomes.lock() = outcomes;
        // Stop what is gone, with every session its versions opened.
        for (id, old) in running.iter() {
            if !next.contains_key(id) {
                old.stop();
                report.removed.push(id.clone());
            }
        }
        // Per-decoy state of decoys no longer served goes with them.
        self.shared.scope.retain(|d| next.contains_key(d));
        let table = Arc::new(table);
        let endpoints = table.endpoints();
        *self.table.write() = table;
        *running = next;
        drop(running);
        for status in self.frontend.set_endpoints(endpoints).await {
            if let Err(e) = status.bound {
                report.unbound.push((status.endpoint.to_string(), e));
            }
        }
        for v in [
            &mut report.added,
            &mut report.changed,
            &mut report.unchanged,
            &mut report.removed,
            &mut report.rolled_back,
        ] {
            v.sort();
        }
        tracing::info!(
            generation = report.generation,
            added = report.added.len(),
            changed = report.changed.len(),
            unchanged = report.unchanged.len(),
            removed = report.removed.len(),
            failed = report.failed.len(),
            "reconciled"
        );
        *self.last.lock() = Some(report.clone());
        report
    }

    /// Builds a decoy on a blocking thread: a slow build holds up neither the sessions nor
    /// the kill switches.
    async fn build_off_thread(&self, decoy: &Decoy) -> Built {
        let decoy = decoy.clone();
        let id = decoy.id.to_string();
        let catalog = self.catalog.clone();
        let registry = self.registry.clone();
        let mut shared = self.shared.clone();
        let parent = self.parent.clone();
        tokio::task::spawn_blocking(move || {
            let unverified = unverified(&catalog, &decoy);
            if unverified {
                shared.handlers = None;
            }
            let reads = ReadScope::begin();
            let (built, releases) = releases_read(|| {
                build(
                    &decoy,
                    &BuildInputs {
                        catalog: &catalog,
                        registry: &registry,
                        shared: &shared,
                        parent: &parent,
                    },
                )
            });
            let documents = reads.finish().into_keys().collect();
            let failure = built.is_err().then(|| {
                let missing = catalog.persona(&decoy.persona).is_err()
                    || decoy
                        .profiles
                        .iter()
                        .any(|b| catalog.bundle(&b.profile).is_err());
                if missing {
                    DecoyFailureCode::ContentUnavailable
                } else {
                    DecoyFailureCode::BuildFailed
                }
            });
            Built {
                decoy: built,
                releases,
                documents,
                unverified,
                failure,
            }
        })
        .await
        .unwrap_or_else(|e| Built {
            decoy: Err(FarmError::build(&id, format!("build did not finish: {e}"))),
            releases: ReleasesRead::new(),
            documents: Vec::new(),
            unverified: true,
            failure: Some(DecoyFailureCode::BuildFailed),
        })
    }

    /// What a build of `decoy` would be made of now.
    fn inputs(&self, decoy: &Decoy, documents: &[DocRef]) -> String {
        input_fingerprint(decoy, &self.catalog, documents)
            .unwrap_or_else(|e| format!("unavailable: {e}"))
    }

    /// Whether what a refused version was built from is as it was.
    fn still(&self, refused: &Refused) -> bool {
        self.inputs(&refused.decoy, &refused.documents) == refused.inputs
    }

    /// Builds every refused version again at the next reconcile (the operator asked).
    pub fn retry_refused(&self) {
        for outcome in self.outcomes.lock().values_mut() {
            outcome.refused = None;
        }
    }

    /// The releases the running decoys use, and the decoys that use each.
    pub fn releases_in_use(&self) -> Vec<ReleaseInUse> {
        let mut grouped = BTreeMap::new();
        for outcome in self.outcomes.lock().values() {
            for (profile, (digest, source)) in &outcome.releases {
                grouped
                    .entry((profile.clone(), *digest, *source))
                    .or_insert_with(Vec::new)
                    .push(outcome.decoy);
            }
        }
        grouped
            .into_iter()
            .take(MAX_REPORT_ENTRIES)
            .map(|((profile, bundle_sha256, source), mut decoys)| {
                decoys.truncate(MAX_REPORT_ENTRIES);
                ReleaseInUse {
                    profile,
                    bundle_sha256,
                    source,
                    decoys,
                }
            })
            .collect()
    }

    /// The decoys whose published version is not the one running.
    pub fn build_failures(&self) -> Vec<DecoyFailure> {
        self.outcomes
            .lock()
            .values()
            .filter_map(|o| {
                o.failure.map(|code| DecoyFailure {
                    decoy: o.decoy,
                    code,
                })
            })
            .take(MAX_REPORT_ENTRIES)
            .collect()
    }

    /// Running decoys whose inputs changed since they were built: persona, bundles or a
    /// catalogue document their services read (re-digested from disk; cheap). A reconcile of
    /// the same desired state rebuilds exactly these. A decoy whose new inputs were already
    /// refused is not one of them until they change again.
    pub async fn stale(&self) -> Vec<String> {
        let running = self.running.lock().await;
        let outcomes = self.outcomes.lock().clone();
        running
            .iter()
            .filter(|(id, d)| {
                let changed = !input_fingerprint(&d.decoy, &self.catalog, &d.documents)
                    .is_ok_and(|fp| fp == d.fingerprint)
                    || outcomes
                        .get(*id)
                        .is_some_and(|o| o.unverified != unverified(&self.catalog, &d.decoy));
                changed
                    && !outcomes
                        .get(*id)
                        .and_then(|o| o.refused.as_ref())
                        .is_some_and(|r| self.still(r))
            })
            .map(|(id, _)| id.clone())
            .collect()
    }

    /// Stops every decoy (shutdown).
    pub async fn stop_all(&self) {
        let mut running = self.running.lock().await;
        for d in running.values() {
            d.stop();
        }
        running.clear();
        self.outcomes.lock().clear();
        *self.table.write() = Arc::new(RoutingTable::default());
    }
}
