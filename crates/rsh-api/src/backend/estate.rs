//! Keeps the asset inventory current and hands the alert stage what severity depends on
//! (docs/05 §6): whether the organisation runs the product a vulnerability affects, and how
//! many of its assets are exposed to it.
//!
//! The answer goes to the document store shared with the workers, namespace
//! [`ESTATE_NAMESPACE`], one document per vulnerability under its upper-case identifier:
//! `{"product_run": bool, "exposed_assets": n, "internet_facing_assets": n, "as_of": time}`,
//! expiring when the import it came from goes stale. A vulnerability the inventory cannot
//! answer for has no document, which is not "we do not run it".

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use rsh_base::Env;
use rsh_core::Timestamp;
use rsh_core::ports::ActorStateStore;
use serde::{Deserialize, Serialize};

use crate::app::AppState;
use crate::connectors::inventory::{AssetInventory, ImportReport};
use crate::list::{ListQuery, SortSpec};
use crate::modules::exploits::catalogue::VulnCatalogue;
use crate::modules::exploits::model::AffectedProduct;
use crate::modules::exploits::stats::{ExploitStats, exploit_fields};
use crate::modules::profiles::ports::ProfileRegistry;

/// Namespace of the severity input.
pub const ESTATE_NAMESPACE: &str = "estate_exposure";
/// Most vulnerabilities seen that are answered for, besides the catalogue's.
const MAX_OBSERVED: usize = 5_000;
/// Most documents looked through for ones to remove.
const MAX_KEYS: usize = 100_000;

/// The document of one vulnerability.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EstateRecord {
    /// Some asset runs an affected product.
    pub product_run: bool,
    /// Assets running an affected version or reported by the scanner.
    pub exposed_assets: u64,
    /// Of those, the ones reachable from the internet.
    pub internet_facing_assets: u64,
    /// When the pass wrote it.
    pub as_of: Timestamp,
}

/// What one pass did.
#[derive(Debug, Default)]
pub struct EstatePass {
    /// The import taken now, if it was.
    pub imported: Option<ImportReport>,
    /// Documents written for the alert stage.
    pub published: usize,
}

/// Refreshes an [`AssetInventory`] and publishes what it says.
pub struct InventoryRefresher {
    inventory: Arc<AssetInventory>,
    docs: Option<Arc<dyn ActorStateStore>>,
    env: Arc<dyn Env>,
}

impl InventoryRefresher {
    /// `docs` is the store the workers read; without it only the console is fed.
    pub fn new(
        inventory: Arc<AssetInventory>,
        docs: Option<Arc<dyn ActorStateStore>>,
        env: Arc<dyn Env>,
    ) -> Self {
        Self {
            inventory,
            docs,
            env,
        }
    }

    /// Every vulnerability to answer for, with what it affects: the catalogue's, the ones
    /// seen (products their events name) and the scanner's. The flag says it was seen.
    async fn vulnerabilities(
        &self,
        state: &AppState,
        catalogue: &VulnCatalogue,
    ) -> BTreeMap<String, (Vec<AffectedProduct>, bool)> {
        let mut out: BTreeMap<String, (Vec<AffectedProduct>, bool)> = catalogue
            .all()
            .map(|(vuln, f)| (vuln.to_owned(), (f.affected.clone(), false)))
            .collect();
        if let Some(stats) = state.port::<dyn ExploitStats>() {
            let mut query = ListQuery::all(exploit_fields(), MAX_OBSERVED);
            match SortSpec::parse("-last_seen", exploit_fields()) {
                Ok(sort) => query.sort = sort,
                Err(e) => tracing::error!(error = ?e, "exploit sort"),
            }
            match stats.list(&query).await {
                Ok(page) => {
                    for seen in page.items {
                        let (affected, observed) = out.entry(seen.vuln.to_uppercase()).or_default();
                        *observed = true;
                        for product in seen.products {
                            if !affected
                                .iter()
                                .any(|a| a.product.eq_ignore_ascii_case(&product))
                            {
                                affected.push(AffectedProduct {
                                    product,
                                    vendor: None,
                                    ranges: Vec::new(),
                                });
                            }
                        }
                    }
                }
                Err(e) => tracing::warn!(error = %e, "vulnerabilities seen unavailable"),
            }
        }
        for vuln in self.inventory.scanner_vulns() {
            out.entry(vuln).or_default();
        }
        out
    }

    async fn publish(&self, state: &AppState, docs: &dyn ActorStateStore) -> Result<usize, String> {
        // Nothing fresh: what was written expires by itself.
        let Some(ttl) = self.inventory.valid_for() else {
            return Ok(0);
        };
        let ttl = ttl.max(Duration::from_secs(1));
        let as_of = Timestamp::now(self.env.as_ref());
        let catalogue = match state.port::<dyn ProfileRegistry>() {
            Some(r) => VulnCatalogue::load(r.as_ref()).await,
            None => VulnCatalogue::default(),
        };
        let stats = state.port::<dyn ExploitStats>();
        let mut written = BTreeSet::new();
        let mut failed = None;
        for (vuln, (mut affected, observed)) in self.vulnerabilities(state, &catalogue).await {
            // For what may run here, the ranges the vulnerability page correlates with.
            if observed
                && self.inventory.concerns(&vuln, &affected)
                && let Some(stats) = &stats
            {
                match stats.get(&vuln).await {
                    Ok(Some(mut detail)) => {
                        catalogue.enrich_detail(&mut detail);
                        affected = detail.affected;
                    }
                    Ok(None) => {}
                    Err(e) => {
                        failed.get_or_insert(e.to_string());
                        continue;
                    }
                }
            }
            let Some(e) = self.inventory.estate(&vuln, &affected).await else {
                continue;
            };
            let record = EstateRecord {
                product_run: e.product_run,
                exposed_assets: e.exposed_assets,
                internet_facing_assets: e.internet_facing_assets,
                as_of,
            };
            let value = serde_json::to_vec(&record).map_err(|e| e.to_string())?;
            match docs
                .put(ESTATE_NAMESPACE, &vuln, value.into(), Some(ttl))
                .await
            {
                Ok(()) => {
                    written.insert(vuln);
                }
                Err(e) => {
                    failed.get_or_insert(e.to_string());
                }
            }
        }
        if let Some(e) = failed {
            return Err(e);
        }
        // What the inventory no longer answers for is withdrawn.
        for key in docs
            .keys(ESTATE_NAMESPACE, MAX_KEYS)
            .await
            .map_err(|e| e.to_string())?
        {
            if !written.contains(&key) {
                docs.delete(ESTATE_NAMESPACE, &key)
                    .await
                    .map_err(|e| e.to_string())?;
            }
        }
        Ok(written.len())
    }

    /// Imports the export and publishes the severity input. A failure is logged: the previous
    /// import serves until it ages out.
    pub async fn pass(&self, state: &AppState) -> EstatePass {
        let mut out = EstatePass::default();
        match self.inventory.refresh().await {
            Ok(r) => {
                tracing::info!(
                    assets = r.assets,
                    aged_out = r.aged_out,
                    mapped = r.mapped,
                    unmapped = r.unmapped,
                    findings = r.findings,
                    "asset inventory imported"
                );
                out.imported = Some(r);
            }
            Err(e) => tracing::warn!(error = %e, "asset inventory not imported"),
        }
        if let Some(docs) = &self.docs {
            match self.publish(state, docs.as_ref()).await {
                Ok(n) => out.published = n,
                Err(e) => tracing::warn!(error = %e, "severity input not published"),
            }
        }
        out
    }

    /// A pass every `every`, until `stop`.
    pub async fn run(
        self: Arc<Self>,
        state: AppState,
        every: Duration,
        stop: impl Future<Output = ()> + Send,
    ) {
        let work = async {
            loop {
                self.pass(&state).await;
                tokio::time::sleep(every).await;
            }
        };
        tokio::select! {
            () = stop => {}
            () = work => {}
        }
    }
}
