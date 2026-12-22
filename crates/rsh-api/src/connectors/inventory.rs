//! The asset inventory behind exposure correlation: an export of the organisation's assets
//! (from the attack-surface platform, the asset database or the vulnerability scanner, mapped
//! to the schema below), read from a file or an HTTPS endpoint, refreshed and aged out.
//!
//! # Export document (JSON)
//!
//! ```json
//! {
//!   "generated_at": "2026-05-01T06:00:00Z",
//!   "assets": [
//!     { "id": "a1", "source": "inventory", "hostname": "intranet", "addresses": ["10.0.0.5"],
//!       "owner": "web team", "business_unit": "retail", "internet_facing": false,
//!       "last_seen": "2026-05-01T05:00:00Z", "decoy": false,
//!       "software": [ { "name": "as the export names it", "vendor": "…", "version": "…" } ] }
//!   ],
//!   "findings": [ { "asset_id": "a1", "vuln": "CVE-…" } ]
//! }
//! ```
//!
//! `source` is `attack_surface`, `inventory` or `scanner`; the same `id` may appear once per
//! source and the entries are merged. `findings` is what the scanner reports (leave the member
//! out when there is no scanner: an empty list says the scanner found nothing). A finding must
//! name a listed asset. Unknown members are refused.
//!
//! # Product names
//!
//! No product name is guessed. The operator's mapping file says which names of the export are
//! which product of the profile catalogue (the names a vulnerability page lists):
//!
//! ```yaml
//! products:
//!   - name: "name in the export"       # compared without case
//!     vendor: "vendor in the export"   # optional: only software of this vendor
//!     product: "name in the catalogue"
//!     as_vendor: "vendor in the catalogue"   # optional
//! ```
//!
//! Software the file does not map is never matched (it is counted in the import report).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::Read;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::RwLock;
use rsh_base::{BoxFuture, Env};
use rsh_core::Timestamp;
use serde::Deserialize;

use super::http::ConnectorHttp;
use crate::modules::exploits::exposure::{
    ExposureCorrelator, ExposureFindings, ExposureQuery, InventoryEntry, MemoryExposure,
    ScannerFinding,
};
use crate::modules::exploits::model::{
    AffectedProduct, ExposureMatch, ExposureSource, SourceStatus,
};
use crate::store::StoreError;

/// Most assets an export may list.
pub const MAX_ASSETS: usize = 200_000;
/// Most software entries of one asset.
const MAX_SOFTWARE: usize = 1_000;
/// Most addresses of one asset.
const MAX_ADDRESSES: usize = 64;
/// Most scanner findings.
const MAX_FINDINGS: usize = 1_000_000;
/// Longest name, identifier or version, characters.
const MAX_STRING: usize = 256;
/// Most mapping lines.
const MAX_MAPPINGS: usize = 10_000;
/// Most inventory entries held (assets × mapped software).
const MAX_ENTRIES: usize = 1_000_000;
/// How far ahead of the clock an export may be dated.
const CLOCK_SKEW: Duration = Duration::from_secs(3600);

/// Where the export is read from.
pub enum InventorySource {
    /// A file, replaced by whatever produces the export.
    File(PathBuf),
    /// An HTTPS endpoint answering the document.
    Https {
        /// The operator's URL.
        url: String,
        /// The client (trust anchors and credential).
        client: ConnectorHttp,
    },
}

/// One line of the mapping file.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MappingLine {
    name: String,
    #[serde(default)]
    vendor: Option<String>,
    product: String,
    #[serde(default)]
    as_vendor: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MappingFile {
    products: Vec<MappingLine>,
}

/// The operator's product mapping.
#[derive(Clone, Debug, Default)]
pub struct ProductMapping {
    // (name, vendor) in lower case; `None` matches any vendor.
    by_name: HashMap<(String, Option<String>), (String, Option<String>)>,
    products: HashSet<String>,
}

fn lower(s: &str) -> String {
    s.trim().to_lowercase()
}

fn good(s: &str) -> bool {
    !s.trim().is_empty() && s.chars().count() <= MAX_STRING && !s.chars().any(char::is_control)
}

impl ProductMapping {
    /// Reads the mapping file.
    pub fn parse(yaml: &str) -> Result<Self, String> {
        let file: MappingFile = serde_yaml_ng::from_str(yaml).map_err(|e| e.to_string())?;
        if file.products.is_empty() {
            return Err("`products` is empty: nothing would ever match".into());
        }
        if file.products.len() > MAX_MAPPINGS {
            return Err(format!("more than {MAX_MAPPINGS} lines"));
        }
        let mut out = Self::default();
        for (i, l) in file.products.into_iter().enumerate() {
            let line = i.saturating_add(1);
            if !good(&l.name)
                || !good(&l.product)
                || !l.vendor.as_deref().is_none_or(good)
                || !l.as_vendor.as_deref().is_none_or(good)
            {
                return Err(format!(
                    "line {line}: empty, too long or with control characters"
                ));
            }
            let key = (lower(&l.name), l.vendor.as_deref().map(lower));
            out.products.insert(lower(&l.product));
            let value = (l.product.trim().to_owned(), l.as_vendor);
            if out.by_name.insert(key, value).is_some() {
                return Err(format!(
                    "line {line}: the same name and vendor are mapped twice"
                ));
            }
        }
        Ok(out)
    }

    fn map(&self, name: &str, vendor: Option<&str>) -> Option<&(String, Option<String>)> {
        let name = lower(name);
        vendor
            .and_then(|v| self.by_name.get(&(name.clone(), Some(lower(v)))))
            .or_else(|| self.by_name.get(&(name, None)))
    }

    /// Whether the operator mapped something to this catalogue product: the inventory would
    /// then name it where it runs.
    pub fn covers(&self, product: &str) -> bool {
        self.products.contains(&lower(product))
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    generated_at: Timestamp,
    assets: Vec<Asset>,
    #[serde(default)]
    findings: Option<Vec<ScannerFinding>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Asset {
    id: String,
    source: ExposureSource,
    #[serde(default)]
    hostname: Option<String>,
    #[serde(default)]
    addresses: Vec<IpAddr>,
    #[serde(default)]
    owner: Option<String>,
    #[serde(default)]
    business_unit: Option<String>,
    #[serde(default)]
    internet_facing: Option<bool>,
    #[serde(default)]
    last_seen: Option<Timestamp>,
    #[serde(default)]
    decoy: bool,
    #[serde(default)]
    software: Vec<Software>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Software {
    name: String,
    #[serde(default)]
    vendor: Option<String>,
    #[serde(default)]
    version: Option<String>,
}

/// Why an import was not taken. Says nothing of the content.
#[derive(Debug, thiserror::Error)]
pub enum ImportError {
    /// The export could not be read.
    #[error("cannot read the export: {0}")]
    Read(String),
    /// The export does not follow the schema or a bound.
    #[error("export refused: {0}")]
    Invalid(String),
}

/// What an import held.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImportReport {
    /// Asset records taken (one per asset and source).
    pub assets: usize,
    /// Records dropped because the source saw them too long ago.
    pub aged_out: usize,
    /// Software entries the mapping names.
    pub mapped: usize,
    /// Software entries it does not name.
    pub unmapped: usize,
    /// Scanner findings.
    pub findings: usize,
}

/// One import, ready to be queried.
struct Snapshot {
    exposure: MemoryExposure,
    generated_at: Timestamp,
    available: BTreeSet<ExposureSource>,
    // Lower-case catalogue names of the mapped software present.
    products: HashSet<String>,
    // Upper-case vulnerabilities the scanner reports.
    findings: BTreeSet<String>,
}

fn check_asset(a: &Asset) -> bool {
    good(&a.id)
        && [&a.hostname, &a.owner, &a.business_unit]
            .iter()
            .all(|s| s.as_deref().is_none_or(good))
        && a.addresses.len() <= MAX_ADDRESSES
        && a.software.len() <= MAX_SOFTWARE
        && a.software.iter().all(|s| {
            good(&s.name)
                && s.vendor.as_deref().is_none_or(good)
                && s.version.as_deref().is_none_or(good)
        })
}

fn build(
    bytes: &[u8],
    mapping: &ProductMapping,
    now: Timestamp,
    max_age: Duration,
) -> Result<(Snapshot, ImportReport), ImportError> {
    let invalid = |m: &str| ImportError::Invalid(m.to_owned());
    let doc: Document = serde_json::from_slice(bytes).map_err(|e| {
        // serde names the offending value: only the position is safe to log.
        ImportError::Invalid(format!(
            "not the documented document (line {}, column {})",
            e.line(),
            e.column()
        ))
    })?;
    if doc
        .generated_at
        .duration_since(now)
        .is_some_and(|d| d > CLOCK_SKEW)
    {
        return Err(invalid("`generated_at` is in the future"));
    }
    if doc.assets.len() > MAX_ASSETS {
        return Err(invalid("too many assets"));
    }
    if doc
        .findings
        .as_ref()
        .is_some_and(|f| f.len() > MAX_FINDINGS)
    {
        return Err(invalid("too many findings"));
    }
    if !doc.assets.iter().all(check_asset) {
        return Err(invalid(
            "an asset has an empty, oversized or control-character value, or too many entries",
        ));
    }
    let listed: HashSet<&str> = doc.assets.iter().map(|a| a.id.as_str()).collect();
    if doc
        .findings
        .iter()
        .flatten()
        .any(|f| !good(&f.vuln) || !listed.contains(f.asset_id.as_str()))
    {
        return Err(invalid(
            "a finding names no listed asset or no vulnerability",
        ));
    }
    let oldest = now.checked_sub(max_age).unwrap_or(Timestamp::UNIX_EPOCH);
    let mut report = ImportReport::default();
    let mut entries = Vec::new();
    let mut available = BTreeSet::new();
    let mut products = HashSet::new();
    let mut kept = HashSet::new();
    for a in &doc.assets {
        available.insert(a.source);
        if a.last_seen.is_some_and(|t| t < oldest) {
            report.aged_out = report.aged_out.saturating_add(1);
            continue;
        }
        report.assets = report.assets.saturating_add(1);
        kept.insert(a.id.as_str());
        let entry =
            |product: String, vendor: Option<String>, version: Option<String>| InventoryEntry {
                asset_id: a.id.clone(),
                source: a.source,
                hostname: a.hostname.clone(),
                addresses: a.addresses.clone(),
                product,
                vendor,
                version,
                owner: a.owner.clone(),
                business_unit: a.business_unit.clone(),
                internet_facing: a.internet_facing,
                last_seen: a.last_seen,
                decoy: a.decoy,
            };
        let before = entries.len();
        let mut other = None;
        for s in &a.software {
            match mapping.map(&s.name, s.vendor.as_deref()) {
                Some((product, vendor)) => {
                    report.mapped = report.mapped.saturating_add(1);
                    if !a.decoy {
                        products.insert(lower(product));
                    }
                    entries.push(entry(product.clone(), vendor.clone(), s.version.clone()));
                }
                None => {
                    report.unmapped = report.unmapped.saturating_add(1);
                    other.get_or_insert(s);
                }
            }
        }
        // An asset still has to be known when nothing on it is mapped: the scanner may report
        // a flaw on it, and a decoy tag must hold.
        if entries.len() == before {
            entries.push(match other {
                Some(s) => entry(format!("(unmapped) {}", s.name), None, s.version.clone()),
                None => entry("(not reported)".to_owned(), None, None),
            });
        }
        if entries.len() > MAX_ENTRIES {
            return Err(invalid("too many software entries"));
        }
    }
    let mut findings = BTreeSet::new();
    let scanner = doc.findings.is_some();
    let reported: Vec<ScannerFinding> = doc
        .findings
        .iter()
        .flatten()
        .filter(|f| kept.contains(f.asset_id.as_str()))
        .cloned()
        .collect();
    for f in &reported {
        findings.insert(f.vuln.to_uppercase());
    }
    report.findings = reported.len();
    if scanner {
        available.insert(ExposureSource::Scanner);
    }
    let exposure = MemoryExposure::new(MAX_ENTRIES);
    exposure
        .add_entries(entries)
        .and_then(|()| exposure.add_findings(reported))
        .map_err(|_| invalid("too many entries"))?;
    for source in ExposureSource::ALL {
        if available.contains(source) {
            exposure.set_as_of(*source, doc.generated_at);
        } else {
            exposure.set_unavailable(*source, true);
        }
    }
    Ok((
        Snapshot {
            exposure,
            generated_at: doc.generated_at,
            available,
            products,
            findings,
        },
        report,
    ))
}

/// What the inventory says about one vulnerability, for alert severity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Estate {
    /// Some asset runs an affected product, whatever its version.
    pub product_run: bool,
    /// Assets running an affected version or reported by the scanner.
    pub exposed_assets: u64,
    /// Of those, the ones reachable from the internet.
    pub internet_facing_assets: u64,
}

/// The imported inventory: an [`ExposureCorrelator`] over the last export taken.
pub struct AssetInventory {
    source: InventorySource,
    mapping: ProductMapping,
    max_age: Duration,
    max_bytes: usize,
    env: Arc<dyn Env>,
    current: RwLock<Option<Arc<Snapshot>>>,
}

impl AssetInventory {
    /// An inventory with nothing imported yet ([`AssetInventory::refresh`]). An export, and
    /// an asset its source last saw, older than `max_age` no longer count.
    pub fn new(
        source: InventorySource,
        mapping: ProductMapping,
        max_age: Duration,
        max_bytes: usize,
        env: Arc<dyn Env>,
    ) -> Self {
        Self {
            source,
            mapping,
            max_age,
            max_bytes,
            env,
            current: RwLock::new(None),
        }
    }

    async fn read(&self) -> Result<Vec<u8>, ImportError> {
        match &self.source {
            InventorySource::File(path) => {
                let (path, max) = (path.clone(), self.max_bytes);
                tokio::task::spawn_blocking(move || {
                    let file = std::fs::File::open(path).map_err(|e| e.kind().to_string())?;
                    let mut out = Vec::new();
                    file.take(u64::try_from(max).unwrap_or(u64::MAX).saturating_add(1))
                        .read_to_end(&mut out)
                        .map_err(|e| e.kind().to_string())?;
                    if out.len() > max {
                        return Err(format!("larger than {max} bytes"));
                    }
                    Ok(out)
                })
                .await
                .map_err(|e| ImportError::Read(e.to_string()))?
                .map_err(ImportError::Read)
            }
            InventorySource::Https { url, client } => client
                .get(url, self.max_bytes)
                .await
                .map(|b| b.to_vec())
                .map_err(|e| ImportError::Read(e.to_string())),
        }
    }

    /// Reads the export and replaces what was imported. On failure the previous import stays
    /// until it ages out.
    pub async fn refresh(&self) -> Result<ImportReport, ImportError> {
        let bytes = self.read().await?;
        let (mapping, max_age) = (self.mapping.clone(), self.max_age);
        let now = Timestamp::now(self.env.as_ref());
        let (snapshot, report) =
            tokio::task::spawn_blocking(move || build(&bytes, &mapping, now, max_age))
                .await
                .map_err(|e| ImportError::Read(e.to_string()))??;
        *self.current.write() = Some(Arc::new(snapshot));
        Ok(report)
    }

    /// The import in force: none when nothing was ever taken or it is older than `max_age`.
    fn fresh(&self) -> Option<Arc<Snapshot>> {
        let s = self.current.read().clone()?;
        let now = Timestamp::now(self.env.as_ref());
        now.duration_since(s.generated_at)
            .is_none_or(|age| age <= self.max_age)
            .then_some(s)
    }

    /// How long the import in force remains usable.
    pub fn valid_for(&self) -> Option<Duration> {
        let s = self.fresh()?;
        let end = s.generated_at.checked_add(self.max_age)?;
        end.duration_since(Timestamp::now(self.env.as_ref()))
    }

    /// Upper-case vulnerabilities the scanner reports.
    pub fn scanner_vulns(&self) -> Vec<String> {
        self.fresh()
            .map(|s| s.findings.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Whether something here may be concerned: an affected product runs, or the scanner
    /// reports the flaw.
    pub fn concerns(&self, vuln: &str, affected: &[AffectedProduct]) -> bool {
        self.fresh().is_some_and(|s| {
            s.findings.contains(&vuln.to_uppercase())
                || affected
                    .iter()
                    .any(|a| s.products.contains(&lower(&a.product)))
        })
    }

    /// What the inventory in force says of a vulnerability affecting `affected`, or `None`
    /// when it cannot say: nothing fresh is imported, or nothing runs it and the mapping
    /// does not cover every affected product (so it might run under another name).
    pub async fn estate(&self, vuln: &str, affected: &[AffectedProduct]) -> Option<Estate> {
        let s = self.fresh()?;
        let vuln = vuln.to_uppercase();
        let present = affected
            .iter()
            .any(|a| s.products.contains(&lower(&a.product)));
        let nothing = Estate {
            product_run: false,
            exposed_assets: 0,
            internet_facing_assets: 0,
        };
        let covered =
            !affected.is_empty() && affected.iter().all(|a| self.mapping.covers(&a.product));
        if !present && !s.findings.contains(&vuln) {
            return covered.then_some(nothing);
        }
        let assets = s
            .exposure
            .correlate(&ExposureQuery {
                vuln,
                affected: affected.to_vec(),
                limit: usize::MAX,
            })
            .await
            .ok()?
            .assets;
        let mut exposed = 0u64;
        let mut internet = 0u64;
        for a in &assets {
            if a.assessment != ExposureMatch::VersionUnknown {
                exposed = exposed.saturating_add(1);
                if a.internet_facing == Some(true) {
                    internet = internet.saturating_add(1);
                }
            }
        }
        // Some version of the product, or a finding: the organisation runs it.
        let run = present || !assets.is_empty();
        if !run {
            return covered.then_some(nothing);
        }
        Some(Estate {
            product_run: run,
            exposed_assets: exposed,
            internet_facing_assets: internet,
        })
    }
}

impl ExposureCorrelator for AssetInventory {
    fn correlate<'a>(
        &'a self,
        query: &'a ExposureQuery,
    ) -> BoxFuture<'a, Result<ExposureFindings, StoreError>> {
        Box::pin(async move {
            match self.fresh() {
                Some(s) => s.exposure.correlate(query).await,
                // Nothing to answer from: no source is available, which is not "no exposure".
                None => {
                    let last = self.current.read().clone();
                    Ok(ExposureFindings {
                        assets: Vec::new(),
                        sources: ExposureSource::ALL
                            .iter()
                            .map(|source| SourceStatus {
                                source: *source,
                                available: false,
                                as_of: last
                                    .as_ref()
                                    .filter(|s| s.available.contains(source))
                                    .map(|s| s.generated_at),
                            })
                            .collect(),
                        truncated: false,
                    })
                }
            }
        })
    }
}
