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

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::Read;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::RwLock;
use rsh_base::{BoxFuture, Env};
use rsh_core::Timestamp;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::http::ConnectorHttp;
use crate::modules::exploits::exposure::{
    AssetFacts, ExposureCorrelator, ExposureFindings, ExposureQuery, MemoryExposure,
    ScannerFinding, Software,
};
use crate::modules::exploits::model::{
    AffectedProduct, ExposureMatch, ExposureSource, SourceStatus,
};
use crate::store::StoreError;

/// Most assets an export may list.
pub const MAX_ASSETS: usize = 200_000;
/// Most software entries of one asset.
pub(crate) const MAX_SOFTWARE: usize = 1_000;
/// Most addresses of one asset.
pub(crate) const MAX_ADDRESSES: usize = 64;
/// Most scanner findings.
pub(crate) const MAX_FINDINGS: usize = 1_000_000;
/// Longest name, identifier or version, characters.
const MAX_STRING: usize = 256;
/// Most mapping lines.
const MAX_MAPPINGS: usize = 10_000;
/// Most inventory entries held (assets × mapped software).
pub(crate) const MAX_ENTRIES: usize = 1_000_000;
/// Most memory the entries held may take, estimated bytes ([`weigh`]).
pub(crate) const MAX_HELD_BYTES: usize = 512 << 20;
/// What one asset record takes besides its texts and addresses.
const ASSET_BYTES: usize = 256;
/// What one software entry takes besides its texts.
const SOFTWARE_BYTES: usize = 128;
/// What one scanner finding takes besides its texts.
const FINDING_BYTES: usize = 128;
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

/// One line of the product mapping: software the export names, and the catalogue product it is.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MappingLine {
    /// Name in the export (compared without case).
    pub name: String,
    /// Only software of this vendor in the export.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor: Option<String>,
    /// Name in the profile catalogue.
    pub product: String,
    /// Vendor in the catalogue.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub as_vendor: Option<String>,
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
        Self::from_lines(file.products)
    }

    /// The mapping of `lines` (empty: nothing matches).
    pub fn from_lines(lines: Vec<MappingLine>) -> Result<Self, String> {
        if lines.len() > MAX_MAPPINGS {
            return Err(format!("more than {MAX_MAPPINGS} lines"));
        }
        let mut out = Self::default();
        for (i, l) in lines.into_iter().enumerate() {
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

/// The export document.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InventoryDocument {
    /// When the export was made.
    pub generated_at: Timestamp,
    /// Asset records (one per asset and source).
    pub assets: Vec<InventoryAsset>,
    /// What the scanner reports (absent: there is no scanner).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub findings: Option<Vec<ScannerFinding>>,
}

/// One asset as one source reports it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InventoryAsset {
    /// Asset identifier shared by the sources.
    pub id: String,
    /// Source reporting it.
    pub source: ExposureSource,
    /// Host name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    /// Addresses (at most 64).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addresses: Vec<IpAddr>,
    /// Owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    /// Business unit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub business_unit: Option<String>,
    /// Reachable from the internet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub internet_facing: Option<bool>,
    /// Last seen by the source.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<Timestamp>,
    /// Declared as a decoy (never reported as exposure).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub decoy: bool,
    /// Software it runs (at most 1000).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub software: Vec<InventorySoftware>,
}

/// Software of an asset, as the export names it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InventorySoftware {
    /// Name.
    pub name: String,
    /// Vendor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor: Option<String>,
    /// Version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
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

fn check_asset(a: &InventoryAsset) -> bool {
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

/// Checks `doc` against the bounds of the schema. `now` bounds how far ahead it may be dated.
pub(crate) fn validate(doc: &InventoryDocument, now: Timestamp) -> Result<(), ImportError> {
    let invalid = |m: &str| ImportError::Invalid(m.to_owned());
    // Compared as instants: a difference too long for a `Duration` is no answer.
    if doc.generated_at > now.checked_add(CLOCK_SKEW).unwrap_or(now) {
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
    Ok(())
}

/// What a document would take the correlator: at most this many entries, scanner findings and
/// estimated bytes, under any product mapping.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Weight {
    pub(crate) entries: u64,
    pub(crate) findings: u64,
    pub(crate) bytes: u64,
}

fn len(s: &Option<String>) -> usize {
    s.as_deref().map_or(0, str::len)
}

fn asset_bytes(a: &InventoryAsset) -> usize {
    ASSET_BYTES
        .saturating_add(a.id.len())
        .saturating_add(len(&a.hostname))
        .saturating_add(len(&a.owner))
        .saturating_add(len(&a.business_unit))
        .saturating_add(a.addresses.len().saturating_mul(size_of::<IpAddr>()))
}

fn software_bytes(s: Option<&InventorySoftware>) -> usize {
    SOFTWARE_BYTES.saturating_add(s.map_or(0, |s| {
        s.name
            .len()
            .saturating_add(len(&s.vendor))
            .saturating_add(len(&s.version))
    }))
}

/// The [`Weight`] of `assets` and `findings`.
pub(crate) fn weigh(assets: &[InventoryAsset], findings: &[ScannerFinding]) -> Weight {
    let mut entries = 0usize;
    let mut bytes = 0usize;
    for f in findings {
        bytes = bytes
            .saturating_add(FINDING_BYTES)
            .saturating_add(f.asset_id.len())
            .saturating_add(f.vuln.len());
    }
    for a in assets {
        // An asset with no software still has one entry.
        entries = entries.saturating_add(a.software.len().max(1));
        bytes = bytes.saturating_add(asset_bytes(a));
        if a.software.is_empty() {
            bytes = bytes.saturating_add(software_bytes(None));
        }
        for s in &a.software {
            bytes = bytes.saturating_add(software_bytes(Some(s)));
        }
    }
    Weight {
        entries: entries as u64,
        findings: findings.len() as u64,
        bytes: bytes as u64,
    }
}

/// Collects the entries of one or more validated documents under a mapping.
#[derive(Default)]
pub(crate) struct Collector {
    entries: Vec<Software>,
    /// Estimated bytes of `entries`.
    bytes: usize,
    /// Product and vendor names, each kept once.
    names: HashSet<Arc<str>>,
    findings: Vec<ScannerFinding>,
    available: BTreeSet<ExposureSource>,
    as_of: BTreeMap<ExposureSource, Timestamp>,
    products: HashSet<String>,
    report: ImportReport,
    /// Distinct names (and vendors) of software the mapping does not name.
    unmapped: BTreeSet<(String, Option<String>)>,
}

/// Most distinct unmapped names a [`Collector`] keeps.
const MAX_UNMAPPED_NAMES: usize = 100;

impl Collector {
    /// Adds the records of a document generated at `generated_at`. An asset last seen before
    /// `oldest` is left out.
    pub(crate) fn add(
        &mut self,
        generated_at: Timestamp,
        assets: &[InventoryAsset],
        findings: Option<&[ScannerFinding]>,
        mapping: &ProductMapping,
        oldest: Timestamp,
    ) -> Result<(), ImportError> {
        let invalid = |m: &str| ImportError::Invalid(m.to_owned());
        let mut kept = HashSet::new();
        for a in assets {
            self.seen(a.source, generated_at);
            if a.last_seen.is_some_and(|t| t < oldest) {
                self.report.aged_out = self.report.aged_out.saturating_add(1);
                continue;
            }
            self.report.assets = self.report.assets.saturating_add(1);
            kept.insert(a.id.as_str());
            let asset = Arc::new(AssetFacts {
                asset_id: a.id.clone(),
                source: a.source,
                hostname: a.hostname.clone(),
                addresses: a.addresses.clone(),
                owner: a.owner.clone(),
                business_unit: a.business_unit.clone(),
                internet_facing: a.internet_facing,
                last_seen: a.last_seen,
                decoy: a.decoy,
            });
            self.bytes = self.bytes.saturating_add(asset_bytes(a));
            let before = self.entries.len();
            let mut other = None;
            for s in &a.software {
                match mapping.map(&s.name, s.vendor.as_deref()) {
                    Some((product, vendor)) => {
                        self.report.mapped = self.report.mapped.saturating_add(1);
                        if !a.decoy {
                            self.products.insert(lower(product));
                        }
                        self.push(&asset, product, vendor.as_deref(), Some(s));
                    }
                    None => {
                        self.report.unmapped = self.report.unmapped.saturating_add(1);
                        if self.unmapped.len() < MAX_UNMAPPED_NAMES {
                            self.unmapped.insert((s.name.clone(), s.vendor.clone()));
                        }
                        other.get_or_insert(s);
                    }
                }
            }
            // An asset still has to be known when nothing on it is mapped: the scanner may
            // report a flaw on it, and a decoy tag must hold.
            if self.entries.len() == before {
                match other {
                    Some(s) => self.push(&asset, &format!("(unmapped) {}", s.name), None, Some(s)),
                    None => self.push(&asset, "(not reported)", None, None),
                }
            }
            if self.entries.len() > MAX_ENTRIES {
                return Err(invalid("too many software entries"));
            }
            if self.bytes > MAX_HELD_BYTES {
                return Err(invalid("too much data in the software entries"));
            }
        }
        if let Some(findings) = findings {
            self.seen(ExposureSource::Scanner, generated_at);
            for f in findings {
                if kept.contains(f.asset_id.as_str()) {
                    self.findings.push(f.clone());
                    self.report.findings = self.report.findings.saturating_add(1);
                }
            }
            if self.findings.len() > MAX_FINDINGS {
                return Err(invalid("too many findings"));
            }
        }
        Ok(())
    }

    fn name(&mut self, text: &str) -> Arc<str> {
        match self.names.get(text) {
            Some(n) => n.clone(),
            None => {
                let n: Arc<str> = text.into();
                self.names.insert(n.clone());
                n
            }
        }
    }

    fn push(
        &mut self,
        asset: &Arc<AssetFacts>,
        product: &str,
        vendor: Option<&str>,
        software: Option<&InventorySoftware>,
    ) {
        let entry = Software {
            asset: asset.clone(),
            product: self.name(product),
            vendor: vendor.map(|v| self.name(v)),
            version: software.and_then(|s| s.version.clone()),
        };
        self.bytes = self.bytes.saturating_add(software_bytes(software));
        self.entries.push(entry);
    }

    fn seen(&mut self, source: ExposureSource, at: Timestamp) {
        self.available.insert(source);
        let e = self.as_of.entry(source).or_insert(at);
        *e = (*e).max(at);
    }

    /// What was counted, the names the mapping does not name, and the correlator holding it.
    pub(crate) fn finish(self) -> Result<Collected, ImportError> {
        let findings: BTreeSet<String> = self
            .findings
            .iter()
            .map(|f| f.vuln.to_uppercase())
            .collect();
        let exposure = MemoryExposure::new(MAX_ENTRIES);
        exposure
            .add_software(self.entries)
            .and_then(|()| exposure.add_findings(self.findings))
            .map_err(|_| ImportError::Invalid("too many entries".into()))?;
        for source in ExposureSource::ALL {
            match self.as_of.get(source) {
                Some(at) => exposure.set_as_of(*source, *at),
                None => exposure.set_unavailable(*source, true),
            }
        }
        Ok(Collected {
            exposure,
            available: self.available,
            products: self.products,
            findings,
            report: self.report,
            unmapped: self.unmapped.into_iter().collect(),
        })
    }
}

/// What a [`Collector`] made of its documents.
pub(crate) struct Collected {
    pub(crate) exposure: MemoryExposure,
    pub(crate) available: BTreeSet<ExposureSource>,
    // Lower-case catalogue names of the mapped software present.
    pub(crate) products: HashSet<String>,
    // Upper-case vulnerabilities the scanner reports.
    pub(crate) findings: BTreeSet<String>,
    pub(crate) report: ImportReport,
    pub(crate) unmapped: Vec<(String, Option<String>)>,
}

fn build(
    bytes: &[u8],
    mapping: &ProductMapping,
    now: Timestamp,
    max_age: Duration,
) -> Result<(Snapshot, ImportReport), ImportError> {
    let doc: InventoryDocument = serde_json::from_slice(bytes).map_err(|e| {
        // serde names the offending value: only the position is safe to log.
        ImportError::Invalid(format!(
            "not the documented document (line {}, column {})",
            e.line(),
            e.column()
        ))
    })?;
    validate(&doc, now)?;
    let oldest = now.checked_sub(max_age).unwrap_or(Timestamp::UNIX_EPOCH);
    let mut collector = Collector::default();
    collector.add(
        doc.generated_at,
        &doc.assets,
        doc.findings.as_deref(),
        mapping,
        oldest,
    )?;
    let c = collector.finish()?;
    Ok((
        Snapshot {
            exposure: c.exposure,
            generated_at: doc.generated_at,
            available: c.available,
            products: c.products,
            findings: c.findings,
        },
        c.report,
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
        let oldest = Timestamp::now(self.env.as_ref())
            .checked_sub(self.max_age)
            .unwrap_or(Timestamp::UNIX_EPOCH);
        (s.generated_at >= oldest).then_some(s)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_entries_of_an_asset_share_it_and_the_names() {
        let asset = |id: &str| InventoryAsset {
            id: id.into(),
            source: ExposureSource::Inventory,
            hostname: Some("h".repeat(200)),
            addresses: (0..64u8).map(|i| IpAddr::from([10, 0, 0, i])).collect(),
            owner: Some("o".repeat(200)),
            business_unit: None,
            internet_facing: None,
            last_seen: None,
            decoy: false,
            software: (0..100)
                .map(|i| InventorySoftware {
                    name: if i % 10 == 0 {
                        "other".into()
                    } else {
                        "exgw".into()
                    },
                    vendor: None,
                    version: Some(format!("9.{i}")),
                })
                .collect(),
        };
        let assets = [asset("a1"), asset("a2")];
        let mapping = ProductMapping::parse("products:\n  - name: exgw\n    product: Gate\n")
            .expect("mapping");
        let at = Timestamp::UNIX_EPOCH;
        let mut c = Collector::default();
        c.add(at, &assets, None, &mapping, at).expect("added");
        assert_eq!(c.entries.len(), 180);
        let of = |id: &str| -> Vec<&Software> {
            c.entries
                .iter()
                .filter(|e| e.asset.asset_id == id)
                .collect()
        };
        for id in ["a1", "a2"] {
            let entries = of(id);
            assert!(
                entries
                    .iter()
                    .all(|e| Arc::ptr_eq(&e.asset, &entries[0].asset))
            );
        }
        assert!(
            c.entries
                .iter()
                .all(|e| Arc::ptr_eq(&e.product, &c.entries[0].product))
        );
        // What an upload is refused on is never less than what is then held.
        let weight = weigh(&assets, &[]);
        assert_eq!(weight.entries, 200);
        assert_eq!(weight.findings, 0);
        // Findings are counted and take their part of the estimate.
        let finding = ScannerFinding {
            asset_id: "a1".into(),
            vuln: "CVE-2099-0001".into(),
        };
        let with = weigh(&assets, &[finding.clone(), finding]);
        assert_eq!((with.entries, with.findings), (200, 2));
        assert_eq!(with.bytes - weight.bytes, 2 * (128 + 2 + 13));
        assert!(
            c.bytes as u64 <= weight.bytes,
            "{} {}",
            c.bytes,
            weight.bytes
        );
        // Far less than a copy of the asset for each entry.
        assert!(c.bytes < 180 * 1_500, "{}", c.bytes);
    }
}
