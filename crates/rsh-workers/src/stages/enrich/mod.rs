//! Enrich: who the source is, what the client is, and whether it carries a honeytoken.
//!
//! * **Source context** — rsh-enrich's fast path inline for every event (local databases,
//!   lists, caches; never blocks): ECS `source.as`, `source.geo` and `source.domain` are filled
//!   where the producer left them empty, the source class is set when local evidence
//!   establishes one (research scanner, own tooling), known scanners are named. The full path
//!   (reverse DNS, providers) runs in a bounded side lane with a deadline; a result that
//!   arrives after its event is emitted as an `enrichment_update` record routed to the event's
//!   session.
//! * **Client fingerprints** — rsh-fingerprint over the TLS ClientHello (from the object
//!   store), the SSH KEXINIT name-lists and the HTTP request head rebuilt from the headers.
//! * **Honeytokens** — rsh-honeytoken's scanner over the credential attempt, bounded text
//!   fields, DNS question names (canary names) and the request body; each trip becomes a
//!   `token_trip` record with its placement, and a `rshoney.honeytoken` event.
//! * **List refresh** — lists with a `refresh` section are fetched again on their schedule
//!   from the operator-configured URLs only ([`lists`]); their refresh state survives
//!   restarts in lane 0's checkpoint. Provider requests skipped for rate limits or quota are
//!   retried by rsh-enrich's retry task.

pub mod fingerprints;
pub mod honeytokens;
pub mod lists;

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use futures::FutureExt;
use rsh_core::SourceClass;
use rsh_core::digest::Sha256Digest;
use rsh_core::event::{AutonomousSystem, Endpoint, Geo, GeoPoint, Organization};
use rsh_enrich::{EnrichConfig, Enricher, ListClass, ListFetcher, RefreshState, SourceContext};
use rsh_fingerprint::Material;
use serde::{Deserialize, Serialize};

pub use honeytokens::{MemoryPlacements, PlacementDirectory};
pub use lists::{HttpsListFetcher, ListFetchConfig, configured_locations};

use crate::annotations::SourceAnnotation;
use crate::console::ConsoleFeed;
use crate::error::WorkerError;
use crate::item::{WorkItem, caps};
use crate::partition::{Partition, PartitionHints};
use crate::records::{Derived, DerivedRecord, EnrichmentUpdate};
use crate::stage::{
    FailurePolicy, LaneInfo, Stage, StageContext, StageError, StageRegistration, StageSpec,
};

/// Stage name.
pub const NAME: &str = "enrich";

/// Declaration.
pub const SPEC: StageSpec = StageSpec {
    name: NAME,
    description: "source context, client fingerprints, honeytoken recognition",
    needs: &[caps::EVENT],
    produces: &[caps::SOURCE_CONTEXT, caps::FINGERPRINTS, caps::TOKEN_TRIPS],
    after: &["normalise"],
    before: &["credentials"],
    partition: Partition::Any,
    budget: Duration::from_secs(2),
    on_failure: FailurePolicy::SKIP,
    sees_carriers: false,
    placeholder: false,
};

/// Full-path settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct FullPathConfig {
    /// Run full lookups (only when a resolver or a provider is configured).
    pub enabled: bool,
    /// Deadline of one lookup, milliseconds.
    pub deadline_ms: u64,
    /// Lookups in flight per lane.
    pub max_pending: usize,
    /// Addresses looked up recently, per lane (not looked up again).
    pub recent: usize,
    /// Use the system resolver for reverse DNS.
    pub system_resolver: bool,
}

impl Default for FullPathConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            deadline_ms: 3000,
            max_pending: 256,
            recent: 4096,
            system_resolver: false,
        }
    }
}

/// A user-agent rule naming a scanner. A user agent is a claim: a match names the scanner
/// (`known_scanner: "ua:<name>"`) but never sets the source class.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UaRule {
    /// Scanner name.
    pub name: String,
    /// Case-insensitive substring of the user agent.
    pub contains: String,
}

/// Honeytoken sources.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct HoneytokenConfig {
    /// YAML list of `rsh_honeytoken::KeyEntry` (secret keys: protect the file).
    pub keyring_file: Option<PathBuf>,
    /// YAML list of `rsh_honeytoken::KindSpec`.
    pub kinds_file: Option<PathBuf>,
    /// YAML map from placement number to placement information.
    pub placements_file: Option<PathBuf>,
    /// Longest text field scanned, bytes.
    pub max_field_bytes: usize,
    /// Longest request body fetched and scanned, bytes (0: bodies are not scanned).
    pub max_body_bytes: usize,
}

impl Default for HoneytokenConfig {
    fn default() -> Self {
        Self {
            keyring_file: None,
            kinds_file: None,
            placements_file: None,
            max_field_bytes: 64 * 1024,
            max_body_bytes: 256 * 1024,
        }
    }
}

/// `stages.enrich` configuration.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct EnrichStageConfig {
    /// rsh-enrich configuration (databases, lists, name rules, providers, caches).
    pub enricher: EnrichConfig,
    /// Full path.
    pub full: FullPathConfig,
    /// User-agent scanner rules.
    pub scanner_user_agents: Vec<UaRule>,
    /// Compute client fingerprints.
    pub fingerprints: Option<bool>,
    /// Largest ClientHello object fetched, bytes.
    pub max_object_bytes: Option<usize>,
    /// Honeytokens.
    pub honeytokens: HoneytokenConfig,
    /// List refresh and provider retry.
    pub list_fetch: ListFetchConfig,
}

/// Background tasks of the shared enricher, started once and stopped with the stage.
#[derive(Default)]
struct Background {
    started: std::sync::atomic::AtomicBool,
    tasks: parking_lot::Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl Drop for Background {
    fn drop(&mut self) {
        for t in self.tasks.get_mut().drain(..) {
            t.abort();
        }
    }
}

struct Shared {
    enricher: Enricher,
    full_active: bool,
    cfg: EnrichStageConfig,
    scanner: Option<Arc<rsh_honeytoken::Scanner>>,
    placements: Arc<dyn PlacementDirectory>,
    objects: Option<Arc<dyn rsh_core::ports::ObjectStore>>,
    registry: Arc<rsh_fingerprint::Registry>,
    /// The list fetcher, when some list has a refresh schedule and refresh is on.
    fetcher: Option<Arc<dyn ListFetcher>>,
    /// Start the provider retry task.
    provider_retry: bool,
    background: Background,
    /// The console's known scanners and allow-list, when the store is in use.
    console: Option<ConsoleFeed>,
}

impl Shared {
    /// Starts the list refresher and the provider retry task, once (first call wins). Needs
    /// a Tokio runtime.
    fn start_background(&self) {
        use std::sync::atomic::Ordering;
        if self.background.started.swap(true, Ordering::SeqCst) {
            return;
        }
        if tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        let mut tasks = self.background.tasks.lock();
        if let Some(f) = &self.fetcher {
            tasks.push(self.enricher.spawn_list_refresher(f.clone()));
            tracing::info!(stage = NAME, "list refresher running");
        }
        if self.provider_retry {
            tasks.push(self.enricher.spawn_provider_retry());
        }
    }
}

fn load_scanner(
    cfg: &HoneytokenConfig,
    env: Arc<dyn rsh_base::Env>,
) -> Result<Option<rsh_honeytoken::Scanner>, WorkerError> {
    let (Some(keys), Some(kinds)) = (&cfg.keyring_file, &cfg.kinds_file) else {
        return Ok(None);
    };
    let read = |p: &PathBuf| {
        std::fs::read_to_string(p)
            .map_err(|e| WorkerError::setup(NAME, format!("{}: {e}", p.display())))
    };
    let entries: Vec<rsh_honeytoken::KeyEntry> = serde_yaml_ng::from_str(&read(keys)?)
        .map_err(|e| WorkerError::setup(NAME, format!("keyring: {e}")))?;
    let specs: Vec<rsh_honeytoken::KindSpec> = serde_yaml_ng::from_str(&read(kinds)?)
        .map_err(|e| WorkerError::setup(NAME, format!("kinds: {e}")))?;
    let ring = rsh_honeytoken::Keyring::new(entries)
        .map_err(|e| WorkerError::setup(NAME, format!("keyring: {e}")))?;
    let minter =
        rsh_honeytoken::Minter::from_specs(ring, &specs, rsh_honeytoken::MinterConfig::default())
            .map_err(|e| WorkerError::setup(NAME, format!("kinds: {e}")))?;
    Ok(Some(minter.scanner(env)))
}

/// Registration.
pub fn registration() -> StageRegistration {
    StageRegistration::new(SPEC, |setup| {
        let cfg: EnrichStageConfig = setup.parse_config()?;
        let provided = setup.services.get::<Enricher>();
        let has_resolver = cfg.full.system_resolver;
        let enricher = match provided {
            Some(e) => e,
            None => {
                let mut b = Enricher::builder(cfg.enricher.clone(), setup.env.clone())
                    .load_configured()
                    .map_err(|e| WorkerError::setup(NAME, e.to_string()))?;
                if has_resolver && !setup.check_only {
                    let r = rsh_enrich::rdns_system::SystemResolver::from_system_conf(
                        Duration::from_millis(cfg.full.deadline_ms),
                    )
                    .map_err(|e| WorkerError::setup(NAME, format!("resolver: {e}")))?;
                    b = b.resolver(Arc::new(r));
                }
                b.build()
                    .map_err(|e| WorkerError::setup(NAME, e.to_string()))?
            }
        };
        let providers = !enricher.provider_health().is_empty();
        let full_active = cfg.full.enabled
            && (providers || has_resolver || setup.services.get::<FullPathEnabled>().is_some());
        let scanner = match setup.services.get::<Arc<rsh_honeytoken::Scanner>>() {
            Some(s) => Some(s),
            None => load_scanner(&cfg.honeytokens, setup.env.clone())?.map(Arc::new),
        };
        let placements: Arc<dyn PlacementDirectory> =
            match setup.services.get::<Arc<dyn PlacementDirectory>>() {
                Some(p) => p,
                None => match &cfg.honeytokens.placements_file {
                    Some(p) => Arc::new(
                        MemoryPlacements::load(p).map_err(|e| WorkerError::setup(NAME, e))?,
                    ),
                    None => Arc::new(MemoryPlacements::default()),
                },
            };
        let scheduled = !configured_locations(&cfg.enricher).is_empty();
        let fetcher: Option<Arc<dyn ListFetcher>> = if !cfg.list_fetch.enabled || !scheduled {
            None
        } else {
            match setup.services.get::<Arc<dyn ListFetcher>>() {
                Some(f) => Some(f),
                None => Some(Arc::new(
                    HttpsListFetcher::for_lists(&cfg.list_fetch, &cfg.enricher)
                        .map_err(|e| WorkerError::setup(NAME, e))?,
                ) as Arc<dyn ListFetcher>),
            }
        };
        let provider_retry =
            cfg.list_fetch.provider_retry && cfg.enricher.provider_retry.enabled && providers;
        let shared = Arc::new(Shared {
            enricher,
            full_active,
            cfg,
            scanner,
            placements,
            objects: setup.services.object_store(),
            registry: Arc::new(rsh_fingerprint::Registry::default()),
            fetcher: if setup.check_only { None } else { fetcher },
            provider_retry: provider_retry && !setup.check_only,
            background: Background::default(),
            console: setup.services.get::<ConsoleFeed>(),
        });
        Ok(Arc::new(
            move |lane: LaneInfo| -> Result<Box<dyn Stage>, WorkerError> {
                Ok(Box::new(Enrich::new(shared.clone(), lane)))
            },
        ) as Arc<dyn crate::stage::LaneFactory>)
    })
}

/// Marker service: run full lookups even without a resolver or a provider (tests with an
/// enricher built around a mock resolver).
#[derive(Clone, Copy, Debug, Default)]
pub struct FullPathEnabled;

struct Pending {
    handle: tokio::task::JoinHandle<SourceContext>,
    started: Instant,
    fast: SourceContext,
    event_key: String,
    session: Option<String>,
}

#[derive(Serialize, Deserialize, Default)]
struct Snapshot {
    pending: Vec<(IpAddr, String, Option<String>)>,
    recent: Vec<IpAddr>,
    /// Refresh state of the enricher's lists (lane 0 only).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    list_refresh: Vec<RefreshState>,
}

/// The enrich stage (one per lane).
pub struct Enrich {
    shared: Arc<Shared>,
    pending: HashMap<IpAddr, Pending>,
    recent: VecDeque<IpAddr>,
    recent_set: HashSet<IpAddr>,
    lane: LaneInfo,
}

/// The name under which the console lists `ip` as a research scanner: its known-scanner list,
/// or an allow-list entry of that category.
fn listed_by(console: &ConsoleFeed, ip: IpAddr) -> Option<String> {
    let lists = console.lists();
    match lists.scanner_of(ip, console.now_ms()) {
        Some(s) => Some(s.name.clone()),
        None => (lists.allow_of(ip) == Some("research_scanner")).then(|| "allow-list".to_owned()),
    }
}

fn class_of(ctx: &SourceContext) -> Option<SourceClass> {
    if ctx.classes.own_tooling {
        Some(SourceClass::OwnTooling)
    } else if ctx.classes.research_scanner {
        Some(SourceClass::ResearchScanner)
    } else {
        None
    }
}

fn known_scanner(ctx: &SourceContext) -> Option<String> {
    ctx.list_hits
        .iter()
        .find(|h| h.class == ListClass::ResearchScanner)
        .map(|h| h.label.clone().unwrap_or_else(|| h.list.clone()))
        .or_else(|| {
            ctx.class_evidence
                .iter()
                .find(|e| e.class == ListClass::ResearchScanner)
                .map(|e| e.detail.clone())
        })
}

fn fill_endpoint(src: &mut Endpoint, ctx: &SourceContext) {
    if let Some(n) = &ctx.network
        && src.autonomous_system.is_none()
        && (n.asn.is_some() || n.organisation.is_some())
    {
        src.autonomous_system = Some(AutonomousSystem {
            number: n.asn,
            organization: n.organisation.as_ref().map(|o| Organization {
                name: Some(o.clone()),
                ..Default::default()
            }),
            ..Default::default()
        });
    }
    if let Some(g) = &ctx.geo
        && src.geo.is_none()
        && !g.is_empty()
    {
        let location = match (g.latitude, g.longitude) {
            (Some(lat), Some(lon)) => Some(GeoPoint {
                lat: Some(lat),
                lon: Some(lon),
                ..Default::default()
            }),
            _ => None,
        };
        src.geo = Some(Geo {
            country_iso_code: g.country_iso.clone(),
            country_name: g.country_name.clone(),
            region_iso_code: g.region_iso.clone(),
            city_name: g.city.clone(),
            location,
            ..Default::default()
        });
    }
    if src.domain.is_none()
        && let Some(r) = ctx.reverse_dns.as_ref().filter(|r| r.forward_confirmed)
    {
        src.domain = r.name.clone();
    }
}

fn changed_fields(fast: &SourceContext, full: &SourceContext) -> Vec<String> {
    let mut v = Vec::new();
    if fast.reverse_dns != full.reverse_dns {
        v.push("reverse_dns".to_owned());
    }
    if fast.provider_facts != full.provider_facts {
        v.push("provider_facts".to_owned());
    }
    if fast.classes != full.classes {
        v.push("classes".to_owned());
    }
    if fast.geo != full.geo {
        v.push("geo".to_owned());
    }
    if fast.network != full.network {
        v.push("network".to_owned());
    }
    v
}

impl Enrich {
    fn new(shared: Arc<Shared>, lane: LaneInfo) -> Self {
        Self {
            shared,
            pending: HashMap::new(),
            recent: VecDeque::new(),
            recent_set: HashSet::new(),
            lane,
        }
    }

    /// Lane 0 owns the shared enricher's background tasks and their state.
    fn owns_background(&self) -> bool {
        self.lane.lane == 0
    }

    /// Starts the background tasks from lane 0, after its restore.
    fn ensure_background(&self) {
        if self.owns_background() {
            self.shared.start_background();
        }
    }

    fn remember(&mut self, ip: IpAddr) {
        if self.recent_set.insert(ip) {
            self.recent.push_back(ip);
        }
        while self.recent.len() > self.shared.cfg.full.recent.max(1) {
            if let Some(old) = self.recent.pop_front() {
                self.recent_set.remove(&old);
            }
        }
    }

    fn start_full(
        &mut self,
        ip: IpAddr,
        fast: SourceContext,
        key: String,
        session: Option<String>,
    ) {
        let enricher = self.shared.enricher.clone();
        let deadline = Duration::from_millis(self.shared.cfg.full.deadline_ms);
        let handle =
            tokio::spawn(async move { enricher.enrich_full_within(ip, None, deadline).await });
        self.pending.insert(
            ip,
            Pending {
                handle,
                started: Instant::now(),
                fast,
                event_key: key,
                session,
            },
        );
    }

    /// Emits updates for lookups that finished; abandons those far past their deadline.
    fn collect(&mut self, cx: &mut StageContext<'_>) {
        if self.pending.is_empty() {
            return;
        }
        let limit = Duration::from_millis(self.shared.cfg.full.deadline_ms.saturating_mul(4));
        let mut done: Vec<IpAddr> = Vec::new();
        let mut updates: Vec<(IpAddr, EnrichmentUpdate)> = Vec::new();
        for (ip, p) in &mut self.pending {
            if p.handle.is_finished() {
                done.push(*ip);
                match (&mut p.handle).now_or_never() {
                    Some(Ok(full)) => {
                        cx.metrics().enrich_full.add(&["completed"], 1);
                        let changed = changed_fields(&p.fast, &full);
                        if changed.is_empty() {
                            cx.metrics().enrich_full.add(&["unchanged"], 1);
                        } else {
                            updates.push((
                                *ip,
                                EnrichmentUpdate {
                                    source_ip: ip.to_string(),
                                    session_id: p.session.clone(),
                                    event_key: p.event_key.clone(),
                                    changed,
                                    context: full,
                                },
                            ));
                        }
                    }
                    _ => cx.metrics().enrich_full.add(&["failed"], 1),
                }
            } else if p.started.elapsed() > limit {
                p.handle.abort();
                done.push(*ip);
                cx.metrics().enrich_full.add(&["timed_out"], 1);
            }
        }
        for ip in done {
            self.pending.remove(&ip);
        }
        for (ip, u) in updates {
            cx.metrics()
                .enrich_updates
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let key = format!("enrich:{ip}:{}", u.event_key);
            let hints = PartitionHints {
                source: Some(ip.to_string()),
                session: u.session_id.clone(),
                ..PartitionHints::default()
            };
            cx.emit(
                key.clone(),
                hints,
                vec![Derived::stored(key, DerivedRecord::EnrichmentUpdate(u))],
            );
        }
        for h in self.shared.enricher.provider_health() {
            let up = if h.breaker == rsh_enrich::provider::BreakerState::Closed {
                1.0
            } else {
                0.0
            };
            cx.metrics().enrich_provider_up.set(&[&h.name], up);
        }
    }

    async fn fetch_object(&self, sha: Option<&str>, max: usize) -> Option<Vec<u8>> {
        let store = self.shared.objects.as_ref()?;
        let digest = Sha256Digest::parse(sha?).ok()?;
        let fut = store.get(&digest);
        match tokio::time::timeout(Duration::from_millis(500), fut).await {
            Ok(Ok(Some(b))) if b.len() <= max => Some(b.to_vec()),
            _ => None,
        }
    }
}

#[async_trait]
impl Stage for Enrich {
    async fn process(
        &mut self,
        item: &mut WorkItem,
        cx: &mut StageContext<'_>,
    ) -> Result<(), StageError> {
        self.ensure_background();
        self.collect(cx);
        let shared = self.shared.clone();
        let Some(ev) = item.event.as_mut() else {
            return Ok(());
        };

        // Source context.
        if let Some(ip) = ev.source.as_ref().and_then(|s| s.ip) {
            let ctx = shared.enricher.enrich_fast(ip, None);
            let mut class = class_of(&ctx);
            let mut scanner_name = known_scanner(&ctx);
            // The console's lists count like the files': a listed address is a research
            // scanner, whatever its user agent says.
            if let Some(listed) = shared.console.as_ref().and_then(|c| listed_by(c, ip)) {
                class = class.or(Some(SourceClass::ResearchScanner));
                if scanner_name.as_ref().is_none_or(|n| n.starts_with("ua:")) {
                    scanner_name = Some(listed);
                }
            }
            if scanner_name.is_none()
                && let Some(ua) = ev.user_agent.as_ref().and_then(|u| u.original.as_deref())
            {
                let lower = ua.to_ascii_lowercase();
                scanner_name = shared
                    .cfg
                    .scanner_user_agents
                    .iter()
                    .find(|r| {
                        !r.contains.is_empty() && lower.contains(&r.contains.to_ascii_lowercase())
                    })
                    .map(|r| format!("ua:{}", r.name));
            }
            if let Some(src) = ev.source.as_mut() {
                fill_endpoint(src, &ctx);
            }
            if let Some(c) = class {
                let a = ev.attribution_mut();
                if a.source_class.is_none() {
                    a.source_class = Some(Some(c));
                }
            }
            let effective = ev
                .rshoney
                .attribution
                .as_ref()
                .and_then(|a| a.source_class.flatten());
            let collapsed = matches!(
                effective,
                Some(SourceClass::ResearchScanner | SourceClass::OwnTooling)
            );
            let mut full_requested = false;
            if shared.full_active
                && !self.recent_set.contains(&ip)
                && !self.pending.contains_key(&ip)
            {
                if self.pending.len() < shared.cfg.full.max_pending {
                    let session = ev.rshoney.session.as_ref().and_then(|s| s.id.clone());
                    self.start_full(ip, ctx.clone(), item.key.clone(), session);
                    self.remember(ip);
                    full_requested = true;
                    cx.metrics().enrich_full.add(&["requested"], 1);
                } else {
                    cx.metrics().enrich_full.add(&["skipped"], 1);
                }
            }
            item.annotations.source = Some(SourceAnnotation {
                context: ctx,
                class,
                known_scanner: scanner_name,
                collapsed,
                full_requested,
            });
        }

        // Fingerprints.
        if shared.cfg.fingerprints.unwrap_or(true) {
            let max = shared.cfg.max_object_bytes.unwrap_or(64 * 1024);
            let mut materials: Vec<Material> = Vec::new();
            let hello_sha = ev
                .rshoney
                .tls
                .as_ref()
                .and_then(|t| t.client_hello.as_ref())
                .and_then(|o| o.sha256.clone());
            if let Some(m) = fingerprints::ssh_material(ev) {
                materials.push(m);
            }
            if let Some(m) = fingerprints::http_material(ev, max) {
                materials.push(m);
            }
            if hello_sha.is_some()
                && let Some(bytes) = self.fetch_object(hello_sha.as_deref(), max).await
            {
                materials.push(Material::TlsClientHello {
                    bytes,
                    flavor: Default::default(),
                    transport: Default::default(),
                });
            }
            let Some(ev) = item.event.as_mut() else {
                return Ok(());
            };
            let fps = fingerprints::compute(&shared.registry, &materials);
            fingerprints::fill(ev, &fps);
            item.annotations.fingerprints = fps;
        }

        // Honeytokens.
        if let Some(scanner) = shared.scanner.clone() {
            let body_sha = item
                .event
                .as_ref()
                .and_then(|e| e.rshoney.capture.as_ref())
                .and_then(|c| c.request_body_sha256.clone());
            let body = if shared.cfg.honeytokens.max_body_bytes > 0 && body_sha.is_some() {
                self.fetch_object(body_sha.as_deref(), shared.cfg.honeytokens.max_body_bytes)
                    .await
            } else {
                None
            };
            let ienv = cx.item_env(item);
            let Some(ev) = item.event.as_ref() else {
                return Ok(());
            };
            let cred = crate::stages::credentials::capture::captured_credential(ev);
            let found = honeytokens::scan(
                &scanner,
                ev,
                cred.as_ref(),
                body.as_deref(),
                shared.cfg.honeytokens.max_field_bytes,
            );
            let mut records = Vec::new();
            for (n, f) in found.iter().enumerate() {
                let planted = shared.placements.lookup(f.trip.placement.0);
                let rec = honeytokens::record(f, planted, ev, &item.key);
                let trip_ev =
                    honeytokens::trip_event(f, &rec, ev, &ienv, format!("{}/trip/{n}", item.key));
                records.push((rec, trip_ev));
            }
            for (rec, trip_ev) in records {
                item.annotations
                    .flag(NAME, "honeytoken_trip", Some(rec.kind.clone()));
                item.annotations.token_trips.push(rec.clone());
                item.derive(NAME, DerivedRecord::TokenTrip(rec), true);
                item.derive(NAME, DerivedRecord::Event(Box::new(trip_ev)), false);
            }
        }
        Ok(())
    }

    async fn on_tick(&mut self, cx: &mut StageContext<'_>) -> Result<(), StageError> {
        self.ensure_background();
        self.collect(cx);
        if self.owns_background() {
            if self.shared.fetcher.is_some() {
                let states = self.shared.enricher.list_refresh_states();
                let failing = states.iter().filter(|s| s.consecutive_failures > 0).count();
                cx.gauge("lists_refresh_failing", failing as f64);
            }
            if self.shared.provider_retry {
                cx.gauge(
                    "provider_retries_pending",
                    self.shared.enricher.pending_provider_retries() as f64,
                );
            }
        }
        Ok(())
    }

    fn snapshot(&self) -> Result<Option<Vec<u8>>, StageError> {
        let list_refresh = if self.owns_background() && self.shared.fetcher.is_some() {
            self.shared.enricher.list_refresh_states()
        } else {
            Vec::new()
        };
        if !self.shared.full_active && list_refresh.is_empty() {
            return Ok(None);
        }
        let s = Snapshot {
            pending: self
                .pending
                .iter()
                .map(|(ip, p)| (*ip, p.event_key.clone(), p.session.clone()))
                .collect(),
            recent: self.recent.iter().copied().collect(),
            list_refresh,
        };
        serde_json::to_vec(&s)
            .map(Some)
            .map_err(|e| StageError::State(e.to_string()))
    }

    fn restore(&mut self, snapshot: &[u8]) -> Result<(), StageError> {
        let s: Snapshot =
            serde_json::from_slice(snapshot).map_err(|e| StageError::State(e.to_string()))?;
        if self.owns_background() && !s.list_refresh.is_empty() {
            // Before the refresher starts (first call after the restore).
            self.shared
                .enricher
                .restore_list_refresh_states(s.list_refresh);
        }
        for ip in s.recent {
            self.remember(ip);
        }
        if self.shared.full_active {
            for (ip, key, session) in s.pending {
                let fast = self.shared.enricher.enrich_fast(ip, None);
                self.start_full(ip, fast, key, session);
            }
        }
        Ok(())
    }

    async fn shutdown(&mut self) {
        for p in self.pending.values() {
            p.handle.abort();
        }
    }
}
