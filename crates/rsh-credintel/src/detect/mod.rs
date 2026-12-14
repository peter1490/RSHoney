//! Pattern detection over the stream of protected records.
//!
//! * **Volume patterns** — brute force, password spraying, credential stuffing — are
//!   evaluated per source over a short window (`burst`), per source over a long window
//!   (`low_and_slow`, reported only when the short window never fired for the same thing),
//!   and over all sources together (`distributed`, reported only when enough distinct
//!   sources contributed and no single source already fired).
//! * **Default credentials**: pairs from a descriptor list supplied as data.
//! * **Reuse**: the same pair on several decoys or products.
//! * **Shared word lists**: MinHash similarity of per-source secret sets, reported by
//!   [`Detectors::sweep`] as similarity links.
//!
//! Every threshold lives in [`DetectionConfig`]; every structure is capped (see the README
//! for the memory budget and eviction policy).

pub(crate) mod defaults;
pub(crate) mod reuse;
pub(crate) mod window;
pub(crate) mod wordlist;

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

pub use defaults::{DefaultCredentialDescriptor, DefaultCredentialList};
pub use reuse::ReuseConfig;
pub use window::Thresholds;
pub use wordlist::{SimilarityLink, WordlistConfig};

use self::defaults::DefaultMatcher;
use self::reuse::{ReuseInput, ReuseTracker};
use self::window::{Ev, K, Trigger, WindowState};
use self::wordlist::WordlistTracker;
use crate::directory::{DirectoryMatch, MatchClass};
use crate::finding::{
    Entities, EvidenceRef, Finding, FindingDetail, FindingKind, FindingVariant, Severity,
    SeverityPolicy, Window, finding_id,
};
use crate::keys::{KeyProvider, KeyedHash};
use crate::names::NormalizedName;
use crate::observation::{CredentialRecord, SecretKind};
use crate::timestamp::Timestamp;

/// Distributed (multi-source) detection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DistributedConfig {
    /// Enabled.
    pub enabled: bool,
    /// Distinct sources that must contribute to a pattern.
    pub min_sources: usize,
    /// Events kept in the all-sources window.
    pub max_events: usize,
}

impl Default for DistributedConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            min_sources: 3,
            max_events: 65_536,
        }
    }
}

/// Configuration of all detectors.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DetectionConfig {
    /// Short (burst) window.
    pub short_window_secs: u64,
    /// Long (low-and-slow) window.
    pub long_window_secs: u64,
    /// Events kept per source in the short window.
    pub max_events_short: usize,
    /// Events kept per source in the long window.
    pub max_events_long: usize,
    /// Sources tracked. When full, the source seen least recently is evicted.
    pub max_scopes: usize,
    /// Events kept across all per-source windows. When exceeded, least recently seen
    /// sources are evicted until under the budget.
    pub max_total_events: usize,
    /// A burst finding for the same (kind, subject) is repeated at most this often.
    pub realert_after_secs: u64,
    /// Short-window thresholds.
    pub short: Thresholds,
    /// Long-window thresholds.
    pub long: Thresholds,
    /// Low-and-slow detection over the long window.
    pub low_and_slow: bool,
    /// Distributed detection.
    pub distributed: DistributedConfig,
    /// Reuse across decoys and products.
    pub reuse: ReuseConfig,
    /// Shared word lists.
    pub wordlist: WordlistConfig,
    /// Default-credential and directory findings are repeated per (source, subject) at
    /// most this often.
    pub per_subject_realert_secs: u64,
    /// Entries kept for de-duplication of per-subject findings.
    pub max_dedup_entries: usize,
    /// Evidence references attached to a pattern finding.
    pub max_evidence: usize,
}

impl Default for DetectionConfig {
    fn default() -> Self {
        Self {
            short_window_secs: 3600,
            long_window_secs: 7 * 86_400,
            max_events_short: 2048,
            max_events_long: 4096,
            max_scopes: 4096,
            max_total_events: 262_144,
            realert_after_secs: 3600,
            short: Thresholds::short_default(),
            long: Thresholds::long_default(),
            low_and_slow: true,
            distributed: DistributedConfig::default(),
            reuse: ReuseConfig::default(),
            wordlist: WordlistConfig::default(),
            per_subject_realert_secs: 86_400,
            max_dedup_entries: 65_536,
            max_evidence: 8,
        }
    }
}

/// Bounded "last emitted" map for de-duplication.
#[derive(Debug, Default)]
pub(crate) struct Dedup {
    map: HashMap<String, u64>,
}

impl Dedup {
    /// Whether a finding keyed `key` may be emitted at `t`; records it if so.
    pub fn should_emit(&mut self, key: String, t: u64, realert_ms: u64, cap: usize) -> bool {
        if self
            .map
            .get(&key)
            .is_some_and(|&last| t.saturating_sub(last) < realert_ms)
        {
            return false;
        }
        if !self.map.contains_key(&key) && self.map.len() >= cap {
            self.map.retain(|_, v| t.saturating_sub(*v) < realert_ms);
            if self.map.len() >= cap {
                // Still full of live entries: emit without remembering.
                return true;
            }
        }
        self.map.insert(key, t);
        true
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }
}

const MAX_FIRED: usize = 512;
const MAX_NAME_IN_FINDING: usize = 128;

#[derive(Debug, Clone)]
struct Recent {
    evidence: EvidenceRef,
    username: String,
    source: IpAddr,
    decoy: String,
    product: Option<String>,
    service: String,
}

#[derive(Debug)]
struct ScopeState {
    short: WindowState,
    long: Option<WindowState>,
    last_seen: u64,
    fired_short: HashMap<(FindingKind, K), u64>,
    fired_long: HashMap<(FindingKind, K), u64>,
    recent: VecDeque<Recent>,
    last_real_hit: Option<u64>,
    last_privileged_hit: Option<u64>,
}

impl ScopeState {
    fn new(cfg: &DetectionConfig, global: bool) -> Self {
        let short_ms = cfg.short_window_secs.saturating_mul(1000);
        let long_ms = cfg.long_window_secs.saturating_mul(1000);
        if global {
            return Self {
                short: WindowState::new(
                    short_ms,
                    cfg.distributed.max_events,
                    cfg.short.stuffing_max_attempts_per_pair,
                    true,
                ),
                long: None,
                last_seen: 0,
                fired_short: HashMap::new(),
                fired_long: HashMap::new(),
                recent: VecDeque::new(),
                last_real_hit: None,
                last_privileged_hit: None,
            };
        }
        Self {
            short: WindowState::new(
                short_ms,
                cfg.max_events_short,
                cfg.short.stuffing_max_attempts_per_pair,
                false,
            ),
            long: cfg.low_and_slow.then(|| {
                WindowState::new(
                    long_ms,
                    cfg.max_events_long,
                    cfg.long.stuffing_max_attempts_per_pair,
                    false,
                )
            }),
            last_seen: 0,
            fired_short: HashMap::new(),
            fired_long: HashMap::new(),
            recent: VecDeque::new(),
            last_real_hit: None,
            last_privileged_hit: None,
        }
    }

    fn events(&self) -> usize {
        self.short
            .len()
            .saturating_add(self.long.as_ref().map_or(0, WindowState::len))
    }
}

/// Records a firing time, keeping the map bounded.
fn note_fired(m: &mut HashMap<(FindingKind, K), u64>, key: (FindingKind, K), t: u64, keep_ms: u64) {
    if !m.contains_key(&key) && m.len() >= MAX_FIRED {
        m.retain(|_, v| t.saturating_sub(*v) < keep_ms);
        if m.len() >= MAX_FIRED
            && let Some(oldest) = m.iter().min_by_key(|(_, v)| **v).map(|(k, _)| *k)
        {
            m.remove(&oldest);
        }
    }
    m.insert(key, t);
}

fn fired_within(
    m: &HashMap<(FindingKind, K), u64>,
    key: &(FindingKind, K),
    t: u64,
    ms: u64,
) -> bool {
    m.get(key).is_some_and(|&last| t.saturating_sub(last) < ms)
}

fn short_key(h: &KeyedHash) -> K {
    h.short()
}

fn clip_name(s: &str) -> String {
    if s.len() <= MAX_NAME_IN_FINDING {
        return s.to_owned();
    }
    let mut end = MAX_NAME_IN_FINDING;
    while end > 0 && !s.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    s.get(..end).unwrap_or_default().to_owned()
}

fn push_unique<T: PartialEq>(v: &mut Vec<T>, x: T, cap: usize) {
    if v.len() < cap && !v.contains(&x) {
        v.push(x);
    }
}

/// Counters for tests and health metrics.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct DetectorStats {
    /// Sources with window state.
    pub scopes: usize,
    /// Events held across per-source windows.
    pub total_events: usize,
    /// Events held in the all-sources window.
    pub global_events: usize,
    /// Pairs tracked for reuse.
    pub reuse_pairs: usize,
    /// Sources sketched for word lists.
    pub wordlist_sources: usize,
    /// De-duplication entries.
    pub dedup_entries: usize,
}

/// What the engine knows about one record beyond the record itself.
pub(crate) struct RecordContext<'a> {
    pub directory: Option<&'a DirectoryMatch>,
    pub name: Option<&'a NormalizedName>,
}

/// All detectors and their state.
pub(crate) struct Detectors {
    cfg: DetectionConfig,
    scopes: HashMap<IpAddr, ScopeState>,
    global: ScopeState,
    total_events: usize,
    burst_fired: HashMap<(FindingKind, K), u64>,
    reuse: ReuseTracker,
    wordlist: WordlistTracker,
    defaults: Option<DefaultMatcher>,
    dedup: Dedup,
    reported_links: HashSet<(IpAddr, IpAddr)>,
}

impl Detectors {
    pub fn new(cfg: DetectionConfig) -> Self {
        let wordlist = WordlistTracker::new(&cfg.wordlist);
        let global = ScopeState::new(&cfg, true);
        Self {
            cfg,
            scopes: HashMap::new(),
            global,
            total_events: 0,
            burst_fired: HashMap::new(),
            reuse: ReuseTracker::default(),
            wordlist,
            defaults: None,
            dedup: Dedup::default(),
            reported_links: HashSet::new(),
        }
    }

    pub fn config(&self) -> &DetectionConfig {
        &self.cfg
    }

    pub fn set_default_credentials(&mut self, list: DefaultCredentialList) -> usize {
        let m = DefaultMatcher::new(list);
        let n = m.len();
        self.defaults = Some(m);
        n
    }

    pub fn dedup(&mut self) -> &mut Dedup {
        &mut self.dedup
    }

    pub fn stats(&self) -> DetectorStats {
        DetectorStats {
            scopes: self.scopes.len(),
            total_events: self.total_events,
            global_events: self.global.short.len(),
            reuse_pairs: self.reuse.len(),
            wordlist_sources: self.wordlist.len(),
            dedup_entries: self.dedup.len(),
        }
    }

    /// Runs every detector on one record.
    pub fn observe(
        &mut self,
        rec: &CredentialRecord,
        ctx: &RecordContext<'_>,
        keys: &dyn KeyProvider,
        env: &dyn rsh_base::Env,
        policy: &SeverityPolicy,
    ) -> Vec<Finding> {
        let mut out = Vec::new();
        let t = rec.context.observed_at.unix_millis();
        self.default_credentials(rec, keys, env, policy, &mut out);

        let (Some(user), Some(secret), Some(pair)) = (
            rec.user_hash.as_ref(),
            rec.secret.secret_hash.as_ref(),
            rec.secret.pair_hash.as_ref(),
        ) else {
            return out;
        };
        if rec.secret.kind != SecretKind::Plaintext {
            return out;
        }
        let ip = rec.context.source_ip;
        let source_key = {
            let mut k = [0u8; 16];
            match ip {
                IpAddr::V4(v4) => {
                    if let Some(dst) = k.get_mut(..4) {
                        dst.copy_from_slice(&v4.octets());
                    }
                }
                IpAddr::V6(v6) => k = v6.octets(),
            }
            k
        };
        let ev = Ev {
            t,
            user: short_key(user),
            secret: short_key(secret),
            pair: short_key(pair),
            source: source_key,
            email: ctx.name.is_some_and(NormalizedName::is_email_shaped),
        };
        let class = ctx.directory.map(|d| d.class);
        let real = class.is_some_and(MatchClass::is_real);
        let privileged = matches!(
            class,
            Some(MatchClass::RealPrivileged | MatchClass::RealExecutive)
        );
        let recent = Recent {
            evidence: EvidenceRef {
                record_id: rec.record_id.clone(),
                session_id: rec.context.session_id.clone(),
                observed_at: rec.context.observed_at,
            },
            username: clip_name(&rec.username_display()),
            source: ip,
            decoy: rec.context.decoy_id.clone(),
            product: rec.context.product.clone(),
            service: rec.context.service.clone(),
        };

        // Per-source windows.
        self.ensure_scope(ip, t);
        let short_ms = self.cfg.short_window_secs.saturating_mul(1000);
        let long_ms = self.cfg.long_window_secs.saturating_mul(1000);
        let realert_ms = self.cfg.realert_after_secs.saturating_mul(1000);
        let max_evidence = self.cfg.max_evidence.max(1);
        let mut short_triggers = Vec::new();
        let mut long_triggers = Vec::new();
        let mut scope_snapshot: Option<(Vec<Recent>, bool, bool)> = None;
        if let Some(scope) = self.scopes.get_mut(&ip) {
            let before = scope.events();
            scope.last_seen = scope.last_seen.max(t);
            if real {
                scope.last_real_hit = Some(t);
            }
            if privileged {
                scope.last_privileged_hit = Some(t);
            }
            scope.recent.push_back(recent.clone());
            while scope.recent.len() > max_evidence {
                scope.recent.pop_front();
            }
            scope.short.push(ev);
            for trig in scope.short.evaluate(&ev, &self.cfg.short, None) {
                let key = (trig.kind, trig.subkey);
                if fired_within(&scope.fired_short, &key, t, realert_ms) {
                    continue;
                }
                note_fired(&mut scope.fired_short, key, t, long_ms.max(realert_ms));
                note_fired(&mut self.burst_fired, key, t, short_ms);
                short_triggers.push(trig);
            }
            if let Some(long) = scope.long.as_mut() {
                long.push(ev);
                for trig in long.evaluate(&ev, &self.cfg.long, None) {
                    let key = (trig.kind, trig.subkey);
                    if fired_within(&scope.fired_short, &key, t, long_ms)
                        || fired_within(&scope.fired_long, &key, t, long_ms)
                    {
                        continue;
                    }
                    note_fired(&mut scope.fired_long, key, t, long_ms);
                    long_triggers.push(trig);
                }
            }
            let after = scope.events();
            self.total_events = self
                .total_events
                .saturating_add(after)
                .saturating_sub(before);
            let real_recent = scope
                .last_real_hit
                .is_some_and(|h| t.saturating_sub(h) < long_ms);
            let priv_recent = scope
                .last_privileged_hit
                .is_some_and(|h| t.saturating_sub(h) < long_ms);
            scope_snapshot = Some((
                scope.recent.iter().cloned().collect(),
                real_recent,
                priv_recent,
            ));
        }
        if let Some((recent_list, real_recent, priv_recent)) = &scope_snapshot {
            for trig in short_triggers {
                out.push(self.pattern_finding(
                    rec,
                    &trig,
                    FindingVariant::Burst,
                    recent_list,
                    *real_recent,
                    *priv_recent,
                    env,
                    policy,
                ));
            }
            for trig in long_triggers {
                out.push(self.pattern_finding(
                    rec,
                    &trig,
                    FindingVariant::LowAndSlow,
                    recent_list,
                    *real_recent,
                    *priv_recent,
                    env,
                    policy,
                ));
            }
        }

        // All-sources window.
        if self.cfg.distributed.enabled {
            let g = &mut self.global;
            g.last_seen = g.last_seen.max(t);
            if real {
                g.last_real_hit = Some(t);
            }
            if privileged {
                g.last_privileged_hit = Some(t);
            }
            g.recent.push_back(recent.clone());
            while g.recent.len() > max_evidence {
                g.recent.pop_front();
            }
            g.short.push(ev);
            let min_sources = self.cfg.distributed.min_sources.max(2);
            let mut triggers = Vec::new();
            for trig in g.short.evaluate(&ev, &self.cfg.short, Some(min_sources)) {
                let key = (trig.kind, trig.subkey);
                if fired_within(&self.burst_fired, &key, t, short_ms)
                    || fired_within(&g.fired_short, &key, t, realert_ms)
                {
                    continue;
                }
                note_fired(&mut g.fired_short, key, t, realert_ms);
                triggers.push(trig);
            }
            let recent_list: Vec<Recent> = g.recent.iter().cloned().collect();
            let real_recent = g
                .last_real_hit
                .is_some_and(|h| t.saturating_sub(h) < short_ms);
            let priv_recent = g
                .last_privileged_hit
                .is_some_and(|h| t.saturating_sub(h) < short_ms);
            for trig in triggers {
                out.push(self.pattern_finding(
                    rec,
                    &trig,
                    FindingVariant::Distributed,
                    &recent_list,
                    real_recent,
                    priv_recent,
                    env,
                    policy,
                ));
            }
        }

        // Reuse across decoys and products.
        let username = clip_name(&rec.username_display());
        if let Some(hit) = self.reuse.observe(
            &self.cfg.reuse,
            ReuseInput {
                t,
                pair: ev.pair,
                decoy: &rec.context.decoy_id,
                product: rec.context.product.as_deref(),
                source: ip,
                username: &username,
                secret_hash: secret,
            },
        ) {
            let mut counts = BTreeMap::new();
            counts.insert("attempts".into(), hit.attempts);
            counts.insert(
                "distinct_decoys".into(),
                u64::try_from(hit.decoys.len()).unwrap_or(u64::MAX),
            );
            counts.insert(
                "distinct_products".into(),
                u64::try_from(hit.products.len()).unwrap_or(u64::MAX),
            );
            counts.insert(
                "distinct_sources".into(),
                u64::try_from(hit.sources.len()).unwrap_or(u64::MAX),
            );
            let mut sev = policy.base(FindingKind::CredentialReuse);
            if real {
                sev = sev.max(policy.real_accounts_floor);
            }
            if privileged {
                sev = sev.max(policy.privileged_floor);
            }
            if rec.context.internal_decoy {
                sev = sev.max(policy.internal_decoy_floor);
            }
            out.push(Finding {
                finding_id: finding_id(env),
                kind: FindingKind::CredentialReuse,
                variant: None,
                severity: sev,
                detected_at: rec.context.observed_at,
                window: Some(Window {
                    start: Timestamp::from_unix_millis(hit.first),
                    end: Timestamp::from_unix_millis(hit.last),
                }),
                entities: Entities {
                    source_ips: hit.sources,
                    usernames: vec![hit.username],
                    secret_hashes: vec![hit.secret_hash],
                    decoys: hit.decoys,
                    products: hit.products,
                    ..Entities::default()
                },
                counts,
                evidence: vec![recent.evidence.clone()],
                detail: FindingDetail::None,
            });
        }

        // Word lists.
        let mut prefix = [0u8; 8];
        prefix.copy_from_slice(&secret.value[..8]);
        self.wordlist
            .observe(&self.cfg.wordlist, ip, u64::from_be_bytes(prefix), t);

        self.enforce_budget(ip);
        out
    }

    fn ensure_scope(&mut self, ip: IpAddr, t: u64) {
        if self.scopes.contains_key(&ip) {
            return;
        }
        while self.scopes.len() >= self.cfg.max_scopes.max(1) {
            if !self.evict_lru(None) {
                break;
            }
        }
        let mut s = ScopeState::new(&self.cfg, false);
        s.last_seen = t;
        self.scopes.insert(ip, s);
    }

    /// Evicts the least recently seen source other than `keep`. Returns whether one was.
    fn evict_lru(&mut self, keep: Option<IpAddr>) -> bool {
        let victim = self
            .scopes
            .iter()
            .filter(|(ip, _)| Some(**ip) != keep)
            .min_by_key(|(_, s)| s.last_seen)
            .map(|(ip, _)| *ip);
        match victim.and_then(|ip| self.scopes.remove(&ip)) {
            Some(s) => {
                self.total_events = self.total_events.saturating_sub(s.events());
                true
            }
            None => false,
        }
    }

    fn enforce_budget(&mut self, keep: IpAddr) {
        while self.total_events > self.cfg.max_total_events {
            if !self.evict_lru(Some(keep)) {
                break;
            }
        }
    }

    fn default_credentials(
        &mut self,
        rec: &CredentialRecord,
        keys: &dyn KeyProvider,
        env: &dyn rsh_base::Env,
        policy: &SeverityPolicy,
        out: &mut Vec<Finding>,
    ) {
        let Some(m) = &self.defaults else {
            return;
        };
        let hits = m.check(rec, keys);
        let t = rec.context.observed_at.unix_millis();
        let realert = self.cfg.per_subject_realert_secs.saturating_mul(1000);
        for hit in hits {
            let key = format!("default|{}|{}", rec.context.source_ip, hit.descriptor_id);
            if !self
                .dedup
                .should_emit(key, t, realert, self.cfg.max_dedup_entries)
            {
                continue;
            }
            let mut sev = policy.base(FindingKind::DefaultCredentials);
            if rec.context.internal_decoy {
                sev = sev.max(policy.internal_decoy_floor);
            }
            let mut counts = BTreeMap::new();
            counts.insert("attempts".into(), 1);
            out.push(Finding {
                finding_id: finding_id(env),
                kind: FindingKind::DefaultCredentials,
                variant: None,
                severity: sev,
                detected_at: rec.context.observed_at,
                window: None,
                entities: single_entities(rec),
                counts,
                evidence: vec![evidence_of(rec)],
                detail: FindingDetail::DefaultCredential {
                    descriptor_id: hit.descriptor_id,
                    descriptor_product: hit.descriptor_product,
                    product_matched: hit.product_matched,
                },
            });
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn pattern_finding(
        &self,
        rec: &CredentialRecord,
        trig: &Trigger,
        variant: FindingVariant,
        recent: &[Recent],
        real_recent: bool,
        priv_recent: bool,
        env: &dyn rsh_base::Env,
        policy: &SeverityPolicy,
    ) -> Finding {
        let max_ev = self.cfg.max_evidence.max(1);
        let mut entities = Entities::default();
        if variant == FindingVariant::Distributed {
            for r in recent {
                push_unique(&mut entities.source_ips, r.source, max_ev);
            }
        } else {
            entities.source_ips.push(rec.context.source_ip);
        }
        match trig.kind {
            FindingKind::BruteForce => {
                entities.usernames.push(clip_name(&rec.username_display()));
            }
            FindingKind::PasswordSpraying => {
                if let Some(h) = &rec.secret.secret_hash {
                    entities.secret_hashes.push(h.clone());
                }
                for r in recent {
                    push_unique(&mut entities.usernames, r.username.clone(), max_ev);
                }
            }
            _ => {
                for r in recent {
                    push_unique(&mut entities.usernames, r.username.clone(), max_ev);
                }
            }
        }
        for r in recent {
            push_unique(&mut entities.decoys, r.decoy.clone(), max_ev);
            push_unique(&mut entities.services, r.service.clone(), max_ev);
            if let Some(p) = &r.product {
                push_unique(&mut entities.products, p.clone(), max_ev);
            }
            push_unique(
                &mut entities.sessions,
                r.evidence.session_id.clone(),
                max_ev,
            );
        }
        let mut sev = policy.base(trig.kind);
        if real_recent {
            sev = sev.max(policy.real_accounts_floor);
        }
        if priv_recent {
            sev = sev.max(policy.privileged_floor);
        }
        if rec.context.internal_decoy {
            sev = sev.max(policy.internal_decoy_floor);
        }
        Finding {
            finding_id: finding_id(env),
            kind: trig.kind,
            variant: Some(variant),
            severity: sev,
            detected_at: rec.context.observed_at,
            window: Some(Window {
                start: Timestamp::from_unix_millis(trig.window_start),
                end: rec.context.observed_at,
            }),
            entities,
            counts: trig.counts.clone(),
            evidence: recent.iter().map(|r| r.evidence.clone()).collect(),
            detail: FindingDetail::Pattern {
                thresholds: trig.thresholds.clone(),
                real_accounts_targeted: real_recent,
                privileged_targeted: priv_recent,
            },
        }
    }

    /// Current similarity links among sources (for clustering crates).
    pub fn similarity_links(&self) -> Vec<SimilarityLink> {
        if !self.cfg.wordlist.enabled {
            return Vec::new();
        }
        self.wordlist.links(&self.cfg.wordlist)
    }

    /// Reports word-list links not reported before as findings.
    pub fn sweep(&mut self, env: &dyn rsh_base::Env, policy: &SeverityPolicy) -> Vec<Finding> {
        let now = Timestamp::now(env);
        let mut out = Vec::new();
        for link in self.similarity_links() {
            let key = (link.a, link.b);
            if self.reported_links.contains(&key) {
                continue;
            }
            if self.reported_links.len() >= self.cfg.max_dedup_entries.max(1) {
                self.reported_links.clear();
            }
            self.reported_links.insert(key);
            let mut counts = BTreeMap::new();
            counts.insert("a_distinct_secrets".into(), link.a_distinct);
            counts.insert("b_distinct_secrets".into(), link.b_distinct);
            out.push(Finding {
                finding_id: finding_id(env),
                kind: FindingKind::SharedWordlist,
                variant: None,
                severity: policy.base(FindingKind::SharedWordlist),
                detected_at: now,
                window: None,
                entities: Entities {
                    source_ips: vec![link.a, link.b],
                    ..Entities::default()
                },
                counts,
                evidence: Vec::new(),
                detail: FindingDetail::Wordlist {
                    similarity: link.similarity,
                    a_distinct: link.a_distinct,
                    b_distinct: link.b_distinct,
                },
            });
        }
        out
    }
}

/// Entities of a single-record finding.
pub(crate) fn single_entities(rec: &CredentialRecord) -> Entities {
    Entities {
        source_ips: vec![rec.context.source_ip],
        usernames: rec
            .username
            .as_ref()
            .map(|u| vec![clip_name(&u.to_lossy())])
            .unwrap_or_default(),
        secret_hashes: rec.secret.secret_hash.iter().cloned().collect(),
        decoys: vec![rec.context.decoy_id.clone()],
        products: rec.context.product.iter().cloned().collect(),
        services: vec![rec.context.service.clone()],
        sessions: vec![rec.context.session_id.clone()],
        ..Entities::default()
    }
}

/// Evidence reference of one record.
pub(crate) fn evidence_of(rec: &CredentialRecord) -> EvidenceRef {
    EvidenceRef {
        record_id: rec.record_id.clone(),
        session_id: rec.context.session_id.clone(),
        observed_at: rec.context.observed_at,
    }
}

/// Raises `sev` for an internal decoy.
pub(crate) fn internal_floor(
    sev: Severity,
    rec: &CredentialRecord,
    policy: &SeverityPolicy,
) -> Severity {
    if rec.context.internal_decoy {
        sev.max(policy.internal_decoy_floor)
    } else {
        sev
    }
}
