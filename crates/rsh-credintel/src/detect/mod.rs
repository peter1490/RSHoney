//! Pattern detection over the stream of protected records.
//!
//! * **Volume patterns** — brute force, password spraying, credential stuffing — are
//!   evaluated per source over a short window (`burst`), per source over a long window
//!   (`low_and_slow`, reported only when the short window never fired for the same thing),
//!   and over all sources together (`distributed`, reported only when enough distinct
//!   sources contributed and no single source already fired). Passwords and offered public
//!   keys are counted in separate windows, so that a client which offers its keys before each
//!   password does not dilute the password ratios.
//! * **Default credentials**: pairs from a descriptor list supplied as data.
//! * **Reuse**: the same pair on several decoys or products.
//! * **Shared word lists**: MinHash similarity of per-source secret sets, reported by
//!   [`Detectors::sweep`] as similarity links.
//!
//! Every threshold lives in [`DetectionConfig`]; every structure is capped (see the README
//! for the memory budget and eviction policy).

pub(crate) mod defaults;
pub(crate) mod reuse;
pub(crate) mod snapshot;
pub(crate) mod window;
pub(crate) mod wordlist;

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv6Addr};

use serde::{Deserialize, Serialize};

pub use defaults::{DefaultCredentialDescriptor, DefaultCredentialList};
pub use reuse::ReuseConfig;
pub use snapshot::{
    DETECTOR_SNAPSHOT_VERSION, DedupEntrySnapshot, DetectorRestoreReport, DetectorSnapshot,
    FiredSnapshot, KeyLaneSnapshot, RecentSnapshot, ReusePairSnapshot, ScopeSnapshot,
    SourceScopeSnapshot, WindowEventSnapshot, WindowSnapshot, WordlistSketchSnapshot,
};
pub use window::Thresholds;
pub use wordlist::{SimilarityLink, WordlistConfig};

use self::defaults::DefaultMatcher;
use self::reuse::{ReuseInput, ReuseTracker};
use self::window::{Ev, K, NextKeys, SCOPE_KEY, Trigger, WindowState};
use self::wordlist::WordlistTracker;
use crate::directory::{DirectoryMatch, MatchClass};
use crate::finding::{
    Entities, EvidenceRef, Finding, FindingDetail, FindingKind, FindingVariant, Severity,
    SeverityPolicy, Window, finding_id,
};
use crate::keys::{KeyId, KeyProvider, KeyedHash};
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

/// Detectors for secrets that cannot be compared: the keyed hash of a challenge–response
/// exchange (NTLM…) is unique per exchange, and hashes sent as such are counted the same way.
/// "Distinct secrets per user" is meaningless there, so brute force counts the attempts per
/// user name, and spraying the user names one source tries with few attempts each. Whether
/// those attempts used one password cannot be told.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AttemptConfig {
    /// Enabled.
    pub enabled: bool,
    /// Kinds of secret counted this way (`challenge_response`, `hash`). Clear-text
    /// passwords always go through the volume detectors instead.
    pub kinds: Vec<SecretKind>,
    /// Window length.
    pub window_secs: u64,
    /// Events kept per source.
    pub max_events: usize,
    /// Attempts against one user name from one source within the window.
    pub min_attempts_per_user: u32,
    /// Attempts against one user name across sources within the window (distributed
    /// variant; needs `distributed.enabled` and `distributed.min_sources` sources).
    pub distributed_min_attempts_per_user: u32,
    /// Spraying: user names tried from one source within the window; 0 turns it off.
    pub min_users: u32,
    /// Spraying: average attempts per user name, at most (a sprayer tries each account a
    /// few times).
    pub max_attempts_per_user: u32,
    /// Spraying: user names tried across sources within the window (distributed variant);
    /// 0 turns it off.
    pub distributed_min_users: u32,
}

impl Default for AttemptConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            kinds: vec![SecretKind::ChallengeResponse, SecretKind::Hash],
            window_secs: 3600,
            max_events: 2048,
            min_attempts_per_user: 20,
            distributed_min_attempts_per_user: 30,
            min_users: 15,
            max_attempts_per_user: 3,
            distributed_min_users: 25,
        }
    }
}

/// Public keys offered for authentication. A key is the same secret at every offer, so it
/// goes through the volume detectors like a password: many keys against one user name (brute
/// force), one key against many user names (spraying), many (user name, key) pairs
/// (stuffing), and reuse across decoys. Keys are counted apart from passwords; window
/// lengths, caps, `low_and_slow` and `distributed` are those of [`DetectionConfig`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PublicKeyConfig {
    /// Enabled.
    pub enabled: bool,
    /// Short-window thresholds (burst and distributed).
    pub short: Thresholds,
    /// Long-window thresholds (low-and-slow). A partial override takes the values it omits
    /// from [`Thresholds::long_default`].
    #[serde(deserialize_with = "window::long_thresholds")]
    pub long: Thresholds,
}

impl Default for PublicKeyConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            short: Thresholds::short_default(),
            long: Thresholds::long_default(),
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
    /// Sources tracked (an IPv4 address or an IPv6 /64 each). When full, the source seen
    /// least recently is evicted.
    pub max_scopes: usize,
    /// Events kept across all per-source windows. When exceeded, least recently seen
    /// sources are evicted until under the budget.
    pub max_total_events: usize,
    /// A burst finding for the same (kind, subject) is repeated at most this often.
    pub realert_after_secs: u64,
    /// Short-window thresholds.
    pub short: Thresholds,
    /// Long-window thresholds. A partial override takes the values it omits from
    /// [`Thresholds::long_default`].
    #[serde(deserialize_with = "window::long_thresholds")]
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
    /// Attempt-count brute force for challenge–response and hash attempts.
    pub attempts: AttemptConfig,
    /// Public-key attempts.
    pub public_keys: PublicKeyConfig,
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
            attempts: AttemptConfig::default(),
            public_keys: PublicKeyConfig::default(),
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

    pub(crate) fn entries(&self) -> impl Iterator<Item = (&String, &u64)> {
        self.map.iter()
    }

    pub(crate) fn restore(&mut self, mut entries: Vec<(String, u64)>, cap: usize) {
        self.map.clear();
        entries.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        for (k, t) in entries.into_iter().take(cap) {
            self.map.entry(k).or_insert(t);
        }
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
    /// Fingerprint of an offered public key.
    fingerprint: Option<String>,
}

/// The two streams of the volume detectors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stream {
    Passwords,
    Keys,
}

/// Volume windows of one stream and what they reported.
#[derive(Debug)]
struct Lane {
    short: WindowState,
    long: Option<WindowState>,
    fired_short: HashMap<(FindingKind, K), u64>,
    fired_long: HashMap<(FindingKind, K), u64>,
}

impl Lane {
    fn new(cfg: &DetectionConfig, stream: Stream, global: bool) -> Self {
        let (short, long) = match stream {
            Stream::Passwords => (&cfg.short, &cfg.long),
            Stream::Keys => (&cfg.public_keys.short, &cfg.public_keys.long),
        };
        let short_ms = cfg.short_window_secs.saturating_mul(1000);
        let long_ms = cfg.long_window_secs.saturating_mul(1000);
        let max_short = if global {
            cfg.distributed.max_events
        } else {
            cfg.max_events_short
        };
        Self {
            short: WindowState::new(
                short_ms,
                max_short,
                short.stuffing_max_attempts_per_pair,
                global,
            ),
            long: (!global && cfg.low_and_slow).then(|| {
                WindowState::new(
                    long_ms,
                    cfg.max_events_long,
                    long.stuffing_max_attempts_per_pair,
                    false,
                )
            }),
            fired_short: HashMap::new(),
            fired_long: HashMap::new(),
        }
    }

    fn remap(&mut self, map: &HashMap<K, K>) {
        remap_fired(&mut self.fired_short, map);
        remap_fired(&mut self.fired_long, map);
    }
}

#[derive(Debug)]
struct ScopeState {
    passwords: Lane,
    /// Public-key windows, created at the first key offered.
    keys: Option<Lane>,
    /// Attempt-count window (challenge–response, hashes).
    attempts: Option<WindowState>,
    last_seen: u64,
    fired_attempts: HashMap<(FindingKind, K), u64>,
    recent: VecDeque<Recent>,
    last_real_hit: Option<u64>,
    last_privileged_hit: Option<u64>,
}

impl ScopeState {
    fn new(cfg: &DetectionConfig, global: bool) -> Self {
        let attempts_ms = cfg.attempts.window_secs.saturating_mul(1000);
        let max_attempts = if global {
            cfg.distributed.max_events
        } else {
            cfg.attempts.max_events
        };
        Self {
            passwords: Lane::new(cfg, Stream::Passwords, global),
            keys: None,
            attempts: cfg
                .attempts
                .enabled
                .then(|| WindowState::new(attempts_ms, max_attempts, u32::MAX, global)),
            last_seen: 0,
            fired_attempts: HashMap::new(),
            recent: VecDeque::new(),
            last_real_hit: None,
            last_privileged_hit: None,
        }
    }

    fn events(&self) -> usize {
        self.windows().map(WindowState::len).sum()
    }

    fn windows_mut(&mut self) -> impl Iterator<Item = &mut WindowState> {
        std::iter::once(&mut self.passwords)
            .chain(self.keys.as_mut())
            .flat_map(|l| std::iter::once(&mut l.short).chain(l.long.as_mut()))
            .chain(self.attempts.as_mut())
    }

    fn windows(&self) -> impl Iterator<Item = &WindowState> {
        std::iter::once(&self.passwords)
            .chain(self.keys.as_ref())
            .flat_map(|l| std::iter::once(&l.short).chain(l.long.as_ref()))
            .chain(self.attempts.as_ref())
    }

    /// Pushes `recent` and the hit times shared by every window of the scope.
    fn note(&mut self, t: u64, recent: Recent, real: bool, privileged: bool, max_evidence: usize) {
        self.last_seen = self.last_seen.max(t);
        if real {
            self.last_real_hit = Some(t);
        }
        if privileged {
            self.last_privileged_hit = Some(t);
        }
        self.recent.push_back(recent);
        while self.recent.len() > max_evidence {
            self.recent.pop_front();
        }
    }
}

/// Re-keys a firing map through `map` (old key to next-pepper key); entries whose key has
/// no mapping are dropped, scope-wide entries are kept.
fn remap_fired(m: &mut HashMap<(FindingKind, K), u64>, map: &HashMap<K, K>) {
    let old = std::mem::take(m);
    for ((kind, k), t) in old {
        let nk = if k == SCOPE_KEY {
            Some(k)
        } else {
            map.get(&k).copied()
        };
        if let Some(nk) = nk {
            let e = m.entry((kind, nk)).or_insert(t);
            *e = (*e).max(t);
        }
    }
}

/// What counts as one source: an IPv4 address, or an IPv6 /64, which one host is commonly
/// given whole. Without this a single host could fill every table with addresses.
pub(crate) fn source_of(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from_bits(v6.to_bits() & !u128::from(u64::MAX))),
        v4 => v4,
    }
}

fn source_key(ip: IpAddr) -> K {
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
}

fn recent_of(rec: &CredentialRecord) -> Recent {
    Recent {
        evidence: EvidenceRef {
            record_id: rec.record_id.clone(),
            session_id: rec.context.session_id.clone(),
            observed_at: rec.context.observed_at,
        },
        username: clip_name(&rec.username_display()),
        source: rec.context.source_ip,
        decoy: rec.context.decoy_id.clone(),
        product: rec.context.product.clone(),
        service: rec.context.service.clone(),
        fingerprint: rec.secret.public_key_fingerprint.as_deref().map(clip_name),
    }
}

/// Records a firing time, keeping the map bounded.
fn note_fired(m: &mut HashMap<(FindingKind, K), u64>, key: (FindingKind, K), t: u64, keep_ms: u64) {
    if !m.contains_key(&key) && m.len() >= MAX_FIRED {
        m.retain(|_, v| t.saturating_sub(*v) < keep_ms);
        if m.len() >= MAX_FIRED
            && let Some(oldest) = m.iter().min_by_key(|(k, v)| (**v, **k)).map(|(k, _)| *k)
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
    /// Sources with window state (an IPv4 address or an IPv6 /64 each).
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
    /// Events held in attempt-count windows (per source and all sources).
    #[serde(default)]
    pub attempt_events: usize,
    /// Events dropped by a re-keying at the end of a dual-hash period (no next-pepper keys).
    #[serde(default)]
    pub rekey_dropped: u64,
    /// Sources whose window state was forgotten to keep within `max_scopes` or
    /// `max_total_events`, since this process started.
    #[serde(default)]
    pub evicted_sources: u64,
    /// The same for word-list sketches (`wordlist.max_sources`).
    #[serde(default)]
    pub evicted_wordlist_sources: u64,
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
    key_burst_fired: HashMap<(FindingKind, K), u64>,
    attempts_fired: HashMap<(FindingKind, K), u64>,
    reuse: ReuseTracker,
    wordlist: WordlistTracker,
    defaults: Option<DefaultMatcher>,
    dedup: Dedup,
    reported_links: HashSet<(IpAddr, IpAddr)>,
    /// Pepper that will become current (dual-hash period): its hashes are kept beside the
    /// state's own keys.
    next_pepper: Option<KeyId>,
    /// Pepper the state is keyed under (that of the latest record).
    state_pepper: Option<KeyId>,
    /// Pepper of the next-pepper keys held in the state.
    state_next: Option<KeyId>,
    rekey_dropped: u64,
    evicted_sources: u64,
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
            key_burst_fired: HashMap::new(),
            attempts_fired: HashMap::new(),
            reuse: ReuseTracker::default(),
            wordlist,
            defaults: None,
            dedup: Dedup::default(),
            reported_links: HashSet::new(),
            next_pepper: None,
            state_pepper: None,
            state_next: None,
            rekey_dropped: 0,
            evicted_sources: 0,
        }
    }

    /// Sets the pepper that will become current. While set, the detectors keep each
    /// attempt's keys under it, so that the switch re-keys the state instead of
    /// restarting it.
    /// Clearing it keeps the next-pepper keys already held: the switch may still come.
    pub fn set_next_pepper(&mut self, next: Option<KeyId>) {
        if next.is_some() && self.state_next.is_some() && next != self.state_next {
            self.strip_next();
        }
        self.next_pepper = next;
    }

    fn strip_next(&mut self) {
        for s in self.scopes.values_mut() {
            s.windows_mut().for_each(WindowState::strip_next);
        }
        self.global.windows_mut().for_each(WindowState::strip_next);
        self.reuse.strip_next();
        self.state_next = None;
    }

    /// Keys of `rec` under the next pepper, if it carries hashes under it.
    fn next_hashes<'r>(
        &self,
        rec: &'r CredentialRecord,
    ) -> Option<&'r crate::observation::AltHashes> {
        let next = self.next_pepper.as_ref()?;
        rec.alt_hashes.iter().find(|a| &a.pepper_id == next)
    }

    /// Notes the pepper of `rec`'s hashes. When it is the pepper whose keys the state holds
    /// beside its own (the end of a dual-hash period), the state is re-keyed under it.
    fn note_pepper(&mut self, rec: &CredentialRecord) {
        let Some(p) = rec
            .user_hash
            .as_ref()
            .or(rec.secret.secret_hash.as_ref())
            .map(|h| &h.key_id)
        else {
            return;
        };
        if self.state_pepper.as_ref() == Some(p) {
            return;
        }
        if self.state_pepper.is_some() && self.state_next.as_ref() == Some(p) {
            self.rekey();
        } else if self.state_next.is_some() {
            self.strip_next();
        }
        self.state_pepper = Some(p.clone());
    }

    /// Switches every structure to the next-pepper keys it holds.
    fn rekey(&mut self) {
        let mut map: HashMap<K, K> = HashMap::new();
        let all = self
            .scopes
            .values()
            .flat_map(ScopeState::windows)
            .chain(self.global.windows());
        for w in all {
            for e in w.events() {
                if let Some(n) = e.next {
                    map.insert(e.user, n.user);
                    map.insert(e.secret, n.secret);
                }
            }
        }
        let mut dropped = 0usize;
        for s in self.scopes.values_mut() {
            for w in s.windows_mut() {
                dropped = dropped.saturating_add(w.rekey());
            }
            s.passwords.remap(&map);
            if let Some(keys) = s.keys.as_mut() {
                keys.remap(&map);
            }
            remap_fired(&mut s.fired_attempts, &map);
        }
        for w in self.global.windows_mut() {
            dropped = dropped.saturating_add(w.rekey());
        }
        self.global.passwords.remap(&map);
        if let Some(keys) = self.global.keys.as_mut() {
            keys.remap(&map);
        }
        remap_fired(&mut self.global.fired_attempts, &map);
        remap_fired(&mut self.burst_fired, &map);
        remap_fired(&mut self.key_burst_fired, &map);
        remap_fired(&mut self.attempts_fired, &map);
        dropped = dropped.saturating_add(self.reuse.rekey());
        self.total_events = self.scopes.values().map(ScopeState::events).sum();
        self.rekey_dropped = self
            .rekey_dropped
            .saturating_add(u64::try_from(dropped).unwrap_or(u64::MAX));
        self.state_next = None;
        tracing::info!(dropped, "detector state re-keyed under the new pepper");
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
            global_events: std::iter::once(&self.global.passwords)
                .chain(self.global.keys.as_ref())
                .map(|l| l.short.len())
                .sum(),
            reuse_pairs: self.reuse.len(),
            wordlist_sources: self.wordlist.len(),
            dedup_entries: self.dedup.len(),
            attempt_events: self
                .scopes
                .values()
                .chain(std::iter::once(&self.global))
                .map(|s| s.attempts.as_ref().map_or(0, WindowState::len))
                .sum(),
            rekey_dropped: self.rekey_dropped,
            evicted_sources: self.evicted_sources,
            evicted_wordlist_sources: self.wordlist.evicted(),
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
        self.note_pepper(rec);

        if rec.secret.kind != SecretKind::Plaintext
            && self.cfg.attempts.enabled
            && self.cfg.attempts.kinds.contains(&rec.secret.kind)
        {
            if let Some(user) = rec.user_hash.as_ref() {
                self.observe_attempt(rec, user, ctx, env, policy, &mut out);
            }
            return out;
        }

        let stream = match rec.secret.kind {
            SecretKind::Plaintext => Stream::Passwords,
            SecretKind::PublicKey if self.cfg.public_keys.enabled => Stream::Keys,
            _ => return out,
        };
        let (Some(user), Some(secret), Some(pair)) = (
            rec.user_hash.as_ref(),
            rec.secret.secret_hash.as_ref(),
            rec.secret.pair_hash.as_ref(),
        ) else {
            return out;
        };
        let ip = source_of(rec.context.source_ip);
        let alt = self.next_hashes(rec);
        let next = alt.and_then(|a| {
            Some(NextKeys {
                user: short_key(a.user_hash.as_ref()?),
                secret: short_key(a.secret_hash.as_ref()?),
                pair: short_key(a.pair_hash.as_ref()?),
            })
        });
        if next.is_some() {
            self.state_next.clone_from(&self.next_pepper);
        }
        let ev = Ev {
            t,
            user: short_key(user),
            secret: short_key(secret),
            pair: short_key(pair),
            source: source_key(ip),
            email: ctx.name.is_some_and(NormalizedName::is_email_shaped),
            next,
        };
        let class = ctx.directory.map(|d| d.class);
        let real = class.is_some_and(MatchClass::is_real);
        let privileged = matches!(
            class,
            Some(MatchClass::RealPrivileged | MatchClass::RealExecutive)
        );
        let recent = recent_of(rec);
        let (short_th, long_th) = match stream {
            Stream::Passwords => (self.cfg.short.clone(), self.cfg.long.clone()),
            Stream::Keys => (
                self.cfg.public_keys.short.clone(),
                self.cfg.public_keys.long.clone(),
            ),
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
            scope.note(t, recent.clone(), real, privileged, max_evidence);
            let (lane, burst_fired) = match stream {
                Stream::Passwords => (&mut scope.passwords, &mut self.burst_fired),
                Stream::Keys => (
                    scope
                        .keys
                        .get_or_insert_with(|| Lane::new(&self.cfg, stream, false)),
                    &mut self.key_burst_fired,
                ),
            };
            lane.short.push(ev);
            for trig in lane.short.evaluate(&ev, &short_th, None) {
                let key = (trig.kind, trig.subkey);
                if fired_within(&lane.fired_short, &key, t, realert_ms) {
                    continue;
                }
                note_fired(&mut lane.fired_short, key, t, long_ms.max(realert_ms));
                note_fired(burst_fired, key, t, short_ms);
                short_triggers.push(trig);
            }
            if let Some(long) = lane.long.as_mut() {
                long.push(ev);
                for trig in long.evaluate(&ev, &long_th, None) {
                    let key = (trig.kind, trig.subkey);
                    if fired_within(&lane.fired_short, &key, t, long_ms)
                        || fired_within(&lane.fired_long, &key, t, long_ms)
                    {
                        continue;
                    }
                    note_fired(&mut lane.fired_long, key, t, long_ms);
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
            g.note(t, recent.clone(), real, privileged, max_evidence);
            let (lane, burst_fired) = match stream {
                Stream::Passwords => (&mut g.passwords, &self.burst_fired),
                Stream::Keys => (
                    g.keys
                        .get_or_insert_with(|| Lane::new(&self.cfg, stream, true)),
                    &self.key_burst_fired,
                ),
            };
            lane.short.push(ev);
            let min_sources = self.cfg.distributed.min_sources.max(2);
            let mut triggers = Vec::new();
            for trig in lane.short.evaluate(&ev, &short_th, Some(min_sources)) {
                let key = (trig.kind, trig.subkey);
                if fired_within(burst_fired, &key, t, short_ms)
                    || fired_within(&lane.fired_short, &key, t, realert_ms)
                {
                    continue;
                }
                note_fired(&mut lane.fired_short, key, t, realert_ms);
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
                source: rec.context.source_ip,
                username: &username,
                secret_hash: secret,
                next: alt.and_then(|a| {
                    Some((short_key(a.pair_hash.as_ref()?), a.secret_hash.as_ref()?))
                }),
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
                    public_key_fingerprints: recent.fingerprint.iter().cloned().collect(),
                    ..Entities::default()
                },
                counts,
                evidence: vec![recent.evidence.clone()],
                detail: FindingDetail::None,
            });
        }

        // Word lists. During a dual-hash period both hashes are sketched, so that sources
        // seen across the switch stay comparable.
        let prefix_of = |h: &KeyedHash| {
            let mut prefix = [0u8; 8];
            prefix.copy_from_slice(&h.value[..8]);
            u64::from_be_bytes(prefix)
        };
        let next_secret = alt.and_then(|a| a.secret_hash.as_ref()).map(prefix_of);
        self.wordlist
            .observe(&self.cfg.wordlist, ip, prefix_of(secret), t);
        if let Some(p) = next_secret {
            self.wordlist.observe(&self.cfg.wordlist, ip, p, t);
        }

        self.enforce_budget(ip);
        out
    }

    /// Attempt-count brute force for one challenge–response or hash attempt.
    fn observe_attempt(
        &mut self,
        rec: &CredentialRecord,
        user: &KeyedHash,
        ctx: &RecordContext<'_>,
        env: &dyn rsh_base::Env,
        policy: &SeverityPolicy,
        out: &mut Vec<Finding>,
    ) {
        let t = rec.context.observed_at.unix_millis();
        let ip = source_of(rec.context.source_ip);
        let next = self
            .next_hashes(rec)
            .and_then(|a| a.user_hash.as_ref())
            .map(|u| NextKeys {
                user: short_key(u),
                secret: SCOPE_KEY,
                pair: SCOPE_KEY,
            });
        if next.is_some() {
            self.state_next.clone_from(&self.next_pepper);
        }
        let ev = Ev {
            t,
            user: short_key(user),
            secret: SCOPE_KEY,
            pair: SCOPE_KEY,
            source: source_key(ip),
            email: ctx.name.is_some_and(NormalizedName::is_email_shaped),
            next,
        };
        let class = ctx.directory.map(|d| d.class);
        let real = class.is_some_and(MatchClass::is_real);
        let privileged = matches!(
            class,
            Some(MatchClass::RealPrivileged | MatchClass::RealExecutive)
        );
        let recent = recent_of(rec);
        let acfg = self.cfg.attempts.clone();
        let window_ms = acfg.window_secs.saturating_mul(1000);
        let realert_ms = self.cfg.realert_after_secs.saturating_mul(1000);
        let long_ms = self.cfg.long_window_secs.saturating_mul(1000);
        let max_evidence = self.cfg.max_evidence.max(1);

        self.ensure_scope(ip, t);
        let mut local: Option<(Vec<Trigger>, Vec<Recent>, bool, bool)> = None;
        if let Some(scope) = self.scopes.get_mut(&ip) {
            let before = scope.events();
            scope.note(t, recent.clone(), real, privileged, max_evidence);
            let mut triggers = Vec::new();
            if let Some(w) = scope.attempts.as_mut() {
                w.push(ev);
                let found = [
                    w.evaluate_attempts(&ev, acfg.min_attempts_per_user, None),
                    w.evaluate_accounts(acfg.min_users, acfg.max_attempts_per_user, None),
                ];
                for tr in found.into_iter().flatten() {
                    let key = (tr.kind, tr.subkey);
                    if !fired_within(&scope.fired_attempts, &key, t, realert_ms) {
                        note_fired(&mut scope.fired_attempts, key, t, window_ms.max(realert_ms));
                        note_fired(&mut self.attempts_fired, key, t, window_ms);
                        triggers.push(tr);
                    }
                }
            }
            let after = scope.events();
            self.total_events = self
                .total_events
                .saturating_add(after)
                .saturating_sub(before);
            if !triggers.is_empty() {
                let real_recent = scope
                    .last_real_hit
                    .is_some_and(|h| t.saturating_sub(h) < long_ms);
                let priv_recent = scope
                    .last_privileged_hit
                    .is_some_and(|h| t.saturating_sub(h) < long_ms);
                local = Some((
                    triggers,
                    scope.recent.iter().cloned().collect(),
                    real_recent,
                    priv_recent,
                ));
            }
        }
        if let Some((triggers, list, r, p)) = &local {
            for tr in triggers {
                out.push(self.pattern_finding(
                    rec,
                    tr,
                    FindingVariant::Burst,
                    list,
                    *r,
                    *p,
                    env,
                    policy,
                ));
            }
        }

        if self.cfg.distributed.enabled {
            let min_sources = self.cfg.distributed.min_sources.max(2);
            let g = &mut self.global;
            g.note(t, recent, real, privileged, max_evidence);
            let mut triggers = Vec::new();
            if let Some(w) = g.attempts.as_mut() {
                w.push(ev);
                let found = [
                    w.evaluate_attempts(
                        &ev,
                        acfg.distributed_min_attempts_per_user,
                        Some(min_sources),
                    ),
                    w.evaluate_accounts(
                        acfg.distributed_min_users,
                        acfg.max_attempts_per_user,
                        Some(min_sources),
                    ),
                ];
                for tr in found.into_iter().flatten() {
                    let key = (tr.kind, tr.subkey);
                    if !fired_within(&self.attempts_fired, &key, t, window_ms)
                        && !fired_within(&g.fired_attempts, &key, t, realert_ms)
                    {
                        note_fired(&mut g.fired_attempts, key, t, realert_ms);
                        triggers.push(tr);
                    }
                }
            }
            let list: Vec<Recent> = g.recent.iter().cloned().collect();
            let r = g
                .last_real_hit
                .is_some_and(|h| t.saturating_sub(h) < window_ms);
            let p = g
                .last_privileged_hit
                .is_some_and(|h| t.saturating_sub(h) < window_ms);
            for tr in triggers {
                out.push(self.pattern_finding(
                    rec,
                    &tr,
                    FindingVariant::Distributed,
                    &list,
                    r,
                    p,
                    env,
                    policy,
                ));
            }
        }
        self.enforce_budget(ip);
    }

    /// `ip` must be a [`source_of`] address.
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
            // The address breaks ties: the order of the map must not choose the victim.
            .min_by_key(|(ip, s)| (s.last_seen, **ip))
            .map(|(ip, _)| *ip);
        match victim.and_then(|ip| self.scopes.remove(&ip)) {
            Some(s) => {
                self.evicted_sources = self.evicted_sources.saturating_add(1);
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
            let source = source_of(rec.context.source_ip);
            let key = format!("default|{source}|{}", hit.descriptor_id);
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
                // The hash of an exchange names no password.
                if let Some(h) = rec.secret.secret_hash.as_ref().filter(|_| !trig.blind) {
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
        let key_offer = rec.secret.kind == SecretKind::PublicKey;
        if key_offer {
            // Fingerprints are public: name the keys so that an analyst can look them up.
            let own = rec.secret.public_key_fingerprint.as_deref().map(clip_name);
            if trig.kind != FindingKind::PasswordSpraying {
                let user = clip_name(&rec.username_display());
                for r in recent {
                    if trig.kind == FindingKind::BruteForce && r.username != user {
                        continue;
                    }
                    if let Some(f) = &r.fingerprint {
                        push_unique(&mut entities.public_key_fingerprints, f.clone(), max_ev);
                    }
                }
            } else {
                entities.public_key_fingerprints.extend(own);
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
                secret_kind: key_offer
                    .then_some(SecretKind::PublicKey)
                    .or(trig.blind.then_some(rec.secret.kind)),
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
        public_key_fingerprints: rec.secret.public_key_fingerprint.iter().cloned().collect(),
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

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(n: u8) -> IpAddr {
        IpAddr::from([203, 0, 113, n])
    }

    #[test]
    fn sources_seen_at_the_same_time_are_evicted_lowest_address_first() {
        // Every detector has maps with their own iteration order.
        for _ in 0..8 {
            let cfg = DetectionConfig {
                max_scopes: 32,
                ..DetectionConfig::default()
            };
            let mut d = Detectors::new(cfg);
            for n in (0..32).rev() {
                d.ensure_scope(addr(n), 5_000);
            }
            for n in 0..8 {
                assert!(d.evict_lru(None));
                assert!(!d.scopes.contains_key(&addr(n)), "{n}");
            }
            assert_eq!(d.scopes.len(), 24);
        }
    }

    #[test]
    fn firings_of_the_same_time_are_forgotten_lowest_key_first() {
        let key = |i: usize| {
            let mut k = K::default();
            k[..8].copy_from_slice(&(i as u64).to_be_bytes());
            (FindingKind::BruteForce, k)
        };
        for _ in 0..4 {
            let mut fired = HashMap::new();
            for i in (0..MAX_FIRED).rev() {
                note_fired(&mut fired, key(i), 10, 1_000);
            }
            note_fired(&mut fired, key(MAX_FIRED), 10, 1_000);
            assert_eq!(fired.len(), MAX_FIRED);
            assert!(!fired.contains_key(&key(0)));
            assert!(fired.contains_key(&key(1)) && fired.contains_key(&key(MAX_FIRED)));
        }
    }
}
