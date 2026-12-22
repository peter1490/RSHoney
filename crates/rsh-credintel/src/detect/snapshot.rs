//! Serialisable detector state, for checkpoints: what [`super::Detectors`] holds, minus the
//! configuration and the default-credential list (both supplied again at start-up).
//!
//! A snapshot holds no clear secret and no full keyed hash of a secret in the windows: only
//! the 16-byte key prefixes the windows already use, hex-encoded. Reuse pairs keep the full
//! keyed hash they report. Restoring applies the *current* configuration's caps, so a
//! snapshot taken under larger limits is cut (newest data kept) rather than refused.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use super::reuse::PairInfo;
use super::window::{Ev, K, NextKeys, WindowState};
use super::wordlist::Sketch;
use super::{Detectors, Lane, Recent, ScopeState, Stream, clip_name, note_fired, source_of};
use crate::finding::{EvidenceRef, FindingKind};
use crate::keys::{KeyId, KeyedHash};
use crate::store::StoreError;

/// Current [`DetectorSnapshot::version`].
pub const DETECTOR_SNAPSHOT_VERSION: u32 = 1;

/// Keys of an event under the next pepper of a rotation (hex key prefixes).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NextKeysSnapshot {
    /// User-name key.
    pub user: String,
    /// Secret key.
    pub secret: String,
    /// Pair key.
    pub pair: String,
}

/// One event of a detection window. Keys are hex-encoded 16-byte prefixes of keyed hashes;
/// `source` is the address in 16 bytes (IPv4 in the first four).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WindowEventSnapshot {
    /// Observation time, Unix milliseconds.
    pub t: u64,
    /// User-name key.
    pub user: String,
    /// Secret key.
    pub secret: String,
    /// Pair key.
    pub pair: String,
    /// Source key.
    pub source: String,
    /// Whether the user name was e-mail shaped.
    #[serde(default)]
    pub email: bool,
    /// Keys under the next pepper (dual-hash period).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next: Option<NextKeysSnapshot>,
}

/// One detection window.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WindowSnapshot {
    /// Latest time seen, Unix milliseconds.
    pub latest: u64,
    /// Events, oldest first.
    pub events: Vec<WindowEventSnapshot>,
}

/// When a (kind, subject) last fired.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FiredSnapshot {
    /// Finding kind.
    pub kind: FindingKind,
    /// Subject key (hex).
    pub subject: String,
    /// Firing time, Unix milliseconds.
    pub at: u64,
}

/// One recent record of a scope (evidence of the next pattern finding).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecentSnapshot {
    /// Evidence reference.
    pub evidence: EvidenceRef,
    /// User name for display.
    pub username: String,
    /// Source address.
    pub source: IpAddr,
    /// Decoy.
    pub decoy: String,
    /// Product profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    /// Service.
    pub service: String,
    /// Fingerprint of an offered public key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
}

/// Public-key windows of one scope and what they reported.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyLaneSnapshot {
    /// Short (burst) window.
    pub short: WindowSnapshot,
    /// Long (low-and-slow) window.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub long: Option<WindowSnapshot>,
    /// Short-window firings.
    #[serde(default)]
    pub fired_short: Vec<FiredSnapshot>,
    /// Long-window firings.
    #[serde(default)]
    pub fired_long: Vec<FiredSnapshot>,
}

/// State of one scope (a source, or every source together).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeSnapshot {
    /// Short (burst) window.
    pub short: WindowSnapshot,
    /// Long (low-and-slow) window.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub long: Option<WindowSnapshot>,
    /// Attempt-count window.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempts: Option<WindowSnapshot>,
    /// Public-key windows (absent until a key was offered).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keys: Option<KeyLaneSnapshot>,
    /// Latest observation, Unix milliseconds.
    pub last_seen: u64,
    /// Short-window firings.
    #[serde(default)]
    pub fired_short: Vec<FiredSnapshot>,
    /// Long-window firings.
    #[serde(default)]
    pub fired_long: Vec<FiredSnapshot>,
    /// Attempt-count firings.
    #[serde(default)]
    pub fired_attempts: Vec<FiredSnapshot>,
    /// Recent records, oldest first.
    #[serde(default)]
    pub recent: Vec<RecentSnapshot>,
    /// Latest attempt on a real account.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_real_hit: Option<u64>,
    /// Latest attempt on a privileged or executive account.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_privileged_hit: Option<u64>,
}

/// State of one source.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceScopeSnapshot {
    /// Source address.
    pub source: IpAddr,
    /// Its state.
    pub scope: ScopeSnapshot,
}

/// One (user name, secret) pair tracked for reuse.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReusePairSnapshot {
    /// Pair key (hex).
    pub pair: String,
    /// First seen, Unix milliseconds.
    pub first: u64,
    /// Last seen, Unix milliseconds.
    pub last: u64,
    /// Attempts.
    pub attempts: u64,
    /// Decoys seen.
    #[serde(default)]
    pub decoys: Vec<String>,
    /// Products seen.
    #[serde(default)]
    pub products: Vec<String>,
    /// Sources seen.
    #[serde(default)]
    pub sources: Vec<IpAddr>,
    /// User name for display.
    pub username: String,
    /// Keyed hash of the secret.
    pub secret_hash: KeyedHash,
    /// Already reported for decoys.
    #[serde(default)]
    pub fired_decoys: bool,
    /// Already reported for products.
    #[serde(default)]
    pub fired_products: bool,
    /// Pair key under the next pepper (hex).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_pair: Option<String>,
    /// Secret hash under the next pepper.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_secret_hash: Option<KeyedHash>,
}

/// The word-list sketch of one source.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WordlistSketchSnapshot {
    /// Source address.
    pub source: IpAddr,
    /// MinHash minima.
    pub mins: Vec<u64>,
    /// Secret-hash prefixes counted (distinct count only).
    #[serde(default)]
    pub counted: Vec<u64>,
    /// Whether the distinct count saturated.
    #[serde(default)]
    pub saturated: bool,
    /// Latest observation, Unix milliseconds.
    pub last_seen: u64,
}

/// One de-duplication entry (keys hold addresses and identifiers, never secrets).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DedupEntrySnapshot {
    /// Key.
    pub key: String,
    /// Last emission, Unix milliseconds.
    pub at: u64,
}

/// Serialisable state of every detector.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DetectorSnapshot {
    /// Format version ([`DETECTOR_SNAPSHOT_VERSION`]).
    pub version: u32,
    /// Word-list hash seed of the detectors that took it.
    pub wordlist_seed: u64,
    /// Word-list hash count of the detectors that took it.
    pub wordlist_num_hashes: usize,
    /// Pepper the state is keyed under.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_pepper: Option<KeyId>,
    /// Pepper of the next-pepper keys held (dual-hash period).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_next: Option<KeyId>,
    /// Per-source state.
    #[serde(default)]
    pub scopes: Vec<SourceScopeSnapshot>,
    /// All-sources state.
    pub global: ScopeSnapshot,
    /// Burst firings across sources (suppress distributed duplicates).
    #[serde(default)]
    pub burst_fired: Vec<FiredSnapshot>,
    /// Attempt-count firings across sources.
    #[serde(default)]
    pub attempts_fired: Vec<FiredSnapshot>,
    /// Public-key burst firings across sources.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub key_burst_fired: Vec<FiredSnapshot>,
    /// Reuse pairs, first seen first.
    #[serde(default)]
    pub reuse: Vec<ReusePairSnapshot>,
    /// Word-list sketches.
    #[serde(default)]
    pub wordlist: Vec<WordlistSketchSnapshot>,
    /// De-duplication entries.
    #[serde(default)]
    pub dedup: Vec<DedupEntrySnapshot>,
    /// Word-list links already reported.
    #[serde(default)]
    pub reported_links: Vec<(IpAddr, IpAddr)>,
    /// Events dropped by past re-keyings.
    #[serde(default)]
    pub rekey_dropped: u64,
}

/// What a detector restore kept and dropped.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectorRestoreReport {
    /// Sources restored.
    pub scopes: usize,
    /// Events restored across per-source windows.
    pub events: usize,
    /// Sources dropped (over `max_scopes` or the event budget).
    pub dropped_scopes: usize,
    /// Events dropped (malformed keys, window caps, disabled windows).
    pub dropped_events: usize,
    /// Reuse pairs restored.
    pub reuse_pairs: usize,
    /// Reuse pairs dropped.
    pub dropped_pairs: usize,
    /// Word-list sketches restored.
    pub wordlist_sources: usize,
    /// Word-list sketches dropped (cap, or another hash seed or count).
    pub dropped_sketches: usize,
    /// De-duplication entries restored.
    pub dedup_entries: usize,
}

/// A snapshot that cannot be restored.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SnapshotError {
    /// Unsupported format version.
    #[error("snapshot version {found} is not supported (expected {expected})")]
    Version {
        /// Version found.
        found: u32,
        /// Version supported.
        expected: u32,
    },
    /// The aggregate store refused its part.
    #[error(transparent)]
    Store(#[from] StoreError),
}

fn k_hex(k: &K) -> String {
    hex::encode(k)
}

fn k_parse(s: &str) -> Option<K> {
    let mut k = [0u8; 16];
    if s.len() != 32 {
        return None;
    }
    hex::decode_to_slice(s, &mut k).ok()?;
    Some(k)
}

fn ev_snapshot(e: &Ev) -> WindowEventSnapshot {
    WindowEventSnapshot {
        t: e.t,
        user: k_hex(&e.user),
        secret: k_hex(&e.secret),
        pair: k_hex(&e.pair),
        source: k_hex(&e.source),
        email: e.email,
        next: e.next.map(|n| NextKeysSnapshot {
            user: k_hex(&n.user),
            secret: k_hex(&n.secret),
            pair: k_hex(&n.pair),
        }),
    }
}

fn ev_parse(s: &WindowEventSnapshot) -> Option<Ev> {
    let next = match &s.next {
        None => None,
        Some(n) => Some(NextKeys {
            user: k_parse(&n.user)?,
            secret: k_parse(&n.secret)?,
            pair: k_parse(&n.pair)?,
        }),
    };
    Some(Ev {
        t: s.t,
        user: k_parse(&s.user)?,
        secret: k_parse(&s.secret)?,
        pair: k_parse(&s.pair)?,
        source: k_parse(&s.source)?,
        email: s.email,
        next,
    })
}

fn window_snapshot(w: &WindowState) -> WindowSnapshot {
    WindowSnapshot {
        latest: w.latest(),
        events: w.events().map(ev_snapshot).collect(),
    }
}

/// Restores `snap` into `w`; returns the events dropped (malformed or over the cap).
fn window_restore(w: &mut WindowState, snap: &WindowSnapshot) -> usize {
    let parsed: Vec<Ev> = snap.events.iter().filter_map(ev_parse).collect();
    w.restore(snap.latest, parsed);
    snap.events.len().saturating_sub(w.len())
}

fn fired_snapshot(m: &HashMap<(FindingKind, K), u64>) -> Vec<FiredSnapshot> {
    let mut v: Vec<FiredSnapshot> = m
        .iter()
        .map(|((kind, k), at)| FiredSnapshot {
            kind: *kind,
            subject: k_hex(k),
            at: *at,
        })
        .collect();
    v.sort_by(|a, b| a.at.cmp(&b.at).then_with(|| a.subject.cmp(&b.subject)));
    v
}

fn fired_restore(m: &mut HashMap<(FindingKind, K), u64>, v: &[FiredSnapshot], keep_ms: u64) {
    m.clear();
    let mut sorted: Vec<&FiredSnapshot> = v.iter().collect();
    sorted.sort_by_key(|f| f.at);
    for f in sorted {
        if let Some(k) = k_parse(&f.subject) {
            note_fired(m, (f.kind, k), f.at, keep_ms);
        }
    }
}

fn recent_snapshot(r: &Recent) -> RecentSnapshot {
    RecentSnapshot {
        evidence: r.evidence.clone(),
        username: r.username.clone(),
        source: r.source,
        decoy: r.decoy.clone(),
        product: r.product.clone(),
        service: r.service.clone(),
        fingerprint: r.fingerprint.clone(),
    }
}

fn recent_restore(r: &RecentSnapshot) -> Recent {
    Recent {
        evidence: r.evidence.clone(),
        username: clip_name(&r.username),
        source: r.source,
        decoy: r.decoy.clone(),
        product: r.product.clone(),
        service: r.service.clone(),
        fingerprint: r.fingerprint.as_deref().map(clip_name),
    }
}

fn scope_snapshot(s: &ScopeState) -> ScopeSnapshot {
    ScopeSnapshot {
        short: window_snapshot(&s.passwords.short),
        long: s.passwords.long.as_ref().map(window_snapshot),
        attempts: s.attempts.as_ref().map(window_snapshot),
        keys: s.keys.as_ref().map(|k| KeyLaneSnapshot {
            short: window_snapshot(&k.short),
            long: k.long.as_ref().map(window_snapshot),
            fired_short: fired_snapshot(&k.fired_short),
            fired_long: fired_snapshot(&k.fired_long),
        }),
        last_seen: s.last_seen,
        fired_short: fired_snapshot(&s.passwords.fired_short),
        fired_long: fired_snapshot(&s.passwords.fired_long),
        fired_attempts: fired_snapshot(&s.fired_attempts),
        recent: s.recent.iter().map(recent_snapshot).collect(),
        last_real_hit: s.last_real_hit,
        last_privileged_hit: s.last_privileged_hit,
    }
}

/// Window lengths used to bound the firing maps on restore.
struct Keep {
    short_ms: u64,
    long_ms: u64,
    attempts_ms: u64,
    realert_ms: u64,
    max_evidence: usize,
}

/// Restores a lane's long window; returns the events dropped.
fn long_restore(lane: &mut Lane, snap: Option<&WindowSnapshot>) -> usize {
    match (lane.long.as_mut(), snap) {
        (Some(w), Some(ws)) => window_restore(w, ws),
        (None, Some(ws)) => ws.events.len(),
        _ => 0,
    }
}

/// Restores a scope into a fresh `s`; returns the events dropped. `key_lane` builds the
/// public-key windows (`None` when keys are disabled).
fn scope_restore(
    s: &mut ScopeState,
    snap: &ScopeSnapshot,
    keep: &Keep,
    key_lane: Option<Lane>,
) -> usize {
    let mut dropped = window_restore(&mut s.passwords.short, &snap.short);
    dropped = dropped.saturating_add(long_restore(&mut s.passwords, snap.long.as_ref()));
    if let Some(ks) = &snap.keys {
        match key_lane {
            Some(mut lane) => {
                dropped = dropped
                    .saturating_add(window_restore(&mut lane.short, &ks.short))
                    .saturating_add(long_restore(&mut lane, ks.long.as_ref()));
                fired_restore(
                    &mut lane.fired_short,
                    &ks.fired_short,
                    keep.long_ms.max(keep.realert_ms),
                );
                fired_restore(&mut lane.fired_long, &ks.fired_long, keep.long_ms);
                s.keys = Some(lane);
            }
            None => {
                dropped = dropped
                    .saturating_add(ks.short.events.len())
                    .saturating_add(ks.long.as_ref().map_or(0, |w| w.events.len()));
            }
        }
    }
    match (s.attempts.as_mut(), &snap.attempts) {
        (Some(w), Some(ws)) => dropped = dropped.saturating_add(window_restore(w, ws)),
        (None, Some(ws)) => dropped = dropped.saturating_add(ws.events.len()),
        _ => {}
    }
    s.last_seen = snap.last_seen;
    fired_restore(
        &mut s.passwords.fired_short,
        &snap.fired_short,
        keep.long_ms.max(keep.realert_ms),
    );
    fired_restore(&mut s.passwords.fired_long, &snap.fired_long, keep.long_ms);
    fired_restore(
        &mut s.fired_attempts,
        &snap.fired_attempts,
        keep.attempts_ms.max(keep.realert_ms),
    );
    let skip = snap.recent.len().saturating_sub(keep.max_evidence);
    s.recent = snap
        .recent
        .iter()
        .skip(skip)
        .map(recent_restore)
        .collect::<VecDeque<_>>();
    s.last_real_hit = snap.last_real_hit;
    s.last_privileged_hit = snap.last_privileged_hit;
    dropped
}

impl Detectors {
    /// A serialisable copy of the state.
    pub fn snapshot(&self) -> DetectorSnapshot {
        let mut scopes: Vec<SourceScopeSnapshot> = self
            .scopes
            .iter()
            .map(|(ip, s)| SourceScopeSnapshot {
                source: *ip,
                scope: scope_snapshot(s),
            })
            .collect();
        scopes.sort_by_key(|a| a.source);
        let reuse = self
            .reuse
            .pairs_in_order()
            .into_iter()
            .map(|(k, p)| ReusePairSnapshot {
                pair: k_hex(&k),
                first: p.first,
                last: p.last,
                attempts: p.attempts,
                decoys: p.decoys.clone(),
                products: p.products.clone(),
                sources: p.sources.clone(),
                username: p.username.clone(),
                secret_hash: p.secret_hash.clone(),
                fired_decoys: p.fired_decoys,
                fired_products: p.fired_products,
                next_pair: p.next.as_ref().map(|(nk, _)| k_hex(nk)),
                next_secret_hash: p.next.as_ref().map(|(_, nh)| nh.clone()),
            })
            .collect();
        let mut wordlist: Vec<WordlistSketchSnapshot> = self
            .wordlist
            .sketches()
            .map(|(ip, s)| {
                let mut counted: Vec<u64> = s.counted.iter().copied().collect();
                counted.sort_unstable();
                WordlistSketchSnapshot {
                    source: *ip,
                    mins: s.mins.clone(),
                    counted,
                    saturated: s.saturated,
                    last_seen: s.last_seen,
                }
            })
            .collect();
        wordlist.sort_by_key(|a| a.source);
        let mut dedup: Vec<DedupEntrySnapshot> = self
            .dedup
            .entries()
            .map(|(k, t)| DedupEntrySnapshot {
                key: k.clone(),
                at: *t,
            })
            .collect();
        dedup.sort_by(|a, b| a.key.cmp(&b.key));
        let mut reported_links: Vec<(IpAddr, IpAddr)> =
            self.reported_links.iter().copied().collect();
        reported_links.sort_unstable();
        DetectorSnapshot {
            version: DETECTOR_SNAPSHOT_VERSION,
            wordlist_seed: self.cfg.wordlist.seed,
            wordlist_num_hashes: self.wordlist.num_hashes(),
            state_pepper: self.state_pepper.clone(),
            state_next: self.state_next.clone(),
            scopes,
            global: scope_snapshot(&self.global),
            burst_fired: fired_snapshot(&self.burst_fired),
            attempts_fired: fired_snapshot(&self.attempts_fired),
            key_burst_fired: fired_snapshot(&self.key_burst_fired),
            reuse,
            wordlist,
            dedup,
            reported_links,
            rekey_dropped: self.rekey_dropped,
        }
    }

    /// Replaces the state with `snap` under the current configuration's caps. The
    /// configuration, the default-credential list and the next pepper are kept.
    pub fn restore(
        &mut self,
        snap: &DetectorSnapshot,
    ) -> Result<DetectorRestoreReport, SnapshotError> {
        if snap.version != DETECTOR_SNAPSHOT_VERSION {
            return Err(SnapshotError::Version {
                found: snap.version,
                expected: DETECTOR_SNAPSHOT_VERSION,
            });
        }
        let cfg = self.cfg.clone();
        let keep = Keep {
            short_ms: cfg.short_window_secs.saturating_mul(1000),
            long_ms: cfg.long_window_secs.saturating_mul(1000),
            attempts_ms: cfg.attempts.window_secs.saturating_mul(1000),
            realert_ms: cfg.realert_after_secs.saturating_mul(1000),
            max_evidence: cfg.max_evidence.max(1),
        };
        let mut report = DetectorRestoreReport::default();
        let key_lane = |global| {
            cfg.public_keys
                .enabled
                .then(|| Lane::new(&cfg, Stream::Keys, global))
        };

        // Per-source scopes, most recently seen first so that the caps keep them.
        self.scopes.clear();
        let mut order: Vec<&SourceScopeSnapshot> = snap.scopes.iter().collect();
        order.sort_by(|a, b| {
            b.scope
                .last_seen
                .cmp(&a.scope.last_seen)
                .then(a.source.cmp(&b.source))
        });
        let max_scopes = cfg.max_scopes.max(1);
        for s in order {
            // A snapshot from before sources were grouped by IPv6 /64 may name several
            // addresses of one: the most recently seen is kept.
            let source = source_of(s.source);
            if self.scopes.len() >= max_scopes || self.scopes.contains_key(&source) {
                report.dropped_scopes = report.dropped_scopes.saturating_add(1);
                continue;
            }
            let mut st = ScopeState::new(&cfg, false);
            let dropped = scope_restore(&mut st, &s.scope, &keep, key_lane(false));
            report.dropped_events = report.dropped_events.saturating_add(dropped);
            self.scopes.insert(source, st);
        }
        self.total_events = self.scopes.values().map(ScopeState::events).sum();
        let before = self.scopes.len();
        while self.total_events > cfg.max_total_events {
            if !self.evict_lru(None) {
                break;
            }
        }
        report.dropped_scopes = report
            .dropped_scopes
            .saturating_add(before.saturating_sub(self.scopes.len()));
        report.scopes = self.scopes.len();
        report.events = self.total_events;

        // All sources.
        let mut global = ScopeState::new(&cfg, true);
        let dropped = scope_restore(&mut global, &snap.global, &keep, key_lane(true));
        report.dropped_events = report.dropped_events.saturating_add(dropped);
        self.global = global;
        fired_restore(&mut self.burst_fired, &snap.burst_fired, keep.short_ms);
        fired_restore(
            &mut self.key_burst_fired,
            &snap.key_burst_fired,
            keep.short_ms,
        );
        fired_restore(
            &mut self.attempts_fired,
            &snap.attempts_fired,
            keep.attempts_ms,
        );

        // Reuse.
        let pairs: Vec<(K, PairInfo)> = snap
            .reuse
            .iter()
            .filter_map(|p| {
                let k = k_parse(&p.pair)?;
                let next = match (&p.next_pair, &p.next_secret_hash) {
                    (Some(nk), Some(nh)) => Some((k_parse(nk)?, nh.clone())),
                    _ => None,
                };
                Some((
                    k,
                    PairInfo {
                        first: p.first,
                        last: p.last,
                        attempts: p.attempts,
                        decoys: p.decoys.clone(),
                        products: p.products.clone(),
                        sources: p.sources.clone(),
                        username: clip_name(&p.username),
                        secret_hash: p.secret_hash.clone(),
                        fired_decoys: p.fired_decoys,
                        fired_products: p.fired_products,
                        next,
                    },
                ))
            })
            .collect();
        let malformed = snap.reuse.len().saturating_sub(pairs.len());
        let dropped = self.reuse.restore(&cfg.reuse, pairs);
        report.reuse_pairs = self.reuse.len();
        report.dropped_pairs = dropped.saturating_add(malformed);

        // Word lists: comparable only under the same hash family.
        let sketches: Vec<(IpAddr, Sketch)> = if snap.wordlist_seed == cfg.wordlist.seed
            && snap.wordlist_num_hashes == self.wordlist.num_hashes()
        {
            snap.wordlist
                .iter()
                .map(|w| {
                    (
                        w.source,
                        Sketch {
                            mins: w.mins.clone(),
                            counted: w.counted.iter().copied().collect::<HashSet<u64>>(),
                            saturated: w.saturated,
                            last_seen: w.last_seen,
                        },
                    )
                })
                .collect()
        } else {
            Vec::new()
        };
        let incompatible = snap.wordlist.len().saturating_sub(sketches.len());
        let dropped = self.wordlist.restore(&cfg.wordlist, sketches);
        report.wordlist_sources = self.wordlist.len();
        report.dropped_sketches = dropped.saturating_add(incompatible);

        // De-duplication and reported links.
        self.dedup.restore(
            snap.dedup.iter().map(|d| (d.key.clone(), d.at)).collect(),
            cfg.max_dedup_entries,
        );
        report.dedup_entries = self.dedup.len();
        self.reported_links = snap
            .reported_links
            .iter()
            .copied()
            .take(cfg.max_dedup_entries.max(1))
            .collect();

        self.state_pepper.clone_from(&snap.state_pepper);
        self.state_next.clone_from(&snap.state_next);
        self.rekey_dropped = snap.rekey_dropped;
        Ok(report)
    }
}
