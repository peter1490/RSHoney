//! Sliding-window state with incremental distinct counts.
//!
//! One [`WindowState`] holds the attempts of one scope (a source address, or every source
//! for distributed detection) within a time window, capped at a number of events. Each
//! event adds at most one entry to each map and removing it undoes exactly that, so memory
//! is proportional to the number of events kept.

use std::collections::{BTreeMap, HashMap, VecDeque};

use serde::{Deserialize, Deserializer, Serialize};

use crate::finding::FindingKind;

/// Compact key: the first 16 bytes of a keyed hash.
pub(crate) type K = [u8; 16];

/// Subkey of scope-wide findings (stuffing).
pub(crate) const SCOPE_KEY: K = [0u8; 16];

/// Thresholds of the three volume patterns for one window length.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Thresholds {
    /// Brute force: distinct secrets against one user name.
    pub brute_force_min_secrets_per_user: u32,
    /// Spraying: distinct user names tried with one secret.
    pub spraying_min_users_per_secret: u32,
    /// Spraying: distinct user names divided by distinct secrets, at least.
    pub spraying_min_user_secret_ratio: f64,
    /// Stuffing: distinct (user, secret) pairs, at least.
    pub stuffing_min_pairs: u32,
    /// Stuffing: a pair counts as "tried once or twice" up to this many attempts.
    pub stuffing_max_attempts_per_pair: u32,
    /// Stuffing: fraction of pairs tried at most `stuffing_max_attempts_per_pair` times.
    pub stuffing_min_single_try_fraction: f64,
    /// Stuffing: distinct user names divided by distinct pairs, at least (one secret per
    /// user, unlike brute force).
    pub stuffing_min_user_diversity: f64,
    /// Stuffing: distinct secrets divided by distinct pairs, at least (unlike spraying).
    pub stuffing_min_secret_diversity: f64,
}

impl Thresholds {
    /// Defaults for the short (burst) window.
    pub fn short_default() -> Self {
        Self {
            brute_force_min_secrets_per_user: 20,
            spraying_min_users_per_secret: 10,
            spraying_min_user_secret_ratio: 3.0,
            stuffing_min_pairs: 20,
            stuffing_max_attempts_per_pair: 2,
            stuffing_min_single_try_fraction: 0.9,
            stuffing_min_user_diversity: 0.8,
            stuffing_min_secret_diversity: 0.5,
        }
    }

    /// Defaults for the long (low-and-slow) window.
    pub fn long_default() -> Self {
        Self {
            brute_force_min_secrets_per_user: 30,
            spraying_min_users_per_secret: 15,
            stuffing_min_pairs: 30,
            ..Self::short_default()
        }
    }

    fn as_map(&self, kind: FindingKind) -> BTreeMap<String, f64> {
        let mut m = BTreeMap::new();
        match kind {
            FindingKind::BruteForce => {
                m.insert(
                    "brute_force_min_secrets_per_user".into(),
                    f64::from(self.brute_force_min_secrets_per_user),
                );
            }
            FindingKind::PasswordSpraying => {
                m.insert(
                    "spraying_min_users_per_secret".into(),
                    f64::from(self.spraying_min_users_per_secret),
                );
                m.insert(
                    "spraying_min_user_secret_ratio".into(),
                    self.spraying_min_user_secret_ratio,
                );
            }
            FindingKind::CredentialStuffing => {
                m.insert(
                    "stuffing_min_pairs".into(),
                    f64::from(self.stuffing_min_pairs),
                );
                m.insert(
                    "stuffing_max_attempts_per_pair".into(),
                    f64::from(self.stuffing_max_attempts_per_pair),
                );
                m.insert(
                    "stuffing_min_single_try_fraction".into(),
                    self.stuffing_min_single_try_fraction,
                );
                m.insert(
                    "stuffing_min_user_diversity".into(),
                    self.stuffing_min_user_diversity,
                );
                m.insert(
                    "stuffing_min_secret_diversity".into(),
                    self.stuffing_min_secret_diversity,
                );
            }
            _ => {}
        }
        m
    }
}

impl Default for Thresholds {
    fn default() -> Self {
        Self::short_default()
    }
}

/// The values an override of the long-window thresholds gives.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Overrides {
    brute_force_min_secrets_per_user: Option<u32>,
    spraying_min_users_per_secret: Option<u32>,
    spraying_min_user_secret_ratio: Option<f64>,
    stuffing_min_pairs: Option<u32>,
    stuffing_max_attempts_per_pair: Option<u32>,
    stuffing_min_single_try_fraction: Option<f64>,
    stuffing_min_user_diversity: Option<f64>,
    stuffing_min_secret_diversity: Option<f64>,
}

/// Reads long-window thresholds: what is omitted comes from [`Thresholds::long_default`],
/// not from the short-window values a plain [`Thresholds`] falls back to.
pub(crate) fn long_thresholds<'de, D: Deserializer<'de>>(d: D) -> Result<Thresholds, D::Error> {
    let given = Overrides::deserialize(d)?;
    let base = Thresholds::long_default();
    Ok(Thresholds {
        brute_force_min_secrets_per_user: given
            .brute_force_min_secrets_per_user
            .unwrap_or(base.brute_force_min_secrets_per_user),
        spraying_min_users_per_secret: given
            .spraying_min_users_per_secret
            .unwrap_or(base.spraying_min_users_per_secret),
        spraying_min_user_secret_ratio: given
            .spraying_min_user_secret_ratio
            .unwrap_or(base.spraying_min_user_secret_ratio),
        stuffing_min_pairs: given.stuffing_min_pairs.unwrap_or(base.stuffing_min_pairs),
        stuffing_max_attempts_per_pair: given
            .stuffing_max_attempts_per_pair
            .unwrap_or(base.stuffing_max_attempts_per_pair),
        stuffing_min_single_try_fraction: given
            .stuffing_min_single_try_fraction
            .unwrap_or(base.stuffing_min_single_try_fraction),
        stuffing_min_user_diversity: given
            .stuffing_min_user_diversity
            .unwrap_or(base.stuffing_min_user_diversity),
        stuffing_min_secret_diversity: given
            .stuffing_min_secret_diversity
            .unwrap_or(base.stuffing_min_secret_diversity),
    })
}

/// Keys of an attempt under the pepper that will become current (dual-hash period of a
/// pepper rotation).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct NextKeys {
    pub user: K,
    pub secret: K,
    pub pair: K,
}

/// One attempt as the windows see it.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Ev {
    pub t: u64,
    pub user: K,
    pub secret: K,
    pub pair: K,
    pub source: K,
    pub email: bool,
    /// Keys under the next pepper, during a dual-hash period.
    pub next: Option<NextKeys>,
}

/// A pattern whose thresholds were crossed.
#[derive(Clone, Debug)]
pub(crate) struct Trigger {
    pub kind: FindingKind,
    pub subkey: K,
    pub counts: BTreeMap<String, u64>,
    pub thresholds: BTreeMap<String, f64>,
    pub window_start: u64,
    /// The secrets of the attempts could not be compared (challenge–response, hashes).
    pub blind: bool,
}

fn inc(m: &mut HashMap<K, u32>, k: K) -> u32 {
    let e = m.entry(k).or_insert(0);
    *e = e.saturating_add(1);
    *e
}

fn dec(m: &mut HashMap<K, u32>, k: K) -> u32 {
    match m.get_mut(&k) {
        Some(e) => {
            *e = e.saturating_sub(1);
            let v = *e;
            if v == 0 {
                m.remove(&k);
            }
            v
        }
        None => 0,
    }
}

fn inc2(m: &mut HashMap<K, HashMap<K, u32>>, a: K, b: K) {
    inc(m.entry(a).or_default(), b);
}

fn dec2(m: &mut HashMap<K, HashMap<K, u32>>, a: K, b: K) {
    if let Some(inner) = m.get_mut(&a) {
        dec(inner, b);
        if inner.is_empty() {
            m.remove(&a);
        }
    }
}

fn len_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

fn ratio(a: usize, b: usize) -> f64 {
    if b == 0 {
        return 0.0;
    }
    // Counts are bounded by the event cap, far below 2^52: the conversion is exact.
    let a = u32::try_from(a).map(f64::from).unwrap_or(f64::MAX);
    let b = u32::try_from(b).map(f64::from).unwrap_or(f64::MAX);
    a / b
}

/// Attempts of one scope within one window.
#[derive(Debug)]
pub(crate) struct WindowState {
    window_ms: u64,
    max_events: usize,
    pair_limit: u32,
    track_sources: bool,
    latest: u64,
    events: VecDeque<Ev>,
    users: HashMap<K, u32>,
    secrets: HashMap<K, u32>,
    pairs: HashMap<K, u32>,
    pairs_over: usize,
    sources: HashMap<K, u32>,
    email_users: HashMap<K, u32>,
    secret_users: HashMap<K, HashMap<K, u32>>,
    user_secrets: HashMap<K, HashMap<K, u32>>,
    user_sources: HashMap<K, HashMap<K, u32>>,
    secret_sources: HashMap<K, HashMap<K, u32>>,
}

impl WindowState {
    pub fn new(window_ms: u64, max_events: usize, pair_limit: u32, track_sources: bool) -> Self {
        Self {
            window_ms,
            max_events: max_events.max(1),
            pair_limit,
            track_sources,
            latest: 0,
            events: VecDeque::new(),
            users: HashMap::new(),
            secrets: HashMap::new(),
            pairs: HashMap::new(),
            pairs_over: 0,
            sources: HashMap::new(),
            email_users: HashMap::new(),
            secret_users: HashMap::new(),
            user_secrets: HashMap::new(),
            user_sources: HashMap::new(),
            secret_sources: HashMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.events.len()
    }

    /// Latest time seen.
    pub fn latest(&self) -> u64 {
        self.latest
    }

    /// Events held, oldest first.
    pub fn events(&self) -> impl Iterator<Item = &Ev> {
        self.events.iter()
    }

    /// Rebuilds the state from `events` (oldest first), as if they had been pushed, then
    /// raises the latest time seen to `latest`. Caps and expiry apply as on [`Self::push`].
    pub fn restore(&mut self, latest: u64, events: impl IntoIterator<Item = Ev>) {
        self.clear();
        for e in events {
            self.push(e);
        }
        self.expire(latest);
    }

    fn clear(&mut self) {
        self.latest = 0;
        self.events.clear();
        self.users.clear();
        self.secrets.clear();
        self.pairs.clear();
        self.pairs_over = 0;
        self.sources.clear();
        self.email_users.clear();
        self.secret_users.clear();
        self.user_secrets.clear();
        self.user_sources.clear();
        self.secret_sources.clear();
    }

    /// Switches every event to its next-pepper keys (end of a dual-hash period). Events that
    /// have none are dropped. Returns how many were dropped.
    pub fn rekey(&mut self) -> usize {
        let latest = self.latest;
        let old: Vec<Ev> = self.events.drain(..).collect();
        let total = old.len();
        let kept: Vec<Ev> = old
            .into_iter()
            .filter_map(|e| {
                e.next.map(|n| Ev {
                    user: n.user,
                    secret: n.secret,
                    pair: n.pair,
                    next: None,
                    ..e
                })
            })
            .collect();
        let dropped = total.saturating_sub(kept.len());
        self.restore(latest, kept);
        dropped
    }

    /// Forgets the next-pepper keys of every event.
    pub fn strip_next(&mut self) {
        for e in &mut self.events {
            e.next = None;
        }
    }

    /// Attempt-count brute force (for secrets whose keyed hash is unique per exchange, such
    /// as challenge–response): the user name of `e` was tried at least `min_attempts` times
    /// in the window. With `min_sources`, that many distinct sources must have contributed.
    pub fn evaluate_attempts(
        &self,
        e: &Ev,
        min_attempts: u32,
        min_sources: Option<usize>,
    ) -> Option<Trigger> {
        let attempts = self.users.get(&e.user).copied().unwrap_or(0);
        if attempts < min_attempts.max(1) {
            return None;
        }
        let sources = self.user_sources.get(&e.user).map_or(0, HashMap::len);
        if min_sources.is_some_and(|n| sources < n) {
            return None;
        }
        let mut counts = BTreeMap::new();
        counts.insert("attempts_for_user".into(), u64::from(attempts));
        counts.insert("attempts".into(), len_u64(self.events.len()));
        counts.insert("distinct_users".into(), len_u64(self.users.len()));
        if min_sources.is_some() {
            counts.insert("sources_for_user".into(), len_u64(sources));
        }
        let mut thresholds = BTreeMap::new();
        thresholds.insert("attempts_min_per_user".into(), f64::from(min_attempts));
        Some(Trigger {
            kind: FindingKind::BruteForce,
            subkey: e.user,
            counts,
            thresholds,
            window_start: self.window_start(),
            blind: false,
        })
    }

    /// Spraying seen without comparing secrets: at least `min_users` user names were tried,
    /// with `max_per_user` attempts for each on average. With `min_sources`, that many
    /// distinct sources must have contributed. `min_users` of 0 turns it off.
    pub fn evaluate_accounts(
        &self,
        min_users: u32,
        max_per_user: u32,
        min_sources: Option<usize>,
    ) -> Option<Trigger> {
        let users = self.users.len();
        if min_users == 0 || users < usize::try_from(min_users).unwrap_or(usize::MAX) {
            return None;
        }
        let allowed = users.saturating_mul(usize::try_from(max_per_user).unwrap_or(usize::MAX));
        if self.events.len() > allowed || min_sources.is_some_and(|n| self.sources.len() < n) {
            return None;
        }
        let mut counts = BTreeMap::new();
        counts.insert("attempts".into(), len_u64(self.events.len()));
        counts.insert("distinct_users".into(), len_u64(users));
        if min_sources.is_some() {
            counts.insert("distinct_sources".into(), len_u64(self.sources.len()));
        }
        let mut thresholds = BTreeMap::new();
        thresholds.insert("accounts_min_users".into(), f64::from(min_users));
        thresholds.insert(
            "accounts_max_attempts_per_user".into(),
            f64::from(max_per_user),
        );
        Some(Trigger {
            kind: FindingKind::PasswordSpraying,
            subkey: SCOPE_KEY,
            counts,
            thresholds,
            window_start: self.window_start(),
            blind: true,
        })
    }

    pub fn window_start(&self) -> u64 {
        self.events.front().map_or(self.latest, |e| e.t)
    }

    /// Drops events older than the window (relative to the latest time seen).
    pub fn expire(&mut self, now: u64) {
        self.latest = self.latest.max(now);
        let horizon = self.latest.saturating_sub(self.window_ms);
        while self.events.front().is_some_and(|e| e.t < horizon) {
            self.pop_front();
        }
    }

    fn pop_front(&mut self) {
        let Some(e) = self.events.pop_front() else {
            return;
        };
        dec(&mut self.users, e.user);
        dec(&mut self.secrets, e.secret);
        let before = self.pairs.get(&e.pair).copied().unwrap_or(0);
        dec(&mut self.pairs, e.pair);
        if before == self.pair_limit.saturating_add(1) {
            self.pairs_over = self.pairs_over.saturating_sub(1);
        }
        dec(&mut self.sources, e.source);
        if e.email {
            dec(&mut self.email_users, e.user);
        }
        dec2(&mut self.secret_users, e.secret, e.user);
        dec2(&mut self.user_secrets, e.user, e.secret);
        if self.track_sources {
            dec2(&mut self.user_sources, e.user, e.source);
            dec2(&mut self.secret_sources, e.secret, e.source);
        }
    }

    /// Adds an event, evicting expired events and, at the cap, the oldest one.
    pub fn push(&mut self, e: Ev) {
        self.expire(e.t);
        while self.events.len() >= self.max_events {
            self.pop_front();
        }
        inc(&mut self.users, e.user);
        inc(&mut self.secrets, e.secret);
        if inc(&mut self.pairs, e.pair) == self.pair_limit.saturating_add(1) {
            self.pairs_over = self.pairs_over.saturating_add(1);
        }
        inc(&mut self.sources, e.source);
        if e.email {
            inc(&mut self.email_users, e.user);
        }
        inc2(&mut self.secret_users, e.secret, e.user);
        inc2(&mut self.user_secrets, e.user, e.secret);
        if self.track_sources {
            inc2(&mut self.user_sources, e.user, e.source);
            inc2(&mut self.secret_sources, e.secret, e.source);
        }
        self.events.push_back(e);
    }

    /// Patterns crossed after the event `e` was pushed. With `min_sources`, a pattern
    /// counts only when that many distinct sources contributed to it (distributed variant).
    pub fn evaluate(&self, e: &Ev, th: &Thresholds, min_sources: Option<usize>) -> Vec<Trigger> {
        let mut out = Vec::new();
        let start = self.window_start();
        let users = self.users.len();
        let secrets = self.secrets.len();
        let pairs = self.pairs.len();
        let enough_sources = |m: &HashMap<K, HashMap<K, u32>>, k: &K| -> bool {
            match min_sources {
                None => true,
                Some(n) => m.get(k).map_or(0, HashMap::len) >= n,
            }
        };

        // Brute force: many secrets against one user name.
        let user_secrets = self.user_secrets.get(&e.user).map_or(0, HashMap::len);
        if user_secrets
            >= usize::try_from(th.brute_force_min_secrets_per_user).unwrap_or(usize::MAX)
            && enough_sources(&self.user_sources, &e.user)
        {
            let mut counts = BTreeMap::new();
            counts.insert("distinct_secrets_for_user".into(), len_u64(user_secrets));
            counts.insert(
                "attempts_for_user".into(),
                u64::from(self.users.get(&e.user).copied().unwrap_or(0)),
            );
            counts.insert("attempts".into(), len_u64(self.events.len()));
            if min_sources.is_some() {
                counts.insert(
                    "sources_for_user".into(),
                    len_u64(self.user_sources.get(&e.user).map_or(0, HashMap::len)),
                );
            }
            out.push(Trigger {
                kind: FindingKind::BruteForce,
                subkey: e.user,
                counts,
                thresholds: th.as_map(FindingKind::BruteForce),
                window_start: start,
                blind: false,
            });
        }

        // Spraying: few secrets across many user names.
        let secret_users = self.secret_users.get(&e.secret).map_or(0, HashMap::len);
        if secret_users >= usize::try_from(th.spraying_min_users_per_secret).unwrap_or(usize::MAX)
            && ratio(users, secrets) >= th.spraying_min_user_secret_ratio
            && enough_sources(&self.secret_sources, &e.secret)
        {
            let mut counts = BTreeMap::new();
            counts.insert("users_for_secret".into(), len_u64(secret_users));
            counts.insert("distinct_users".into(), len_u64(users));
            counts.insert("distinct_secrets".into(), len_u64(secrets));
            counts.insert("attempts".into(), len_u64(self.events.len()));
            if min_sources.is_some() {
                counts.insert(
                    "sources_for_secret".into(),
                    len_u64(self.secret_sources.get(&e.secret).map_or(0, HashMap::len)),
                );
            }
            out.push(Trigger {
                kind: FindingKind::PasswordSpraying,
                subkey: e.secret,
                counts,
                thresholds: th.as_map(FindingKind::PasswordSpraying),
                window_start: start,
                blind: false,
            });
        }

        // Stuffing: many distinct pairs, each tried once or twice.
        let single = pairs.saturating_sub(self.pairs_over);
        if pairs >= usize::try_from(th.stuffing_min_pairs).unwrap_or(usize::MAX)
            && ratio(single, pairs) >= th.stuffing_min_single_try_fraction
            && ratio(users, pairs) >= th.stuffing_min_user_diversity
            && ratio(secrets, pairs) >= th.stuffing_min_secret_diversity
            && min_sources.is_none_or(|n| self.sources.len() >= n)
        {
            let mut counts = BTreeMap::new();
            counts.insert("distinct_pairs".into(), len_u64(pairs));
            counts.insert("pairs_tried_at_most_limit".into(), len_u64(single));
            counts.insert("distinct_users".into(), len_u64(users));
            counts.insert("distinct_secrets".into(), len_u64(secrets));
            counts.insert("email_shaped_users".into(), len_u64(self.email_users.len()));
            counts.insert("attempts".into(), len_u64(self.events.len()));
            if min_sources.is_some() {
                counts.insert("distinct_sources".into(), len_u64(self.sources.len()));
            }
            out.push(Trigger {
                kind: FindingKind::CredentialStuffing,
                subkey: SCOPE_KEY,
                counts,
                thresholds: th.as_map(FindingKind::CredentialStuffing),
                window_start: start,
                blind: false,
            });
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn k(n: u32) -> K {
        let mut out = [0u8; 16];
        out[..4].copy_from_slice(&n.to_be_bytes());
        out[15] = 1;
        out
    }

    #[test]
    fn counts_return_to_zero_after_expiry() {
        let mut w = WindowState::new(1000, 100, 2, true);
        for i in 0..50 {
            w.push(Ev {
                t: u64::from(i),
                user: k(i % 7),
                secret: k(100 + i % 5),
                pair: k(200 + i),
                source: k(300),
                email: i % 2 == 0,
                next: None,
            });
        }
        assert_eq!(w.len(), 50);
        w.expire(10_000);
        assert_eq!(w.len(), 0);
        assert!(w.users.is_empty() && w.secrets.is_empty() && w.pairs.is_empty());
        assert!(w.secret_users.is_empty() && w.user_secrets.is_empty());
        assert!(w.user_sources.is_empty() && w.secret_sources.is_empty());
        assert!(w.email_users.is_empty() && w.sources.is_empty());
        assert_eq!(w.pairs_over, 0);
    }

    #[test]
    fn cap_evicts_oldest() {
        let mut w = WindowState::new(u64::MAX, 10, 2, false);
        for i in 0..25 {
            w.push(Ev {
                t: 5,
                user: k(i),
                secret: k(1),
                pair: k(i),
                source: k(0),
                email: false,
                next: None,
            });
        }
        assert_eq!(w.len(), 10);
        assert_eq!(w.users.len(), 10);
    }
}
