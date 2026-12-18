//! Reuse of the same (user name, secret) pair across decoys or products.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use super::window::K;
use crate::keys::KeyedHash;

/// Configuration of reuse tracking.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ReuseConfig {
    /// Enabled.
    pub enabled: bool,
    /// Distinct decoys at which a pair is reported.
    pub min_distinct_decoys: usize,
    /// Distinct products at which a pair is reported.
    pub min_distinct_products: usize,
    /// Pairs not seen for this long are forgotten.
    pub window_secs: u64,
    /// Most pairs tracked. When full, the pair first seen earliest is evicted (FIFO).
    pub max_pairs: usize,
    /// Most decoys, products and sources remembered per pair.
    pub max_values_per_pair: usize,
}

impl Default for ReuseConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            min_distinct_decoys: 2,
            min_distinct_products: 2,
            window_secs: 30 * 86_400,
            max_pairs: 100_000,
            max_values_per_pair: 16,
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct PairInfo {
    pub first: u64,
    pub last: u64,
    pub attempts: u64,
    pub decoys: Vec<String>,
    pub products: Vec<String>,
    pub sources: Vec<IpAddr>,
    pub username: String,
    pub secret_hash: KeyedHash,
    pub fired_decoys: bool,
    pub fired_products: bool,
    /// Pair key and secret hash under the next pepper (dual-hash period).
    pub next: Option<(K, KeyedHash)>,
}

/// What a reuse finding reports.
#[derive(Debug, Clone)]
pub(crate) struct ReuseHit {
    pub first: u64,
    pub last: u64,
    pub attempts: u64,
    pub decoys: Vec<String>,
    pub products: Vec<String>,
    pub sources: Vec<IpAddr>,
    pub username: String,
    pub secret_hash: KeyedHash,
}

/// Input of one observation.
pub(crate) struct ReuseInput<'a> {
    pub t: u64,
    pub pair: K,
    pub decoy: &'a str,
    pub product: Option<&'a str>,
    pub source: IpAddr,
    pub username: &'a str,
    pub secret_hash: &'a KeyedHash,
    /// Pair key and secret hash under the next pepper (dual-hash period).
    pub next: Option<(K, &'a KeyedHash)>,
}

#[derive(Debug, Default)]
pub(crate) struct ReuseTracker {
    pairs: HashMap<K, PairInfo>,
    order: VecDeque<K>,
}

fn add_bounded<T: PartialEq>(v: &mut Vec<T>, x: T, cap: usize) {
    if !v.contains(&x) && v.len() < cap {
        v.push(x);
    }
}

impl ReuseTracker {
    pub fn len(&self) -> usize {
        self.pairs.len()
    }

    /// Pairs in first-seen order (oldest first), for snapshots.
    pub fn pairs_in_order(&self) -> Vec<(K, &PairInfo)> {
        let mut seen = std::collections::HashSet::new();
        self.order
            .iter()
            .filter(|k| seen.insert(**k))
            .filter_map(|k| self.pairs.get(k).map(|p| (*k, p)))
            .collect()
    }

    /// Rebuilds the tracker from pairs in first-seen order, keeping the newest
    /// `cfg.max_pairs` and capping each pair's value lists. Returns how many were dropped.
    pub fn restore(&mut self, cfg: &ReuseConfig, pairs: Vec<(K, PairInfo)>) -> usize {
        self.pairs.clear();
        self.order.clear();
        let total = pairs.len();
        let keep = cfg.max_pairs;
        let skip = total.saturating_sub(keep);
        let cap = cfg.max_values_per_pair.max(2);
        for (k, mut p) in pairs.into_iter().skip(skip) {
            p.decoys.truncate(cap);
            p.products.truncate(cap);
            p.sources.truncate(cap);
            if self.pairs.insert(k, p).is_none() {
                self.order.push_back(k);
            }
        }
        total.saturating_sub(self.pairs.len())
    }

    /// Switches every pair to its next-pepper key and secret hash; pairs without one are
    /// dropped. Returns how many were dropped.
    pub fn rekey(&mut self) -> usize {
        let order: Vec<K> = self.order.drain(..).collect();
        let mut old = std::mem::take(&mut self.pairs);
        let total = old.len();
        for k in order {
            let Some(mut p) = old.remove(&k) else {
                continue;
            };
            let Some((nk, nh)) = p.next.take() else {
                continue;
            };
            p.secret_hash = nh;
            if self.pairs.insert(nk, p).is_none() {
                self.order.push_back(nk);
            }
        }
        total.saturating_sub(self.pairs.len())
    }

    /// Forgets the next-pepper keys.
    pub fn strip_next(&mut self) {
        for p in self.pairs.values_mut() {
            p.next = None;
        }
    }

    pub fn observe(&mut self, cfg: &ReuseConfig, i: ReuseInput<'_>) -> Option<ReuseHit> {
        if !cfg.enabled || cfg.max_pairs == 0 {
            return None;
        }
        let window_ms = cfg.window_secs.saturating_mul(1000);
        if self
            .pairs
            .get(&i.pair)
            .is_some_and(|p| i.t.saturating_sub(p.last) > window_ms)
        {
            self.pairs.remove(&i.pair);
        }
        if !self.pairs.contains_key(&i.pair) {
            while self.pairs.len() >= cfg.max_pairs {
                match self.order.pop_front() {
                    Some(old) => {
                        self.pairs.remove(&old);
                    }
                    None => break,
                }
            }
            // `order` may hold keys of pairs already removed by expiry; it is compacted
            // when it grows past twice the pair count.
            if self.order.len() > cfg.max_pairs.saturating_mul(2) {
                let pairs = &self.pairs;
                self.order.retain(|k| pairs.contains_key(k));
            }
            self.order.push_back(i.pair);
            self.pairs.insert(
                i.pair,
                PairInfo {
                    first: i.t,
                    last: i.t,
                    attempts: 0,
                    decoys: Vec::new(),
                    products: Vec::new(),
                    sources: Vec::new(),
                    username: i.username.to_owned(),
                    secret_hash: i.secret_hash.clone(),
                    fired_decoys: false,
                    fired_products: false,
                    next: None,
                },
            );
        }
        let p = self.pairs.get_mut(&i.pair)?;
        if let Some((nk, nh)) = i.next {
            p.next = Some((nk, nh.clone()));
        }
        let cap = cfg.max_values_per_pair.max(2);
        p.last = p.last.max(i.t);
        p.attempts = p.attempts.saturating_add(1);
        add_bounded(&mut p.decoys, i.decoy.to_owned(), cap);
        if let Some(prod) = i.product {
            add_bounded(&mut p.products, prod.to_owned(), cap);
        }
        add_bounded(&mut p.sources, i.source, cap);
        let mut fire = false;
        if !p.fired_decoys && p.decoys.len() >= cfg.min_distinct_decoys.max(2) {
            p.fired_decoys = true;
            fire = true;
        }
        if !p.fired_products && p.products.len() >= cfg.min_distinct_products.max(2) {
            p.fired_products = true;
            fire = true;
        }
        fire.then(|| ReuseHit {
            first: p.first,
            last: p.last,
            attempts: p.attempts,
            decoys: p.decoys.clone(),
            products: p.products.clone(),
            sources: p.sources.clone(),
            username: p.username.clone(),
            secret_hash: p.secret_hash.clone(),
        })
    }
}
