//! Shared word lists between sources, estimated with MinHash sketches over keyed secret
//! hashes, and candidate pairs found with locality-sensitive hashing (banding).
//!
//! Each source keeps a fixed-size sketch (`num_hashes` minima) and a capped set used only
//! to count distinct secrets, so memory per source is bounded whatever it sends.

use super::source_of;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

/// Configuration of word-list similarity.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct WordlistConfig {
    /// Enabled.
    pub enabled: bool,
    /// MinHash functions per sketch. Must be `bands * rows`.
    pub num_hashes: usize,
    /// LSH bands.
    pub bands: usize,
    /// Sources with fewer distinct secrets are not compared.
    pub min_distinct_secrets: u64,
    /// Estimated Jaccard similarity at which a link is reported.
    pub min_similarity: f64,
    /// Most sources sketched. When full, the source seen least recently is evicted.
    pub max_sources: usize,
    /// Distinct secrets counted exactly per source, then the count saturates.
    pub max_counted_per_source: usize,
    /// Seed of the hash family (any value; fixed so sketches stay comparable).
    pub seed: u64,
    /// Most links reported per sweep.
    pub max_links_per_sweep: usize,
}

impl Default for WordlistConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            num_hashes: 128,
            bands: 32,
            min_distinct_secrets: 20,
            min_similarity: 0.5,
            max_sources: 4096,
            max_counted_per_source: 4096,
            seed: 0x5EED_C0DE_1234_5678,
            max_links_per_sweep: 1000,
        }
    }
}

/// A similarity link between two sources, for clustering.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SimilarityLink {
    /// First source (the lower address).
    pub a: IpAddr,
    /// Second source.
    pub b: IpAddr,
    /// Estimated Jaccard similarity of their attempted-secret sets.
    pub similarity: f64,
    /// Distinct secrets from `a` (saturating at the configured cap).
    pub a_distinct: u64,
    /// Distinct secrets from `b`.
    pub b_distinct: u64,
}

fn splitmix(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

#[derive(Debug, Clone)]
pub(crate) struct Sketch {
    pub mins: Vec<u64>,
    pub counted: HashSet<u64>,
    pub saturated: bool,
    pub last_seen: u64,
}

impl Sketch {
    fn distinct(&self) -> u64 {
        u64::try_from(self.counted.len()).unwrap_or(u64::MAX)
    }
}

/// Per-source sketches.
#[derive(Debug)]
pub(crate) struct WordlistTracker {
    seeds: Vec<u64>,
    sources: HashMap<IpAddr, Sketch>,
    evicted: u64,
}

impl WordlistTracker {
    pub fn new(cfg: &WordlistConfig) -> Self {
        let n = cfg.num_hashes.clamp(1, 1024);
        let mut s = cfg.seed;
        let seeds = (0..n)
            .map(|_| {
                s = splitmix(s);
                s
            })
            .collect();
        Self {
            seeds,
            sources: HashMap::new(),
            evicted: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.sources.len()
    }

    /// Sketches forgotten to make room.
    pub fn evicted(&self) -> u64 {
        self.evicted
    }

    /// Number of MinHash functions (sketches are comparable only at equal seeds).
    pub fn num_hashes(&self) -> usize {
        self.seeds.len()
    }

    /// Sketches held.
    pub fn sketches(&self) -> impl Iterator<Item = (&IpAddr, &Sketch)> {
        self.sources.iter()
    }

    /// Replaces the sketches, keeping the `max_sources` seen most recently. Sketches of
    /// another size are dropped; counted sets over the cap are cut and marked saturated.
    /// Returns how many sketches were dropped.
    pub fn restore(&mut self, cfg: &WordlistConfig, mut sketches: Vec<(IpAddr, Sketch)>) -> usize {
        self.sources.clear();
        let total = sketches.len();
        let n = self.seeds.len();
        sketches.retain(|(_, s)| s.mins.len() == n);
        sketches.sort_by(|a, b| b.1.last_seen.cmp(&a.1.last_seen).then(a.0.cmp(&b.0)));
        for (ip, mut sk) in sketches {
            // Sketches written before sources were grouped by IPv6 /64 are merged: the
            // minimum of two minima is the sketch of both secret sets.
            let ip = source_of(ip);
            if let Some(kept) = self.sources.remove(&ip) {
                for (m, other) in sk.mins.iter_mut().zip(&kept.mins) {
                    *m = (*m).min(*other);
                }
                sk.counted.extend(kept.counted);
                sk.saturated |= kept.saturated;
                sk.last_seen = sk.last_seen.max(kept.last_seen);
            } else if self.sources.len() >= cfg.max_sources {
                continue;
            }
            if sk.counted.len() > cfg.max_counted_per_source {
                let keep: HashSet<u64> = sk
                    .counted
                    .iter()
                    .copied()
                    .take(cfg.max_counted_per_source)
                    .collect();
                sk.counted = keep;
                sk.saturated = true;
            }
            self.sources.insert(ip, sk);
        }
        total.saturating_sub(self.sources.len())
    }

    /// Adds one secret (its keyed-hash prefix) attempted by `source` at time `t`.
    pub fn observe(&mut self, cfg: &WordlistConfig, source: IpAddr, secret: u64, t: u64) {
        if !cfg.enabled || cfg.max_sources == 0 {
            return;
        }
        if !self.sources.contains_key(&source) && self.sources.len() >= cfg.max_sources {
            // Evict the least recently seen source.
            if let Some(old) = self
                .sources
                .iter()
                .min_by_key(|(ip, s)| (s.last_seen, **ip))
                .map(|(ip, _)| *ip)
            {
                self.sources.remove(&old);
                self.evicted = self.evicted.saturating_add(1);
            }
        }
        let n = self.seeds.len();
        let sk = self.sources.entry(source).or_insert_with(|| Sketch {
            mins: vec![u64::MAX; n],
            counted: HashSet::new(),
            saturated: false,
            last_seen: t,
        });
        sk.last_seen = sk.last_seen.max(t);
        if sk.counted.len() < cfg.max_counted_per_source {
            sk.counted.insert(secret);
        } else if !sk.counted.contains(&secret) {
            sk.saturated = true;
        }
        for (m, seed) in sk.mins.iter_mut().zip(&self.seeds) {
            let h = splitmix(secret ^ seed);
            if h < *m {
                *m = h;
            }
        }
    }

    /// Similarity links among sketched sources, via LSH banding then exact sketch
    /// comparison. Cost: O(sources × bands) to bucket, plus one comparison per candidate.
    pub fn links(&self, cfg: &WordlistConfig) -> Vec<SimilarityLink> {
        let n = self.seeds.len();
        let bands = cfg.bands.clamp(1, n);
        let rows = (n / bands).max(1);
        let eligible: Vec<(&IpAddr, &Sketch)> = self
            .sources
            .iter()
            .filter(|(_, s)| s.distinct() >= cfg.min_distinct_secrets)
            .collect();
        let mut buckets: HashMap<(usize, u64), Vec<usize>> = HashMap::new();
        for (idx, (_, s)) in eligible.iter().enumerate() {
            for b in 0..bands {
                let start = b.saturating_mul(rows);
                let Some(slice) = s.mins.get(start..start.saturating_add(rows).min(n)) else {
                    continue;
                };
                let mut h = 0u64;
                for v in slice {
                    h = splitmix(h ^ v);
                }
                buckets.entry((b, h)).or_default().push(idx);
            }
        }
        let mut seen: HashSet<(usize, usize)> = HashSet::new();
        let mut out = Vec::new();
        for members in buckets.values() {
            // A bucket shared by very many sources (e.g. everyone tried the same tiny list)
            // is capped to keep the sweep bounded.
            for (i, &x) in members.iter().enumerate().take(256) {
                for &y in members.iter().skip(i.saturating_add(1)).take(256) {
                    let key = (x.min(y), x.max(y));
                    if !seen.insert(key) {
                        continue;
                    }
                    let (Some((ia, sa)), Some((ib, sb))) =
                        (eligible.get(key.0), eligible.get(key.1))
                    else {
                        continue;
                    };
                    let same = sa.mins.iter().zip(&sb.mins).filter(|(p, q)| p == q).count();
                    let sim = f64::from(u32::try_from(same).unwrap_or(u32::MAX))
                        / f64::from(u32::try_from(n).unwrap_or(u32::MAX).max(1));
                    if sim >= cfg.min_similarity {
                        let (a, b, ad, bd) = if *ia <= *ib {
                            (**ia, **ib, sa.distinct(), sb.distinct())
                        } else {
                            (**ib, **ia, sb.distinct(), sa.distinct())
                        };
                        out.push(SimilarityLink {
                            a,
                            b,
                            similarity: sim,
                            a_distinct: ad,
                            b_distinct: bd,
                        });
                        if out.len() >= cfg.max_links_per_sweep {
                            return out;
                        }
                    }
                }
            }
        }
        out.sort_by_key(|x| (x.a, x.b));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn ip(n: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, n))
    }

    #[test]
    fn similar_lists_link_and_disjoint_lists_do_not() {
        let cfg = WordlistConfig::default();
        let mut t = WordlistTracker::new(&cfg);
        for w in 0..100u64 {
            t.observe(&cfg, ip(1), splitmix(w), 1);
            t.observe(&cfg, ip(2), splitmix(w), 1);
            t.observe(&cfg, ip(3), splitmix(w + 10_000), 1);
        }
        // Mostly overlapping: 90 shared words of 110.
        for w in 0..90u64 {
            t.observe(&cfg, ip(4), splitmix(w), 1);
        }
        for w in 500..520u64 {
            t.observe(&cfg, ip(4), splitmix(w), 1);
        }
        let links = t.links(&cfg);
        let pairs: Vec<(IpAddr, IpAddr)> = links.iter().map(|l| (l.a, l.b)).collect();
        assert!(pairs.contains(&(ip(1), ip(2))));
        assert!(pairs.contains(&(ip(1), ip(4))));
        assert!(!pairs.iter().any(|(a, b)| *a == ip(3) || *b == ip(3)));
        let l12 = links.iter().find(|l| l.a == ip(1) && l.b == ip(2));
        assert!(l12.is_some_and(|l| (l.similarity - 1.0).abs() < f64::EPSILON));
    }

    #[test]
    fn source_cap_is_enforced() {
        let cfg = WordlistConfig {
            max_sources: 8,
            ..WordlistConfig::default()
        };
        let mut t = WordlistTracker::new(&cfg);
        for i in 0..100u8 {
            t.observe(&cfg, ip(i), u64::from(i), u64::from(i));
        }
        assert_eq!(t.len(), 8);
    }
}
