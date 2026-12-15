//! Farm-node selection by source address: rendezvous (highest random weight) hashing.
//!
//! For a source address `s` and nodes `n₁ … nₖ`, every node gets the score
//! `h(seed, nᵢ, s)` and the highest score wins. Properties the farm relies on (docs/02 §8):
//!
//! * a source always reaches the same node while the eligible set is unchanged (stateless:
//!   no table to lose when the sensor restarts, and every sensor with the same seed and node
//!   names agrees, so a source reaches the same node whichever sensor it hit);
//! * adding a node moves only the sources that now score highest on it (about `1/(k+1)` of
//!   them); removing a node moves only the sources that were on it — the minimum possible;
//! * when a node's tunnel is down, its sources fall to their second choice and come back when
//!   it recovers, without disturbing anybody else.
//!
//! The hash is SplitMix64-based and fully specified here, so it is stable across Rust
//! releases, platforms and builds (unlike `std`'s `DefaultHasher`).

use std::net::IpAddr;

/// SplitMix64 finaliser.
fn mix(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// FNV-1a over a node name, then mixed: the node's stable identity in the hash.
pub fn node_key(name: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in name.as_bytes() {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    mix(h)
}

/// Splits an address into two 64-bit words with a family tag, so that `::a.b.c.d` and
/// `a.b.c.d` hash differently.
fn addr_words(addr: IpAddr) -> (u64, u64) {
    match addr {
        IpAddr::V4(a) => (0x0004_0000_0000_0000, u64::from(u32::from(a))),
        IpAddr::V6(a) => {
            let v = u128::from(a);
            ((v >> 64) as u64 ^ 0x0006_0000_0000_0000, v as u64)
        }
    }
}

/// Rendezvous score of `node_key` for `addr`.
pub fn score(seed: u64, node_key: u64, addr: IpAddr) -> u64 {
    let (hi, lo) = addr_words(addr);
    let mut h = mix(seed ^ node_key);
    h = mix(h ^ hi);
    mix(h ^ lo)
}

/// A fixed list of nodes and the seed shared by every sensor of a fleet.
#[derive(Clone, Debug)]
pub struct NodeSelector {
    seed: u64,
    /// (node key, node name) in configuration order; the index is the node index.
    nodes: Vec<(u64, String)>,
}

impl NodeSelector {
    /// Builds a selector for nodes named `names` (index = position).
    pub fn new<S: AsRef<str>>(seed: u64, names: &[S]) -> Self {
        Self {
            seed,
            nodes: names
                .iter()
                .map(|n| (node_key(n.as_ref()), n.as_ref().to_owned()))
                .collect(),
        }
    }

    /// Number of nodes.
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// True when there is no node.
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// Name of node `index`.
    pub fn name(&self, index: usize) -> Option<&str> {
        self.nodes.get(index).map(|(_, n)| n.as_str())
    }

    /// The node for `src` among those for which `eligible(index)` holds. Ties (practically
    /// impossible with 64-bit scores) go to the lexically smaller name, then the lower index.
    pub fn select(&self, src: IpAddr, eligible: impl Fn(usize) -> bool) -> Option<usize> {
        let mut best: Option<(u64, &str, usize)> = None;
        for (i, (key, name)) in self.nodes.iter().enumerate() {
            if !eligible(i) {
                continue;
            }
            let s = score(self.seed, *key, src);
            let better = match best {
                None => true,
                Some((bs, bn, _)) => s > bs || (s == bs && name.as_str() < bn),
            };
            if better {
                best = Some((s, name.as_str(), i));
            }
        }
        best.map(|(_, _, i)| i)
    }

    /// The node for `src` among all nodes.
    pub fn select_any(&self, src: IpAddr) -> Option<usize> {
        self.select(src, |_| true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn names(n: usize) -> Vec<String> {
        (0..n).map(|i| format!("farm-{i:02}")).collect()
    }

    #[test]
    fn known_vectors_are_stable() {
        // Pinned so that a change of hash (which would remap every source in the fleet at
        // the next upgrade) is a deliberate decision.
        let a = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
        let b = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x99));
        assert_eq!(node_key("farm-00"), 0x128a_a16b_20bc_498f);
        assert_eq!(score(0, node_key("farm-00"), a), 0x05c7_fc97_d692_1fa0);
        assert_eq!(score(0, node_key("farm-01"), b), 0xd7a3_aebf_bc66_bd96);
        assert_ne!(
            score(0, node_key("farm-00"), a),
            score(1, node_key("farm-00"), a)
        );
        let sel = NodeSelector::new(0, &names(3));
        assert_eq!(sel.select_any(a), Some(2));
        assert_eq!(sel.select_any(b), Some(1));
        let first = sel.select_any(a);
        for _ in 0..10 {
            assert_eq!(sel.select_any(a), first);
        }
        // Same seed and names on another "sensor": same answer.
        assert_eq!(NodeSelector::new(0, &names(3)).select_any(a), first);
    }

    #[test]
    fn spreads_sources_evenly() {
        let sel = NodeSelector::new(42, &names(4));
        let mut counts = [0usize; 4];
        for i in 0..40_000u32 {
            let a = IpAddr::V4(Ipv4Addr::from(
                0xc000_0000u32.wrapping_add(i.wrapping_mul(2_654_435_761)),
            ));
            if let Some(n) = sel.select_any(a) {
                counts[n] += 1;
            }
        }
        for c in counts {
            assert!((8_500..11_500).contains(&c), "unbalanced: {counts:?}");
        }
    }

    #[test]
    fn falls_back_when_a_node_is_down_and_returns() {
        let sel = NodeSelector::new(7, &names(3));
        let a = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x99));
        let first = sel.select_any(a).expect("node");
        let second = sel.select(a, |i| i != first).expect("node");
        assert_ne!(first, second);
        assert_eq!(sel.select_any(a), Some(first));
        assert_eq!(sel.select(a, |_| false), None);
    }

    proptest! {
        /// Adding a node moves only sources that now pick the new node; removing a node moves
        /// only the sources that were on it.
        #[test]
        fn minimal_movement(seed in any::<u64>(), k in 1usize..8, srcs in proptest::collection::vec(any::<u128>(), 50..200)) {
            let all = names(k + 1);
            let before = NodeSelector::new(seed, &all[..k]);
            let after = NodeSelector::new(seed, &all);
            let mut moved = 0usize;
            for s in &srcs {
                let addr = IpAddr::V6(Ipv6Addr::from(*s));
                let b = before.select_any(addr).expect("node");
                let a = after.select_any(addr).expect("node");
                if a != b {
                    prop_assert_eq!(a, k, "a source moved between two old nodes");
                    moved += 1;
                }
                // Removal is the same experiment backwards, through the eligibility filter.
                let removed = after.select(addr, |i| i != k).expect("node");
                prop_assert_eq!(removed, b);
            }
            // About 1/(k+1) of the sources move; allow generous slack for small samples.
            let expected = srcs.len() / (k + 1);
            prop_assert!(moved <= expected * 3 + 10, "moved {} of {} (expected ~{})", moved, srcs.len(), expected);
        }
    }
}
