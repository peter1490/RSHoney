//! Partitioning: which ordered lane an item goes to.
//!
//! A stage declares a [`Partition`]; consecutive stages with the same partition run together on
//! one set of lanes (a *segment*). Items are routed to `lane = hash(key) mod lanes`, so all items
//! of one key go through one lane, in order. The hash is stable across processes and versions
//! (FNV-1a over the key bytes, mixed with a configured seed): per-lane state restored after a
//! restart belongs to the same keys as before.

use serde::{Deserialize, Serialize};

/// How a stage wants items routed onto lanes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Partition {
    /// No preference: the stage joins the segment of the stage before it. Stateless stages.
    Any,
    /// One lane per producing farm node (bus header `Rsh-Producer-Id`).
    Producer,
    /// By source address (falls back to the session, then the producer).
    Source,
    /// By session identifier (falls back to the source, then the producer).
    Session,
    /// By decoy identifier (falls back to the session, then the producer).
    Decoy,
    /// A single lane: the stage sees every item in global order.
    Single,
}

impl Partition {
    /// Name used in metrics and reports.
    pub fn as_str(self) -> &'static str {
        match self {
            Partition::Any => "any",
            Partition::Producer => "producer",
            Partition::Source => "source",
            Partition::Session => "session",
            Partition::Decoy => "decoy",
            Partition::Single => "single",
        }
    }
}

/// The routing keys of an item. Event items get them from the parsed event (ingest fills them);
/// carriers (records produced outside an event, for example a session closed by inactivity) get
/// them from the stage that emitted them.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartitionHints {
    /// Producing node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub producer: Option<String>,
    /// Source address, canonical text form.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Session identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    /// Decoy identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decoy: Option<String>,
}

impl PartitionHints {
    /// The key used for `partition`, if any.
    pub fn key(&self, partition: Partition) -> Option<&str> {
        let chain: [&Option<String>; 4] = match partition {
            Partition::Any | Partition::Single => return None,
            Partition::Producer => [&self.producer, &self.source, &self.session, &self.decoy],
            Partition::Source => [&self.source, &self.session, &self.producer, &self.decoy],
            Partition::Session => [&self.session, &self.source, &self.producer, &self.decoy],
            Partition::Decoy => [&self.decoy, &self.session, &self.producer, &self.source],
        };
        chain.into_iter().find_map(|k| k.as_deref())
    }

    /// The lane of these hints under `partition`, for `lanes` lanes.
    pub fn lane(&self, partition: Partition, lanes: usize, seed: u64) -> usize {
        if lanes <= 1 {
            return 0;
        }
        let key = self.key(partition).unwrap_or("");
        let h = stable_hash(seed, key.as_bytes());
        // `lanes` > 1 here, so the modulo is defined.
        (h % lanes as u64) as usize
    }
}

/// FNV-1a 64 over `bytes`, seeded. Stable across builds and platforms.
pub fn stable_hash(seed: u64, bytes: &[u8]) -> u64 {
    const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut h = OFFSET;
    for b in seed.to_le_bytes().iter().chain(bytes) {
        h ^= u64::from(*b);
        h = h.wrapping_mul(PRIME);
    }
    // Final avalanche (SplitMix64 finaliser) so that short keys spread over lanes.
    h ^= h >> 30;
    h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h ^= h >> 27;
    h = h.wrapping_mul(0x94d0_49bb_1331_11eb);
    h ^ (h >> 31)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fallbacks_and_stability() {
        let h = PartitionHints {
            producer: Some("farm-1".into()),
            session: Some("ses_x".into()),
            ..Default::default()
        };
        assert_eq!(h.key(Partition::Source), Some("ses_x"));
        assert_eq!(h.key(Partition::Producer), Some("farm-1"));
        assert_eq!(h.key(Partition::Single), None);
        assert_eq!(stable_hash(0, b"abc"), stable_hash(0, b"abc"));
        assert_ne!(stable_hash(0, b"abc"), stable_hash(1, b"abc"));
        assert_eq!(h.lane(Partition::Source, 1, 0), 0);
        assert!(h.lane(Partition::Source, 7, 0) < 7);
    }
}
