//! Bringing a restored state under the configured caps: a snapshot may have been taken with
//! larger ones. What ingest would have refused or forgotten is forgotten now, the oldest
//! first. A state taken under the same caps is left as it is.

use std::collections::BTreeSet;

use crate::engine::{Clusterer, Victim, eviction_victim, forget_sketch};
use crate::events::Change;
use crate::ids::{SourceId, Timestamp};
use crate::index::IndexKey;
use crate::link::PairKey;
use crate::source::SourceState;

fn cap(v: u32) -> usize {
    usize::try_from(v).unwrap_or(usize::MAX)
}

/// Keeps the first `max` of a set.
fn keep_first<T: Ord>(set: &mut BTreeSet<T>, max: u32) {
    while set.len() > cap(max) {
        set.pop_last();
    }
}

impl Clusterer {
    /// Trims everything a source, the index, the links, the actor history and the campaigns
    /// hold to the configured limits. What a removed source or link changes in actors is
    /// computed by the next `settle`, which also reports it.
    pub(crate) fn trim_to_caps(&mut self) {
        self.trim_sources_held();
        self.trim_source_count();
        self.trim_links();
        self.trim_index();
        let lim = self.cfg.limits;
        self.st
            .actors
            .trim(cap(lim.max_retired_actors), cap(lim.max_lineage_records));
        for rec in self.st.actors.records.values_mut() {
            let excess = rec.notes.len().saturating_sub(cap(lim.max_notes_per_actor));
            rec.notes.drain(..excess);
        }
        let actors = &self.st.actors;
        let actor_of = |s: &SourceId| actors.of_source.get(s).cloned();
        self.st.campaigns.trim(&self.cfg.campaign, &actor_of);
    }

    /// Values, sketches and summary sets of each source.
    fn trim_sources_held(&mut self) {
        let lim = self.cfg.limits;
        let ids: Vec<SourceId> = self.st.sources.keys().cloned().collect();
        for id in ids {
            let Some(st) = self.st.sources.get_mut(&id) else {
                continue;
            };
            for set in [
                &mut st.products,
                &mut st.vulns,
                &mut st.techniques,
                &mut st.tools,
                &mut st.decoy_groups,
                &mut st.payload_families,
            ] {
                keep_first(set, lim.max_activity_strings);
            }
            keep_first(&mut st.credentials, lim.max_credentials_per_source);
            let mut forgotten = 0u64;
            while st.sketches.len() > cap(lim.max_sketches_per_source) {
                let oldest = st
                    .sketches
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, s)| (s.last_seen, s.digest))
                    .map(|(i, _)| i);
                if !oldest.is_some_and(|i| forget_sketch(st, i, &id, &mut self.st.index)) {
                    break;
                }
                forgotten = forgotten.saturating_add(1);
            }
            while st.evidence.len().saturating_add(st.sketches.len())
                > cap(lim.max_evidence_per_source)
            {
                // What may be forgotten first; then, the cap being a bound, the oldest of
                // what is left.
                let victim = eviction_victim(st, &self.st.index).or_else(|| oldest_value(st));
                let done = match victim {
                    Some(Victim::Evidence(k)) => {
                        self.st.index.remove_posting(&k, &id);
                        st.evidence.remove(&k).is_some()
                    }
                    Some(Victim::Sketch(i)) => forget_sketch(st, i, &id, &mut self.st.index),
                    None => false,
                };
                if !done {
                    break;
                }
                forgotten = forgotten.saturating_add(1);
            }
            if forgotten > 0 {
                self.st.counters.evidence_evicted =
                    self.st.counters.evidence_evicted.saturating_add(forgotten);
                self.st.dirty_sources.insert(id);
            }
        }
    }

    /// `max_sources`: the longest unseen go first, as if they had expired. Sources an
    /// analyst operation names stay.
    fn trim_source_count(&mut self) {
        let lim = self.cfg.limits;
        let excess = self.st.sources.len().saturating_sub(cap(lim.max_sources));
        if excess == 0 {
            return;
        }
        let constrained = self.constrained_sources();
        let mut old: Vec<(Timestamp, SourceId)> = self
            .st
            .sources
            .iter()
            .filter(|(s, _)| !constrained.contains(s))
            .map(|(s, st)| (st.last_seen, s.clone()))
            .collect();
        old.sort();
        let gone: BTreeSet<SourceId> = old.into_iter().take(excess).map(|(_, s)| s).collect();
        for s in &gone {
            self.forget_source(s);
        }
        let at = self.now();
        let (affected, changes) = self.st.actors.forget(
            &gone,
            at,
            cap(lim.max_retired_actors),
            cap(lim.max_lineage_records),
            32,
        );
        for (actor, _, retired) in affected {
            if !retired && let Some(r) = self.st.actors.records.get(&actor) {
                self.st.dirty_sources.extend(r.members.iter().cloned());
            }
        }
        self.st.counters.sources_expired = self
            .st
            .counters
            .sources_expired
            .saturating_add(u64::try_from(gone.len()).unwrap_or(u64::MAX));
        self.pending.extend::<Vec<Change>>(changes);
    }

    /// `max_links_per_source`: the weakest go first; links an analyst operation names stay.
    fn trim_links(&mut self) {
        let max = cap(self.cfg.limits.max_links_per_source);
        let over: Vec<SourceId> = self
            .st
            .adjacency
            .iter()
            .filter(|(_, a)| a.len() > max)
            .map(|(s, _)| s.clone())
            .collect();
        for s in over {
            while self.st.adjacency.get(&s).is_some_and(|a| a.len() > max) {
                let weakest: Option<PairKey> = self.weak.get(&s).and_then(|set| {
                    set.iter()
                        .filter_map(|(_, t)| PairKey::new(&s, t))
                        .find(|p| !self.cx.pair_ops.contains_key(p))
                });
                let Some(p) = weakest else {
                    break;
                };
                self.remove_link(&p);
                self.st.counters.links_evicted = self.st.counters.links_evicted.saturating_add(1);
            }
        }
    }

    /// `max_indexed_values` and `max_postings_per_value` (per kind).
    fn trim_index(&mut self) {
        let index = &mut self.st.index;
        let mut excess = index
            .len()
            .saturating_sub(cap(self.cfg.limits.max_indexed_values));
        // Values one source carries first, as ingest forgets them; then the rarest, the
        // oldest of them first.
        while excess > 0
            && let Some((_, k)) = index.singletons.pop_first()
        {
            if index.entries.remove(&k).is_some() {
                index.evictions = index.evictions.saturating_add(1);
                excess = excess.saturating_sub(1);
            }
        }
        if excess > 0 {
            // Chosen in one pass: a scan per value would be quadratic in the index.
            let mut rest: Vec<(u32, Timestamp, IndexKey)> = index
                .entries
                .iter()
                .map(|(k, e)| (e.df, e.first_seen, *k))
                .collect();
            if excess < rest.len() {
                rest.select_nth_unstable(excess);
                rest.truncate(excess);
            }
            for (_, _, k) in rest {
                index.entries.remove(&k);
                index.evictions = index.evictions.saturating_add(1);
            }
        }
        let saturating: Vec<IndexKey> = self
            .st
            .index
            .entries
            .iter()
            .filter(|(k, e)| {
                !e.postings.is_empty()
                    && e.postings.len() >= cap(self.cfg.posting_cap(k.kind).max(1))
            })
            .map(|(k, _)| *k)
            .collect();
        for k in saturating {
            if let Some(e) = self.st.index.entries.get_mut(&k) {
                e.saturated = true;
                self.st
                    .dirty_sources
                    .extend(std::mem::take(&mut e.postings));
            }
        }
    }
}

/// The value held longest without being seen again.
fn oldest_value(st: &SourceState) -> Option<Victim> {
    let evidence = st
        .evidence
        .iter()
        .map(|(k, e)| ((e.last_seen, *k), Victim::Evidence(*k)));
    evidence.min_by_key(|(order, _)| *order).map(|(_, v)| v)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use rsh_base::TestEnv;

    use super::*;
    use crate::config::ClusterConfig;
    use crate::evidence::{EvidenceKind, value_digest};
    use crate::index::ValueEntry;

    fn key(n: u32) -> IndexKey {
        IndexKey::new(
            EvidenceKind::PayloadHash,
            value_digest(EvidenceKind::PayloadHash, &n.to_be_bytes()),
        )
    }

    /// An index of `n` values that two or three sources carry each, none of them alone.
    fn shared_values(n: u32, max: u32) -> Clusterer {
        let mut cfg = ClusterConfig::default();
        cfg.limits.max_indexed_values = max;
        let mut c = Clusterer::new(cfg, Arc::new(TestEnv::new(1, 1))).unwrap();
        for i in 0..n {
            let e = ValueEntry {
                df: 2 + i % 2,
                postings: Vec::new(),
                saturated: false,
                first_seen: Timestamp(u64::from(i)),
            };
            c.st.index.entries.insert(key(i), e);
        }
        c
    }

    #[test]
    fn the_rarest_and_oldest_values_go_first() {
        let mut c = shared_values(10, 4);
        c.trim_index();
        // All of df 2 (the even ones) and the oldest of df 3 went.
        let mut left: Vec<u64> =
            c.st.index
                .entries
                .values()
                .map(|e| e.first_seen.0)
                .collect();
        left.sort_unstable();
        assert_eq!(left, [3, 5, 7, 9]);
        assert_eq!(c.st.index.evictions, 6);
        // Under the cap, nothing goes.
        c.trim_index();
        assert_eq!(c.st.index.len(), 4);
    }

    /// A scan of the index per evicted value would make about 3 * 10^10 steps here.
    #[test]
    fn a_large_index_without_single_holders_is_trimmed_in_one_pass() {
        let mut c = shared_values(400_000, 200_000);
        let t = Instant::now();
        c.trim_index();
        assert_eq!(c.st.index.len(), 200_000);
        assert!(t.elapsed() < Duration::from_secs(60), "{:?}", t.elapsed());
    }
}
