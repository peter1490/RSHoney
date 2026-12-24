//! Actor registry: stable identifiers, membership, lineage.
//!
//! After a region is re-partitioned, blocks are matched to existing actors greedily by
//! (preferred actor first, larger overlap, older actor, identifier). An actor keeps its
//! identifier as it grows; an actor whose sources all end up in another actor's block is
//! *merged into* it; an actor whose sources end up in several blocks is *split*. A block
//! no existing actor claims takes back a retired identifier whose final membership was
//! exactly the same (so undoing a merge restores the absorbed actor), otherwise a new one.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};

use crate::events::{Cause, Change};
use crate::ids::{ActorId, OpId, SourceId, Timestamp, ValueDigest};

/// Lifecycle of an actor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ActorStatus {
    /// Current.
    Live,
    /// Absorbed by another actor.
    Merged {
        /// The survivor.
        into: ActorId,
        /// When.
        at: Timestamp,
    },
    /// Its sources went to several actors.
    Dissolved {
        /// Where they went.
        into: Vec<ActorId>,
        /// When.
        at: Timestamp,
    },
    /// Its sources were forgotten (retention).
    Expired {
        /// When.
        at: Timestamp,
    },
}

/// An analyst note on an actor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Note {
    /// Author.
    pub author: String,
    /// Text.
    pub text: String,
    /// When.
    pub at: Timestamp,
    /// Operation that added it.
    pub op: OpId,
}

/// One actor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActorRecord {
    /// Identifier.
    pub id: ActorId,
    /// Creation order.
    pub seq: u64,
    /// Created (processing time).
    pub created_at: Timestamp,
    /// Last membership change.
    pub updated_at: Timestamp,
    /// Lifecycle.
    pub status: ActorStatus,
    /// Current sources (empty once retired).
    pub members: BTreeSet<SourceId>,
    /// Size when retired.
    pub final_size: usize,
    /// Lineage: the actor this one was merged into.
    pub merged_into: Option<ActorId>,
    /// Lineage: the actor this one split from.
    pub split_from: Option<ActorId>,
    /// Lineage: actors this one absorbed.
    pub absorbed: Vec<ActorId>,
    /// Analyst-given name.
    pub name: Option<String>,
    /// Analyst notes.
    pub notes: Vec<Note>,
    /// Automatic growth stopped at the review limit.
    pub review_required: bool,
    /// Revision: raised by every change of membership, status, name, notes or review flag
    /// (for optimistic concurrency, see [`crate::Clusterer::apply_expecting`]).
    #[serde(default)]
    pub revision: u64,
}

impl ActorRecord {
    /// Whether the actor is current.
    pub fn is_live(&self) -> bool {
        matches!(self.status, ActorStatus::Live)
    }

    /// Raises the revision.
    pub(crate) fn touch(&mut self) {
        self.revision = self.revision.saturating_add(1);
    }
}

/// What a lineage record says.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LineageKind {
    /// An actor was created.
    Created {
        /// The actor.
        actor: ActorId,
        /// Its parent, if split off.
        split_from: Option<ActorId>,
    },
    /// Actors were merged.
    Merged {
        /// Survivor.
        survivor: ActorId,
        /// Absorbed.
        absorbed: Vec<ActorId>,
    },
    /// An actor was split.
    Split {
        /// The actor split.
        parent: ActorId,
        /// Receivers of its sources.
        children: Vec<ActorId>,
        /// The parent no longer exists.
        parent_retired: bool,
    },
    /// A retired actor came back.
    Revived {
        /// The actor.
        actor: ActorId,
    },
    /// An actor lost sources to expiry (retention); retired when none was left.
    Expired {
        /// The actor.
        actor: ActorId,
        /// Sources forgotten.
        sources: usize,
        /// The actor no longer exists.
        retired: bool,
    },
}

/// A lineage record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineageRecord {
    /// Sequence number.
    pub seq: u64,
    /// When.
    pub at: Timestamp,
    /// Why.
    pub cause: Cause,
    /// What.
    #[serde(flatten)]
    pub kind: LineageKind,
}

impl LineageRecord {
    /// Whether the record concerns `actor`.
    pub fn involves(&self, actor: &ActorId) -> bool {
        match &self.kind {
            LineageKind::Created {
                actor: a,
                split_from,
            } => a == actor || split_from.as_ref() == Some(actor),
            LineageKind::Merged { survivor, absorbed } => {
                survivor == actor || absorbed.contains(actor)
            }
            LineageKind::Split {
                parent, children, ..
            } => parent == actor || children.contains(actor),
            LineageKind::Revived { actor: a } => a == actor,
            LineageKind::Expired { actor: a, .. } => a == actor,
        }
    }
}

/// A block of a new partition, by source identifier.
#[derive(Debug, Clone)]
pub(crate) struct Block {
    pub members: Vec<SourceId>,
    pub review: bool,
}

/// Steering for identifier assignment.
#[derive(Debug, Clone, Default)]
pub(crate) struct Hint {
    /// Assignment to restore (undo): overlaps are computed against it, and retired actors it
    /// names may be revived.
    pub prior: BTreeMap<SourceId, ActorId>,
    /// Actor that should keep its identifier if it overlaps (merge target).
    pub preferred: Option<ActorId>,
}

/// Parameters of one assignment.
pub(crate) struct AssignParams<'a> {
    pub cause: &'a Cause,
    pub at: Timestamp,
    pub prefix: &'a str,
    pub singleton_events: bool,
    pub default_limit: u32,
    pub max_retired: usize,
    pub max_lineage: usize,
}

/// Per affected actor: the sources it lost and whether it was retired.
type ForgottenActors = Vec<(ActorId, Vec<SourceId>, bool)>;

/// The registry.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Actors {
    pub records: BTreeMap<ActorId, ActorRecord>,
    pub of_source: BTreeMap<SourceId, ActorId>,
    pub retired_index: BTreeMap<ValueDigest, ActorId>,
    pub retired_order: VecDeque<ActorId>,
    pub lineage: VecDeque<LineageRecord>,
    pub next_actor: u64,
    pub next_lineage: u64,
}

pub(crate) fn membership_digest<'a>(
    members: impl IntoIterator<Item = &'a SourceId>,
) -> ValueDigest {
    let mut sorted: Vec<&SourceId> = members.into_iter().collect();
    sorted.sort();
    let parts: Vec<&[u8]> = sorted.iter().map(|s| s.as_str().as_bytes()).collect();
    ValueDigest::of("membership", &parts)
}

impl Actors {
    /// Live actors.
    pub fn live(&self) -> impl Iterator<Item = &ActorRecord> {
        self.records.values().filter(|r| r.is_live())
    }

    fn new_id(&mut self, prefix: &str) -> ActorId {
        loop {
            self.next_actor = self.next_actor.saturating_add(1);
            let candidate = format!("{prefix}{:06}", self.next_actor);
            if let Ok(id) = ActorId::new(&candidate)
                && !self.records.contains_key(&id)
            {
                return id;
            }
        }
    }

    fn push_lineage(&mut self, at: Timestamp, cause: &Cause, kind: LineageKind, max: usize) {
        self.next_lineage = self.next_lineage.saturating_add(1);
        self.lineage.push_back(LineageRecord {
            seq: self.next_lineage,
            at,
            cause: cause.clone(),
            kind,
        });
        while self.lineage.len() > max {
            self.lineage.pop_front();
        }
    }

    fn retire(&mut self, id: &ActorId, status: ActorStatus, at: Timestamp, max_retired: usize) {
        let Some(rec) = self.records.get_mut(id) else {
            return;
        };
        let digest = membership_digest(rec.members.iter());
        rec.final_size = rec.members.len();
        rec.members.clear();
        if let ActorStatus::Merged { into, .. } = &status {
            rec.merged_into = Some(into.clone());
        }
        rec.status = status;
        rec.updated_at = at;
        rec.touch();
        self.retired_index.insert(digest, id.clone());
        self.retired_order.push_back(id.clone());
        while self.retired_order.len() > max_retired {
            let Some(old) = self.retired_order.pop_front() else {
                break;
            };
            if self.records.get(&old).is_some_and(|r| !r.is_live()) {
                self.records.remove(&old);
                self.retired_index.retain(|_, v| v != &old);
            }
        }
    }

    /// Drops the oldest retired actors and lineage records beyond the caps.
    pub(crate) fn trim(&mut self, max_retired: usize, max_lineage: usize) {
        while self.retired_order.len() > max_retired {
            let Some(old) = self.retired_order.pop_front() else {
                break;
            };
            if self.records.get(&old).is_some_and(|r| !r.is_live()) {
                self.records.remove(&old);
                self.retired_index.retain(|_, v| v != &old);
            }
        }
        while self.lineage.len() > max_lineage {
            self.lineage.pop_front();
        }
    }

    /// Forgets `sources` (retention): each leaves its actor, and an actor left with no
    /// source is retired as expired. Returns, per affected actor, the sources it lost and
    /// whether it was retired, plus the changes. The actors' remaining members must be
    /// re-clustered by the caller (a forgotten source may have bridged them).
    pub fn forget(
        &mut self,
        sources: &BTreeSet<SourceId>,
        at: Timestamp,
        max_retired: usize,
        max_lineage: usize,
        listed: usize,
    ) -> (ForgottenActors, Vec<Change>) {
        let mut lost: BTreeMap<ActorId, Vec<SourceId>> = BTreeMap::new();
        for s in sources {
            if let Some(a) = self.of_source.get(s) {
                lost.entry(a.clone()).or_default().push(s.clone());
            }
        }
        let mut out = Vec::new();
        let mut changes = Vec::new();
        for (actor, gone) in lost {
            let Some(rec) = self.records.get(&actor) else {
                continue;
            };
            let retired = gone.len() >= rec.members.len();
            let cause = Cause::Expiry {
                sources: gone.iter().take(listed).cloned().collect(),
                total: gone.len(),
            };
            if retired {
                // Retire with the final membership intact, so that its digest is the one a
                // returning source set would match.
                self.retire(&actor, ActorStatus::Expired { at }, at, max_retired);
            } else if let Some(rec) = self.records.get_mut(&actor) {
                for s in &gone {
                    rec.members.remove(s);
                }
                rec.updated_at = at;
                rec.touch();
            }
            for s in &gone {
                self.of_source.remove(s);
            }
            self.push_lineage(
                at,
                &cause,
                LineageKind::Expired {
                    actor: actor.clone(),
                    sources: gone.len(),
                    retired,
                },
                max_lineage,
            );
            changes.push(Change::ActorSplit {
                parent: actor.clone(),
                children: Vec::new(),
                parent_retired: retired,
                cause,
            });
            out.push((actor, gone, retired));
        }
        (out, changes)
    }

    /// Applies a new partition of a region (all current members of every actor touching
    /// the region must be inside it) and returns the resulting changes.
    pub fn assign(&mut self, blocks: Vec<Block>, hint: &Hint, p: &AssignParams<'_>) -> Vec<Change> {
        let region: BTreeSet<SourceId> = blocks
            .iter()
            .flat_map(|b| b.members.iter().cloned())
            .collect();
        let hint_ids: BTreeSet<&ActorId> = hint.prior.values().collect();

        // Overlaps between old actors and new blocks.
        let mut overlap: BTreeMap<(ActorId, usize), u32> = BTreeMap::new();
        for (bi, b) in blocks.iter().enumerate() {
            for s in &b.members {
                let old = hint.prior.get(s).or_else(|| self.of_source.get(s));
                if let Some(o) = old {
                    let e = overlap.entry((o.clone(), bi)).or_insert(0);
                    *e = e.saturating_add(1);
                }
            }
        }
        let mut candidates: Vec<(bool, u32, u64, ActorId, usize)> = overlap
            .into_iter()
            .filter_map(|((o, bi), n)| {
                let rec = self.records.get(&o)?;
                let assignable = if rec.is_live() {
                    rec.members.iter().all(|m| region.contains(m))
                } else {
                    hint_ids.contains(&o)
                };
                assignable.then(|| (hint.preferred.as_ref() == Some(&o), n, rec.seq, o, bi))
            })
            .collect();
        candidates.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then(b.1.cmp(&a.1))
                .then(a.2.cmp(&b.2))
                .then(a.3.cmp(&b.3))
                .then(a.4.cmp(&b.4))
        });
        let mut block_id: Vec<Option<ActorId>> = vec![None; blocks.len()];
        let mut used: BTreeSet<ActorId> = BTreeSet::new();
        for (_, _, _, o, bi) in candidates {
            if used.contains(&o) || block_id.get(bi).is_none_or(Option::is_some) {
                continue;
            }
            if let Some(slot) = block_id.get_mut(bi) {
                *slot = Some(o.clone());
            }
            used.insert(o);
        }
        let mut revived: BTreeSet<ActorId> = used
            .iter()
            .filter(|o| self.records.get(*o).is_some_and(|r| !r.is_live()))
            .cloned()
            .collect();
        let mut created: BTreeMap<ActorId, u64> = BTreeMap::new();
        for (bi, b) in blocks.iter().enumerate() {
            if block_id.get(bi).is_some_and(Option::is_some) {
                continue;
            }
            let digest = membership_digest(b.members.iter());
            let revive = self
                .retired_index
                .get(&digest)
                .filter(|r| !used.contains(*r))
                .filter(|r| self.records.get(*r).is_some_and(|x| !x.is_live()))
                .cloned();
            let id = match revive {
                Some(r) => {
                    revived.insert(r.clone());
                    r
                }
                None => {
                    let id = self.new_id(p.prefix);
                    created.insert(id.clone(), self.next_actor);
                    id
                }
            };
            used.insert(id.clone());
            if let Some(slot) = block_id.get_mut(bi) {
                *slot = Some(id);
            }
        }
        let mut new_of: BTreeMap<SourceId, ActorId> = BTreeMap::new();
        for (bi, b) in blocks.iter().enumerate() {
            if let Some(Some(id)) = block_id.get(bi) {
                for s in &b.members {
                    new_of.insert(s.clone(), id.clone());
                }
            }
        }

        // Classify what happened to each current actor in the region.
        let old_live: BTreeSet<ActorId> = region
            .iter()
            .filter_map(|s| self.of_source.get(s).cloned())
            .collect();
        let assigned: BTreeSet<&ActorId> = block_id.iter().flatten().collect();
        let mut merges: BTreeMap<ActorId, Vec<ActorId>> = BTreeMap::new();
        let mut splits: Vec<(ActorId, Vec<ActorId>, bool)> = Vec::new();
        for o in &old_live {
            let Some(rec) = self.records.get(o) else {
                continue;
            };
            let dests: BTreeSet<ActorId> = rec
                .members
                .iter()
                .filter_map(|m| new_of.get(m).cloned())
                .collect();
            if dests.is_empty() {
                continue;
            }
            if assigned.contains(o) {
                let extra: Vec<ActorId> = dests.into_iter().filter(|d| d != o).collect();
                if !extra.is_empty() {
                    splits.push((o.clone(), extra, false));
                }
            } else if dests.len() == 1 {
                if let Some(d) = dests.into_iter().next() {
                    merges.entry(d).or_default().push(o.clone());
                }
            } else {
                splits.push((o.clone(), dests.into_iter().collect(), true));
            }
        }
        // Lineage parent of each new block: the current actor most of its sources came from.
        let mut parent_of: BTreeMap<ActorId, ActorId> = BTreeMap::new();
        for (bi, b) in blocks.iter().enumerate() {
            let Some(Some(id)) = block_id.get(bi) else {
                continue;
            };
            if !created.contains_key(id) {
                continue;
            }
            let mut counts: BTreeMap<&ActorId, u32> = BTreeMap::new();
            for s in &b.members {
                if let Some(o) = self.of_source.get(s) {
                    let e = counts.entry(o).or_insert(0);
                    *e = e.saturating_add(1);
                }
            }
            let best = counts
                .into_iter()
                .max_by(|a, b| a.1.cmp(&b.1).then(b.0.cmp(a.0)))
                .map(|(o, _)| o.clone());
            if let Some(o) = best {
                parent_of.insert(id.clone(), o);
            }
        }

        let mut changes = Vec::new();
        let mut joined = Vec::new();
        for s in &region {
            let Some(new) = new_of.get(s) else { continue };
            let old = self.of_source.get(s);
            if old == Some(new) || created.contains_key(new) || revived.contains(new) {
                continue;
            }
            if let Some(o) = old
                && merges.get(new).is_some_and(|v| v.contains(o))
            {
                continue;
            }
            joined.push(Change::SourceJoined {
                actor: new.clone(),
                source: s.clone(),
                previous: old.cloned(),
                cause: p.cause.clone(),
            });
        }

        // Apply: retire merged and dissolved actors first (their membership is read here).
        for (survivor, absorbed) in &merges {
            for o in absorbed {
                self.retire(
                    o,
                    ActorStatus::Merged {
                        into: survivor.clone(),
                        at: p.at,
                    },
                    p.at,
                    p.max_retired,
                );
            }
        }
        for (parent, children, retired) in &splits {
            if *retired {
                self.retire(
                    parent,
                    ActorStatus::Dissolved {
                        into: children.clone(),
                        at: p.at,
                    },
                    p.at,
                    p.max_retired,
                );
            }
        }
        let mut review_changes = Vec::new();
        for (bi, b) in blocks.iter().enumerate() {
            let Some(Some(id)) = block_id.get(bi) else {
                continue;
            };
            let members: BTreeSet<SourceId> = b.members.iter().cloned().collect();
            if created.contains_key(id) {
                self.records.insert(
                    id.clone(),
                    ActorRecord {
                        id: id.clone(),
                        seq: created.get(id).copied().unwrap_or(self.next_actor),
                        created_at: p.at,
                        updated_at: p.at,
                        status: ActorStatus::Live,
                        members: BTreeSet::new(),
                        final_size: 0,
                        merged_into: None,
                        split_from: parent_of.get(id).cloned(),
                        absorbed: Vec::new(),
                        name: None,
                        notes: Vec::new(),
                        review_required: false,
                        revision: 0,
                    },
                );
            }
            if revived.contains(id) {
                self.retired_index.retain(|_, v| v != id);
                self.retired_order.retain(|v| v != id);
            }
            if let Some(rec) = self.records.get_mut(id) {
                let mut changed = created.contains_key(id) || revived.contains(id);
                if revived.contains(id) {
                    rec.status = ActorStatus::Live;
                    rec.merged_into = None;
                }
                if rec.members != members {
                    rec.updated_at = p.at;
                    changed = true;
                }
                rec.members = members;
                if let Some(abs) = merges.get(id) {
                    rec.absorbed.extend(abs.iter().cloned());
                    changed = true;
                }
                if b.review && !rec.review_required {
                    changed = true;
                }
                if changed {
                    rec.touch();
                }
                if b.review && !rec.review_required {
                    rec.review_required = true;
                    review_changes.push(Change::ActorReviewRequired {
                        actor: id.clone(),
                        size: rec.members.len(),
                        limit: p.default_limit,
                    });
                }
            }
        }
        for (s, id) in &new_of {
            self.of_source.insert(s.clone(), id.clone());
        }

        // Events and lineage, in a fixed order.
        for (survivor, absorbed) in merges {
            let size = self
                .records
                .get(&survivor)
                .map(|r| r.members.len())
                .unwrap_or(0);
            self.push_lineage(
                p.at,
                p.cause,
                LineageKind::Merged {
                    survivor: survivor.clone(),
                    absorbed: absorbed.clone(),
                },
                p.max_lineage,
            );
            changes.push(Change::ActorsMerged {
                survivor,
                absorbed,
                size,
                cause: p.cause.clone(),
            });
        }
        for (parent, children, parent_retired) in splits {
            self.push_lineage(
                p.at,
                p.cause,
                LineageKind::Split {
                    parent: parent.clone(),
                    children: children.clone(),
                    parent_retired,
                },
                p.max_lineage,
            );
            changes.push(Change::ActorSplit {
                parent,
                children,
                parent_retired,
                cause: p.cause.clone(),
            });
        }
        for (bi, b) in blocks.iter().enumerate() {
            let Some(Some(id)) = block_id.get(bi) else {
                continue;
            };
            if created.contains_key(id) {
                let split_from = parent_of.get(id).cloned();
                self.push_lineage(
                    p.at,
                    p.cause,
                    LineageKind::Created {
                        actor: id.clone(),
                        split_from: split_from.clone(),
                    },
                    p.max_lineage,
                );
                if p.singleton_events || b.members.len() > 1 || split_from.is_some() {
                    changes.push(Change::ActorCreated {
                        actor: id.clone(),
                        sources: b.members.clone(),
                        split_from,
                        cause: p.cause.clone(),
                    });
                }
            } else if revived.contains(id) {
                self.push_lineage(
                    p.at,
                    p.cause,
                    LineageKind::Revived { actor: id.clone() },
                    p.max_lineage,
                );
                changes.push(Change::ActorRevived {
                    actor: id.clone(),
                    sources: b.members.clone(),
                    cause: p.cause.clone(),
                });
            }
        }
        changes.extend(joined);
        changes.extend(review_changes);
        changes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(x: &str) -> SourceId {
        SourceId::new(x).unwrap()
    }

    fn params(cause: &Cause) -> AssignParams<'_> {
        AssignParams {
            cause,
            at: Timestamp(1),
            prefix: "act_",
            singleton_events: true,
            default_limit: 100,
            max_retired: 100,
            max_lineage: 100,
        }
    }

    fn block(m: &[&str]) -> Block {
        Block {
            members: m.iter().map(|x| s(x)).collect(),
            review: false,
        }
    }

    #[test]
    fn ids_are_stable_and_lineage_is_recorded() {
        let mut a = Actors::default();
        let cause = Cause::Evidence;
        a.assign(vec![block(&["a"])], &Hint::default(), &params(&cause));
        a.assign(vec![block(&["b"])], &Hint::default(), &params(&cause));
        let ida = a.of_source[&s("a")].clone();
        let idb = a.of_source[&s("b")].clone();
        // a and b merge: the older actor (a's) survives.
        let ch = a.assign(vec![block(&["a", "b"])], &Hint::default(), &params(&cause));
        assert!(
            matches!(&ch[0], Change::ActorsMerged { survivor, absorbed, .. } if *survivor == ida && absorbed == &vec![idb.clone()])
        );
        assert_eq!(a.records[&idb].merged_into, Some(ida.clone()));
        // Split back: b's former actor is revived (same membership).
        let ch = a.assign(
            vec![block(&["a"]), block(&["b"])],
            &Hint::default(),
            &params(&cause),
        );
        assert!(
            ch.iter()
                .any(|c| matches!(c, Change::ActorRevived { actor, .. } if *actor == idb))
        );
        assert_eq!(a.of_source[&s("a")], ida);
        assert_eq!(a.of_source[&s("b")], idb);
        assert!(a.records[&idb].is_live());
    }

    #[test]
    fn growth_keeps_id_and_new_block_gets_split_from() {
        let mut a = Actors::default();
        let cause = Cause::Evidence;
        a.assign(
            vec![block(&["a", "b", "c"])],
            &Hint::default(),
            &params(&cause),
        );
        let id = a.of_source[&s("a")].clone();
        let ch = a.assign(
            vec![block(&["a", "b", "c", "d"])],
            &Hint::default(),
            &params(&cause),
        );
        assert!(
            matches!(&ch[0], Change::SourceJoined { actor, previous: None, .. } if *actor == id)
        );
        let ch = a.assign(
            vec![block(&["a", "b"]), block(&["c", "d"])],
            &Hint::default(),
            &params(&cause),
        );
        let new = a.of_source[&s("c")].clone();
        assert_ne!(new, id);
        assert_eq!(a.records[&new].split_from, Some(id.clone()));
        assert!(ch.iter().any(|c| matches!(c, Change::ActorSplit { parent, parent_retired: false, .. } if *parent == id)));
    }
}
