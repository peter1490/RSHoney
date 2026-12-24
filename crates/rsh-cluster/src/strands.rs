//! What merged campaigns were made of, so that a merge can be taken apart again.
//!
//! A campaign that absorbed another keeps each of the originals as a *strand*: the
//! participants it had, with what each of them contributed. A strand leaves again when nothing
//! ties it to the rest any more ([`Campaigns::unmerge_unsupported`]) or when an analyst's
//! merge is undone. An analyst's split moves chosen sources into a campaign of their own.

use std::collections::{BTreeMap, BTreeSet};

use crate::campaign::{CampaignRecord, Campaigns, Facts, Left, MAX_MERGED_FROM, Participation};
use crate::config::CampaignRule;
use crate::events::{Cause, Change};
use crate::ids::{ActorId, CampaignId, SourceId, ValueDigest};
use crate::source::bounded_insert;

/// Participants by source, for each campaign a record was made of.
pub(crate) type Strands = BTreeMap<CampaignId, BTreeMap<SourceId, Participation>>;

type ActorOf<'a> = &'a dyn Fn(&SourceId) -> Option<ActorId>;

/// A participant taken out of a campaign, with the strand it was in.
pub(crate) type Taken = (SourceId, CampaignId, Participation);

/// Adds `from` to `into`; returns how many values did not fit.
fn extend<T: Ord + Clone>(into: &mut BTreeSet<T>, from: &BTreeSet<T>, max: u32) -> u64 {
    let mut left_out = 0u64;
    for v in from {
        if !bounded_insert(into, v.clone(), max) {
            left_out = left_out.saturating_add(1);
        }
    }
    left_out
}

impl Facts {
    /// The contributions of a participant recorded before contributions were kept.
    pub(crate) fn unknown() -> Self {
        Facts {
            partial: true,
            ..Facts::default()
        }
    }

    /// Adds what `o` says; returns how many values did not fit.
    pub(crate) fn combine(&mut self, o: &Facts, max: u32) -> u64 {
        let tools = extend(&mut self.tools, &o.tools, max);
        let artifacts = extend(&mut self.artifacts, &o.artifacts, max);
        self.partial |= o.partial || tools > 0 || artifacts > 0;
        [
            extend(&mut self.themes, &o.themes, max),
            extend(&mut self.products, &o.products, max),
            extend(&mut self.vulns, &o.vulns, max),
            extend(&mut self.decoy_groups, &o.decoy_groups, max),
            extend(&mut self.techniques, &o.techniques, max),
        ]
        .into_iter()
        .fold(tools.saturating_add(artifacts), u64::saturating_add)
    }
}

impl Participation {
    /// Adds `o`; returns how many of its values did not fit.
    pub(crate) fn combine(&mut self, o: &Participation, max: u32) -> u64 {
        self.first = self.first.min(o.first);
        self.last = self.last.max(o.last);
        self.max_stage = self.max_stage.max(o.max_stage);
        self.events = self.events.saturating_add(o.events);
        self.facts.combine(&o.facts, max)
    }
}

/// Keeps at most `max` of `all`: those in `keep` first, then the earliest. Returns them and
/// the number left out.
fn capped(
    all: BTreeMap<SourceId, Participation>,
    keep: &BTreeMap<SourceId, Participation>,
    max: u32,
) -> (BTreeMap<SourceId, Participation>, u64) {
    let max = usize::try_from(max).unwrap_or(usize::MAX);
    if all.len() <= max {
        return (all, 0);
    }
    let left_out = u64::try_from(all.len() - max).unwrap_or(u64::MAX);
    let mut order: Vec<(bool, crate::ids::Timestamp, &SourceId)> = all
        .iter()
        .map(|(s, p)| (!keep.contains_key(s), p.first, s))
        .collect();
    order.sort();
    let chosen: BTreeSet<SourceId> = order.iter().take(max).map(|x| x.2.clone()).collect();
    let kept = all
        .into_iter()
        .filter(|(s, _)| chosen.contains(s))
        .collect();
    (kept, left_out)
}

/// Joins parts that are `tied` until no two are, each pair into the place of the earlier one.
/// A join can tie the grown part to one that neither half was tied to, so it is compared with
/// all again; the others have not changed. Fewer than `2n²` comparisons for `n` parts.
fn agglomerate<T>(
    parts: Vec<T>,
    tied: impl Fn(&T, &T) -> bool,
    join: impl Fn(&mut T, T),
) -> Vec<T> {
    let mut queue: Vec<usize> = (0..parts.len()).rev().collect();
    let mut parts: Vec<Option<T>> = parts.into_iter().map(Some).collect();
    while let Some(i) = queue.pop() {
        let Some(a) = parts.get_mut(i).and_then(Option::take) else {
            continue;
        };
        let found = parts
            .iter()
            .position(|b| b.as_ref().is_some_and(|b| tied(&a, b)));
        let (at, merged) =
            match found.and_then(|j| Some((j, parts.get_mut(j).and_then(Option::take)?))) {
                Some((j, b)) => {
                    let (at, mut first, second) = if j < i { (j, b, a) } else { (i, a, b) };
                    join(&mut first, second);
                    queue.push(at);
                    (at, first)
                }
                None => (i, a),
            };
        if let Some(slot) = parts.get_mut(at) {
            *slot = Some(merged);
        }
    }
    parts.into_iter().flatten().collect()
}

/// The participants of all strands, a source in several of them combined.
pub(crate) fn union(strands: &Strands, max: u32) -> BTreeMap<SourceId, Participation> {
    let mut out: BTreeMap<SourceId, Participation> = BTreeMap::new();
    for (s, p) in strands.values().flatten() {
        match out.get_mut(s) {
            Some(q) => {
                q.combine(p, max);
            }
            None => {
                out.insert(s.clone(), p.clone());
            }
        }
    }
    out
}

impl CampaignRecord {
    /// Records that no activity is in the campaign yet.
    pub(crate) fn empty(id: CampaignId, at: crate::ids::Timestamp) -> Self {
        CampaignRecord {
            id,
            started: at,
            last_seen: at,
            ended: None,
            themes: BTreeSet::new(),
            products: BTreeSet::new(),
            vulns: BTreeSet::new(),
            decoy_groups: BTreeSet::new(),
            techniques: BTreeSet::new(),
            tools: BTreeSet::new(),
            artifacts: BTreeSet::new(),
            participants: BTreeMap::new(),
            participants_dropped: 0,
            over_cap: 0,
            originator: None,
            resumptions: Vec::new(),
            announced: BTreeSet::new(),
            activities: 0,
            merged_from: BTreeSet::new(),
            strands: BTreeMap::new(),
            left: None,
        }
    }

    /// Drops the strands when the campaign's own is the only one left. Called after
    /// [`Self::rebuild`], which has made `participants` from it within the cap; returns how
    /// many of its sources that leaves out for good.
    fn collapse(&mut self) -> u64 {
        if self.strands.len() == 1
            && let Some(own) = self.strands.remove(&self.id)
        {
            let left_out = own
                .keys()
                .filter(|s| !self.participants.contains_key(*s))
                .count();
            let left_out = u64::try_from(left_out).unwrap_or(u64::MAX);
            self.participants_dropped = self.participants_dropped.saturating_add(left_out);
            self.over_cap = 0;
            return left_out;
        }
        0
    }

    /// Makes `participants` from the strands, within the cap. Sources of strands that do not
    /// fit stay in them (`over_cap`); without strands they are dropped, and counted in the
    /// result.
    pub(crate) fn refresh_participants(&mut self, rule: &CampaignRule) -> u64 {
        if self.strands.is_empty() {
            let all = std::mem::take(&mut self.participants);
            let (kept, left_out) = capped(all, &BTreeMap::new(), rule.max_participants);
            self.participants = kept;
            self.participants_dropped = self.participants_dropped.saturating_add(left_out);
            self.over_cap = 0;
            left_out
        } else {
            let all = union(&self.strands, rule.max_participant_entries);
            let (kept, left_out) = capped(all, &self.participants, rule.max_participants);
            self.participants = kept;
            self.over_cap = left_out;
            0
        }
    }

    /// Recomputes everything the record says from its participants. A set to which no
    /// participant contributed keeps the value of `fallback` when what is missing may be
    /// unknown (a participant recorded before contributions were kept, or left out by a
    /// cap), and is empty when the participants' contributions are complete: a campaign
    /// keeps nothing that only those who left it brought. The themes are the exception (a
    /// campaign without one is matched by nothing). Returns the participants dropped for
    /// good by the cap.
    fn rebuild(
        &mut self,
        fallback: &CampaignRecord,
        rule: &CampaignRule,
        actor_of: ActorOf<'_>,
    ) -> u64 {
        let dropped = self.refresh_participants(rule);
        let mut all = Facts::default();
        for p in self.participants.values() {
            all.combine(&p.facts, rule.max_entries);
        }
        let complete = self.participants_dropped == 0
            && self.over_cap == 0
            && self.participants.values().all(|p| !p.facts.partial);
        let keep = |got: BTreeSet<String>, old: &BTreeSet<String>| {
            if got.is_empty() && !complete {
                old.clone()
            } else {
                got
            }
        };
        self.themes = if all.themes.is_empty() {
            fallback.themes.clone()
        } else {
            all.themes
        };
        self.products = keep(all.products, &fallback.products);
        self.vulns = keep(all.vulns, &fallback.vulns);
        self.decoy_groups = keep(all.decoy_groups, &fallback.decoy_groups);
        self.techniques = keep(all.techniques, &fallback.techniques);
        self.tools = keep(all.tools, &fallback.tools);
        self.artifacts = all.artifacts;
        let first = self.participants.values().map(|p| p.first).min();
        let last = self.participants.values().map(|p| p.last).max();
        self.started = first.unwrap_or(fallback.started);
        self.last_seen = last.unwrap_or(fallback.last_seen);
        self.ended = fallback.ended.map(|_| self.last_seen);
        self.activities = self
            .participants
            .values()
            .fold(0u64, |n, p| n.saturating_add(p.events));
        if !self
            .originator
            .as_ref()
            .is_some_and(|s| self.participants.contains_key(s))
        {
            self.originator = self
                .participants
                .iter()
                .min_by_key(|(s, p)| (p.first, (*s).clone()))
                .map(|(s, _)| s.clone());
        }
        let (from, to) = (self.started, self.last_seen);
        self.resumptions
            .retain(|r| r.resumed_at >= from && r.resumed_at <= to);
        self.announced = self.participants.keys().filter_map(actor_of).collect();
        dropped
    }
}

/// What can tie two parts of a campaign together.
#[derive(Default)]
pub(crate) struct Evidence {
    artifacts: BTreeSet<ValueDigest>,
    tools: BTreeSet<String>,
    actors: BTreeSet<ActorId>,
}

impl Evidence {
    /// What ties a whole campaign to another, for a merge. It is what
    /// [`Campaigns::unmerge_unsupported`] judges the merged campaign by: what the
    /// participants contributed, those the cap keeps only in strands included. The record's
    /// own sets also hold what a source turned away by the cap brought, and a merge made on
    /// that would be undone at once, again at every pass. Where a participant's
    /// contributions are not all kept the merged campaign is never taken apart, and the
    /// record's sets stand.
    pub(crate) fn held_by(rec: &CampaignRecord, actor_of: ActorOf<'_>) -> Self {
        let members: Vec<(&SourceId, &Participation)> = if rec.strands.is_empty() {
            rec.participants.iter().collect()
        } else {
            rec.strands.values().flatten().collect()
        };
        if members.iter().any(|(_, p)| p.facts.partial) {
            return Evidence {
                artifacts: rec.artifacts.clone(),
                tools: rec.tools.clone(),
                actors: members.iter().filter_map(|(s, _)| actor_of(s)).collect(),
            };
        }
        Self::of(members, actor_of)
    }

    fn of<'a>(
        participants: impl IntoIterator<Item = (&'a SourceId, &'a Participation)>,
        actor_of: ActorOf<'_>,
    ) -> Self {
        let mut out = Evidence::default();
        for (s, p) in participants {
            out.artifacts.extend(p.facts.artifacts.iter().copied());
            out.tools.extend(p.facts.tools.iter().cloned());
            out.actors.extend(actor_of(s));
        }
        out
    }

    /// Kinds of evidence in common (artifact, actor, identifying tool).
    pub(crate) fn shared(&self, o: &Evidence, identifying_tool: &dyn Fn(&str) -> bool) -> u32 {
        u32::from(!self.artifacts.is_disjoint(&o.artifacts))
            + u32::from(
                self.tools
                    .intersection(&o.tools)
                    .any(|t| identifying_tool(t)),
            )
            + u32::from(!self.actors.is_disjoint(&o.actors))
    }

    fn absorb(&mut self, o: Evidence) {
        self.artifacts.extend(o.artifacts);
        self.tools.extend(o.tools);
        self.actors.extend(o.actors);
    }
}

impl Campaigns {
    pub(crate) fn unindex(&mut self, id: &CampaignId) {
        let Some(rec) = self.records.get(id) else {
            return;
        };
        for t in &rec.themes {
            if let Some(ids) = self.by_theme.get_mut(t) {
                ids.remove(id);
                if ids.is_empty() {
                    self.by_theme.remove(t);
                }
            }
        }
    }

    pub(crate) fn index(&mut self, id: &CampaignId) {
        let Some(rec) = self.records.get(id) else {
            return;
        };
        for t in &rec.themes {
            self.by_theme
                .entry(t.clone())
                .or_default()
                .insert(id.clone());
        }
    }

    /// The campaign that holds `strand` now: one with a strand of that name, or what the
    /// identifier resolves to.
    pub(crate) fn holder_of(&self, strand: &CampaignId) -> Option<CampaignId> {
        self.records
            .values()
            .find(|r| r.strands.contains_key(strand))
            .map(|r| r.id.clone())
            .or_else(|| self.resolve(strand))
    }

    /// Earlier identifiers that lead to `id` (at most [`MAX_MERGED_FROM`]).
    pub(crate) fn aliases_of(&self, id: &CampaignId) -> Vec<CampaignId> {
        self.merged
            .iter()
            .filter(|(_, to)| *to == id)
            .map(|(k, _)| k.clone())
            .take(MAX_MERGED_FROM)
            .collect()
    }

    /// Takes the strands `ids` out of campaign `from` as a campaign named `as_id` again.
    /// Refused (false) when there is nothing to take or nothing would be left.
    pub(crate) fn detach(
        &mut self,
        from: &CampaignId,
        as_id: &CampaignId,
        ids: &[CampaignId],
        rule: &CampaignRule,
        actor_of: ActorOf<'_>,
    ) -> bool {
        if ids.contains(from) || self.records.contains_key(as_id) {
            return false;
        }
        let Some(before) = self.records.get(from).cloned() else {
            return false;
        };
        let taken: Strands = ids
            .iter()
            .filter_map(|id| before.strands.get(id).map(|p| (id.clone(), p.clone())))
            .collect();
        if taken.is_empty() || taken.len() == before.strands.len() {
            return false;
        }
        self.unindex(from);
        let mut new = CampaignRecord::empty(as_id.clone(), before.started);
        new.resumptions.clone_from(&before.resumptions);
        new.strands.clone_from(&taken);
        new.merged_from = taken.keys().filter(|k| *k != as_id).cloned().collect();
        let mut fallback = before.clone();
        fallback.products.clear();
        fallback.vulns.clear();
        fallback.decoy_groups.clear();
        fallback.techniques.clear();
        fallback.tools.clear();
        let mut dropped = new.rebuild(&fallback, rule, actor_of);
        dropped = dropped.saturating_add(new.collapse());
        if let Some(rec) = self.records.get_mut(from) {
            rec.strands.retain(|k, _| !taken.contains_key(k));
            rec.merged_from
                .retain(|k| !taken.contains_key(k) && k != as_id);
            dropped = dropped.saturating_add(rec.rebuild(&before, rule, actor_of));
            dropped = dropped.saturating_add(rec.collapse());
        }
        self.drops.participants = self.drops.participants.saturating_add(dropped);
        self.merged.remove(as_id);
        for id in taken.keys().filter(|k| *k != as_id) {
            self.merged.insert(id.clone(), as_id.clone());
        }
        for id in ids {
            // Without sources by now, or before: still another name of this campaign.
            if let Some(to) = self.merged.get_mut(id)
                && to == from
                && !before.strands.contains_key(id)
            {
                to.clone_from(as_id);
            }
        }
        self.records.insert(as_id.clone(), new);
        self.index(from);
        self.index(as_id);
        true
    }

    /// Removes `sources` from campaign `from`.
    pub(crate) fn extract(
        &mut self,
        from: &CampaignId,
        sources: &[SourceId],
        rule: &CampaignRule,
        actor_of: ActorOf<'_>,
    ) -> Vec<Taken> {
        let Some(before) = self.records.get(from).cloned() else {
            return Vec::new();
        };
        self.unindex(from);
        let mut out: Vec<Taken> = Vec::new();
        if let Some(rec) = self.records.get_mut(from) {
            for s in sources {
                let mut found: Option<(CampaignId, Participation)> = None;
                for (strand, participants) in &mut rec.strands {
                    let Some(p) = participants.remove(s) else {
                        continue;
                    };
                    match &mut found {
                        Some((_, q)) => {
                            q.combine(&p, rule.max_participant_entries);
                        }
                        None => found = Some((strand.clone(), p)),
                    }
                }
                let plain = rec.participants.remove(s);
                if let Some((strand, p)) = found.or_else(|| plain.map(|p| (from.clone(), p))) {
                    out.push((s.clone(), strand, p));
                }
            }
            rec.strands.retain(|_, p| !p.is_empty());
            if !rec.participants.is_empty() || !rec.strands.is_empty() {
                let dropped = rec.rebuild(&before, rule, actor_of);
                let dropped = dropped.saturating_add(rec.collapse());
                self.drops.participants = self.drops.participants.saturating_add(dropped);
            }
        }
        self.index(from);
        out
    }

    /// Puts participants into campaign `to`, each into the strand it came from if the
    /// campaign has it.
    pub(crate) fn insert(
        &mut self,
        to: &CampaignId,
        items: Vec<Taken>,
        rule: &CampaignRule,
        actor_of: ActorOf<'_>,
    ) {
        let Some(before) = self.records.get(to).cloned() else {
            return;
        };
        self.unindex(to);
        if let Some(rec) = self.records.get_mut(to) {
            let max = rule.max_participant_entries;
            for (source, strand, p) in items {
                let participants = if rec.strands.is_empty() && strand == *to {
                    &mut rec.participants
                } else {
                    // The strand went away with its last source: it comes back with it.
                    if rec.strands.is_empty() && !rec.participants.is_empty() {
                        rec.strands.insert(to.clone(), rec.participants.clone());
                    }
                    if strand != *to {
                        self.merged.insert(strand.clone(), to.clone());
                    }
                    rec.strands.entry(strand).or_default()
                };
                match participants.get_mut(&source) {
                    Some(q) => {
                        q.combine(&p, max);
                    }
                    None => {
                        participants.insert(source, p);
                    }
                }
            }
            let dropped = rec.rebuild(&before, rule, actor_of);
            self.drops.participants = self.drops.participants.saturating_add(dropped);
        }
        self.index(to);
    }

    /// Moves `sources` of campaign `from` into the new campaign `as_id`. Returns the strand
    /// each came from.
    pub(crate) fn split_off(
        &mut self,
        from: &CampaignId,
        as_id: &CampaignId,
        sources: &[SourceId],
        rule: &CampaignRule,
        actor_of: ActorOf<'_>,
    ) -> Vec<(SourceId, CampaignId)> {
        let Some(before) = self.records.get(from).cloned() else {
            return Vec::new();
        };
        let taken = self.extract(from, sources, rule, actor_of);
        if taken.is_empty() {
            return Vec::new();
        }
        let origins = taken
            .iter()
            .map(|(s, strand, _)| (s.clone(), strand.clone()))
            .collect();
        let mut new = CampaignRecord::empty(as_id.clone(), before.started);
        new.resumptions.clone_from(&before.resumptions);
        new.participants = taken.into_iter().map(|(s, _, p)| (s, p)).collect();
        let mut fallback = before;
        fallback.products.clear();
        fallback.vulns.clear();
        fallback.decoy_groups.clear();
        fallback.techniques.clear();
        fallback.tools.clear();
        let dropped = new.rebuild(&fallback, rule, actor_of);
        self.drops.participants = self.drops.participants.saturating_add(dropped);
        self.records.insert(as_id.clone(), new);
        self.index(as_id);
        origins
    }

    /// Removes campaign `id` when no participant is left, its identifier resolving to `into`.
    pub(crate) fn retire_if_empty(&mut self, id: &CampaignId, into: &CampaignId) -> Option<Change> {
        if !self.records.get(id)?.participants.is_empty() {
            return None;
        }
        self.unindex(id);
        let rec = self.records.remove(id)?;
        for v in self.merged.values_mut() {
            if v == id {
                v.clone_from(into);
            }
        }
        self.merged.insert(id.clone(), into.clone());
        Some(Change::CampaignEnded {
            campaign: id.clone(),
            last_seen: rec.last_seen,
        })
    }

    /// Takes apart merged campaigns whose parts no longer have `merge_min_evidence` kinds of
    /// evidence in common (an actor was split, a link rejected, a tool turned out to be
    /// common). Strands an analyst merged (`pinned`) stay together, and a campaign with a
    /// forgotten participant (`known` is false) is left alone.
    pub(crate) fn unmerge_unsupported(
        &mut self,
        rule: &CampaignRule,
        actor_of: ActorOf<'_>,
        identifying_tool: &dyn Fn(&str) -> bool,
        known: &dyn Fn(&SourceId) -> bool,
        pinned: &BTreeSet<(CampaignId, CampaignId)>,
        cause: &Cause,
    ) -> Vec<Change> {
        let min = rule.merge_min_evidence;
        let mut changes = Vec::new();
        if min == 0 {
            return changes;
        }
        // What an analyst merged into one campaign stays together, also when a split has
        // since taken every source of the survivor's own strand.
        let mut held: BTreeMap<&CampaignId, BTreeSet<&CampaignId>> = BTreeMap::new();
        for (survivor, other) in pinned {
            held.entry(survivor).or_default().extend([survivor, other]);
        }
        let merged: Vec<CampaignId> = self
            .records
            .values()
            .filter(|r| r.strands.len() > 1)
            .map(|r| r.id.clone())
            .collect();
        for id in merged {
            let Some(rec) = self.records.get(&id) else {
                continue;
            };
            // Every source of every strand, also those the participant cap leaves out.
            let mut all = rec.strands.values().flatten();
            if all.any(|(s, p)| !known(s) || p.facts.partial) {
                continue;
            }
            let parts: Vec<(Vec<CampaignId>, Evidence)> = rec
                .strands
                .iter()
                .map(|(s, p)| (vec![s.clone()], Evidence::of(p, actor_of)))
                .collect();
            let parts = agglomerate(
                parts,
                |a, b| {
                    a.1.shared(&b.1, identifying_tool) >= min
                        || held.values().any(|g| {
                            a.0.iter().any(|s| g.contains(s)) && b.0.iter().any(|s| g.contains(s))
                        })
                },
                |a, b| {
                    a.0.extend(b.0);
                    a.1.absorb(b.1);
                },
            );
            if parts.len() < 2 {
                continue;
            }
            let mut split_off = Vec::new();
            for (strands, _) in parts {
                if strands.contains(&id) {
                    continue;
                }
                // The part takes the name of its strand that started first.
                let first = self.records.get(&id).and_then(|r| {
                    strands
                        .iter()
                        .filter_map(|s| {
                            let started = r.strands.get(s)?.values().map(|p| p.first).min()?;
                            Some((started, s.clone()))
                        })
                        .min()
                });
                let Some((_, name)) = first else {
                    continue;
                };
                if self.detach(&id, &name, &strands, rule, actor_of) {
                    split_off.push(name);
                }
            }
            if !split_off.is_empty() {
                changes.push(Change::CampaignSplit {
                    campaign: id,
                    split_off,
                    cause: cause.clone(),
                });
            }
        }
        changes
    }
}

/// Groups of participants tied to each other, directly or through others, by an actor, an
/// artifact or an identifying tool.
fn tied_groups(
    participants: &[(&SourceId, &Participation)],
    actor_of: ActorOf<'_>,
    identifying_tool: &dyn Fn(&str) -> bool,
) -> Vec<Vec<SourceId>> {
    #[derive(PartialEq, Eq, PartialOrd, Ord)]
    enum Tie<'a> {
        Actor(ActorId),
        Artifact(ValueDigest),
        Tool(&'a str),
    }
    let mut parent: Vec<usize> = (0..participants.len()).collect();
    fn root(parent: &mut [usize], mut i: usize) -> usize {
        while let Some(&p) = parent.get(i) {
            if p == i {
                break;
            }
            // Path halving.
            let up = parent.get(p).copied().unwrap_or(p);
            if let Some(slot) = parent.get_mut(i) {
                *slot = up;
            }
            i = up;
        }
        i
    }
    let mut seen: BTreeMap<Tie<'_>, usize> = BTreeMap::new();
    for (i, &(source, p)) in participants.iter().enumerate() {
        let ties = actor_of(source)
            .map(Tie::Actor)
            .into_iter()
            .chain(p.facts.artifacts.iter().map(|a| Tie::Artifact(*a)))
            .chain(
                p.facts
                    .tools
                    .iter()
                    .filter(|t| identifying_tool(t))
                    .map(|t| Tie::Tool(t)),
            );
        for tie in ties {
            match seen.get(&tie) {
                Some(&j) => {
                    let (a, b) = (root(&mut parent, i), root(&mut parent, j));
                    if let Some(slot) = parent.get_mut(a.max(b)) {
                        *slot = a.min(b);
                    }
                }
                None => {
                    seen.insert(tie, i);
                }
            }
        }
    }
    let mut groups: BTreeMap<usize, Vec<SourceId>> = BTreeMap::new();
    for (i, &(source, _)) in participants.iter().enumerate() {
        let r = root(&mut parent, i);
        groups.entry(r).or_default().push(source.clone());
    }
    groups.into_values().collect()
}

/// What [`Campaigns::withdraw_unsupported`] asks of the engine.
pub(crate) struct Withdrawal<'a> {
    pub rule: &'a CampaignRule,
    pub actor_of: ActorOf<'a>,
    pub identifying_tool: &'a dyn Fn(&str) -> bool,
    /// Whether a source is still known (not forgotten).
    pub known: &'a dyn Fn(&SourceId) -> bool,
    /// Whether an analyst's operations name the campaign or a source of it.
    pub exempt: &'a dyn Fn(&CampaignRecord) -> bool,
    /// Prefix of campaign identifiers.
    pub prefix: &'a str,
    pub cause: &'a Cause,
}

impl Campaigns {
    /// Activity that joined a campaign on evidence that has been withdrawn since (an actor
    /// was split, a link rejected, a tool turned out to be common) leaves it for a campaign
    /// of its own; activity that left goes back when the evidence does. A campaign that holds
    /// a forgotten source, a participant whose contributions are not all kept, or participants
    /// beyond the cap is left alone (what is unknown is not withdrawn), as is one an analyst's
    /// operations name.
    pub(crate) fn withdraw_unsupported(&mut self, w: &Withdrawal<'_>) -> Vec<Change> {
        let mut changes = self.return_supported(w);
        let ids: Vec<CampaignId> = self.records.keys().cloned().collect();
        for id in ids {
            let Some(rec) = self.records.get(&id) else {
                continue;
            };
            if rec.participants.len() < 2
                || rec.participants_dropped > 0
                || rec.over_cap > 0
                || (w.exempt)(rec)
                || rec
                    .participants
                    .iter()
                    .chain(rec.strands.values().flatten())
                    .any(|(s, p)| !(w.known)(s) || p.facts.partial)
            {
                continue;
            }
            let participants: Vec<_> = rec.participants.iter().collect();
            let mut groups = tied_groups(&participants, w.actor_of, w.identifying_tool);
            if groups.len() < 2 {
                continue;
            }
            // The originator's group keeps the campaign, else the one that started first.
            let order = |g: &Vec<SourceId>| {
                let first = g
                    .iter()
                    .filter_map(|s| rec.participants.get(s))
                    .map(|p| p.first)
                    .min();
                let originator = rec.originator.as_ref().is_some_and(|o| g.contains(o));
                (!originator, first, g.first().cloned())
            };
            groups.sort_by_cached_key(order);
            let mut split_off = Vec::new();
            for group in groups.into_iter().skip(1) {
                if self.records.len() >= usize::try_from(w.rule.max_campaigns).unwrap_or(usize::MAX)
                {
                    break;
                }
                // A source that gave this campaign no theme of its own and takes part in
                // another one is only taken out.
                let only_a_guest = group.iter().all(|s| {
                    let gave_nothing = self
                        .records
                        .get(&id)
                        .and_then(|r| r.participants.get(s))
                        .is_some_and(|p| p.facts.themes.is_empty());
                    gave_nothing
                        && self
                            .records
                            .values()
                            .any(|r| r.id != id && r.participants.contains_key(s))
                });
                if only_a_guest {
                    if !self.extract(&id, &group, w.rule, w.actor_of).is_empty() {
                        changes.push(Change::CampaignSplit {
                            campaign: id.clone(),
                            split_off: Vec::new(),
                            cause: w.cause.clone(),
                        });
                    }
                    continue;
                }
                let number = self.next.saturating_add(1);
                let Ok(new) = CampaignId::new(format!("{}{number:06}", w.prefix)) else {
                    break;
                };
                if self
                    .split_off(&id, &new, &group, w.rule, w.actor_of)
                    .is_empty()
                {
                    continue;
                }
                self.next = number;
                if let Some(r) = self.records.get_mut(&new) {
                    r.left = Some(Left {
                        from: id.clone(),
                        sources: group.into_iter().collect(),
                    });
                }
                split_off.push(new);
            }
            if !split_off.is_empty() {
                changes.push(Change::CampaignSplit {
                    campaign: id,
                    split_off,
                    cause: w.cause.clone(),
                });
            }
        }
        changes
    }

    /// Activity that had left a campaign and is tied to it again goes back.
    fn return_supported(&mut self, w: &Withdrawal<'_>) -> Vec<Change> {
        let mut changes = Vec::new();
        let departed: Vec<CampaignId> = self
            .records
            .values()
            .filter(|r| r.left.is_some())
            .map(|r| r.id.clone())
            .collect();
        for id in departed {
            let Some(rec) = self.records.get(&id) else {
                continue;
            };
            let Some(left) = rec.left.clone() else {
                continue;
            };
            let Some(home) = self.resolve(&left.from).filter(|h| *h != id) else {
                continue;
            };
            let Some(host) = self.records.get(&home) else {
                continue;
            };
            if (w.exempt)(rec) || (w.exempt)(host) {
                continue;
            }
            // The same test that lets activity leave decides what goes back: who is tied,
            // directly or through others, to those in the home campaign, by what each of
            // them did. What the records as a whole still say is not asked.
            let back: BTreeSet<&SourceId> = left
                .sources
                .iter()
                .filter(|s| rec.participants.contains_key(*s))
                .collect();
            let at_home: Vec<(&SourceId, &Participation)> = host
                .participants
                .iter()
                .filter(|(s, _)| !back.contains(s))
                .collect();
            let hosts: BTreeSet<&SourceId> = at_home.iter().map(|(s, _)| *s).collect();
            let mut both = at_home;
            both.extend(
                back.iter()
                    .filter_map(|s| rec.participants.get_key_value(*s)),
            );
            let returning: Vec<SourceId> = tied_groups(&both, w.actor_of, w.identifying_tool)
                .into_iter()
                .filter(|g| g.iter().any(|s| hosts.contains(s)))
                .flatten()
                .filter(|s| back.contains(s))
                .collect();
            if returning.is_empty() {
                continue;
            }
            let mut taken = self.extract(&id, &returning, w.rule, w.actor_of);
            for (_, strand, _) in &mut taken {
                strand.clone_from(&home);
            }
            self.insert(&home, taken, w.rule, w.actor_of);
            match self.retire_if_empty(&id, &home) {
                Some(ended) => changes.push(ended),
                None => {
                    if let Some(r) = self.records.get_mut(&id) {
                        // Those that stayed away may still go back later.
                        let mut away = left.sources;
                        away.retain(|s| r.participants.contains_key(s));
                        r.left = (!away.is_empty()).then_some(Left {
                            from: left.from,
                            sources: away,
                        });
                    }
                    for campaign in [id, home] {
                        changes.push(Change::CampaignSplit {
                            campaign,
                            split_off: Vec::new(),
                            cause: w.cause.clone(),
                        });
                    }
                }
            }
        }
        changes
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    /// 65 strands that join one at a time from the far end: a search that starts over after
    /// every join would make about 45,000 comparisons.
    #[test]
    fn agglomeration_compares_at_most_twice_the_square() {
        let n = MAX_MERGED_FROM + 1;
        let top = u32::try_from(n).unwrap() - 1;
        let parts: Vec<BTreeSet<u32>> = (0..=top).map(|i| BTreeSet::from([i])).collect();
        let compared = Cell::new(0usize);
        let next_to = |a: &BTreeSet<u32>, b: &BTreeSet<u32>| {
            b.contains(&top) && a.last().map(|x| x + 1) == b.first().copied()
        };
        let joined = agglomerate(
            parts,
            |a, b| {
                compared.set(compared.get() + 1);
                next_to(a, b) || next_to(b, a)
            },
            |a, b| a.extend(b),
        );
        assert_eq!(joined.len(), 1);
        assert_eq!(joined[0].len(), n);
        assert!(compared.get() < 2 * n * n, "{}", compared.get());
    }

    #[test]
    fn agglomeration_reaches_a_part_that_neither_half_was_tied_to() {
        // Two elements in common tie; {1, 4} has one in common with each half of {1, 2, 3, 4}.
        let parts: Vec<BTreeSet<u32>> = [[1, 9, 10], [2, 4, 9], [1, 2, 3], [2, 3, 4]]
            .map(BTreeSet::from)
            .to_vec();
        let joined = agglomerate(
            parts,
            |a, b| a.intersection(b).count() >= 2,
            |a, b| a.extend(b),
        );
        assert_eq!(joined.len(), 1, "{joined:?}");
    }
}
