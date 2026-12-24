//! Campaigns: activity grouped around an exploit, a payload family or a payload, in time.
//!
//! An activity joins a campaign when it shares a theme (vulnerability identifier, payload
//! family, payload or callback artifact) **and** the same hands are plausible: the source's
//! actor already takes part, or the activity shares an artifact or an uncommon tool with the
//! campaign. Continuity: a gap up to `quiet_gap_secs` extends the campaign; a longer gap up to
//! `resume_horizon_secs` resumes it (`campaign_resumed`); beyond that a new campaign starts.
//! `tick` ends campaigns that have been quiet longer than the gap.
//!
//! An activity may join more than one campaign: besides its best match, it joins every other
//! candidate (up to `max_campaigns_per_activity`) with which it has at least
//! `extra_join_min_evidence` kinds of same-hands evidence; it adds no theme to those. Two
//! campaigns that turn out to be one operation — a shared theme, activity periods within the
//! quiet gap of each other, and `merge_min_evidence` kinds of shared evidence (artifact,
//! actor, identifying tool) — merge: the one that started first keeps its identifier, the
//! other is recorded in `merged_from` and its identifier resolves to the survivor.
//!
//! Participants are stored by source and mapped to actors when read, so actor merges and
//! splits are reflected without rewriting campaigns.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::config::CampaignRule;
use crate::events::Change;
use crate::evidence::{Activity, Stage};
use crate::ids::{ActorId, CampaignId, OpId, SourceId, Timestamp, ValueDigest, map_vec};
use crate::source::bounded_insert;
use crate::strands::Strands;

/// What a campaign is about.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum Theme {
    /// A vulnerability identifier (upper case).
    Vuln(String),
    /// A payload or malware family (lower case).
    PayloadFamily(String),
    /// A payload hash or callback (digest of the evidence value).
    Artifact(ValueDigest),
}

/// Role of an actor in a campaign, from the furthest stage it reached.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CampaignRole {
    /// No stage reported.
    Participant,
    /// Checked for the flaw.
    Scanner,
    /// Triggered the exploit or delivered a payload.
    Exploiter,
    /// Executed the payload or worked interactively.
    Operator,
}

impl CampaignRole {
    /// Role for a furthest stage.
    pub fn from_stage(stage: Option<Stage>) -> Self {
        match stage {
            None => CampaignRole::Participant,
            Some(Stage::Check) => CampaignRole::Scanner,
            Some(Stage::Trigger | Stage::PayloadDelivery) => CampaignRole::Exploiter,
            Some(Stage::Execution | Stage::Interactive) => CampaignRole::Operator,
        }
    }
}

/// One source's part in a campaign.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Participation {
    /// First activity.
    pub first: Timestamp,
    /// Last activity.
    pub last: Timestamp,
    /// Furthest stage.
    pub max_stage: Option<Stage>,
    /// Activities.
    pub events: u64,
    /// What this source's activity contributed (at most `max_participant_entries` of each),
    /// so that a campaign can be taken apart again.
    #[serde(default = "Facts::unknown")]
    pub facts: Facts,
}

/// What one participant's activity said about a campaign.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Facts {
    /// Themes it gave the campaign.
    pub themes: BTreeSet<Theme>,
    /// Products targeted.
    pub products: BTreeSet<String>,
    /// Vulnerabilities targeted (upper case).
    pub vulns: BTreeSet<String>,
    /// Decoy groups touched.
    pub decoy_groups: BTreeSet<String>,
    /// Techniques seen.
    pub techniques: BTreeSet<String>,
    /// Tools seen (lower case).
    pub tools: BTreeSet<String>,
    /// Payload and callback digests seen.
    pub artifacts: BTreeSet<ValueDigest>,
    /// Tools or artifacts are missing: there were more than are kept, or the participant was
    /// recorded before contributions were. What is missing is unknown, not withdrawn.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub partial: bool,
}

/// A quiet period that ended.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Resumption {
    /// Last activity before the pause.
    pub quiet_from: Timestamp,
    /// Activity that resumed the campaign.
    pub resumed_at: Timestamp,
    /// Length of the pause, seconds.
    pub quiet_secs: u64,
}

/// A stored campaign.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CampaignRecord {
    /// Identifier.
    pub id: CampaignId,
    /// First activity.
    pub started: Timestamp,
    /// Last activity.
    pub last_seen: Timestamp,
    /// Set when the campaign went quiet (to its last activity).
    pub ended: Option<Timestamp>,
    /// Themes.
    pub themes: BTreeSet<Theme>,
    /// Products targeted.
    pub products: BTreeSet<String>,
    /// Vulnerabilities targeted (upper case).
    pub vulns: BTreeSet<String>,
    /// Decoy groups touched.
    pub decoy_groups: BTreeSet<String>,
    /// Techniques seen.
    pub techniques: BTreeSet<String>,
    /// Tools seen.
    pub tools: BTreeSet<String>,
    /// Payload and callback digests seen.
    pub artifacts: BTreeSet<ValueDigest>,
    /// Participants by source.
    pub participants: BTreeMap<SourceId, Participation>,
    /// Participants not tracked because of the cap.
    pub participants_dropped: u64,
    /// Sources of the strands that the cap keeps out of `participants`.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub over_cap: u64,
    /// First participant.
    pub originator: Option<SourceId>,
    /// Pauses that ended.
    pub resumptions: Vec<Resumption>,
    /// Actors already announced (`campaign_actor_joined`).
    pub announced: BTreeSet<ActorId>,
    /// Activities.
    pub activities: u64,
    /// Campaigns merged into this one (at most 64 kept).
    #[serde(default)]
    pub merged_from: BTreeSet<CampaignId>,
    /// What the campaign was made of before it absorbed others; empty until it does.
    #[serde(default)]
    pub strands: Strands,
    /// Set on a campaign made of activity that left another because the evidence that tied
    /// it there was withdrawn: it goes back if the evidence does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub left: Option<Left>,
}

/// Where the activity of a campaign was before the evidence for it was withdrawn.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Left {
    /// The campaign it left.
    pub from: CampaignId,
    /// The sources that left.
    pub sources: BTreeSet<SourceId>,
}

/// The activity of one observation, ready for campaign matching.
pub(crate) struct ActivityInput<'a> {
    pub source: &'a SourceId,
    pub actor: Option<ActorId>,
    pub at: Timestamp,
    pub activity: &'a Activity,
    pub artifacts: Vec<ValueDigest>,
}

/// All campaigns.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Campaigns {
    pub records: BTreeMap<CampaignId, CampaignRecord>,
    #[serde(with = "map_vec")]
    pub by_theme: BTreeMap<Theme, BTreeSet<CampaignId>>,
    pub next: u64,
    /// Identifiers of merged campaigns, to the campaign that absorbed them.
    #[serde(default)]
    pub merged: BTreeMap<CampaignId, CampaignId>,
    /// What the caps have refused so far.
    #[serde(default)]
    pub drops: CapDrops,
}

/// What the campaign caps have refused, for [`crate::Counters`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct CapDrops {
    /// Values beyond `max_entries` or `max_participant_entries`.
    pub values: u64,
    /// Participants beyond `max_participants` (counted each time they are turned away).
    pub participants: u64,
    /// Campaigns forgotten for room (`max_campaigns`).
    pub campaigns: u64,
}

impl CapDrops {
    /// Counts one refused value unless `kept`; returns `kept`.
    fn value(&mut self, kept: bool) -> bool {
        if !kept {
            self.values = self.values.saturating_add(1);
        }
        kept
    }
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

/// Keeps the first `max` of a set; returns how many went.
fn keep_first<T: Ord>(set: &mut BTreeSet<T>, max: u32) -> u64 {
    let max = usize::try_from(max).unwrap_or(usize::MAX);
    let mut gone = 0u64;
    while set.len() > max {
        set.pop_last();
        gone = gone.saturating_add(1);
    }
    gone
}

/// Most campaigns recorded in [`CampaignRecord::merged_from`].
pub(crate) const MAX_MERGED_FROM: usize = 64;

/// Two groups of sources whose campaigns an analyst keeps apart.
pub(crate) type Apart = (OpId, BTreeSet<SourceId>, BTreeSet<SourceId>);

fn separated(apart: &[Apart], a: &CampaignRecord, b: &BTreeSet<&SourceId>) -> Option<OpId> {
    apart
        .iter()
        .find(|(_, left, right)| {
            let in_a =
                |set: &BTreeSet<SourceId>| set.iter().any(|s| a.participants.contains_key(s));
            let in_b = |set: &BTreeSet<SourceId>| set.iter().any(|s| b.contains(s));
            (in_a(left) && in_b(right)) || (in_a(right) && in_b(left))
        })
        .map(|(op, _, _)| op.clone())
}

impl CampaignRecord {
    /// The analyst split that keeps this campaign apart from `other`, if one does.
    pub(crate) fn kept_apart(&self, other: &CampaignRecord, apart: &[Apart]) -> Option<OpId> {
        separated(apart, self, &other.participants.keys().collect())
    }
}

fn periods_close(a: &CampaignRecord, b: &CampaignRecord, gap_ms: u64) -> bool {
    let start = a.started.max(b.started);
    let end = a.last_seen.min(b.last_seen);
    start.since(end) <= gap_ms
}

fn themes_of(input: &ActivityInput<'_>) -> BTreeSet<Theme> {
    let mut t = BTreeSet::new();
    for v in &input.activity.vulns {
        let v = v.trim().to_ascii_uppercase();
        if !v.is_empty() {
            t.insert(Theme::Vuln(v));
        }
    }
    for f in &input.activity.payload_families {
        let f = f.trim().to_ascii_lowercase();
        if !f.is_empty() {
            t.insert(Theme::PayloadFamily(f));
        }
    }
    for d in &input.artifacts {
        t.insert(Theme::Artifact(*d));
    }
    t
}

impl Campaigns {
    fn actors_of(
        rec: &CampaignRecord,
        actor_of: &dyn Fn(&SourceId) -> Option<ActorId>,
    ) -> BTreeSet<ActorId> {
        rec.participants.keys().filter_map(actor_of).collect()
    }

    /// Matches an activity to its campaigns (or starts one) and returns the changes and the
    /// campaigns it joined, best match first.
    pub fn process(
        &mut self,
        input: &ActivityInput<'_>,
        rule: &CampaignRule,
        actor_of: &dyn Fn(&SourceId) -> Option<ActorId>,
        identifying_tool: &dyn Fn(&str) -> bool,
        apart: &[Apart],
        prefix: &str,
    ) -> (Vec<Change>, Vec<CampaignId>) {
        let themes = themes_of(input);
        if themes.is_empty() {
            return (Vec::new(), Vec::new());
        }
        let horizon = rule.resume_horizon_secs.saturating_mul(1000);
        let quiet = rule.quiet_gap_secs.saturating_mul(1000);
        let mut candidates: BTreeSet<&CampaignId> = BTreeSet::new();
        for t in &themes {
            if let Some(ids) = self.by_theme.get(t) {
                candidates.extend(ids.iter());
            }
        }
        let tools: BTreeSet<String> = input
            .activity
            .tools
            .iter()
            .map(|t| t.trim().to_ascii_lowercase())
            .filter(|t| !t.is_empty())
            .collect();
        let max_join = usize::try_from(rule.max_campaigns_per_activity.max(1)).unwrap_or(1);
        let extra_min = rule.extra_join_min_evidence.max(1);
        // (gap, id, evidence) of every candidate within the horizon with same hands.
        let mut scored: Vec<(u64, CampaignId, u32)> = Vec::new();
        for id in candidates {
            let Some(rec) = self.records.get(id) else {
                continue;
            };
            let gap = input.at.since(rec.last_seen);
            if gap > horizon || separated(apart, rec, &BTreeSet::from([input.source])).is_some() {
                continue;
            }
            let mut evidence = u32::from(rec.participants.contains_key(input.source))
                + u32::from(input.artifacts.iter().any(|a| rec.artifacts.contains(a)))
                + u32::from(
                    tools
                        .iter()
                        .any(|t| rec.tools.contains(t) && identifying_tool(t)),
                );
            // The actor check walks the participants: only when it can still matter.
            if (evidence == 0 || (max_join > 1 && evidence < extra_min))
                && input
                    .actor
                    .as_ref()
                    .is_some_and(|a| Self::actors_of(rec, actor_of).contains(a))
            {
                evidence = evidence.saturating_add(1);
            }
            if evidence == 0 {
                continue;
            }
            scored.push((gap, id.clone(), evidence));
        }
        scored.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        let mut joined: Vec<(CampaignId, u64)> = Vec::new();
        if let Some((gap, id, _)) = scored.first() {
            joined.push((id.clone(), *gap));
            for (gap, id, ev) in scored.iter().skip(1) {
                if joined.len() >= max_join {
                    break;
                }
                if *ev >= extra_min {
                    joined.push((id.clone(), *gap));
                }
            }
        }
        let mut changes = Vec::new();
        let mut started_new = None;
        if joined.is_empty() {
            self.next = self.next.saturating_add(1);
            let Ok(id) = CampaignId::new(format!("{prefix}{:06}", self.next)) else {
                return (changes, Vec::new());
            };
            let mut record = CampaignRecord::empty(id.clone(), input.at);
            record.originator = Some(input.source.clone());
            self.records.insert(id.clone(), record);
            changes.push(Change::CampaignStarted {
                campaign: id.clone(),
                themes: themes.iter().cloned().collect(),
                actors: input.actor.iter().cloned().collect(),
                started: input.at,
            });
            started_new = Some(id.clone());
            joined.push((id, 0));
        }
        let ids: Vec<CampaignId> = joined.iter().map(|(id, _)| id.clone()).collect();
        for (i, (id, gap)) in joined.into_iter().enumerate() {
            if gap > quiet
                && let Some(rec) = self.records.get_mut(&id)
            {
                rec.resumptions.push(Resumption {
                    quiet_from: rec.last_seen,
                    resumed_at: input.at,
                    quiet_secs: gap / 1000,
                });
                if rec.resumptions.len() > 64 {
                    rec.resumptions.remove(0);
                }
                rec.ended = None;
                let mut actors = Self::actors_of(rec, actor_of);
                actors.extend(input.actor.clone());
                changes.push(Change::CampaignResumed {
                    campaign: id.clone(),
                    quiet_secs: gap / 1000,
                    actors: actors.into_iter().collect(),
                    resumed_at: input.at,
                });
            }
            let is_new = started_new.as_ref() == Some(&id);
            // Only the best match takes the activity's themes; the others keep theirs.
            self.record_activity(
                &id,
                input,
                &themes,
                &tools,
                i == 0,
                is_new,
                rule,
                actor_of,
                &mut changes,
            );
        }
        self.evict(rule);
        (changes, ids)
    }

    /// Records the activity of `input` in campaign `id`.
    #[allow(clippy::too_many_arguments)]
    fn record_activity(
        &mut self,
        id: &CampaignId,
        input: &ActivityInput<'_>,
        themes: &BTreeSet<Theme>,
        tools: &BTreeSet<String>,
        add_themes: bool,
        is_new: bool,
        rule: &CampaignRule,
        actor_of: &dyn Fn(&SourceId) -> Option<ActorId>,
        changes: &mut Vec<Change>,
    ) {
        let max = rule.max_entries;
        let drops = &mut self.drops;
        let Some(rec) = self.records.get_mut(id) else {
            return;
        };
        rec.activities = rec.activities.saturating_add(1);
        if input.at > rec.last_seen {
            rec.last_seen = input.at;
        }
        if input.at < rec.started {
            rec.started = input.at;
        }
        // Matched activity (continuation, late data or resumption) means it is not over.
        rec.ended = None;
        let mut new_themes = Vec::new();
        if add_themes {
            for t in themes {
                if !rec.themes.contains(t)
                    && drops.value(bounded_insert(&mut rec.themes, t.clone(), max))
                {
                    new_themes.push(t.clone());
                }
            }
        }
        let a = input.activity;
        for v in &a.vulns {
            let v = v.trim().to_ascii_uppercase();
            if !v.is_empty() {
                drops.value(bounded_insert(&mut rec.vulns, v, max));
            }
        }
        for (set, vals) in [
            (&mut rec.products, &a.products),
            (&mut rec.decoy_groups, &a.decoy_groups),
            (&mut rec.techniques, &a.techniques),
        ] {
            for v in vals {
                drops.value(bounded_insert(set, v.clone(), max));
            }
        }
        for t in tools {
            drops.value(bounded_insert(&mut rec.tools, t.clone(), max));
        }
        for d in &input.artifacts {
            drops.value(bounded_insert(&mut rec.artifacts, *d, max));
        }
        let cap = usize::try_from(rule.max_participants).unwrap_or(usize::MAX);
        let room = rec.participants.len() < cap;
        let fresh = Participation {
            first: input.at,
            last: input.at,
            max_stage: a.stage,
            events: 1,
            facts: Facts {
                themes: if add_themes {
                    themes.clone()
                } else {
                    BTreeSet::new()
                },
                products: a.products.iter().cloned().collect(),
                vulns: a
                    .vulns
                    .iter()
                    .map(|v| v.trim().to_ascii_uppercase())
                    .filter(|v| !v.is_empty())
                    .collect(),
                decoy_groups: a.decoy_groups.iter().cloned().collect(),
                techniques: a.techniques.iter().cloned().collect(),
                tools: tools.clone(),
                artifacts: input.artifacts.iter().copied().collect(),
                partial: false,
            },
        };
        let per = rule.max_participant_entries;
        let tracked = match rec.participants.get_mut(input.source) {
            Some(p) => {
                drops.values = drops.values.saturating_add(p.combine(&fresh, per));
                true
            }
            None if room => {
                let mut p = Participation {
                    facts: Facts::default(),
                    ..fresh.clone()
                };
                drops.values = drops
                    .values
                    .saturating_add(p.facts.combine(&fresh.facts, per));
                rec.participants.insert(input.source.clone(), p);
                true
            }
            None => {
                rec.participants_dropped = rec.participants_dropped.saturating_add(1);
                drops.participants = drops.participants.saturating_add(1);
                false
            }
        };
        // In a merged campaign, the activity also belongs to one of its strands: the
        // source's own, else one about the same thing.
        if tracked && !rec.strands.is_empty() {
            let key = rec
                .strands
                .iter()
                .find(|(_, p)| p.contains_key(input.source))
                .or_else(|| {
                    rec.strands
                        .iter()
                        .find(|(_, p)| p.values().any(|p| !p.facts.themes.is_disjoint(themes)))
                })
                .map_or_else(|| id.clone(), |(k, _)| k.clone());
            let strand = rec.strands.entry(key).or_default();
            match strand.get_mut(input.source) {
                Some(p) => {
                    p.combine(&fresh, per);
                }
                None => {
                    let mut p = Participation {
                        facts: Facts::default(),
                        ..fresh.clone()
                    };
                    p.facts.combine(&fresh.facts, per);
                    strand.insert(input.source.clone(), p);
                }
            }
        }
        if let Some(actor) = &input.actor
            && !rec.announced.contains(actor)
        {
            rec.announced.insert(actor.clone());
            if !is_new {
                let stage = rec
                    .participants
                    .iter()
                    .filter(|(s, _)| actor_of(s).as_ref() == Some(actor))
                    .map(|(_, p)| p.max_stage)
                    .max()
                    .flatten();
                changes.push(Change::CampaignActorJoined {
                    campaign: id.clone(),
                    actor: actor.clone(),
                    role: CampaignRole::from_stage(stage),
                });
            }
        }
        for t in new_themes {
            self.by_theme.entry(t).or_default().insert(id.clone());
        }
    }

    /// The campaign an identifier names now (itself, or the campaign that absorbed it).
    pub fn resolve(&self, id: &CampaignId) -> Option<CampaignId> {
        if self.records.contains_key(id) {
            return Some(id.clone());
        }
        let mut cur = self.merged.get(id)?;
        for _ in 0..8 {
            if self.records.contains_key(cur) {
                return Some(cur.clone());
            }
            cur = self.merged.get(cur)?;
        }
        None
    }

    /// Kinds of evidence two campaigns have in common (artifact, actor, identifying tool).
    fn merge_evidence(
        a: &CampaignRecord,
        b: &CampaignRecord,
        actor_of: &dyn Fn(&SourceId) -> Option<ActorId>,
        identifying_tool: &dyn Fn(&str) -> bool,
    ) -> u32 {
        let artifact = !a.artifacts.is_disjoint(&b.artifacts);
        let tool = a.tools.intersection(&b.tools).any(|t| identifying_tool(t));
        let actor = !Self::actors_of(a, actor_of).is_disjoint(&Self::actors_of(b, actor_of));
        u32::from(artifact) + u32::from(tool) + u32::from(actor)
    }

    /// Merges campaigns that are one operation. With `scope`, only pairs among those
    /// campaigns are compared; otherwise pairs sharing a theme, at most `max_merge_checks`.
    pub fn merge_pass(
        &mut self,
        scope: Option<&[CampaignId]>,
        rule: &CampaignRule,
        actor_of: &dyn Fn(&SourceId) -> Option<ActorId>,
        identifying_tool: &dyn Fn(&str) -> bool,
        apart: &[Apart],
    ) -> Vec<Change> {
        if rule.merge_min_evidence == 0 {
            return Vec::new();
        }
        let budget = usize::try_from(rule.max_merge_checks).unwrap_or(usize::MAX);
        let mut pairs: BTreeSet<(CampaignId, CampaignId)> = BTreeSet::new();
        match scope {
            Some(ids) => {
                for (i, x) in ids.iter().enumerate() {
                    for y in ids.iter().skip(i.saturating_add(1)) {
                        if x != y {
                            pairs.insert((x.min(y).clone(), x.max(y).clone()));
                        }
                    }
                }
            }
            None => {
                'themes: for ids in self.by_theme.values() {
                    if ids.len() < 2 {
                        continue;
                    }
                    let v: Vec<&CampaignId> = ids.iter().collect();
                    for (i, x) in v.iter().enumerate() {
                        for y in v.iter().skip(i.saturating_add(1)) {
                            if pairs.len() >= budget {
                                break 'themes;
                            }
                            pairs.insert(((*x).clone(), (*y).clone()));
                        }
                    }
                }
            }
        }
        let gap = rule.quiet_gap_secs.saturating_mul(1000);
        let mut changes = Vec::new();
        for (x, y) in pairs.into_iter().take(budget) {
            let (Some(x), Some(y)) = (self.resolve(&x), self.resolve(&y)) else {
                continue;
            };
            if x == y {
                continue;
            }
            let (Some(a), Some(b)) = (self.records.get(&x), self.records.get(&y)) else {
                continue;
            };
            if a.themes.is_disjoint(&b.themes)
                || !periods_close(a, b, gap)
                || a.kept_apart(b, apart).is_some()
            {
                continue;
            }
            if Self::merge_evidence(a, b, actor_of, identifying_tool) < rule.merge_min_evidence {
                continue;
            }
            let (survivor, absorbed) = if (a.started, &a.id) <= (b.started, &b.id) {
                (x, y)
            } else {
                (y, x)
            };
            changes.extend(self.absorb(&survivor, &absorbed, rule, actor_of));
        }
        changes
    }

    /// Merges campaign `absorbed` into `survivor`.
    pub(crate) fn absorb(
        &mut self,
        survivor: &CampaignId,
        absorbed: &CampaignId,
        rule: &CampaignRule,
        actor_of: &dyn Fn(&SourceId) -> Option<ActorId>,
    ) -> Vec<Change> {
        if !self.records.contains_key(survivor) {
            return Vec::new();
        }
        let Some(b) = self.records.remove(absorbed) else {
            return Vec::new();
        };
        for t in &b.themes {
            if let Some(ids) = self.by_theme.get_mut(t) {
                ids.remove(absorbed);
                if ids.is_empty() {
                    self.by_theme.remove(t);
                }
            }
        }
        let max = rule.max_entries;
        let mut new_themes = Vec::new();
        let mut changes = Vec::new();
        let drops = &mut self.drops;
        if let Some(a) = self.records.get_mut(survivor) {
            // Remember both as they were, so that the merge can be taken apart.
            if a.strands.is_empty() {
                a.strands.insert(a.id.clone(), a.participants.clone());
            }
            let incoming = if b.strands.is_empty() {
                Strands::from([(b.id.clone(), b.participants.clone())])
            } else {
                b.strands.clone()
            };
            for (name, participants) in incoming {
                // Beyond the bound a campaign joins the survivor's own strand, and can no
                // longer be taken out.
                let key = if a.strands.contains_key(&name) || a.strands.len() <= MAX_MERGED_FROM {
                    name
                } else {
                    a.id.clone()
                };
                let into = a.strands.entry(key).or_default();
                for (s, p) in participants {
                    match into.get_mut(&s) {
                        Some(q) => {
                            q.combine(&p, rule.max_participant_entries);
                        }
                        None => {
                            into.insert(s, p);
                        }
                    }
                }
            }
            a.started = a.started.min(b.started);
            a.last_seen = a.last_seen.max(b.last_seen);
            a.ended = match (a.ended, b.ended) {
                (Some(x), Some(y)) => Some(x.max(y)),
                _ => None,
            };
            for t in &b.themes {
                if !a.themes.contains(t)
                    && drops.value(bounded_insert(&mut a.themes, t.clone(), max))
                {
                    new_themes.push(t.clone());
                }
            }
            for (set, vals) in [
                (&mut a.products, &b.products),
                (&mut a.vulns, &b.vulns),
                (&mut a.decoy_groups, &b.decoy_groups),
                (&mut a.techniques, &b.techniques),
                (&mut a.tools, &b.tools),
            ] {
                for v in vals {
                    drops.value(bounded_insert(set, v.clone(), max));
                }
            }
            for d in &b.artifacts {
                drops.value(bounded_insert(&mut a.artifacts, *d, max));
            }
            let left_out_before = a.over_cap.saturating_add(b.over_cap);
            a.refresh_participants(rule);
            drops.participants = drops
                .participants
                .saturating_add(a.over_cap.saturating_sub(left_out_before));
            a.participants_dropped = a
                .participants_dropped
                .saturating_add(b.participants_dropped);
            if a.originator.is_none() {
                a.originator.clone_from(&b.originator);
            }
            a.resumptions.extend(b.resumptions.iter().cloned());
            a.resumptions.sort_by_key(|x| x.resumed_at);
            let excess = a.resumptions.len().saturating_sub(64);
            a.resumptions.drain(..excess);
            a.activities = a.activities.saturating_add(b.activities);
            for m in std::iter::once(absorbed).chain(b.merged_from.iter()) {
                if a.merged_from.len() < MAX_MERGED_FROM {
                    a.merged_from.insert(m.clone());
                }
            }
            // Actors of the absorbed campaign are announced in the survivor.
            let mut newcomers: BTreeSet<ActorId> = b.announced.clone();
            newcomers.extend(Self::actors_of(&b, actor_of));
            for actor in newcomers {
                if a.announced.contains(&actor) {
                    continue;
                }
                a.announced.insert(actor.clone());
                let stage = a
                    .participants
                    .iter()
                    .filter(|(s, _)| actor_of(s).as_ref() == Some(&actor))
                    .map(|(_, p)| p.max_stage)
                    .max()
                    .flatten();
                changes.push(Change::CampaignActorJoined {
                    campaign: survivor.clone(),
                    actor,
                    role: CampaignRole::from_stage(stage),
                });
            }
        }
        for t in new_themes {
            self.by_theme.entry(t).or_default().insert(survivor.clone());
        }
        for v in self.merged.values_mut() {
            if v == absorbed {
                *v = survivor.clone();
            }
        }
        self.merged.insert(absorbed.clone(), survivor.clone());
        self.bound_aliases(rule);
        // The absorbed identifier stops: its activity continues under the survivor.
        changes.push(Change::CampaignEnded {
            campaign: absorbed.clone(),
            last_seen: b.last_seen,
        });
        changes
    }

    /// Brings restored campaigns under the caps.
    pub(crate) fn trim(
        &mut self,
        rule: &CampaignRule,
        actor_of: &dyn Fn(&SourceId) -> Option<ActorId>,
    ) {
        self.evict(rule);
        let cap = usize::try_from(rule.max_participants).unwrap_or(usize::MAX);
        let ids: Vec<CampaignId> = self.records.keys().cloned().collect();
        for id in ids {
            self.unindex(&id);
            if let Some(rec) = self.records.get_mut(&id) {
                if rec.participants.len() > cap {
                    let dropped = rec.refresh_participants(rule);
                    self.drops.participants = self.drops.participants.saturating_add(dropped);
                    rec.announced = rec.participants.keys().filter_map(actor_of).collect();
                }
                let max = rule.max_entries;
                let mut cut = keep_first(&mut rec.themes, max);
                cut += keep_first(&mut rec.products, max);
                cut += keep_first(&mut rec.vulns, max);
                cut += keep_first(&mut rec.decoy_groups, max);
                cut += keep_first(&mut rec.techniques, max);
                cut += keep_first(&mut rec.tools, max);
                cut += keep_first(&mut rec.artifacts, max);
                let per = rule.max_participant_entries;
                let strands = rec.strands.values_mut().flat_map(BTreeMap::values_mut);
                for p in rec.participants.values_mut().chain(strands) {
                    let f = &mut p.facts;
                    let lost = keep_first(&mut f.tools, per) + keep_first(&mut f.artifacts, per);
                    f.partial |= lost > 0;
                    cut += lost
                        + keep_first(&mut f.themes, per)
                        + keep_first(&mut f.products, per)
                        + keep_first(&mut f.vulns, per)
                        + keep_first(&mut f.decoy_groups, per)
                        + keep_first(&mut f.techniques, per);
                }
                self.drops.values = self.drops.values.saturating_add(cut);
            }
            self.index(&id);
        }
        self.bound_aliases(rule);
    }

    fn bound_aliases(&mut self, rule: &CampaignRule) {
        let cap = usize::try_from(rule.max_campaigns).unwrap_or(usize::MAX);
        if self.merged.len() <= cap {
            return;
        }
        let records = &self.records;
        self.merged.retain(|_, v| records.contains_key(v));
        while self.merged.len() > cap {
            if self.merged.pop_first().is_none() {
                break;
            }
        }
    }

    fn evict(&mut self, rule: &CampaignRule) {
        let cap = usize::try_from(rule.max_campaigns).unwrap_or(usize::MAX);
        while self.records.len() > cap {
            let victim = self
                .records
                .values()
                .min_by(|a, b| {
                    b.ended
                        .is_some()
                        .cmp(&a.ended.is_some())
                        .then(a.last_seen.cmp(&b.last_seen))
                        .then(a.id.cmp(&b.id))
                })
                .map(|r| r.id.clone());
            let Some(v) = victim else { break };
            self.drops.campaigns = self.drops.campaigns.saturating_add(1);
            self.merged.retain(|k, t| *t != v && *k != v);
            if let Some(rec) = self.records.remove(&v) {
                for t in &rec.themes {
                    if let Some(ids) = self.by_theme.get_mut(t) {
                        ids.remove(&v);
                        if ids.is_empty() {
                            self.by_theme.remove(t);
                        }
                    }
                }
            }
        }
    }

    /// Ends campaigns quiet for longer than the gap.
    pub fn tick(&mut self, now: Timestamp, rule: &CampaignRule) -> Vec<Change> {
        let quiet = rule.quiet_gap_secs.saturating_mul(1000);
        let mut out = Vec::new();
        for rec in self.records.values_mut() {
            if rec.ended.is_none() && now.since(rec.last_seen) > quiet {
                rec.ended = Some(rec.last_seen);
                out.push(Change::CampaignEnded {
                    campaign: rec.id.clone(),
                    last_seen: rec.last_seen,
                });
            }
        }
        out
    }
}

/// An actor's part in a campaign, as read now.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CampaignActor {
    /// The actor (sources whose actor was forgotten have none).
    pub actor: Option<ActorId>,
    /// Role from the furthest stage reached.
    pub role: CampaignRole,
    /// Contains the campaign's first participant.
    pub originator: bool,
    /// Its sources in the campaign.
    pub sources: Vec<SourceId>,
    /// First activity.
    pub first: Timestamp,
    /// Last activity.
    pub last: Timestamp,
}

/// A campaign as the analyst sees it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CampaignView {
    /// Identifier.
    pub id: CampaignId,
    /// Still active (no `end`).
    pub ongoing: bool,
    /// First activity.
    pub start: Timestamp,
    /// Last activity, once ended.
    pub end: Option<Timestamp>,
    /// Last activity.
    pub last_seen: Timestamp,
    /// Themes.
    pub themes: Vec<Theme>,
    /// Products targeted.
    pub products: Vec<String>,
    /// Vulnerabilities targeted.
    pub vulns: Vec<String>,
    /// Decoy groups touched.
    pub decoy_groups: Vec<String>,
    /// Techniques seen.
    pub techniques: Vec<String>,
    /// Tools seen.
    pub tools: Vec<String>,
    /// Actors and their roles.
    pub actors: Vec<CampaignActor>,
    /// Pauses that ended.
    pub resumptions: Vec<Resumption>,
    /// Participants not tracked (cap).
    pub participants_dropped: u64,
    /// Campaigns merged into this one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub merged_from: Vec<CampaignId>,
}

impl CampaignRecord {
    /// The analyst view, with sources mapped to their current actors.
    pub(crate) fn view(&self, actor_of: &dyn Fn(&SourceId) -> Option<ActorId>) -> CampaignView {
        let mut by_actor: BTreeMap<Option<ActorId>, CampaignActor> = BTreeMap::new();
        for (s, p) in &self.participants {
            let a = actor_of(s);
            let e = by_actor.entry(a.clone()).or_insert_with(|| CampaignActor {
                actor: a,
                role: CampaignRole::Participant,
                originator: false,
                sources: Vec::new(),
                first: p.first,
                last: p.last,
            });
            e.sources.push(s.clone());
            e.first = e.first.min(p.first);
            e.last = e.last.max(p.last);
            e.role = e.role.max(CampaignRole::from_stage(p.max_stage));
            if self.originator.as_ref() == Some(s) {
                e.originator = true;
            }
        }
        let mut actors: Vec<CampaignActor> = by_actor.into_values().collect();
        actors.sort_by(|a, b| a.first.cmp(&b.first).then(a.actor.cmp(&b.actor)));
        CampaignView {
            id: self.id.clone(),
            ongoing: self.ended.is_none(),
            start: self.started,
            end: self.ended,
            last_seen: self.last_seen,
            themes: self.themes.iter().cloned().collect(),
            products: self.products.iter().cloned().collect(),
            vulns: self.vulns.iter().cloned().collect(),
            decoy_groups: self.decoy_groups.iter().cloned().collect(),
            techniques: self.techniques.iter().cloned().collect(),
            tools: self.tools.iter().cloned().collect(),
            actors,
            resumptions: self.resumptions.clone(),
            participants_dropped: self.participants_dropped.saturating_add(self.over_cap),
            merged_from: self.merged_from.iter().cloned().collect(),
        }
    }
}
