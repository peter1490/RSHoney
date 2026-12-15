//! Campaigns: activity grouped around an exploit, a payload family or a payload, in time.
//!
//! An activity joins a campaign when it shares a theme (vulnerability identifier, payload
//! family, payload or callback artifact) **and** the same hands are plausible: the source's
//! actor already takes part, or the activity shares an artifact or an uncommon tool with the
//! campaign. Continuity: a gap up to `quiet_gap_secs` extends the campaign; a longer gap up to
//! `resume_horizon_secs` resumes it (`campaign_resumed`); beyond that a new campaign starts.
//! `tick` ends campaigns that have been quiet longer than the gap.
//!
//! Participants are stored by source and mapped to actors when read, so actor merges and
//! splits are reflected without rewriting campaigns.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::config::CampaignRule;
use crate::events::Change;
use crate::evidence::{Activity, Stage};
use crate::ids::{ActorId, CampaignId, SourceId, Timestamp, ValueDigest, map_vec};
use crate::source::bounded_insert;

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
    /// First participant.
    pub originator: Option<SourceId>,
    /// Pauses that ended.
    pub resumptions: Vec<Resumption>,
    /// Actors already announced (`campaign_actor_joined`).
    pub announced: BTreeSet<ActorId>,
    /// Activities.
    pub activities: u64,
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

    /// Matches an activity to a campaign (or starts one) and returns the changes.
    pub fn process(
        &mut self,
        input: &ActivityInput<'_>,
        rule: &CampaignRule,
        actor_of: &dyn Fn(&SourceId) -> Option<ActorId>,
        identifying_tool: &dyn Fn(&str) -> bool,
        prefix: &str,
    ) -> Vec<Change> {
        let themes = themes_of(input);
        if themes.is_empty() {
            return Vec::new();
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
        let mut best: Option<(u64, CampaignId)> = None;
        for id in candidates {
            let Some(rec) = self.records.get(id) else {
                continue;
            };
            let gap = input.at.since(rec.last_seen);
            if gap > horizon {
                continue;
            }
            let same_hands = rec.participants.contains_key(input.source)
                || input.artifacts.iter().any(|a| rec.artifacts.contains(a))
                || tools
                    .iter()
                    .any(|t| rec.tools.contains(t) && identifying_tool(t))
                || input
                    .actor
                    .as_ref()
                    .is_some_and(|a| Self::actors_of(rec, actor_of).contains(a));
            if !same_hands {
                continue;
            }
            if best
                .as_ref()
                .is_none_or(|(g, b)| gap < *g || (gap == *g && id < b))
            {
                best = Some((gap, id.clone()));
            }
        }
        let mut changes = Vec::new();
        let id = match best {
            Some((gap, id)) => {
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
                id
            }
            None => {
                self.next = self.next.saturating_add(1);
                let Ok(id) = CampaignId::new(format!("{prefix}{:06}", self.next)) else {
                    return changes;
                };
                self.records.insert(
                    id.clone(),
                    CampaignRecord {
                        id: id.clone(),
                        started: input.at,
                        last_seen: input.at,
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
                        originator: Some(input.source.clone()),
                        resumptions: Vec::new(),
                        announced: BTreeSet::new(),
                        activities: 0,
                    },
                );
                changes.push(Change::CampaignStarted {
                    campaign: id.clone(),
                    themes: themes.iter().cloned().collect(),
                    actors: input.actor.iter().cloned().collect(),
                    started: input.at,
                });
                id
            }
        };
        let max = rule.max_entries;
        let Some(rec) = self.records.get_mut(&id) else {
            return changes;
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
        for t in themes {
            if !rec.themes.contains(&t) && bounded_insert(&mut rec.themes, t.clone(), max) {
                new_themes.push(t);
            }
        }
        let a = input.activity;
        for v in &a.vulns {
            let v = v.trim().to_ascii_uppercase();
            if !v.is_empty() {
                bounded_insert(&mut rec.vulns, v, max);
            }
        }
        for (set, vals) in [
            (&mut rec.products, &a.products),
            (&mut rec.decoy_groups, &a.decoy_groups),
            (&mut rec.techniques, &a.techniques),
        ] {
            for v in vals {
                bounded_insert(set, v.clone(), max);
            }
        }
        for t in tools {
            bounded_insert(&mut rec.tools, t, max);
        }
        for d in &input.artifacts {
            bounded_insert(&mut rec.artifacts, *d, max);
        }
        let cap = usize::try_from(rule.max_participants).unwrap_or(usize::MAX);
        let room = rec.participants.len() < cap;
        match rec.participants.get_mut(input.source) {
            Some(p) => {
                p.first = p.first.min(input.at);
                p.last = p.last.max(input.at);
                p.max_stage = p.max_stage.max(a.stage);
                p.events = p.events.saturating_add(1);
            }
            None if room => {
                rec.participants.insert(
                    input.source.clone(),
                    Participation {
                        first: input.at,
                        last: input.at,
                        max_stage: a.stage,
                        events: 1,
                    },
                );
            }
            None => rec.participants_dropped = rec.participants_dropped.saturating_add(1),
        }
        if let Some(actor) = &input.actor
            && !rec.announced.contains(actor)
        {
            rec.announced.insert(actor.clone());
            if !matches!(changes.first(), Some(Change::CampaignStarted { .. })) {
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
        self.evict(rule);
        changes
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
            participants_dropped: self.participants_dropped,
        }
    }
}
