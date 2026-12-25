//! rsh-cluster change events → pipeline records (README, "Emits").

use std::collections::{BTreeMap, BTreeSet};

use rsh_cluster::{ActorId, CampaignId, Change, ChangeEvent, Clusterer, EvidenceClass, SourceId};
use rsh_core::Severity;
use serde_json::{Value, json};

use crate::alias::{ALIAS_RECORD_KIND, AliasKind, AliasNote};
use crate::records::{
    CustomRecord, Derived, DerivedRecord, FindingRecord, FindingSubject, LinkRecord,
};

/// Change types that may become findings (`link_established` becomes a link record).
pub const FINDING_TYPES: &[&str] = &[
    "actor_created",
    "actor_revived",
    "source_joined",
    "actors_merged",
    "actor_split",
    "actor_review_required",
    "campaign_started",
    "campaign_actor_joined",
    "campaign_resumed",
    "campaign_ended",
    "campaign_split",
    "analyst_operation",
    "analyst_undo",
    "capacity_limit",
];

/// Prefix of session source identifiers.
pub const SESSION_PREFIX: &str = "session:";
/// Prefix of address source identifiers.
pub const ADDRESS_PREFIX: &str = "source:";

/// Most campaigns one change carries the state of, and most members of each.
const MAX_CAMPAIGNS: usize = 64;
const MAX_MEMBERS: usize = 4096;

/// How changes become records (from the descriptor and the stage configuration).
#[derive(Clone, Debug)]
pub struct Output {
    /// Strongest evidence class → link type.
    pub link_types: BTreeMap<EvidenceClass, String>,
    /// Link type when the strongest class has none.
    pub default_link_type: String,
    /// Change type → finding severity (absent: no finding).
    pub findings: BTreeMap<String, Severity>,
    /// Publish links.
    pub publish_links: bool,
    /// Publish findings.
    pub publish_findings: bool,
    /// Evidence references per link, and list entries per finding detail.
    pub max_listed: usize,
}

fn subject_of(source: &SourceId) -> FindingSubject {
    let s = source.as_str();
    FindingSubject {
        session_id: s.strip_prefix(SESSION_PREFIX).map(str::to_owned),
        source_ip: s.strip_prefix(ADDRESS_PREFIX).map(str::to_owned),
        decoy_id: None,
        event_key: None,
    }
}

/// Cuts every top-level array of `v` to `max` entries, recording the full length.
fn bound_detail(v: &mut Value, max: usize) {
    let Some(o) = v.as_object_mut() else {
        return;
    };
    let mut totals = Vec::new();
    for (k, x) in o.iter_mut() {
        if let Some(a) = x.as_array_mut()
            && a.len() > max
        {
            totals.push((format!("{k}_total"), a.len()));
            a.truncate(max);
        }
    }
    for (k, n) in totals {
        o.insert(k, Value::from(n));
    }
}

/// Fields of a change's detail that name actors (the ones the store sink writes rows for).
const ACTOR_FIELDS: [&str; 7] = [
    "actor",
    "survivor",
    "parent",
    "split_from",
    "absorbed",
    "children",
    "actors",
];

/// Adds `actor_revisions`, `{actor: revision}`, for the actors `detail` names (at most
/// `max` of them): the engine's revision of each, after the changes of the batch, so the
/// store sink can tag the actor rows with `cluster_revision:<n>`.
fn add_actor_revisions(detail: &mut Value, engine: &Clusterer, max: usize) {
    let Some(o) = detail.as_object_mut() else {
        return;
    };
    let mut revisions = serde_json::Map::new();
    let named = ACTOR_FIELDS
        .iter()
        .filter_map(|f| o.get(*f))
        .flat_map(|v| match v {
            Value::String(s) => vec![s.as_str()],
            Value::Array(a) => a.iter().filter_map(Value::as_str).collect(),
            _ => Vec::new(),
        });
    for name in named {
        if revisions.len() >= max {
            break;
        }
        if revisions.contains_key(name) {
            continue;
        }
        if let Some(r) = ActorId::new(name).ok().and_then(|id| engine.actor(&id)) {
            revisions.insert(name.to_owned(), Value::from(r.revision));
        }
    }
    if !revisions.is_empty() {
        o.insert("actor_revisions".into(), Value::Object(revisions));
    }
}

/// What the campaigns a change divided or joined hold now: a split moves actors without a
/// `campaign_actor_joined`, and a merged campaign's members are its survivor's from then on
/// (it is named with `merged_into`: it holds nobody), so whoever keeps membership has to
/// replace it with this (rsh-cluster README). `None` for every other change.
fn campaign_states(change: &Change, engine: &Clusterer) -> Option<Value> {
    let ids: Vec<&CampaignId> = match change {
        Change::CampaignSplit {
            campaign,
            split_off,
            ..
        } => std::iter::once(campaign).chain(split_off).collect(),
        Change::CampaignEnded { campaign, .. } => {
            let survivor = engine.resolve_campaign(campaign)?;
            if survivor == *campaign {
                return None;
            }
            let absorbed = json!({"campaign": campaign, "merged_into": survivor});
            return Some(Value::Array(
                std::iter::once(absorbed)
                    .chain(state_of(engine, &survivor))
                    .collect(),
            ));
        }
        _ => return None,
    };
    Some(Value::Array(
        ids.into_iter()
            .take(MAX_CAMPAIGNS)
            .filter_map(|id| state_of(engine, id))
            .collect(),
    ))
}

/// Most identifiers one change says something new of.
const MAX_ALIASES: usize = 4096;

/// What `change` says of identifiers: which stopped being used and what took them in, and
/// which are their own again. Independent of the findings the descriptor lists: an old
/// identifier has to stay followable.
fn alias_notes(change: &Change, engine: &Clusterer, at: u64, seq: u64) -> Vec<AliasNote> {
    let note = |kind, from: &str, to: Option<&str>| AliasNote {
        kind,
        from: from.to_owned(),
        to: to.map(str::to_owned),
        at,
        seq,
    };
    let mut out = Vec::new();
    match change {
        Change::ActorsMerged {
            survivor, absorbed, ..
        } => out.extend(
            absorbed
                .iter()
                .map(|a| note(AliasKind::Actor, a.as_str(), Some(survivor.as_str()))),
        ),
        Change::ActorRevived { actor, .. } => {
            out.push(note(AliasKind::Actor, actor.as_str(), None));
        }
        Change::CampaignEnded { campaign, .. } => {
            if let Some(survivor) = engine.resolve_campaign(campaign)
                && survivor != *campaign
            {
                out.push(note(
                    AliasKind::Campaign,
                    campaign.as_str(),
                    Some(survivor.as_str()),
                ));
            }
        }
        // A split gives earlier identifiers back, and moves others with them.
        Change::CampaignSplit {
            campaign,
            split_off,
            ..
        } => {
            for id in std::iter::once(campaign).chain(split_off) {
                let Some(v) = engine.campaign(id).filter(|v| v.id == *id) else {
                    continue;
                };
                out.push(note(AliasKind::Campaign, id.as_str(), None));
                out.extend(
                    v.merged_from
                        .iter()
                        .map(|m| note(AliasKind::Campaign, m.as_str(), Some(id.as_str()))),
                );
            }
        }
        _ => {}
    }
    out.truncate(MAX_ALIASES);
    out
}

fn state_of(engine: &Clusterer, id: &CampaignId) -> Option<Value> {
    let v = engine.campaign(id)?;
    if v.id != *id {
        return None;
    }
    let members: Vec<Value> = v
        .actors
        .iter()
        .filter_map(|m| Some(json!({"actor": m.actor.as_ref()?, "role": m.role})))
        .take(MAX_MEMBERS)
        .collect();
    let complete = v.actors.iter().filter(|m| m.actor.is_some()).count() <= MAX_MEMBERS;
    Some(json!({
        "campaign": v.id,
        "ongoing": v.ongoing,
        "started": v.start.millis(),
        "last_seen": v.last_seen.millis(),
        "themes": v.themes,
        "members": members,
        "complete": complete,
    }))
}

fn summary_of(c: &Change) -> String {
    match c {
        Change::ActorCreated { actor, sources, .. } => {
            format!("actor {actor} created with {} source(s)", sources.len())
        }
        Change::ActorRevived { actor, sources, .. } => {
            format!("actor {actor} revived with {} source(s)", sources.len())
        }
        Change::SourceJoined { actor, source, .. } => format!("{source} joined actor {actor}"),
        Change::ActorsMerged {
            survivor,
            absorbed,
            size,
            ..
        } => format!(
            "{} actor(s) merged into {survivor} ({size} sources)",
            absorbed.len()
        ),
        Change::ActorSplit {
            parent, children, ..
        } => format!("actor {parent} split into {} actor(s)", children.len()),
        Change::ActorReviewRequired { actor, size, limit } => {
            format!("actor {actor} needs review: {size} sources (limit {limit})")
        }
        Change::LinkEstablished { a, b, strength, .. } => {
            format!("{a} linked to {b} ({strength:.2})")
        }
        Change::CampaignStarted {
            campaign, actors, ..
        } => format!("campaign {campaign} started ({} actor(s))", actors.len()),
        Change::CampaignActorJoined {
            campaign, actor, ..
        } => format!("actor {actor} joined campaign {campaign}"),
        Change::CampaignResumed {
            campaign,
            quiet_secs,
            ..
        } => format!("campaign {campaign} resumed after {quiet_secs} s"),
        Change::CampaignEnded { campaign, .. } => format!("campaign {campaign} ended"),
        Change::CampaignSplit {
            campaign,
            split_off,
            ..
        } => format!(
            "campaign {campaign} split: {} campaign(s) taken out of it",
            split_off.len()
        ),
        Change::AnalystOperation { op, action, .. } => format!("analyst operation {op}: {action}"),
        Change::AnalystUndo { op, undone, .. } => format!("analyst undo {op} of {undone}"),
        Change::CapacityLimit { limit, .. } => format!("capacity limit reached: {limit}"),
        // Change types a later rsh-cluster adds: named by their tag.
        #[allow(unreachable_patterns)]
        other => other.kind().replace('_', " "),
    }
}

impl Output {
    fn link_type(&self, classes: &[EvidenceClass]) -> String {
        let strongest = classes.iter().min();
        strongest
            .and_then(|c| self.link_types.get(c))
            .cloned()
            .unwrap_or_else(|| self.default_link_type.clone())
    }

    /// The records of `changes`. `engine` gives the evidence behind new links.
    pub fn records(&self, changes: &[ChangeEvent], engine: &Clusterer) -> Vec<Derived> {
        let mut out = Vec::new();
        for ev in changes {
            let kind = ev.change.kind();
            let key = format!("cluster:{}:{kind}", ev.seq);
            // Ahead of the change's own records: whoever writes them follows what is said.
            for note in alias_notes(&ev.change, engine, ev.at.millis(), ev.seq) {
                let Ok(body) = serde_json::to_value(&note) else {
                    continue;
                };
                out.push(Derived {
                    revision: None,
                    key: format!("cluster:{}:alias:{}", ev.seq, note.from),
                    publish: false,
                    record: DerivedRecord::Custom(CustomRecord {
                        kind: ALIAS_RECORD_KIND.into(),
                        body,
                    }),
                });
            }
            match &ev.change {
                Change::LinkEstablished {
                    a,
                    b,
                    strength,
                    classes,
                    ..
                } => {
                    let mut refs: BTreeSet<String> = BTreeSet::new();
                    if let Some(l) = engine.link_record(a, b) {
                        for c in l.contributions.values() {
                            for r in [&c.a.event, &c.b.event] {
                                let s = r.as_str();
                                if !s.is_empty() && refs.len() < self.max_listed {
                                    refs.insert(s.to_owned());
                                }
                            }
                        }
                    }
                    let rec = DerivedRecord::Link(LinkRecord {
                        link_type: self.link_type(classes),
                        from: a.as_str().to_owned(),
                        to: b.as_str().to_owned(),
                        strength: if strength.is_finite() {
                            strength.clamp(0.0, 1.0)
                        } else {
                            0.0
                        },
                        evidence: refs.into_iter().collect(),
                    });
                    out.push(Derived {
                        revision: None,
                        key,
                        publish: self.publish_links,
                        record: rec,
                    });
                }
                c => {
                    let severity = self.findings.get(kind).copied().or_else(|| {
                        // Whoever is told of campaigns has to be told when one is divided,
                        // or it keeps members that are no longer there.
                        (matches!(c, Change::CampaignSplit { .. })
                            && self.findings.keys().any(|k| k.starts_with("campaign_")))
                        .then_some(Severity::Informational)
                    });
                    let Some(severity) = severity else {
                        continue;
                    };
                    let Some(at) = rsh_core::Timestamp::from_unix_millis(
                        i64::try_from(ev.at.millis()).unwrap_or(i64::MAX),
                    ) else {
                        continue;
                    };
                    let subject = match c {
                        Change::SourceJoined { source, .. } => subject_of(source),
                        Change::CapacityLimit {
                            source: Some(s), ..
                        } => subject_of(s),
                        Change::ActorCreated { sources, .. } if sources.len() == 1 => {
                            sources.first().map(subject_of).unwrap_or_default()
                        }
                        _ => FindingSubject::default(),
                    };
                    let mut detail = serde_json::to_value(ev).unwrap_or(Value::Null);
                    bound_detail(&mut detail, self.max_listed);
                    add_actor_revisions(&mut detail, engine, self.max_listed.saturating_mul(3));
                    if let (Some(o), Some(states)) =
                        (detail.as_object_mut(), campaign_states(c, engine))
                    {
                        o.insert("campaigns".into(), states);
                    }
                    out.push(Derived {
                        revision: None,
                        key,
                        publish: self.publish_findings,
                        record: DerivedRecord::Finding(FindingRecord {
                            stage: super::NAME.into(),
                            kind: kind.to_owned(),
                            severity,
                            detected_at: at,
                            subject,
                            summary: summary_of(c),
                            detail,
                        }),
                    });
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_lists_are_cut_and_counted() {
        let mut v = json!({"sources": [1, 2, 3, 4], "actor": "a"});
        bound_detail(&mut v, 2);
        assert_eq!(v["sources"], json!([1, 2]));
        assert_eq!(v["sources_total"], 4);
        assert_eq!(v["actor"], "a");
    }

    #[test]
    fn a_split_campaign_says_what_each_part_holds() {
        use std::sync::Arc;

        use rsh_base::TestEnv;
        use rsh_cluster::{
            Activity, AnalystAction, AnalystOp, ClusterConfig, EventRef, Observation, Stage,
        };

        const T0: u64 = 1_767_225_600;
        let env = Arc::new(TestEnv::new(T0, 7));
        let mut engine = Clusterer::new(ClusterConfig::default(), env).expect("engine");
        let source = |s: &str| SourceId::new(s).expect("source");
        for (name, secs) in [("source:s1", 0), ("source:s2", 3600)] {
            let at = rsh_cluster::Timestamp::from_secs(T0 + secs);
            let mut o = Observation::new(source(name), at);
            o.event = EventRef::new(format!("ses_{secs}")).expect("event");
            let o = o.with_activity(Activity {
                vulns: vec!["CVE-2026-0001".into()],
                tools: ["kit".to_owned()].into_iter().collect(),
                stage: Some(Stage::Check),
                ..Activity::default()
            });
            engine.ingest(o).expect("ingested");
        }
        let campaign = engine.campaigns().first().expect("a campaign").id.clone();
        let done = engine
            .apply(AnalystOp::new(
                "analyst",
                "not the same operator",
                AnalystAction::SplitCampaign {
                    campaign: campaign.clone(),
                    sources: vec![source("source:s2")],
                },
            ))
            .expect("split");
        // Only campaigns are asked for: the split is emitted all the same.
        let output = Output {
            link_types: BTreeMap::new(),
            default_link_type: "link".into(),
            findings: [("campaign_started".to_owned(), Severity::Low)].into(),
            publish_links: false,
            publish_findings: false,
            max_listed: 8,
        };
        let detail = output
            .records(&done.changes, &engine)
            .into_iter()
            .find_map(|d| match d.record {
                DerivedRecord::Finding(f) if f.kind == "campaign_split" => Some(f.detail),
                _ => None,
            })
            .expect("a split finding");
        let states = detail["campaigns"].as_array().expect("states");
        assert_eq!(states.len(), 2, "{detail}");
        assert_eq!(states[0]["campaign"], campaign.as_str());
        for state in states {
            assert_eq!(
                state["members"].as_array().map(Vec::len),
                Some(1),
                "{state}"
            );
            assert_eq!(state["members"][0]["role"], "scanner");
            assert_eq!(state["complete"], true);
            assert!(state["ongoing"].is_boolean() && state["started"].is_u64());
        }
        assert_ne!(states[0]["members"][0], states[1]["members"][0]);
    }

    #[test]
    fn a_merge_says_that_the_absorbed_campaign_holds_nobody() {
        use std::sync::Arc;

        use rsh_base::TestEnv;
        use rsh_cluster::{
            Activity, AnalystAction, AnalystOp, ClusterConfig, EventRef, Observation, Stage,
        };

        const T0: u64 = 1_767_225_600;
        let env = Arc::new(TestEnv::new(T0, 7));
        let mut engine = Clusterer::new(ClusterConfig::default(), env).expect("engine");
        for (name, vuln, secs) in [
            ("source:s1", "CVE-2026-0001", 0),
            ("source:s2", "CVE-2026-0002", 3600),
        ] {
            let at = rsh_cluster::Timestamp::from_secs(T0 + secs);
            let mut o = Observation::new(SourceId::new(name).expect("source"), at);
            o.event = EventRef::new(format!("ses_{secs}")).expect("event");
            let o = o.with_activity(Activity {
                vulns: vec![vuln.into()],
                stage: Some(Stage::Check),
                ..Activity::default()
            });
            engine.ingest(o).expect("ingested");
        }
        let campaigns: Vec<CampaignId> = engine.campaigns().into_iter().map(|c| c.id).collect();
        assert_eq!(campaigns.len(), 2);
        let done = engine
            .apply(AnalystOp::new(
                "analyst",
                "one operator",
                AnalystAction::MergeCampaigns {
                    campaigns: campaigns.clone(),
                },
            ))
            .expect("merged");
        let survivor = engine.resolve_campaign(&campaigns[1]).expect("known");
        let absorbed = campaigns
            .iter()
            .find(|c| **c != survivor)
            .expect("the other one");
        let output = Output {
            link_types: BTreeMap::new(),
            default_link_type: "link".into(),
            findings: [("campaign_ended".to_owned(), Severity::Low)].into(),
            publish_links: false,
            publish_findings: false,
            max_listed: 8,
        };
        let detail = output
            .records(&done.changes, &engine)
            .into_iter()
            .find_map(|d| match d.record {
                DerivedRecord::Finding(f) if f.kind == "campaign_ended" => Some(f.detail),
                _ => None,
            })
            .expect("an ended finding");
        let states = detail["campaigns"].as_array().expect("states");
        assert_eq!(states.len(), 2, "{detail}");
        assert_eq!(
            states[0],
            json!({"campaign": absorbed, "merged_into": survivor})
        );
        assert_eq!(states[1]["campaign"], survivor.as_str());
        assert_eq!(states[1]["members"].as_array().map(Vec::len), Some(2));
    }
}
