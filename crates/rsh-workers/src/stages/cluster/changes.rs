//! rsh-cluster change events → pipeline records (README, "Emits").

use std::collections::{BTreeMap, BTreeSet};

use rsh_cluster::{ActorId, Change, ChangeEvent, Clusterer, EvidenceClass, SourceId};
use rsh_core::Severity;
use serde_json::Value;

use crate::records::{Derived, DerivedRecord, FindingRecord, FindingSubject, LinkRecord};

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
    "analyst_operation",
    "analyst_undo",
    "capacity_limit",
];

/// Prefix of session source identifiers.
pub const SESSION_PREFIX: &str = "session:";
/// Prefix of address source identifiers.
pub const ADDRESS_PREFIX: &str = "source:";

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
                        key,
                        publish: self.publish_links,
                        record: rec,
                    });
                }
                c => {
                    let Some(severity) = self.findings.get(kind).copied() else {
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
                    out.push(Derived {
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
    use serde_json::json;

    #[test]
    fn long_lists_are_cut_and_counted() {
        let mut v = json!({"sources": [1, 2, 3, 4], "actor": "a"});
        bound_detail(&mut v, 2);
        assert_eq!(v["sources"], json!([1, 2]));
        assert_eq!(v["sources_total"], 4);
        assert_eq!(v["actor"], "a");
    }
}
