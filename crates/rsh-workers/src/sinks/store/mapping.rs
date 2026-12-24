//! The storage mapping: what each derived record becomes in rsh-store. Pure functions, no I/O.
//!
//! Every derived record (except pipeline events, which go to the event store) is kept as a
//! generic document ([`doc_of`]); records that match a table of the state store are also
//! projected onto it ([`projections`]). The table in the crate README lists both.
//!
//! Everything taken from a record is bounded here: strings are cut, lists are capped,
//! addresses and digests are parsed or dropped. Nothing here chooses a table (each projection
//! has its own), a namespace or a key (digests and pipeline-generated identifiers only).

use std::net::IpAddr;

use ipnet::IpNet;
use rsh_core::ids::{Id, kind as core};
use rsh_core::{Severity, Timestamp};
use rsh_store::state::model::{CampaignStatus, kind as model};
use serde_json::Value;

use super::docs::{DocKind, DocMode};
use crate::alias::{ALIAS_RECORD_KIND, AliasNote};
use crate::records::{
    AlertAction, AlertState, CloseReason, Derived, DerivedRecord, FindingRecord,
    PublicationDecision,
};

/// Longest text column written from a record, bytes.
pub const MAX_TEXT: usize = 1024;
/// Longest identifier-like value (actor, campaign, session…), bytes.
pub const MAX_IDENT: usize = 256;
/// Longest indicator value, bytes.
pub const MAX_INDICATOR: usize = 2048;
/// Most tags kept on an actor or a campaign.
pub const MAX_TAGS: usize = 32;
/// Most entities taken from one list of a cluster change.
pub const MAX_LISTED: usize = 64;

/// A generic document to write.
#[derive(Clone, Debug, PartialEq)]
pub struct DocPut {
    /// Kind.
    pub kind: DocKind,
    /// Entity (its digest is the key).
    pub entity: String,
    /// Idempotency key of the record.
    pub key: String,
    /// Write mode.
    pub mode: DocMode,
    /// The record, tagged form.
    pub record: Value,
}

/// The generic document of `d` (none for pipeline events).
pub fn doc_of(d: &Derived) -> Option<DocPut> {
    let (kind, entity, mode) = match &d.record {
        // Misses are counted into records of their own (see `StoreDerivedSink`).
        DerivedRecord::Event(_) | DerivedRecord::Miss(_) => return None,
        DerivedRecord::Session(s) => (
            DocKind::Session,
            format!("session:{}", s.summary.session_id),
            DocMode::Versioned(s.summary.version),
        ),
        DerivedRecord::Visit(v) => (
            DocKind::Visit,
            format!("visit:{}", v.visit_id),
            if v.close_reason == Some(CloseReason::Superseded) {
                DocMode::Replace(v.version)
            } else {
                DocMode::Versioned(v.version)
            },
        ),
        DerivedRecord::Finding(_) => (DocKind::Finding, d.key.clone(), DocMode::Once),
        DerivedRecord::TokenTrip(_) => (DocKind::TokenTrip, d.key.clone(), DocMode::Once),
        DerivedRecord::EnrichmentUpdate(_) => {
            (DocKind::EnrichmentUpdate, d.key.clone(), DocMode::Once)
        }
        DerivedRecord::Credential(_) => (DocKind::Credential, d.key.clone(), DocMode::Once),
        DerivedRecord::Quarantine(_) => (DocKind::Quarantine, d.key.clone(), DocMode::Once),
        DerivedRecord::Link(_) => (DocKind::Link, d.key.clone(), DocMode::Once),
        DerivedRecord::Alert(_) => (DocKind::Alert, d.key.clone(), DocMode::Once),
        DerivedRecord::Indicator(_) => (DocKind::Indicator, d.key.clone(), DocMode::Once),
        DerivedRecord::Publication(_) => (DocKind::Publication, d.key.clone(), DocMode::Once),
        DerivedRecord::Custom(_) => (DocKind::Custom, d.key.clone(), DocMode::Once),
    };
    Some(DocPut {
        kind,
        entity,
        key: d.key.clone(),
        mode,
        record: serde_json::to_value(&d.record).unwrap_or(Value::Null),
    })
}

/// Which feed an indicator row belongs to.
#[derive(Clone, Debug, PartialEq)]
pub enum FeedRef {
    /// The pipeline's own feed of observed indicators (configured name; created disabled).
    Observed,
    /// A feed of the state store (publication deliveries).
    Id(Id<model::Feed>),
}

/// An `alerts` row.
#[derive(Clone, Debug, PartialEq)]
pub struct AlertSpec {
    /// Engine identifier (`alr_…` of rsh-alert; the row identifier derives from it).
    pub alert_id: String,
    /// Rule.
    pub rule: String,
    /// Severity.
    pub severity: Severity,
    /// Closed by the engine.
    pub closed: bool,
    /// Title.
    pub title: String,
    /// Summary.
    pub summary: Option<String>,
    /// First source.
    pub source_ip: Option<IpNet>,
    /// First session.
    pub session_id: Option<String>,
    /// First actor (cluster identifier).
    pub actor: Option<String>,
    /// First occurrence.
    pub first_seen: Timestamp,
    /// Latest occurrence.
    pub last_seen: Timestamp,
    /// Firings folded in.
    pub occurrences: i64,
    /// Sessions (bounded).
    pub sessions: Vec<String>,
    /// How many sessions the alert is known to have.
    pub sessions_total: i64,
    /// `sessions` does not hold every one.
    pub sessions_cut: bool,
    /// Source addresses (bounded).
    pub sources: Vec<String>,
    /// Actors, cluster identifiers (bounded).
    pub actors: Vec<String>,
    /// Reasons (bounded).
    pub reasons: Vec<String>,
    /// Deduplication key.
    pub dedup_key: Option<String>,
    /// [`Derived::revision`], 0 when unset.
    pub revision: u64,
}

/// A `published_indicators` row.
#[derive(Clone, Debug, PartialEq)]
pub struct IndicatorSpec {
    /// Feed.
    pub feed: FeedRef,
    /// Type token.
    pub indicator_type: String,
    /// Value.
    pub value: String,
    /// Confidence in [0, 1].
    pub confidence: Option<f64>,
    /// Expiry.
    pub expires_at: Option<Timestamp>,
}

/// A `honeytoken_trips` row (when the honeytoken is known to the state store).
#[derive(Clone, Debug, PartialEq)]
pub struct TripSpec {
    /// Honeytoken, when the placement directory names it.
    pub token: Option<Id<core::Honeytoken>>,
    /// Kind (descriptor) the token was recognised as.
    pub kind: String,
    /// Placement number the token encodes. Without a directory entry, the token is the
    /// `honeytokens` row the API registered for this kind and placement
    /// (`placement = "minter:<n>"`).
    pub placement: u32,
    /// Idempotency key of the trip record (the row identifier derives from it).
    pub key: String,
    /// When.
    pub tripped_at: Timestamp,
    /// Source.
    pub source_ip: Option<IpNet>,
    /// Event key.
    pub event_key: Option<String>,
    /// The trip record (no token value: the context is redacted by the scanner).
    pub detail: Value,
}

/// An `actors` row seen at `at` (created on first sight; times and tags merged).
#[derive(Clone, Debug, PartialEq)]
pub struct ActorSpec {
    /// Cluster identifier (the row's label; the row identifier derives from it).
    pub cluster: String,
    /// When.
    pub at: Timestamp,
    /// Tags to add.
    pub tags: Vec<String>,
}

/// A `campaigns` row (by unique name).
#[derive(Clone, Debug, PartialEq)]
pub struct CampaignSpec {
    /// Name (cluster campaign identifier).
    pub name: String,
    /// New status (`None`: unchanged, or `active` for a new row).
    pub status: Option<CampaignStatus>,
    /// Start.
    pub first_seen: Timestamp,
    /// Latest activity.
    pub last_seen: Timestamp,
    /// Tags to add.
    pub tags: Vec<String>,
}

/// What a campaign holds now, as the cluster stage says after dividing it or joining
/// another into it: the row's state and its membership are replaced.
#[derive(Clone, Debug, PartialEq)]
pub struct CampaignStateSpec {
    /// Name (cluster campaign identifier).
    pub name: String,
    /// When the change happened.
    pub at: Timestamp,
    /// Still active.
    pub ongoing: bool,
    /// Start.
    pub first_seen: Timestamp,
    /// Latest activity.
    pub last_seen: Timestamp,
    /// Themes, as tags; they replace the row's.
    pub themes: Vec<String>,
    /// Actor (cluster identifier) and role of each member.
    pub members: Vec<(String, String)>,
    /// `members` lists every member: stored ones it does not name are removed.
    pub complete: bool,
    /// Key of the record that says so.
    pub evidence: String,
}

/// Most members read from one campaign's state.
const MAX_CAMPAIGN_MEMBERS: usize = 4096;
/// Most campaigns read from one change.
const MAX_CAMPAIGN_STATES: usize = 64;

/// A campaign role as the stage writes it; `participant` for anything else.
fn role_name(v: Option<&Value>) -> String {
    v.and_then(Value::as_str)
        .filter(|r| r.len() <= 32 && r.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'))
        .unwrap_or("participant")
        .to_owned()
}

fn campaign_state(v: &Value, at: Timestamp, key: &str) -> Option<CampaignStateSpec> {
    let name = v.get("campaign").and_then(Value::as_str).and_then(ident)?;
    let time = |field: &str| {
        v.get(field)
            .and_then(Value::as_u64)
            .and_then(|ms| i64::try_from(ms).ok())
            .and_then(Timestamp::from_unix_millis)
    };
    let list = |field: &str| v.get(field).and_then(Value::as_array).into_iter().flatten();
    Some(CampaignStateSpec {
        name,
        at,
        ongoing: v.get("ongoing").and_then(Value::as_bool)?,
        first_seen: time("started")?,
        last_seen: time("last_seen")?,
        themes: list("themes")
            .filter_map(theme_tag)
            .take(MAX_TAGS)
            .collect(),
        members: list("members")
            .filter_map(|m| {
                let actor = m.get("actor").and_then(Value::as_str).and_then(ident)?;
                Some((actor, role_name(m.get("role"))))
            })
            .take(MAX_CAMPAIGN_MEMBERS)
            .collect(),
        complete: v.get("complete").and_then(Value::as_bool).unwrap_or(false)
            && list("members").count() <= MAX_CAMPAIGN_MEMBERS,
        evidence: bounded(key, MAX_TEXT),
    })
}

/// An `actor_links` row.
#[derive(Clone, Debug, PartialEq)]
pub struct LinkSpec {
    /// Actor (cluster identifier).
    pub actor: String,
    /// When.
    pub at: Timestamp,
    /// `source`, `session`, `campaign` or `actor`.
    pub target_kind: &'static str,
    /// Target.
    pub target: String,
    /// `member`, `participant`, `scanner`…, `merged_into`, `split_from`.
    pub relation: String,
    /// Confidence in [0, 1].
    pub confidence: f64,
    /// Key of the record that established it.
    pub evidence: String,
}

/// An `objects` row of kind `artifact`.
#[derive(Clone, Debug, PartialEq)]
pub struct ObjectSpec {
    /// SHA-256, lower-case hexadecimal.
    pub sha256: String,
    /// Size, when known.
    pub size: Option<i64>,
    /// Session.
    pub session_id: Option<String>,
    /// Source.
    pub source_ip: Option<IpNet>,
    /// Severity (malware verdict).
    pub severity: Option<Severity>,
    /// Flagged (malicious or suspicious).
    pub flagged: bool,
}

/// A typed write.
#[derive(Clone, Debug, PartialEq)]
pub enum Projection {
    /// `alerts`.
    Alert(AlertSpec),
    /// `published_indicators`.
    Indicator(IndicatorSpec),
    /// `honeytoken_trips`.
    TokenTrip(TripSpec),
    /// `actors`.
    Actor(ActorSpec),
    /// `campaigns`.
    Campaign(CampaignSpec),
    /// `campaigns` and the `actor_links` of one campaign, replaced.
    CampaignState(Box<CampaignStateSpec>),
    /// The `actor_links` of a campaign that another one took in, removed: its members are the
    /// other's. Its row stays.
    CampaignAbsorbed(String),
    /// An identifier was taken into another, or is its own again.
    Alias(AliasNote),
    /// `actor_links`.
    ActorLink(LinkSpec),
    /// `objects`.
    Object(ObjectSpec),
    /// `sessions` (pipeline table).
    Session(Box<rsh_store::state::SessionRow>),
    /// `visits` (pipeline table).
    Visit(Box<rsh_store::state::VisitRow>),
    /// `findings` (pipeline table).
    Finding(Box<rsh_store::state::FindingRow>),
    /// `source_links` (pipeline table; the writer stamps the time).
    SourceLink(Box<crate::records::LinkRecord>),
    /// `credential_records` (intake table).
    Credential(Box<rsh_store::state::CredentialRow>),
    /// `enrichment_updates` (intake table).
    Enrichment(Box<rsh_store::state::EnrichmentRow>),
    /// `quarantines` (intake table).
    Quarantine(Box<rsh_store::state::QuarantineRow>),
}

impl Projection {
    /// Table name (metrics label).
    pub fn table(&self) -> &'static str {
        match self {
            Projection::Alert(_) => "alerts",
            Projection::Indicator(_) => "published_indicators",
            Projection::TokenTrip(_) => "honeytoken_trips",
            Projection::Actor(_) => "actors",
            Projection::Campaign(_)
            | Projection::CampaignState(_)
            | Projection::CampaignAbsorbed(_) => "campaigns",
            Projection::ActorLink(_) => "actor_links",
            Projection::Alias(_) => "aliases",
            Projection::Object(_) => "objects",
            Projection::Session(_) => "sessions",
            Projection::Visit(_) => "visits",
            Projection::Finding(_) => "findings",
            Projection::SourceLink(_) => "source_links",
            Projection::Credential(_) => "credential_records",
            Projection::Enrichment(_) => "enrichment_updates",
            Projection::Quarantine(_) => "quarantines",
        }
    }
}

/// The typed writes of `d`, in the order they must be applied.
/// What an alias record says ([`ALIAS_RECORD_KIND`]); `None` for any other record.
pub fn alias_note(d: &Derived) -> Option<AliasNote> {
    match &d.record {
        DerivedRecord::Custom(c) if c.kind == ALIAS_RECORD_KIND => {
            serde_json::from_value(c.body.clone()).ok()
        }
        _ => None,
    }
}

/// The rows a record is also written to.
pub fn projections(d: &Derived) -> Vec<Projection> {
    match &d.record {
        DerivedRecord::Custom(c) if c.kind == ALIAS_RECORD_KIND => {
            alias_note(d).map(Projection::Alias).into_iter().collect()
        }
        DerivedRecord::Alert(a) => alert(a)
            .into_iter()
            .map(|mut s| {
                s.revision = d.revision.unwrap_or(0);
                Projection::Alert(s)
            })
            .collect(),
        DerivedRecord::Indicator(i) => indicator(
            FeedRef::Observed,
            &i.indicator_type,
            &i.value,
            Some(i.confidence),
            i.expires_at,
        )
        .into_iter()
        .map(Projection::Indicator)
        .collect(),
        DerivedRecord::Publication(p) => {
            let feed = p
                .feed_id
                .as_deref()
                .and_then(|f| f.parse::<Id<model::Feed>>().ok());
            match (p.decision, &p.indicator, feed) {
                (PublicationDecision::Delivered, Some(v), Some(feed)) => indicator(
                    FeedRef::Id(feed),
                    &v.kind,
                    &v.value,
                    p.confidence.map(|c| f64::from(c.min(100)) / 100.0),
                    p.expires_ms.and_then(Timestamp::from_unix_millis),
                )
                .into_iter()
                .map(Projection::Indicator)
                .collect(),
                _ => Vec::new(),
            }
        }
        DerivedRecord::TokenTrip(t) => {
            let token = t
                .planted
                .as_ref()
                .and_then(|p| p.honeytoken_id.as_deref())
                .and_then(|s| s.parse::<Id<core::Honeytoken>>().ok());
            vec![Projection::TokenTrip(TripSpec {
                token,
                kind: bounded(&t.kind, MAX_IDENT),
                placement: t.placement,
                key: d.key.clone(),
                tripped_at: t.observed.at,
                source_ip: t.observed.source_ip.as_deref().and_then(host_net),
                event_key: Some(bounded(&t.observed.event_key, MAX_TEXT)),
                detail: serde_json::to_value(t).unwrap_or(Value::Null),
            })]
        }
        DerivedRecord::Finding(f) => {
            let mut out: Vec<Projection> = if f.stage == "cluster" {
                cluster(f, &d.key)
            } else if f.stage == "malware" && f.kind == "malware_analysis" {
                malware(f).into_iter().map(Projection::Object).collect()
            } else {
                Vec::new()
            };
            out.extend(
                super::rows::finding_row(f, &d.key).map(|r| Projection::Finding(Box::new(r))),
            );
            out
        }
        DerivedRecord::Visit(v) => super::rows::visit_row(v)
            .map(|r| Projection::Visit(Box::new(r)))
            .into_iter()
            .collect(),
        DerivedRecord::Link(l) => vec![Projection::SourceLink(Box::new(l.clone()))],
        DerivedRecord::Credential(c) => super::rows::credential_row(c, &d.key)
            .map(|r| Projection::Credential(Box::new(r)))
            .into_iter()
            .collect(),
        DerivedRecord::EnrichmentUpdate(e) => super::rows::enrichment_row(e, &d.key)
            .map(|r| Projection::Enrichment(Box::new(r)))
            .into_iter()
            .collect(),
        DerivedRecord::Quarantine(q) => super::rows::quarantine_row(q, &d.key)
            .map(|r| Projection::Quarantine(Box::new(r)))
            .into_iter()
            .collect(),
        DerivedRecord::Session(s) => {
            let sm = &s.summary;
            let source_ip = sm.source.ip.as_deref().and_then(host_net);
            let session_id = ident(&sm.session_id);
            let mut out: Vec<Projection> = super::rows::session_row(s)
                .map(|r| Projection::Session(Box::new(r)))
                .into_iter()
                .collect();
            out.extend(
                sm.files
                    .iter()
                    .filter_map(|f| {
                        let sha256 = f.sha256.as_deref().and_then(sha256_of)?;
                        Some((sha256, f.size.and_then(|n| i64::try_from(n).ok())))
                    })
                    .take(MAX_LISTED)
                    .map(|(sha256, size)| {
                        Projection::Object(ObjectSpec {
                            sha256,
                            size,
                            session_id: session_id.clone(),
                            source_ip,
                            severity: None,
                            flagged: false,
                        })
                    }),
            );
            out
        }
        _ => Vec::new(),
    }
}

fn alert(a: &crate::records::AlertRecord) -> Option<AlertSpec> {
    // Notices and digests are about the alerting itself: documents only.
    if matches!(a.action, AlertAction::Notice | AlertAction::Digest) {
        return None;
    }
    let alert_id = a.alert_id.as_deref().and_then(ident)?;
    let first_seen = a.first_seen?;
    let last_seen = a.last_seen.unwrap_or(first_seen).max(first_seen);
    Some(AlertSpec {
        alert_id,
        rule: bounded(&a.rule, MAX_IDENT),
        severity: a.severity,
        revision: 0,
        closed: a.status == AlertState::Closed || a.action == AlertAction::Closed,
        title: bounded(&a.title, MAX_TEXT),
        summary: a.summary.as_deref().map(|s| bounded(s, MAX_TEXT)),
        source_ip: a.sources.iter().find_map(|s| host_net(s)),
        session_id: a.sessions.first().and_then(|s| ident(s)),
        actor: a.actors.first().and_then(|s| ident(s)),
        first_seen,
        last_seen,
        occurrences: i64::try_from(a.count.max(1)).unwrap_or(i64::MAX),
        sessions: a
            .sessions
            .iter()
            .filter_map(|s| ident(s))
            .take(MAX_LISTED)
            .collect(),
        sessions_total: i64::try_from(
            a.sessions_total
                .unwrap_or(0)
                .max(u64::try_from(a.sessions.len()).unwrap_or(u64::MAX)),
        )
        .unwrap_or(i64::MAX),
        sessions_cut: a.sessions_cut || a.sessions.len() > MAX_LISTED,
        sources: a
            .sources
            .iter()
            .filter_map(|s| host_net(s).map(|n| n.addr().to_string()))
            .take(MAX_LISTED)
            .collect(),
        actors: a
            .actors
            .iter()
            .filter_map(|s| ident(s))
            .take(MAX_LISTED)
            .collect(),
        reasons: a
            .reasons
            .iter()
            .take(MAX_LISTED)
            .map(|r| bounded(r, MAX_TEXT))
            .collect(),
        dedup_key: Some(bounded(&a.dedup_key, MAX_TEXT)).filter(|k| !k.is_empty()),
    })
}

fn indicator(
    feed: FeedRef,
    kind: &str,
    value: &str,
    confidence: Option<f64>,
    expires_at: Option<Timestamp>,
) -> Option<IndicatorSpec> {
    let ok_type = !kind.is_empty()
        && kind.len() <= 64
        && kind
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'));
    if !ok_type || value.is_empty() || value.len() > MAX_INDICATOR || value.contains('\0') {
        return None;
    }
    Some(IndicatorSpec {
        feed,
        indicator_type: kind.to_ascii_lowercase(),
        value: value.to_owned(),
        confidence: confidence
            .filter(|c| c.is_finite())
            .map(|c| c.clamp(0.0, 1.0)),
        expires_at,
    })
}

fn malware(f: &FindingRecord) -> Option<ObjectSpec> {
    let d = &f.detail;
    let sha256 = d
        .get("sha256")
        .and_then(Value::as_str)
        .and_then(sha256_of)?;
    let verdict = d.get("verdict").and_then(Value::as_str).unwrap_or("");
    let size = d
        .get("hashes")
        .and_then(|h| h.get("size"))
        .and_then(Value::as_u64)
        .and_then(|n| i64::try_from(n).ok());
    Some(ObjectSpec {
        sha256,
        size,
        session_id: f.subject.session_id.as_deref().and_then(ident),
        source_ip: f.subject.source_ip.as_deref().and_then(host_net),
        severity: Some(f.severity),
        flagged: matches!(verdict, "malicious" | "suspicious"),
    })
}

/// Prefix of the actor-row tag carrying the cluster engine's revision of the actor. A row
/// carries at most one (the highest seen).
pub const CLUSTER_REVISION_TAG: &str = "cluster_revision:";
/// Tag of an actor or campaign row that was taken into another (`merged_into:<id>`).
pub const MERGED_INTO_TAG: &str = "merged_into:";
/// Tag of an actor row a split left without sources.
pub const RETIRED_TAG: &str = "retired";

/// Address prefix of cluster source identifiers.
const SOURCE_PREFIX: &str = "source:";
/// Session prefix of cluster source identifiers.
const SESSION_PREFIX: &str = "session:";

fn cluster(f: &FindingRecord, key: &str) -> Vec<Projection> {
    let d = &f.detail;
    let at = f.detected_at;
    let ty = d.get("type").and_then(Value::as_str).unwrap_or(&f.kind);
    let s = |field: &str| d.get(field).and_then(Value::as_str).and_then(ident);
    let list = |field: &str| -> Vec<String> {
        d.get(field)
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .filter_map(ident)
                    .take(MAX_LISTED)
                    .collect()
            })
            .unwrap_or_default()
    };
    // The engine's revision of each actor named (`actor_revisions`, added by the cluster
    // stage): tagged `cluster_revision:<n>` on the actor row (the API's expected revision).
    let revisions = d.get("actor_revisions").and_then(Value::as_object);
    let actor = |cluster: String, mut tags: Vec<String>| {
        if let Some(n) = revisions
            .and_then(|r| r.get(&cluster))
            .and_then(Value::as_u64)
        {
            tags.push(format!("{CLUSTER_REVISION_TAG}{n}"));
        }
        Projection::Actor(ActorSpec { cluster, at, tags })
    };
    let link = |actor: &str, target_kind: &'static str, target: String, relation: &str| {
        Projection::ActorLink(LinkSpec {
            actor: actor.to_owned(),
            at,
            target_kind,
            target,
            relation: relation.to_owned(),
            confidence: 1.0,
            evidence: bounded(key, MAX_TEXT),
        })
    };
    let member = |actor: &str, source: &str| {
        let (kind, target) = source_target(source);
        link(actor, kind, target, "member")
    };
    let mut out = Vec::new();
    match ty {
        "actor_created" | "actor_revived" => {
            if let Some(a) = s("actor") {
                out.push(actor(a.clone(), Vec::new()));
                for src in list("sources") {
                    out.push(member(&a, &src));
                }
                if let Some(parent) = s("split_from") {
                    out.push(actor(parent.clone(), Vec::new()));
                    out.push(link(&a, "actor", parent, "split_from"));
                }
            }
        }
        "source_joined" => {
            if let (Some(a), Some(src)) = (s("actor"), s("source")) {
                out.push(actor(a.clone(), Vec::new()));
                out.push(member(&a, &src));
            }
        }
        "actors_merged" => {
            if let Some(survivor) = s("survivor") {
                out.push(actor(survivor.clone(), Vec::new()));
                for absorbed in list("absorbed") {
                    out.push(actor(
                        absorbed.clone(),
                        vec![bounded(&format!("{MERGED_INTO_TAG}{survivor}"), MAX_IDENT)],
                    ));
                    out.push(link(&absorbed, "actor", survivor.clone(), "merged_into"));
                }
            }
        }
        "actor_split" => {
            if let Some(parent) = s("parent") {
                let retired = d
                    .get("parent_retired")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let tags = if retired {
                    vec![RETIRED_TAG.to_owned()]
                } else {
                    Vec::new()
                };
                out.push(actor(parent.clone(), tags));
                for child in list("children") {
                    out.push(actor(child.clone(), Vec::new()));
                    out.push(link(&child, "actor", parent.clone(), "split_from"));
                }
            }
        }
        "actor_review_required" => {
            if let Some(a) = s("actor") {
                out.push(actor(a, vec!["review_required".to_owned()]));
            }
        }
        "campaign_started" => {
            if let Some(name) = s("campaign") {
                let started = d
                    .get("started")
                    .and_then(Value::as_u64)
                    .and_then(|ms| i64::try_from(ms).ok())
                    .and_then(Timestamp::from_unix_millis)
                    .unwrap_or(at);
                let tags = d
                    .get("themes")
                    .and_then(Value::as_array)
                    .map(|a| a.iter().filter_map(theme_tag).take(MAX_TAGS).collect())
                    .unwrap_or_default();
                out.push(Projection::Campaign(CampaignSpec {
                    name: name.clone(),
                    status: Some(CampaignStatus::Active),
                    first_seen: started.min(at),
                    last_seen: at,
                    tags,
                }));
                for a in list("actors") {
                    out.push(actor(a.clone(), Vec::new()));
                    out.push(link(&a, "campaign", name.clone(), "participant"));
                }
            }
        }
        "campaign_actor_joined" => {
            if let (Some(name), Some(a)) = (s("campaign"), s("actor")) {
                let role = role_name(d.get("role"));
                out.push(Projection::Campaign(CampaignSpec {
                    name: name.clone(),
                    status: None,
                    first_seen: at,
                    last_seen: at,
                    tags: Vec::new(),
                }));
                out.push(actor(a.clone(), Vec::new()));
                out.push(link(&a, "campaign", name, &role));
            }
        }
        "campaign_resumed" | "campaign_ended" => {
            if let Some(name) = s("campaign") {
                let field = if ty == "campaign_resumed" {
                    "resumed_at"
                } else {
                    "last_seen"
                };
                let when = d
                    .get(field)
                    .and_then(Value::as_u64)
                    .and_then(|ms| i64::try_from(ms).ok())
                    .and_then(Timestamp::from_unix_millis)
                    .unwrap_or(at);
                out.push(Projection::Campaign(CampaignSpec {
                    name,
                    status: Some(if ty == "campaign_resumed" {
                        CampaignStatus::Active
                    } else {
                        CampaignStatus::Dormant
                    }),
                    first_seen: when,
                    last_seen: when,
                    tags: Vec::new(),
                }));
            }
        }
        _ => {}
    }
    // A campaign that was divided, or that took another one in: its members are what the
    // cluster stage says they are now.
    if matches!(ty, "campaign_split" | "campaign_ended") {
        let states = d.get("campaigns").and_then(Value::as_array);
        for c in states.into_iter().flatten().take(MAX_CAMPAIGN_STATES) {
            if c.get("merged_into").is_some() {
                let name = c.get("campaign").and_then(Value::as_str).and_then(ident);
                out.extend(name.map(Projection::CampaignAbsorbed));
            } else if let Some(state) = campaign_state(c, at, key) {
                out.push(Projection::CampaignState(Box::new(state)));
            }
        }
    }
    out
}

/// `type:value` of a campaign theme (`{"type": "vuln", "value": "CVE-…"}`), bounded.
fn theme_tag(t: &Value) -> Option<String> {
    let ty = t.get("type").and_then(Value::as_str)?;
    let value = match t.get("value") {
        Some(Value::String(s)) => s.clone(),
        Some(v) => v.to_string(),
        None => String::new(),
    };
    Some(bounded(&format!("{ty}:{value}"), MAX_IDENT))
}

/// Target kind and value of a cluster source identifier.
fn source_target(source: &str) -> (&'static str, String) {
    if let Some(ip) = source.strip_prefix(SOURCE_PREFIX) {
        ("source", ip.to_owned())
    } else if let Some(s) = source.strip_prefix(SESSION_PREFIX) {
        ("session", s.to_owned())
    } else {
        ("source", source.to_owned())
    }
}

/// `s` cut to at most `max` bytes on a character boundary, NUL removed.
pub fn bounded(s: &str, max: usize) -> String {
    let clean: String = if s.contains('\0') {
        s.replace('\0', "")
    } else {
        s.to_owned()
    };
    if clean.len() <= max {
        return clean;
    }
    let mut end = max;
    while end > 0 && !clean.is_char_boundary(end) {
        end -= 1;
    }
    clean.get(..end).unwrap_or("").to_owned()
}

/// A non-empty identifier of at most [`MAX_IDENT`] bytes without control characters.
fn ident(s: &str) -> Option<String> {
    (!s.is_empty() && s.len() <= MAX_IDENT && !s.chars().any(char::is_control))
        .then(|| s.to_owned())
}

/// The host prefix of an address.
fn host_net(s: &str) -> Option<IpNet> {
    s.trim().parse::<IpAddr>().ok().map(IpNet::from)
}

/// A SHA-256 as 64 lower-case hexadecimal digits.
fn sha256_of(s: &str) -> Option<String> {
    (s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())).then(|| s.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::records::{AlertRecord, FindingSubject, IndicatorRecord};
    use serde_json::json;

    fn ts(ms: i64) -> Timestamp {
        Timestamp::from_unix_millis(ms).unwrap()
    }

    /// The seam the dev demo hit: a file uploaded to a decoy became an artifact of size 0,
    /// because the session's file list dropped the size the farm reported.
    #[test]
    fn a_session_file_becomes_an_artifact_row_with_its_size() {
        let mut sm = crate::stages::sessionise::summary::new_summary(
            "ses_01m9z8s8qffz7s0pa2vdbc6r6t",
            ts(1_767_225_600_000),
        );
        sm.files.push(crate::records::FileRef {
            sha256: Some("5B".repeat(32)),
            name: Some("/home/alice/update.sh".into()),
            artifact_id: None,
            size: Some(180),
        });
        sm.files.push(crate::records::FileRef {
            sha256: Some("not-a-digest".into()),
            name: None,
            artifact_id: None,
            size: Some(1),
        });
        let rec = crate::records::SessionRecord {
            phase: crate::records::SessionPhase::Closed,
            summary: sm,
        };
        let p = projections(&Derived::stored("k", DerivedRecord::Session(Box::new(rec))));
        let objects: Vec<&ObjectSpec> = p
            .iter()
            .filter_map(|x| match x {
                Projection::Object(o) => Some(o),
                _ => None,
            })
            .collect();
        assert_eq!(objects.len(), 1);
        assert_eq!(objects[0].sha256, "5b".repeat(32));
        assert_eq!(objects[0].size, Some(180));
    }

    #[test]
    fn cluster_changes_become_actors_campaigns_and_links() {
        let f = FindingRecord {
            stage: "cluster".into(),
            kind: "actor_created".into(),
            severity: Severity::Low,
            detected_at: ts(1_767_225_600_000),
            subject: FindingSubject::default(),
            summary: String::new(),
            detail: json!({"seq": 1, "at": 1, "type": "actor_created", "actor": "act_000001",
                "sources": ["source:203.0.113.5", "session:ses_x"], "split_from": null,
                "cause": {"by": "evidence"}}),
        };
        let p = projections(&Derived::stored("k", DerivedRecord::Finding(f)));
        assert_eq!(p.len(), 4);
        assert!(matches!(&p[3], Projection::Finding(r) if r.record_key == "k"));
        assert!(matches!(&p[0], Projection::Actor(a) if a.cluster == "act_000001"));
        assert!(
            matches!(&p[1], Projection::ActorLink(l) if l.target_kind == "source" && l.target == "203.0.113.5")
        );
        assert!(matches!(&p[2], Projection::ActorLink(l) if l.target_kind == "session"));

        let c = FindingRecord {
            stage: "cluster".into(),
            kind: "campaign_started".into(),
            severity: Severity::Medium,
            detected_at: ts(1_767_225_600_000),
            subject: FindingSubject::default(),
            summary: String::new(),
            detail: json!({"type": "campaign_started", "campaign": "cmp_000001",
                "themes": [{"type": "vuln", "value": "CVE-2024-1"}], "actors": ["act_000001"],
                "started": 1_767_225_000_000u64}),
        };
        let p = projections(&Derived::stored("k2", DerivedRecord::Finding(c)));
        assert!(
            matches!(&p[0], Projection::Campaign(c) if c.tags == vec!["vuln:CVE-2024-1".to_owned()]
                && c.first_seen == ts(1_767_225_000_000))
        );
        assert!(matches!(&p[2], Projection::ActorLink(l) if l.relation == "participant"));
    }

    #[test]
    fn alerts_need_an_identifier_and_a_time() {
        let mut a = AlertRecord::new("r", Severity::High, "t", "d");
        assert!(projections(&Derived::stored("k", DerivedRecord::Alert(a.clone()))).is_empty());
        a.alert_id = Some("alr_x".into());
        a.first_seen = Some(ts(1000));
        a.sources = vec!["not an ip".into(), "198.51.100.7".into()];
        let p = projections(&Derived::stored("k", DerivedRecord::Alert(a)));
        let Projection::Alert(s) = &p[0] else {
            panic!("{p:?}")
        };
        assert_eq!(s.source_ip, "198.51.100.7/32".parse().ok());
        assert_eq!(s.occurrences, 1);
    }

    #[test]
    fn indicators_are_checked() {
        let mut i = IndicatorRecord {
            indicator_type: "sha256".into(),
            value: "ab".repeat(32),
            confidence: f64::NAN,
            expires_at: None,
            sessions: vec![],
        };
        let p = projections(&Derived::stored("k", DerivedRecord::Indicator(i.clone())));
        assert!(matches!(&p[0], Projection::Indicator(s) if s.confidence.is_none()));
        i.indicator_type = "drop table".into();
        assert!(projections(&Derived::stored("k", DerivedRecord::Indicator(i))).is_empty());
    }

    #[test]
    fn bounded_cuts_on_char_boundaries() {
        assert_eq!(bounded("ééé", 3), "é");
        assert_eq!(bounded("a\0b", 10), "ab");
    }
}
