//! The novelty queue on what the workers write: the novelty stage's findings (`findings`
//! table, stage `novelty`, kinds `novelty_candidate`, `novelty_reraised` and
//! `novelty_follow_up`; the engine's candidate identifier, state, score with its terms,
//! template and family in `detail`), joined with the session rows they name (protocol,
//! profile, source class), and the analysts' verdicts, which the API keeps as documents
//! (collection [`TRIAGE_COLLECTION`]).
//!
//! **Identity.** A candidate's API identifier is derived from the engine's identifier alone
//! (a SHA-256 prefix), so it is the same on every read and across restarts.
//!
//! **State.** The latest verdict decides the state, unless the engine re-raised the candidate
//! after it (a `novelty_reraised` finding newer than the verdict): then the engine's state
//! holds, as `rsh-novelty` re-opens it. Without a verdict, the engine's latest state holds.
//! Only the engine sets `new`; `confirmed_new` cannot become `broken_scanner`; a suppression
//! closes the other `new` candidates it matches (template or family, optionally the same
//! products), recorded as their own documents.
//!
//! **Revision.** The candidate's findings plus its document's revision: it grows when the
//! engine reports something new or an analyst records a verdict.
//!
//! **Verdicts for the engine.** With a [`VerdictFeed`] (the keyed document store the workers
//! share, namespace [`NOVELTY_VERDICTS_NAMESPACE`]), every verdict is also written, after the
//! API's own document, as `rsh_novelty::Verdict` (the engine's own form: candidate, analyst,
//! time in milliseconds, label, note, suppression) under the verdict's identifier, so the
//! novelty stage can apply it with `Engine::apply_verdict` (idempotent per identifier). A
//! verdict whose delivery failed is sent again at the candidate's next triage.
//!
//! **Example.** The best example is the request of the report with the highest score: with the
//! events store ([`StoreNoveltyQueue::with_events`]), its event (the finding's `event_key`) is
//! read and the request rebuilt as the novelty stage rebuilds it before scoring (HTTP request
//! head in the original header order and casing, else the line, SSH exec command, command line,
//! statement or filter), cut at [`MAX_EXAMPLE_BYTES`]. The bytes are served base64-encoded
//! with an escaped preview, never interpreted. The engine's observation count is not in the
//! findings (`count` is the number of reports).
//!
//! Lists read at most [`MAX_SCAN`] findings (newest first) and evaluate in memory.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use std::time::Duration;

use base64::Engine as _;
use bytes::Bytes;
use rsh_base::BoxFuture;
use rsh_core::ports::ActorStateStore;
use rsh_core::vocab::SourceClass;
use rsh_core::{SessionId, Timestamp};
use rsh_store::events::{
    EventStore, Filter as EvFilter, Order, SearchQuery, TimeRange, Value as EvValue,
};
use rsh_store::state::{FindingRow, SessionRow, StateStore};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::StateShared;
use super::docs::DocRepository;
use super::findings::{named, number, session_of, session_rows, stage_rows, text};
use crate::etag::etag;
use crate::ids::NoveltyCandidateId;
use crate::list::{ListQuery, PageOut};
use crate::modules::credentials::rows::select_rows;
use crate::modules::exploits::model::*;
use crate::modules::exploits::novelty::{
    CANDIDATE_KIND, NoveltyError, NoveltyQueue, TriageCommand, TriageOutcome, preview,
};
use crate::store::{Repository, StoreError, Versioned};

/// Stage name of novelty in the `findings` table.
pub const STAGE: &str = "novelty";
/// Finding kinds of the novelty stage.
pub const KINDS: &[&str] = &["novelty_candidate", "novelty_reraised", "novelty_follow_up"];
/// Most findings one request reads.
pub const MAX_SCAN: usize = 20_000;
/// Collection of the analysts' verdicts.
pub const TRIAGE_COLLECTION: &str = "novelty_triage";
/// Most candidates assembled from one scan.
const MAX_CANDIDATES: usize = 10_000;
/// Most verdicts kept per candidate (as the engine caps them).
const MAX_VERDICTS: usize = 64;
/// Most sample sources, decoys, products, terms, follow-ups and history points per candidate.
const MAX_ITEMS: usize = 32;
/// Longest engine identifier, template or text taken from a finding.
const MAX_TEXT: usize = 512;
/// Longest template text in a row, characters.
const MAX_TEMPLATE_TEXT: usize = 512;
/// Namespace of the verdicts written for the novelty engine.
pub const NOVELTY_VERDICTS_NAMESPACE: &str = "novelty_verdicts";
/// Longest example served, bytes (the novelty stage's default `max_raw_bytes`).
pub const MAX_EXAMPLE_BYTES: usize = 64 * 1024;
/// Margin around a report's time when looking up its event.
const EVENT_SKEW: Duration = Duration::from_secs(24 * 3600);
/// Longest event key looked up.
const MAX_EVENT_KEY: usize = 512;

/// Where verdicts are written for the workers' novelty engine.
pub struct VerdictFeed {
    /// Keyed documents shared with the workers.
    pub docs: Arc<dyn ActorStateStore>,
    /// Namespace ([`NOVELTY_VERDICTS_NAMESPACE`] unless the workers are configured otherwise).
    pub namespace: String,
}

/// The engine's form of an API verdict on the engine's candidate `engine_id`.
pub fn engine_verdict(engine_id: &str, v: &VerdictView) -> rsh_novelty::Verdict {
    use rsh_novelty::VerdictLabel as L;
    let label = match v.label {
        TriageLabel::Triaging => L::Triaging,
        TriageLabel::KnownVariant => L::KnownVariant { of: v.of.clone() },
        TriageLabel::BrokenScanner => L::BrokenScanner {
            tool: v.tool.clone(),
        },
        TriageLabel::ConfirmedNew => L::ConfirmedNew,
        TriageLabel::Dismissed => L::Dismissed,
    };
    rsh_novelty::Verdict {
        id: v.id.to_string(),
        candidate: engine_id.to_owned(),
        analyst: v.analyst.clone(),
        at: rsh_novelty::Millis(u64::try_from(v.at.unix_millis()).unwrap_or(0)),
        label,
        note: v.note.clone(),
        suppress: v
            .suppression
            .as_ref()
            .map(|s| rsh_novelty::SuppressionRequest {
                label: s.label.clone(),
                scope: match s.scope {
                    SuppressionScope::Template => rsh_novelty::SuppressionScope::Template,
                    SuppressionScope::Family => rsh_novelty::SuppressionScope::Family,
                },
                product_only: s.product_only,
                factor: s.factor,
            }),
    }
}

impl VerdictFeed {
    /// Writes the verdicts of `engine_id` the feed does not hold yet; the first failure is
    /// returned (the others are still attempted on the next call).
    async fn deliver(&self, engine_id: &str, verdicts: &[VerdictView]) -> Result<(), String> {
        for v in verdicts.iter().take(MAX_VERDICTS) {
            let key = v.id.to_string();
            match self.docs.get(&self.namespace, &key).await {
                Ok(Some(_)) => continue,
                Ok(None) => {}
                Err(e) => return Err(e.to_string()),
            }
            let bytes =
                serde_json::to_vec(&engine_verdict(engine_id, v)).map_err(|e| e.to_string())?;
            self.docs
                .put(&self.namespace, &key, Bytes::from(bytes), None)
                .await
                .map_err(|e| e.to_string())?;
        }
        Ok(())
    }
}

fn push_capped(out: &mut Vec<u8>, bytes: &[u8], cap: usize, truncated: &mut bool) {
    let room = cap.saturating_sub(out.len());
    if bytes.len() > room {
        *truncated = true;
    }
    out.extend_from_slice(bytes.get(..room.min(bytes.len())).unwrap_or_default());
}

/// The HTTP request head of `ev`, as the novelty stage rebuilds it.
fn http_head(ev: &rsh_core::Event, cap: usize) -> Option<(Vec<u8>, bool)> {
    let req = ev.http.as_ref().and_then(|h| h.request.as_ref());
    let rh = ev.rshoney.http.as_ref();
    let target = rh
        .and_then(|h| h.raw_target.as_deref())
        .or_else(|| ev.url.as_ref().and_then(|u| u.original.as_deref()));
    if ev.dataset() != rsh_core::Dataset::Http && req.is_none() && target.is_none() {
        return None;
    }
    let method = req.and_then(|r| r.method.as_deref()).unwrap_or("GET");
    let version = ev
        .http
        .as_ref()
        .and_then(|h| h.version.as_deref())
        .unwrap_or("1.1");
    let version = version
        .get(..5)
        .filter(|p| p.eq_ignore_ascii_case("http/"))
        .map_or(version, |_| version.get(5..).unwrap_or_default());
    let mut truncated = false;
    let mut raw = Vec::new();
    push_capped(
        &mut raw,
        format!("{method} {} HTTP/{version}\r\n", target.unwrap_or("/")).as_bytes(),
        cap,
        &mut truncated,
    );
    let mut has_ua = false;
    for h in rh
        .and_then(|h| h.request_headers.as_deref())
        .unwrap_or_default()
    {
        let name = h.name.as_deref().unwrap_or("");
        let value = h.value.as_deref().unwrap_or("");
        if name.is_empty() || name.contains(['\r', '\n', ':']) || value.contains(['\r', '\n']) {
            continue;
        }
        has_ua |= name.eq_ignore_ascii_case("user-agent");
        push_capped(
            &mut raw,
            format!("{name}: {value}\r\n").as_bytes(),
            cap,
            &mut truncated,
        );
    }
    if !has_ua
        && let Some(ua) = ev.user_agent.as_ref().and_then(|u| u.original.as_deref())
        && !ua.contains(['\r', '\n'])
    {
        push_capped(
            &mut raw,
            format!("User-Agent: {ua}\r\n").as_bytes(),
            cap,
            &mut truncated,
        );
    }
    push_capped(&mut raw, b"\r\n", cap, &mut truncated);
    Some((raw, truncated))
}

/// The request of `ev` as the novelty stage scored it (`None` for events it does not score),
/// cut at `cap` bytes, with whether it was cut.
pub fn rebuild_request(ev: &rsh_core::Event, cap: usize) -> Option<(Vec<u8>, bool)> {
    if let Some(r) = http_head(ev, cap) {
        return Some(r);
    }
    let r = &ev.rshoney;
    let text = r
        .line
        .as_ref()
        .and_then(
            |l| match (l.raw.as_deref(), l.verb.as_deref(), l.argument.as_deref()) {
                (Some(raw), _, _) => Some(raw.to_owned()),
                (None, Some(v), Some(a)) => Some(format!("{v} {a}")),
                (None, Some(v), None) => Some(v.to_owned()),
                _ => None,
            },
        )
        .or_else(|| {
            r.ssh
                .as_ref()
                .and_then(|s| s.exec.as_ref())
                .and_then(|e| e.command.clone())
        })
        .or_else(|| ev.process.as_ref().and_then(|p| p.command_line.clone()))
        .or_else(|| r.db.as_ref().and_then(|d| d.statement.clone()))
        .or_else(|| r.ldap.as_ref().and_then(|l| l.filter.clone()))?;
    let mut truncated = false;
    let mut raw = Vec::new();
    push_capped(&mut raw, text.as_bytes(), cap, &mut truncated);
    Some((raw, truncated))
}

/// What the API keeps about one candidate: the analysts' decisions.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct TriageDoc {
    /// The engine's candidate identifier.
    pub engine_id: String,
    /// State the latest decision set.
    pub state: Option<CandidateState>,
    /// When it was set.
    pub decided_at: Option<Timestamp>,
    /// Closed by another candidate's suppression rather than by its own verdict.
    #[serde(default)]
    pub auto_closed: bool,
    /// Verdicts, oldest first.
    #[serde(default)]
    pub verdicts: Vec<VerdictView>,
}

/// The API identifier of the engine's candidate `engine_id`.
pub fn candidate_id(engine_id: &str) -> Option<NoveltyCandidateId> {
    let h = Sha256::digest(format!("novelty-candidate:{engine_id}").as_bytes());
    let time: [u8; 8] = h.get(..8)?.try_into().ok()?;
    // 47 bits of the digest as the timestamp field (never above the top bit, which the
    // document identifiers use), the rest of the digest in the random bits.
    let ms = u64::from_be_bytes(time) >> 17;
    let rest: [u8; 10] = h.get(8..18)?.try_into().ok()?;
    NoveltyCandidateId::from_uuid(uuid::Builder::from_unix_timestamp_millis(ms, &rest).into_uuid())
        .ok()
}

/// One novelty finding.
struct Report {
    kind: String,
    at: Timestamp,
    engine_id: String,
    engine_state: Option<CandidateState>,
    template: String,
    family: String,
    score: f64,
    normalised: f64,
    version: u32,
    terms: Vec<ScoreTerm>,
    summary: String,
    session: Option<SessionId>,
    source: Option<String>,
    decoy: Option<String>,
    update: Value,
    event_key: Option<String>,
}

fn term_name(t: &Value) -> Option<String> {
    let s = t.get("signal")?;
    let name = match s {
        Value::String(n) => n.clone(),
        Value::Object(_) => {
            let kind = s.get("signal")?.as_str()?;
            match s.get("feature").and_then(Value::as_str) {
                Some(f) => format!("{kind}:{f}"),
                None => kind.to_owned(),
            }
        }
        _ => return None,
    };
    Some(name.chars().take(64).collect())
}

fn report_of(row: &FindingRow) -> Option<Report> {
    let d = &row.detail;
    let engine_id = text(d, "candidate", MAX_TEXT)?;
    let terms = d
        .get("terms")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .take(MAX_ITEMS)
                .filter_map(|t| {
                    Some(ScoreTerm {
                        name: term_name(t)?,
                        points: number(t, "points")?,
                        detail: number(t, "input")
                            .map(|i| format!("input {i}"))
                            .unwrap_or_default(),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    Some(Report {
        kind: row.kind.clone(),
        at: row.detected_at,
        engine_state: text(d, "candidate_state", 64).and_then(|s| named(&s)),
        template: text(d, "template", MAX_TEXT).unwrap_or_default(),
        family: text(d, "family", MAX_TEXT).unwrap_or_default(),
        score: number(d, "candidate_score")
            .or_else(|| number(d, "score"))
            .unwrap_or(0.0)
            .clamp(0.0, 100.0),
        normalised: number(d, "normalised").unwrap_or(0.0).clamp(0.0, 1.0),
        version: d
            .get("scoring_version")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(0),
        terms,
        summary: row.summary.chars().take(MAX_TEXT).collect(),
        session: session_of(row),
        source: row.source_ip.map(|i| i.to_string()),
        decoy: row.decoy_id.clone(),
        update: d.get("update").cloned().unwrap_or(Value::Null),
        event_key: row
            .event_key
            .clone()
            .filter(|k| !k.is_empty() && k.len() <= MAX_EVENT_KEY),
        engine_id,
    })
}

/// A candidate assembled from its reports (newest first) and the analysts' document.
struct Assembled {
    id: NoveltyCandidateId,
    seed: CandidateSeed,
    revision: u64,
    doc: Option<Versioned<TriageDoc>>,
    /// Event key and time of the best example (the highest-scoring report).
    example: Option<(String, Timestamp)>,
}

fn push<T: PartialEq>(v: &mut Vec<T>, x: T) {
    if v.len() < MAX_ITEMS && !v.contains(&x) {
        v.push(x);
    }
}

fn assemble(
    engine_id: &str,
    reports: &[&Report],
    sessions: &HashMap<SessionId, SessionRow>,
    doc: Option<Versioned<TriageDoc>>,
) -> Option<Assembled> {
    let id = candidate_id(engine_id)?;
    let newest = reports.first()?;
    let created = reports
        .iter()
        .rev()
        .find(|r| r.kind == "novelty_candidate")
        .unwrap_or(reports.last()?);
    let first_seen = reports.iter().map(|r| r.at).min()?;
    let last_seen = reports.iter().map(|r| r.at).max()?;
    let mut sources: BTreeSet<&str> = BTreeSet::new();
    let mut sample_sources = Vec::new();
    let mut decoys = Vec::new();
    let mut session_ids = Vec::new();
    let mut classes: BTreeMap<SourceClass, u64> = BTreeMap::new();
    let mut products: Vec<ProductVersions> = Vec::new();
    let mut protocol = None;
    let mut follow_ups = Vec::new();
    let mut history = Vec::new();
    let mut reraised = 0u32;
    let mut last_reraise: Option<Timestamp> = None;
    for r in reports {
        if let Some(s) = &r.source {
            sources.insert(s);
            push(&mut sample_sources, s.clone());
        }
        if let Some(d) = &r.decoy {
            push(&mut decoys, d.clone());
        }
        if let Some(sid) = r.session
            && session_ids.len() < 50
        {
            push(&mut session_ids, sid);
        }
        if let Some(row) = r.session.and_then(|s| sessions.get(&s)) {
            if let Some(c) = row.source_class.as_deref().and_then(named::<SourceClass>) {
                let n = classes.entry(c).or_insert(0);
                *n = n.saturating_add(1);
            }
            if protocol.is_none() {
                protocol = row.protocol.clone();
            }
            if let Some(p) = &row.profile {
                let (name, version) = p.split_once('@').unwrap_or((p.as_str(), ""));
                if let Some(x) = products.iter_mut().find(|x| x.product == name) {
                    if !version.is_empty() {
                        push(&mut x.versions, version.to_owned());
                    }
                } else if products.len() < MAX_ITEMS {
                    products.push(ProductVersions {
                        product: name.to_owned(),
                        versions: if version.is_empty() {
                            Vec::new()
                        } else {
                            vec![version.to_owned()]
                        },
                    });
                }
            }
        }
        match r.kind.as_str() {
            "novelty_reraised" => {
                reraised = reraised.saturating_add(1);
                last_reraise = last_reraise.max(Some(r.at));
            }
            "novelty_follow_up" if follow_ups.len() < MAX_ITEMS => follow_ups.push(FollowUp {
                kind: text(&r.update, "follow_up", 64).unwrap_or_else(|| "follow_up".into()),
                at: r.at,
                detail: text(&r.update, "later_observation", MAX_TEXT).unwrap_or_default(),
            }),
            _ => {}
        }
        if history.len() < MAX_ITEMS {
            history.push(ScorePoint {
                at: r.at,
                total: r.score,
                reason: r.kind.trim_start_matches("novelty_").to_owned(),
            });
        }
    }
    follow_ups.reverse();
    history.reverse();
    let engine_state = newest.engine_state.unwrap_or(CandidateState::New);
    let state = match doc.as_ref().map(|d| &d.value) {
        Some(TriageDoc {
            state: Some(s),
            decided_at,
            ..
        }) if last_reraise.is_none_or(|r| decided_at.is_some_and(|d| d >= r)) => *s,
        _ => engine_state,
    };
    let has = |name: &str| {
        newest
            .terms
            .iter()
            .any(|t| t.name == name && t.points > 0.0)
    };
    let n = |v: usize| u64::try_from(v).unwrap_or(u64::MAX);
    let revision = n(reports.len()).saturating_add(doc.as_ref().map_or(0, |d| d.revision));
    let seed = CandidateSeed {
        id: Some(id),
        engine_id: engine_id.to_owned(),
        template: newest.template.clone(),
        family: newest.family.clone(),
        template_text: newest.template.chars().take(MAX_TEMPLATE_TEXT).collect(),
        state,
        created_at: created.at,
        first_seen,
        last_seen,
        count: n(reports.len()),
        sources: n(sources.len()),
        sample_sources,
        sessions: session_ids,
        source_classes: classes
            .into_iter()
            .map(|(class, observations)| ClassCount {
                class,
                observations,
            })
            .collect(),
        products,
        decoys,
        protocol: protocol.unwrap_or_default(),
        pre_auth: has("pre_auth"),
        edge_device: has("edge_device"),
        score: NoveltyScore {
            version: newest.version,
            total: newest.score,
            normalised: newest.normalised,
            terms: newest.terms.clone(),
            explanation: newest.summary.clone(),
        },
        example_base64: String::new(),
        example_truncated: false,
        follow_ups,
        history,
        reraised,
    };
    let example = reports
        .iter()
        .filter(|r| r.kind != "novelty_follow_up")
        .filter_map(|r| r.event_key.as_ref().map(|k| (r, k)))
        .max_by(|(a, _), (b, _)| {
            a.normalised
                .total_cmp(&b.normalised)
                .then_with(|| b.at.cmp(&a.at))
        })
        .map(|(r, k)| (k.clone(), r.at));
    Some(Assembled {
        id,
        seed,
        revision: revision.max(1),
        doc,
        example,
    })
}

fn auto_closed_of(a: &Assembled) -> bool {
    a.doc.as_ref().is_some_and(|d| {
        d.value.auto_closed
            && d.value.state == Some(a.seed.state)
            && a.seed.state != CandidateState::New
    })
}

fn summary(a: &Assembled) -> CandidateSummary {
    let s = &a.seed;
    CandidateSummary {
        id: a.id,
        engine_id: s.engine_id.clone(),
        template: s.template.clone(),
        family: s.family.clone(),
        template_text: s.template_text.clone(),
        state: s.state,
        score: s.score.total,
        created_at: s.created_at,
        first_seen: s.first_seen,
        last_seen: s.last_seen,
        count: s.count,
        sources: s.sources,
        sample_sources: s.sample_sources.clone(),
        session_ids: s.sessions.clone(),
        source_classes: s.source_classes.clone(),
        products: s.products.clone(),
        decoys: s.decoys.clone(),
        protocol: s.protocol.clone(),
        pre_auth: s.pre_auth,
        edge_device: s.edge_device,
        follow_up_count: u64::try_from(s.follow_ups.len()).unwrap_or(u64::MAX),
        reraised: s.reraised,
        auto_closed: auto_closed_of(a),
        revision: a.revision,
        etag: etag(CANDIDATE_KIND, &a.id.to_string(), a.revision),
    }
}

fn detail(a: &Assembled, example: Option<(Vec<u8>, bool, bool)>) -> CandidateDetail {
    let (raw, truncated, holds_credential) = example.unwrap_or_default();
    CandidateDetail {
        summary: summary(a),
        score_breakdown: a.seed.score.clone(),
        example: ExampleView {
            raw_base64: base64::engine::general_purpose::STANDARD.encode(&raw),
            truncated,
            preview: preview(&raw),
            withheld: None,
            holds_credential,
        },
        follow_ups: a.seed.follow_ups.clone(),
        history: a.seed.history.clone(),
        verdicts: a
            .doc
            .as_ref()
            .map(|d| d.value.verdicts.clone())
            .unwrap_or_default(),
    }
}

fn suppression_matches(
    s: &SuppressionRequest,
    origin: &CandidateSeed,
    other: &CandidateSeed,
) -> bool {
    let shape = match s.scope {
        SuppressionScope::Template => other.template == origin.template,
        SuppressionScope::Family => other.family == origin.family,
    };
    let product = !s.product_only
        || other
            .products
            .iter()
            .any(|p| origin.products.iter().any(|o| o.product == p.product));
    shape && product
}

/// [`NoveltyQueue`] on the novelty stage's findings and the API's verdict documents.
pub struct StoreNoveltyQueue {
    state: Arc<dyn StateStore>,
    docs: DocRepository<TriageDoc>,
    env: Arc<dyn rsh_base::Env>,
    max_scan: usize,
    events: Option<Arc<dyn EventStore>>,
    feed: Option<VerdictFeed>,
}

impl StoreNoveltyQueue {
    /// Over the shared state; requests read at most `max_scan` findings.
    pub fn new(shared: Arc<StateShared>, max_scan: usize) -> Self {
        let capacity = shared.limits.max_collection_scan;
        Self {
            state: shared.state.clone(),
            env: shared.env.clone(),
            docs: DocRepository::new(shared, TRIAGE_COLLECTION, capacity),
            max_scan: max_scan.clamp(1, MAX_SCAN),
            events: None,
            feed: None,
        }
    }

    /// Reading the best example's event from `events`.
    pub fn with_events(mut self, events: Arc<dyn EventStore>) -> Self {
        self.events = Some(events);
        self
    }

    /// Writing every verdict for the workers' engine to `feed`.
    pub fn with_verdict_feed(mut self, feed: VerdictFeed) -> Self {
        self.feed = Some(feed);
        self
    }

    /// The rebuilt request of the best example of `a` (none without the events store, or when
    /// the event is gone or not a scored kind).
    async fn example(&self, a: &Assembled) -> Option<(Vec<u8>, bool, bool)> {
        let events = self.events.as_ref()?;
        let (key, at) = a.example.as_ref()?;
        let q = SearchQuery {
            range: TimeRange::around(*at, EVENT_SKEW, EVENT_SKEW),
            filter: EvFilter::Eq {
                column: rsh_store::events::columns::KEY_COLUMN.to_owned(),
                value: EvValue::String(key.clone()),
            },
            columns: Some(vec!["event_json".to_owned()]),
            order: Order::NewestFirst,
            limit: 1,
            after: None,
        };
        let page = match events.search(&q).await {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(error = %e, "novelty example event unavailable");
                return None;
            }
        };
        let ev = match page.rows.first()?.event() {
            Ok(ev) => ev,
            Err(e) => {
                tracing::warn!(error = %e, "novelty example event unreadable");
                return None;
            }
        };
        let holds = crate::modules::sessions::marks::event_holds_credential(&ev);
        rebuild_request(&ev, MAX_EXAMPLE_BYTES).map(|(raw, cut)| (raw, cut, holds))
    }

    /// Every candidate of the scanned findings, and whether the scan or the candidates reached
    /// their bound (there may be more).
    async fn candidates(&self) -> Result<(Vec<Assembled>, bool), StoreError> {
        let rows = stage_rows(self.state.as_ref(), STAGE, KINDS, self.max_scan).await?;
        let scanned = rows.len();
        let reports: Vec<Report> = rows.iter().filter_map(report_of).collect();
        let mut by_engine: BTreeMap<&str, Vec<&Report>> = BTreeMap::new();
        for r in &reports {
            if by_engine.len() >= MAX_CANDIDATES && !by_engine.contains_key(r.engine_id.as_str()) {
                continue;
            }
            by_engine.entry(r.engine_id.as_str()).or_default().push(r);
        }
        let ids: BTreeSet<SessionId> = reports.iter().filter_map(|r| r.session).collect();
        let sessions = session_rows(self.state.as_ref(), &ids).await?;
        let mut docs: HashMap<String, Versioned<TriageDoc>> =
            self.docs.scan(MAX_CANDIDATES).await?.into_iter().collect();
        let bounded = scanned >= self.max_scan || by_engine.len() >= MAX_CANDIDATES;
        let found = by_engine
            .iter()
            .filter_map(|(engine, reps)| {
                let id = candidate_id(engine)?;
                assemble(engine, reps, &sessions, docs.remove(&id.to_string()))
            })
            .collect();
        Ok((found, bounded))
    }

    async fn write_doc(
        &self,
        id: NoveltyCandidateId,
        current: Option<&Versioned<TriageDoc>>,
        doc: TriageDoc,
    ) -> Result<(), NoveltyError> {
        let key = id.to_string();
        let r = match current {
            Some(c) => self.docs.update(&key, c.revision, doc).await,
            None => self.docs.insert(&key, doc).await,
        };
        match r {
            Ok(_) => Ok(()),
            Err(StoreError::Conflict { .. } | StoreError::AlreadyExists) => {
                Err(NoveltyError::Stale)
            }
            Err(e) => Err(NoveltyError::Store(e)),
        }
    }
}

impl NoveltyQueue for StoreNoveltyQueue {
    fn list<'a>(
        &'a self,
        query: &'a ListQuery,
        include_closed: bool,
    ) -> BoxFuture<'a, Result<PageOut<CandidateSummary>, StoreError>> {
        Box::pin(async move {
            let (candidates, bounded) = self.candidates().await?;
            let rows = candidates
                .iter()
                .filter(|a| include_closed || a.seed.state.is_open())
                .map(|a| (a.id.to_string(), summary(a)))
                .collect();
            let mut page = select_rows(rows, query);
            if bounded {
                page.total = None;
            }
            Ok(page)
        })
    }

    fn get<'a>(
        &'a self,
        id: NoveltyCandidateId,
    ) -> BoxFuture<'a, Result<Option<CandidateDetail>, StoreError>> {
        Box::pin(async move {
            let Some(a) = self.candidates().await?.0.into_iter().find(|a| a.id == id) else {
                return Ok(None);
            };
            let example = self.example(&a).await;
            Ok(Some(detail(&a, example)))
        })
    }

    fn triage<'a>(
        &'a self,
        cmd: TriageCommand,
    ) -> BoxFuture<'a, Result<TriageOutcome, NoveltyError>> {
        Box::pin(async move {
            let now = Timestamp::now(self.env.as_ref());
            let (all, _) = self.candidates().await?;
            let rec = all
                .iter()
                .find(|a| a.id == cmd.candidate)
                .ok_or(NoveltyError::NotFound)?;
            if cmd.expect_revision.is_some_and(|r| r != rec.revision) {
                return Err(NoveltyError::Stale);
            }
            let previous = rec.seed.state;
            let next = cmd.triage.label.state();
            if previous == CandidateState::ConfirmedNew && next == CandidateState::BrokenScanner {
                return Err(NoveltyError::Conflict(
                    "a confirmed new flaw cannot become a broken scanner".into(),
                ));
            }
            let mut doc = rec
                .doc
                .as_ref()
                .map(|d| d.value.clone())
                .unwrap_or_else(|| TriageDoc {
                    engine_id: rec.seed.engine_id.clone(),
                    ..TriageDoc::default()
                });
            if doc.verdicts.len() >= MAX_VERDICTS {
                return Err(NoveltyError::Conflict(
                    "the candidate has the most verdicts allowed".into(),
                ));
            }
            let verdict = VerdictView {
                id: VerdictId::generate(self.env.as_ref()),
                analyst: cmd.analyst,
                at: now,
                label: cmd.triage.label,
                of: cmd.triage.of,
                tool: cmd.triage.tool,
                note: cmd.triage.note,
                suppression: cmd.triage.suppress,
                previous_state: previous,
            };
            doc.state = Some(next);
            doc.decided_at = Some(now);
            doc.auto_closed = false;
            doc.verdicts.push(verdict.clone());
            let delivered = doc.verdicts.clone();
            self.write_doc(rec.id, rec.doc.as_ref(), doc).await?;
            if let Some(feed) = &self.feed
                && let Err(e) = feed.deliver(&rec.seed.engine_id, &delivered).await
            {
                // Recorded in the API; sent again at the candidate's next triage.
                tracing::error!(error = %e, candidate = %rec.id, "novelty verdict not delivered to the engine");
            }
            let mut auto_closed = Vec::new();
            if let Some(s) = &verdict.suppression {
                for other in all.iter().filter(|o| {
                    o.id != rec.id
                        && o.seed.state == CandidateState::New
                        && suppression_matches(s, &rec.seed, &o.seed)
                }) {
                    let mut d = other
                        .doc
                        .as_ref()
                        .map(|d| d.value.clone())
                        .unwrap_or_else(|| TriageDoc {
                            engine_id: other.seed.engine_id.clone(),
                            ..TriageDoc::default()
                        });
                    d.state = Some(next);
                    d.decided_at = Some(now);
                    d.auto_closed = true;
                    match self.write_doc(other.id, other.doc.as_ref(), d).await {
                        Ok(()) => auto_closed.push(other.id),
                        // Changed meanwhile: left as it is, not reported as closed.
                        Err(NoveltyError::Stale) => {}
                        Err(e) => return Err(e),
                    }
                }
            }
            let after = self
                .candidates()
                .await?
                .0
                .into_iter()
                .find(|a| a.id == cmd.candidate)
                .ok_or(NoveltyError::NotFound)?;
            let example = self.example(&after).await;
            Ok(TriageOutcome {
                candidate: detail(&after, example),
                verdict,
                auto_closed,
            })
        })
    }
}
