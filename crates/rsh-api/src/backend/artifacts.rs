//! Artifacts on what the workers write: an `objects` row per captured file (kind `artifact`:
//! digest, size, session, source, severity) and the malware stage's `malware_analysis` finding
//! (`findings` table: hashes, file kind, verdict, capabilities, extracted configuration). The
//! sessions table gives the decoys and sightings.
//!
//! Lists scan at most [`MAX_SCAN`] objects (newest first), read their analyses and sessions in
//! batches, and evaluate the request in memory; one artifact reads its object row, its latest
//! analysis and at most [`MAX_SIGHTINGS`] sessions (the newest; past that bound, the first and
//! the last time it was seen are read on their own).
//!
//! Names and arrival channels come from the `rshoney.file` events (when the catalogue has the
//! events store, [`StoreArtifactCatalog::with_events`]): the names the attacker gave the file
//! (`rshoney.artifact.names`, `file.name`), how it arrived (`rshoney.artifact.origin` and `via`:
//! `upload`, through a mail service `mail_attachment`, `fetch` → `fetch_attempt`, `dropped` by
//! a command → `command_argument`), the sniffed media type (`file.mime_type`) and one sighting
//! per event. The digest of an event is its object reference's, else `file.hash.sha256`, as the
//! malware stage reads it. One artifact reads at most [`MAX_FILE_EVENTS`] events (matched on
//! `file.hash.sha256` or on its sessions); a list reads at most [`MAX_LIST_FILE_EVENTS`] rows
//! matched on `file.hash.sha256`, in batches. Events are looked for from a day before the first
//! sighting on. A list counts the sightings of each file from at most [`MAX_LIST_SESSIONS`]
//! session rows, as the page of one artifact does, and gives no total when the catalogue holds
//! more artifacts than it scans. Every value is attacker text: bounded, served as data.

use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use rsh_base::BoxFuture;
use rsh_core::event::ArtifactOrigin;
use rsh_core::ports::ObjectStore;
use rsh_core::{DecoyId, SessionId, Sha256Digest, Timestamp};
use rsh_store::events::{
    EventStore, Filter as EvFilter, Order, SearchQuery, StoredEvent, TimeRange, Value as EvValue,
};
use rsh_store::state::model::{ObjectKind, ObjectRecord};
use rsh_store::state::value::SqlValue;
use rsh_store::state::{
    Cond, Entity, FindingRow, ListQuery as StateQuery, RowFilter, RowQuery, RowSort, SessionRow,
    StateStore, StateStoreExt, TextOp, Versioned as Row,
};
use serde_json::Value;

use super::store_error;
use crate::list::{ListQuery, PageOut};
use crate::modules::artifacts::model::*;
use crate::modules::credentials::rows::select_rows;
use crate::store::{StoreError, Versioned};

/// Most objects a list scans.
pub const MAX_SCAN: usize = 2_000;
/// Most sightings (sessions) read for one artifact.
pub const MAX_SIGHTINGS: u32 = 100;
const MAX_LIST: usize = 100;
const BATCH: usize = 200;
/// Most `rshoney.file` events read for one artifact.
pub const MAX_FILE_EVENTS: usize = 500;
/// Most `rshoney.file` rows read for one list.
pub const MAX_LIST_FILE_EVENTS: usize = 20_000;
/// Most names kept per artifact.
const MAX_NAMES: usize = 50;
/// Longest name kept, bytes.
const MAX_NAME_BYTES: usize = 255;
/// Longest channel detail kept, bytes.
const MAX_DETAIL_BYTES: usize = 512;
/// Rows per events page.
const EVENT_PAGE: u32 = 500;
/// Most session rows a list reads to count sightings.
pub const MAX_LIST_SESSIONS: usize = 20_000;
/// Longest stretch of file events asked for at once, days (the store's range limit is 400
/// days by default; a shorter one it names is honoured).
const SLICE_DAYS: u64 = 365;
/// Most stretches one lookup asks for.
const MAX_SLICES: usize = 64;
/// How long after the first sighting file events are still looked for, at least: a later name
/// can come with an event that no session or object record dates.
const LOOKAHEAD: Duration = Duration::from_secs(2 * 365 * 86_400);
/// Margin around the sightings when reading their file events.
const EVENT_SKEW: Duration = Duration::from_secs(24 * 3600);
const DATASET_COLUMN: &str = "event_dataset";
const FILE_SHA_COLUMN: &str = "file_hash_sha256";
const SESSION_COLUMN: &str = "rshoney_session_id";
const EVENT_COLUMN: &str = "event_json";
/// Mail services: an upload through them is a message received by a mail decoy.
const MAIL_VIA: &[&str] = &[
    "smtp",
    "smtps",
    "submission",
    "lmtp",
    "imap",
    "imaps",
    "pop3",
    "pop3s",
];

fn s(v: &Value, k: &str) -> Option<String> {
    v.get(k)
        .and_then(Value::as_str)
        .filter(|x| !x.is_empty())
        .map(str::to_owned)
}

fn strings(v: &Value, k: &str) -> Vec<String> {
    v.get(k)
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .take(MAX_LIST)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn layer(v: &Value) -> u32 {
    v.get("layer")
        .and_then(Value::as_u64)
        .and_then(|l| u32::try_from(l).ok())
        .unwrap_or(0)
}

fn parsed<T: std::str::FromStr>(v: &Value, k: &str) -> Option<T> {
    v.get(k)
        .and_then(Value::as_str)
        .and_then(|x| x.parse().ok())
}

fn items(v: &Value, k: &str) -> Vec<Value> {
    v.get(k)
        .and_then(Value::as_array)
        .map(|a| a.iter().take(MAX_LIST).cloned().collect())
        .unwrap_or_default()
}

/// `script:sh`, `elf`, `pe`… from the analysis' file kind.
fn file_type(d: &Value) -> String {
    let k = d.get("file_kind").cloned().unwrap_or(Value::Null);
    match (
        s(&k, "class"),
        s(&k, "interpreter").or_else(|| s(&k, "format")),
    ) {
        (Some(c), Some(i)) => format!("{c}:{i}"),
        (Some(c), None) => c,
        _ => "unknown".to_owned(),
    }
}

/// The static analysis of a `malware_analysis` finding detail.
fn analysis_of(d: &Value) -> ArtifactAnalysis {
    let analyser = d.get("analyser").cloned().unwrap_or(Value::Null);
    let cfg = d.get("configuration").cloned().unwrap_or(Value::Null);
    ArtifactAnalysis {
        analyser: format!(
            "{} {}",
            s(&analyser, "name").unwrap_or_default(),
            s(&analyser, "version").unwrap_or_default()
        )
        .trim()
        .to_owned(),
        rules_version: s(&analyser, "rules_version").unwrap_or_default(),
        layers: Vec::new(),
        indicators: Vec::new(),
        credentials: items(&cfg, "credentials")
            .iter()
            .map(|c| ArtifactCredential {
                rule: s(c, "rule").unwrap_or_default(),
                context: s(c, "context").unwrap_or_default(),
                username: s(c, "username"),
                secret_kind: s(c, "secret_kind").unwrap_or_else(|| "unknown".into()),
                layer: layer(c),
            })
            .collect(),
        persistence: items(&cfg, "persistence")
            .iter()
            .map(|p| ArtifactPersistence {
                kind: s(p, "kind").unwrap_or_default(),
                rule: s(p, "rule").unwrap_or_default(),
                target: s(p, "target"),
                layer: layer(p),
            })
            .collect(),
        next_stages: items(&cfg, "next_stages")
            .iter()
            .map(|n| ArtifactNextStage {
                url: s(n, "url").unwrap_or_default(),
                fetcher: s(n, "fetcher").unwrap_or_default(),
                saved_to: s(n, "saved_to"),
                made_executable: n
                    .get("made_executable")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                executed: n.get("executed").and_then(Value::as_bool).unwrap_or(false),
                layer: layer(n),
            })
            .collect(),
        capabilities: items(d, "capability_hits")
            .iter()
            .filter_map(|c| {
                Some(ArtifactCapability {
                    tag: s(c, "tag")?,
                    rule: s(c, "rule").unwrap_or_default(),
                    layer: layer(c),
                    confidence: parsed(c, "confidence").unwrap_or(Confidence::Low),
                })
            })
            .collect(),
        signatures: items(d, "signatures")
            .iter()
            .map(|g| ArtifactSignature {
                engine: s(g, "engine").unwrap_or_default(),
                rule: s(g, "rule").unwrap_or_default(),
                family: s(g, "family"),
                tags: strings(g, "tags"),
                layer: layer(g),
            })
            .collect(),
        family: d.get("family").and_then(|f| {
            Some(ArtifactFamily {
                family: s(f, "family").or_else(|| f.as_str().map(str::to_owned))?,
                method: parsed(f, "method").unwrap_or(FamilyMethod::Signature),
                confidence: parsed(f, "confidence").unwrap_or(Confidence::Low),
                layer: layer(f),
                score: f
                    .get("score")
                    .and_then(Value::as_f64)
                    .filter(|x| x.is_finite()),
                reason: s(f, "reason").unwrap_or_default(),
            })
        }),
        findings: items(d, "findings")
            .iter()
            .map(|f| ArtifactFinding {
                layer: layer(f),
                severity: parsed(f, "severity").unwrap_or(FindingSeverity::Info),
                code: s(f, "code").unwrap_or_default(),
                message: s(f, "message").unwrap_or_default(),
            })
            .collect(),
        limits_hit: strings(d, "limits_hit"),
    }
}

/// What one `rshoney.file` event says about a sample.
#[derive(Clone, Debug)]
struct FileSeen {
    sha256: String,
    at: Timestamp,
    names: Vec<String>,
    channel: ArrivalKind,
    detail: Option<String>,
    mime: Option<String>,
    session: Option<SessionId>,
    decoy: Option<DecoyId>,
    source_ip: Option<IpAddr>,
}

/// `text` cut at `max` bytes on a character boundary, control characters removed.
fn bounded_text(text: &str, max: usize) -> Option<String> {
    let clean: String = text.chars().filter(|c| !c.is_control()).collect();
    let t = clean.trim();
    if t.is_empty() {
        return None;
    }
    let mut end = t.len().min(max);
    while end > 0 && !t.is_char_boundary(end) {
        end -= 1;
    }
    t.get(..end).map(str::to_owned)
}

fn hex64(s: &str) -> Option<String> {
    let t = s.trim();
    (t.len() == 64 && t.bytes().all(|b| b.is_ascii_hexdigit())).then(|| t.to_ascii_lowercase())
}

/// Where the file events of a file first seen at `from` and last at `to` lie: everything from
/// just before the first sighting, since events that carry the digest come after the content
/// was seen.
fn window(from: Timestamp, to: Timestamp) -> TimeRange {
    let (from, to) = if from <= to { (from, to) } else { (to, from) };
    let from = from.checked_sub(EVENT_SKEW).unwrap_or(from);
    let to = to.checked_add(EVENT_SKEW).unwrap_or(to);
    let ahead = from.checked_add(LOOKAHEAD).unwrap_or(to);
    TimeRange::new(from, to.max(ahead))
}

/// The sessions that carried a file.
#[derive(Default)]
struct Carried {
    /// The newest, at most [`MAX_SIGHTINGS`].
    newest: Vec<SessionRow>,
    /// The first start and the last activity of any of them.
    first: Option<Timestamp>,
    last: Option<Timestamp>,
}

/// The arrival channel of an artifact event.
fn channel_of(origin: Option<ArtifactOrigin>, via: Option<&str>) -> ArrivalKind {
    let mail = via.is_some_and(|v| MAIL_VIA.iter().any(|m| v.eq_ignore_ascii_case(m)));
    match origin {
        Some(ArtifactOrigin::Upload) if mail => ArrivalKind::MailAttachment,
        Some(ArtifactOrigin::Upload) => ArrivalKind::Upload,
        Some(ArtifactOrigin::Fetch) => ArrivalKind::FetchAttempt,
        Some(ArtifactOrigin::Dropped) => ArrivalKind::CommandArgument,
        _ => ArrivalKind::Other,
    }
}

/// The sample sighting of a `rshoney.file` event (`None` without a usable digest).
fn file_seen(ev: &rsh_core::Event) -> Option<FileSeen> {
    let file = ev.file.as_ref();
    let art = ev.rshoney.artifact.as_ref();
    let sha256 = art
        .and_then(|a| a.object.as_ref())
        .and_then(|o| o.sha256.as_deref())
        .and_then(hex64)
        .or_else(|| {
            file.and_then(|f| f.hash.as_ref())
                .and_then(|h| h.sha256.as_deref())
                .and_then(hex64)
        })?;
    let mut names: Vec<String> = Vec::new();
    let claimed = art
        .and_then(|a| a.names.as_ref())
        .into_iter()
        .flatten()
        .chain(file.and_then(|f| f.name.as_ref()));
    for n in claimed.take(MAX_NAMES) {
        if let Some(n) = bounded_text(n, MAX_NAME_BYTES)
            && !names.contains(&n)
        {
            names.push(n);
        }
    }
    let via = art.and_then(|a| a.via.as_deref());
    let origin = art.and_then(|a| a.origin);
    let url = art.and_then(|a| a.source_url.as_deref());
    let detail = match origin {
        Some(ArtifactOrigin::Fetch) => url.or(via),
        _ => via.or(url),
    }
    .and_then(|d| bounded_text(d, MAX_DETAIL_BYTES));
    Some(FileSeen {
        sha256,
        at: ev.timestamp,
        names,
        channel: channel_of(origin, via),
        detail,
        mime: file
            .and_then(|f| f.mime_type.as_deref())
            .and_then(|m| bounded_text(m, 128)),
        session: ev
            .rshoney
            .session
            .as_ref()
            .and_then(|s| s.id.as_deref())
            .and_then(|s| s.parse().ok()),
        decoy: ev
            .rshoney
            .decoy
            .as_ref()
            .and_then(|d| d.id.as_deref())
            .and_then(|d| d.parse().ok()),
        source_ip: ev.source.as_ref().and_then(|s| s.ip),
    })
}

/// The parsed rows of a page (rows whose document does not parse are skipped and logged).
fn seen_rows(rows: &[StoredEvent]) -> impl Iterator<Item = FileSeen> + '_ {
    rows.iter().filter_map(|row| match row.event() {
        Ok(ev) => file_seen(&ev),
        Err(e) => {
            tracing::warn!(key = %row.key, error = %e, "stored file event skipped");
            None
        }
    })
}

/// Names, channels and media type of `files` folded into `a`.
fn apply_files(a: &mut Artifact, files: &[FileSeen]) {
    for f in files {
        for n in &f.names {
            if a.names.len() < MAX_NAMES && !a.names.contains(n) {
                a.names.push(n.clone());
            }
        }
        if !a.channels.contains(&f.channel) {
            a.channels.push(f.channel);
        }
        if a.mime.is_none() {
            a.mime.clone_from(&f.mime);
        }
    }
}

/// The first and last sighting, widened by what the newest sessions do not show.
fn widen(a: &mut Artifact, first: Option<Timestamp>, last: Option<Timestamp>) {
    if let Some(t) = first {
        a.first_seen = a.first_seen.min(t);
    }
    if let Some(t) = last {
        a.last_seen = a.last_seen.max(t);
    }
}

/// What one artifact is made of.
struct Parts {
    object: Row<ObjectRecord>,
    analysis: Option<FindingRow>,
    sessions: Vec<SessionRow>,
    held: bool,
    files: Vec<FileSeen>,
}

fn artifact_of(p: &Parts) -> Option<StoredArtifact> {
    let o = &p.object.record;
    let sha256: Sha256Digest = o.sha256.parse().ok()?;
    let d = p.analysis.as_ref().map(|f| &f.detail);
    let hashes = d
        .and_then(|d| d.get("hashes"))
        .cloned()
        .unwrap_or(Value::Null);
    let mut source_ips: BTreeSet<IpAddr> = p.sessions.iter().filter_map(|s| s.source_ip).collect();
    source_ips.extend(o.source_ip.map(|n| n.addr()));
    let decoys: BTreeSet<DecoyId> = p
        .sessions
        .iter()
        .filter_map(|s| s.decoy_id.as_deref().and_then(|d| d.parse().ok()))
        .collect();
    let first_seen = p
        .sessions
        .iter()
        .map(|s| s.started_at)
        .min()
        .unwrap_or(p.object.meta.created_at);
    let last_seen = p
        .sessions
        .iter()
        .map(|s| s.last_seen)
        .max()
        .unwrap_or(p.object.meta.updated_at)
        .max(first_seen);
    let analysis = d.map(analysis_of);
    let mut artifact = Artifact {
        sha256,
        sha1: s(&hashes, "sha1").unwrap_or_default(),
        md5: s(&hashes, "md5").unwrap_or_default(),
        size: u64::try_from(o.size).unwrap_or(0),
        tlsh: s(&hashes, "tlsh"),
        file_type: d.map(file_type).unwrap_or_else(|| "unknown".to_owned()),
        mime: None,
        names: Vec::new(),
        family: analysis
            .as_ref()
            .and_then(|a| a.family.as_ref().map(|f| f.family.clone())),
        family_confidence: analysis
            .as_ref()
            .and_then(|a| a.family.as_ref().map(|f| f.confidence)),
        capabilities: d.map(|d| strings(d, "capabilities")).unwrap_or_default(),
        detonation: DetonationState::NotSubmitted,
        verdict: d.and_then(|d| parsed(d, "verdict")),
        first_seen,
        last_seen,
        sightings: u64::try_from(p.sessions.len().max(1)).unwrap_or(1),
        decoys: decoys.into_iter().take(MAX_LIST).collect(),
        source_ips: source_ips.into_iter().take(MAX_LIST).collect(),
        channels: Vec::new(),
        tags: Vec::new(),
        sample_held: p.held,
    };
    apply_files(&mut artifact, &p.files);
    let mut files: Vec<&FileSeen> = p.files.iter().collect();
    files.sort_by_key(|f| std::cmp::Reverse(f.at));
    let mut recent_sightings: Vec<ArtifactSighting> = files
        .iter()
        .take(MAX_LIST)
        .map(|f| ArtifactSighting {
            observed_at: f.at,
            channel: f.channel,
            channel_detail: f.detail.clone(),
            session_id: f.session,
            decoy_id: f.decoy,
            source_ip: f.source_ip,
            original_name: f.names.first().cloned(),
            parent_sha256: None,
        })
        .collect();
    let covered: BTreeSet<SessionId> = p.files.iter().filter_map(|f| f.session).collect();
    let room = MAX_LIST.saturating_sub(recent_sightings.len());
    recent_sightings.extend(
        p.sessions
            .iter()
            .filter(|s| !covered.contains(&s.id))
            .take(room)
            .map(|s| ArtifactSighting {
                observed_at: s.started_at,
                channel: ArrivalKind::Other,
                channel_detail: s.protocol.clone(),
                session_id: Some(s.id),
                decoy_id: s.decoy_id.as_deref().and_then(|d| d.parse().ok()),
                source_ip: s.source_ip,
                original_name: None,
                parent_sha256: None,
            }),
    );
    Some(StoredArtifact {
        artifact,
        analysis,
        sandbox: None,
        recent_sightings,
    })
}

/// [`ArtifactCatalog`] on the `objects`, `findings` and `sessions` tables, and the
/// `rshoney.file` events when it has the events store.
pub struct StoreArtifactCatalog {
    state: Arc<dyn StateStore>,
    bucket: Arc<dyn ObjectStore>,
    events: Option<Arc<dyn EventStore>>,
    max_scan: usize,
}

impl StoreArtifactCatalog {
    /// Over `state`; `bucket` says whether the bytes are held. Lists scan at most `max_scan`
    /// objects (capped at [`MAX_SCAN`]).
    pub fn new(state: Arc<dyn StateStore>, bucket: Arc<dyn ObjectStore>, max_scan: usize) -> Self {
        Self {
            state,
            bucket,
            events: None,
            max_scan: max_scan.clamp(1, MAX_SCAN),
        }
    }

    /// Reading names, channels and sightings from the `rshoney.file` events of `events`.
    pub fn with_events(mut self, events: Arc<dyn EventStore>) -> Self {
        self.events = Some(events);
        self
    }

    /// Every `rshoney.file` row matching `filter` in `range` (newest first), at most `budget`;
    /// none without the events store. An events error is logged and reads as no rows (the
    /// rows of the state store still answer). A long range is asked for in stretches the store
    /// takes.
    async fn file_events(
        &self,
        range: TimeRange,
        filter: EvFilter,
        budget: usize,
    ) -> Vec<FileSeen> {
        let Some(events) = &self.events else {
            return Vec::new();
        };
        let filter = EvFilter::And {
            filters: vec![
                EvFilter::Eq {
                    column: DATASET_COLUMN.to_owned(),
                    value: EvValue::String(rsh_core::event::Dataset::File.as_str().to_owned()),
                },
                filter,
            ],
        };
        let mut out = Vec::new();
        let mut read = 0usize;
        let mut slice = Duration::from_secs(SLICE_DAYS * 86_400);
        let mut to = range.to;
        let mut after = None;
        let mut slices = 0usize;
        while to > range.from && slices < MAX_SLICES {
            let from = to
                .checked_sub(slice)
                .map_or(range.from, |f| f.max(range.from));
            let q = SearchQuery {
                range: TimeRange::new(from, to),
                filter: filter.clone(),
                columns: Some(vec![EVENT_COLUMN.to_owned()]),
                order: Order::NewestFirst,
                limit: EVENT_PAGE,
                after: after.take(),
            };
            let page = match events.search(&q).await {
                Ok(p) => p,
                // The store takes shorter ranges than asked: ask by its limit.
                Err(rsh_store::StoreError::LimitExceeded { limit, .. })
                    if limit > 0 && Duration::from_secs(limit.saturating_mul(86_400)) < slice =>
                {
                    slice = Duration::from_secs(limit.saturating_mul(86_400));
                    continue;
                }
                Err(e) => {
                    tracing::warn!(error = %e, "file events unavailable for artifacts");
                    return out;
                }
            };
            read = read.saturating_add(page.rows.len());
            out.extend(seen_rows(&page.rows));
            if read >= budget {
                out.truncate(budget);
                return out;
            }
            match page.next {
                Some(c) if !page.rows.is_empty() => after = Some(c),
                _ => {
                    to = from;
                    slices = slices.saturating_add(1);
                }
            }
        }
        out
    }

    /// The file events of one artifact: those naming its digest, and those of its sessions
    /// that name it through their object reference.
    async fn files_of(
        &self,
        sha256: &str,
        sessions: &[SessionRow],
        from: Timestamp,
        to: Timestamp,
    ) -> Vec<FileSeen> {
        let mut any = vec![EvFilter::Eq {
            column: FILE_SHA_COLUMN.to_owned(),
            value: EvValue::String(sha256.to_owned()),
        }];
        if !sessions.is_empty() {
            any.push(EvFilter::In {
                column: SESSION_COLUMN.to_owned(),
                values: sessions
                    .iter()
                    .take(usize::try_from(MAX_SIGHTINGS).unwrap_or(100))
                    .map(|s| EvValue::String(s.id.to_string()))
                    .collect(),
            });
        }
        let range = window(from, to);
        self.file_events(range, EvFilter::Or { filters: any }, MAX_FILE_EVENTS)
            .await
            .into_iter()
            .filter(|f| f.sha256 == sha256)
            .collect()
    }

    /// The file events of the digests of a list, by digest (matched on `file.hash.sha256`).
    async fn files_of_list(
        &self,
        digests: &BTreeSet<String>,
        from: Timestamp,
        to: Timestamp,
    ) -> HashMap<String, Vec<FileSeen>> {
        let mut out: HashMap<String, Vec<FileSeen>> = HashMap::new();
        if self.events.is_none() || digests.is_empty() {
            return out;
        }
        let range = window(from, to);
        let all: Vec<&String> = digests.iter().collect();
        let mut budget = MAX_LIST_FILE_EVENTS;
        for chunk in all.chunks(BATCH) {
            if budget == 0 {
                break;
            }
            let filter = EvFilter::In {
                column: FILE_SHA_COLUMN.to_owned(),
                values: chunk
                    .iter()
                    .map(|d| EvValue::String((*d).clone()))
                    .collect(),
            };
            let files = self.file_events(range, filter, budget).await;
            budget = budget.saturating_sub(files.len().max(1));
            for f in files {
                if digests.contains(&f.sha256) {
                    out.entry(f.sha256.clone()).or_default().push(f);
                }
            }
        }
        out
    }

    fn by_digest(sha256: &str) -> StateQuery {
        StateQuery::new(1)
            .when(Cond::Eq(
                "kind".into(),
                SqlValue::Text(ObjectKind::Artifact.as_str().to_owned()),
            ))
            .when(Cond::Eq("sha256".into(), SqlValue::Text(sha256.to_owned())))
    }

    /// The latest `malware_analysis` finding of each digest (bounded scan, newest first).
    async fn analyses(
        &self,
        digests: &BTreeSet<String>,
    ) -> Result<HashMap<String, FindingRow>, StoreError> {
        let mut out = HashMap::new();
        for sha in digests {
            if let Some(f) = self.analysis(sha).await? {
                out.insert(sha.clone(), f);
            }
        }
        Ok(out)
    }

    async fn analysis(&self, sha256: &str) -> Result<Option<FindingRow>, StoreError> {
        let mut q = RowQuery::new(1);
        q.filter = RowFilter::and([
            RowFilter::Cond(Cond::Eq("stage".into(), SqlValue::Text("malware".into()))),
            RowFilter::Cond(Cond::Eq(
                "kind".into(),
                SqlValue::Text("malware_analysis".into()),
            )),
            RowFilter::text("record_key", TextOp::Prefix, format!("malware:{sha256}:")),
        ]);
        q.sort = vec![RowSort::new("detected_at", true)];
        let page = self
            .state
            .query_rows(FindingRow::TABLE, &q)
            .await
            .map_err(store_error)?;
        page.rows
            .first()
            .map(|r| {
                let id = rsh_core::ids::Id::from_uuid(r.id)
                    .map_err(|e| StoreError::Unavailable(format!("finding id: {e}")))?;
                FindingRow::from_row(id, r.values.clone())
                    .map_err(|e| StoreError::Unavailable(format!("finding row: {e}")))
            })
            .transpose()
    }

    async fn sessions(
        &self,
        ids: &BTreeSet<SessionId>,
    ) -> Result<HashMap<SessionId, SessionRow>, StoreError> {
        let mut out = HashMap::new();
        let ids: Vec<SessionId> = ids.iter().copied().collect();
        for chunk in ids.chunks(BATCH) {
            let q = StateQuery::new(u32::try_from(chunk.len()).unwrap_or(1).max(1)).when(Cond::In(
                "id".into(),
                chunk.iter().map(|i| SqlValue::Uuid(i.uuid())).collect(),
            ));
            for v in self
                .state
                .list::<SessionRow>(&q)
                .await
                .map_err(store_error)?
                .items
            {
                out.insert(v.record.id, v.record);
            }
        }
        Ok(out)
    }

    /// Sessions that carried `sha256` (newest first), at most [`MAX_SIGHTINGS`].
    async fn sightings(&self, sha256: &str) -> Result<Vec<SessionRow>, StoreError> {
        let newest = RowSort::new("started_at", true);
        self.naming(sha256, newest, MAX_SIGHTINGS).await
    }

    /// The first and the last time any session carried `sha256`. The sightings read for an
    /// artifact are the newest ones: past their bound they say neither, and a question
    /// asked of the events "between the sightings" would miss the older sessions.
    async fn seen_between(
        &self,
        sha256: &str,
    ) -> Result<(Option<Timestamp>, Option<Timestamp>), StoreError> {
        let first = self.naming(sha256, RowSort::new("started_at", false), 1);
        let first = first.await?.first().map(|s| s.started_at);
        let last = self.naming(sha256, RowSort::new("last_seen", true), 1);
        let last = last.await?.first().map(|s| s.last_seen);
        Ok((first, last))
    }

    async fn naming(
        &self,
        sha256: &str,
        sort: RowSort,
        limit: u32,
    ) -> Result<Vec<SessionRow>, StoreError> {
        let mut q = RowQuery::new(limit);
        q.filter = RowFilter::text("file_digests", TextOp::Equals, sha256);
        q.sort = vec![sort];
        let page = self
            .state
            .query_rows(SessionRow::TABLE, &q)
            .await
            .map_err(store_error)?;
        page.rows
            .iter()
            .map(|r| {
                let id = SessionId::from_uuid(r.id)
                    .map_err(|e| StoreError::Unavailable(format!("session id: {e}")))?;
                SessionRow::from_row(id, r.values.clone())
                    .map_err(|e| StoreError::Unavailable(format!("session row: {e}")))
            })
            .collect()
    }

    /// The sessions that carried each of `digests`, read newest first, at most
    /// [`MAX_LIST_SESSIONS`] in all.
    async fn carried(
        &self,
        digests: &BTreeSet<String>,
    ) -> Result<HashMap<String, Carried>, StoreError> {
        let mut out: HashMap<String, Carried> = HashMap::new();
        let all: Vec<&String> = digests.iter().collect();
        let mut read = 0usize;
        let page_size = self.state.limits().max_list_rows.min(500);
        for chunk in all.chunks(BATCH) {
            let wanted: BTreeSet<&str> = chunk.iter().map(|d| d.as_str()).collect();
            let mut q = RowQuery::new(page_size);
            q.filter = RowFilter::Or(
                chunk
                    .iter()
                    .map(|d| RowFilter::text("file_digests", TextOp::Equals, d.as_str()))
                    .collect(),
            );
            q.sort = vec![RowSort::new("started_at", true)];
            loop {
                if read >= MAX_LIST_SESSIONS {
                    tracing::warn!("artifact list: not every session was counted");
                    return Ok(out);
                }
                let page = self
                    .state
                    .query_rows(SessionRow::TABLE, &q)
                    .await
                    .map_err(store_error)?;
                read = read.saturating_add(page.rows.len());
                for r in &page.rows {
                    let id = SessionId::from_uuid(r.id)
                        .map_err(|e| StoreError::Unavailable(format!("session id: {e}")))?;
                    let row = SessionRow::from_row(id, r.values.clone())
                        .map_err(|e| StoreError::Unavailable(format!("session row: {e}")))?;
                    let named: BTreeSet<&str> = row
                        .file_digests
                        .iter()
                        .filter_map(|d| wanted.get(d.to_ascii_lowercase().as_str()).copied())
                        .collect();
                    for d in named {
                        let c = out.entry(d.to_owned()).or_default();
                        c.first = c.first.into_iter().chain([row.started_at]).min();
                        c.last = c.last.into_iter().chain([row.last_seen]).max();
                        if c.newest.len() < MAX_SIGHTINGS as usize {
                            c.newest.push(row.clone());
                        }
                    }
                }
                match page.next {
                    Some(c) if !page.rows.is_empty() => q.after = Some(c),
                    _ => break,
                }
            }
        }
        Ok(out)
    }

    async fn held(&self, sha256: &str) -> bool {
        match sha256.parse::<Sha256Digest>() {
            Ok(d) => self.bucket.exists(&d).await.unwrap_or(false),
            Err(_) => false,
        }
    }
}

impl ArtifactCatalog for StoreArtifactCatalog {
    fn search<'a>(
        &'a self,
        query: &'a ListQuery,
    ) -> BoxFuture<'a, Result<PageOut<Artifact>, StoreError>> {
        Box::pin(async move {
            let mut objects = Vec::new();
            let mut q = StateQuery::new(u32::try_from(self.max_scan.min(1_000)).unwrap_or(1_000))
                .when(Cond::Eq(
                    "kind".into(),
                    SqlValue::Text(ObjectKind::Artifact.as_str().to_owned()),
                ));
            q.descending = true;
            // Whether objects beyond the scan exist, which the total then does not count.
            let mut more = false;
            while objects.len() < self.max_scan {
                let page = self
                    .state
                    .list::<ObjectRecord>(&q)
                    .await
                    .map_err(store_error)?;
                let n = page.items.len();
                objects.extend(page.items);
                match page.next {
                    Some(after) if n > 0 => {
                        q.after = Some(after);
                        more = objects.len() >= self.max_scan;
                    }
                    _ => break,
                }
            }
            more |= objects.len() > self.max_scan;
            objects.truncate(self.max_scan);
            let digests: BTreeSet<String> =
                objects.iter().map(|o| o.record.sha256.clone()).collect();
            let analyses = self.analyses(&digests).await?;
            let session_ids: BTreeSet<SessionId> = objects
                .iter()
                .filter_map(|o| o.record.session_id.as_deref().and_then(|s| s.parse().ok()))
                .collect();
            let sessions = self.sessions(&session_ids).await?;
            let mut carried = self.carried(&digests).await?;
            let from = objects
                .iter()
                .map(|o| o.meta.created_at)
                .chain(carried.values().filter_map(|c| c.first))
                .min();
            let to = objects
                .iter()
                .map(|o| o.meta.updated_at)
                .chain(carried.values().filter_map(|c| c.last))
                .max();
            let mut files = match (from, to) {
                (Some(from), Some(to)) => self.files_of_list(&digests, from, to).await,
                _ => HashMap::new(),
            };
            let mut rows = Vec::with_capacity(objects.len());
            for o in objects {
                let sha = o.record.sha256.clone();
                let c = carried.remove(&sha).unwrap_or_default();
                let (first, last) = (c.first, c.last);
                let mut sess = c.newest;
                // The session on the object record, as the page of the artifact counts it.
                if let Some(own) = o
                    .record
                    .session_id
                    .as_deref()
                    .and_then(|s| s.parse::<SessionId>().ok())
                    .and_then(|i| sessions.get(&i))
                    && !sess.iter().any(|s| s.id == own.id)
                {
                    sess.push(own.clone());
                }
                let held = self.held(&sha).await;
                let first = first.map(|f| f.min(o.meta.created_at));
                let parts = Parts {
                    analysis: analyses.get(&sha).cloned(),
                    object: o,
                    sessions: sess,
                    held,
                    files: files.remove(&sha).unwrap_or_default(),
                };
                if let Some(mut a) = artifact_of(&parts) {
                    widen(&mut a.artifact, first, last);
                    rows.push((sha, a.artifact));
                }
            }
            let mut page = select_rows(rows, query);
            if more {
                page.total = None;
            }
            Ok(page)
        })
    }

    fn get<'a>(
        &'a self,
        sha256: &'a Sha256Digest,
    ) -> BoxFuture<'a, Result<Option<Versioned<StoredArtifact>>, StoreError>> {
        Box::pin(async move {
            let hex = sha256.to_hex();
            let Some(object) = self
                .state
                .list::<ObjectRecord>(&Self::by_digest(&hex))
                .await
                .map_err(store_error)?
                .items
                .into_iter()
                .next()
            else {
                return Ok(None);
            };
            let analysis = self.analysis(&hex).await?;
            let mut sessions = self.sightings(&hex).await?;
            let (oldest, last) = if sessions.len() < MAX_SIGHTINGS as usize {
                (None, None)
            } else {
                self.seen_between(&hex).await?
            };
            // A file held is a file seen, whatever the sessions list of it.
            let first = oldest
                .into_iter()
                .chain([object.meta.created_at])
                .min()
                .unwrap_or(object.meta.created_at);
            if let Some(sid) = object
                .record
                .session_id
                .as_deref()
                .and_then(|s| s.parse::<SessionId>().ok())
                && !sessions.iter().any(|s| s.id == sid)
                && let Some(s) = self
                    .state
                    .get::<SessionRow>(sid)
                    .await
                    .map_err(store_error)?
            {
                sessions.push(s.record);
            }
            let revision = u64::try_from(object.meta.revision)
                .unwrap_or(0)
                .saturating_add(u64::from(analysis.is_some()));
            let held = self.held(&hex).await;
            let from = sessions
                .iter()
                .map(|s| s.started_at)
                .chain([first])
                .min()
                .unwrap_or(first);
            let to = sessions
                .iter()
                .map(|s| s.last_seen)
                .chain([object.meta.updated_at])
                .chain(last)
                .max()
                .unwrap_or(object.meta.updated_at);
            let files = self.files_of(&hex, &sessions, from, to).await;
            let parts = Parts {
                object,
                analysis,
                sessions,
                held,
                files,
            };
            Ok(artifact_of(&parts).map(|mut value| {
                widen(&mut value.artifact, Some(first), last);
                Versioned { revision, value }
            }))
        })
    }
}
