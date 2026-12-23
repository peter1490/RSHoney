//! Session actions (docs/05 §2.3 "Actions"): replay in the lab, draft a detection rule, open a
//! case, block the source, watch, end the session, hand it over to a twin.
//!
//! The route admits anyone who holds one of the permissions below; each action then needs its
//! own permission of the matrix (docs/05 §4):
//!
//! | Action | Permission | Effect through |
//! |---|---|---|
//! | `replay_in_lab` | `deception.manage` or `cases.write` | [`LabReplayQueue`] (`rsh-lab`) |
//! | `draft_rule` | `detection.write` | the detection module's drafts |
//! | `open_case` | `cases.write` | [`CaseOpener`] (cases) |
//! | `block_source` | `feeds.publish` | guard rails, then [`BlockingFeed`] (`rsh-publish`) |
//! | `watch` | `data.read` | a pin of the live module |
//! | `end_session` | `killswitch.trigger` | a session kill switch (the signed kill list), and [`SessionControl`] when configured |
//! | `hand_over_to_twin` | `deception.manage` + the decoy's approved twin policy | [`SessionControl`] (`rsh-twin`) |
//!
//! Blocking goes through guard rails that the caller cannot override: built-in protected
//! ranges (private, loopback, link-local, documentation, multicast, reserved…) and the fleet's
//! own decoy addresses are refused as `protected`; addresses of the allow-list (known scanners,
//! operator entries) as `allow_listed`. An entry is always one address, carries a reason and
//! expires (7 days by default, 90 at most); the session must show an exploit stage of at least
//! `trigger`. The order and the codes follow `rsh_publish::FeedCompiler`.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::response::{IntoResponse, Response};
use http::StatusCode;
use parking_lot::Mutex;
use rsh_base::BoxFuture;
use rsh_core::event::Event;
use rsh_core::fleet::Decoy;
use rsh_core::{AttackStage, CaseId, SessionId, Sha256Digest, Timestamp, TransactionId};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::SessionAction;
use super::model::{SessionRecord, SessionStore, TransactionRecord};
use crate::app::{ApiJson, ApiPath, Ctx};
use crate::audit::AuditEvent;
use crate::authz::Permission;
use crate::error::{ApiError, ErrorCode};
use crate::ids::{FeedEntryId, LabReplayId, PinId, RuleDraftId};
use crate::inventory::LAB_REPLAY;
use crate::macros::api_enum;
use crate::modules::cases::{cover, shield};
use crate::modules::detection::drafts::{DraftFormat, DraftSource, DraftSpec, create_draft};
use crate::modules::detection::routing::{Cidr, KnownScanner, cidr_contains, parse_cidr};
use crate::modules::fleet::model::{KillSwitch, KillSwitchScope, KillSwitchState};
use crate::modules::fleet::state::{self, EngageKillSwitch};
use crate::modules::live::pins::{Pin, PinNotifier, PinTargetKind, create_pin};
use crate::modules::profiles::lab::model::{LabPresence, LabRequest, MAX_JOB_REQUESTS};
use crate::modules::shared::Stored;
use crate::modules::sharing::guard::{Canon, allow_match, allow_unreadable};
use crate::modules::sharing::model::AllowEntry;
use crate::store::Repository;

/// Default lifetime of a blocking entry.
pub const DEFAULT_BLOCK_TTL: Duration = Duration::from_secs(7 * 86_400);
/// Longest lifetime of a blocking entry.
pub const MAX_BLOCK_TTL: Duration = Duration::from_secs(90 * 86_400);
/// Lowest exploit stage that qualifies a source for blocking (the `FeedCompiler` default).
pub const MIN_BLOCKING_STAGE: AttackStage = AttackStage::Trigger;
/// Most decoys and allow-list entries scanned per check.
pub const MAX_GUARD_SCAN: usize = 100_000;
/// Most transactions named in a lab replay.
pub const MAX_REPLAY_TRANSACTIONS: usize = 1000;

/// Options of an action; each action accepts only the fields listed for it.
#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SessionActionBody {
    /// Why (1–500 characters). Required by `block_source`, `end_session` and
    /// `hand_over_to_twin`; accepted by every action.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// `draft_rule`: rule language (default `sigma`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<DraftFormat>,
    /// `draft_rule` (rule name) or `open_case` (case title), 1–200 characters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// `block_source`: lifetime of the entry in seconds (default 7 days, at most 90 days).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_seconds: Option<u64>,
    /// `replay_in_lab`: transactions to replay (default: all, at most 1000).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transactions: Option<Vec<TransactionId>>,
    /// `watch`: note on the pin (at most 500 characters).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

api_enum! {
    /// Where an action stands.
    pub enum ActionStatus {
        /// Done.
        Done => "done",
        /// Queued; the effect follows.
        Queued => "queued",
    }
}

/// A transaction the lab is not given.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct RefusedReplay {
    /// Transaction.
    pub transaction: TransactionId,
    /// Why its request cannot be replayed.
    pub reason: String,
}

/// The digest of the whole request of an event, as the client sent it: the only thing the lab
/// replays. The body alone is not a request.
pub(super) fn whole_request(event: &Event) -> Result<Sha256Digest, String> {
    let extra = event.rshoney.capture.as_ref().map(|c| &c.extra);
    let get = |k: &str| extra.and_then(|e| e.get(k));
    let Some(sha) = get("request_sha256")
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<Sha256Digest>().ok())
    else {
        let why = get("request_not_kept")
            .or_else(|| get("request_body_not_kept"))
            .and_then(Value::as_str)
            .and_then(|w| match w {
                "limit" => Some("it was past the recording's limit"),
                "budget" => Some("the sensor had no room to store it"),
                "storage" => Some("the storage failed"),
                "stopped" => Some("the session was stopped before it was stored"),
                _ => None,
            });
        return Err(match why {
            Some(why) => format!("no complete request was kept: {why}"),
            None => "no complete request was kept".into(),
        });
    };
    match get("request_form").and_then(Value::as_str) {
        Some("exact") => {}
        Some("rebuilt") => {
            return Err(
                "the kept request was rebuilt (HTTP/2 has no such bytes on the wire): \
                        it is not the client's request"
                    .into(),
            );
        }
        _ => return Err("the kept request is not marked as the client's exact bytes".into()),
    }
    if get("request_truncated").and_then(Value::as_bool) != Some(false) {
        return Err(
            "the kept request is truncated: a replay would not be the client's request".into(),
        );
    }
    Ok(sha)
}

/// The result of an action.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct SessionActionResult {
    /// Action.
    pub action: SessionAction,
    /// Session.
    pub session: SessionId,
    /// Where it stands.
    pub status: ActionStatus,
    /// `replay_in_lab`: the queued replay.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lab_replay: Option<LabReplayId>,
    /// `replay_in_lab`: whether a lab worker is there to take it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lab: Option<LabPresence>,
    /// `replay_in_lab`: chosen transactions that are not replayed, each with why. When none
    /// can be replayed the call is refused instead (`conflict`, the detail gives the reason).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub refused: Vec<RefusedReplay>,
    /// `draft_rule`: the draft (see `getRuleDraft`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub draft: Option<RuleDraftId>,
    /// `open_case`: the case.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub case_id: Option<CaseId>,
    /// `block_source`: the entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub feed_entry: Option<BlockEntry>,
    /// `watch`: the pin (see `getPin`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pin: Option<PinId>,
    /// `end_session`: the session kill switch (`getKillSwitch` shows which nodes applied it);
    /// `hand_over_to_twin`: the control command reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
}

impl SessionActionResult {
    fn new(action: SessionAction, session: SessionId, status: ActionStatus) -> Self {
        Self {
            action,
            session,
            status,
            lab_replay: None,
            lab: None,
            refused: Vec::new(),
            draft: None,
            case_id: None,
            feed_entry: None,
            pin: None,
            command: None,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Ports
// ---------------------------------------------------------------------------------------------

/// A lab replay request (mirrors the replay job of `rsh-lab`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct LabReplayRequest {
    /// Identifier.
    pub id: LabReplayId,
    /// Session to replay.
    pub session: SessionId,
    /// Decoy that recorded it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decoy_id: Option<String>,
    /// Profile `name@version` it was answered with.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    /// Transactions to replay (empty: all).
    #[serde(default)]
    pub transactions: Vec<TransactionId>,
    /// Who asked.
    pub requested_by: String,
    /// When.
    pub requested_at: Timestamp,
    /// Why.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The requests recorded for those transactions, for the lab to read by digest.
    #[serde(default)]
    pub requests: Vec<LabRequest>,
}

/// Queue of lab replays (production: `rsh-lab`, which replays against the reference system
/// inside the lab network only).
pub trait LabReplayQueue: Send + Sync + 'static {
    /// Queues a replay.
    fn enqueue(&self, req: LabReplayRequest) -> BoxFuture<'_, Result<(), String>>;
    /// Replays of `session` still waiting in the queue, oldest first, at most `max` (a queue
    /// that cannot list them answers none: the lab evidence then shows recorded results only).
    fn for_session(
        &self,
        session: SessionId,
        max: usize,
    ) -> BoxFuture<'_, Result<Vec<LabReplayRequest>, String>> {
        let _ = (session, max);
        Box::pin(async { Ok(Vec::new()) })
    }
    /// Whether a queued replay would be taken by anything. `false` refuses the request.
    fn available(&self) -> BoxFuture<'_, Result<bool, String>> {
        Box::pin(async { Ok(true) })
    }
    /// When a lab worker last called; `None`: never, or this queue cannot say.
    fn worker_last_seen(&self) -> BoxFuture<'_, Result<Option<Timestamp>, String>> {
        Box::pin(async { Ok(None) })
    }
}

/// In-memory [`LabReplayQueue`] (bounded).
#[derive(Default)]
pub struct MemoryLabReplayQueue {
    /// Queued replays, in order.
    pub queued: Mutex<Vec<LabReplayRequest>>,
}

impl LabReplayQueue for MemoryLabReplayQueue {
    fn enqueue(&self, req: LabReplayRequest) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            let mut q = self.queued.lock();
            if q.len() >= 10_000 {
                return Err("lab replay queue full".into());
            }
            q.push(req);
            Ok(())
        })
    }

    fn for_session(
        &self,
        session: SessionId,
        max: usize,
    ) -> BoxFuture<'_, Result<Vec<LabReplayRequest>, String>> {
        Box::pin(async move {
            Ok(self
                .queued
                .lock()
                .iter()
                .filter(|r| r.session == session)
                .take(max)
                .cloned()
                .collect())
        })
    }
}

/// A case to open from a session.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CaseOpenRequest {
    /// Title.
    pub title: String,
    /// Session attached as the first evidence.
    pub session: SessionId,
    /// Who opens it.
    pub opened_by: String,
    /// When.
    pub at: Timestamp,
    /// Why.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Opens cases (production: the cases module's store or the external case tool).
pub trait CaseOpener: Send + Sync + 'static {
    /// Opens a case and returns its identifier.
    fn open(&self, req: CaseOpenRequest, id: CaseId) -> BoxFuture<'_, Result<CaseId, String>>;
}

/// [`CaseOpener`] over the cases module's [`CaseDirectory`]: the case is stored with the
/// session as its first item (the default).
pub struct DirectoryCaseOpener {
    directory: Arc<dyn crate::modules::cases::CaseDirectory>,
}

impl DirectoryCaseOpener {
    /// An opener over `directory`.
    pub fn new(directory: Arc<dyn crate::modules::cases::CaseDirectory>) -> Self {
        Self { directory }
    }
}

impl CaseOpener for DirectoryCaseOpener {
    fn open(&self, req: CaseOpenRequest, id: CaseId) -> BoxFuture<'_, Result<CaseId, String>> {
        Box::pin(async move {
            self.directory
                .create(crate::modules::cases::OpenCase {
                    id,
                    title: req.title,
                    description: req.reason,
                    item: Some((
                        crate::modules::cases::model::CaseItemKind::Session,
                        req.session.to_string(),
                    )),
                    by: req.opened_by,
                    at: req.at,
                })
                .await
        })
    }
}

/// In-memory [`CaseOpener`] (bounded).
#[derive(Default)]
pub struct MemoryCaseOpener {
    /// Cases opened, in order.
    pub opened: Mutex<Vec<(CaseId, CaseOpenRequest)>>,
}

impl CaseOpener for MemoryCaseOpener {
    fn open(&self, req: CaseOpenRequest, id: CaseId) -> BoxFuture<'_, Result<CaseId, String>> {
        Box::pin(async move {
            let mut o = self.opened.lock();
            if o.len() >= 100_000 {
                return Err("case store full".into());
            }
            o.push((id, req));
            Ok(id)
        })
    }
}

/// An entry of the blocking feed (mirrors `rsh_publish::FeedEntry` for one address).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct BlockEntry {
    /// Identifier.
    pub id: FeedEntryId,
    /// Address blocked (always a single address).
    pub address: IpAddr,
    /// First added.
    pub first_seen: Timestamp,
    /// Last confirmed.
    pub last_seen: Timestamp,
    /// Expiry.
    pub expires_at: Timestamp,
    /// Why.
    pub reason: String,
    /// Sessions that justify it (at most 20 kept).
    pub sessions: Vec<SessionId>,
    /// Furthest exploit stage seen.
    pub stage: AttackStage,
    /// Who added it.
    pub added_by: String,
}

/// Why the feed refused an entry (codes of `rsh_publish::RejectionReason::code`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockRefusal {
    /// Code (`protected`, `allow_listed`, `insufficient_evidence`, `cap_exceeded`…).
    pub code: String,
    /// Explanation (no attacker text).
    pub message: String,
}

/// The blocking feed (production: the sharing module's publication engine over
/// `rsh_publish::FeedCompiler`, which applies its own guard rails again).
pub trait BlockingFeed: Send + Sync + 'static {
    /// Adds or extends an entry; refusals carry a guard-rail code.
    fn add(
        &self,
        entry: BlockEntry,
    ) -> BoxFuture<'_, Result<Result<BlockEntry, BlockRefusal>, String>>;
}

/// Confidence of an address an analyst blocks from a session with an exploit stage of at least
/// `trigger` (assumed; the publication engine keeps the highest of merged candidates).
pub const OPERATOR_BLOCK_CONFIDENCE: u8 = 90;

/// [`BlockingFeed`] over the sharing module (the default): the address goes to the oldest
/// active internal blocking feed that carries addresses, through the publication engine, which
/// runs its guard rails again (protected ranges, allow-list, evidence, caps). Without such a
/// feed the entry is refused with `no_feed`.
pub struct PublicationBlockingFeed {
    feeds: Arc<dyn Repository<crate::modules::sharing::model::Feed>>,
    engine: Arc<dyn crate::modules::sharing::ports::PublicationEngine>,
    env: Arc<dyn rsh_base::Env>,
}

impl PublicationBlockingFeed {
    /// A feed over the sharing module's `feeds` and `engine`.
    pub fn new(
        feeds: Arc<dyn Repository<crate::modules::sharing::model::Feed>>,
        engine: Arc<dyn crate::modules::sharing::ports::PublicationEngine>,
        env: Arc<dyn rsh_base::Env>,
    ) -> Self {
        Self { feeds, engine, env }
    }
}

impl BlockingFeed for PublicationBlockingFeed {
    fn add(
        &self,
        entry: BlockEntry,
    ) -> BoxFuture<'_, Result<Result<BlockEntry, BlockRefusal>, String>> {
        use crate::modules::sharing::model::{
            Audience, Candidate, EvidenceRef, ExploitStage, FeedPurpose, FeedSourceClass,
            Indicator, IndicatorKind, PublicationState,
        };
        Box::pin(async move {
            let now = Timestamp::now(self.env.as_ref());
            let feeds = self
                .feeds
                .scan(MAX_GUARD_SCAN)
                .await
                .map_err(|e| e.to_string())?;
            let feed = feeds
                .into_iter()
                .map(|(_, v)| v.value)
                .filter(|f| {
                    f.purpose == FeedPurpose::Blocking
                        && f.audience == Audience::Internal
                        && f.effective_publication(now) == PublicationState::Active
                        && f.kinds.contains(&IndicatorKind::Address)
                })
                .min_by(|a, b| (a.created_at, a.id).cmp(&(b.created_at, b.id)));
            let Some(feed) = feed else {
                return Ok(Err(BlockRefusal {
                    code: "no_feed".into(),
                    message: "no active internal blocking feed carries addresses; create one \
                              in sharing"
                        .into(),
                }));
            };
            let stage = entry.stage.as_str().parse::<ExploitStage>().ok();
            let candidate = Candidate {
                indicator: Indicator {
                    kind: IndicatorKind::Address,
                    value: entry.address.to_string(),
                    algorithm: None,
                    method: None,
                },
                confidence: OPERATOR_BLOCK_CONFIDENCE,
                first_seen: entry.first_seen,
                last_seen: entry.last_seen,
                expires: Some(entry.expires_at),
                source_class: FeedSourceClass::Unknown,
                tags: BTreeSet::new(),
                evidence: entry
                    .sessions
                    .iter()
                    .map(|s| EvidenceRef {
                        session_id: s.to_string(),
                        observed_at: entry.last_seen,
                        stage,
                        honey_credential: false,
                        vulns: Vec::new(),
                    })
                    .collect(),
            };
            let report = self
                .engine
                .publish(
                    &feed,
                    std::slice::from_ref(&candidate),
                    &entry.added_by,
                    now,
                )
                .await?;
            if let Some(r) = report.rejected.first() {
                return Ok(Err(BlockRefusal {
                    code: r.reason.as_str().to_owned(),
                    message: r.detail.clone(),
                }));
            }
            if report.accepted.is_empty() {
                return Err("the publication engine neither accepted nor refused".into());
            }
            Ok(Ok(entry))
        })
    }
}

/// In-memory [`BlockingFeed`]: merges by address (latest expiry wins), caps the entry count.
pub struct MemoryBlockingFeed {
    /// Entries.
    pub entries: Mutex<Vec<BlockEntry>>,
    cap: usize,
}

impl MemoryBlockingFeed {
    /// A feed of at most `cap` entries.
    pub fn new(cap: usize) -> Self {
        Self {
            entries: Mutex::new(Vec::new()),
            cap,
        }
    }
}

impl Default for MemoryBlockingFeed {
    fn default() -> Self {
        Self::new(100_000)
    }
}

impl BlockingFeed for MemoryBlockingFeed {
    fn add(
        &self,
        entry: BlockEntry,
    ) -> BoxFuture<'_, Result<Result<BlockEntry, BlockRefusal>, String>> {
        Box::pin(async move {
            let mut all = self.entries.lock();
            if let Some(e) = all.iter_mut().find(|e| e.address == entry.address) {
                e.last_seen = entry.last_seen;
                e.expires_at = e.expires_at.max(entry.expires_at);
                e.stage = e.stage.max(entry.stage);
                for s in entry.sessions {
                    if e.sessions.len() < 20 && !e.sessions.contains(&s) {
                        e.sessions.push(s);
                    }
                }
                return Ok(Ok(e.clone()));
            }
            if all.len() >= self.cap {
                return Ok(Err(BlockRefusal {
                    code: "cap_exceeded".into(),
                    message: "the feed holds its maximum number of entries".into(),
                }));
            }
            all.push(entry.clone());
            Ok(Ok(entry))
        })
    }
}

/// Why an address is on the allow-list.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AllowHit {
    /// List (`known_scanner`, `allow_list`).
    pub list: String,
    /// Entry identifier.
    pub reference: String,
    /// Entry name.
    pub name: String,
    /// The entry cannot be read: it might cover the address, so it is not blocked.
    #[serde(default)]
    pub unreadable: bool,
}

/// Addresses never to block: the sharing module's allow-list (its `network` entries) plus the
/// detection module's known scanners.
pub trait AllowList: Send + Sync + 'static {
    /// The entry covering `ip` at `now`, if any.
    fn lookup(&self, ip: IpAddr, now: Timestamp)
    -> BoxFuture<'_, Result<Option<AllowHit>, String>>;
}

/// Default [`AllowList`]: the sharing module's allow-list (the one `createAllowEntry` writes and
/// the publication guard rails read), the detection module's known scanners, and entries added
/// in process with [`MemoryAllowList::allow`].
pub struct MemoryAllowList {
    scanners: Arc<dyn Repository<Stored<KnownScanner>>>,
    shared: Option<Arc<dyn Repository<AllowEntry>>>,
    /// In-process entries: network, reference, name.
    pub entries: Mutex<Vec<(Cidr, String, String)>>,
}

impl MemoryAllowList {
    /// An allow-list over `scanners` and in-process entries only.
    pub fn new(scanners: Arc<dyn Repository<Stored<KnownScanner>>>) -> Self {
        Self {
            scanners,
            shared: None,
            entries: Mutex::new(Vec::new()),
        }
    }

    /// An allow-list over `scanners` and the sharing module's allow-list `shared`.
    pub fn with_shared(
        scanners: Arc<dyn Repository<Stored<KnownScanner>>>,
        shared: Arc<dyn Repository<AllowEntry>>,
    ) -> Self {
        Self {
            scanners,
            shared: Some(shared),
            entries: Mutex::new(Vec::new()),
        }
    }

    /// Adds an operator entry (`network` in CIDR notation); false when it does not parse.
    pub fn allow(&self, network: &str, reference: &str, name: &str) -> bool {
        let Some(net) = parse_cidr(network) else {
            return false;
        };
        let mut e = self.entries.lock();
        if e.len() >= MAX_GUARD_SCAN {
            return false;
        }
        e.push((net, reference.to_owned(), name.to_owned()));
        true
    }
}

impl AllowList for MemoryAllowList {
    fn lookup(
        &self,
        ip: IpAddr,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<Option<AllowHit>, String>> {
        Box::pin(async move {
            if let Some((_, r, n)) = self
                .entries
                .lock()
                .iter()
                .find(|(net, _, _)| cidr_contains(*net, ip))
            {
                return Ok(Some(AllowHit {
                    list: "allow_list".into(),
                    reference: r.clone(),
                    name: n.clone(),
                    unreadable: false,
                }));
            }
            // The entries are read as the workers read them, by the feed guard's own two
            // questions; one that cannot be read refuses what it might cover.
            let canon = Canon::Address(ip.to_canonical());
            if let Some(shared) = &self.shared {
                let entries: Vec<AllowEntry> = shared
                    .scan(MAX_GUARD_SCAN)
                    .await
                    .map_err(|e| e.to_string())?
                    .into_iter()
                    .map(|(_, v)| v.value)
                    .collect();
                let hit = allow_match(&canon, &entries)
                    .map(|e| (e, false))
                    .or_else(|| allow_unreadable(&canon, &entries).map(|e| (e, true)));
                if let Some((e, unreadable)) = hit {
                    return Ok(Some(AllowHit {
                        list: "allow_list".into(),
                        reference: e.id.to_string(),
                        name: if e.note.is_empty() {
                            e.category.as_str().to_owned()
                        } else {
                            crate::error::clip(&e.note, 200)
                        },
                        unreadable,
                    }));
                }
            }
            let scanners = self
                .scanners
                .scan(MAX_GUARD_SCAN)
                .await
                .map_err(|e| e.to_string())?;
            let mut unreadable = None;
            for (key, v) in scanners {
                let s = &v.value.spec;
                if s.expires_at.is_some_and(|e| e <= now) {
                    continue;
                }
                if s.parsed().into_iter().any(|net| cidr_contains(net, ip)) {
                    return Ok(Some(AllowHit {
                        list: "known_scanner".into(),
                        reference: key,
                        name: s.name.clone(),
                        unreadable: false,
                    }));
                }
                if unreadable.is_none() && s.unreadable() {
                    unreadable = Some(AllowHit {
                        list: "known_scanner".into(),
                        reference: key,
                        name: s.name.clone(),
                        unreadable: true,
                    });
                }
            }
            Ok(unreadable)
        })
    }
}

/// A control command on a running session (mirrors the farm and sensor control messages).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ControlCommand {
    /// Session.
    pub session: SessionId,
    /// Decoy serving it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decoy_id: Option<String>,
    /// Twin pool (hand-over only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub twin_pool: Option<String>,
    /// Longest twin session, seconds (hand-over only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_session_seconds: Option<u64>,
    /// Who.
    pub requested_by: String,
    /// When.
    pub at: Timestamp,
    /// Why.
    pub reason: String,
}

/// Outcome of a control command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ControlOutcome {
    /// Sent; the reference identifies the command.
    Sent(String),
    /// The session is not running any more (or was already handed over).
    NotLive,
}

/// Control of running sessions (production: farm and sensor control channel; `rsh-twin`
/// for hand-over).
pub trait SessionControl: Send + Sync + 'static {
    /// Ends a session.
    fn end(&self, cmd: ControlCommand) -> BoxFuture<'_, Result<ControlOutcome, String>>;
    /// Hands a session over to a high-interaction twin.
    fn hand_over(&self, cmd: ControlCommand) -> BoxFuture<'_, Result<ControlOutcome, String>>;
}

/// In-memory [`SessionControl`]: every session is running until it is ended or handed over
/// through this port.
#[derive(Default)]
pub struct MemorySessionControl {
    closed: Mutex<BTreeSet<SessionId>>,
    /// Commands sent, in order (`end` or `hand_over`).
    pub sent: Mutex<Vec<(String, ControlCommand)>>,
}

impl MemorySessionControl {
    fn send(&self, verb: &str, cmd: ControlCommand) -> Result<ControlOutcome, String> {
        let mut closed = self.closed.lock();
        if closed.contains(&cmd.session) {
            return Ok(ControlOutcome::NotLive);
        }
        let mut sent = self.sent.lock();
        if sent.len() >= 100_000 {
            return Err("control channel full".into());
        }
        closed.insert(cmd.session);
        let reference = format!("{verb}-{}", sent.len().saturating_add(1));
        sent.push((verb.to_owned(), cmd));
        Ok(ControlOutcome::Sent(reference))
    }
}

impl SessionControl for MemorySessionControl {
    fn end(&self, cmd: ControlCommand) -> BoxFuture<'_, Result<ControlOutcome, String>> {
        Box::pin(async move { self.send("end", cmd) })
    }
    fn hand_over(&self, cmd: ControlCommand) -> BoxFuture<'_, Result<ControlOutcome, String>> {
        Box::pin(async move { self.send("hand_over", cmd) })
    }
}

// ---------------------------------------------------------------------------------------------
// Guard rails
// ---------------------------------------------------------------------------------------------

/// Built-in protected ranges (the list of `rsh_publish`): never published, whatever the
/// evidence.
const PROTECTED: &[(&str, &str)] = &[
    ("0.0.0.0/8", "this network"),
    ("10.0.0.0/8", "private"),
    ("100.64.0.0/10", "shared address space"),
    ("127.0.0.0/8", "loopback"),
    ("169.254.0.0/16", "link-local"),
    ("172.16.0.0/12", "private"),
    ("192.0.0.0/24", "protocol assignments"),
    ("192.0.2.0/24", "documentation"),
    ("192.168.0.0/16", "private"),
    ("198.18.0.0/15", "benchmarking"),
    ("198.51.100.0/24", "documentation"),
    ("203.0.113.0/24", "documentation"),
    ("224.0.0.0/4", "multicast"),
    ("240.0.0.0/4", "reserved"),
    ("::/128", "unspecified"),
    ("::1/128", "loopback"),
    ("64:ff9b::/96", "translation"),
    ("64:ff9b:1::/48", "translation"),
    ("100::/64", "discard"),
    ("2001:db8::/32", "documentation"),
    ("3fff::/20", "documentation"),
    ("fc00::/7", "unique local"),
    ("fe80::/10", "link-local"),
    ("fec0::/10", "site-local"),
    ("ff00::/8", "multicast"),
];

/// The protected category of `ip`, if any (built-in ranges only).
pub fn protected_range(ip: IpAddr) -> Option<&'static str> {
    let ip = ip.to_canonical();
    PROTECTED
        .iter()
        .find(|(net, _)| parse_cidr(net).is_some_and(|n| cidr_contains(n, ip)))
        .map(|(_, what)| *what)
}

fn refused(code: &str, message: impl Into<String>) -> ApiError {
    ApiError::new(ErrorCode::PolicyViolation).detail(format!("{code}: {}", message.into()))
}

/// Checks that `ip` may be blocked: built-in protected ranges, the fleet's own decoy
/// addresses, then the allow-list. Protection always wins.
pub async fn guard_block(ctx: &Ctx, ip: IpAddr) -> Result<(), ApiError> {
    let ip = ip.to_canonical();
    if let Some(what) = protected_range(ip) {
        return Err(refused(
            "protected",
            format!("{what} addresses are never blocked"),
        ));
    }
    let decoys = ctx.port::<dyn Repository<Stored<Decoy>>>()?;
    let own = decoys.scan(MAX_GUARD_SCAN).await?;
    if own.iter().any(|(_, v)| {
        v.value
            .spec
            .addresses
            .iter()
            .any(|a| a.to_canonical() == ip)
    }) {
        return Err(refused(
            "protected",
            "the address belongs to a decoy of this platform",
        ));
    }
    let hit = ctx
        .port::<dyn AllowList>()?
        .lookup(ip, ctx.now())
        .await
        .map_err(port_down)?;
    if let Some(h) = hit {
        let list = h.list.replace('_', " ");
        return Err(refused(
            "allow_listed",
            if h.unreadable {
                format!(
                    "the {list} entry {} cannot be read: no address it might cover is blocked",
                    h.reference
                )
            } else {
                format!("the address is on the {list} ({})", h.reference)
            },
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Handler
// ---------------------------------------------------------------------------------------------

fn port_down(e: String) -> ApiError {
    tracing::warn!(error = %e, "session action port failed");
    ApiError::unavailable()
}

fn text(
    field: &str,
    v: Option<&String>,
    max: usize,
    required: bool,
) -> Result<Option<String>, ApiError> {
    match v {
        None if required => Err(ApiError::invalid_field(field, "required for this action")),
        None => Ok(None),
        Some(s) => {
            let t = s.trim();
            if t.is_empty() || t.chars().count() > max || t.chars().any(char::is_control) {
                return Err(ApiError::invalid_field(
                    field,
                    format!("1 to {max} characters, no control characters"),
                ));
            }
            Ok(Some(t.to_owned()))
        }
    }
}

/// Refuses the options that `action` does not take.
fn only(action: SessionAction, body: &SessionActionBody, allowed: &[&str]) -> Result<(), ApiError> {
    let given = [
        ("format", body.format.is_some()),
        ("title", body.title.is_some()),
        ("ttl_seconds", body.ttl_seconds.is_some()),
        ("transactions", body.transactions.is_some()),
        ("note", body.note.is_some()),
    ];
    for (name, set) in given {
        if set && !allowed.contains(&name) {
            return Err(ApiError::invalid_field(
                name,
                format!("not an option of `{}`", action.as_str()),
            ));
        }
    }
    Ok(())
}

/// The permission an action needs beyond the route's.
async fn authorise(ctx: &Ctx, action: SessionAction) -> Result<(), ApiError> {
    match action {
        SessionAction::ReplayInLab => {
            if ctx.require(Permission::DeceptionManage).await.is_err() {
                ctx.require(Permission::CasesWrite).await?;
            }
        }
        SessionAction::DraftRule => {
            ctx.require(Permission::DetectionWrite).await?;
        }
        SessionAction::OpenCase => {
            ctx.require(Permission::CasesWrite).await?;
        }
        SessionAction::BlockSource => {
            ctx.require(Permission::FeedsPublish).await?;
        }
        SessionAction::Watch => {
            ctx.require(Permission::Read).await?;
        }
        SessionAction::EndSession => {
            ctx.require(Permission::KillSwitch).await?;
        }
        SessionAction::HandOverToTwin => {
            ctx.require(Permission::DeceptionManage).await?;
        }
    }
    Ok(())
}

async fn session(ctx: &Ctx, id: SessionId) -> Result<SessionRecord, ApiError> {
    Ok(ctx
        .port::<dyn SessionStore>()?
        .get(id, MAX_REPLAY_TRANSACTIONS)
        .await?
        .ok_or_else(|| ApiError::not_found("session"))?
        .0)
}

fn audit_for(action: SessionAction, id: SessionId, detail: serde_json::Value) -> AuditEvent {
    AuditEvent::object("session", id)
        .action(&format!("sessions.action.{}", action.as_str()))
        .detail(detail)
}

/// `POST /api/v1/sessions/{id}/actions/{action}`.
pub(super) async fn run(
    ctx: Ctx,
    ApiPath((id, action)): ApiPath<(SessionId, SessionAction)>,
    ApiJson(body): ApiJson<SessionActionBody>,
) -> Result<Response, ApiError> {
    authorise(&ctx, action).await?;
    let result = match action {
        SessionAction::ReplayInLab => replay_in_lab(&ctx, id, &body).await?,
        SessionAction::DraftRule => draft_rule(&ctx, id, &body).await?,
        SessionAction::OpenCase => open_case(&ctx, id, &body).await?,
        SessionAction::BlockSource => block_source(&ctx, id, &body).await?,
        SessionAction::Watch => watch(&ctx, id, &body).await?,
        SessionAction::EndSession | SessionAction::HandOverToTwin => {
            control(&ctx, id, action, &body).await?
        }
    };
    Ok((StatusCode::ACCEPTED, axum::Json(result)).into_response())
}

async fn replay_in_lab(
    ctx: &Ctx,
    id: SessionId,
    body: &SessionActionBody,
) -> Result<SessionActionResult, ApiError> {
    let action = SessionAction::ReplayInLab;
    only(action, body, &["transactions"])?;
    let reason = text("reason", body.reason.as_ref(), 500, false)?;
    let rec = session(ctx, id).await?;
    let transactions = body.transactions.clone().unwrap_or_default();
    if transactions.len() > MAX_REPLAY_TRANSACTIONS {
        return Err(ApiError::invalid_field("transactions", "at most 1000"));
    }
    if let Some(t) = transactions
        .iter()
        .find(|t| !rec.transactions.iter().any(|r| r.id == **t))
    {
        return Err(ApiError::invalid_field(
            "transactions",
            format!("{t} is not a transaction of this session"),
        ));
    }
    let (requests, refused) = lab_requests(&rec, &transactions);
    let req = LabReplayRequest {
        id: LabReplayId::generate(ctx.env()),
        session: id,
        decoy_id: rec.summary.decoy_id.clone(),
        profile: rec.summary.profile.clone(),
        transactions,
        requested_by: ctx.principal().id.clone(),
        requested_at: ctx.now(),
        reason,
        requests,
    };
    let queue = ctx.port::<dyn LabReplayQueue>()?;
    if !queue.available().await.map_err(port_down)? {
        return Err(ApiError::not_configured(LAB_REPLAY));
    }
    // Nothing to send: say why rather than queue a job that can do nothing.
    if req.requests.iter().all(|r| r.request_sha256.is_none()) {
        let why = refused
            .first()
            .map_or("the session has no request", |r| r.reason.as_str());
        return Err(ApiError::new(ErrorCode::Conflict).detail(why));
    }
    ctx.audit(audit_for(
        action,
        id,
        json!({ "lab_replay": req.id, "transactions": req.transactions.len() }),
    ))
    .await?;
    let rid = req.id;
    queue.enqueue(req).await.map_err(port_down)?;
    let mut out = SessionActionResult::new(action, id, ActionStatus::Queued);
    out.lab_replay = Some(rid);
    out.refused = refused;
    out.lab = Some(LabPresence {
        worker_last_seen: queue.worker_last_seen().await.map_err(port_down)?,
    });
    Ok(out)
}

/// What the lab is given of the chosen transactions (empty: all): at most
/// [`MAX_JOB_REQUESTS`], those that can be replayed first; and why the others cannot.
fn lab_requests(
    rec: &SessionRecord,
    chosen: &[TransactionId],
) -> (Vec<LabRequest>, Vec<RefusedReplay>) {
    let wanted: BTreeSet<TransactionId> = chosen.iter().copied().collect();
    let mut all: Vec<&TransactionRecord> = rec
        .transactions
        .iter()
        .filter(|t| wanted.is_empty() || wanted.contains(&t.id))
        .collect();
    if all.len() > MAX_JOB_REQUESTS {
        all.sort_by_key(|t| whole_request(&t.event).is_err());
        all.truncate(MAX_JOB_REQUESTS);
        all.sort_by_key(|t| (t.at, t.id));
    }
    let mut refused = Vec::new();
    let requests = all
        .into_iter()
        .map(|t| {
            let request_sha256 = match whole_request(&t.event) {
                Ok(sha) => Some(sha),
                Err(reason) => {
                    refused.push(RefusedReplay {
                        transaction: t.id,
                        reason,
                    });
                    None
                }
            };
            let plain = rec.summary.protocol.clone().unwrap_or_default();
            LabRequest {
                transaction: t.id,
                protocol: if plain == "http" && t.event.tls.is_some() {
                    "https".to_owned()
                } else {
                    plain
                },
                request_sha256,
                decoy_response_sha256: t.response_sha256,
            }
        })
        .collect();
    (requests, refused)
}

async fn draft_rule(
    ctx: &Ctx,
    id: SessionId,
    body: &SessionActionBody,
) -> Result<SessionActionResult, ApiError> {
    let action = SessionAction::DraftRule;
    only(action, body, &["format", "title"])?;
    let reason = text("reason", body.reason.as_ref(), 500, false)?;
    let title = text("title", body.title.as_ref(), 200, false)?;
    session(ctx, id).await?;
    let spec = DraftSpec {
        name: title.unwrap_or_else(|| format!("Drafted from session {id}")),
        format: body.format.unwrap_or(DraftFormat::Sigma),
        description: reason.clone(),
        severity: rsh_core::Severity::Medium,
        source: DraftSource {
            session: Some(id),
            cluster: Vec::new(),
        },
        conditions: Vec::new(),
        attack: Vec::new(),
    };
    ctx.audit(audit_for(
        action,
        id,
        json!({ "format": spec.format.as_str() }),
    ))
    .await?;
    let v = create_draft(ctx, spec).await?;
    let mut out = SessionActionResult::new(action, id, ActionStatus::Done);
    out.draft = Some(v.value.id);
    Ok(out)
}

async fn open_case(
    ctx: &Ctx,
    id: SessionId,
    body: &SessionActionBody,
) -> Result<SessionActionResult, ApiError> {
    let action = SessionAction::OpenCase;
    only(action, body, &["title"])?;
    let reason = text("reason", body.reason.as_ref(), 500, false)?;
    let title = text("title", body.title.as_ref(), 200, false)?;
    session(ctx, id).await?;
    let case = CaseId::generate(ctx.env());
    let req = CaseOpenRequest {
        title: title.unwrap_or_else(|| format!("Session {id}")),
        session: id,
        opened_by: ctx.principal().id.clone(),
        at: ctx.now(),
        reason,
    };
    // The case is opened on this session: its events are evidence before it is stored.
    let shielded = shield(ctx).await?;
    // Staged: committed with the case on a transactional store.
    ctx.audit_write(audit_for(action, id, json!({ "case": case })))
        .await?;
    let case = ctx
        .port::<dyn CaseOpener>()?
        .open(req, case)
        .await
        .map_err(port_down)?;
    cover(shielded, case).await?;
    let mut out = SessionActionResult::new(action, id, ActionStatus::Done);
    out.case_id = Some(case);
    Ok(out)
}

async fn block_source(
    ctx: &Ctx,
    id: SessionId,
    body: &SessionActionBody,
) -> Result<SessionActionResult, ApiError> {
    let action = SessionAction::BlockSource;
    only(action, body, &["ttl_seconds"])?;
    let reason = text("reason", body.reason.as_ref(), 500, true)?.unwrap_or_default();
    let ttl = match body.ttl_seconds {
        None => DEFAULT_BLOCK_TTL,
        Some(s) if s >= 60 && s <= MAX_BLOCK_TTL.as_secs() => Duration::from_secs(s),
        Some(_) => {
            return Err(ApiError::invalid_field(
                "ttl_seconds",
                "between 60 seconds and 90 days (entries always expire)",
            ));
        }
    };
    let rec = session(ctx, id).await?;
    let Some(ip) = rec.summary.source_ip.map(|i| i.to_canonical()) else {
        return Err(refused(
            "invalid_value",
            "the session has no source address",
        ));
    };
    guard_block(ctx, ip).await?;
    let stage = match rec.summary.max_stage {
        Some(s) if s >= MIN_BLOCKING_STAGE => s,
        _ => {
            return Err(refused(
                "insufficient_evidence",
                "blocking needs an exploit stage of at least `trigger` in the session",
            ));
        }
    };
    let now = ctx.now();
    let expires_at = now.checked_add(ttl).ok_or_else(ApiError::internal)?;
    let entry = BlockEntry {
        id: FeedEntryId::generate(ctx.env()),
        address: ip,
        first_seen: now,
        last_seen: now,
        expires_at,
        reason,
        sessions: vec![id],
        stage,
        added_by: ctx.principal().id.clone(),
    };
    // Written before the publication (an effect outside the state store's transaction).
    ctx.audit(audit_for(
        action,
        id,
        json!({ "address": ip, "expires_at": expires_at, "entry": entry.id }),
    ))
    .await?;
    match ctx
        .port::<dyn BlockingFeed>()?
        .add(entry)
        .await
        .map_err(port_down)?
    {
        Ok(e) => {
            let mut out = SessionActionResult::new(action, id, ActionStatus::Done);
            out.feed_entry = Some(e);
            Ok(out)
        }
        Err(r) => Err(refused(&r.code, r.message)),
    }
}

async fn watch(
    ctx: &Ctx,
    id: SessionId,
    body: &SessionActionBody,
) -> Result<SessionActionResult, ApiError> {
    let action = SessionAction::Watch;
    only(action, body, &["note"])?;
    text("reason", body.reason.as_ref(), 500, false)?;
    let note = text("note", body.note.as_ref(), 500, false)?;
    session(ctx, id).await?;
    ctx.port::<dyn PinNotifier>()?;
    ctx.audit(audit_for(action, id, json!({}))).await?;
    let pin = create_pin(
        ctx,
        Pin {
            id: None,
            target: PinTargetKind::Session,
            target_id: id.to_string(),
            note,
            expires_at: None,
        },
    )
    .await?;
    let mut out = SessionActionResult::new(action, id, ActionStatus::Done);
    out.pin = pin.spec.id;
    Ok(out)
}

async fn control(
    ctx: &Ctx,
    id: SessionId,
    action: SessionAction,
    body: &SessionActionBody,
) -> Result<SessionActionResult, ApiError> {
    only(action, body, &[])?;
    let reason = text("reason", body.reason.as_ref(), 500, true)?.unwrap_or_default();
    let rec = session(ctx, id).await?;
    let mut cmd = ControlCommand {
        session: id,
        decoy_id: rec.summary.decoy_id.clone(),
        twin_pool: None,
        max_session_seconds: None,
        requested_by: ctx.principal().id.clone(),
        at: ctx.now(),
        reason,
    };
    if action == SessionAction::HandOverToTwin {
        // Hand-over follows the decoy's twin policy, which only two people can change
        // (`changeTwinPolicy`); without an enabled policy there is nothing to hand over to.
        let decoy = match rec.summary.decoy_id.as_deref() {
            Some(d) => ctx.port::<dyn Repository<Stored<Decoy>>>()?.get(d).await?,
            None => None,
        };
        let Some(decoy) = decoy else {
            return Err(refused("twin_policy", "the session's decoy is unknown"));
        };
        let policy = &decoy.value.spec.twin_policy;
        if !policy.enabled {
            return Err(refused(
                "twin_policy",
                "twin qualification is disabled for this decoy",
            ));
        }
        cmd.twin_pool = policy.pool.clone();
        cmd.max_session_seconds = Some(policy.max_session_seconds);
    } else {
        return end_session(ctx, cmd).await;
    }
    let port = ctx.port::<dyn SessionControl>()?;
    ctx.audit(audit_for(
        action,
        id,
        json!({ "decoy": cmd.decoy_id, "twin_pool": cmd.twin_pool }),
    ))
    .await?;
    let outcome = port.hand_over(cmd).await.map_err(port_down)?;
    match outcome {
        ControlOutcome::Sent(reference) => {
            let mut out = SessionActionResult::new(action, id, ActionStatus::Queued);
            out.command = Some(reference);
            Ok(out)
        }
        ControlOutcome::NotLive => Err(ApiError::new(ErrorCode::Conflict)
            .detail("the session is not running (ended or already handed over)")),
    }
}

/// `end_session`. What ends a running session is a session kill switch: the signed kill list
/// carries it to the sensors and farm nodes, which close the session within one poll. A
/// configured control channel is told as well, which can only be sooner.
async fn end_session(ctx: &Ctx, cmd: ControlCommand) -> Result<SessionActionResult, ApiError> {
    let action = SessionAction::EndSession;
    let id = cmd.session;
    let target = id.to_string();
    let switches = ctx.port::<dyn Repository<KillSwitch>>()?;
    let ending = switches
        .scan(MAX_GUARD_SCAN)
        .await?
        .into_iter()
        .map(|(_, k)| k.value)
        .find(|k| {
            k.state == KillSwitchState::Engaged
                && k.scope == KillSwitchScope::Session
                && k.target.as_deref() == Some(target.as_str())
        });
    if let Some(k) = ending {
        return Err(ApiError::new(ErrorCode::Conflict).detail(format!(
            "the session is already being ended (kill switch {})",
            k.id
        )));
    }
    ctx.audit(audit_for(action, id, json!({ "decoy": cmd.decoy_id })))
        .await?;
    let switch = state::engage(
        ctx,
        EngageKillSwitch {
            scope: KillSwitchScope::Session,
            target: Some(target),
            reason: cmd.reason.clone(),
        },
    )
    .await?;
    if let Ok(port) = ctx.port::<dyn SessionControl>()
        && let Err(e) = port.end(cmd).await
    {
        tracing::warn!(error = %e, "session control channel did not take the command");
    }
    if let Some(e) = &switch.publication_error {
        // Not `queued`: no node has been told.
        return Err(ApiError::unavailable().detail(format!(
            "kill switch {} is recorded, but the kill list could not be published: {e}",
            switch.id
        )));
    }
    let mut out = SessionActionResult::new(action, id, ActionStatus::Queued);
    out.command = Some(switch.id.to_string());
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protected_ranges() {
        for p in [
            "10.1.2.3",
            "127.0.0.1",
            "192.0.2.10",
            "203.0.113.7",
            "::1",
            "fe80::1",
            "2001:db8::5",
            "::ffff:10.0.0.1",
        ] {
            let ip: IpAddr = p.parse().unwrap_or(IpAddr::from([0, 0, 0, 0]));
            assert!(protected_range(ip).is_some(), "{p}");
        }
        for p in ["8.8.8.8", "45.33.32.156", "2a00:1450::1"] {
            let ip: IpAddr = p.parse().unwrap_or(IpAddr::from([0, 0, 0, 0]));
            assert!(protected_range(ip).is_none(), "{p}");
        }
        assert!(PROTECTED.iter().all(|(n, _)| parse_cidr(n).is_some()));
    }
}
