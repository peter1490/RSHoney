//! Session replay (docs/05 §2.3 "Replay"): the HTTP exchanges or the terminal stream of a
//! session, frame by frame.
//!
//! Every byte of a frame was sent by an attacker (or by the decoy answering one), so it is
//! served as data only: base64 in a JSON document (`application/json`, `nosniff`, a download
//! disposition, never cached), never as text the console could render or execute. Each read is
//! audited (it shows attacker payloads in full). Frames come from the [`ReplaySource`] port
//! (production: the plaintext streams and bodies `rsh-recorder` writes per session).

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::response::{IntoResponse, Response};
use base64::Engine;
use bytes::Bytes;
use http::{HeaderValue, StatusCode, header};
use parking_lot::RwLock;
use rsh_base::BoxFuture;
use rsh_core::ports::ObjectStore;
use rsh_core::{SessionId, Sha256Digest, Timestamp, TransactionId};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::marks::{self, Withheld};
use super::model::{SessionRecord, SessionStore};
use crate::app::{ApiPath, ApiQuery, Ctx};
use crate::audit::AuditEvent;
use crate::error::ApiError;
use crate::macros::api_enum;

/// Default frames per page.
pub const DEFAULT_FRAMES: u32 = 100;
/// Most frames per page.
pub const MAX_FRAMES: u32 = 500;
/// Most bytes of one frame served (the rest is cut; `length` and `sha256` describe the whole).
pub const MAX_FRAME_BYTES: usize = 64 * 1024;
/// Most frame bytes per page (before base64).
pub const MAX_PAGE_BYTES: usize = 4 * 1024 * 1024;
/// Transactions examined by the default source.
pub const MAX_SOURCE_TRANSACTIONS: usize = 1000;

/// Media type of every frame's decoded bytes.
pub const FRAME_MEDIA_TYPE: &str = "application/octet-stream";

api_enum! {
    /// What is replayed.
    pub enum ReplayKind {
        /// HTTP requests and responses.
        Http => "http",
        /// Terminal input and output (SSH, CLI, webshell commands).
        Terminal => "terminal",
    }
}

api_enum! {
    /// Direction of a frame.
    pub enum FrameDirection {
        /// From the attacker to the decoy.
        ClientToServer => "client_to_server",
        /// From the decoy to the attacker.
        ServerToClient => "server_to_client",
    }
}

api_enum! {
    /// Where a frame's bytes come from.
    pub enum FrameOrigin {
        /// The recorder's plaintext stream.
        Recorded => "recorded",
        /// A raw body in the object store.
        Object => "object",
        /// Rebuilt from the normalised event (request line or command), not the raw bytes.
        Event => "event",
    }
}

/// Replay parameters.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReplayParams {
    /// Only this kind (default: both).
    #[serde(default)]
    pub kind: Option<ReplayKind>,
    /// First frame index (default 0; `next_from` of the previous page).
    #[serde(default)]
    pub from: Option<u64>,
    /// Frames per page, 1–500 (default 100).
    #[serde(default)]
    pub limit: Option<u32>,
}

/// One frame as a source returns it.
#[derive(Clone, Debug, PartialEq)]
pub struct SourceFrame {
    /// Time.
    pub at: Timestamp,
    /// Kind.
    pub kind: ReplayKind,
    /// Direction.
    pub direction: FrameDirection,
    /// Transaction it belongs to.
    pub transaction: Option<TransactionId>,
    /// Origin.
    pub origin: FrameOrigin,
    /// Bytes, as sent.
    pub bytes: Bytes,
}

/// One page from a source.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SourcePage {
    /// Frames from the requested index on, in order.
    pub frames: Vec<SourceFrame>,
    /// More frames follow.
    pub more: bool,
}

/// Replay data of sessions (production: `rsh-recorder` plaintext streams, notes and bodies).
pub trait ReplaySource: Send + Sync + 'static {
    /// Frames of `record` of `kind` (or every kind), from index `from`, at most `limit`.
    fn frames<'a>(
        &'a self,
        record: &'a SessionRecord,
        kind: Option<ReplayKind>,
        from: u64,
        limit: usize,
    ) -> BoxFuture<'a, Result<SourcePage, String>>;
}

/// Default [`ReplaySource`]: recorded frames when some were added, else frames rebuilt from the
/// session's transactions (raw bodies from the object store when stored, otherwise the request
/// line or the command of the event).
pub struct MemoryReplaySource {
    objects: Arc<dyn ObjectStore>,
    /// Recorded frames per session.
    pub recorded: RwLock<BTreeMap<SessionId, Vec<SourceFrame>>>,
}

impl MemoryReplaySource {
    /// A source reading bodies from `objects`.
    pub fn new(objects: Arc<dyn ObjectStore>) -> Self {
        Self {
            objects,
            recorded: RwLock::new(BTreeMap::new()),
        }
    }

    /// Adds recorded frames of `session` (bounded: 10 000 sessions, 100 000 frames each).
    pub fn record(&self, session: SessionId, frames: Vec<SourceFrame>) -> bool {
        let mut r = self.recorded.write();
        if r.len() >= 10_000 && !r.contains_key(&session) {
            return false;
        }
        let e = r.entry(session).or_default();
        let room = 100_000usize.saturating_sub(e.len());
        e.extend(frames.into_iter().take(room));
        true
    }

    async fn rebuilt(&self, record: &SessionRecord) -> Vec<SourceFrame> {
        let mut out = Vec::new();
        for t in record.transactions.iter().take(MAX_SOURCE_TRANSACTIONS) {
            let doc = serde_json::to_value(&t.event).unwrap_or(Value::Null);
            let get = |p: &str| doc.pointer(p).and_then(Value::as_str).map(str::to_owned);
            if let Some(cmd) =
                get("/rshoney/ssh/exec/command").or_else(|| get("/process/command_line"))
            {
                out.push(SourceFrame {
                    at: t.at,
                    kind: ReplayKind::Terminal,
                    direction: FrameDirection::ClientToServer,
                    transaction: Some(t.id),
                    origin: FrameOrigin::Event,
                    bytes: Bytes::from(cmd.into_bytes()),
                });
                continue;
            }
            // The whole request where it was kept; older events have only its body.
            let whole = t
                .event
                .rshoney
                .capture
                .as_ref()
                .and_then(|c| c.extra.get("request_sha256"))
                .and_then(serde_json::Value::as_str)
                .and_then(|s| s.parse::<Sha256Digest>().ok());
            let request = match whole.or(t.request_sha256) {
                Some(h) => self.object(&h).await.map(|b| (b, FrameOrigin::Object)),
                None => None,
            };
            let request = request.or_else(|| {
                let method = get("/http/request/method")?;
                let url = get("/url/original").or_else(|| get("/url/path"))?;
                Some((
                    Bytes::from(format!("{method} {url}").into_bytes()),
                    FrameOrigin::Event,
                ))
            });
            if let Some((bytes, origin)) = request {
                out.push(SourceFrame {
                    at: t.at,
                    kind: ReplayKind::Http,
                    direction: FrameDirection::ClientToServer,
                    transaction: Some(t.id),
                    origin,
                    bytes,
                });
            }
            if let Some(h) = t.response_sha256
                && let Some(bytes) = self.object(&h).await
            {
                out.push(SourceFrame {
                    at: t.at,
                    kind: ReplayKind::Http,
                    direction: FrameDirection::ServerToClient,
                    transaction: Some(t.id),
                    origin: FrameOrigin::Object,
                    bytes,
                });
            }
        }
        out
    }

    async fn object(&self, h: &Sha256Digest) -> Option<Bytes> {
        match self.objects.get(h).await {
            Ok(Some(b)) if Sha256Digest::of(&b) == *h => Some(b),
            Ok(_) => None,
            Err(e) => {
                tracing::warn!(error = %e, "replay body unavailable");
                None
            }
        }
    }
}

impl ReplaySource for MemoryReplaySource {
    fn frames<'a>(
        &'a self,
        record: &'a SessionRecord,
        kind: Option<ReplayKind>,
        from: u64,
        limit: usize,
    ) -> BoxFuture<'a, Result<SourcePage, String>> {
        Box::pin(async move {
            let recorded = self.recorded.read().get(&record.summary.id).cloned();
            let all = match recorded {
                Some(f) => f,
                None => self.rebuilt(record).await,
            };
            let mut it = all
                .into_iter()
                .filter(|f| kind.is_none_or(|k| f.kind == k))
                .skip(usize::try_from(from).unwrap_or(usize::MAX));
            let frames: Vec<SourceFrame> = it.by_ref().take(limit).collect();
            let more = it.next().is_some();
            Ok(SourcePage { frames, more })
        })
    }
}

/// One frame as served: the bytes only as base64, never as text.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ReplayFrame {
    /// Index in the session's replay (with the same `kind` filter).
    pub index: u64,
    /// Time.
    pub at: Timestamp,
    /// Milliseconds since the session started.
    pub offset_ms: u64,
    /// Kind.
    pub kind: ReplayKind,
    /// Direction.
    pub direction: FrameDirection,
    /// Transaction.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transaction: Option<TransactionId>,
    /// Origin of the bytes.
    pub origin: FrameOrigin,
    /// Media type of the decoded bytes (always `application/octet-stream`: attacker data).
    pub media_type: String,
    /// Length of the whole frame, bytes.
    pub length: u64,
    /// SHA-256 of the whole frame.
    pub sha256: Sha256Digest,
    /// The bytes were cut at 64 KiB.
    pub truncated: bool,
    /// The bytes (standard base64, at most 64 KiB decoded); empty when `withheld`.
    pub data_b64: String,
    /// The bytes hold, or may hold, a credential and the caller has no
    /// `credentials.cleartext`: why none of them is here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub withheld: Option<Withheld>,
}

/// A page of replay frames.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct SessionReplay {
    /// Session.
    pub session: SessionId,
    /// Kind filter applied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<ReplayKind>,
    /// Frames.
    pub frames: Vec<ReplayFrame>,
    /// Index of the next page (`from`), when more frames follow.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_from: Option<u64>,
    /// Encoding of `data_b64` (always `base64`).
    pub encoding: String,
}

/// `GET /api/v1/sessions/{id}/replay`.
pub(super) async fn get(
    ctx: Ctx,
    ApiPath(id): ApiPath<SessionId>,
    ApiQuery(params): ApiQuery<ReplayParams>,
) -> Result<Response, ApiError> {
    let limit = params.limit.unwrap_or(DEFAULT_FRAMES);
    if !(1..=MAX_FRAMES).contains(&limit) {
        return Err(ApiError::invalid_param(
            crate::error::Location::Query,
            "limit",
            "between 1 and 500",
        ));
    }
    let from = params.from.unwrap_or(0);
    let (record, _) = ctx
        .port::<dyn SessionStore>()?
        .get(id, MAX_SOURCE_TRANSACTIONS)
        .await?
        .ok_or_else(|| ApiError::not_found("session"))?;
    let page = ctx
        .port::<dyn ReplaySource>()?
        .frames(
            &record,
            params.kind,
            from,
            usize::try_from(limit).unwrap_or(100),
        )
        .await
        .map_err(|e| {
            tracing::warn!(error = %e, "replay source failed");
            ApiError::unavailable()
        })?;
    let started = record.summary.started_at;
    let marks = marks::of_session(&ctx, id)
        .await?
        .ok_or_else(|| ApiError::not_found("session"))?;
    // Asked once, and only when something is marked.
    let clear = if page.frames.iter().any(|f| marks.frame(f).is_some()) {
        marks::cleartext(&ctx).await
    } else {
        None
    };
    let mut revealed = Vec::new();
    let mut frames = Vec::with_capacity(page.frames.len());
    let mut budget = MAX_PAGE_BYTES;
    let mut cut_early = false;
    let mut index = from;
    for f in page.frames {
        let why = marks.frame(&f);
        let hidden = why.filter(|_| clear.is_none());
        let keep = if hidden.is_some() {
            0
        } else {
            f.bytes.len().min(MAX_FRAME_BYTES)
        };
        if keep > budget && !frames.is_empty() {
            cut_early = true;
            break;
        }
        budget = budget.saturating_sub(keep);
        let data = f.bytes.get(..keep).unwrap_or_default();
        if let (Some(why), Some(_)) = (why, &clear) {
            revealed.push(json!({"index": index, "why": why}));
        }
        frames.push(ReplayFrame {
            index,
            at: f.at,
            offset_ms: f
                .at
                .duration_since(started)
                .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)),
            kind: f.kind,
            direction: f.direction,
            transaction: f.transaction,
            origin: f.origin,
            media_type: FRAME_MEDIA_TYPE.to_owned(),
            length: u64::try_from(f.bytes.len()).unwrap_or(u64::MAX),
            sha256: Sha256Digest::of(&f.bytes),
            truncated: hidden.is_none() && keep < f.bytes.len(),
            data_b64: base64::engine::general_purpose::STANDARD.encode(data),
            withheld: hidden,
        });
        index = index.saturating_add(1);
    }
    let next_from = (page.more || cut_early).then_some(index);
    if let Some(decision) = clear.as_ref().filter(|_| !revealed.is_empty()) {
        marks::reveal(
            &ctx,
            decision,
            "session",
            id,
            json!({ "replay": revealed }),
        )
        .await?;
    }
    ctx.audit(AuditEvent::object("session", id).detail(json!({
        "kind": params.kind.map(ReplayKind::as_str),
        "from": from,
        "frames": frames.len(),
    })))
    .await?;
    let body = SessionReplay {
        session: id,
        kind: params.kind,
        frames,
        next_from,
        encoding: "base64".into(),
    };
    let mut resp = (StatusCode::OK, axum::Json(body)).into_response();
    let h = resp.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"replay-{id}.json\"")) {
        h.insert(header::CONTENT_DISPOSITION, v);
    }
    Ok(resp)
}
