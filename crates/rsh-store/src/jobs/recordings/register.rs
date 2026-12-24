//! The recordings the session rows name and nobody registered: a worker of an earlier version,
//! a last event that was lost, a redelivery that never came. Until such a row exists, nothing
//! says that the session names an object, and another session's expiry would take it. So rows
//! are built from `sessions.capture_sha256` (the digest of the manifest) for every session that
//! is evidence of a case, followed, or above low severity: before a pass deletes, and when a
//! case is covered.
//!
//! What a session row cannot tell is counted: a session that was recorded and whose row has no
//! manifest digest. Its files, which the row does name, are kept.

use std::collections::BTreeSet;

use rsh_core::Timestamp;
use rsh_core::digest::Sha256Digest;
use rsh_core::ids::{Id, kind::Session};
use uuid::Uuid;

use super::super::{Jobs, Scope, Sink, before};
use super::{
    CHUNK, NewRecording, RECORDINGS_PER_STEP, UPLOAD_GRACE, register, severities_above_low,
};
use crate::error::StoreResult;
use crate::state::value::SqlField;
use crate::state::{Cond, ListQuery, SessionRow, SqlValue, StateStoreExt};

/// Where a walk over the sessions to register stands.
#[derive(Debug, Default)]
pub(super) struct Registration {
    /// The sessions of cases and those the caller follows, once collected.
    named: Option<Vec<String>>,
    next: usize,
    after: Option<Uuid>,
    pub(super) done: bool,
    /// Sessions that are over and whose recording cannot be told.
    pub(super) unknown: BTreeSet<String>,
}

/// What looking at some sessions found.
#[derive(Debug, Default)]
pub(super) struct Looked {
    /// Sessions that were recorded and have no recording to show, though one is due: they are
    /// over, silent for a day, or open for so long that what they recorded first may be older
    /// than [`UPLOAD_GRACE`]. A session that runs is not among them: nothing offered to the
    /// store in that time is deleted, and its last event registers it.
    pub(super) unknown: Vec<String>,
    /// Those of them that are over, or silent for a day: nothing more will come of them.
    over: Vec<String>,
    /// Files of sessions whose recording is not listed: kept, whatever else names them.
    pub(super) files: BTreeSet<String>,
}

/// Whether a session was recorded, as far as its row says: it names a manifest, it has files,
/// or a connection was opened or closed on a farm node, which records every session.
fn was_recorded(r: &SessionRow) -> bool {
    let connections = ["connections_opened", "connections_closed"]
        .iter()
        .any(|name| {
            r.detail
                .pointer(&format!("/counts/{name}"))
                .and_then(serde_json::Value::as_u64)
                .is_some_and(|n| n > 0)
        });
    r.capture_sha256.is_some() || !r.file_digests.is_empty() || connections
}

impl Jobs<'_> {
    /// Registers the recording a session row names. A session that ended before registration
    /// began is registered only when its manifest is there: its objects are never deleted
    /// anyway, and a row whose manifest is gone would stop every deletion for a week.
    async fn register_from_session(
        &self,
        r: &SessionRow,
        manifest_sha256: &str,
        since: Timestamp,
    ) -> StoreResult<bool> {
        let Ok(digest) = Sha256Digest::parse(&manifest_sha256.to_ascii_lowercase()) else {
            return Ok(false);
        };
        if r.last_seen < before(since, UPLOAD_GRACE)
            && self.captures()?.head(&digest).await?.is_none()
        {
            return Ok(false);
        }
        let new = NewRecording {
            session_id: r.id.to_string(),
            aggregate: false,
            manifest_sha256: digest.to_hex(),
            last_event: r.last_seen,
            source_ip: r.source_ip,
            marks_reoffers: false,
        };
        register(self.state, self.actor, &new, true).await
    }

    /// Registers what the rows of some sessions name and no recording has, and says what
    /// cannot be told of them. Reads no manifest.
    async fn look_at_rows(&self, rows: Vec<SessionRow>, since: Timestamp) -> StoreResult<Looked> {
        let mut looked = Looked::default();
        let sessions: BTreeSet<String> = rows.iter().map(|r| r.id.to_string()).collect();
        let have = self.recordings_of(&sessions).await?;
        let now = self.state.now();
        let quiet = before(now, super::LISTING_PATIENCE);
        let long_open = before(now, UPLOAD_GRACE.saturating_sub(super::LISTING_PATIENCE));
        for r in rows {
            let session = r.id.to_string();
            let mut known = false;
            let mut listed = false;
            let mut named = false;
            for v in have.iter().filter(|v| v.record.session_id == session) {
                known = true;
                listed |= v.record.status == super::RecordingStatus::Listed;
                named |= r
                    .capture_sha256
                    .as_ref()
                    .is_some_and(|d| d.eq_ignore_ascii_case(&v.record.manifest_sha256));
            }
            if let Some(manifest) = &r.capture_sha256
                && !named
            {
                known |= self.register_from_session(&r, manifest, since).await?;
                listed = false;
            }
            if !listed {
                looked
                    .files
                    .extend(r.file_digests.iter().map(|d| d.to_ascii_lowercase()));
            }
            if !known && was_recorded(&r) {
                let over = r.closed || r.last_seen < quiet;
                if over {
                    looked.over.push(session.clone());
                }
                if over || r.started_at < long_open {
                    looked.unknown.push(session);
                }
            }
        }
        Ok(looked)
    }

    /// [`Jobs::look_at_rows`] for the sessions named. A session without a row is taken to have
    /// no recording but those registered.
    pub(super) async fn look_at_sessions<'a>(
        &self,
        sessions: impl IntoIterator<Item = &'a String>,
        since: Timestamp,
    ) -> StoreResult<Looked> {
        let ids: Vec<SqlValue> = sessions
            .into_iter()
            .filter_map(|s| s.parse::<Id<Session>>().ok())
            .map(|id| id.to_sql())
            .collect();
        let mut all = Looked::default();
        for chunk in ids.chunks(CHUNK) {
            let rows = self
                .state
                .list_all::<SessionRow>(
                    vec![Cond::In("id".into(), chunk.to_vec())],
                    super::MAX_RECORDS_PER_RUN,
                )
                .await?;
            let looked = self
                .look_at_rows(rows.into_iter().map(|v| v.record).collect(), since)
                .await?;
            all.unknown.extend(looked.unknown);
            all.over.extend(looked.over);
            all.files.extend(looked.files);
        }
        Ok(all)
    }

    /// One step: a few sessions of cases and followed ones, then a page of those above low
    /// severity recorded since registration began. Deletes nothing.
    pub(super) async fn register_sessions_step(
        &self,
        walk: &mut Registration,
        followed: &BTreeSet<String>,
        since: Timestamp,
    ) -> StoreResult<BTreeSet<String>> {
        if walk.done {
            return Ok(BTreeSet::new());
        }
        if walk.named.is_none() {
            let mut named = self.refs(Scope::Any, Sink::Rows).await?.references.sessions;
            named.extend(followed.iter().cloned());
            walk.named = Some(named.into_iter().collect());
        }
        let step = usize::try_from(RECORDINGS_PER_STEP).unwrap_or(100);
        let chunk: Vec<String> = walk
            .named
            .iter()
            .flatten()
            .skip(walk.next)
            .take(step)
            .cloned()
            .collect();
        let looked = if chunk.is_empty() {
            let mut q = ListQuery::new(self.page(RECORDINGS_PER_STEP));
            q.conditions = vec![
                Cond::In("severity".into(), severities_above_low()),
                Cond::Ge(
                    "last_seen".into(),
                    SqlValue::Timestamp(before(since, UPLOAD_GRACE)),
                ),
            ];
            q.after = walk.after;
            let page = self.state.list::<SessionRow>(&q).await?;
            walk.after = page.next;
            walk.done = page.next.is_none();
            let rows = page.items.into_iter().map(|v| v.record).collect();
            self.look_at_rows(rows, since).await?
        } else {
            walk.next = walk.next.saturating_add(chunk.len());
            self.look_at_sessions(&chunk, since).await?
        };
        for session in looked.over {
            if walk.unknown.len() < super::MAX_RECORDS_PER_RUN {
                walk.unknown.insert(session);
            }
        }
        Ok(looked.files)
    }
}
