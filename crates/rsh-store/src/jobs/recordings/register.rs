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
use std::ops::Bound;

use rsh_core::Timestamp;
use rsh_core::digest::Sha256Digest;
use rsh_core::ids::{Id, kind::Alert as AlertKind, kind::Case, kind::Session};
use uuid::Uuid;

use super::super::{CASES_PER_QUERY, Jobs, Scope, before};
use super::{
    CHUNK, NewRecording, RECORDINGS_PER_STEP, UPLOAD_GRACE, register, severities_above_low,
};
use crate::error::StoreResult;
use crate::state::model::{Alert, CaseItem, CaseItemKind};
use crate::state::value::SqlField;
use crate::state::{AlertDetails, Cond, ListQuery, SessionRow, SqlValue, StateStoreExt};

/// Sessions remembered as looked at, so that one named twice is not looked at twice; the
/// memory is emptied when full.
const MAX_SEEN: usize = 100_000;

/// Which part of what the cases name is being read.
#[derive(Debug, Default)]
enum Collect {
    /// The cases are still to be listed.
    #[default]
    Cases,
    /// Their items.
    Items,
    /// The alerts that name one of them.
    Linked,
    /// The alert details that name one of them.
    Details,
    /// The sessions the caller follows, after the one kept.
    Followed(Option<String>),
    /// Those above low severity.
    Severity,
}

/// Where a walk over the sessions to register stands. What the cases name is read a page at
/// a time and looked at as it comes: no more than one page, or one alert's sessions, waits.
#[derive(Debug, Default)]
pub(super) struct Registration {
    collect: Collect,
    cases: Vec<Id<Case>>,
    /// The chunk of cases that is being read.
    chunk: usize,
    /// Sessions read and not yet looked at.
    pending: BTreeSet<String>,
    /// Alerts read and not yet followed to their sessions.
    alerts: Vec<Id<AlertKind>>,
    seen: BTreeSet<String>,
    after: Option<Uuid>,
    pub(super) done: bool,
    /// Sessions that are over and whose recording cannot be told.
    pub(super) unknown: BTreeSet<String>,
}

impl Registration {
    fn wait(&mut self, session: String) {
        if !self.seen.contains(&session) {
            self.pending.insert(session);
        }
    }

    /// Takes some of the waiting sessions.
    fn take(&mut self, most: usize) -> Vec<String> {
        let taken: Vec<String> = std::iter::from_fn(|| self.pending.pop_first())
            .take(most)
            .collect();
        if self.seen.len().saturating_add(taken.len()) > MAX_SEEN {
            self.seen.clear();
        }
        self.seen.extend(taken.iter().cloned());
        taken
    }

    /// The next part of what is to be read, from the start of it.
    fn then(&mut self, collect: Collect) {
        self.collect = collect;
        self.after = None;
    }

    /// The identifiers of the chunk of cases being read.
    fn chunk_of_cases(&self) -> Option<&[Id<Case>]> {
        self.cases.chunks(CASES_PER_QUERY).nth(self.chunk)
    }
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

    /// Reads one page of what the cases of `walk` name.
    async fn collect_step(
        &self,
        walk: &mut Registration,
        followed: &BTreeSet<String>,
    ) -> StoreResult<()> {
        let typed = |ids: &[Id<Case>]| ids.iter().map(|c| c.to_sql()).collect::<Vec<_>>();
        let text = |ids: &[Id<Case>]| {
            ids.iter()
                .map(|c| SqlValue::Text(c.to_string()))
                .collect::<Vec<_>>()
        };
        let in_cases = |values: Vec<SqlValue>, after: Option<Uuid>| {
            let mut q = ListQuery::new(self.state.limits().max_list_rows);
            q.conditions = vec![Cond::In("case_id".into(), values)];
            q.after = after;
            q
        };
        match &walk.collect {
            Collect::Cases => {
                walk.cases = self.cases(Scope::Any).await?.into_iter().collect();
                walk.then(Collect::Items);
            }
            Collect::Items => {
                let Some(chunk) = walk.chunk_of_cases() else {
                    walk.cases.clear();
                    walk.then(Collect::Followed(None));
                    return Ok(());
                };
                let q = in_cases(typed(chunk), walk.after);
                let page = self.state.list::<CaseItem>(&q).await?;
                for item in page.items {
                    let i = item.record;
                    match i.item_kind {
                        CaseItemKind::Session => walk.wait(i.item_ref),
                        CaseItemKind::Alert => {
                            walk.alerts.extend(i.item_ref.parse::<Id<AlertKind>>().ok())
                        }
                        _ => {}
                    }
                }
                match page.next {
                    Some(n) => walk.after = Some(n),
                    None => walk.then(Collect::Linked),
                }
            }
            Collect::Linked => {
                let q = in_cases(typed(walk.chunk_of_cases().unwrap_or_default()), walk.after);
                let page = self.state.list::<Alert>(&q).await?;
                walk.alerts.extend(page.items.iter().map(|a| a.record.id));
                match page.next {
                    Some(n) => walk.after = Some(n),
                    None => walk.then(Collect::Details),
                }
            }
            Collect::Details => {
                let q = in_cases(text(walk.chunk_of_cases().unwrap_or_default()), walk.after);
                let page = self.state.list::<AlertDetails>(&q).await?;
                walk.alerts.extend(page.items.iter().map(|d| d.record.id));
                match page.next {
                    Some(n) => walk.after = Some(n),
                    None => {
                        walk.chunk = walk.chunk.saturating_add(1);
                        walk.then(Collect::Items);
                    }
                }
            }
            Collect::Followed(after) => {
                let from = after.as_deref().map_or(Bound::Unbounded, Bound::Excluded);
                let step = usize::try_from(RECORDINGS_PER_STEP).unwrap_or(100);
                let next: Vec<String> = followed
                    .range::<str, _>((from, Bound::Unbounded))
                    .take(step)
                    .cloned()
                    .collect();
                match next.last().cloned() {
                    Some(last) => {
                        next.into_iter().for_each(|s| walk.wait(s));
                        walk.collect = Collect::Followed(Some(last));
                    }
                    None => walk.then(Collect::Severity),
                }
            }
            Collect::Severity => {}
        }
        Ok(())
    }

    /// One step: a few of the sessions that cases name and the caller follows, or a page of
    /// what names them, then a page of those above low severity recorded since registration
    /// began. Deletes nothing.
    pub(super) async fn register_sessions_step(
        &self,
        walk: &mut Registration,
        followed: &BTreeSet<String>,
        since: Timestamp,
    ) -> StoreResult<BTreeSet<String>> {
        if walk.done {
            return Ok(BTreeSet::new());
        }
        let step = usize::try_from(RECORDINGS_PER_STEP).unwrap_or(100);
        let severity = matches!(walk.collect, Collect::Severity);
        let looked = if walk.pending.len() >= step || (severity && !walk.pending.is_empty()) {
            let some = walk.take(step);
            self.look_at_sessions(&some, since).await?
        } else if let Some(alert) = walk.alerts.pop() {
            let of_alert = self.alert_sessions(alert).await?.sessions;
            of_alert.into_iter().for_each(|s| walk.wait(s));
            Looked::default()
        } else if severity {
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
            self.collect_step(walk, followed).await?;
            Looked::default()
        };
        for session in looked.over {
            if walk.unknown.len() < super::MAX_RECORDS_PER_RUN {
                walk.unknown.insert(session);
            }
        }
        Ok(looked.files)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::sync::Arc;

    use rsh_base::{Env, TestEnv};
    use rsh_core::Severity;

    use super::*;
    use crate::config::QueryLimits;
    use crate::events::MemoryEventStore;
    use crate::jobs::Buckets;
    use crate::retention::RetentionPolicy;
    use crate::state::model::{Case, CaseStatus};
    use crate::state::{MemoryStateStore, StateLimits, StateStoreExt};

    /// The sessions of a case are read a page at a time: however many there are, those
    /// waiting stay within a page and a step, and every one is looked at.
    #[tokio::test]
    async fn the_sessions_of_cases_are_not_collected_before_they_are_looked_at() {
        let env = Arc::new(TestEnv::default());
        let dyn_env: Arc<dyn Env> = env.clone();
        let limits = StateLimits {
            max_list_rows: 50,
            ..StateLimits::default()
        };
        let state = MemoryStateStore::with_limits(dyn_env.clone(), limits);
        let events = MemoryEventStore::new(dyn_env, QueryLimits::default(), 1_000);
        let policy = RetentionPolicy::default();
        let case = Case {
            id: Id::generate(env.as_ref()),
            title: "incident".into(),
            status: CaseStatus::Open,
            severity: Severity::High,
            summary: None,
            assignee: None,
            legal_hold: false,
            closed_at: None,
            retain_until: None,
        };
        state.create("a", &case).await.unwrap();
        for i in 0..430 {
            let item = CaseItem {
                id: Id::generate(env.as_ref()),
                case_id: case.id,
                item_kind: CaseItemKind::Session,
                item_ref: format!("s-{i:04}"),
                note: None,
                sha256: None,
                added_by: None,
            };
            state.create("a", &item).await.unwrap();
        }
        let jobs = Jobs {
            events: &events,
            state: &state,
            objects: Buckets::new(),
            policy: &policy,
            actor: "system:retention",
        };
        let followed: BTreeSet<String> = (0..230).map(|i| format!("f-{i:04}")).collect();
        let mut walk = Registration::default();
        let step = usize::try_from(RECORDINGS_PER_STEP).unwrap();
        let mut turns = 0;
        while !walk.done {
            jobs.register_sessions_step(&mut walk, &followed, Timestamp::now(env.as_ref()))
                .await
                .unwrap();
            assert!(walk.pending.len() <= step + 50, "{}", walk.pending.len());
            turns += 1;
            assert!(turns < 200, "the walk does not end");
        }
        assert_eq!(walk.seen.len(), 660);
        assert!(walk.pending.is_empty() && walk.alerts.is_empty());
    }
}
