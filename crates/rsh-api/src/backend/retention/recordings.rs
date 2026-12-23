//! Session recordings in a retention pass (`captures_days`). `rsh-store` keeps which recording
//! names which stored object and deletes only what no other recording, record or case names.
//! Here is what the API brings to it: the reader of manifests, the sessions an analyst follows,
//! the archives the platform built, the order within a pass and what is said about it.
//!
//! * A pass first reads the manifests not read yet, whether it deletes or counts.
//! * The first pass that looks at recordings, and every pass within one interval of it, only
//!   counts them: deployments that predate this gain nothing deleted by surprise.
//! * Objects that nothing names are counted at most once a day, a bounded part per pass, and
//!   never deleted.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use rsh_core::Timestamp;
use rsh_core::ids::{Id, kind};
use rsh_store::jobs::{
    ExpiryPreview, LegalHoldReport, Manifest, ManifestReader, RecordingExpiryReport, RecordingWalk,
    UnnamedWalk,
};
use rsh_store::retention::RetentionPolicy;
use rsh_store::state::{
    Cond, ListQuery, RecordingRow, RecordingStatus, SessionRow, SqlValue, StateStoreExt,
};
use serde::{Deserialize, Serialize};
use tokio::time::Instant;

use super::{Gate, PassEnd, StoreRetention};
use crate::backend::lease::Lease;
use crate::backend::objects::BuiltObject;
use crate::modules::admin::settings::{RecordingsView, RetentionRecord, Uncovered, UnnamedObjects};
use crate::modules::live::pins::{MAX_PINS_SCANNED, Pin, PinTargetKind};
use crate::modules::shared::Stored;
use crate::modules::sharing::publish::PackageArchive;
use crate::store::Repository;

/// The collection of what passes keep about recordings.
pub const RECORDINGS: &str = "retention_recordings";
const RECORD: &str = "state";
/// How often the objects that nothing names are counted.
const COUNT_EVERY: Duration = Duration::from_secs(86_400);
/// Pages of the captures bucket one pass counts.
const COUNT_PAGES: usize = 200;
/// Sessions of followed actors, and built archives, read at most.
const MAX_KEPT: usize = 100_000;
/// Unreadable recordings named in a problem.
const NAMED: u32 = 5;

/// Reads a stored manifest with `rsh-recorder`.
pub(super) struct Manifests;

impl ManifestReader for Manifests {
    fn read(&self, manifest: &[u8]) -> Result<Manifest, String> {
        rsh_recorder::manifest_refs(manifest)
            .map(|refs| Manifest {
                session_id: refs.session_id,
                objects: refs
                    .objects
                    .iter()
                    .map(|d| rsh_core::Sha256Digest(d.0))
                    .collect(),
            })
            .map_err(|e| e.to_string())
    }
}

/// What passes keep about recordings between themselves.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordingsRecord {
    /// When a pass first looked at recordings.
    pub first_pass_at: Option<Timestamp>,
    /// Recordings that could not be read at the last pass.
    pub unreadable: u64,
    /// The count of unnamed objects under way.
    pub counting: Counting,
    /// The last whole count of them.
    pub unnamed: Option<Counted>,
}

/// Where a count of the unnamed objects stands.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counting {
    /// Digest to continue after.
    pub after: Option<String>,
    /// Objects so far.
    pub objects: u64,
    /// Their bytes.
    pub bytes: u64,
}

/// A whole count of the unnamed objects.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counted {
    /// When it ended.
    pub at: Timestamp,
    /// Objects.
    pub objects: u64,
    /// Their bytes.
    pub bytes: u64,
}

/// What the recordings part of a pass reads besides the stores.
pub struct RecordingSources {
    /// [`RecordingsRecord`].
    pub record: Arc<dyn Repository<RecordingsRecord>>,
    /// Sessions and actors an analyst follows.
    pub pins: Arc<dyn Repository<Stored<Pin>>>,
    /// Evidence packages in the captures bucket.
    pub built: Arc<dyn Repository<BuiltObject>>,
    /// Disclosure archives in the captures bucket.
    pub disclosures: Arc<dyn Repository<PackageArchive>>,
}

/// A hold whose recordings could not all be marked is not in place: those not arrived yet,
/// those that cannot be read, and sessions that were recorded and show no recording.
pub(super) fn covered(report: &LegalHoldReport) -> Result<(), Uncovered> {
    let counts = [
        (report.recordings_unlisted, "not arrived yet"),
        (report.recordings_unreadable, "unreadable"),
        (report.recordings_unknown, "recorded with no manifest known"),
    ];
    let said: Vec<String> = counts
        .iter()
        .filter(|(n, _)| *n > 0)
        .map(|(n, what)| format!("{n} {what}"))
        .collect();
    if said.is_empty() {
        return Ok(());
    }
    let detail = format!(
        "recordings of the case cannot be marked ({}), of sessions {}",
        said.join(", "),
        report.recordings_uncovered.join(", ")
    );
    Err(Uncovered {
        store: "captures bucket",
        error: detail.clone(),
        detail: Some(detail),
    })
}

impl StoreRetention {
    /// Gives the passes what they need to expire recordings; without it none is deleted.
    #[must_use]
    pub fn with_recordings(mut self, sources: RecordingSources) -> Self {
        self.recordings = Some(sources);
        self
    }

    async fn recordings_record(&self) -> Result<Option<(u64, RecordingsRecord)>, String> {
        let Some(sources) = &self.recordings else {
            return Ok(None);
        };
        let found = sources
            .record
            .get(RECORD)
            .await
            .map_err(|e| e.to_string())?;
        Ok(found.map(|v| (v.revision, v.value)))
    }

    /// Changes the record; a change made meanwhile by another replica wins.
    async fn change_recordings_record(
        &self,
        change: impl FnOnce(&mut RecordingsRecord),
    ) -> Result<RecordingsRecord, String> {
        let Some(sources) = &self.recordings else {
            return Err("recordings are not configured".to_owned());
        };
        let found = self.recordings_record().await?;
        let mut record = found.as_ref().map(|f| f.1.clone()).unwrap_or_default();
        change(&mut record);
        let written = match found {
            None => sources.record.insert(RECORD, record.clone()).await,
            Some((_, old)) if old == record => return Ok(record),
            Some((revision, _)) => {
                sources
                    .record
                    .update(RECORD, revision, record.clone())
                    .await
            }
        };
        written.map_err(|e| e.to_string())?;
        Ok(record)
    }

    /// Reads the manifests of recordings not read yet. Deletes nothing.
    pub(super) async fn list_recordings(
        &self,
        lease: &Lease,
        policy: &RetentionPolicy,
        problems: &mut Vec<String>,
    ) -> Result<(), String> {
        let jobs = self.jobs(policy);
        let mut walk = jobs.listing_walk();
        if self.recordings.is_some() {
            match self.followed_sessions().await {
                Ok(followed) => walk.follow(followed),
                // The expiry reads them again, and deletes nothing when it cannot.
                Err(e) => problems.push(format!("followed sessions not read: {e}")),
            }
        }
        while !walk.done() {
            if self.halting() || !self.keep(lease).await? {
                break;
            }
            // Deletes nothing, so it can be left at any point when the server stops.
            match self
                .unless_halted(jobs.list_recordings_step(&mut walk))
                .await
            {
                Some(Ok(())) => {}
                Some(Err(e)) => {
                    problems.push(format!("recordings not read: {e}"));
                    break;
                }
                None => break,
            }
        }
        let (unknown, named) = walk.unknown();
        if unknown > 0 {
            problems.push(format!(
                "{unknown} sessions of cases, followed or above low severity were recorded and \
                 have no manifest known: only the files their summaries name are kept for them \
                 (sessions {})",
                named.join(", ")
            ));
        }
        Ok(())
    }

    /// Sessions that are followed: pinned, or of a pinned actor.
    async fn followed_sessions(&self) -> Result<BTreeSet<String>, String> {
        let Some(sources) = &self.recordings else {
            return Err("recordings are not configured".to_owned());
        };
        let pins = sources
            .pins
            .scan(MAX_PINS_SCANNED.saturating_add(1))
            .await
            .map_err(|e| format!("pins: {e}"))?;
        if pins.len() > MAX_PINS_SCANNED {
            return Err("more pins than can be read".to_owned());
        }
        let now = self.now();
        let mut sessions = BTreeSet::new();
        let mut actors = Vec::new();
        for (_, pin) in pins {
            let pin = pin.value.spec;
            if !pin.active(now) {
                continue;
            }
            match pin.target {
                PinTargetKind::Session => {
                    sessions.insert(pin.target_id);
                }
                PinTargetKind::Actor => {
                    if let Ok(id) = pin.target_id.parse::<Id<kind::Actor>>() {
                        actors.push(SqlValue::Uuid(id.uuid()));
                    }
                }
            }
        }
        for chunk in actors.chunks(500) {
            let rows = self
                .state
                .list_all::<SessionRow>(vec![Cond::In("actor_id".into(), chunk.to_vec())], MAX_KEPT)
                .await
                .map_err(|e| format!("sessions of followed actors: {e}"))?;
            sessions.extend(rows.into_iter().map(|r| r.record.id.to_string()));
        }
        Ok(sessions)
    }

    /// The digests of what the platform itself built in the captures bucket.
    async fn built_archives(&self) -> Result<BTreeSet<String>, String> {
        let Some(sources) = &self.recordings else {
            return Err("recordings are not configured".to_owned());
        };
        let built = sources
            .built
            .scan(MAX_KEPT.saturating_add(1))
            .await
            .map_err(|e| format!("evidence packages: {e}"))?;
        let disclosures = sources
            .disclosures
            .scan(MAX_KEPT.saturating_add(1))
            .await
            .map_err(|e| format!("disclosure archives: {e}"))?;
        if built.len() > MAX_KEPT || disclosures.len() > MAX_KEPT {
            return Err("more built archives than can be read".to_owned());
        }
        Ok(built
            .into_iter()
            .map(|(sha256, _)| sha256)
            .chain(
                disclosures
                    .into_iter()
                    .map(|(_, d)| d.value.sha256.to_hex()),
            )
            .collect())
    }

    /// What the next expiry would delete, followed sessions left out.
    pub(super) async fn recordings_preview(
        &self,
        policy: &RetentionPolicy,
    ) -> Result<ExpiryPreview, String> {
        let jobs = self.jobs(policy);
        let preview = if self.recordings.is_some() {
            jobs.expiry_preview_keeping(&self.followed_sessions().await?)
                .await
        } else {
            jobs.expiry_preview().await
        };
        preview.map_err(|e| e.to_string())
    }

    /// Whether this pass may only count recordings.
    pub(super) async fn recordings_counting(&self) -> Result<bool, String> {
        if self.recordings.is_none() {
            return Ok(true);
        }
        let now = self.now();
        let record = self
            .change_recordings_record(|r| {
                r.first_pass_at.get_or_insert(now);
            })
            .await?;
        Ok(record
            .first_pass_at
            .is_some_and(|at| now.duration_since(at).is_none_or(|age| age < self.every)))
    }

    /// Removes the recordings past their period, one page a step under the rules lock.
    /// `done` holds what went, however this ends.
    pub(super) async fn expire_recordings(
        &self,
        settings: &dyn Repository<RetentionRecord>,
        lease: &Lease,
        started_with: &str,
        problems: &mut Vec<String>,
        done: &mut RecordingExpiryReport,
    ) -> Result<PassEnd, String> {
        if self.recordings.is_none() {
            return Ok(PassEnd::Done);
        }
        let counting = match self.recordings_counting().await {
            Ok(counting) => counting,
            Err(e) => {
                problems.push(format!("recordings not deleted: {e}"));
                return Ok(PassEnd::Done);
            }
        };
        let built = match self.built_archives().await {
            Ok(built) => built,
            Err(e) => {
                problems.push(format!("recordings not deleted: {e}"));
                return Ok(PassEnd::Done);
            }
        };
        let mut walk: Option<RecordingWalk> = None;
        loop {
            if !self.keep(lease).await? {
                return Ok(PassEnd::Lost);
            }
            if self.halting() {
                return Ok(PassEnd::Stopped);
            }
            let Some(step) = self.unless_halted(self.step(settings, started_with)).await else {
                return Ok(PassEnd::Stopped);
            };
            let Some((lock, policy)) = step? else {
                return Ok(PassEnd::Changed);
            };
            // With the buckets of files: a file listed by the pipeline leaves the recording
            // bucket only when one of them has its own copy.
            let jobs = self.jobs_for_objects(&policy);
            let walk = walk.get_or_insert_with(|| {
                let mut walk = jobs.recording_walk();
                walk.keep(built.clone());
                walk
            });
            // Read under the lock: a session followed since the pass began counts.
            let followed = match self.followed_sessions().await {
                Ok(followed) => followed,
                Err(e) => {
                    problems.push(format!("recordings not deleted: {e}"));
                    break;
                }
            };
            let gate = Gate {
                retention: self,
                lock: &lock,
                since: Instant::now(),
            };
            let step = jobs
                .expire_recordings_step(walk, counting, &followed, Some(&gate))
                .await;
            done.clone_from(&walk.report);
            if let Err(e) = step {
                problems.push(format!("expired recordings not deleted: {e}"));
                break;
            }
            if walk.done() {
                break;
            }
        }
        if counting {
            if done.deleted > 0 {
                problems.push(format!(
                    "recordings were only counted: {} are past their period, deletion starts one \
                     interval after the first count",
                    done.deleted
                ));
            }
            *done = RecordingExpiryReport::default();
        }
        Ok(PassEnd::Done)
    }

    /// What the expiry of a pass leaves to say.
    pub(super) async fn recording_problems(
        &self,
        policy: &RetentionPolicy,
        done: &RecordingExpiryReport,
        problems: &mut Vec<String>,
    ) {
        if self.recordings.is_none() {
            return;
        }
        problems.extend(done.failures.iter().cloned());
        if done.failed > 0 {
            problems.push(format!("{} recordings could not be deleted", done.failed));
        }
        if done.kept_unsure > 0 {
            problems.push(format!(
                "{} recordings kept: which alerts hold their sessions could not be told",
                done.kept_unsure
            ));
        }
        let jobs = self.jobs(policy);
        match jobs.recordings_blocking().await {
            Ok(0) => {}
            Ok(n) => problems.push(format!(
                "{n} recordings are not read yet (older than a day, or found through a session's \
                 summary): no recorded object is deleted until they are"
            )),
            Err(e) => problems.push(format!("recordings not counted: {e}")),
        }
        match jobs.recordings_unmarked().await {
            Ok(0) => {}
            Ok(n) => problems.push(format!(
                "{n} recordings of the last 7 days come from farm nodes that do not mark the bytes \
                 they offer again: no recorded object is deleted until those nodes are upgraded"
            )),
            Err(e) => problems.push(format!("recordings not counted: {e}")),
        }
        let unreadable = async {
            let n = jobs.recordings_at(RecordingStatus::Unreadable).await?;
            if n == 0 {
                return Ok((0, Vec::new()));
            }
            let query = ListQuery::new(NAMED).when(Cond::Eq(
                "status".into(),
                SqlValue::Text(RecordingStatus::Unreadable.as_str().to_owned()),
            ));
            let page = self.state.list::<RecordingRow>(&query).await?;
            let named: Vec<String> = page
                .items
                .into_iter()
                .map(|r| r.record.session_id)
                .collect();
            Ok::<_, rsh_store::StoreError>((n, named))
        };
        match unreadable.await {
            Ok((n, named)) => {
                if n > 0 {
                    problems.push(format!(
                        "{n} recordings cannot be read and what they name is kept (sessions {})",
                        named.join(", ")
                    ));
                }
                if let Err(e) = self.change_recordings_record(|r| r.unreadable = n).await {
                    problems.push(format!("recordings not recorded: {e}"));
                }
            }
            Err(e) => problems.push(format!("unreadable recordings not counted: {e}")),
        }
    }

    /// Counts a part of the objects that nothing names, when a count is under way or due.
    pub(super) async fn count_unnamed(
        &self,
        lease: &Lease,
        policy: &RetentionPolicy,
        problems: &mut Vec<String>,
    ) -> Result<(), String> {
        if self.recordings.is_none() {
            return Ok(());
        }
        let record = self.recordings_record().await?.map(|r| r.1);
        let record = record.unwrap_or_default();
        let now = self.now();
        let due = record.counting.after.is_some()
            || record.unnamed.as_ref().is_none_or(|c| {
                now.duration_since(c.at)
                    .is_some_and(|age| age >= COUNT_EVERY)
            });
        if !due {
            return Ok(());
        }
        let jobs = self.jobs(policy);
        let mut walk = UnnamedWalk {
            after: record.counting.after,
            objects: record.counting.objects,
            bytes: record.counting.bytes,
            done: false,
        };
        for _ in 0..COUNT_PAGES {
            // A protection that waits, or a server that stops, ends the count of this pass:
            // it goes on with the next.
            let wanted = self.waiting.load(Ordering::SeqCst) > 0;
            if walk.done || wanted || self.halting() || !self.keep(lease).await? {
                break;
            }
            match self.unless_halted(jobs.count_unnamed_step(&mut walk)).await {
                Some(Ok(())) => {}
                Some(Err(e)) => {
                    problems.push(format!("stored objects not counted: {e}"));
                    break;
                }
                None => break,
            }
        }
        self.change_recordings_record(|r| {
            if walk.done {
                r.counting = Counting::default();
                r.unnamed = Some(Counted {
                    at: now,
                    objects: walk.objects,
                    bytes: walk.bytes,
                });
            } else {
                r.counting = Counting {
                    after: walk.after.clone(),
                    objects: walk.objects,
                    bytes: walk.bytes,
                };
            }
        })
        .await?;
        Ok(())
    }

    /// What the console shows of the recordings.
    pub(super) async fn recordings_view(&self) -> Result<Option<RecordingsView>, String> {
        Ok(self
            .recordings_record()
            .await?
            .map(|(_, r)| RecordingsView {
                unreadable: r.unreadable,
                unnamed: r.unnamed.map(|c| UnnamedObjects {
                    objects: c.objects,
                    bytes: c.bytes,
                    counted_at: c.at,
                }),
            }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_hold_that_leaves_a_recording_unmarked_is_refused_and_names_the_sessions() {
        let mut report = LegalHoldReport::default();
        assert!(covered(&report).is_ok());
        report.recordings_uncovered = vec!["ses_a".into(), "ses_b".into()];
        for (unlisted, unreadable, unknown) in [(1, 0, 0), (0, 1, 0), (0, 0, 1)] {
            report.recordings_unlisted = unlisted;
            report.recordings_unreadable = unreadable;
            report.recordings_unknown = unknown;
            let refused = covered(&report).expect_err("not covered");
            let said = refused.detail.expect("a detail");
            assert!(said.contains("sessions ses_a, ses_b"), "{said}");
        }
    }
}
