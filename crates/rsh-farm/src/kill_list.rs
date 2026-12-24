//! Polling the control plane's signed kill list (FR-51).
//!
//! The list is verified like the desired state (kind, key id, Ed25519 signature) and applied
//! on its own loop: it does not wait for the desired state, and applies when the desired state
//! cannot be published at all. It is complete, so a switch it no longer names is released, and
//! for that reason only a **current** list of the applied generation or a newer one releases
//! anything. Current means signed within `max_age_ms` (300 s) by this node's clock.
//!
//! | List received | Effect |
//! |---|---|
//! | newer or the same one signed again, current | replaces the switches applied |
//! | newer but not current | its switches are added; none is released |
//! | older generation, current or not | its switches are added; none is released; reported |
//! | signed further ahead of this node's clock than `max_clock_skew_ms` | its switches are added; none is released; it does not count as heard |
//! | unreadable, unverifiable, too large, or none | the switches applied stay; reported |
//!
//! A switch of a scope this node does not know stops everything, and so do more added
//! switches than it keeps ([`TOO_MANY_SWITCHES`]).
//!
//! # A node nobody controls stops everything
//!
//! docs/01: a control-plane outage does not take decoys down. A node that cannot reach the
//! control plane runs on with what it has, across restarts, and reports it once the newest
//! list is older than `max_age_ms`. Once the newest list it heard was signed longer ago than
//! `dark_after_ms` (a day), and before it has heard one at all, it stops everything
//! ([`CONTROL_PLANE_SILENT`]) and says why; only a signed list ends that.
//!
//! How long ago is taken from the signing time, less the tolerated clock error, so recorded
//! lists played back never make the signer look alive later than it was. From then on it
//! grows by the monotonic clock and is written to disk ([`KILL_HEARD_FILE`]), so that neither
//! a restart nor a clock set back makes the list younger. A list file without `max_age_ms` is
//! not aged at all.
//!
//! # What is stored
//!
//! The lists applied are kept under the state directory and applied at start, whatever their
//! age, before anything is served. Two failures keep things stopped:
//!
//! - **What is stored cannot be used** (truncated, unreadable, signed by a key no longer
//!   trusted): the node cannot know what was stopped, so it stops everything
//!   ([`STORED_LIST_UNUSABLE`]) until a current list is accepted.
//! - **What is applied cannot be stored**: it stays applied, the write is retried at every
//!   poll, and the node reports it ([`KillListManager::problem`]) until it is on disk.

use std::collections::BTreeSet;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use parking_lot::Mutex;
use rsh_base::{BoxFuture, Env};
use rsh_core::Timestamp;
use rsh_core::fleet::kill::{DEFAULT_MAX_KILL_PAYLOAD, KillEntry, KillList, KillScope};
use rsh_core::fleet::signing::{SignedDocument, TrustedKeys};
use serde::{Deserialize, Serialize};

use crate::config::{DesiredStateConfig, KillListPlan, MAX_KILL_POLL_MS, MAX_KILL_TIMEOUT_MS};
use crate::desired::{HttpsSource, trusted_keys};
use crate::error::FarmError;

/// Name of the stored copy of the list applied, under the state directory.
pub const KILL_LIST_FILE: &str = "kill-switches.last.json";
/// Name of the stored switches that lists could only add.
pub const KILL_ADDITIONS_FILE: &str = "kill-switches.additions.json";
/// Name of the stored date of the newest list heard, under the state directory.
pub const KILL_HEARD_FILE: &str = "kill-switches.heard.json";
/// Id of the global switch a node raises itself while what an earlier run stored is unusable.
pub const STORED_LIST_UNUSABLE: &str = "stored-list-unusable";
/// Id of the global switch a node raises itself while it has no list recent enough.
pub const CONTROL_PLANE_SILENT: &str = "control-plane-silent";
/// Id of the global switch a node raises itself when lists add more switches than it keeps.
pub const TOO_MANY_SWITCHES: &str = "too-many-switches";
/// Request header: the generation of the list this node applies.
pub const GENERATION_HEADER: &str = "rsh-kill-generation";
/// Request header: [`KillStatus`] of this node.
pub const STATUS_HEADER: &str = "rsh-kill-status";
/// Most switches kept from lists that could only add.
const MAX_ADDITIONS: usize = 20_000;
/// The growing age of the newest list heard is written when it grew by this much.
const SAVE_EVERY: i128 = 60 * SECOND;
const SECOND: i128 = 1_000_000_000;

/// How the node's kill list stands.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum KillStatus {
    /// No list was ever accepted.
    #[default]
    Missing,
    /// The newest list is applied.
    Applied,
    /// The list is older than `max_age_ms`.
    Stale,
    /// The last document was refused (signature, format, or rollback).
    Refused,
    /// The last fetch failed.
    Unreachable,
    /// Applied, but not on disk: a restart would not know it.
    Unsaved,
}

impl KillStatus {
    /// The wire spelling ([`STATUS_HEADER`]).
    pub fn as_str(self) -> &'static str {
        match self {
            KillStatus::Missing => "missing",
            KillStatus::Applied => "applied",
            KillStatus::Stale => "stale",
            KillStatus::Refused => "refused",
            KillStatus::Unreachable => "unreachable",
            KillStatus::Unsaved => "unsaved",
        }
    }
}

/// The switches a node holds from the signed lists, for monitoring.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KillCounts {
    /// Switches in force: those of the applied list and those added by lists that could not
    /// replace it.
    pub engaged: usize,
    /// Of those, the ones the control plane has not been told of: not part of a list whose
    /// generation a later fetch carried to it. It never learns of an addition. `None` for a
    /// source there is nothing to tell (a file).
    pub unacknowledged: Option<usize>,
    /// Whether the node itself stops everything (stored lists unusable, nothing signed
    /// recently enough, more switches than the limit).
    pub stops_everything: bool,
}

/// What a node tells the control plane with each fetch.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KillReport {
    /// Generation of the list applied (0: none). While the applied list is not on disk, that
    /// of the one that is: the control plane is told only what a restart would still know.
    pub generation: u64,
    /// Standing.
    pub status: KillStatus,
}

/// A source of signed kill lists (bytes of a `SignedDocument` JSON).
pub trait KillListSource: Send + Sync + 'static {
    /// Where the list comes from, for logs.
    fn describe(&self) -> String;
    /// Fetches the current list.
    fn fetch(&self, report: KillReport) -> BoxFuture<'_, Result<Vec<u8>, FarmError>>;
    /// Whether the report given to [`Self::fetch`] reaches the control plane.
    fn acknowledges(&self) -> bool {
        true
    }
}

/// The control plane, over the HTTPS client of the desired-state pull.
#[derive(Debug)]
pub struct HttpsKillSource(HttpsSource);

impl KillListSource for HttpsKillSource {
    fn describe(&self) -> String {
        format!("control plane {}", self.0.url())
    }

    fn fetch(&self, report: KillReport) -> BoxFuture<'_, Result<Vec<u8>, FarmError>> {
        Box::pin(async move {
            self.0
                .get(&[
                    (GENERATION_HEADER, report.generation.to_string()),
                    (STATUS_HEADER, report.status.as_str().to_owned()),
                ])
                .await
        })
    }
}

/// A local file.
#[derive(Debug)]
struct FileKillSource {
    path: PathBuf,
    max: u64,
}

impl KillListSource for FileKillSource {
    fn describe(&self) -> String {
        format!("file {}", self.path.display())
    }

    fn acknowledges(&self) -> bool {
        false
    }

    fn fetch(&self, _report: KillReport) -> BoxFuture<'_, Result<Vec<u8>, FarmError>> {
        Box::pin(async move {
            let meta = tokio::fs::metadata(&self.path)
                .await
                .map_err(|e| FarmError::io(&self.path, e))?;
            if meta.len() > self.max {
                return Err(FarmError::DesiredState(format!(
                    "{} is larger than {} bytes",
                    self.path.display(),
                    self.max
                )));
            }
            tokio::fs::read(&self.path)
                .await
                .map_err(|e| FarmError::io(&self.path, e))
        })
    }
}

/// The newest list heard.
#[derive(Clone, Copy, Debug)]
struct Heard {
    /// Its signing time, nanoseconds since the Unix epoch.
    issued: i128,
    /// The monotonic instant (nanoseconds) it counts as signed at; before the origin of the
    /// monotonic clock when it was old already.
    since: i128,
}

/// [`KILL_HEARD_FILE`].
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
struct StoredHeard {
    /// Signing time, nanoseconds since the Unix epoch.
    issued: i64,
    /// Its age when this was written.
    age_secs: u64,
}

#[derive(Debug, Default)]
struct ListState {
    /// The newest list applied whole.
    full: Option<KillList>,
    /// Generation of the list on disk (0: none).
    stored: u64,
    /// The signed document `full` arrived in.
    raw: Vec<u8>,
    /// Switches of lists that could not replace it.
    additions: BTreeSet<KillEntry>,
    /// Some of those did not fit: everything is stopped.
    overflow: bool,
    heard: Option<Heard>,
    /// Signing time and age of `heard` as last written.
    dated: Option<(i128, i128)>,
    /// Why everything is stopped for lack of a recent list.
    dark: Option<&'static str>,
    status: KillStatus,
    problem: Option<String>,
    /// Why the stored lists could not be used. While set, everything is stopped.
    held: Option<String>,
    /// Why what is applied is not on disk.
    unsaved: Option<String>,
    /// The switches of the applied list whose generation a fetch carried to the control plane.
    acknowledged: BTreeSet<KillEntry>,
    /// When a list with a good signature was last received (Unix seconds; 0: never).
    pulled: u64,
}

fn global(id: &str) -> KillEntry {
    KillEntry {
        id: id.to_owned(),
        scope: KillScope::Global,
        target: None,
    }
}

impl ListState {
    fn entries(&self) -> Vec<KillEntry> {
        let full = self.full.iter().flat_map(|l| l.engaged.iter());
        let own = [
            self.held.is_some().then_some(STORED_LIST_UNUSABLE),
            self.overflow.then_some(TOO_MANY_SWITCHES),
            self.dark.is_some().then_some(CONTROL_PLANE_SILENT),
        ];
        full.chain(self.additions.iter())
            .cloned()
            .chain(own.into_iter().flatten().map(global))
            .collect()
    }

    /// Keeps one added switch; one that does not fit stops everything.
    fn keep(&mut self, e: KillEntry) {
        if self.additions.len() < MAX_ADDITIONS || self.additions.contains(&e) {
            self.additions.insert(e);
        } else {
            self.overflow = true;
        }
    }

    /// Adds the switches of `list`; an error when they do not all fit.
    fn add(&mut self, list: &KillList) -> Result<(), String> {
        let applied: BTreeSet<&KillEntry> =
            self.full.iter().flat_map(|l| l.engaged.iter()).collect();
        let new: Vec<KillEntry> = list
            .engaged
            .iter()
            .filter(|e| !applied.contains(e))
            .cloned()
            .collect();
        for e in new {
            self.keep(e);
        }
        if self.overflow {
            return Err(format!(
                "more than {MAX_ADDITIONS} switches added: everything is stopped"
            ));
        }
        Ok(())
    }
}

/// Fetches, screens, keeps and reports the kill list.
pub struct KillListManager {
    source: Arc<dyn KillListSource>,
    keys: TrustedKeys,
    max_payload: usize,
    interval: Duration,
    timeout: Duration,
    max_age: Option<Duration>,
    /// Nanoseconds, like the other ages.
    dark_after: Option<i128>,
    skew: i128,
    state_dir: Option<PathBuf>,
    env: Arc<dyn Env>,
    state: Mutex<ListState>,
    /// Held for a whole poll: an earlier answer must not be read after a later one.
    polling: tokio::sync::Mutex<()>,
    errors: AtomicU64,
}

impl std::fmt::Debug for KillListManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KillListManager")
            .field("source", &self.source.describe())
            .field("report", &self.report())
            .finish_non_exhaustive()
    }
}

/// The source `plan` describes.
pub fn source(
    plan: &KillListPlan,
    cfg: &DesiredStateConfig,
) -> Result<Arc<dyn KillListSource>, FarmError> {
    match (&plan.url, &plan.file) {
        (Some(url), _) => Ok(Arc::new(HttpsKillSource(HttpsSource::to(
            cfg,
            url.clone(),
            Duration::from_millis(plan.timeout_ms),
        )?))),
        (None, Some(path)) => Ok(Arc::new(FileKillSource {
            path: path.clone(),
            max: document_limit(),
        })),
        (None, None) => Err(FarmError::Config(
            "safety.kill_list: set `url` or `file`".into(),
        )),
    }
}

/// Largest signed document: the payload, escaped in a JSON string, and its envelope.
fn document_limit() -> u64 {
    u64::try_from(DEFAULT_MAX_KILL_PAYLOAD.saturating_mul(2)).unwrap_or(u64::MAX)
}

fn directory_of(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

/// Makes a rename or removal in `dir` survive a power loss.
fn sync_directory(dir: &Path) -> std::io::Result<()> {
    std::fs::File::open(dir)?.sync_all()
}

/// Replaces `path` with `bytes`: after a crash it holds the old content or all of the new.
fn write_atomically(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    let dir = directory_of(path);
    std::fs::create_dir_all(dir)?;
    let mut file = std::fs::File::create(&tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&tmp, path)?;
    sync_directory(dir)
}

fn read_limited(path: &Path) -> Result<Option<Vec<u8>>, FarmError> {
    match std::fs::metadata(path) {
        Ok(m) if m.len() > document_limit() => Err(FarmError::DesiredState(format!(
            "{} is too large",
            path.display()
        ))),
        Ok(_) => std::fs::read(path)
            .map(Some)
            .map_err(|e| FarmError::io(path, e)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(FarmError::io(path, e)),
    }
}

impl KillListManager {
    /// A manager polling `source` as `plan` says, with the keys of `cfg`.
    pub fn new(
        source: Arc<dyn KillListSource>,
        plan: &KillListPlan,
        cfg: &DesiredStateConfig,
        state_dir: Option<&Path>,
        env: Arc<dyn Env>,
    ) -> Result<Self, FarmError> {
        let nanos = |ms: u64| i128::from(ms).saturating_mul(1_000_000);
        let manager = Self {
            source,
            keys: trusted_keys(cfg)?,
            max_payload: DEFAULT_MAX_KILL_PAYLOAD,
            // Bounded whatever the plan says: together they keep a kill within 60 s.
            interval: Duration::from_millis(plan.poll_interval_ms.clamp(100, MAX_KILL_POLL_MS)),
            timeout: Duration::from_millis(plan.timeout_ms.clamp(100, MAX_KILL_TIMEOUT_MS)),
            max_age: plan.max_age_ms.map(Duration::from_millis),
            dark_after: plan.dark_after_ms.map(nanos),
            skew: nanos(plan.max_clock_skew_ms),
            state_dir: state_dir.map(Path::to_path_buf),
            env,
            state: Mutex::new(ListState::default()),
            polling: tokio::sync::Mutex::new(()),
            errors: AtomicU64::new(0),
        };
        manager.judge(&mut manager.state.lock());
        Ok(manager)
    }

    /// The poll interval.
    pub fn interval(&self) -> Duration {
        self.interval
    }

    /// The switches to apply.
    pub fn entries(&self) -> Vec<KillEntry> {
        self.state.lock().entries()
    }

    fn wall(&self) -> i128 {
        Timestamp::now(self.env.as_ref()).unix_nanos()
    }

    fn mono(&self) -> i128 {
        i128::try_from(self.env.monotonic().as_nanos()).unwrap_or(i128::MAX)
    }

    /// Signed further ahead than this node's clock may be wrong. Lists that are not aged are
    /// not judged.
    fn ahead(&self, list: &KillList) -> bool {
        self.max_age.is_some()
            && self.wall().saturating_sub(list.issued_at.unix_nanos()) < self.skew.saturating_neg()
    }

    /// Current enough to release a switch.
    fn fresh(&self, list: &KillList) -> bool {
        self.max_age.is_none_or(|max| {
            let age = self.wall().saturating_sub(list.issued_at.unix_nanos());
            !self.ahead(list) && u128::try_from(age).map_or(true, |age| age <= max.as_nanos())
        })
    }

    /// How long ago the newest list heard was signed.
    fn silence(&self, s: &ListState) -> Option<i128> {
        s.heard.map(|h| self.mono().saturating_sub(h.since).max(0))
    }

    /// Takes a list signed `age` ago by this node's clock as heard.
    fn hear(&self, s: &mut ListState, issued: i128, age: i128) {
        let since = self
            .mono()
            .saturating_sub(age.saturating_sub(self.skew).max(0));
        if s.heard.is_none_or(|h| since >= h.since) {
            s.heard = Some(Heard { issued, since });
        }
    }

    /// Whether the node is stopped for lack of a recent list.
    fn judge(&self, s: &mut ListState) {
        let dark = self.dark_after.and_then(|after| match self.silence(s) {
            None => Some("no current kill list was ever heard"),
            Some(q) if q >= after => Some("no kill list signed recently enough"),
            Some(_) => None,
        });
        match (s.dark, dark) {
            (None, Some(why)) => tracing::error!(why, "everything is stopped"),
            (Some(_), None) => tracing::info!("the control plane is heard again"),
            _ => {}
        }
        s.dark = dark;
    }

    /// Whether the date of the newest list heard has to be written again.
    fn undated(&self, s: &ListState) -> bool {
        self.dark_after.is_some()
            && s.heard.is_some_and(|h| {
                let age = self.mono().saturating_sub(h.since);
                s.dated.is_none_or(|(issued, written)| {
                    h.issued.saturating_sub(issued).saturating_abs() >= SAVE_EVERY
                        || age.saturating_sub(written).saturating_abs() >= SAVE_EVERY
                })
            })
    }

    fn standing(&self, s: &ListState) -> KillStatus {
        match &s.full {
            Some(l) if s.status == KillStatus::Applied && !self.fresh(l) => KillStatus::Stale,
            _ => s.status,
        }
    }

    /// What the next fetch reports.
    pub fn report(&self) -> KillReport {
        let s = self.state.lock();
        let status = self.standing(&s);
        if s.unsaved.is_some() {
            return KillReport {
                generation: s.stored,
                status: if status == KillStatus::Applied {
                    KillStatus::Unsaved
                } else {
                    status
                },
            };
        }
        KillReport {
            generation: s.full.as_ref().map_or(0, |l| l.generation),
            status,
        }
    }

    /// Generation of the list applied (0: none), on disk or not.
    pub fn applied_generation(&self) -> u64 {
        self.state.lock().full.as_ref().map_or(0, |l| l.generation)
    }

    /// How many switches the node holds, and whether it stops everything.
    pub fn counts(&self) -> KillCounts {
        let s = self.state.lock();
        let applied = s.full.iter().flat_map(|l| l.engaged.iter());
        let held: BTreeSet<&KillEntry> = applied.chain(s.additions.iter()).collect();
        let unacknowledged = self.source.acknowledges().then(|| {
            held.iter()
                .filter(|e| !s.acknowledged.contains(**e))
                .count()
        });
        KillCounts {
            engaged: held.len(),
            unacknowledged,
            stops_everything: s.held.is_some() || s.overflow || s.dark.is_some(),
        }
    }

    /// When a list with a good signature was last received, in Unix seconds; 0 if none was by
    /// this process.
    pub fn last_pull(&self) -> u64 {
        self.state.lock().pulled
    }

    /// Why the node cannot be sure it applies the current switches, or will after a restart.
    pub fn problem(&self) -> Option<String> {
        let s = self.state.lock();
        let status = self.standing(&s);
        let dark = s.dark.map(|why| format!("everything is stopped: {why}"));
        let silent = match (self.dark_after, self.max_age, self.silence(&s)) {
            (Some(after), Some(max), Some(q))
                if s.dark.is_none() && u128::try_from(q).is_ok_and(|q| q > max.as_nanos()) =>
            {
                Some(format!(
                    "no list signed in the last {} s; after {} s everything is stopped",
                    q / SECOND,
                    after / SECOND
                ))
            }
            _ => None,
        };
        let list = match &s.problem {
            Some(p) => Some(p.clone()),
            None if status == KillStatus::Applied => None,
            None if status == KillStatus::Stale => Some("the list is stale".to_owned()),
            None => Some("no list received yet".to_owned()),
        };
        let held = s
            .held
            .as_ref()
            .map(|why| format!("everything is stopped until a current list is accepted ({why})"));
        let all: Vec<String> = [held, dark, list, silent, s.unsaved.clone()]
            .into_iter()
            .flatten()
            .collect();
        (!all.is_empty()).then(|| all.join("; "))
    }

    /// Age of the applied list.
    pub fn age(&self) -> Option<Duration> {
        let s = self.state.lock();
        let issued = s.full.as_ref()?.issued_at.unix_nanos();
        let now = Timestamp::now(self.env.as_ref()).unix_nanos();
        // A list signed a little ahead of this node's clock is new, not of unknown age.
        u64::try_from(now.saturating_sub(issued).max(0))
            .ok()
            .map(Duration::from_nanos)
    }

    /// Fetches and documents refused.
    pub fn errors(&self) -> u64 {
        self.errors.load(Ordering::Relaxed)
    }

    fn file(&self, name: &str) -> Option<PathBuf> {
        self.state_dir.as_ref().map(|d| d.join(name))
    }

    /// Takes up the lists stored by an earlier run; returns whether there is a switch to
    /// apply. A stored list that is there and cannot be used stops everything.
    pub fn load_stored(&self) -> bool {
        let mut s = self.state.lock();
        let mut unusable = Vec::new();
        if let Some(path) = self.file(KILL_LIST_FILE) {
            let stored = read_limited(&path)
                .and_then(|b| b.map(|b| self.verify(&b).map(|l| (l, b))).transpose());
            match stored {
                Ok(Some((list, raw))) => {
                    s.stored = list.generation;
                    s.full = Some(list);
                    s.raw = raw;
                    // Its age is judged like any other's: stale until the source confirms.
                    s.status = KillStatus::Applied;
                }
                Ok(None) => {}
                Err(e) => unusable.push(format!("stored kill list: {e}")),
            }
        }
        if let Some(path) = self.file(KILL_ADDITIONS_FILE) {
            let stored = read_limited(&path).and_then(|b| {
                b.map(|b| {
                    serde_json::from_slice::<Vec<KillEntry>>(&b)
                        .map_err(|e| FarmError::DesiredState(e.to_string()))
                })
                .transpose()
            });
            match stored {
                Ok(Some(entries)) => {
                    for e in entries {
                        if e == global(TOO_MANY_SWITCHES) {
                            s.overflow = true;
                        } else {
                            s.keep(e);
                        }
                    }
                }
                Ok(None) => {}
                Err(e) => unusable.push(format!("stored kill-list additions: {e}")),
            }
        }
        if self.dark_after.is_some()
            && let Err(e) = self.restore_heard(&mut s)
        {
            unusable.push(format!("stored date of the kill list: {e}"));
        }
        if !unusable.is_empty() {
            let why = unusable.join("; ");
            tracing::error!(error = %why, "stored kill switches unusable: everything is stopped");
            s.held = Some(why);
        }
        self.judge(&mut s);
        !s.entries().is_empty()
    }

    /// The newest list heard by an earlier run: as old as the wall clock says, and at least as
    /// old as it was when written. With the clock behind its signing time by more than the
    /// tolerated error its age cannot be told, and it does not count.
    fn restore_heard(&self, s: &mut ListState) -> Result<(), FarmError> {
        let stored = match self.file(KILL_HEARD_FILE) {
            Some(path) => read_limited(&path)?
                .map(|b| {
                    serde_json::from_slice::<StoredHeard>(&b)
                        .map_err(|e| FarmError::DesiredState(e.to_string()))
                })
                .transpose()?,
            None => None,
        };
        let written = stored.map(|h| {
            (
                i128::from(h.issued),
                i128::from(h.age_secs).saturating_mul(SECOND),
            )
        });
        let listed = s.full.as_ref().map(|l| l.issued_at.unix_nanos());
        let Some(issued) = listed.max(written.map(|w| w.0)) else {
            return Ok(());
        };
        let wall = self.wall().saturating_sub(issued);
        if wall >= self.skew.saturating_neg() {
            let age = wall.max(written.map_or(0, |w| w.1)).max(0);
            s.heard = Some(Heard {
                issued,
                since: self.mono().saturating_sub(age),
            });
        }
        s.dated = written;
        Ok(())
    }

    fn verify(&self, bytes: &[u8]) -> Result<KillList, FarmError> {
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > document_limit() {
            return Err(FarmError::DesiredState("the kill list is too large".into()));
        }
        let doc: SignedDocument = serde_json::from_slice(bytes)
            .map_err(|e| FarmError::DesiredState(format!("not a signed document: {e}")))?;
        KillList::verify(&doc, &self.keys, self.max_payload)
            .map_err(|e| FarmError::Signature(e.to_string()))
    }

    /// Fetches the list once. Returns whether the switches to apply changed, by what was
    /// received or by the time that passed.
    pub async fn poll(&self) -> bool {
        let _polling = self.polling.lock().await;
        // Also when this fetch fails: what is applied has to reach the disk.
        let before = {
            let mut s = self.state.lock();
            if s.unsaved.is_some() {
                self.persist(&mut s, true);
            }
            s.entries()
        };
        let report = self.report();
        // What the control plane learns of if this fetch reaches it: the report names the
        // generation of exactly these switches.
        let told: BTreeSet<KillEntry> = {
            let s = self.state.lock();
            // While the list is not stored, the report names another one.
            s.full
                .iter()
                .filter(|_| s.unsaved.is_none())
                .flat_map(|l| l.engaged.iter().cloned())
                .collect()
        };
        let fetched = tokio::time::timeout(self.timeout, self.source.fetch(report))
            .await
            .unwrap_or_else(|_| Err(FarmError::Pull("fetch timed out".into())));
        if fetched.is_ok() {
            self.state.lock().acknowledged = told;
        }
        match fetched.map(|bytes| (self.verify(&bytes), bytes)) {
            Ok((Ok(list), bytes)) => {
                let now = u64::try_from(self.wall() / SECOND).unwrap_or(0);
                self.state.lock().pulled = now;
                self.accept(list, &bytes);
            }
            Ok((Err(e), _)) => self.failed(KillStatus::Refused, e.to_string()),
            Err(e) if e.is_refusal() => self.failed(KillStatus::Refused, e.to_string()),
            Err(e) => self.failed(KillStatus::Unreachable, e.to_string()),
        }
        let mut s = self.state.lock();
        self.judge(&mut s);
        if self.undated(&s) {
            self.persist(&mut s, false);
        }
        s.entries() != before
    }

    fn failed(&self, status: KillStatus, why: String) {
        self.errors.fetch_add(1, Ordering::Relaxed);
        let mut s = self.state.lock();
        if s.problem.as_deref() != Some(why.as_str()) {
            tracing::error!(source = %self.source.describe(), error = %why, "kill list not applied; keeping the switches already applied");
        }
        s.status = status;
        s.problem = Some(why);
    }

    fn accept(&self, list: KillList, raw: &[u8]) {
        let ahead = self.ahead(&list);
        let fresh = self.fresh(&list);
        let age = self.wall().saturating_sub(list.issued_at.unix_nanos());
        let mut s = self.state.lock();
        let before = s.entries();
        let applied = s.full.as_ref().map(|l| l.generation);
        let generation = list.generation;
        let older = applied.is_some_and(|g| generation < g);
        if !ahead && (fresh || !older) {
            self.hear(&mut s, list.issued_at.unix_nanos(), age);
        }
        let (status, problem) = match applied {
            _ if ahead => {
                let added = s.add(&list).err();
                (
                    KillStatus::Refused,
                    Some(added.unwrap_or_else(|| {
                        format!(
                            "generation {generation} was signed at {}, ahead of this node's \
                             clock (one of the two clocks is wrong): its switches are added, \
                             none released",
                            list.issued_at
                        )
                    })),
                )
            }
            Some(g) if generation < g => {
                let added = s.add(&list).err();
                (
                    KillStatus::Refused,
                    Some(added.unwrap_or_else(|| {
                        format!(
                            "generation {generation} is older than the applied {g}: its switches \
                             are added, none released"
                        )
                    })),
                )
            }
            Some(g) if generation == g => {
                // A re-signed copy of the same generation confirms it is current.
                let added = s.add(&list).err();
                let confirmed = s.full.as_ref().is_some_and(|f| f.engaged == list.engaged);
                if confirmed && fresh {
                    s.held = None;
                    s.full = Some(list);
                    s.raw = raw.to_vec();
                }
                (KillStatus::Applied, added)
            }
            _ if !fresh => {
                let added = s.add(&list).err();
                (
                    KillStatus::Stale,
                    Some(added.unwrap_or_else(|| {
                        format!(
                            "generation {generation} was signed at {}, too long ago: its \
                             switches are added, none released",
                            list.issued_at
                        )
                    })),
                )
            }
            _ => {
                s.full = Some(list);
                s.raw = raw.to_vec();
                s.additions.clear();
                s.overflow = false;
                s.held = None;
                (KillStatus::Applied, None)
            }
        };
        if problem.is_some() {
            self.errors.fetch_add(1, Ordering::Relaxed);
            if s.problem != problem {
                tracing::error!(source = %self.source.describe(), problem = ?problem, "kill list");
            }
        }
        s.status = status;
        s.problem = problem;
        if s.entries() != before || s.full.as_ref().map(|l| l.generation) != applied {
            self.persist(&mut s, true);
        }
    }

    /// Stores what is applied and remembers a failure. Not while the stored lists are
    /// unusable: they are what stops the node again after a restart.
    /// With `lists`, the lists and their date; else the date only.
    fn persist(&self, s: &mut ListState, lists: bool) {
        if s.held.is_some() {
            return;
        }
        let stored = if lists { self.store(s) } else { Ok(()) };
        match stored.and_then(|()| self.store_date(s)) {
            Ok(()) => {
                if lists {
                    s.stored = s.full.as_ref().map_or(0, |l| l.generation);
                    if s.unsaved.take().is_some() {
                        tracing::info!("kill list stored");
                    }
                }
            }
            Err(e) => {
                let why = format!("kill list not stored, a restart would not know it: {e}");
                if s.unsaved.as_ref() != Some(&why) {
                    tracing::error!(error = %why, "kill list");
                    self.errors.fetch_add(1, Ordering::Relaxed);
                }
                s.unsaved = Some(why);
            }
        }
    }

    fn store(&self, s: &ListState) -> std::io::Result<()> {
        if let Some(path) = self.file(KILL_LIST_FILE)
            && !s.raw.is_empty()
        {
            write_atomically(&path, &s.raw)?;
        }
        if let Some(path) = self.file(KILL_ADDITIONS_FILE) {
            if s.additions.is_empty() && !s.overflow {
                match std::fs::remove_file(&path) {
                    Ok(()) => sync_directory(directory_of(&path))?,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e),
                }
            } else {
                let marker = s.overflow.then(|| global(TOO_MANY_SWITCHES));
                let entries: Vec<&KillEntry> = s.additions.iter().chain(&marker).collect();
                write_atomically(&path, &serde_json::to_vec(&entries)?)?;
            }
        }
        Ok(())
    }

    fn store_date(&self, s: &mut ListState) -> std::io::Result<()> {
        let (Some(path), Some(h), Some(_)) = (self.file(KILL_HEARD_FILE), s.heard, self.dark_after)
        else {
            return Ok(());
        };
        let age = self.mono().saturating_sub(h.since).max(0);
        let stored = StoredHeard {
            issued: i64::try_from(h.issued).unwrap_or(i64::MAX),
            age_secs: u64::try_from(age / SECOND).unwrap_or(u64::MAX),
        };
        write_atomically(&path, &serde_json::to_vec(&stored)?)?;
        s.dated = Some((h.issued, age));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsh_base::TestEnv;
    use rsh_core::fleet::kill::KillScope;
    use rsh_core::fleet::signing::{SigningKey, generate_signing_key};

    /// Serves what the test put there.
    #[derive(Default)]
    struct Served(Mutex<Option<Vec<u8>>>, Mutex<Vec<KillReport>>);

    impl KillListSource for Served {
        fn describe(&self) -> String {
            "test".into()
        }

        fn fetch(&self, report: KillReport) -> BoxFuture<'_, Result<Vec<u8>, FarmError>> {
            self.1.lock().push(report);
            let out = self
                .0
                .lock()
                .clone()
                .ok_or_else(|| FarmError::Pull("down".into()));
            Box::pin(async move { out })
        }
    }

    struct Rig {
        env: Arc<TestEnv>,
        key: SigningKey,
        served: Arc<Served>,
        dir: tempfile::TempDir,
    }

    impl Rig {
        fn new() -> Self {
            let env = Arc::new(TestEnv::default());
            let key = generate_signing_key(env.as_ref());
            Self {
                env,
                key,
                served: Arc::new(Served::default()),
                dir: tempfile::tempdir().unwrap_or_else(|e| panic!("{e}")),
            }
        }

        fn manager(&self) -> KillListManager {
            self.node(self.env.clone(), None)
        }

        /// A node on `env` that stops everything after `dark` without a list.
        fn node(&self, env: Arc<dyn Env>, dark: Option<Duration>) -> KillListManager {
            let mut cfg = DesiredStateConfig::default();
            cfg.trusted_keys
                .insert("k".into(), hex::encode(self.key.verifying_key().as_bytes()));
            let plan = KillListPlan {
                url: None,
                file: None,
                poll_interval_ms: 1_000,
                timeout_ms: 1_000,
                max_age_ms: Some(60_000),
                dark_after_ms: dark.map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)),
                max_clock_skew_ms: 3_600_000,
            };
            KillListManager::new(self.served.clone(), &plan, &cfg, Some(self.dir.path()), env)
                .unwrap_or_else(|e| panic!("{e}"))
        }

        /// A list of the switches named, signed `age` ago.
        fn list(&self, generation: u64, age: Duration, ids: &[&str]) -> Vec<u8> {
            self.dated(generation, -nanos(age), ids)
        }

        /// A list signed `offset` nanoseconds from now.
        fn dated(&self, generation: u64, offset: i128, ids: &[&str]) -> Vec<u8> {
            let engaged = ids.iter().map(|id| switch(id, id)).collect();
            self.signed(generation, offset, engaged)
        }

        fn signed(&self, generation: u64, offset: i128, engaged: Vec<KillEntry>) -> Vec<u8> {
            let now = Timestamp::now(self.env.as_ref()).unix_nanos();
            let list = KillList {
                generation,
                issued_at: Timestamp::from_unix_nanos(now + offset)
                    .unwrap_or_else(|| panic!("a time out of range")),
                engaged,
            };
            let doc = list.sign(&self.key, "k").unwrap_or_else(|e| panic!("{e}"));
            serde_json::to_vec(&doc).unwrap_or_else(|e| panic!("{e}"))
        }

        fn serve(&self, bytes: Option<Vec<u8>>) {
            *self.served.0.lock() = bytes;
        }
    }

    fn nanos(d: Duration) -> i128 {
        i128::try_from(d.as_nanos()).unwrap_or(0)
    }

    fn switch(id: &str, target: &str) -> KillEntry {
        KillEntry {
            id: id.to_owned(),
            scope: KillScope::Decoy,
            target: Some(format!("dcy_{target}")),
        }
    }

    const MINUTE: Duration = Duration::from_secs(60);
    const HOUR: Duration = Duration::from_secs(3600);
    const DAY: Duration = Duration::from_secs(86_400);

    /// The clocks of one run of a node: the wall clock of `signer`, moved by `offset`
    /// seconds, and a monotonic clock that starts at zero.
    #[derive(Debug)]
    struct NodeClock {
        signer: Arc<TestEnv>,
        offset: std::sync::atomic::AtomicI64,
        run: TestEnv,
    }

    impl NodeClock {
        fn new(signer: &Arc<TestEnv>, offset: i64) -> Arc<Self> {
            Arc::new(Self {
                signer: signer.clone(),
                offset: offset.into(),
                run: TestEnv::default(),
            })
        }

        /// Time passes for this run while its wall clock stands still.
        fn advance_monotonic(&self, d: Duration) {
            self.run.advance(d);
        }
    }

    impl Env for NodeClock {
        fn now(&self) -> std::time::SystemTime {
            let offset = self.offset.load(Ordering::SeqCst);
            let by = Duration::from_secs(offset.unsigned_abs());
            if offset < 0 {
                self.signer.now() - by
            } else {
                self.signer.now() + by
            }
        }

        fn monotonic(&self) -> Duration {
            self.run.monotonic()
        }

        fn fill_random(&self, buf: &mut [u8]) {
            self.run.fill_random(buf);
        }
    }

    fn stopped_for_silence(m: &KillListManager) -> bool {
        m.entries()
            .iter()
            .any(|e| e.scope == KillScope::Global && e.id == CONTROL_PLANE_SILENT)
    }

    fn ids(m: &KillListManager) -> Vec<String> {
        let mut v: Vec<String> = m.entries().into_iter().map(|e| e.id).collect();
        v.sort();
        v
    }

    #[tokio::test]
    async fn only_a_fresh_newer_list_releases() {
        let rig = Rig::new();
        let m = rig.manager();
        assert!(!m.poll().await);
        assert_eq!(m.report().status, KillStatus::Unreachable);
        assert!(m.problem().is_some());

        rig.serve(Some(rig.list(5, Duration::ZERO, &["a", "b"])));
        assert!(m.poll().await);
        assert_eq!(ids(&m), ["a", "b"]);
        assert_eq!(m.problem(), None);
        assert_eq!(
            m.report(),
            KillReport {
                generation: 5,
                status: KillStatus::Applied
            }
        );

        // Nothing releases: a failed fetch, a forged or garbled document, an old list
        // replayed, an older generation, a newer list that is stale.
        for (served, status) in [
            (None, KillStatus::Unreachable),
            (Some(b"{}".to_vec()), KillStatus::Refused),
            (
                Some(rig.list(9, Duration::ZERO, &[]).split_off(1)),
                KillStatus::Refused,
            ),
            (
                Some(rig.list(3, Duration::from_secs(3600), &[])),
                KillStatus::Refused,
            ),
            (Some(rig.list(4, Duration::ZERO, &[])), KillStatus::Refused),
        ] {
            rig.serve(served);
            assert!(!m.poll().await);
            assert_eq!(ids(&m), ["a", "b"]);
            assert_eq!(m.report().status, status);
            assert!(m.problem().is_some());
        }
        // A stale or older list still adds.
        rig.serve(Some(rig.list(8, Duration::from_secs(3600), &["c"])));
        assert!(m.poll().await);
        assert_eq!(ids(&m), ["a", "b", "c"]);
        assert_eq!(m.report().status, KillStatus::Stale);
        rig.serve(Some(rig.list(2, Duration::ZERO, &["d"])));
        assert!(m.poll().await);
        assert_eq!(ids(&m), ["a", "b", "c", "d"]);

        // A fresh newer list is the whole truth again.
        rig.serve(Some(rig.list(9, Duration::ZERO, &["b"])));
        assert!(m.poll().await);
        assert_eq!(ids(&m), ["b"]);
        assert_eq!(m.problem(), None);
    }

    #[tokio::test]
    async fn a_list_that_is_not_re_signed_goes_stale() {
        let rig = Rig::new();
        let m = rig.manager();
        rig.serve(Some(rig.list(1, Duration::ZERO, &["a"])));
        m.poll().await;
        rig.env.advance(Duration::from_secs(61));
        assert_eq!(m.report().status, KillStatus::Stale);
        assert!(m.problem().is_some());
        // The same generation signed anew confirms it.
        rig.serve(Some(rig.list(1, Duration::ZERO, &["a"])));
        assert!(!m.poll().await);
        assert_eq!(m.report().status, KillStatus::Applied);
        assert_eq!(ids(&m), ["a"]);
    }

    fn mode(path: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
            .unwrap_or_else(|e| panic!("{e}"));
    }

    fn held(m: &KillListManager) -> bool {
        m.entries()
            .iter()
            .any(|e| e.scope == KillScope::Global && e.id == STORED_LIST_UNUSABLE)
    }

    #[tokio::test]
    async fn an_unusable_stored_list_stops_everything_until_a_fresh_one() {
        let rig = Rig::new();
        let good = rig.list(4, Duration::ZERO, &["a"]);
        let other = {
            let key = generate_signing_key(rig.env.as_ref());
            assert_ne!(key.verifying_key(), rig.key.verifying_key());
            let signed = Rig {
                env: rig.env.clone(),
                key,
                served: Arc::default(),
                dir: tempfile::tempdir().unwrap_or_else(|e| panic!("{e}")),
            };
            signed.list(4, Duration::ZERO, &["a"])
        };
        for (file, content) in [
            (KILL_LIST_FILE, Vec::new()),
            (KILL_LIST_FILE, good[..good.len() / 2].to_vec()),
            // Signed by a key this node does not trust.
            (KILL_LIST_FILE, other.clone()),
            (KILL_ADDITIONS_FILE, b"[{".to_vec()),
        ] {
            let _ = std::fs::remove_file(rig.dir.path().join(KILL_LIST_FILE));
            let _ = std::fs::remove_file(rig.dir.path().join(KILL_ADDITIONS_FILE));
            std::fs::write(rig.dir.path().join(file), &content).unwrap_or_else(|e| panic!("{e}"));
            rig.serve(None);
            let m = rig.manager();
            assert!(m.load_stored(), "{file}");
            assert!(held(&m), "{file}");
            m.poll().await;
            assert!(held(&m) && m.problem().is_some());
            // Neither a stale list nor a forged one releases it, and the stored file is
            // left as it is, so that another restart holds again.
            for served in [
                rig.list(9, Duration::from_secs(3600), &["b"]),
                other.clone(),
            ] {
                rig.serve(Some(served));
                m.poll().await;
                assert!(held(&m), "{file}");
            }
            assert_eq!(std::fs::read(rig.dir.path().join(file)).ok(), Some(content));
            assert!(rig.manager().load_stored(), "{file}");

            rig.serve(Some(rig.list(9, Duration::ZERO, &[])));
            assert!(m.poll().await);
            assert!(!held(&m));
            assert_eq!(m.problem(), None);
            let next = rig.manager();
            assert!(!next.load_stored(), "{file}");
            assert_eq!(next.report().generation, 9);
        }
    }

    #[tokio::test]
    async fn no_stored_list_holds_nothing() {
        let rig = Rig::new();
        let m = rig.manager();
        assert!(!m.load_stored());
        assert!(m.entries().is_empty());
    }

    #[tokio::test]
    async fn a_list_that_cannot_be_stored_is_retried_and_reported() {
        let rig = Rig::new();
        let m = rig.manager();
        // With 0o300 files can be written and renamed, but the directory cannot be opened to
        // be synced: that is not stored either. Permissions do not bind root: there a
        // directory in the list's place makes the write fail.
        mode(rig.dir.path(), 0o500);
        let bound = std::fs::write(rig.dir.path().join("probe"), b"x").is_err();
        mode(rig.dir.path(), 0o700);
        let list = rig.dir.path().join(KILL_LIST_FILE);
        for (locked, generation) in [(0o500, 2), (0o300, 4)] {
            mode(rig.dir.path(), 0o700);
            rig.serve(Some(rig.list(generation - 1, Duration::ZERO, &[])));
            m.poll().await;
            assert_eq!(m.problem(), None);
            if bound {
                mode(rig.dir.path(), locked);
            } else {
                std::fs::remove_file(&list).unwrap_or_else(|e| panic!("{e}"));
                std::fs::create_dir(&list).unwrap_or_else(|e| panic!("{e}"));
            }
            rig.serve(Some(rig.list(generation, Duration::ZERO, &["a"])));
            assert!(m.poll().await);
            let said = m.problem().unwrap_or_default();
            assert!(said.contains("not stored"), "{locked:o}: {said}");
            // Still said after later polls, with or without the control plane.
            m.poll().await;
            rig.serve(None);
            m.poll().await;
            assert!(m.problem().unwrap_or_default().contains("not stored"));
            if bound {
                mode(rig.dir.path(), 0o700);
            } else {
                std::fs::remove_dir(&list).unwrap_or_else(|e| panic!("{e}"));
            }
            // Written at the next poll, although that one fetches nothing.
            m.poll().await;
            assert!(!m.problem().unwrap_or_default().contains("not stored"));
            let next = rig.manager();
            assert!(next.load_stored());
            assert_eq!(next.report().generation, generation);
        }
    }

    /// The control plane hears only of what a restart would know, and nothing is taken as
    /// told to it until then.
    #[tokio::test]
    async fn a_list_that_is_not_stored_is_not_reported_as_applied() {
        let rig = Rig::new();
        let m = rig.manager();
        rig.serve(Some(rig.list(1, Duration::ZERO, &[])));
        m.poll().await;
        mode(rig.dir.path(), 0o500);
        if std::fs::write(rig.dir.path().join("probe"), b"x").is_ok() {
            eprintln!("skipped: permissions do not bind this user");
            mode(rig.dir.path(), 0o700);
            return;
        }
        rig.serve(Some(rig.list(2, Duration::ZERO, &["a"])));
        assert!(m.poll().await);
        m.poll().await;
        let unsaved = KillReport {
            generation: 1,
            status: KillStatus::Unsaved,
        };
        assert_eq!(m.report(), unsaved);
        assert_eq!(rig.served.1.lock().last(), Some(&unsaved));
        assert_eq!(m.applied_generation(), 2);
        mode(rig.dir.path(), 0o700);
        m.poll().await;
        assert_eq!(
            rig.served.1.lock().last(),
            Some(&KillReport {
                generation: 2,
                status: KillStatus::Applied,
            })
        );
        // What is stored is what a node that restarts reports.
        let next = rig.manager();
        assert!(next.load_stored());
        assert_eq!(next.report().generation, 2);
    }

    /// Only the system calls show an `fsync`: the test runs its own binary under `strace`.
    #[test]
    fn a_stored_list_is_synced_before_and_after_the_rename() {
        const CHILD: &str = "RSH_KILL_SYNC_TARGET";
        const NAME: &str = "kill_list::tests::a_stored_list_is_synced_before_and_after_the_rename";
        if let Some(target) = std::env::var_os(CHILD) {
            write_atomically(Path::new(&target), b"x").unwrap_or_else(|e| panic!("{e}"));
            return;
        }
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let target = dir.path().join(KILL_LIST_FILE);
        let trace = dir.path().join("trace");
        let exe = std::env::current_exe().unwrap_or_else(|e| panic!("{e}"));
        let run = std::process::Command::new("strace")
            .args([
                "-f",
                "-y",
                "-e",
                "trace=fsync,rename,renameat,renameat2",
                "-o",
            ])
            .arg(&trace)
            .arg(exe)
            .args(["--exact", NAME])
            .env(CHILD, &target)
            .output();
        let traced = match run {
            Ok(out) if out.status.success() => std::fs::read_to_string(&trace).unwrap_or_default(),
            other => {
                eprintln!("skipping: strace cannot run here ({other:?})");
                return;
            }
        };
        let at = |what: &dyn Fn(&str) -> bool| traced.lines().position(what);
        let file = at(&|l| l.contains("fsync(") && l.contains("kill-switches.last.tmp>"));
        let renamed = at(&|l| l.contains("rename") && l.contains("kill-switches.last.tmp"));
        let folder = format!("<{}>", dir.path().display());
        let synced = at(&|l| l.contains("fsync(") && l.contains(&folder));
        assert!(
            file.is_some() && renamed.is_some() && synced.is_some(),
            "{traced}"
        );
        assert!(file < renamed && renamed < synced, "{traced}");
    }

    #[tokio::test]
    async fn switches_survive_a_restart() {
        let rig = Rig::new();
        let m = rig.manager();
        rig.serve(Some(rig.list(4, Duration::ZERO, &["a"])));
        m.poll().await;
        rig.serve(Some(rig.list(6, Duration::from_secs(3600), &["b"])));
        m.poll().await;
        rig.env.advance(Duration::from_secs(3600));

        let next = rig.manager();
        assert!(next.load_stored());
        assert_eq!(ids(&next), ["a", "b"]);
        assert_eq!(next.report().generation, 4);
        assert_eq!(next.report().status, KillStatus::Stale);
        // Nothing older than what was stored releases it.
        rig.serve(Some(rig.list(3, Duration::ZERO, &[])));
        next.poll().await;
        assert_eq!(ids(&next), ["a", "b"]);
    }

    #[tokio::test]
    async fn a_node_that_hears_nothing_stops_everything_after_a_day() {
        let rig = Rig::new();
        let m = rig.node(rig.env.clone(), Some(DAY));
        // Before the first list.
        assert!(stopped_for_silence(&m));
        m.poll().await;
        assert!(
            m.problem()
                .is_some_and(|p| p.contains("everything is stopped"))
        );
        rig.serve(Some(rig.list(1, Duration::ZERO, &["a"])));
        assert!(m.poll().await);
        assert_eq!(ids(&m), ["a"]);
        assert_eq!(m.problem(), None);

        // An outage: it runs on, and says so once the list is old.
        rig.serve(None);
        rig.env.advance(MINUTE + Duration::from_secs(1));
        assert!(!m.poll().await);
        let said = m.problem().unwrap_or_default();
        assert!(said.contains("no list signed in the last"), "{said}");
        // The tolerated clock error counts for the node.
        rig.env.advance(DAY - 2 * MINUTE);
        assert!(!m.poll().await);
        assert_eq!(ids(&m), ["a"]);
        rig.env.advance(2 * MINUTE);
        // Time alone changes what is applied.
        assert!(m.poll().await);
        assert!(stopped_for_silence(&m));
        assert!(m.problem().is_some_and(|p| p.contains("signed recently")));

        rig.serve(Some(rig.list(2, Duration::ZERO, &[])));
        assert!(m.poll().await);
        assert!(m.entries().is_empty(), "{:?}", m.entries());
        assert_eq!(m.problem(), None);
    }

    /// A list file that is not aged stops nothing for silence.
    #[tokio::test]
    async fn a_node_without_an_age_bound_is_never_stopped_for_silence() {
        let rig = Rig::new();
        let m = rig.manager();
        rig.env.advance(10 * DAY);
        assert!(!m.poll().await);
        assert!(!stopped_for_silence(&m));
    }

    /// (1) The clock of this node is two hours behind the signer's.
    #[tokio::test]
    async fn a_list_dated_ahead_adds_its_switches_and_releases_nothing() {
        let rig = Rig::new();
        let m = rig.manager();
        rig.serve(Some(rig.list(1, Duration::ZERO, &["a"])));
        m.poll().await;
        rig.serve(Some(rig.dated(2, nanos(2 * HOUR), &["b"])));
        assert!(m.poll().await);
        assert_eq!(ids(&m), ["a", "b"]);
        assert_eq!(
            m.report(),
            KillReport {
                generation: 1,
                status: KillStatus::Refused
            }
        );
        assert!(m.problem().is_some_and(|p| p.contains("ahead")));

        // As the first list ever: the switches are kept, the node is not heard from.
        let other = Rig::new();
        let n = other.node(other.env.clone(), Some(DAY));
        other.serve(Some(other.dated(1, nanos(22 * HOUR), &["c"])));
        n.poll().await;
        assert_eq!(ids(&n), ["c", CONTROL_PLANE_SILENT]);
    }

    /// (2) Old by the clock, of an older generation, or both.
    #[tokio::test]
    async fn an_old_or_older_list_releases_nothing_and_still_adds() {
        let rig = Rig::new();
        let m = rig.manager();
        rig.serve(Some(rig.list(5, Duration::ZERO, &["a"])));
        m.poll().await;
        let mut expected = vec!["a".to_owned()];
        for (generation, age, id) in [
            (3, HOUR, "b"),
            (3, Duration::ZERO, "c"),
            (6, HOUR, "d"),
            (5, HOUR, "e"),
        ] {
            rig.serve(Some(rig.list(generation, age, &[id])));
            assert!(m.poll().await, "{id}");
            expected.push(id.to_owned());
            assert_eq!(ids(&m), expected);
        }
    }

    /// (3) Lists recorded before a switch was engaged, played back at their own pace.
    #[tokio::test]
    async fn recorded_lists_do_not_bring_the_signer_back() {
        let rig = Rig::new();
        let m = rig.node(rig.env.clone(), Some(DAY));
        let first = rig.list(1, Duration::ZERO, &[]);
        rig.env.advance(Duration::from_secs(30));
        let second = rig.list(2, Duration::ZERO, &[]);
        rig.env.advance(Duration::from_secs(30));
        rig.serve(Some(rig.list(3, Duration::ZERO, &["a"])));
        m.poll().await;
        rig.env.advance(23 * HOUR);
        for recorded in [&first, &second] {
            rig.serve(Some(recorded.clone()));
            rig.env.advance(Duration::from_secs(30));
            m.poll().await;
            assert_eq!(ids(&m), ["a"]);
            assert_eq!(m.report().status, KillStatus::Refused);
        }
        // Neither postpones the day.
        rig.env.advance(2 * HOUR);
        m.poll().await;
        assert!(stopped_for_silence(&m));

        // Nor do they wake a node that has no state of its own.
        rig.env.advance(HOUR);
        let other = Rig {
            env: rig.env.clone(),
            key: rig.key.clone(),
            served: Arc::default(),
            dir: tempfile::tempdir().unwrap_or_else(|e| panic!("{e}")),
        };
        let fresh = other.node(other.env.clone(), Some(DAY));
        for recorded in [first, second] {
            other.serve(Some(recorded));
            fresh.poll().await;
            other.env.advance(Duration::from_secs(30));
            assert!(stopped_for_silence(&fresh));
        }
    }

    /// (4) The date is that of the newest list heard, survives restarts, and grows although
    /// the wall clock does not move.
    #[tokio::test]
    async fn restarts_do_not_reset_the_age_of_the_last_list_heard() {
        let rig = Rig::new();
        let dark = Some(Duration::from_secs(1_000));
        rig.serve(Some(rig.list(5, Duration::ZERO, &["a"])));
        let clock = NodeClock::new(&rig.env, 0);
        let m = rig.node(clock.clone(), dark);
        m.poll().await;
        assert!(!stopped_for_silence(&m));
        rig.serve(None);
        for run in 1..=4 {
            // Each boot finds the same time on the wall.
            let clock = NodeClock::new(&rig.env, 0);
            let m = rig.node(clock.clone(), dark);
            m.load_stored();
            assert!(!stopped_for_silence(&m), "run {run}");
            clock.advance_monotonic(Duration::from_secs(250));
            m.poll().await;
            assert_eq!(stopped_for_silence(&m), run == 4, "run {run}");
        }

        // What is heard without being applied dates the node too: a control plane restored
        // from a backup publishes older generations.
        let rig = Rig::new();
        let m = rig.node(rig.env.clone(), dark);
        rig.serve(Some(rig.list(5, Duration::ZERO, &["a"])));
        m.poll().await;
        rig.env.advance(Duration::from_secs(900));
        rig.serve(Some(rig.list(2, Duration::ZERO, &[])));
        m.poll().await;
        rig.env.advance(Duration::from_secs(500));
        let next = rig.node(rig.env.clone(), dark);
        next.load_stored();
        assert!(!stopped_for_silence(&next), "{:?}", next.entries());
        assert_eq!(ids(&next), ["a"]);

        // Without the date, the stored list dates the node; with a date that cannot be read,
        // nothing is known and everything stops.
        let path = rig.dir.path().join(KILL_HEARD_FILE);
        std::fs::remove_file(&path).unwrap_or_else(|e| panic!("{e}"));
        let next = rig.node(rig.env.clone(), dark);
        next.load_stored();
        assert!(stopped_for_silence(&next));
        std::fs::write(&path, b"{").unwrap_or_else(|e| panic!("{e}"));
        let next = rig.node(rig.env.clone(), dark);
        next.load_stored();
        assert!(held(&next));

        // A clock set back further than tolerated: the age cannot be told.
        std::fs::remove_file(&path).unwrap_or_else(|e| panic!("{e}"));
        let next = rig.node(NodeClock::new(&rig.env, -86_400), dark);
        next.load_stored();
        assert!(stopped_for_silence(&next));
    }

    /// (5) The signer's clock was ahead and is put right.
    #[tokio::test]
    async fn a_signer_once_ahead_does_not_age_the_lists_after_it() {
        for ahead in [30 * MINUTE, 2 * HOUR] {
            let rig = Rig::new();
            let m = rig.node(rig.env.clone(), Some(Duration::from_secs(1_000)));
            rig.serve(Some(rig.dated(1, nanos(ahead), &["a"])));
            m.poll().await;
            for (generation, id) in [(2, "b"), (2, "b"), (3, "c")] {
                rig.env.advance(Duration::from_secs(30));
                rig.serve(Some(rig.list(generation, Duration::ZERO, &[id])));
                m.poll().await;
                assert_eq!(ids(&m), [id], "{ahead:?}");
                assert_eq!(m.problem(), None, "{ahead:?}");
            }
            let next = rig.node(rig.env.clone(), Some(Duration::from_secs(1_000)));
            next.load_stored();
            assert_eq!(ids(&next), ["c"]);
            assert_eq!(next.report().status, KillStatus::Applied);
        }
    }

    /// (6) A source that never answers, and a plan that would wait for it for ever.
    struct Silent;

    impl KillListSource for Silent {
        fn describe(&self) -> String {
            "silent".into()
        }

        fn fetch(&self, _report: KillReport) -> BoxFuture<'_, Result<Vec<u8>, FarmError>> {
            Box::pin(std::future::pending())
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_poll_is_bounded_whatever_the_plan_says() {
        let plan = KillListPlan {
            url: None,
            file: None,
            poll_interval_ms: 3_600_000,
            timeout_ms: 3_600_000,
            max_age_ms: None,
            dark_after_ms: None,
            max_clock_skew_ms: 0,
        };
        let m = KillListManager::new(
            Arc::new(Silent),
            &plan,
            &DesiredStateConfig::default(),
            None,
            Arc::new(TestEnv::default()),
        )
        .unwrap_or_else(|e| panic!("{e}"));
        let started = tokio::time::Instant::now();
        m.poll().await;
        assert!(
            m.interval() + started.elapsed() < MINUTE,
            "{:?} + {:?}",
            m.interval(),
            started.elapsed()
        );
        assert_eq!(m.report().status, KillStatus::Unreachable);
    }

    /// (7) Switches that share an id, and more than a node keeps.
    #[tokio::test]
    async fn no_switch_is_lost_to_a_shared_id_or_to_the_limit() {
        let rig = Rig::new();
        let m = rig.manager();
        rig.serve(Some(rig.list(5, Duration::ZERO, &[])));
        m.poll().await;
        let shared = vec![switch("x", "one"), switch("x", "two")];
        rig.serve(Some(rig.signed(3, 0, shared.clone())));
        m.poll().await;
        assert_eq!(m.entries(), shared);
        let next = rig.manager();
        next.load_stored();
        assert_eq!(next.entries(), shared);

        let many: Vec<KillEntry> = (0..=MAX_ADDITIONS)
            .map(|n| switch(&format!("s{n:05}"), "t"))
            .collect();
        rig.serve(Some(rig.signed(4, 0, many)));
        assert!(m.poll().await);
        let stops_everything = |m: &KillListManager| {
            m.entries()
                .iter()
                .any(|e| e.scope == KillScope::Global && e.id == TOO_MANY_SWITCHES)
        };
        assert!(stops_everything(&m));
        assert!(m.problem().is_some_and(|p| p.contains("more than")));
        let next = rig.manager();
        next.load_stored();
        assert!(stops_everything(&next));
        assert_eq!(next.entries().len(), MAX_ADDITIONS + 1);
        // A current newer list is the whole truth again.
        rig.serve(Some(rig.list(6, Duration::ZERO, &[])));
        next.poll().await;
        assert!(next.entries().is_empty(), "{:?}", next.entries().len());
    }

    /// (8) A newer control plane names a scope this node does not know, beside fields it does
    /// not know: the list is taken, and that switch stops everything.
    #[tokio::test]
    async fn an_unknown_scope_or_field_does_not_refuse_the_list() {
        let rig = Rig::new();
        let m = rig.manager();
        let payload = serde_json::json!({
            "generation": 1,
            "issued_at": Timestamp::now(rig.env.as_ref()),
            "of_the_future": true,
            "engaged": [
                {"id": "a", "scope": "decoy", "target": "dcy_a", "why": "?"},
                {"id": "b", "scope": "rack", "target": "r1"},
            ],
        });
        let doc = rsh_core::fleet::signing::sign(
            &payload,
            rsh_core::fleet::kill::KILL_SWITCH_KIND,
            &rig.key,
            "k",
        )
        .unwrap_or_else(|e| panic!("{e}"));
        rig.serve(serde_json::to_vec(&doc).ok());
        assert!(m.poll().await);
        assert_eq!(m.report().status, KillStatus::Applied);
        let scopes: Vec<KillScope> = m.entries().iter().map(|e| e.scope).collect();
        assert_eq!(scopes, [KillScope::Decoy, KillScope::Unknown]);
    }
}
