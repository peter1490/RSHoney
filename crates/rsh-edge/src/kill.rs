//! The signed kill list, and what a sensor stops capturing because of it.
//!
//! A sensor with `control` configured pulls `GET /api/v1/nodes/kill-switches` on its own short
//! interval (15 s by default), apart from the desired state, so that a kill arrives when the
//! desired state cannot be published at all. The document is signed like the desired state
//! (kind `rshoney.kill-switches.v1`):
//!
//! ```json
//! {"generation": 7, "issued_at": "…",
//!  "engaged": [{"id": "…", "scope": "decoy", "target": "dcy_…"}]}
//! ```
//!
//! | Switch | What the sensor does |
//! |---|---|
//! | `global`, `sensor` naming it, `sensor_group` naming its group | captures nothing |
//! | `decoy` | stops capturing that decoy's addresses |
//! | `session`, `twin_farm` | nothing: the farm's business |
//!
//! # Which list is current
//!
//! The list is complete, so a switch it no longer names is released. Only a **current** list
//! releases anything, and only one whose generation is at least that of every list received
//! before: current means signed within `kill_current_secs` (300 s).
//!
//! | List received | Effect |
//! |---|---|
//! | newer or the same one signed again, current | replaces the switches applied |
//! | newer but not current | its switches are added; none is released |
//! | older than a list received before | its switches are added as below; none is released |
//! | older generation than applied, current | its switches are added; none is released; it counts as heard |
//! | older generation than applied but signed later | the control plane was restored: its switches are added |
//! | otherwise older generation, not current | the switches applied stay |
//! | dated far ahead | its switches are added unless its generation and signing time are older; none is released; it does not count as heard |
//! | unreadable, badly signed, too large; or no document | nothing changes |
//!
//! # How old a list is
//!
//! A sensor's wall clock may be wrong, so it is not what ages a list once there is an earlier
//! one to compare with. From the moment a list is heard, its age grows by the monotonic clock,
//! and only a list signed later than every one heard before is heard anew: the same list
//! served again, or an older one, changes nothing. Once the signer has been seen to sign again
//! (two signing times that lie no further apart than the sensor waited between them, plus
//! `kill_current_secs`), lists are aged against each other. The wall clock is then believed
//! only as far as its tolerated error (`max_clock_skew_secs`) allows: a list that is older
//! than that by it is old, so that recorded lists played back at their own pace do not pass
//! for live ones. Until then, after a start, the wall clock is all there is, and a list counts
//! as at least as old as it says.
//!
//! # A sensor nobody controls goes dark
//!
//! docs/01: a control-plane outage does not take decoys down. So a sensor that cannot reach the
//! control plane runs on with the last signed list, across restarts too, and reports it after
//! `kill_warn_secs`. Once the newest list it heard is older than `kill_max_age_secs` (a day),
//! and before the first one ever, it captures nothing and says why. Nothing that is not a
//! signed list changes any of this: an error status, a redirect, a page from a proxy or an
//! empty answer means only that nothing was heard.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::{Duration, SystemTime};

use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};

use crate::config::ControlConfig;
use crate::control::{
    ControlError, issued_ns, read_bounded, short, trusted_keys, verify_envelope, wall_ns,
};
use crate::event::SensorProblem;
use crate::sensor::Withheld;

/// Kind of a signed kill list.
pub const KILL_SWITCH_KIND: &str = "rshoney.kill-switches.v1";
/// Request header: generation of the list this sensor applies (0: none).
pub const GENERATION_HEADER: &str = "rsh-kill-generation";
/// Request header: [`KillStatus`] of this sensor.
pub const STATUS_HEADER: &str = "rsh-kill-status";
/// Most switches kept from lists that could only add.
const MAX_ADDITIONS: usize = 20_000;
/// Room in the state file for the additions, beside the signed document escaped again.
const STATE_ADDITIONS: u64 = 16 << 20;
/// How long the signer's clock is remembered as far ahead as it ever was (two periods of
/// this): a signer whose clock was put right, or a slow drift between the two clocks, must
/// not make every later list look old for ever.
const SIGNER_PERIOD: i128 = 86_400 * 1_000_000_000;

/// What a kill switch stops.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KillScope {
    Session,
    Decoy,
    Sensor,
    SensorGroup,
    TwinFarm,
    Global,
    /// A scope newer than this sensor: it stops everything rather than hide the rest of the
    /// list.
    #[serde(other)]
    Unknown,
}

/// One engaged switch.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct KillEntry {
    pub id: String,
    pub scope: KillScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
}

/// Every engaged switch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KillList {
    pub generation: u64,
    /// When it was signed (RFC 3339).
    pub issued_at: String,
    /// Required: a list without it is refused rather than read as empty.
    pub engaged: Vec<KillEntry>,
}

/// How the sensor's kill list stands, as it tells the control plane.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum KillStatus {
    /// No list was ever accepted.
    #[default]
    Missing,
    /// The newest list is applied.
    Applied,
    /// The newest list is no longer current.
    Stale,
    /// The last document was refused.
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

/// Who this sensor is, and which addresses each of its decoys has, as the desired state says.
/// Kill switches name sensors, groups and decoys by these ids.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Identity {
    /// The `sensor_id` of the local file.
    pub local_id: String,
    /// This sensor's id in the desired state.
    pub sensor_id: Option<String>,
    pub group: Option<String>,
    pub decoys: BTreeMap<String, BTreeSet<IpAddr>>,
}

impl Identity {
    /// Keeps what `other` knows too: after a rollback, the addresses a decoy had before.
    pub fn merge(&mut self, other: &Identity) {
        for (id, addresses) in &other.decoys {
            self.decoys
                .entry(id.clone())
                .or_default()
                .extend(addresses.iter().copied());
        }
        if self.sensor_id.is_none() {
            self.sensor_id.clone_from(&other.sensor_id);
        }
        if self.group.is_none() {
            self.group.clone_from(&other.group);
        }
    }
}

#[derive(Serialize, Deserialize, Default)]
struct Stored {
    /// The signed document of the list applied, as received.
    list: Option<String>,
    #[serde(default)]
    additions: Vec<KillEntry>,
    /// Signing time of the newest list heard (it need not be the one applied), nanoseconds
    /// since 1970.
    #[serde(default)]
    heard: Option<i64>,
    /// How old that list was when this was written, in seconds: a wall clock that was set
    /// back since does not make it younger.
    #[serde(default)]
    age_secs: u64,
    /// The highest generation of any list received.
    #[serde(default)]
    newest: u64,
}

struct Full {
    list: KillList,
    raw: Vec<u8>,
}

/// The newest list heard.
#[derive(Clone, Copy, Debug)]
struct Heard {
    /// Its signing time, nanoseconds since 1970.
    issued: i128,
    /// When it was signed on this sensor's monotonic clock, as far as that can be told. Not
    /// known for a stored list newer than the clock: it still marks what is not news.
    signed: Option<i128>,
}

/// What this run has seen of the signer's clock.
#[derive(Clone, Copy, Debug, Default)]
struct Signer {
    /// The largest (signing time - monotonic time of receipt): how far the signer's clock is
    /// ahead of the monotonic one, at least. In the period that began at `since`, and in
    /// the one before it.
    offset: Option<i128>,
    before: Option<i128>,
    since: i128,
    /// The latest signing time seen and when it arrived.
    latest: Option<(i128, i128)>,
    /// It was seen to sign again, at about the pace of time.
    live: bool,
}

impl Signer {
    /// The age of a list signed at `issued`, received at `monotonic` when the wall clock says
    /// it is `wall` old and may be wrong by `skew`.
    fn age(&mut self, issued: i128, wall: i128, monotonic: i128, slack: i128, skew: i128) -> i128 {
        let elapsed = monotonic.saturating_sub(self.since);
        if elapsed >= SIGNER_PERIOD {
            self.before = self.offset.take().filter(|_| elapsed < 2 * SIGNER_PERIOD);
            self.since = monotonic;
        }
        if let Some((latest, at)) = self.latest
            && issued > latest
            && issued.saturating_sub(latest) <= monotonic.saturating_sub(at).saturating_add(slack)
        {
            self.live = true;
        }
        if self.latest.is_none_or(|(latest, _)| issued > latest) {
            self.latest = Some((issued, monotonic));
        }
        let seen = issued.saturating_sub(monotonic);
        let offset = self.offset.map_or(seen, |o| o.max(seen));
        self.offset = Some(offset);
        let ahead = self.before.map_or(offset, |b| b.max(offset));
        let relative = monotonic.saturating_add(ahead).saturating_sub(issued);
        // Old lists replayed at their own pace look live too: once the clocks were compared
        // the wall clock is still believed as far as its tolerated error allows.
        relative.max(if self.live {
            wall.saturating_sub(skew)
        } else {
            wall
        })
    }
}

fn ns(duration: Duration) -> i128 {
    i128::try_from(duration.as_nanos()).unwrap_or(i128::MAX)
}

/// The kill switches in force and how current they are. Sans-IO but for the state file.
pub struct KillSwitches {
    keys: BTreeMap<String, VerifyingKey>,
    max_len: usize,
    /// All in nanoseconds: the age at which the sensor goes dark, at which it starts to
    /// report, and within which a list may release switches; and the clock error tolerated.
    max_age: i128,
    warn_age: i128,
    current_age: i128,
    max_skew: i128,
    state_file: Option<PathBuf>,
    /// Signing time of the newest list heard, and its age, as the state file has them.
    saved: i128,
    saved_age: i128,
    full: Option<Full>,
    additions: BTreeSet<KillEntry>,
    /// The highest generation received: a list below it lifts nothing.
    newest: u64,
    status: KillStatus,
    signer: Signer,
    heard: Option<Heard>,
    /// The last signed list was of an older generation, or contradicted the applied one.
    behind: bool,
    too_large: bool,
    unsaved: bool,
    /// Generation of the list in the state file (0: none).
    stored: u64,
}

impl std::fmt::Debug for KillSwitches {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KillSwitches")
            .field("generation", &self.generation())
            .field("status", &self.status)
            .field("heard", &self.heard)
            .finish_non_exhaustive()
    }
}

impl KillSwitches {
    /// For a sensor configured with `control`.
    pub fn new(control: &ControlConfig) -> Result<Self, ControlError> {
        let secs = |s: u64| ns(Duration::from_secs(s));
        Ok(Self {
            keys: trusted_keys(&control.trusted_keys)?,
            max_len: usize::try_from(control.max_document_bytes).unwrap_or(usize::MAX),
            max_age: secs(control.kill_max_age_secs),
            warn_age: secs(control.kill_warn_secs),
            current_age: secs(control.kill_current_secs.min(control.kill_max_age_secs)),
            max_skew: secs(control.max_clock_skew_secs),
            state_file: control.kill_state_path(),
            saved: i128::MIN,
            saved_age: 0,
            full: None,
            additions: BTreeSet::new(),
            newest: 0,
            status: KillStatus::Missing,
            signer: Signer::default(),
            heard: None,
            behind: false,
            too_large: false,
            unsaved: false,
            stored: 0,
        })
    }

    /// Takes up what an earlier run stored. The newest list heard is as old as the wall clock
    /// says, and at least as old as it was when the file was written; if the clock is behind
    /// its signing time by more than the tolerated error, its age cannot be told, and it does
    /// not count until a list signed later is heard.
    pub fn restore(&mut self, now: SystemTime, monotonic: Duration) -> Result<(), ControlError> {
        let Some(path) = &self.state_file else {
            return Ok(());
        };
        let max = (self.max_len as u64)
            .saturating_mul(4)
            .saturating_add(STATE_ADDITIONS);
        let Some(bytes) =
            read_bounded(path, max).map_err(|e| ControlError::Stored(e.to_string()))?
        else {
            return Ok(());
        };
        let stored: Stored =
            serde_json::from_slice(&bytes).map_err(|e| ControlError::Stored(e.to_string()))?;
        // One more than the limit: the switch that stands for those that did not fit.
        self.additions = stored
            .additions
            .into_iter()
            .take(MAX_ADDITIONS + 1)
            .collect();
        self.newest = stored.newest;
        if let Some(text) = stored.list {
            let raw = text.into_bytes();
            let (list, signed) = self.open(&raw)?;
            let issued = stored.heard.map_or(signed, |h| signed.max(h.into()));
            let wall = wall_ns(now).saturating_sub(issued);
            let age = (wall >= self.max_skew.saturating_neg())
                .then(|| wall.max(ns(Duration::from_secs(stored.age_secs))));
            self.heard = Some(Heard {
                issued,
                signed: age.map(|a| ns(monotonic).saturating_sub(a)),
            });
            self.status = if age.is_some_and(|a| a <= self.current_age) {
                KillStatus::Applied
            } else {
                KillStatus::Stale
            };
            self.saved = issued;
            self.saved_age = ns(Duration::from_secs(stored.age_secs));
            self.newest = self.newest.max(list.generation);
            self.stored = list.generation;
            self.full = Some(Full { list, raw });
        }
        Ok(())
    }

    /// The list in a signed document, and when it says it was signed.
    fn open(&self, bytes: &[u8]) -> Result<(KillList, i128), ControlError> {
        let payload = verify_envelope(&self.keys, self.max_len, bytes, KILL_SWITCH_KIND)?;
        let list: KillList =
            serde_json::from_str(&payload).map_err(|e| ControlError::Payload(e.to_string()))?;
        let issued = issued_ns(&list.issued_at)?;
        Ok((list, issued))
    }

    /// Takes a pulled document. An error says why the sensor cannot count it as current;
    /// its switches may have been added all the same.
    pub fn accept(
        &mut self,
        bytes: &[u8],
        now: SystemTime,
        monotonic: Duration,
    ) -> Result<(), ControlError> {
        let (list, issued) = match self.open(bytes) {
            Ok(v) => v,
            Err(e) => {
                self.too_large = matches!(e, ControlError::TooLarge(_));
                self.status = KillStatus::Refused;
                return Err(e);
            }
        };
        self.too_large = false;
        let wall = wall_ns(now).saturating_sub(issued);
        let monotonic = ns(monotonic);
        let applied = self.full.as_ref().map(|f| f.list.generation);
        let got = list.generation;
        let older = applied.is_some_and(|a| got < a);
        // An older generation signed after the applied list: the control plane was restored
        // from a backup, whatever the sensor's clock says, and its kills are real.
        let restored = older
            && self
                .full
                .as_ref()
                .and_then(|f| issued_ns(&f.list.issued_at).ok())
                .is_some_and(|at| issued > at);
        let newer = got > self.newest;
        self.newest = self.newest.max(got);
        // A list of a higher generation was received: this one may add and lifts nothing.
        let overtaken = applied.is_some() && got < self.newest;
        if wall < self.max_skew.saturating_neg() {
            // One of the two clocks is wrong, so the list says nothing about how current the
            // sensor is and releases nothing. The kills in it are real all the same.
            let added = (!older || restored) && self.add(&list);
            if added || newer || self.unsaved {
                let _ = self.save_at(monotonic);
            }
            self.status = KillStatus::Refused;
            return Err(ControlError::FromTheFuture(short(&list.issued_at)));
        }
        let age = self
            .signer
            .age(issued, wall, monotonic, self.current_age, self.max_skew);
        let current = age <= self.current_age;
        // A list of an older generation (a control plane restored from a backup) is a sign of
        // life only if it was signed a moment ago.
        if current || !older {
            self.hear(issued, monotonic.saturating_sub(age));
        }
        let same_switches = self.full.as_ref().map(|f| &f.list.engaged) == Some(&list.engaged);
        let contradicts = applied == Some(got) && !same_switches;
        self.behind = older || overtaken || contradicts;
        let mut changed = false;
        let result = if let Some(accepted) = applied.filter(|_| older) {
            if current || restored {
                changed = self.add(&list);
            }
            self.status = KillStatus::Refused;
            Err(ControlError::Stale { got, accepted })
        } else if overtaken {
            changed = self.add(&list);
            self.status = KillStatus::Refused;
            Err(ControlError::Stale {
                got,
                accepted: self.newest,
            })
        } else if contradicts {
            changed = self.add(&list);
            self.status = KillStatus::Refused;
            Err(ControlError::Payload(format!(
                "generation {got} was already received with other switches"
            )))
        } else if !current {
            // With nothing applied there is nothing it could release.
            if applied.is_none() {
                changed = true;
                self.full = Some(Full {
                    list: list.clone(),
                    raw: bytes.to_vec(),
                });
            } else {
                changed = self.add(&list);
            }
            self.status = KillStatus::Stale;
            Err(ControlError::TooOld(short(&list.issued_at)))
        } else {
            changed = applied != Some(got);
            // With nothing applied, this may be below a list whose kills are only added.
            if applied != Some(got) && got == self.newest {
                self.additions.clear();
            }
            self.full = Some(Full {
                list,
                raw: bytes.to_vec(),
            });
            self.status = KillStatus::Applied;
            Ok(())
        };
        // The same switches signed again are written now and then only: what is on disk dates
        // the newest list after a restart, and need not do so to the second.
        let dated = self
            .heard
            .is_some_and(|h| h.issued.saturating_sub(self.saved) >= self.current_age);
        if changed || newer || dated || self.unsaved {
            // A failure is kept in `unsaved` and tried again.
            let _ = self.save_at(monotonic);
        }
        result
    }

    /// A list was heard. Only one signed later than all before says anything new.
    fn hear(&mut self, issued: i128, signed: i128) {
        let signed = Some(signed);
        match &mut self.heard {
            Some(h) if issued <= h.issued => {}
            Some(h) => {
                *h = Heard {
                    issued,
                    signed: signed.max(h.signed),
                };
            }
            None => self.heard = Some(Heard { issued, signed }),
        }
    }

    /// Adds the switches of `list` that a sensor acts on; true when something was new. A list
    /// that does not fit is remembered as one switch that stops everything.
    fn add(&mut self, list: &KillList) -> bool {
        let applied: HashSet<&KillEntry> = self
            .full
            .iter()
            .flat_map(|f| f.list.engaged.iter())
            .collect();
        let mut changed = false;
        for entry in &list.engaged {
            if matches!(entry.scope, KillScope::Session | KillScope::TwinFarm)
                || applied.contains(entry)
                || self.additions.contains(entry)
            {
                continue;
            }
            changed = true;
            if self.additions.len() >= MAX_ADDITIONS {
                self.additions.insert(KillEntry {
                    id: "too-many-switches".to_owned(),
                    scope: KillScope::Global,
                    target: None,
                });
                break;
            }
            self.additions.insert(entry.clone());
        }
        changed
    }

    /// A pull that brought no document: nothing changes but what is reported.
    pub fn fetch_failed(&mut self, error: &ControlError) {
        self.too_large = matches!(error, ControlError::TooLarge(_));
        self.status = if self.too_large {
            KillStatus::Refused
        } else {
            KillStatus::Unreachable
        };
    }

    /// Writes the state file if it is behind: a write that failed, or an age that has grown
    /// since by `kill_current_secs`. On failure the write stays due.
    pub fn save_due(&mut self, monotonic: Duration) -> Result<(), ControlError> {
        let aged = self.full.is_some()
            && self
                .age(monotonic)
                .is_some_and(|a| a.saturating_sub(self.saved_age) >= self.current_age);
        if aged || self.unsaved {
            self.save_at(ns(monotonic))
        } else {
            Ok(())
        }
    }

    fn save_at(&mut self, monotonic: i128) -> Result<(), ControlError> {
        let Some(path) = &self.state_file else {
            self.unsaved = false;
            return Ok(());
        };
        // While the age cannot be told, what the file said of it stays.
        let heard = self.heard.map_or(self.saved, |h| h.issued);
        let age = self
            .heard
            .and_then(|h| h.signed)
            .map_or(self.saved_age, |s| monotonic.saturating_sub(s).max(0));
        let stored = Stored {
            list: self
                .full
                .as_ref()
                .and_then(|f| String::from_utf8(f.raw.clone()).ok()),
            additions: self.additions.iter().cloned().collect(),
            heard: i64::try_from(heard).ok(),
            age_secs: u64::try_from(age / 1_000_000_000).unwrap_or(u64::MAX),
            newest: self.newest,
        };
        let result = serde_json::to_vec(&stored)
            .map_err(std::io::Error::from)
            .and_then(|bytes| crate::atomic::replace(path, &bytes));
        self.unsaved = result.is_err();
        if result.is_ok() {
            (self.saved, self.saved_age) = (heard, age);
            self.stored = self.generation();
        }
        result.map_err(|e| ControlError::Stored(e.to_string()))
    }

    /// The state file is behind what is applied.
    pub fn unsaved(&self) -> bool {
        self.unsaved
    }

    /// Generation of the applied list (0: none).
    pub fn generation(&self) -> u64 {
        self.full.as_ref().map_or(0, |f| f.list.generation)
    }

    /// What the next fetch tells the control plane: the generation and the status. While the
    /// applied list is not stored, it is the generation that is, and never `applied`: the
    /// control plane takes a sensor's credential away on that word, and a restart must not
    /// undo what it was said to apply.
    pub fn reported(&self, monotonic: Duration) -> (u64, KillStatus) {
        let status = self.status(monotonic);
        if !self.unsaved {
            return (self.generation(), status);
        }
        let status = match status {
            KillStatus::Applied => KillStatus::Unsaved,
            other => other,
        };
        (self.stored, status)
    }

    /// How the applied list stands.
    pub fn status(&self, monotonic: Duration) -> KillStatus {
        match self.status {
            KillStatus::Applied if self.age(monotonic).is_none_or(|a| a > self.current_age) => {
                KillStatus::Stale
            }
            s => s,
        }
    }

    fn age(&self, monotonic: Duration) -> Option<i128> {
        self.heard
            .and_then(|h| h.signed)
            .map(|s| ns(monotonic).saturating_sub(s).max(0))
    }

    /// No current list for `kill_warn_secs`: the sensor runs on the last one, which is worth
    /// saying before it goes dark.
    pub fn overdue(&self, monotonic: Duration) -> bool {
        self.full.is_some() && self.age(monotonic).is_none_or(|a| a > self.warn_age)
    }

    /// Why the sensor captures nothing for want of a kill list, if it does.
    fn blind(&self, monotonic: Duration) -> Option<String> {
        if self.full.is_none() {
            return Some("no signed kill list has been received".to_owned());
        }
        let Some(age) = self.age(monotonic) else {
            return Some(
                "the age of the stored kill list cannot be told: this sensor's clock is behind it"
                    .to_owned(),
            );
        };
        (age > self.max_age).then(|| {
            format!(
                "no current kill list for more than {} s",
                self.max_age / 1_000_000_000
            )
        })
    }

    /// What the sensor's heartbeats report as wrong, with `withheld` in force.
    /// `state_unsaved`: the applied desired state is not written yet.
    pub fn problems(
        &self,
        withheld: &Withheld,
        state_unsaved: bool,
        monotonic: Duration,
    ) -> Vec<SensorProblem> {
        [
            (withheld.dark.is_some(), SensorProblem::Dark),
            (!withheld.addresses.is_empty(), SensorProblem::Killed),
            (
                self.full.is_none() || self.behind || self.overdue(monotonic),
                SensorProblem::KillList,
            ),
            (self.too_large, SensorProblem::KillListTooLarge),
            (state_unsaved, SensorProblem::StateNotSaved),
            (self.unsaved, SensorProblem::KillStateNotSaved),
        ]
        .into_iter()
        .filter_map(|(is, problem)| is.then_some(problem))
        .collect()
    }

    /// What the sensor must not capture now.
    pub fn withheld(&self, me: &Identity, monotonic: Duration) -> Withheld {
        let mut out = Withheld {
            dark: self.blind(monotonic),
            addresses: BTreeSet::new(),
        };
        let engaged = self.full.iter().flat_map(|f| f.list.engaged.iter());
        for e in engaged.chain(self.additions.iter()) {
            let target = e.target.as_deref();
            let all = match e.scope {
                KillScope::Global | KillScope::Unknown => true,
                // An id this sensor does not know for itself counts as its own.
                KillScope::Sensor => {
                    target.is_none()
                        || me.sensor_id.is_none()
                        || target == me.sensor_id.as_deref()
                        || target == Some(&me.local_id)
                }
                KillScope::SensorGroup => {
                    target.is_none() || me.group.is_none() || target == me.group.as_deref()
                }
                KillScope::Decoy => match target {
                    None => true,
                    Some(id) => {
                        if let Some(a) = me.decoys.get(id) {
                            out.addresses.extend(a.iter().copied());
                        }
                        false
                    }
                },
                KillScope::Session | KillScope::TwinFarm => false,
            };
            if all && out.dark.is_none() {
                out.dark = Some(format!("kill switch {}", e.id));
            }
        }
        out
    }
}
