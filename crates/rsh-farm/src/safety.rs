//! Kill switches.
//!
//! [`Safety`] holds every switch that applies to this node, whatever its source, together with
//! the sessions being served. A session [registers](Safety::register) before anything of it is
//! recorded or answered; a switch engaged before that keeps it from being served, and one
//! engaged after it cancels its token, at once and whichever version of the decoy opened it.
//!
//! | Stops | Engaged by | Twin gate |
//! |---|---|---|
//! | everything | the kill file, `SIGUSR1`, [`Safety::kill_node`], an overfull kill directory, a kill file or directory never read yet | tripped (an operator re-arms it) |
//! | everything | the desired state (this node `draining`, `down`, `retired`), a `global` switch | off while it lasts |
//! | one decoy | a file named after it in the kill directory, [`Safety::kill_decoy`], a `decoy` or `sensor_group` switch, the desired state no longer serving it | |
//! | one sensor's addresses | a `sensor` or `sensor_group` switch, `Sensor.killed` in the desired state | |
//! | one session | a `session` switch | |
//! | twins only | a `twin_farm` switch, `twins_disabled` in the desired state | off while it lasts |
//!
//! Kill switches of the signed list arrive through [`Safety::apply_kill_list`]
//! ([`crate::kill_list`]) and do not depend on the desired state. The gate also closes by
//! itself when the recorder or a containment probe fails.
//!
//! **A kill file that cannot be read releases nothing**: the last known state stays, and the
//! problem is reported in readiness and metrics ([`Safety::problem`]). The last known state is
//! only in memory, so until the kill file and the kill directory have each been read once since
//! the start, a failure to read one of them (anything but "not there") stops everything.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::ErrorKind;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use parking_lot::Mutex;
use rsh_core::fleet::DesiredState;
use rsh_core::fleet::kill::{KillEntry, KillScope};
use tokio_util::sync::CancellationToken;

use crate::config::SafetySection;
use crate::reconcile::RoutingTable;
use crate::twin::{NODE_KILL_SWITCH, TwinGate, TwinManager};

/// Most entries read from the decoy kill directory. More than this engages the node switch:
/// the entries that were not read could name any decoy.
const MAX_KILL_ENTRIES: usize = 4096;

/// The sensors that must lose their authorisation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KilledSensors {
    /// Every sensor.
    pub all: bool,
    /// These sensors, by id.
    pub ids: BTreeSet<String>,
}

impl KilledSensors {
    /// Whether sensor `id` is killed.
    pub fn covers(&self, id: &str) -> bool {
        self.all || self.ids.contains(id)
    }
}

/// A sensor, as the switches need it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct SensorSeen {
    group: Option<String>,
    addresses: Vec<IpAddr>,
    killed_by_state: bool,
}

/// The switches of the signed kill list, each target with the reason shown for it.
#[derive(Debug, Default)]
struct Listed {
    global: Option<String>,
    twin_farm: Option<String>,
    sessions: BTreeMap<String, String>,
    decoys: BTreeMap<String, String>,
    sensors: BTreeMap<String, String>,
    groups: BTreeMap<String, String>,
}

impl Listed {
    fn from_entries(entries: &[KillEntry]) -> Self {
        let mut out = Self::default();
        for e in entries {
            let reason = format!("kill switch {}", e.id);
            let target = e.target.clone();
            match (e.scope, target) {
                (KillScope::Global, _) => out.global = Some(reason),
                (KillScope::Unknown, _) => {
                    out.global = Some(format!(
                        "kill switch {} of a scope this node does not know",
                        e.id
                    ));
                }
                (KillScope::TwinFarm, _) => out.twin_farm = Some(reason),
                (KillScope::Session, Some(t)) => {
                    out.sessions.insert(t, reason);
                }
                (KillScope::Decoy, Some(t)) => {
                    out.decoys.insert(t, reason);
                }
                (KillScope::Sensor, Some(t)) => {
                    out.sensors.insert(t, reason);
                }
                (KillScope::SensorGroup, Some(t)) => {
                    out.groups.insert(t, reason);
                }
                // A targeted switch without a target names nothing.
                (scope, None) => {
                    tracing::warn!(switch = %e.id, %scope, "kill switch without a target");
                }
            }
        }
        out
    }

    /// Why sensor `id` of `group` is switched off. A sensor whose group the node does not
    /// know (one of `frontend.tunnel` that no desired state lists) may be in any group: every
    /// group switch covers it.
    fn sensor(&self, id: &str, group: Option<&str>) -> Option<&String> {
        self.global
            .as_ref()
            .or_else(|| self.sensors.get(id))
            .or_else(|| match group {
                Some(g) => self.groups.get(g),
                None => self.groups.values().next(),
            })
    }
}

#[derive(Debug)]
struct Live {
    session: String,
    decoy: String,
    local: IpAddr,
    token: CancellationToken,
    stopped: bool,
}

#[derive(Debug, Default)]
struct State {
    manual: Option<String>,
    signal: Option<String>,
    file: Option<String>,
    overflow: Option<String>,
    /// The kill file or the kill directory was never read and cannot be.
    unread_file: Option<String>,
    unread_dir: Option<String>,
    desired_node: Option<String>,
    desired_twins_off: bool,
    decoys_manual: BTreeMap<String, String>,
    decoys_file: BTreeMap<String, String>,
    /// Decoys the desired state has this node serve; `None` before the first one.
    served: Option<BTreeSet<String>>,
    /// Sensor group of each decoy of the desired state.
    decoy_groups: BTreeMap<String, String>,
    /// Sensors of the tunnel configuration and their addresses.
    static_sensors: BTreeMap<String, Vec<IpAddr>>,
    /// Sensors of the desired state.
    sensors: BTreeMap<String, SensorSeen>,
    list: Listed,
    /// Targets of sensor and group switches the node knows nothing of, as last reported.
    unknown_targets: Vec<String>,
    /// Addresses of killed sensors, derived from the above.
    addresses: HashMap<IpAddr, String>,
    live: HashMap<u64, Live>,
    next_live: u64,
}

impl State {
    /// The reason of the node switches an operator has to re-arm the twins after.
    fn operator_reason(&self) -> Option<&String> {
        self.manual
            .as_ref()
            .or(self.signal.as_ref())
            .or(self.file.as_ref())
            .or(self.overflow.as_ref())
            .or(self.unread_file.as_ref())
            .or(self.unread_dir.as_ref())
    }

    fn node_reason(&self) -> Option<&String> {
        self.operator_reason()
            .or(self.desired_node.as_ref())
            .or(self.list.global.as_ref())
    }

    /// Whether nothing may be fetched for any session.
    fn stops_fetching(&self) -> bool {
        self.node_reason().is_some() || self.twins_off().is_some()
    }

    /// Why twins are switched off, for as long as the switch lasts.
    fn twins_off(&self) -> Option<String> {
        self.desired_node
            .clone()
            .or_else(|| self.list.global.clone())
            .or_else(|| self.list.twin_farm.clone())
            .or_else(|| {
                self.desired_twins_off
                    .then(|| "desired state disables twins".to_owned())
            })
    }

    fn decoy_reason(&self, id: &str) -> Option<String> {
        self.node_reason()
            .or_else(|| self.decoys_manual.get(id))
            .or_else(|| self.decoys_file.get(id))
            .or_else(|| self.list.decoys.get(id))
            .or_else(|| {
                self.decoy_groups
                    .get(id)
                    .and_then(|g| self.list.groups.get(g))
            })
            .cloned()
            .or_else(|| {
                self.served
                    .as_ref()
                    .is_some_and(|s| !s.contains(id))
                    .then(|| "withdrawn by the desired state".to_owned())
            })
    }

    fn blocked(&self, decoy: &str, local: IpAddr) -> Option<String> {
        self.decoy_reason(decoy)
            .or_else(|| self.addresses.get(&local).cloned())
    }

    /// Every sensor known from either source, with why it is killed.
    fn killed_sensor_reasons(&self) -> impl Iterator<Item = (&str, &[IpAddr], String)> {
        let desired = self.sensors.iter().filter_map(|(id, s)| {
            let reason = self
                .list
                .sensor(id, s.group.as_deref())
                .cloned()
                .or_else(|| {
                    s.killed_by_state
                        .then(|| "desired state kills this sensor".to_owned())
                })?;
            Some((id.as_str(), s.addresses.as_slice(), reason))
        });
        let configured = self.static_sensors.iter().filter_map(|(id, addresses)| {
            let group = self.sensors.get(id).and_then(|s| s.group.as_deref());
            let reason = self.list.sensor(id, group)?.clone();
            Some((id.as_str(), addresses.as_slice(), reason))
        });
        desired.chain(configured)
    }

    /// The sensor and group switches of the list that name what this node has never heard of
    /// (neither its desired state nor its configuration): another node's, gone, or newer
    /// than the state it holds. Each is kept and applies if the target appears.
    fn targets_not_known(&self) -> Vec<String> {
        let sensors = self
            .list
            .sensors
            .keys()
            .filter(|id| !self.sensors.contains_key(*id) && !self.static_sensors.contains_key(*id))
            .map(|id| format!("sensor {id}"));
        let groups = self
            .list
            .groups
            .keys()
            .filter(|g| {
                !self
                    .sensors
                    .values()
                    .any(|s| s.group.as_deref() == Some(g.as_str()))
                    && !self.decoy_groups.values().any(|d| d == *g)
            })
            .map(|g| format!("sensor group {g}"));
        sensors.chain(groups).collect()
    }

    fn derive_addresses(&mut self) {
        let next: HashMap<IpAddr, String> = self
            .killed_sensor_reasons()
            .flat_map(|(_, addresses, reason)| addresses.iter().map(move |a| (*a, reason.clone())))
            .collect();
        self.addresses = next;
    }

    /// Cancels the live sessions a switch covers; returns their ids, once each.
    fn enforce(&mut self) -> Vec<String> {
        let mut live = std::mem::take(&mut self.live);
        let mut stopped = Vec::new();
        for l in live.values_mut() {
            if !l.stopped
                && (self.list.sessions.contains_key(&l.session)
                    || self.blocked(&l.decoy, l.local).is_some())
            {
                l.stopped = true;
                l.token.cancel();
                stopped.push(l.session.clone());
            }
        }
        self.live = live;
        stopped
    }
}

/// A session the switches watch; dropping it forgets the session.
#[derive(Debug)]
pub struct LiveSession {
    safety: Arc<Safety>,
    key: u64,
}

impl Drop for LiveSession {
    fn drop(&mut self) {
        self.safety.state.lock().live.remove(&self.key);
    }
}

/// What the scans remember between themselves.
#[derive(Debug, Default)]
struct Scanned {
    /// The kill directory was there at least once: from then on its absence is an error.
    seen_dir: bool,
    /// The kill file's state has been read since the start.
    read_file: bool,
    /// The kill directory has been listed whole since the start.
    listed_dir: bool,
}

/// The node's kill switches.
#[derive(Debug)]
pub struct Safety {
    state: Mutex<State>,
    /// Held for a whole scan, so that an older reading cannot overwrite a newer one.
    scanned: Mutex<Scanned>,
    problem: Mutex<Option<String>>,
    scan_errors: AtomicU64,
    kill_file: Option<PathBuf>,
    decoy_kill_dir: Option<PathBuf>,
    gate: Arc<TwinGate>,
    twins: OnceLock<Arc<TwinManager>>,
}

/// What a scan found in the kill directory.
enum Directory {
    Complete(BTreeMap<String, String>),
    /// Some entries could not be read: add what was, release nothing.
    Partial(BTreeMap<String, String>, String),
    Overfull(String),
    Unreadable(String),
}

/// Whether the kill file is there; an error when that cannot be told.
fn read_kill_file(path: &Path, engaged: bool) -> Result<bool, String> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == ErrorKind::NotFound => {
            // A file that vanished with its directory was not removed to release the switch.
            let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
            match parent.map(std::fs::symlink_metadata) {
                Some(Err(e)) if engaged => Err(format!(
                    "kill file {}: its directory is gone ({e})",
                    path.display()
                )),
                _ => Ok(false),
            }
        }
        Err(e) => Err(format!("kill file {}: {e}", path.display())),
    }
}

/// Whether the directory `path` is in can be looked at: without it, "no kill file" says little.
fn parent_is_there(path: &Path) -> bool {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .is_none_or(|p| std::fs::metadata(p).is_ok())
}

fn never_read(error: &str) -> String {
    format!("{error} (never read since the start: everything is stopped)")
}

fn read_kill_dir(dir: &Path, seen: &mut bool) -> Directory {
    let failed = |e: std::io::Error| format!("kill directory {}: {e}", dir.display());
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == ErrorKind::NotFound && !*seen => {
            return Directory::Complete(BTreeMap::new());
        }
        Err(e) => return Directory::Unreadable(failed(e)),
    };
    *seen = true;
    let mut found = BTreeMap::new();
    let mut error = None;
    for (n, entry) in entries.enumerate() {
        if n >= MAX_KILL_ENTRIES {
            return Directory::Overfull(format!(
                "kill directory {}: more than {MAX_KILL_ENTRIES} entries",
                dir.display()
            ));
        }
        match entry {
            Ok(e) => {
                if let Some(name) = e.file_name().to_str()
                    && !name.starts_with('.')
                {
                    found.insert(name.to_owned(), format!("kill file {}", e.path().display()));
                }
            }
            // The iterator may repeat an error for ever: stop at the first.
            Err(e) => {
                error = Some(failed(e));
                break;
            }
        }
    }
    match error {
        Some(e) => Directory::Partial(found, e),
        None => Directory::Complete(found),
    }
}

impl Safety {
    /// Kill switches from `cfg`, closing `gate` as the switches require.
    pub fn new(cfg: &SafetySection, gate: Arc<TwinGate>) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(State::default()),
            scanned: Mutex::new(Scanned::default()),
            problem: Mutex::new(None),
            scan_errors: AtomicU64::new(0),
            kill_file: cfg.kill_file.clone(),
            decoy_kill_dir: cfg.decoy_kill_dir.clone(),
            gate,
            twins: OnceLock::new(),
        })
    }

    /// The twins whose sessions a switch must also end (set once).
    pub fn set_twins(&self, twins: Arc<TwinManager>) {
        let state = self.state.lock();
        twins.set_fetch_halted(state.stops_fetching());
        let _ = self.twins.set(twins);
    }

    /// Changes the switches, then cancels what they now cover and moves the twin gate.
    fn change<R>(&self, f: impl FnOnce(&mut State) -> R) -> R {
        let (out, stopped) = {
            let mut s = self.state.lock();
            let out = f(&mut s);
            s.derive_addresses();
            // Before the first desired state every one of its sensors is unknown.
            if s.served.is_some() {
                let unknown = s.targets_not_known();
                if unknown != s.unknown_targets {
                    if !unknown.is_empty() {
                        tracing::warn!(
                            targets = ?unknown,
                            "kill switches name sensors or groups this node does not know"
                        );
                    }
                    s.unknown_targets = unknown;
                }
            }
            // Under the lock, so that nobody sees a switch engaged with the twin gate still
            // open.
            if let Some(r) = s.operator_reason() {
                self.gate.trip(format!("{NODE_KILL_SWITCH}: {r}"));
            }
            self.gate
                .set_disabled(s.twins_off().map(|r| format!("kill switch: {r}")));
            if let Some(twins) = self.twins.get() {
                twins.set_fetch_halted(s.stops_fetching());
            }
            (out, s.enforce())
        };
        self.end_twins(&stopped);
        self.end_kept_twins();
        out
    }

    /// A twin kept for an actor has no session to stop: a stopped decoy's go by name.
    fn end_kept_twins(&self) {
        let Some(twins) = self.twins.get() else {
            return;
        };
        let kept = twins.kept_decoys();
        if kept.is_empty() {
            return;
        }
        let stopped: BTreeSet<String> = {
            let s = self.state.lock();
            kept.into_iter()
                .filter(|d| s.decoy_reason(d).is_some())
                .collect()
        };
        if !stopped.is_empty() {
            twins.end_kept("kill switch", |decoy, _| stopped.contains(decoy));
        }
    }

    fn end_twins(&self, sessions: &[String]) {
        if let Some(twins) = self.twins.get() {
            for s in sessions {
                twins.kill_session(s);
            }
        }
    }

    /// The targets of sensor and group switches this node knows nothing of (none before its
    /// first desired state).
    pub fn unknown_targets(&self) -> Vec<String> {
        self.state.lock().unknown_targets.clone()
    }

    /// The node kill reason, when engaged.
    pub fn node_killed(&self) -> Option<String> {
        self.state.lock().node_reason().cloned()
    }

    /// Engages the node kill switch (operator or test).
    pub fn kill_node(&self, reason: impl Into<String>) {
        let reason = reason.into();
        self.change(|s| s.manual = Some(reason));
    }

    /// Releases the manual node kill switch (the other sources stay as they are).
    pub fn release_node(&self) {
        self.change(|s| s.manual = None);
    }

    /// Engages the node kill switch from a signal (stays until restart).
    pub fn kill_from_signal(&self, signal: &str) {
        let reason = format!("signal {signal}");
        self.change(|s| s.signal = Some(reason));
    }

    /// Sets the desired-state source of the node kill switch.
    pub fn set_desired(&self, reason: Option<String>) {
        self.change(|s| s.desired_node = reason);
    }

    /// The sensors of the tunnel configuration, which no desired state lists.
    pub fn set_static_sensors(&self, sensors: impl IntoIterator<Item = (String, Vec<IpAddr>)>) {
        let sensors = sensors.into_iter().collect();
        self.change(|s| s.static_sensors = sensors);
    }

    /// Takes the stops of a desired state, before any of it is built: the node switch
    /// (`node_stop`), the twins switch, killed sensors, and the decoys it no longer has this
    /// node serve (`served`).
    pub fn apply_desired(
        &self,
        state: &DesiredState,
        node_stop: Option<String>,
        served: BTreeSet<String>,
    ) {
        let groups: BTreeMap<String, String> = state
            .decoys
            .iter()
            .map(|d| (d.id.to_string(), d.sensor_group.clone()))
            .collect();
        let mut sensors: BTreeMap<String, SensorSeen> = state
            .sensors
            .iter()
            .map(|x| {
                (
                    x.id.to_string(),
                    SensorSeen {
                        group: Some(x.group.clone()),
                        addresses: x.addresses.clone(),
                        killed_by_state: x.killed,
                    },
                )
            })
            .collect();
        self.change(|s| {
            s.desired_node = node_stop;
            s.desired_twins_off = state.twins_disabled;
            s.served = Some(served);
            s.decoy_groups = groups;
            // A sensor under a switch of the list stays known when a state stops listing it.
            for (id, seen) in &s.sensors {
                if !sensors.contains_key(id) && s.list.sensor(id, seen.group.as_deref()).is_some() {
                    sensors.insert(id.clone(), seen.clone());
                }
            }
            s.sensors = sensors;
        });
    }

    /// Replaces the switches of the signed kill list with `entries`.
    pub fn apply_kill_list(&self, entries: &[KillEntry]) {
        let listed = Listed::from_entries(entries);
        let new_sessions = self.change(|s| {
            let new: Vec<String> = listed
                .sessions
                .keys()
                .filter(|id| !s.list.sessions.contains_key(*id))
                .cloned()
                .collect();
            s.list = listed;
            new
        });
        // Also for a session not registered here: its twin may still be being acquired.
        self.end_twins(&new_sessions);
    }

    /// The sensors that must not be authorised now.
    pub fn killed_sensors(&self) -> KilledSensors {
        let s = self.state.lock();
        KilledSensors {
            all: s.list.global.is_some(),
            ids: s
                .killed_sensor_reasons()
                .map(|(id, _, _)| id.to_owned())
                .collect(),
        }
    }

    /// Engages a decoy's kill switch.
    pub fn kill_decoy(&self, id: impl Into<String>, reason: impl Into<String>) {
        let (id, reason) = (id.into(), reason.into());
        self.change(|s| {
            s.decoys_manual.insert(id, reason);
        });
    }

    /// Releases a decoy's manual kill switch.
    pub fn release_decoy(&self, id: &str) {
        self.change(|s| {
            s.decoys_manual.remove(id);
        });
    }

    /// The decoy's kill reason (node kill included), when engaged.
    pub fn decoy_killed(&self, id: &str) -> Option<String> {
        self.state.lock().decoy_reason(id)
    }

    /// Why nothing of `decoy` is to be served on the address `local`.
    pub fn blocked(&self, decoy: &str, local: IpAddr) -> Option<String> {
        self.state.lock().blocked(decoy, local)
    }

    /// Watches session `session` of `decoy` on `local`: `token` is cancelled when a switch
    /// covering it is engaged. An error when one already is, or `token` is already cancelled:
    /// the session is not to be served.
    pub fn register(
        self: &Arc<Self>,
        session: &str,
        decoy: &str,
        local: IpAddr,
        token: &CancellationToken,
    ) -> Result<LiveSession, String> {
        let mut s = self.state.lock();
        if let Some(r) = s.list.sessions.get(session) {
            return Err(r.clone());
        }
        if let Some(r) = s.blocked(decoy, local) {
            return Err(r);
        }
        if token.is_cancelled() {
            return Err("the decoy is stopped".to_owned());
        }
        let key = s.next_live;
        s.next_live = s.next_live.wrapping_add(1);
        s.live.insert(
            key,
            Live {
                session: session.to_owned(),
                decoy: decoy.to_owned(),
                local,
                token: token.clone(),
                stopped: false,
            },
        );
        Ok(LiveSession {
            safety: self.clone(),
            key,
        })
    }

    /// Reads the kill file and the decoy kill directory. Returns whether anything changed.
    /// What cannot be read keeps its last known state and is reported ([`Self::problem`]).
    pub fn scan(&self) -> bool {
        let mut scanned = self.scanned.lock();
        let engaged = self.state.lock().file.is_some();
        let file = self.kill_file.as_ref().map(|path| {
            read_kill_file(path, engaged)
                .map(|there| there.then(|| format!("kill file {}", path.display())))
        });
        if let (Some(path), Some(Ok(there))) = (&self.kill_file, &file) {
            scanned.read_file |= there.is_some() || parent_is_there(path);
        }
        let dir = self
            .decoy_kill_dir
            .as_ref()
            .map(|d| read_kill_dir(d, &mut scanned.seen_dir));
        if matches!(dir, Some(Directory::Complete(_))) {
            scanned.listed_dir |= scanned.seen_dir;
        }
        let (read_file, listed_dir) = (scanned.read_file, scanned.listed_dir);
        let mut problems = Vec::new();
        let changed = self.change(|s| {
            let switches = |s: &State| {
                (
                    s.file.clone(),
                    s.decoys_file.clone(),
                    s.overflow.clone(),
                    s.unread_file.clone(),
                    s.unread_dir.clone(),
                )
            };
            let before = switches(s);
            match file {
                Some(Ok(f)) => {
                    s.file = f;
                    s.unread_file = None;
                }
                Some(Err(e)) => {
                    if !read_file {
                        s.unread_file = Some(never_read(&e));
                    }
                    problems.push(e);
                }
                None => {}
            }
            match dir {
                Some(Directory::Complete(found)) => {
                    s.decoys_file = found;
                    s.overflow = None;
                    s.unread_dir = None;
                }
                Some(Directory::Partial(found, e)) => {
                    s.decoys_file.extend(found);
                    if s.decoys_file.len() > MAX_KILL_ENTRIES.saturating_mul(2) {
                        s.overflow = Some(e.clone());
                    }
                    if !listed_dir {
                        s.unread_dir = Some(never_read(&e));
                    }
                    problems.push(e);
                }
                Some(Directory::Overfull(e)) => {
                    s.overflow = Some(e.clone());
                    s.unread_dir = None;
                    problems.push(e);
                }
                Some(Directory::Unreadable(e)) => {
                    if !listed_dir {
                        s.unread_dir = Some(never_read(&e));
                    }
                    problems.push(e);
                }
                None => {}
            }
            before != switches(s)
        });
        let problem = (!problems.is_empty()).then(|| problems.join("; "));
        if problem.is_some() {
            self.scan_errors.fetch_add(1, Ordering::Relaxed);
        }
        let mut last = self.problem.lock();
        if *last != problem {
            match &problem {
                Some(p) => tracing::error!(problem = %p, "kill switches not fully read"),
                None => tracing::info!("kill switches read again"),
            }
            *last = problem;
        }
        changed
    }

    /// What the last scan could not read.
    pub fn problem(&self) -> Option<String> {
        self.problem.lock().clone()
    }

    /// Scans that could not read everything.
    pub fn scan_errors(&self) -> u64 {
        self.scan_errors.load(Ordering::Relaxed)
    }

    /// Applies the switches to the running decoys: engaged ones have their sessions
    /// cancelled; released ones accept sessions again.
    pub fn sync(&self, table: &RoutingTable) {
        for (id, d) in table.decoys() {
            let want = self.decoy_killed(id);
            if want.is_some() != d.killed().is_some() {
                match &want {
                    Some(r) => {
                        tracing::warn!(decoy = %id, reason = %r, "decoy kill switch engaged")
                    }
                    None => tracing::info!(decoy = %id, "decoy kill switch released"),
                }
            }
            d.set_killed(want);
        }
    }

    /// The twin gate.
    pub fn gate(&self) -> &Arc<TwinGate> {
        &self.gate
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(last: u8) -> IpAddr {
        IpAddr::from([192, 0, 2, last])
    }

    fn entry(id: &str, scope: KillScope, target: Option<&str>) -> KillEntry {
        KillEntry {
            id: id.into(),
            scope,
            target: target.map(str::to_owned),
        }
    }

    fn files(dir: &Path) -> SafetySection {
        SafetySection {
            kill_file: Some(dir.join("run").join("KILL")),
            decoy_kill_dir: Some(dir.join("decoys")),
            ..SafetySection::default()
        }
    }

    /// The `killed` flag of a desired state stops a sensor on its own, with no kill list.
    #[test]
    fn a_sensor_the_desired_state_calls_killed_is_stopped() {
        let safety = Safety::new(&SafetySection::default(), TwinGate::new());
        let id = "sns_01h455vb4pex5vsknk084sn02q";
        let apply = |killed: bool| {
            let state: DesiredState = serde_json::from_value(serde_json::json!({
                "generation": 1, "issued_at": "2026-01-01T00:00:00Z",
                "sensors": [{
                    "id": id, "name": "s", "group": "lab", "addresses": ["192.0.2.10"],
                    "tunnel_public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                    "state": "active", "killed": killed,
                }],
            }))
            .unwrap_or_else(|e| panic!("{e}"));
            safety.apply_desired(&state, None, BTreeSet::from(["any".to_owned()]));
        };
        apply(false);
        assert!(!safety.killed_sensors().covers(id));
        assert_eq!(safety.blocked("any", ip(10)), None);
        apply(true);
        assert!(safety.killed_sensors().covers(id));
        assert!(
            safety.blocked("any", ip(10)).is_some(),
            "its address is served"
        );
        apply(false);
        assert_eq!(safety.blocked("any", ip(10)), None);
    }

    fn mkdir(p: &Path) {
        std::fs::create_dir_all(p).unwrap_or_else(|e| panic!("{e}"));
    }

    fn write(p: &Path) {
        std::fs::write(p, b"").unwrap_or_else(|e| panic!("{e}"));
    }

    #[test]
    fn node_kill_sources_and_gate() {
        let gate = TwinGate::new();
        let s = Safety::new(&SafetySection::default(), gate.clone());
        assert!(s.node_killed().is_none());
        assert!(gate.is_open());
        s.set_desired(Some("node state draining".into()));
        assert!(s.node_killed().is_some());
        assert!(!gate.is_open());
        s.set_desired(None);
        assert!(s.node_killed().is_none());
        // A switch of the control plane leaves the gate as it found it when released.
        assert!(gate.is_open());
        s.kill_node("operator");
        s.release_node();
        assert!(!gate.is_open(), "a local kill needs the operator to re-arm");
        gate.rearm();
        s.kill_decoy("dcy_x", "test");
        assert_eq!(s.decoy_killed("dcy_x").as_deref(), Some("test"));
        s.release_decoy("dcy_x");
        assert!(s.decoy_killed("dcy_x").is_none());
    }

    #[test]
    fn kill_files_are_read() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let cfg = files(dir.path());
        let decoys = dir.path().join("decoys");
        mkdir(&decoys);
        mkdir(&dir.path().join("run"));
        let kill = dir.path().join("run").join("KILL");
        let s = Safety::new(&cfg, TwinGate::new());
        assert!(!s.scan());
        write(&decoys.join("dcy_a"));
        assert!(s.scan());
        assert!(s.decoy_killed("dcy_a").is_some());
        write(&kill);
        assert!(s.scan());
        assert!(s.node_killed().is_some());
        std::fs::remove_file(&kill).unwrap_or_else(|e| panic!("{e}"));
        assert!(s.scan());
        assert!(s.node_killed().is_none());
        assert_eq!(s.problem(), None);
        assert_eq!(s.scan_errors(), 0);
    }

    /// A reading that fails is not a release. Both paths are replaced by something that
    /// cannot be read as what they were (a directory's place taken by a file, so the test
    /// does not depend on the user it runs as).
    #[test]
    fn unreadable_switches_stay_engaged_and_are_reported() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let cfg = files(dir.path());
        let decoys = dir.path().join("decoys");
        let run = dir.path().join("run");
        mkdir(&decoys);
        mkdir(&run);
        write(&decoys.join("dcy_a"));
        write(&run.join("KILL"));
        let s = Safety::new(&cfg, TwinGate::new());
        s.scan();
        assert!(s.decoy_killed("dcy_a").is_some() && s.node_killed().is_some());

        std::fs::remove_dir_all(&decoys).unwrap_or_else(|e| panic!("{e}"));
        std::fs::remove_dir_all(&run).unwrap_or_else(|e| panic!("{e}"));
        write(&decoys);
        write(&run);
        assert!(!s.scan(), "nothing changes on a failed reading");
        assert!(s.decoy_killed("dcy_a").is_some());
        assert!(s.node_killed().is_some());
        let problem = s.problem().unwrap_or_default();
        assert!(
            problem.contains("kill file") && problem.contains("kill directory"),
            "{problem}"
        );
        assert_eq!(s.scan_errors(), 1);

        // Gone altogether is no release either, once it has been there.
        std::fs::remove_file(&decoys).unwrap_or_else(|e| panic!("{e}"));
        std::fs::remove_file(&run).unwrap_or_else(|e| panic!("{e}"));
        s.scan();
        assert!(s.decoy_killed("dcy_a").is_some() && s.node_killed().is_some());
        assert!(s.problem().is_some());

        // Readable again and empty: released.
        mkdir(&decoys);
        mkdir(&run);
        assert!(s.scan());
        assert!(s.node_killed().is_none());
        assert!(s.decoy_killed("dcy_a").is_none());
        assert_eq!(s.problem(), None);
    }

    #[cfg(unix)]
    #[test]
    fn permission_errors_release_nothing() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let cfg = files(dir.path());
        let decoys = dir.path().join("decoys");
        let run = dir.path().join("run");
        mkdir(&decoys);
        mkdir(&run);
        write(&decoys.join("dcy_a"));
        write(&run.join("KILL"));
        let s = Safety::new(&cfg, TwinGate::new());
        s.scan();
        let mode = |p: &Path, m: u32| {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(m))
                .unwrap_or_else(|e| panic!("{e}"));
        };
        mode(&decoys, 0o000);
        mode(&run, 0o000);
        // As root the permissions are not enforced and there is nothing to see.
        if std::fs::read_dir(&decoys).is_err() {
            s.scan();
            assert!(s.decoy_killed("dcy_a").is_some());
            assert!(s.node_killed().is_some());
            assert!(s.problem().is_some());
        }
        mode(&decoys, 0o700);
        mode(&run, 0o700);
    }

    /// Nothing is known from before a restart: a switch that cannot be read at all then is
    /// taken as engaged. (A file in the place of a directory, so that the test does not
    /// depend on the user it runs as.)
    #[test]
    fn a_switch_never_read_stops_everything() {
        for broken in ["run", "decoys"] {
            let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
            let cfg = files(dir.path());
            mkdir(&dir.path().join("run"));
            mkdir(&dir.path().join("decoys"));
            let path = dir.path().join(broken);
            std::fs::remove_dir(&path).unwrap_or_else(|e| panic!("{e}"));
            write(&path);
            let gate = TwinGate::new();
            let s = Safety::new(&cfg, gate.clone());
            assert!(s.scan(), "{broken}");
            let why = s.node_killed().unwrap_or_default();
            assert!(why.contains("never read"), "{broken}: {why}");
            assert!(s.decoy_killed("dcy_a").is_some() && !gate.is_open());
            assert!(s.problem().is_some());
            // It stays until one reading succeeds.
            assert!(!s.scan());
            assert!(s.node_killed().is_some());
            std::fs::remove_file(&path).unwrap_or_else(|e| panic!("{e}"));
            mkdir(&path);
            assert!(s.scan(), "{broken}");
            assert!(s.node_killed().is_none(), "{broken}");
            assert_eq!(s.problem(), None);
            // As for an overfull directory, an operator re-arms the twins.
            assert!(!gate.is_open());
            // Once read, a failure keeps the last known state instead.
            std::fs::remove_dir(&path).unwrap_or_else(|e| panic!("{e}"));
            write(&path);
            s.scan();
            assert!(s.node_killed().is_none(), "{broken}");
            assert!(s.problem().is_some());
        }
    }

    /// The reviewer's two cases: the switch is there and the node may not look.
    #[cfg(unix)]
    #[test]
    fn a_switch_it_may_not_look_at_at_the_start_stops_everything() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path, m: u32| {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(m))
                .unwrap_or_else(|e| panic!("{e}"));
        };
        for (locked, switch) in [("run", "run/KILL"), ("decoys", "decoys/dcy_a")] {
            let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
            let cfg = files(dir.path());
            mkdir(&dir.path().join("run"));
            mkdir(&dir.path().join("decoys"));
            write(&dir.path().join(switch));
            mode(&dir.path().join(locked), 0o000);
            // As root the permissions are not enforced and there is nothing to see.
            if std::fs::read_dir(dir.path().join(locked)).is_err() {
                let s = Safety::new(&cfg, TwinGate::new());
                s.scan();
                assert!(s.decoy_killed("dcy_a").is_some(), "{locked}");
            } else {
                eprintln!("skipping: permissions are not enforced for this user");
            }
            mode(&dir.path().join(locked), 0o700);
        }
    }

    #[test]
    fn switches_that_are_not_there_stop_nothing() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let s = Safety::new(&files(&dir.path().join("absent")), TwinGate::new());
        assert!(!s.scan());
        assert!(s.node_killed().is_none());
        assert_eq!(s.problem(), None);
    }

    #[test]
    fn an_overfull_kill_directory_stops_the_node() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let cfg = files(dir.path());
        let decoys = dir.path().join("decoys");
        mkdir(&decoys);
        for i in 0..=MAX_KILL_ENTRIES {
            write(&decoys.join(format!("dcy_{i}")));
        }
        let s = Safety::new(&cfg, TwinGate::new());
        s.scan();
        // Whichever entry was left unread, its decoy is stopped.
        assert!(s.decoy_killed(&format!("dcy_{MAX_KILL_ENTRIES}")).is_some());
        assert!(s.decoy_killed("dcy_0").is_some());
        assert!(s.node_killed().is_some());
        assert!(s.problem().is_some());
        std::fs::remove_file(decoys.join("dcy_0")).unwrap_or_else(|e| panic!("{e}"));
        s.scan();
        assert!(s.node_killed().is_none());
        assert!(s.decoy_killed("dcy_1").is_some());
        assert_eq!(s.problem(), None);
    }

    #[test]
    fn registration_and_switches() {
        let s = Safety::new(&SafetySection::default(), TwinGate::new());
        let parent = CancellationToken::new();
        let a = parent.child_token();
        let b = parent.child_token();
        let _a = s
            .register("ses_a", "dcy_a", ip(1), &a)
            .unwrap_or_else(|e| panic!("{e}"));
        let _b = s
            .register("ses_b", "dcy_b", ip(2), &b)
            .unwrap_or_else(|e| panic!("{e}"));

        // One session.
        s.apply_kill_list(&[entry("k1", KillScope::Session, Some("ses_a"))]);
        assert!(a.is_cancelled() && !b.is_cancelled());
        assert!(
            s.register("ses_a", "dcy_a", ip(1), &parent.child_token())
                .is_err()
        );
        assert!(
            s.register("ses_c", "dcy_a", ip(1), &parent.child_token())
                .is_ok()
        );

        // One decoy.
        s.apply_kill_list(&[entry("k2", KillScope::Decoy, Some("dcy_b"))]);
        assert!(b.is_cancelled());
        assert!(
            s.register("ses_d", "dcy_b", ip(2), &parent.child_token())
                .is_err()
        );

        // A token cancelled by a removal is not served either.
        let gone = parent.child_token();
        gone.cancel();
        assert!(s.register("ses_e", "dcy_c", ip(3), &gone).is_err());
    }

    #[test]
    fn a_switch_of_an_unknown_scope_stops_everything() {
        let listed = Listed::from_entries(&[entry("k", KillScope::Unknown, Some("r1"))]);
        assert!(listed.global.is_some_and(|r| r.contains("does not know")),);
    }

    #[test]
    fn a_switch_on_what_the_node_has_never_heard_of_is_reported_and_fails_closed() {
        let s = Safety::new(&SafetySection::default(), TwinGate::new());
        s.set_static_sensors([("edge".to_owned(), vec![ip(7)])]);
        // A sensor of a desired state, in group `lab`, and the sensor of the configuration,
        // of whose group nothing is known.
        s.change(|st| {
            st.served = Some(BTreeSet::from(["dcy".to_owned()]));
            st.sensors.insert(
                "wg-lab".into(),
                SensorSeen {
                    group: Some("lab".into()),
                    addresses: vec![ip(8)],
                    killed_by_state: false,
                },
            );
        });
        // A sensor nobody has heard of: kept and reported, nothing else is cut.
        s.apply_kill_list(&[entry("k", KillScope::Sensor, Some("wg-elsewhere"))]);
        assert_eq!(s.killed_sensors(), KilledSensors::default());
        assert_eq!(s.unknown_targets(), ["sensor wg-elsewhere"]);
        // A group nobody has heard of: the sensor of unknown group may be in it.
        s.apply_kill_list(&[entry("g", KillScope::SensorGroup, Some("dmz"))]);
        assert_eq!(s.killed_sensors().ids, BTreeSet::from(["edge".to_owned()]));
        assert!(s.blocked("dcy", ip(7)).is_some());
        assert!(s.blocked("dcy", ip(8)).is_none());
        assert_eq!(s.unknown_targets(), ["sensor group dmz"]);
        // A known group, of which the configuration's sensor may be a member too.
        s.apply_kill_list(&[entry("g", KillScope::SensorGroup, Some("lab"))]);
        assert_eq!(
            s.killed_sensors().ids,
            BTreeSet::from(["edge".to_owned(), "wg-lab".to_owned()])
        );
        assert!(s.unknown_targets().is_empty());
        // The desired state says the configuration's sensor is in another group: it is let
        // through again.
        s.change(|st| {
            st.sensors.insert(
                "edge".into(),
                SensorSeen {
                    group: Some("other".into()),
                    addresses: vec![ip(7)],
                    killed_by_state: false,
                },
            );
        });
        assert_eq!(
            s.killed_sensors().ids,
            BTreeSet::from(["wg-lab".to_owned()])
        );
        // The sensor that was unknown appears: its switch applies.
        s.apply_kill_list(&[entry("k", KillScope::Sensor, Some("wg-late"))]);
        assert_eq!(s.unknown_targets(), ["sensor wg-late"]);
        s.change(|st| {
            st.sensors.insert(
                "wg-late".into(),
                SensorSeen {
                    group: Some("lab".into()),
                    addresses: vec![ip(9)],
                    killed_by_state: false,
                },
            );
        });
        assert!(s.killed_sensors().covers("wg-late"));
        assert!(s.blocked("dcy", ip(9)).is_some());
        assert!(s.unknown_targets().is_empty());
        s.apply_kill_list(&[]);
        assert_eq!(s.killed_sensors(), KilledSensors::default());
    }

    #[test]
    fn sensor_and_group_switches() {
        let s = Safety::new(&SafetySection::default(), TwinGate::new());
        s.set_static_sensors([("edge".to_owned(), vec![ip(7)])]);
        let parent = CancellationToken::new();
        let on = parent.child_token();
        let off = parent.child_token();
        let _on = s
            .register("ses_a", "dcy_a", ip(7), &on)
            .unwrap_or_else(|e| panic!("{e}"));
        let _off = s
            .register("ses_b", "dcy_a", ip(8), &off)
            .unwrap_or_else(|e| panic!("{e}"));
        s.apply_kill_list(&[entry("k", KillScope::Sensor, Some("edge"))]);
        // Only what that sensor carries.
        assert!(on.is_cancelled() && !off.is_cancelled());
        assert_eq!(s.killed_sensors().ids, BTreeSet::from(["edge".to_owned()]));
        assert!(s.decoy_killed("dcy_a").is_none());
        assert!(s.blocked("dcy_a", ip(7)).is_some());
        assert!(s.blocked("dcy_a", ip(8)).is_none());
        s.apply_kill_list(&[]);
        assert!(s.blocked("dcy_a", ip(7)).is_none());
        assert_eq!(s.killed_sensors(), KilledSensors::default());
        s.apply_kill_list(&[entry("g", KillScope::Global, None)]);
        assert!(off.is_cancelled());
        assert!(s.killed_sensors().all);
        assert!(!s.gate().is_open());
        s.apply_kill_list(&[]);
        assert!(s.gate().is_open());
    }
}
