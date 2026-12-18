//! Kill switches.
//!
//! * **Node**: engaged by the desired state (this node `draining`, `down` or `retired`), by
//!   the local kill file, by `SIGUSR1`, or through [`Safety::kill_node`]. While engaged, no
//!   connection is served (new ones are reset) and every running session is cancelled; the
//!   twin gate is closed too.
//! * **Decoy**: engaged by a file named after the decoy id in the decoy kill directory, or
//!   through [`Safety::kill_decoy`]. A decoy the desired state no longer exposes (paused,
//!   retired…) is simply removed by the reconciler.
//! * **Twins**: the [`TwinGate`] closes automatically when the recorder or a containment
//!   probe fails; twin sessions stop and no new one starts while replica traffic continues.
//!   Re-arming is an operator action unless `twins.auto_rearm` is set.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use parking_lot::Mutex;

use crate::config::SafetySection;
use crate::reconcile::RoutingTable;
use crate::twin::TwinGate;

/// Most entries read from the decoy kill directory.
const MAX_KILL_ENTRIES: usize = 4096;

#[derive(Debug, Default)]
struct Sources {
    manual: Option<String>,
    signal: Option<String>,
    file: Option<String>,
    desired: Option<String>,
}

impl Sources {
    fn reason(&self) -> Option<String> {
        self.manual
            .clone()
            .or_else(|| self.signal.clone())
            .or_else(|| self.file.clone())
            .or_else(|| self.desired.clone())
    }
}

/// The node's kill switches.
#[derive(Debug)]
pub struct Safety {
    node: Mutex<Sources>,
    decoys_manual: Mutex<BTreeMap<String, String>>,
    decoys_file: Mutex<BTreeMap<String, String>>,
    kill_file: Option<PathBuf>,
    decoy_kill_dir: Option<PathBuf>,
    gate: Arc<TwinGate>,
}

impl Safety {
    /// Kill switches from `cfg`, closing `gate` when the node is killed.
    pub fn new(cfg: &SafetySection, gate: Arc<TwinGate>) -> Arc<Self> {
        Arc::new(Self {
            node: Mutex::new(Sources::default()),
            decoys_manual: Mutex::new(BTreeMap::new()),
            decoys_file: Mutex::new(BTreeMap::new()),
            kill_file: cfg.kill_file.clone(),
            decoy_kill_dir: cfg.decoy_kill_dir.clone(),
            gate,
        })
    }

    /// The node kill reason, when engaged.
    pub fn node_killed(&self) -> Option<String> {
        self.node.lock().reason()
    }

    fn after_node_change(&self) {
        if let Some(r) = self.node_killed() {
            self.gate.trip(format!("node kill switch: {r}"));
        }
    }

    /// Engages the node kill switch (operator or test).
    pub fn kill_node(&self, reason: impl Into<String>) {
        self.node.lock().manual = Some(reason.into());
        self.after_node_change();
    }

    /// Releases the manual node kill switch (the other sources stay as they are).
    pub fn release_node(&self) {
        self.node.lock().manual = None;
    }

    /// Engages the node kill switch from a signal (stays until restart).
    pub fn kill_from_signal(&self, signal: &str) {
        self.node.lock().signal = Some(format!("signal {signal}"));
        self.after_node_change();
    }

    /// Sets the desired-state source of the node kill switch.
    pub fn set_desired(&self, reason: Option<String>) {
        self.node.lock().desired = reason;
        self.after_node_change();
    }

    /// Engages a decoy's kill switch.
    pub fn kill_decoy(&self, id: impl Into<String>, reason: impl Into<String>) {
        self.decoys_manual.lock().insert(id.into(), reason.into());
    }

    /// Releases a decoy's manual kill switch.
    pub fn release_decoy(&self, id: &str) {
        self.decoys_manual.lock().remove(id);
    }

    /// The decoy's kill reason (node kill included), when engaged.
    pub fn decoy_killed(&self, id: &str) -> Option<String> {
        if let Some(r) = self.node_killed() {
            return Some(r);
        }
        self.decoys_manual
            .lock()
            .get(id)
            .cloned()
            .or_else(|| self.decoys_file.lock().get(id).cloned())
    }

    /// Reads the kill file and the decoy kill directory. Returns whether anything changed.
    pub fn scan(&self) -> bool {
        let mut changed = false;
        if let Some(path) = &self.kill_file {
            let now = path
                .exists()
                .then(|| format!("kill file {}", path.display()));
            let mut n = self.node.lock();
            if n.file != now {
                n.file = now;
                changed = true;
                // Under the lock, so that nobody sees the switch engaged with the twin gate
                // still open.
                if let Some(r) = n.reason() {
                    self.gate.trip(format!("node kill switch: {r}"));
                }
            }
        }
        if let Some(dir) = &self.decoy_kill_dir {
            let mut found = BTreeMap::new();
            if let Ok(entries) = std::fs::read_dir(dir) {
                for e in entries.flatten().take(MAX_KILL_ENTRIES) {
                    if let Some(name) = e.file_name().to_str()
                        && !name.starts_with('.')
                    {
                        found.insert(name.to_owned(), format!("kill file {}", e.path().display()));
                    }
                }
            }
            let mut f = self.decoys_file.lock();
            if *f != found {
                *f = found;
                changed = true;
            }
        }
        if changed {
            self.after_node_change();
        }
        changed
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
        s.kill_decoy("dcy_x", "test");
        assert_eq!(s.decoy_killed("dcy_x").as_deref(), Some("test"));
        s.release_decoy("dcy_x");
        assert!(s.decoy_killed("dcy_x").is_none());
    }

    #[test]
    fn kill_files_are_read() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let kill = dir.path().join("KILL");
        let decoys = dir.path().join("decoys");
        std::fs::create_dir_all(&decoys).unwrap_or_else(|e| panic!("{e}"));
        let cfg = SafetySection {
            kill_file: Some(kill.clone()),
            decoy_kill_dir: Some(decoys.clone()),
            check_interval_ms: None,
        };
        let s = Safety::new(&cfg, TwinGate::new());
        assert!(!s.scan());
        std::fs::write(decoys.join("dcy_a"), b"").unwrap_or_else(|e| panic!("{e}"));
        assert!(s.scan());
        assert!(s.decoy_killed("dcy_a").is_some());
        std::fs::write(&kill, b"").unwrap_or_else(|e| panic!("{e}"));
        assert!(s.scan());
        assert!(s.node_killed().is_some());
        std::fs::remove_file(&kill).unwrap_or_else(|e| panic!("{e}"));
        assert!(s.scan());
        assert!(s.node_killed().is_none());
    }
}
