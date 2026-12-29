//! Why twins were taken back, in a few fixed words, for the events of the connections that
//! were on them: what the pool says as it takes one, and what the node ordered itself. Nothing
//! here comes from a guest.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use parking_lot::Mutex;
use rsh_twin::events::HealthSubject;
use rsh_twin::{DestroyReason, LimitKind, TwinEvent, TwinEventRecord, TwinObserver};

/// Most twins whose cause is remembered: the connections of one read it when they end.
const KEPT: usize = 4096;

/// The causes, newest [`KEPT`].
#[derive(Debug, Default)]
pub(crate) struct Causes {
    said: Mutex<Said>,
}

#[derive(Debug, Default)]
struct Said {
    by_twin: HashMap<String, &'static str>,
    oldest: VecDeque<String>,
    frozen: bool,
}

impl Causes {
    /// The first cause said of `twin` stands.
    pub(crate) fn note(&self, twin: &str, cause: &'static str) {
        let mut said = self.said.lock();
        if said.by_twin.contains_key(twin) {
            return;
        }
        while said.oldest.len() >= KEPT {
            if let Some(old) = said.oldest.pop_front() {
                said.by_twin.remove(&old);
            }
        }
        said.by_twin.insert(twin.to_owned(), cause);
        said.oldest.push_back(twin.to_owned());
    }

    #[cfg_attr(not(feature = "svc-shell"), allow(dead_code))]
    pub(crate) fn of(&self, twin: &str) -> Option<&'static str> {
        self.said.lock().by_twin.get(twin).copied()
    }

    /// Whether the pool is frozen, which takes every twin.
    #[cfg_attr(not(feature = "svc-shell"), allow(dead_code))]
    pub(crate) fn frozen(&self) -> bool {
        self.said.lock().frozen
    }

    pub(crate) fn pool_event(&self, event: &TwinEvent) {
        match event {
            TwinEvent::LimitHit {
                limit,
                twin_id: Some(twin),
                ..
            } => match limit {
                LimitKind::SessionTime => self.note(&twin.to_string(), "time limit"),
                LimitKind::SessionIdle => self.note(&twin.to_string(), "idle limit"),
                _ => {}
            },
            TwinEvent::HealthFailure {
                subject: HealthSubject::Twin { twin_id, .. },
                ..
            } => self.note(&twin_id.to_string(), "VM gone"),
            TwinEvent::PoolFrozen { .. } => self.said.lock().frozen = true,
            TwinEvent::PoolUnfrozen => self.said.lock().frozen = false,
            TwinEvent::TwinDestroyed {
                twin_id, reason, ..
            } => {
                let cause = match reason {
                    DestroyReason::SessionTimeLimit => "time limit",
                    DestroyReason::SessionIdleLimit => "idle limit",
                    DestroyReason::Unhealthy => "VM gone",
                    DestroyReason::Frozen | DestroyReason::Unfrozen => "freeze",
                    DestroyReason::Shutdown => "node shutdown",
                    _ => return,
                };
                self.note(&twin_id.to_string(), cause);
            }
            _ => {}
        }
    }
}

/// The pool's observer: notes the causes, then tells `then`.
pub(crate) struct Noting {
    pub(crate) causes: Arc<Causes>,
    pub(crate) then: Arc<dyn TwinObserver>,
}

impl TwinObserver for Noting {
    fn on_event(&self, record: &TwinEventRecord) {
        self.causes.pool_event(&record.event);
        self.then.on_event(record);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_cause_stands_and_only_so_many_are_kept() {
        let causes = Causes::default();
        causes.note("a", "idle limit");
        causes.note("a", "time limit");
        assert_eq!(causes.of("a"), Some("idle limit"));
        for n in 0..KEPT {
            causes.note(&n.to_string(), "freeze");
        }
        assert_eq!(causes.of("a"), None);
        assert_eq!(causes.of("1"), Some("freeze"));
    }
}
