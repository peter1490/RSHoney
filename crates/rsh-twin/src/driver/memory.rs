//! In-memory driver: no sandbox at all. For pool tests and as a test double for integration
//! crates. Failures can be injected; service endpoints can be pointed at local listeners.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use parking_lot::Mutex;
use rsh_base::BoxFuture;
use tokio::sync::Notify;

use super::{DriverCapabilities, EnforcedLimits, ServiceEndpoint, TwinDriver, TwinHealth};
use crate::error::TwinError;
use crate::id::TwinId;
use crate::spec::TwinSpec;

#[derive(Debug)]
struct MemTwin {
    spec: TwinSpec,
    started: bool,
    paused: bool,
}

#[derive(Debug, Default)]
struct MemInner {
    twins: BTreeMap<TwinId, MemTwin>,
    targets: HashMap<String, SocketAddr>,
    fail_prepares: usize,
    fail_starts: usize,
    fail_destroy: bool,
    fail_pause: bool,
    unhealthy: BTreeSet<TwinId>,
    all_unhealthy: bool,
    ended: BTreeMap<TwinId, String>,
    created: u64,
    destroyed: u64,
}

/// A driver that keeps twins as records in memory.
#[derive(Debug, Default)]
pub struct MemoryDriver {
    inner: Mutex<MemInner>,
    ended: Notify,
}

impl MemoryDriver {
    /// A driver with no injected failures.
    pub fn new() -> Self {
        Self::default()
    }

    /// Service `name` of every twin resolves to `addr` (for example a local test listener).
    pub fn set_service_target(&self, name: &str, addr: SocketAddr) {
        self.inner.lock().targets.insert(name.to_owned(), addr);
    }

    /// The next `n` prepares fail.
    pub fn fail_next_prepares(&self, n: usize) {
        self.inner.lock().fail_prepares = n;
    }

    /// The next `n` starts fail.
    pub fn fail_next_starts(&self, n: usize) {
        self.inner.lock().fail_starts = n;
    }

    /// Destroy fails while `on` is set.
    pub fn set_destroy_failure(&self, on: bool) {
        self.inner.lock().fail_destroy = on;
    }

    /// Pause fails while `on` is set.
    pub fn set_pause_failure(&self, on: bool) {
        self.inner.lock().fail_pause = on;
    }

    /// Marks one twin unhealthy (or healthy again).
    pub fn set_unhealthy(&self, id: &TwinId, unhealthy: bool) {
        let mut inner = self.inner.lock();
        if unhealthy {
            inner.unhealthy.insert(id.clone());
        } else {
            inner.unhealthy.remove(id);
        }
    }

    /// Every twin reports unhealthy while `on` is set.
    pub fn set_all_unhealthy(&self, on: bool) {
        self.inner.lock().all_unhealthy = on;
    }

    /// Ends the twin as a sandbox process that died would: [`TwinDriver::watch`] resolves.
    pub fn end_twin(&self, id: &TwinId, reason: &str) {
        self.inner
            .lock()
            .ended
            .insert(id.clone(), reason.to_owned());
        self.ended.notify_waiters();
    }

    /// Twins that currently exist.
    pub fn live_twins(&self) -> Vec<TwinId> {
        self.inner.lock().twins.keys().cloned().collect()
    }

    /// Whether the twin exists and is paused.
    pub fn is_paused(&self, id: &TwinId) -> bool {
        self.inner.lock().twins.get(id).is_some_and(|t| t.paused)
    }

    /// Twins created and destroyed so far.
    pub fn counts(&self) -> (u64, u64) {
        let inner = self.inner.lock();
        (inner.created, inner.destroyed)
    }
}

fn unknown(id: &TwinId) -> TwinError {
    TwinError::UnknownTwin(id.to_string())
}

impl TwinDriver for MemoryDriver {
    fn name(&self) -> &'static str {
        "memory"
    }

    fn capabilities(&self, _spec: &TwinSpec) -> DriverCapabilities {
        DriverCapabilities {
            pause: true,
            snapshot_restore: true,
            default_route: true,
            dns: true,
            enforced: EnforcedLimits {
                cpu: true,
                memory: true,
                disk: true,
                bandwidth: false,
                pids: true,
            },
        }
    }

    fn prepare<'a>(
        &'a self,
        id: &'a TwinId,
        spec: &'a TwinSpec,
    ) -> BoxFuture<'a, Result<(), TwinError>> {
        Box::pin(async move {
            let mut inner = self.inner.lock();
            if inner.fail_prepares > 0 {
                inner.fail_prepares -= 1;
                return Err(TwinError::driver("memory", "prepare", "injected failure"));
            }
            if inner.twins.contains_key(id) {
                return Err(TwinError::driver("memory", "prepare", "twin exists"));
            }
            inner.twins.insert(
                id.clone(),
                MemTwin {
                    spec: spec.clone(),
                    started: false,
                    paused: false,
                },
            );
            inner.created = inner.created.saturating_add(1);
            Ok(())
        })
    }

    fn start<'a>(&'a self, id: &'a TwinId) -> BoxFuture<'a, Result<(), TwinError>> {
        Box::pin(async move {
            let mut inner = self.inner.lock();
            if inner.fail_starts > 0 {
                inner.fail_starts -= 1;
                return Err(TwinError::driver("memory", "start", "injected failure"));
            }
            let twin = inner.twins.get_mut(id).ok_or_else(|| unknown(id))?;
            twin.started = true;
            Ok(())
        })
    }

    fn health<'a>(&'a self, id: &'a TwinId) -> BoxFuture<'a, Result<TwinHealth, TwinError>> {
        Box::pin(async move {
            let inner = self.inner.lock();
            let twin = inner.twins.get(id).ok_or_else(|| unknown(id))?;
            Ok(if inner.all_unhealthy || inner.unhealthy.contains(id) {
                TwinHealth::Unhealthy {
                    reason: "injected".into(),
                }
            } else if !twin.started {
                TwinHealth::Unhealthy {
                    reason: "not started".into(),
                }
            } else if twin.paused {
                TwinHealth::Unhealthy {
                    reason: "paused".into(),
                }
            } else {
                TwinHealth::Healthy
            })
        })
    }

    fn endpoints<'a>(
        &'a self,
        id: &'a TwinId,
    ) -> BoxFuture<'a, Result<Vec<ServiceEndpoint>, TwinError>> {
        Box::pin(async move {
            let inner = self.inner.lock();
            let twin = inner.twins.get(id).ok_or_else(|| unknown(id))?;
            Ok(twin
                .spec
                .services
                .iter()
                .map(|s| ServiceEndpoint {
                    name: s.name.clone(),
                    addr: inner.targets.get(&s.name).copied().unwrap_or_else(|| {
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), s.port)
                    }),
                })
                .collect())
        })
    }

    fn pause<'a>(&'a self, id: &'a TwinId) -> BoxFuture<'a, Result<(), TwinError>> {
        Box::pin(async move {
            let mut inner = self.inner.lock();
            if inner.fail_pause {
                return Err(TwinError::driver("memory", "pause", "injected failure"));
            }
            let twin = inner.twins.get_mut(id).ok_or_else(|| unknown(id))?;
            twin.paused = true;
            Ok(())
        })
    }

    fn resume<'a>(&'a self, id: &'a TwinId) -> BoxFuture<'a, Result<(), TwinError>> {
        Box::pin(async move {
            let mut inner = self.inner.lock();
            let twin = inner.twins.get_mut(id).ok_or_else(|| unknown(id))?;
            twin.paused = false;
            Ok(())
        })
    }

    fn destroy<'a>(&'a self, id: &'a TwinId) -> BoxFuture<'a, Result<(), TwinError>> {
        Box::pin(async move {
            let mut inner = self.inner.lock();
            if inner.fail_destroy {
                return Err(TwinError::driver("memory", "destroy", "injected failure"));
            }
            if inner.twins.remove(id).is_some() {
                inner.destroyed = inner.destroyed.saturating_add(1);
            }
            inner.unhealthy.remove(id);
            inner.ended.remove(id);
            Ok(())
        })
    }

    fn watch<'a>(&'a self, id: &'a TwinId) -> BoxFuture<'a, String> {
        Box::pin(async move {
            loop {
                // Registered before looking, so that no end goes by in between.
                let mut woken = std::pin::pin!(self.ended.notified());
                woken.as_mut().enable();
                if let Some(reason) = self.inner.lock().ended.get(id).cloned() {
                    return reason;
                }
                woken.await;
            }
        })
    }

    fn sweep(&self) -> BoxFuture<'_, Result<usize, TwinError>> {
        Box::pin(async move {
            let mut inner = self.inner.lock();
            let n = inner.twins.len();
            inner.twins.clear();
            inner.destroyed = inner
                .destroyed
                .saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
            Ok(n)
        })
    }
}
