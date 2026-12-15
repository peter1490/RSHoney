//! Connection budgets: global, per source address and per decoy.
//!
//! The global budget is a semaphore the dispatcher waits on *before* taking the next inbound
//! item, which turns saturation into accept back-pressure. Per-source and per-decoy budgets
//! are checked after; a connection over budget is refused (closed or reset per
//! configuration) without becoming a session.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use parking_lot::Mutex;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::config::LimitsConfig;

/// Why a connection was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Too many sessions from this source.
    PerSource,
    /// Too many sessions on this decoy.
    PerDecoy,
}

/// Budgets shared by every frontend.
#[derive(Debug)]
pub struct Budgets {
    global: Arc<Semaphore>,
    global_max: usize,
    per_source_max: usize,
    per_decoy_default: usize,
    counts: Mutex<Counts>,
    refused_source: AtomicU64,
    refused_decoy: AtomicU64,
}

#[derive(Debug, Default)]
struct Counts {
    source: HashMap<IpAddr, usize>,
    decoy: HashMap<String, usize>,
}

/// A held global slot (taken before the inbound item).
#[derive(Debug)]
pub struct GlobalSlot(#[allow(dead_code)] OwnedSemaphorePermit);

/// A session's per-source and per-decoy slots; released on drop.
#[derive(Debug)]
pub struct SessionPermit {
    budgets: Arc<Budgets>,
    source: IpAddr,
    decoy: String,
    _global: GlobalSlot,
}

impl Drop for SessionPermit {
    fn drop(&mut self) {
        let mut c = self.budgets.counts.lock();
        if let Some(n) = c.source.get_mut(&self.source) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                c.source.remove(&self.source);
            }
        }
        if let Some(n) = c.decoy.get_mut(&self.decoy) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                c.decoy.remove(&self.decoy);
            }
        }
    }
}

impl Budgets {
    /// Budgets from the configuration, with the global budget capped at `node_cap` when the
    /// desired state gives one.
    pub fn new(limits: &LimitsConfig, node_cap: Option<usize>) -> Arc<Self> {
        let global_max = node_cap.map_or(limits.max_sessions, |c| c.min(limits.max_sessions));
        Arc::new(Self {
            global: Arc::new(Semaphore::new(global_max.max(1))),
            global_max: global_max.max(1),
            per_source_max: limits.max_sessions_per_source.max(1),
            per_decoy_default: limits.max_sessions_per_decoy.max(1),
            counts: Mutex::new(Counts::default()),
            refused_source: AtomicU64::new(0),
            refused_decoy: AtomicU64::new(0),
        })
    }

    /// Waits for a global slot (back-pressure point).
    pub async fn global_slot(&self) -> Option<GlobalSlot> {
        self.global
            .clone()
            .acquire_owned()
            .await
            .ok()
            .map(GlobalSlot)
    }

    /// A global slot if one is free now.
    pub fn try_global_slot(&self) -> Option<GlobalSlot> {
        self.global.clone().try_acquire_owned().ok().map(GlobalSlot)
    }

    /// Takes the per-source and per-decoy slots. `decoy_cap` overrides the default
    /// per-decoy cap (the lower one wins).
    pub fn admit(
        self: &Arc<Self>,
        global: GlobalSlot,
        source: IpAddr,
        decoy: &str,
        decoy_cap: Option<usize>,
    ) -> Result<SessionPermit, Refusal> {
        let cap = decoy_cap.map_or(self.per_decoy_default, |c| c.min(self.per_decoy_default));
        let mut c = self.counts.lock();
        let s = c.source.get(&source).copied().unwrap_or(0);
        if s >= self.per_source_max {
            self.refused_source.fetch_add(1, Ordering::Relaxed);
            return Err(Refusal::PerSource);
        }
        let d = c.decoy.get(decoy).copied().unwrap_or(0);
        if d >= cap {
            self.refused_decoy.fetch_add(1, Ordering::Relaxed);
            return Err(Refusal::PerDecoy);
        }
        // Bounded: one entry per live session at most.
        *c.source.entry(source).or_insert(0) += 1;
        *c.decoy.entry(decoy.to_owned()).or_insert(0) += 1;
        Ok(SessionPermit {
            budgets: self.clone(),
            source,
            decoy: decoy.to_owned(),
            _global: global,
        })
    }

    /// Sessions in progress.
    pub fn in_use(&self) -> usize {
        self.global_max
            .saturating_sub(self.global.available_permits())
    }

    /// Sessions in progress on `decoy`.
    pub fn decoy_in_use(&self, decoy: &str) -> usize {
        self.counts.lock().decoy.get(decoy).copied().unwrap_or(0)
    }

    /// Refusals so far: (per source, per decoy).
    pub fn refusals(&self) -> (u64, u64) {
        (
            self.refused_source.load(Ordering::Relaxed),
            self.refused_decoy.load(Ordering::Relaxed),
        )
    }

    /// Global capacity.
    pub fn capacity(&self) -> usize {
        self.global_max
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits(global: usize, source: usize, decoy: usize) -> LimitsConfig {
        LimitsConfig {
            max_sessions: global,
            max_sessions_per_source: source,
            max_sessions_per_decoy: decoy,
            ..LimitsConfig::default()
        }
    }

    #[tokio::test]
    async fn per_source_and_per_decoy_caps_hold_and_release() {
        let b = Budgets::new(&limits(10, 2, 3), None);
        let a: IpAddr = "198.51.100.1".parse().expect("ip");
        let c: IpAddr = "198.51.100.2".parse().expect("ip");
        let p1 = b
            .admit(b.try_global_slot().expect("slot"), a, "d1", None)
            .expect("1");
        let _p2 = b
            .admit(b.try_global_slot().expect("slot"), a, "d1", None)
            .expect("2");
        assert_eq!(
            b.admit(b.try_global_slot().expect("slot"), a, "d1", None)
                .err(),
            Some(Refusal::PerSource)
        );
        let _p3 = b
            .admit(b.try_global_slot().expect("slot"), c, "d1", None)
            .expect("3");
        assert_eq!(
            b.admit(b.try_global_slot().expect("slot"), c, "d1", None)
                .err(),
            Some(Refusal::PerDecoy)
        );
        drop(p1);
        assert!(
            b.admit(b.try_global_slot().expect("slot"), c, "d1", None)
                .is_ok()
        );
    }

    #[tokio::test]
    async fn global_budget_is_back_pressure() {
        let b = Budgets::new(&limits(2, 10, 10), Some(1));
        assert_eq!(b.capacity(), 1);
        let s = b.try_global_slot().expect("one");
        assert!(b.try_global_slot().is_none());
        let p = b
            .admit(s, "192.0.2.1".parse().expect("ip"), "d", None)
            .expect("p");
        assert_eq!(b.in_use(), 1);
        drop(p);
        assert_eq!(b.in_use(), 0);
        assert!(b.try_global_slot().is_some());
    }
}
