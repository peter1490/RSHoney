//! Per-actor and per-source quotas of the pool.
//!
//! Two kinds of quota, each per actor and per source address (grouped by prefix):
//!
//! * **concurrent**: twins held at once (reserved, being created for the requester, or
//!   assigned), across kinds;
//! * **rate**: twins granted within a sliding window.
//!
//! Every quota is off unless configured. Once one is configured for a dimension (actor or
//! source), a request that does not carry that identity is refused when
//! [`QuotaConfig::require_identity`] is on (the default): a caller that forgets to pass the
//! requester cannot bypass the quota. The rate table is bounded ([`QuotaConfig::max_tracked`]);
//! when it is full of keys still inside their window, grants are refused rather than records
//! dropped.

use std::collections::{BTreeMap, VecDeque};
use std::net::IpAddr;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::error::TwinError;

/// Longest actor identifier accepted.
pub const MAX_ACTOR_LEN: usize = 128;

fn d_window() -> u64 {
    3_600_000
}
fn d_v4() -> u8 {
    32
}
fn d_v6() -> u8 {
    64
}
fn d_true() -> bool {
    true
}
fn d_tracked() -> usize {
    4096
}

/// Quota settings (`PoolConfig::quotas`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuotaConfig {
    /// Twins one actor may hold at once, all kinds together.
    #[serde(default)]
    pub max_twins_per_actor: Option<usize>,
    /// Twins one source (prefix) may hold at once, all kinds together.
    #[serde(default)]
    pub max_twins_per_source: Option<usize>,
    /// Twins granted to one actor within `window_ms`.
    #[serde(default)]
    pub max_grants_per_actor: Option<u32>,
    /// Twins granted to one source (prefix) within `window_ms`.
    #[serde(default)]
    pub max_grants_per_source: Option<u32>,
    /// Sliding window of the rate quotas.
    #[serde(default = "d_window")]
    pub window_ms: u64,
    /// IPv4 sources are grouped by this prefix length (32: one address).
    #[serde(default = "d_v4")]
    pub source_prefix_v4: u8,
    /// IPv6 sources are grouped by this prefix length (64 by default).
    #[serde(default = "d_v6")]
    pub source_prefix_v6: u8,
    /// Refuse a request that lacks the identity (actor or source) a configured quota needs.
    #[serde(default = "d_true")]
    pub require_identity: bool,
    /// Bound on actors and sources tracked by the rate quotas.
    #[serde(default = "d_tracked")]
    pub max_tracked: usize,
}

impl Default for QuotaConfig {
    fn default() -> Self {
        Self {
            max_twins_per_actor: None,
            max_twins_per_source: None,
            max_grants_per_actor: None,
            max_grants_per_source: None,
            window_ms: d_window(),
            source_prefix_v4: d_v4(),
            source_prefix_v6: d_v6(),
            require_identity: d_true(),
            max_tracked: d_tracked(),
        }
    }
}

impl QuotaConfig {
    /// Validates bounds.
    pub fn validate(&self) -> Result<(), TwinError> {
        if self.max_twins_per_actor == Some(0)
            || self.max_twins_per_source == Some(0)
            || self.max_grants_per_actor == Some(0)
            || self.max_grants_per_source == Some(0)
        {
            return Err(TwinError::config(
                "quotas must be at least 1 (leave a quota out to disable it)",
            ));
        }
        if self.window_ms == 0 || self.max_tracked == 0 || self.max_tracked > 1_000_000 {
            return Err(TwinError::config(
                "quota window_ms must be positive and max_tracked 1..=1000000",
            ));
        }
        if !(1..=32).contains(&self.source_prefix_v4) || !(1..=128).contains(&self.source_prefix_v6)
        {
            return Err(TwinError::config(
                "quota source_prefix_v4 must be 1..=32 and source_prefix_v6 1..=128",
            ));
        }
        for (what, cap) in [
            ("max_grants_per_actor", self.max_grants_per_actor),
            ("max_grants_per_source", self.max_grants_per_source),
        ] {
            if cap.is_some_and(|c| c > 100_000) {
                return Err(TwinError::config(format!("quota {what} must be <= 100000")));
            }
        }
        Ok(())
    }

    fn actor_needed(&self) -> bool {
        self.max_twins_per_actor.is_some() || self.max_grants_per_actor.is_some()
    }

    fn source_needed(&self) -> bool {
        self.max_twins_per_source.is_some() || self.max_grants_per_source.is_some()
    }

    /// The source key of `ip`: its prefix, IPv4-mapped IPv6 addresses taken as IPv4.
    pub fn source_key(&self, ip: IpAddr) -> IpAddr {
        let ip = match ip {
            IpAddr::V6(v6) => v6
                .to_ipv4_mapped()
                .map(IpAddr::V4)
                .unwrap_or(IpAddr::V6(v6)),
            v4 => v4,
        };
        match ip {
            IpAddr::V4(v4) => {
                let bits = u32::from(v4);
                let shift = 32u32.saturating_sub(u32::from(self.source_prefix_v4));
                let mask = u32::MAX.checked_shl(shift).unwrap_or(0);
                IpAddr::V4((bits & mask).into())
            }
            IpAddr::V6(v6) => {
                let bits = u128::from(v6);
                let shift = 128u32.saturating_sub(u32::from(self.source_prefix_v6));
                let mask = u128::MAX.checked_shl(shift).unwrap_or(0);
                IpAddr::V6((bits & mask).into())
            }
        }
    }
}

/// Who asks for a twin, for the quotas.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Requester {
    /// Stable actor identifier (attribution cluster, account…), if known. At most
    /// [`MAX_ACTOR_LEN`] bytes.
    #[serde(default)]
    pub actor: Option<String>,
    /// Source address of the session, if known.
    #[serde(default)]
    pub source: Option<IpAddr>,
}

impl Requester {
    /// A requester known by both.
    pub fn new(actor: Option<String>, source: Option<IpAddr>) -> Self {
        Self { actor, source }
    }
}

/// The quota keys of one grant (stored on the twin while it is held).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Owner {
    pub actor: Option<String>,
    pub source: Option<IpAddr>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Key {
    Actor(String),
    Source(IpAddr),
}

/// Why a quota refused a request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct QuotaRefusal(pub String);

/// The rate-quota records.
#[derive(Debug, Default)]
pub(crate) struct QuotaBook {
    grants: BTreeMap<Key, VecDeque<Duration>>,
}

impl QuotaBook {
    /// Resolves `requester` into the keys the configured quotas need, refusing a request that
    /// lacks a required identity.
    pub fn owner(cfg: &QuotaConfig, requester: Option<&Requester>) -> Result<Owner, QuotaRefusal> {
        let actor = requester.and_then(|r| r.actor.clone());
        if let Some(a) = &actor
            && (a.is_empty() || a.len() > MAX_ACTOR_LEN)
        {
            return Err(QuotaRefusal(format!(
                "actor identifier must be 1..={MAX_ACTOR_LEN} bytes"
            )));
        }
        let source = requester
            .and_then(|r| r.source)
            .map(|ip| cfg.source_key(ip));
        if cfg.require_identity {
            if cfg.actor_needed() && actor.is_none() {
                return Err(QuotaRefusal(
                    "an actor quota is configured and the request names no actor".into(),
                ));
            }
            if cfg.source_needed() && source.is_none() {
                return Err(QuotaRefusal(
                    "a source quota is configured and the request names no source".into(),
                ));
            }
        }
        Ok(Owner {
            actor: actor.filter(|_| cfg.actor_needed()),
            source: source.filter(|_| cfg.source_needed()),
        })
    }

    /// Checks every quota for a new grant to `owner`, which already holds `held_by_actor`
    /// and `held_by_source` twins. Records the grant when allowed.
    pub fn admit(
        &mut self,
        cfg: &QuotaConfig,
        owner: &Owner,
        held_by_actor: usize,
        held_by_source: usize,
        now: Duration,
    ) -> Result<(), QuotaRefusal> {
        if let (Some(cap), Some(a)) = (cfg.max_twins_per_actor, &owner.actor)
            && held_by_actor >= cap
        {
            return Err(QuotaRefusal(format!(
                "actor {a} already holds {held_by_actor} twins (quota {cap})"
            )));
        }
        if let (Some(cap), Some(s)) = (cfg.max_twins_per_source, owner.source)
            && held_by_source >= cap
        {
            return Err(QuotaRefusal(format!(
                "source {s} already holds {held_by_source} twins (quota {cap})"
            )));
        }
        let window = Duration::from_millis(cfg.window_ms);
        let mut keys = Vec::with_capacity(2);
        if let (Some(cap), Some(a)) = (cfg.max_grants_per_actor, &owner.actor) {
            keys.push((Key::Actor(a.clone()), cap));
        }
        if let (Some(cap), Some(s)) = (cfg.max_grants_per_source, owner.source) {
            keys.push((Key::Source(s), cap));
        }
        for (key, cap) in &keys {
            let recent = self.recent(key, now, window);
            if recent >= usize::try_from(*cap).unwrap_or(usize::MAX) {
                let who = match key {
                    Key::Actor(a) => format!("actor {a}"),
                    Key::Source(s) => format!("source {s}"),
                };
                return Err(QuotaRefusal(format!(
                    "{who} was granted {recent} twins in the last {} ms (quota {cap})",
                    cfg.window_ms
                )));
            }
        }
        let new_keys = keys
            .iter()
            .filter(|(k, _)| !self.grants.contains_key(k))
            .count();
        if new_keys > 0 && self.grants.len().saturating_add(new_keys) > cfg.max_tracked {
            self.expire(now, window);
            if self.grants.len().saturating_add(new_keys) > cfg.max_tracked {
                return Err(QuotaRefusal(format!(
                    "quota table full ({} actors and sources inside the window)",
                    self.grants.len()
                )));
            }
        }
        for (key, cap) in keys {
            let q = self.grants.entry(key).or_default();
            q.push_back(now);
            // Only the last `cap` grants matter for the decision.
            let cap = usize::try_from(cap).unwrap_or(usize::MAX);
            while q.len() > cap {
                q.pop_front();
            }
        }
        Ok(())
    }

    fn recent(&mut self, key: &Key, now: Duration, window: Duration) -> usize {
        let Some(q) = self.grants.get_mut(key) else {
            return 0;
        };
        while q.front().is_some_and(|t| now.saturating_sub(*t) >= window) {
            q.pop_front();
        }
        q.len()
    }

    /// Drops records older than the window.
    pub fn expire(&mut self, now: Duration, window: Duration) {
        self.grants.retain(|_, q| {
            while q.front().is_some_and(|t| now.saturating_sub(*t) >= window) {
                q.pop_front();
            }
            !q.is_empty()
        });
    }
}
