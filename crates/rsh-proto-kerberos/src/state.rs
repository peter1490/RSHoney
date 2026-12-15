//! Per-decoy state shared by every connection and datagram: the decoy's own
//! ticket-granting keys, lockout counters, datagram rate budgets, the facts tracker and the
//! cache of keys derived from passwords the auth policy plants.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard};

use rsh_base::Env;

use crate::crypto::{Etype, Key};
use crate::heuristics::{FactTracker, HeuristicTable};
use crate::persona::{Bucket, KdcPersona, Lockout, RateConfig};
use crate::principal::PlantedKeys;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The decoy's ticket-granting keys.
///
/// They are generated from `Env` randomness when the decoy starts, one per supported
/// encryption type, and exist only in this process. There is deliberately **no** constructor
/// that accepts key bytes, no deserialisation and no export: a configuration path that
/// loaded a ticket-granting key would let an operator mistake put a real domain's `krbtgt`
/// key into an internet- or attacker-facing process, where every ticket issued would be a
/// golden ticket for the real domain. The consequence is accepted: tickets issued before a
/// restart stop verifying after it.
///
/// ```compile_fail
/// use rsh_proto_kerberos::state::DecoySecrets;
/// // There is no public field or constructor taking key material.
/// let s = DecoySecrets { tgt: Default::default(), instance: [0; 8] };
/// ```
pub struct DecoySecrets {
    tgt: BTreeMap<Etype, Key>,
    instance: [u8; 8],
}

impl std::fmt::Debug for DecoySecrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "DecoySecrets({}, {:?})",
            self.instance_id(),
            self.tgt.keys().collect::<Vec<_>>()
        )
    }
}

impl DecoySecrets {
    /// Fresh random keys for `etypes`. The only constructor.
    pub fn generate(env: &dyn Env, etypes: &[Etype]) -> Self {
        let mut tgt = BTreeMap::new();
        for e in etypes {
            tgt.insert(*e, Key::random(*e, env));
        }
        let mut instance = [0u8; 8];
        env.fill_random(&mut instance);
        Self { tgt, instance }
    }

    /// The ticket-granting key of type `e`.
    pub(crate) fn tgt_key(&self, e: Etype) -> Option<&Key> {
        self.tgt.get(&e)
    }

    /// The types keys were generated for.
    pub fn etypes(&self) -> Vec<Etype> {
        self.tgt.keys().copied().collect()
    }

    /// A random identifier of this key set (for logs; not derived from the keys).
    pub fn instance_id(&self) -> String {
        hex::encode(self.instance)
    }
}

#[derive(Debug, Default)]
struct BucketState {
    milli: u64,
    last_ms: u64,
}

fn take(b: &mut BucketState, cfg: &Bucket, now_ms: u64, fresh: bool) -> bool {
    let cap = u64::from(cfg.burst).saturating_mul(1000);
    if fresh {
        b.milli = cap;
        b.last_ms = now_ms;
    } else {
        let elapsed = now_ms.saturating_sub(b.last_ms);
        let refill = elapsed.saturating_mul(u64::from(cfg.per_second));
        b.milli = b.milli.saturating_add(refill).min(cap);
        b.last_ms = now_ms.max(b.last_ms);
    }
    if b.milli >= 1000 {
        b.milli -= 1000;
        true
    } else {
        false
    }
}

/// Which budget refused a datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OverBudgetScope {
    /// The source's.
    Source,
    /// The decoy's.
    Global,
}

#[derive(Debug, Default)]
struct RateBudgets {
    global: Option<BucketState>,
    sources: HashMap<IpAddr, BucketState>,
}

impl RateBudgets {
    fn admit(
        &mut self,
        cfg: &RateConfig,
        now_ms: u64,
        source: IpAddr,
    ) -> Result<(), OverBudgetScope> {
        let fresh = !self.sources.contains_key(&source);
        if fresh && self.sources.len() >= cfg.max_sources {
            let mut lasts: Vec<u64> = self.sources.values().map(|b| b.last_ms).collect();
            if !lasts.is_empty() {
                let mid = lasts.len() / 2;
                let (_, cut, _) = lasts.select_nth_unstable(mid);
                let cut = *cut;
                self.sources.retain(|_, b| b.last_ms > cut);
            }
        }
        let b = self.sources.entry(source).or_default();
        if !take(b, &cfg.per_source, now_ms, fresh) {
            return Err(OverBudgetScope::Source);
        }
        let gfresh = self.global.is_none();
        let g = self.global.get_or_insert_with(BucketState::default);
        if !take(g, &cfg.global, now_ms, gfresh) {
            return Err(OverBudgetScope::Global);
        }
        Ok(())
    }
}

#[derive(Debug, Default)]
struct LockEntry {
    window_start: u64,
    failures: u32,
    locked_until: u64,
    last: u64,
}

#[derive(Debug, Default)]
struct Lockouts {
    entries: HashMap<String, LockEntry>,
}

/// Keys derived from a policy-planted password, with the password's fingerprint.
type PolicyKeys = ([u8; 32], Arc<PlantedKeys>);

/// Shared state of one decoy.
#[derive(Debug)]
pub struct DecoyState {
    secrets: DecoySecrets,
    lockouts: Mutex<Lockouts>,
    rates: Mutex<RateBudgets>,
    facts: Mutex<FactTracker>,
    policy_keys: Mutex<HashMap<String, PolicyKeys>>,
}

impl DecoyState {
    /// New state: generates the decoy's ticket-granting keys for every type the persona
    /// supports.
    pub fn new(env: &dyn Env, persona: &KdcPersona, heuristics: HeuristicTable) -> Self {
        Self {
            secrets: DecoySecrets::generate(env, &persona.encryption.supported),
            lockouts: Mutex::new(Lockouts::default()),
            rates: Mutex::new(RateBudgets::default()),
            facts: Mutex::new(FactTracker::new(heuristics)),
            policy_keys: Mutex::new(HashMap::new()),
        }
    }

    /// The decoy's generated keys.
    pub fn secrets(&self) -> &DecoySecrets {
        &self.secrets
    }

    /// Charges one datagram from `source` against the budgets.
    pub fn admit_datagram(
        &self,
        cfg: &RateConfig,
        now_ms: u64,
        source: IpAddr,
    ) -> Result<(), OverBudgetScope> {
        lock(&self.rates).admit(cfg, now_ms, source)
    }

    /// Whether `principal` is locked by the lockout policy at monotonic second `now`.
    pub fn is_locked_out(&self, cfg: Option<&Lockout>, principal: &str, now: u64) -> bool {
        if cfg.is_none() {
            return false;
        }
        lock(&self.lockouts)
            .entries
            .get(principal)
            .is_some_and(|e| e.locked_until > now)
    }

    /// Records a failed pre-authentication; returns true if the account just got locked.
    pub fn record_failure(&self, cfg: Option<&Lockout>, principal: &str, now: u64) -> bool {
        let Some(cfg) = cfg else {
            return false;
        };
        let mut g = lock(&self.lockouts);
        if !g.entries.contains_key(principal) && g.entries.len() >= cfg.max_tracked {
            let mut lasts: Vec<u64> = g.entries.values().map(|e| e.last).collect();
            if !lasts.is_empty() {
                let mid = lasts.len() / 2;
                let (_, cut, _) = lasts.select_nth_unstable(mid);
                let cut = *cut;
                g.entries
                    .retain(|_, e| e.last > cut || e.locked_until > now);
            }
        }
        let e = g.entries.entry(principal.to_owned()).or_default();
        e.last = now;
        if now.saturating_sub(e.window_start) >= u64::from(cfg.window_secs) {
            e.window_start = now;
            e.failures = 0;
        }
        e.failures = e.failures.saturating_add(1);
        if e.failures >= cfg.threshold && e.locked_until <= now {
            e.locked_until = now.saturating_add(u64::from(cfg.duration_secs));
            e.failures = 0;
            return true;
        }
        false
    }

    /// Records a heuristic signal; returns the facts that fire.
    pub(crate) fn signal(
        &self,
        now_secs: u64,
        source: IpAddr,
        kind: crate::heuristics::SignalKind,
        value: &str,
    ) -> Vec<crate::events::FactRecord> {
        lock(&self.facts).record(now_secs, source, kind, value)
    }

    /// The weak encryption types of the facts table.
    pub(crate) fn weak_etypes(&self) -> Vec<i32> {
        lock(&self.facts).table().weak_etypes.clone()
    }

    /// Cached keys derived from a password planted through the auth policy.
    pub(crate) fn policy_keys(
        &self,
        principal: &str,
        fingerprint: &[u8; 32],
    ) -> Option<Arc<PlantedKeys>> {
        lock(&self.policy_keys)
            .get(principal)
            .filter(|(f, _)| f == fingerprint)
            .map(|(_, k)| k.clone())
    }

    /// Caches keys derived from a password planted through the auth policy.
    pub(crate) fn store_policy_keys(
        &self,
        principal: &str,
        fingerprint: [u8; 32],
        keys: Arc<PlantedKeys>,
    ) {
        let mut g = lock(&self.policy_keys);
        if g.len() >= 4096 && !g.contains_key(principal) {
            g.clear();
        }
        g.insert(principal.to_owned(), (fingerprint, keys));
    }
}
