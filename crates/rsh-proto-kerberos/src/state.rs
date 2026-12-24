//! Per-decoy state shared by every connection and datagram: the decoy's own
//! ticket-granting keys, lockout counters, datagram rate budgets, the facts tracker and the
//! cache of keys derived from passwords the auth policy plants.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard};

use hmac::{Hmac, KeyInit, Mac};
use rsh_base::Env;
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::crypto::{Etype, Key};
use crate::events::KdcEventKind;
use crate::heuristics::{FactTracker, HeuristicTable};
use crate::kdc::Answer;
use crate::persona::{Bucket, ErrorAction, KdcPersona, Lockout, Lookaside, Outcome, RateConfig};
use crate::principal::PlantedKeys;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The decoy's ticket-granting keys.
///
/// They are generated from `Env` randomness when the decoy starts, one per supported
/// encryption type. There is deliberately **no** constructor that accepts key bytes: a
/// configuration path that loaded a ticket-granting key would let an operator mistake put a
/// real domain's `krbtgt` key into an internet- or attacker-facing process, where every
/// ticket issued would be a golden ticket for the real domain. The only way back in is the
/// sealed form ([`Self::seal`], restored by [`DecoyState::with_store`]): a format with a
/// marker and an integrity tag that a keytab or raw key bytes cannot match, so only key sets
/// this crate generated survive a restart.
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

    /// Adds fresh random keys for the types in `etypes` that have none. Returns whether any
    /// key was added.
    fn fill_missing(&mut self, env: &dyn Env, etypes: &[Etype]) -> bool {
        let mut added = false;
        for e in etypes {
            if !self.tgt.contains_key(e) {
                self.tgt.insert(*e, Key::random(*e, env));
                added = true;
            }
        }
        added
    }

    /// The sealed form of these keys, for a [`TicketStore`].
    pub fn seal(&self) -> SealedSecrets {
        let mut out = SEAL_MAGIC.to_vec();
        out.extend_from_slice(&self.instance);
        out.push(u8::try_from(self.tgt.len()).unwrap_or(u8::MAX));
        for (e, k) in self.tgt.iter().take(usize::from(u8::MAX)) {
            out.extend_from_slice(&e.id().to_be_bytes());
            let bytes = k.bytes();
            out.push(u8::try_from(bytes.len()).unwrap_or(u8::MAX));
            out.extend_from_slice(
                bytes
                    .get(..usize::from(u8::MAX).min(bytes.len()))
                    .unwrap_or_default(),
            );
        }
        let tag = seal_tag(&out);
        out.extend_from_slice(&tag);
        SealedSecrets(out)
    }

    /// Restores keys sealed by [`Self::seal`]. Anything else (a keytab, raw key bytes, a
    /// truncated or altered blob) is refused: only key sets this crate generated come back.
    fn unseal(sealed: &SealedSecrets) -> Result<Self, &'static str> {
        let b = sealed.0.as_slice();
        let body_len = b.len().checked_sub(32).ok_or("sealed secrets too short")?;
        let (body, tag) = b.split_at(body_len);
        if !crate::crypto::ct_eq(&seal_tag(body), tag) {
            return Err("sealed secrets do not verify");
        }
        let rest = body
            .strip_prefix(SEAL_MAGIC.as_slice())
            .ok_or("not sealed decoy secrets")?;
        let instance: [u8; 8] = rest
            .get(..8)
            .and_then(|i| i.try_into().ok())
            .ok_or("sealed secrets truncated")?;
        let mut pos = 8usize;
        let count = *rest.get(pos).ok_or("sealed secrets truncated")?;
        pos = pos.saturating_add(1);
        let mut tgt = BTreeMap::new();
        for _ in 0..count {
            let id: [u8; 4] = rest
                .get(pos..pos.saturating_add(4))
                .and_then(|i| i.try_into().ok())
                .ok_or("sealed secrets truncated")?;
            pos = pos.saturating_add(4);
            let len = usize::from(*rest.get(pos).ok_or("sealed secrets truncated")?);
            pos = pos.saturating_add(1);
            let key = rest
                .get(pos..pos.saturating_add(len))
                .ok_or("sealed secrets truncated")?;
            pos = pos.saturating_add(len);
            let etype = Etype::from_id(i32::from_be_bytes(id)).ok_or("unknown etype")?;
            let key = Key::from_bytes(etype, key).map_err(|_| "bad key length")?;
            tgt.insert(etype, key);
        }
        if pos != rest.len() {
            return Err("trailing bytes in sealed secrets");
        }
        Ok(Self { tgt, instance })
    }
}

/// Format marker of sealed decoy secrets.
const SEAL_MAGIC: &[u8; 8] = b"RSHKDCS1";
/// Domain-separation key of the seal. It is not a secret: the seal proves that the blob came
/// from [`DecoySecrets::seal`], so an operator cannot load a keytab or a raw `krbtgt` key by
/// mistake. Stores must still protect sealed secrets like any key material.
const SEAL_DOMAIN: &[u8] = b"rsh-proto-kerberos sealed decoy ticket-granting keys v1";

fn seal_tag(body: &[u8]) -> Vec<u8> {
    let Ok(mut mac) = <Hmac<Sha256> as KeyInit>::new_from_slice(SEAL_DOMAIN) else {
        return Vec::new();
    };
    mac.update(body);
    mac.finalize().into_bytes().to_vec()
}

/// The decoy's ticket-granting keys in sealed form. Only [`DecoySecrets::seal`] makes a valid
/// one; the debug output shows the length only.
#[derive(Clone, PartialEq, Eq)]
pub struct SealedSecrets(Vec<u8>);

impl SealedSecrets {
    /// The bytes to persist.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Bytes read back from storage. They are checked when the state loads them.
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
}

impl std::fmt::Debug for SealedSecrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SealedSecrets({} bytes)", self.0.len())
    }
}

/// A ticket this decoy issued, as kept by a [`TicketStore`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuedTicket {
    /// SHA-256 of the ticket's enc-part cipher text (first 16 bytes, hex).
    pub fingerprint: String,
    /// Client principal (`name@realm`).
    pub client: String,
    /// Service principal.
    pub service: String,
    /// Ticket encryption type.
    pub etype: i32,
    /// Issue time and end time (Unix seconds).
    pub issued_at: i64,
    pub endtime: i64,
    /// Session (connection) that received it.
    pub session_id: String,
}

/// The fingerprint of a ticket's enc-part cipher text.
pub fn ticket_fingerprint(cipher: &[u8]) -> String {
    use sha2::Digest;
    let d = Sha256::digest(cipher);
    hex::encode(d.get(..16).unwrap_or_default())
}

/// Persistence of the decoy's ticket-granting keys and of the tickets it issued, so tickets
/// issued before a restart keep verifying and can be traced to the session that got them.
pub trait TicketStore: Send + Sync + 'static {
    /// The sealed keys saved for `decoy_id`.
    fn load_secrets(&self, decoy_id: &str) -> Option<SealedSecrets>;
    /// Saves the sealed keys of `decoy_id`.
    fn save_secrets(&self, decoy_id: &str, sealed: &SealedSecrets);
    /// Records an issued ticket. The default keeps nothing.
    fn record_ticket(&self, _decoy_id: &str, _ticket: &IssuedTicket) {}
    /// A recorded ticket by fingerprint. The default finds nothing.
    fn find_ticket(&self, _decoy_id: &str, _fingerprint: &str) -> Option<IssuedTicket> {
        None
    }
}

/// An in-memory [`TicketStore`] (the default): nothing survives the process, tickets are kept
/// up to a bound.
#[derive(Debug)]
pub struct MemoryTicketStore {
    secrets: Mutex<HashMap<String, SealedSecrets>>,
    tickets: Mutex<HashMap<(String, String), IssuedTicket>>,
    max_tickets: usize,
}

impl MemoryTicketStore {
    /// A store keeping at most `max_tickets` ticket records.
    pub fn new(max_tickets: usize) -> Self {
        Self {
            secrets: Mutex::new(HashMap::new()),
            tickets: Mutex::new(HashMap::new()),
            max_tickets,
        }
    }
}

impl Default for MemoryTicketStore {
    fn default() -> Self {
        Self::new(65_536)
    }
}

impl TicketStore for MemoryTicketStore {
    fn load_secrets(&self, decoy_id: &str) -> Option<SealedSecrets> {
        lock(&self.secrets).get(decoy_id).cloned()
    }

    fn save_secrets(&self, decoy_id: &str, sealed: &SealedSecrets) {
        lock(&self.secrets).insert(decoy_id.to_owned(), sealed.clone());
    }

    fn record_ticket(&self, decoy_id: &str, ticket: &IssuedTicket) {
        if self.max_tickets == 0 {
            return;
        }
        let mut g = lock(&self.tickets);
        if g.len() >= self.max_tickets {
            g.retain(|_, t| t.endtime >= ticket.issued_at);
        }
        if g.len() >= self.max_tickets {
            let mut issued: Vec<i64> = g.values().map(|t| t.issued_at).collect();
            let mid = issued.len() / 2;
            let (_, cut, _) = issued.select_nth_unstable(mid);
            let cut = *cut;
            g.retain(|_, t| t.issued_at > cut);
        }
        g.insert(
            (decoy_id.to_owned(), ticket.fingerprint.clone()),
            ticket.clone(),
        );
    }

    fn find_ticket(&self, decoy_id: &str, fingerprint: &str) -> Option<IssuedTicket> {
        lock(&self.tickets)
            .get(&(decoy_id.to_owned(), fingerprint.to_owned()))
            .cloned()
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
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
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

/// One aggregation window of over-budget events.
#[derive(Debug)]
struct RateWindow {
    start_ms: u64,
    suppressed: u64,
    /// Source and destination of the datagram that opened the window.
    peer: SocketAddr,
    local: SocketAddr,
}

#[derive(Debug, Default)]
struct RateEvents {
    windows: HashMap<(OverBudgetScope, bool), RateWindow>,
}

/// Over-budget datagrams whose events were folded into one window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RateSummary {
    /// The budget.
    pub scope: OverBudgetScope,
    /// Whether an error was sent instead of silence.
    pub answered: bool,
    /// Datagrams dropped in the window after the first one (which had its own event).
    pub suppressed: u64,
    /// The window length.
    pub window_ms: u64,
    /// Source and destination of the datagram that opened the window.
    pub peer: SocketAddr,
    pub local: SocketAddr,
}

impl RateEvents {
    fn flush(&mut self, window_ms: u64, now_ms: u64) -> Vec<RateSummary> {
        let mut out = Vec::new();
        self.windows.retain(|(scope, answered), w| {
            let elapsed = now_ms.saturating_sub(w.start_ms) >= window_ms;
            if elapsed && w.suppressed > 0 {
                out.push(RateSummary {
                    scope: *scope,
                    answered: *answered,
                    suppressed: w.suppressed,
                    window_ms,
                    peer: w.peer,
                    local: w.local,
                });
            }
            !elapsed
        });
        out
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

/// A reply kept for a repetition of its request.
#[derive(Clone, Debug)]
pub(crate) struct CachedReply {
    pub bytes: Vec<u8>,
    pub outcome: Option<Outcome>,
    pub action: ErrorAction,
    pub message: &'static str,
    pub error_code: Option<i32>,
    /// Events still owed: the reply has not reached the client yet (it did not fit).
    pub pending: Vec<KdcEventKind>,
}

/// The replay cache: replies by request digest, oldest first.
#[derive(Default)]
struct Replays {
    entries: HashMap<[u8; 32], (u64, CachedReply)>,
    order: std::collections::VecDeque<[u8; 32]>,
    bytes: usize,
}

impl Replays {
    /// Forgets replies past their time, then the oldest until the bounds hold.
    fn trim(&mut self, cfg: &Lookaside, now: u64) {
        while let Some(key) = self.order.front() {
            let expired = self
                .entries
                .get(key)
                .is_none_or(|(at, _)| now.saturating_sub(*at) >= u64::from(cfg.ttl_secs));
            if !expired && self.entries.len() <= cfg.max_entries && self.bytes <= cfg.max_bytes {
                break;
            }
            if let Some((_, old)) = self.entries.remove(key) {
                self.bytes = self.bytes.saturating_sub(old.bytes.len());
            }
            self.order.pop_front();
        }
    }
}

/// Keys derived from a policy-planted password, with the password's fingerprint.
type PolicyKeys = ([u8; 32], Arc<PlantedKeys>);

/// Shared state of one decoy.
pub struct DecoyState {
    secrets: DecoySecrets,
    replays: Mutex<Replays>,
    lockouts: Mutex<Lockouts>,
    rates: Mutex<RateBudgets>,
    rate_events: Mutex<RateEvents>,
    facts: Mutex<FactTracker>,
    policy_keys: Mutex<HashMap<String, PolicyKeys>>,
    store: Arc<dyn TicketStore>,
    store_id: String,
    /// The last stamp of the `clock_count` microsecond mode: (seconds, microseconds).
    last_stamp: Mutex<(i64, u32)>,
}

impl std::fmt::Debug for DecoyState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DecoyState")
            .field("secrets", &self.secrets)
            .field("store_id", &self.store_id)
            .finish_non_exhaustive()
    }
}

impl DecoyState {
    /// New state: generates the decoy's ticket-granting keys for every type the persona
    /// supports; issued tickets are recorded in memory.
    pub fn new(env: &dyn Env, persona: &KdcPersona, heuristics: HeuristicTable) -> Self {
        Self {
            secrets: DecoySecrets::generate(env, &persona.encryption.supported),
            replays: Mutex::new(Replays::default()),
            lockouts: Mutex::new(Lockouts::default()),
            rates: Mutex::new(RateBudgets::default()),
            rate_events: Mutex::new(RateEvents::default()),
            facts: Mutex::new(FactTracker::new(heuristics)),
            policy_keys: Mutex::new(HashMap::new()),
            store: Arc::new(MemoryTicketStore::default()),
            store_id: String::new(),
            last_stamp: Mutex::new((0, 0)),
        }
    }

    /// New state backed by `store`: the ticket-granting keys sealed there for `decoy_id` are
    /// restored (a blob that does not verify is replaced), keys for newly supported types are
    /// generated, and the result is saved back. Issued tickets are recorded in the store.
    pub fn with_store(
        env: &dyn Env,
        persona: &KdcPersona,
        heuristics: HeuristicTable,
        store: Arc<dyn TicketStore>,
        decoy_id: impl Into<String>,
    ) -> Self {
        let decoy_id = decoy_id.into();
        let supported = &persona.encryption.supported;
        let (mut secrets, mut dirty) = match store.load_secrets(&decoy_id) {
            Some(sealed) => match DecoySecrets::unseal(&sealed) {
                Ok(s) => (s, false),
                Err(why) => {
                    tracing::warn!(%decoy_id, why, "stored decoy secrets refused; generating new ones");
                    (DecoySecrets::generate(env, supported), true)
                }
            },
            None => (DecoySecrets::generate(env, supported), true),
        };
        if secrets.fill_missing(env, supported) {
            dirty = true;
        }
        if dirty {
            store.save_secrets(&decoy_id, &secrets.seal());
        }
        let mut s = Self::new(env, persona, heuristics);
        s.secrets = secrets;
        s.store = store;
        s.store_id = decoy_id;
        s
    }

    /// The stamp of the `clock_count` microsecond mode for a clock reading of (`secs`,
    /// `micros`), as MIT's `krb5_us_timeofday` gives it: within one second every further
    /// stamp is one microsecond after the last, whatever the clock says, and a count that
    /// passes the second carries into the next one.
    pub(crate) fn stamp(&self, secs: i64, micros: u32) -> (i64, u32) {
        let mut last = lock(&self.last_stamp);
        let (last_secs, last_micros) = *last;
        let count_on =
            secs == last_secs.saturating_sub(1) || (secs == last_secs && micros >= last_micros);
        let next = if count_on {
            match last_micros.checked_add(1) {
                Some(u) if u < 1_000_000 => (last_secs, u),
                _ => (last_secs.saturating_add(1), 0),
            }
        } else {
            (secs, micros)
        };
        *last = next;
        next
    }

    /// Records a ticket this decoy issued.
    pub(crate) fn record_ticket(&self, ticket: &IssuedTicket) {
        self.store.record_ticket(&self.store_id, ticket);
    }

    /// The issuance record of a presented ticket.
    pub(crate) fn find_ticket(&self, fingerprint: &str) -> Option<IssuedTicket> {
        self.store.find_ticket(&self.store_id, fingerprint)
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

    /// Accounts one over-budget datagram. Returns whether its own `RateLimited` event is due
    /// (the first of its window, or every one when `window_ms` is 0) and the summaries of
    /// windows that have ended.
    pub fn rate_limited(
        &self,
        window_ms: u64,
        now_ms: u64,
        scope: OverBudgetScope,
        answered: bool,
        (peer, local): (SocketAddr, SocketAddr),
    ) -> (bool, Vec<RateSummary>) {
        if window_ms == 0 {
            return (true, Vec::new());
        }
        let mut g = lock(&self.rate_events);
        let summaries = g.flush(window_ms, now_ms);
        let emit = match g.windows.get_mut(&(scope, answered)) {
            Some(w) => {
                w.suppressed = w.suppressed.saturating_add(1);
                false
            }
            None => {
                g.windows.insert(
                    (scope, answered),
                    RateWindow {
                        start_ms: now_ms,
                        suppressed: 0,
                        peer,
                        local,
                    },
                );
                true
            }
        };
        (emit, summaries)
    }

    /// The monotonic millisecond at which the earliest window that folded events ends.
    pub fn next_rate_summary(&self, window_ms: u64) -> Option<u64> {
        lock(&self.rate_events)
            .windows
            .values()
            .filter(|w| w.suppressed > 0)
            .map(|w| w.start_ms.saturating_add(window_ms))
            .min()
    }

    /// Summaries of aggregation windows that have ended (checked on admitted datagrams and by
    /// [`crate::KdcDatagram::handle_timeout`]).
    pub fn rate_summaries(&self, window_ms: u64, now_ms: u64) -> Vec<RateSummary> {
        if window_ms == 0 {
            return Vec::new();
        }
        lock(&self.rate_events).flush(window_ms, now_ms)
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

    /// The reply kept for the request with digest `key`. Events still owed for it are handed
    /// over once, when the reply fits in `max`.
    pub(crate) fn replay(
        &self,
        cfg: &Lookaside,
        key: &[u8; 32],
        now: u64,
        max: Option<usize>,
    ) -> Option<CachedReply> {
        let mut g = lock(&self.replays);
        g.trim(cfg, now);
        let (_, reply) = g.entries.get_mut(key)?;
        let mut out = reply.clone();
        if max.is_none_or(|m| reply.bytes.len() <= m) {
            reply.pending.clear();
        } else {
            out.pending.clear();
        }
        Some(out)
    }

    /// Keeps the answer to the request with digest `key`. `max` is the size limit of the
    /// transport it was asked over: a larger reply was not delivered.
    pub(crate) fn remember_reply(
        &self,
        cfg: &Lookaside,
        key: [u8; 32],
        now: u64,
        answer: &Answer,
        max: Option<usize>,
    ) {
        let Some(bytes) = answer.bytes.as_ref() else {
            return;
        };
        if bytes.len() > cfg.max_bytes {
            return;
        }
        let undelivered = max.is_some_and(|m| bytes.len() > m);
        let reply = CachedReply {
            bytes: bytes.clone(),
            outcome: answer.outcome,
            action: answer.action,
            message: answer.message,
            error_code: answer.error_code,
            pending: if undelivered {
                answer.on_sent.clone()
            } else {
                Vec::new()
            },
        };
        let mut g = lock(&self.replays);
        g.bytes = g.bytes.saturating_add(reply.bytes.len());
        match g.entries.insert(key, (now, reply)) {
            Some((_, old)) => g.bytes = g.bytes.saturating_sub(old.bytes.len()),
            None => g.order.push_back(key),
        }
        g.trim(cfg, now);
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
