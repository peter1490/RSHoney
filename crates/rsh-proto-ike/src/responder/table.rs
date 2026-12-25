//! Bounded state: half-open exchanges, per-source records and token buckets.
//!
//! Eviction policy. The half-open table holds at most `max_half_open` exchanges; inserting
//! into a full table evicts the oldest exchange (by creation time). Each source may hold at
//! most `max_half_open_per_source` exchanges; beyond that new exchanges from the source are
//! refused (not evicted), so that one source cannot flush the table on its own. The source
//! table holds at most `max_tracked_sources` records; a new source evicts the least recently
//! seen one. Every record has a fixed size, so memory is bounded by the caps.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::codec::{AuthV2, IdV2, IkeVersion};
use crate::crypto::ikev1::V1Keys;
use crate::crypto::ikev2::{V2Keys, V2Suite};
use crate::crypto::{DhGroup, EncrAlg, HashAlg};

/// A token bucket: `burst` tokens, refilled at `per_second`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rate {
    pub burst: u32,
    pub per_second: u32,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Bucket {
    /// Thousandths of a token.
    milli: u64,
    last: Duration,
}

impl Bucket {
    pub(crate) fn full(rate: Rate, now: Duration) -> Self {
        Self {
            milli: u64::from(rate.burst).saturating_mul(1000),
            last: now,
        }
    }

    /// Takes one token if available.
    pub(crate) fn take(&mut self, rate: Rate, now: Duration) -> bool {
        let elapsed = now.saturating_sub(self.last);
        let refill = u64::try_from(elapsed.as_millis())
            .unwrap_or(u64::MAX)
            .saturating_mul(u64::from(rate.per_second));
        let cap = u64::from(rate.burst).saturating_mul(1000);
        self.milli = self.milli.saturating_add(refill).min(cap);
        self.last = now;
        if self.milli >= 1000 {
            self.milli -= 1000;
            true
        } else {
            false
        }
    }
}

/// Identity of a half-open exchange.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct SaKey {
    pub version: IkeVersion,
    pub i_spi: [u8; 8],
    pub r_spi: [u8; 8],
}

/// Lookup key for a retransmitted first message: where it came from, and the message itself.
/// Another first message with the same SPI from the same address is another exchange and
/// leaves this one alone (RFC 7296 §2.1): anyone who has seen an initiator SPI can send one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct InitKey {
    pub peer: SocketAddr,
    pub version: IkeVersion,
    pub i_spi: [u8; 8],
    /// SHA-256 of the message.
    pub message: [u8; 32],
}

/// Where an exchange stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stage {
    /// IKEv1 main mode: SA answered, waiting for KE.
    V1MainSa,
    /// IKEv1 main mode: KE answered, waiting for the encrypted identity.
    V1MainKe,
    /// IKEv1 aggressive mode: answered, waiting for HASH_I.
    V1Aggressive,
    /// IKEv1: waiting for the farm's authorization decision (on the phase-1 proof, or on the
    /// XAUTH credentials when [`V1State::xauth`] is set).
    V1AwaitAuth,
    /// IKEv1: phase 1 complete, XAUTH or mode-config in progress (see [`XauthState`]).
    V1Xauth,
    /// IKEv1: phase 1 complete and accepted, kept for probes and deletion.
    V1Established,
    /// IKEv2: IKE_SA_INIT answered.
    V2Init,
    /// IKEv2: EAP request sent, waiting for the EAP response.
    V2Eap,
    /// IKEv2: waiting for the farm's authorization decision.
    V2AwaitAuth,
    /// IKEv2: authenticated, kept for later `INFORMATIONAL` requests.
    V2Established,
}

/// Amplification accounting for the current request.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Amp {
    pub request_len: usize,
    pub sent: usize,
}

/// IKEv1 negotiated suite.
#[derive(Clone, Copy, Debug)]
pub(crate) struct V1Suite {
    pub encr: EncrAlg,
    pub hash: HashAlg,
    /// The method served: the client's, or the persona's substitute for one it does not know.
    pub auth_method: u64,
    /// The method as the client wrote it in the chosen transform.
    pub offered_auth_method: u64,
    pub group: DhGroup,
}

/// IKEv1 exchange material.
pub(crate) struct V1State {
    pub suite: V1Suite,
    pub sai_b: Vec<u8>,
    pub natt_variant: Option<usize>,
    pub g_xi: Vec<u8>,
    pub g_xr: Vec<u8>,
    pub ni_b: Vec<u8>,
    pub nr_b: Vec<u8>,
    pub shared: Option<Zeroizing<Vec<u8>>>,
    pub idii_b: Option<Vec<u8>>,
    pub identity: Option<String>,
    /// Key used for the responder hash (aggressive mode) or selected for main mode.
    pub psk: Option<Zeroizing<Vec<u8>>>,
    pub keys: Option<V1Keys>,
    /// Last CBC block of phase 1 (IV chaining).
    pub last_block: Vec<u8>,
    /// Vendor identifiers of the initiator's first message.
    pub client_vids: Vec<Vec<u8>>,
    /// Fragments of a message being reassembled.
    pub frags: Option<V1Reassembly>,
    /// Identifier of the next fragmented response.
    pub next_frag_id: Option<u16>,
    /// XAUTH and mode-config after phase 1.
    pub xauth: Option<XauthState>,
    /// The initiator's phase-1 proof was checked and is right.
    pub proved: bool,
}

/// Reassembly of IKEv1 fragments of one message.
pub(crate) struct V1Reassembly {
    pub id: u16,
    pub parts: BTreeMap<u8, Vec<u8>>,
    /// Number of the fragment flagged last, once received.
    pub last: Option<u8>,
    pub bytes: usize,
}

/// Where XAUTH and mode-config stand.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum XauthPhase {
    /// Request sent, waiting for the user's reply.
    AwaitReply,
    /// Reply captured, waiting for the farm's decision.
    AwaitDecision,
    /// Status sent, waiting for its acknowledgement.
    AwaitAck,
    /// Accepted and acknowledged: waiting for the initiator's mode-config request.
    AwaitModeConfig,
    /// Mode-config answered: whatever comes next ends the flow.
    Done,
}

/// XAUTH and mode-config state.
pub(crate) struct XauthState {
    pub phase: XauthPhase,
    /// Message identifier of the transaction exchange in progress.
    pub msg_id: u32,
    /// Last CBC block of that exchange (IV of its next message).
    pub iv: Vec<u8>,
    /// The farm accepted the user's credentials.
    pub accepted: bool,
    /// The address this exchange holds from the pool.
    pub address: Option<std::net::Ipv4Addr>,
    /// Dead-peer-detection probes that came before the sign-in was over, answered when it
    /// succeeds.
    pub probes: Vec<crate::codec::Notify>,
}

/// IKEv2 exchange material.
pub(crate) struct V2State {
    pub suite: V2Suite,
    pub keys: V2Keys,
    pub msg1: Vec<u8>,
    pub msg2: Vec<u8>,
    pub ni: Vec<u8>,
    pub nr: Vec<u8>,
    /// Message identifier expected in the next request.
    pub next_msg_id: u32,
    /// Message identifier of the request awaiting an authorization decision.
    pub pending_msg_id: u32,
    pub nat_detected: bool,
    pub client_vids: Vec<Vec<u8>>,
    pub client_notifies: Vec<u16>,
    /// What the IKE_AUTH request held that the answer's conditions look at.
    pub auth_notifies: Vec<u16>,
    pub auth_config_request: Vec<u16>,
    /// The spelling of the responder's identity the initiator asked for, where it is sent
    /// back instead of the configured one.
    pub responder_id_asked: Option<Vec<u8>>,
    pub fragments: Option<Reassembly>,
    /// The responder's own identity and `AUTH`, made when the initiator proved the
    /// configured key (empty otherwise).
    pub responder_auth: Option<(IdV2, AuthV2)>,
    /// The `IKE_AUTH` asked for a child SA.
    pub child_sa_requested: bool,
}

/// Reassembly of IKEv2 fragments of one message.
pub(crate) struct Reassembly {
    pub msg_id: u32,
    pub total: u16,
    pub first_inner: u8,
    pub parts: BTreeMap<u16, Vec<u8>>,
    pub bytes: usize,
}

/// A half-open exchange.
pub(crate) struct Sa {
    pub key: SaKey,
    /// How its first message is recognised when it is sent again.
    pub init: InitKey,
    pub peer: SocketAddr,
    pub local: SocketAddr,
    pub nat_t_port: bool,
    pub created: Duration,
    pub expires: Duration,
    pub requests: u32,
    pub exchange_type: u8,
    pub stage: Stage,
    pub last_request: Vec<u8>,
    pub last_response: Option<Vec<u8>>,
    /// Further datagrams of the last response (fragments, or messages sent together), resent
    /// with it.
    pub last_extra: Vec<Vec<u8>>,
    /// How many datagrams at the end of the last response the responder sent of its own accord:
    /// a duplicate of the request does not get those again.
    pub initiated: usize,
    /// Whether `last_response` answered `last_request`.
    pub answered: bool,
    pub retransmits_sent: u32,
    pub retransmit_due: Option<Duration>,
    pub generation: u64,
    pub amp: Amp,
    pub ticket: Option<u64>,
    pub v1: Option<Box<V1State>>,
    pub v2: Option<Box<V2State>>,
    /// Authenticated and no longer half-open: see [`SaTable::established`].
    pub established: bool,
}

impl Sa {
    /// Records the response that duplicates and retransmissions resend.
    pub(crate) fn set_last_response(&mut self, wire: Vec<u8>) {
        self.last_response = Some(wire);
        self.last_extra.clear();
        self.initiated = 0;
        self.answered = true;
    }

    /// Records a response made of several datagrams.
    pub(crate) fn set_last_responses(&mut self, wires: Vec<Vec<u8>>) {
        let mut it = wires.into_iter();
        self.last_response = it.next();
        self.last_extra = it.collect();
        self.initiated = 0;
        self.answered = true;
    }

    /// Every datagram of the last response, in order.
    pub(crate) fn last_responses(&self) -> Vec<Vec<u8>> {
        self.last_response
            .iter()
            .chain(self.last_extra.iter())
            .cloned()
            .collect()
    }
}

/// Bounded table of half-open exchanges.
#[derive(Default)]
pub(crate) struct SaTable {
    map: HashMap<SaKey, Sa>,
    by_init: HashMap<InitKey, SaKey>,
    age: BTreeMap<(Duration, u64), SaKey>,
    created_seq: HashMap<SaKey, (Duration, u64)>,
    tickets: HashMap<u64, SaKey>,
    per_source: HashMap<IpAddr, usize>,
    seq: u64,
    v2_count: usize,
}

impl SaTable {
    pub(crate) fn len(&self) -> usize {
        self.map.len()
    }

    pub(crate) fn v2_len(&self) -> usize {
        self.v2_count
    }

    pub(crate) fn source_count(&self, ip: IpAddr) -> usize {
        self.per_source.get(&ip).copied().unwrap_or(0)
    }

    pub(crate) fn get(&self, key: &SaKey) -> Option<&Sa> {
        self.map.get(key)
    }

    pub(crate) fn get_mut(&mut self, key: &SaKey) -> Option<&mut Sa> {
        self.map.get_mut(key)
    }

    #[cfg(test)]
    #[allow(dead_code)]
    pub(crate) fn contains(&self, key: &SaKey) -> bool {
        self.map.contains_key(key)
    }

    pub(crate) fn by_init(&self, k: &InitKey) -> Option<SaKey> {
        self.by_init.get(k).copied()
    }

    pub(crate) fn by_ticket(&self, t: u64) -> Option<SaKey> {
        self.tickets.get(&t).copied()
    }

    pub(crate) fn set_ticket(&mut self, t: u64, key: SaKey) {
        self.tickets.insert(t, key);
    }

    pub(crate) fn clear_ticket(&mut self, t: u64) {
        self.tickets.remove(&t);
    }

    pub(crate) fn keys(&self) -> impl Iterator<Item = &SaKey> {
        self.map.keys()
    }

    /// The oldest exchange, if the table is at `cap`.
    pub(crate) fn oldest_if_full(&self, cap: usize) -> Option<SaKey> {
        if self.map.len() >= cap {
            self.age
                .values()
                .find(|key| self.map.contains_key(key))
                .copied()
        } else {
            None
        }
    }

    /// Inserts a new exchange (the caller made room). One with the same key is removed first:
    /// a persona's responder SPI may be a function of the peer and its SPI alone.
    pub(crate) fn insert(&mut self, sa: Sa) {
        let key = sa.key;
        self.remove(&key);
        self.seq = self.seq.wrapping_add(1);
        let stamp = (sa.created, self.seq);
        self.age.insert(stamp, key);
        self.created_seq.insert(key, stamp);
        self.by_init.insert(sa.init, key);
        let c = self.per_source.entry(sa.peer.ip()).or_insert(0);
        *c = c.saturating_add(1);
        if key.version == IkeVersion::V2 {
            self.v2_count = self.v2_count.saturating_add(1);
        }
        self.map.insert(key, sa);
    }

    /// Takes an exchange out for processing; its index entries stay until
    /// [`SaTable::restore`] or [`SaTable::remove`].
    pub(crate) fn take(&mut self, key: &SaKey) -> Option<Sa> {
        self.map.remove(key)
    }

    /// Puts back an exchange obtained from [`SaTable::take`].
    pub(crate) fn restore(&mut self, sa: Sa) {
        self.map.insert(sa.key, sa);
    }

    /// Removes an exchange and every index entry pointing at it.
    pub(crate) fn remove(&mut self, key: &SaKey) -> Option<Sa> {
        let sa = self.map.remove(key)?;
        if let Some(stamp) = self.created_seq.remove(key) {
            self.age.remove(&stamp);
        }
        if self.by_init.get(&sa.init) == Some(key) {
            self.by_init.remove(&sa.init);
        }
        if let Some(t) = sa.ticket {
            self.tickets.remove(&t);
        }
        if !sa.established {
            if let Some(c) = self.per_source.get_mut(&sa.peer.ip()) {
                *c = c.saturating_sub(1);
                if *c == 0 {
                    self.per_source.remove(&sa.peer.ip());
                }
            }
            if key.version == IkeVersion::V2 {
                self.v2_count = self.v2_count.saturating_sub(1);
            }
        }
        Some(sa)
    }

    /// Takes an authenticated exchange out of the half-open counts. It stays in the table.
    pub(crate) fn established(&mut self, sa: &mut Sa) {
        if sa.established {
            return;
        }
        sa.established = true;
        if let Some(c) = self.per_source.get_mut(&sa.peer.ip()) {
            *c = c.saturating_sub(1);
            if *c == 0 {
                self.per_source.remove(&sa.peer.ip());
            }
        }
        if sa.key.version == IkeVersion::V2 {
            self.v2_count = self.v2_count.saturating_sub(1);
        }
    }

    /// Records that an exchange's peer address changed (NAT-traversal port float). The first
    /// message stays known by the address it came from: that is where it is repeated from.
    pub(crate) fn repoint(&mut self, old: SocketAddr, new: SocketAddr) {
        if old.ip() != new.ip() {
            // Only addresses of the same host are accepted by the callers, so an
            // established exchange never gets here.
            if let Some(c) = self.per_source.get_mut(&old.ip()) {
                *c = c.saturating_sub(1);
                if *c == 0 {
                    self.per_source.remove(&old.ip());
                }
            }
            let c = self.per_source.entry(new.ip()).or_insert(0);
            *c = c.saturating_add(1);
        }
    }
}

/// Per-source record (fixed size).
#[derive(Clone, Debug)]
pub(crate) struct Source {
    pub bucket: Bucket,
    pub last_seen: Duration,
    pub requests: u32,
    pub versions: u8,
    pub proposal_sets: SmallSet,
    pub identities: SmallSet,
    pub reported: u8,
    /// Until when a cookie is demanded of this source after it met a threshold.
    pub cookie_hold_until: Duration,
}

/// Flags for [`Source::reported`].
pub(crate) mod reported {
    pub const TRANSFORMS: u8 = 1;
    pub const IDENTITIES: u8 = 2;
    pub const VERSIONS: u8 = 4;
}

/// Version bits for [`Source::versions`].
pub(crate) mod versions {
    pub const V1: u8 = 1;
    pub const V2: u8 = 2;
    pub const OTHER: u8 = 4;
}

/// A set of at most 16 hashes (later items are counted but not stored).
#[derive(Clone, Debug, Default)]
pub(crate) struct SmallSet {
    items: [u64; 16],
    len: u8,
}

impl SmallSet {
    /// Adds `h`; returns the number of distinct items now known (saturating at 16).
    pub(crate) fn add(&mut self, h: u64) -> u32 {
        let n = usize::from(self.len);
        let known = self.items.get(..n).unwrap_or(&[]);
        if !known.contains(&h)
            && let Some(slot) = self.items.get_mut(n)
        {
            *slot = h;
            self.len = self.len.saturating_add(1);
        }
        u32::from(self.len)
    }
}

/// Bounded per-source table with least-recently-seen eviction.
#[derive(Default)]
pub(crate) struct SourceTable {
    map: HashMap<IpAddr, Source>,
    lru: BTreeMap<(Duration, u64), IpAddr>,
    stamp: HashMap<IpAddr, (Duration, u64)>,
    seq: u64,
}

impl SourceTable {
    pub(crate) fn len(&self) -> usize {
        self.map.len()
    }

    /// The record for `ip`, created (evicting the least recently seen) if needed.
    pub(crate) fn touch(
        &mut self,
        ip: IpAddr,
        now: Duration,
        rate: Rate,
        cap: usize,
    ) -> &mut Source {
        self.seq = self.seq.wrapping_add(1);
        if let Some(old) = self.stamp.remove(&ip) {
            self.lru.remove(&old);
        } else if self.map.len() >= cap.max(1)
            && let Some((_, victim)) = self.lru.pop_first()
        {
            self.map.remove(&victim);
            self.stamp.remove(&victim);
        }
        let s = (now, self.seq);
        self.lru.insert(s, ip);
        self.stamp.insert(ip, s);
        let src = self.map.entry(ip).or_insert_with(|| Source {
            bucket: Bucket::full(rate, now),
            last_seen: now,
            requests: 0,
            versions: 0,
            proposal_sets: SmallSet::default(),
            identities: SmallSet::default(),
            reported: 0,
            cookie_hold_until: Duration::ZERO,
        });
        src.last_seen = now;
        src
    }

    pub(crate) fn get(&self, ip: &IpAddr) -> Option<&Source> {
        self.map.get(ip)
    }

    pub(crate) fn get_mut(&mut self, ip: &IpAddr) -> Option<&mut Source> {
        self.map.get_mut(ip)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_refills() {
        let rate = Rate {
            burst: 2,
            per_second: 1,
        };
        let mut b = Bucket::full(rate, Duration::ZERO);
        assert!(b.take(rate, Duration::ZERO));
        assert!(b.take(rate, Duration::ZERO));
        assert!(!b.take(rate, Duration::ZERO));
        assert!(b.take(rate, Duration::from_secs(1)));
        assert!(!b.take(rate, Duration::from_millis(1500)));
    }

    #[test]
    fn source_table_is_bounded() {
        let rate = Rate {
            burst: 1,
            per_second: 1,
        };
        let mut t = SourceTable::default();
        for i in 0..100u32 {
            let ip = IpAddr::from(i.to_be_bytes());
            t.touch(ip, Duration::from_millis(u64::from(i)), rate, 10);
        }
        assert_eq!(t.len(), 10);
        assert!(t.get(&IpAddr::from(99u32.to_be_bytes())).is_some());
        assert!(t.get(&IpAddr::from(0u32.to_be_bytes())).is_none());
    }

    #[test]
    fn small_set_saturates() {
        let mut s = SmallSet::default();
        for i in 0..40 {
            s.add(i);
        }
        assert_eq!(s.add(1), 16);
    }
}
