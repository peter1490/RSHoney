//! Auto-reconnect cookies ([MS-RDPBCGR] 5.5): the random a server hands a logged-on client in
//! a Save Session Info PDU, and the verifier the client computes from it to get its session
//! back without a password.
//!
//! The engine holds no state between connections: issued randoms live in a [`ReconnectStore`]
//! the handler provides ([`crate::RdpHandler::reconnect_store`]). Without one, no cookie is
//! issued and none is accepted; presented cookies are still recorded.

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Mutex, PoisonError};

use hmac::{Hmac, KeyInit, Mac};
use md5::Md5;
use serde::{Deserialize, Serialize};

use crate::codec::rdp::AutoReconnectCookie;

/// Length of the auto-reconnect random (`ArcRandomBits`) and of the verifier.
pub const COOKIE_LEN: usize = 16;
/// `cbLen` of both auto-reconnect packets (2.2.4.2, 2.2.4.3).
pub const PACKET_LEN: u32 = 28;
/// `Version` of both auto-reconnect packets.
pub const PACKET_VERSION: u32 = 1;

/// `INFOTYPE_LOGON_EXTENDED_INFO`.
const INFOTYPE_LOGON_EXTENDED_INFO: u32 = 3;
/// `LOGON_EX_AUTORECONNECTCOOKIE`.
const LOGON_EX_AUTORECONNECTCOOKIE: u32 = 1;
/// `Length` of a `TS_LOGON_INFO_EXTENDED` that holds the cookie only (4.1.21).
const LOGON_EXTENDED_LEN: u16 = 38;
/// `Pad` after it (2.2.10.1.1.4).
const LOGON_EXTENDED_PAD: usize = 570;

/// A cookie a [`ReconnectStore`] holds.
#[derive(Clone, PartialEq, Eq)]
pub struct IssuedCookie {
    /// Who the session belongs to.
    pub principal: String,
    /// `ArcRandomBits`.
    pub random: [u8; COOKIE_LEN],
}

impl std::fmt::Debug for IssuedCookie {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IssuedCookie")
            .field("principal", &self.principal)
            .finish_non_exhaustive()
    }
}

/// Where issued cookies are kept between connections.
pub trait ReconnectStore: Send + Sync {
    /// Remembers the random just issued to `principal`, replacing the principal's earlier
    /// one, and returns the logon id of the principal's session. Session numbers start at
    /// `first_logon_id`. `client` is the address the session was given to, for stores that
    /// bound what one source may hold.
    fn issue(
        &self,
        principal: &str,
        client: IpAddr,
        random: [u8; COOKIE_LEN],
        first_logon_id: u32,
    ) -> u32;

    /// The cookie of `logon_id`, while it is held.
    fn lookup(&self, logon_id: u32) -> Option<IssuedCookie>;

    /// A client has connected to `principal`'s session: its cookie stops working until a new
    /// one is issued ([MS-RDPBCGR] 1.3.1.5). The session keeps its logon id.
    fn flush(&self, principal: &str);
}

/// A bounded in-memory [`ReconnectStore`]: one session per principal and a limit on the
/// sessions held for one source address. A source at its limit displaces its own least
/// recently issued cookie; beyond `capacity`, the least recently issued of all is forgotten.
///
/// A source is an IPv4 address, or an IPv6 /64.
#[derive(Debug)]
pub struct MemoryReconnectStore {
    capacity: usize,
    per_source: usize,
    state: Mutex<Sessions>,
}

#[derive(Debug, Default)]
struct Sessions {
    /// Least recently issued first.
    held: VecDeque<Held>,
    /// Sessions numbered so far.
    numbered: u32,
}

#[derive(Debug)]
struct Held {
    logon_id: u32,
    principal: String,
    source: IpAddr,
    /// `None` once flushed: the session is remembered for its number only.
    random: Option<[u8; COOKIE_LEN]>,
}

/// What the per-source limit counts.
fn source_of(client: IpAddr) -> IpAddr {
    match client.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from_bits(v6.to_bits() & (u128::MAX << 64))),
        v4 => v4,
    }
}

impl MemoryReconnectStore {
    /// A store holding at most `capacity` cookies (at least one), a quarter of them (at least
    /// one) for any one source.
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            per_source: capacity.div_ceil(4).max(1),
            state: Mutex::default(),
        }
    }

    /// The same store with at most `limit` cookies (at least one) for any one source.
    #[must_use]
    pub fn with_per_source(mut self, limit: usize) -> Self {
        self.per_source = limit.max(1);
        self
    }
}

impl ReconnectStore for MemoryReconnectStore {
    fn issue(
        &self,
        principal: &str,
        client: IpAddr,
        random: [u8; COOKIE_LEN],
        first_logon_id: u32,
    ) -> u32 {
        let source = source_of(client);
        let mut s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let earlier = s.held.iter().position(|h| h.principal == principal);
        let logon_id = match earlier.and_then(|i| s.held.remove(i)) {
            Some(h) => h.logon_id,
            None => {
                let id = first_logon_id.wrapping_add(s.numbered);
                s.numbered = s.numbered.wrapping_add(1);
                id
            }
        };
        while s.held.iter().filter(|h| h.source == source).count() >= self.per_source {
            let Some(oldest) = s.held.iter().position(|h| h.source == source) else {
                break;
            };
            s.held.remove(oldest);
        }
        while s.held.len() >= self.capacity {
            s.held.pop_front();
        }
        s.held.push_back(Held {
            logon_id,
            principal: principal.to_owned(),
            source,
            random: Some(random),
        });
        logon_id
    }

    fn lookup(&self, logon_id: u32) -> Option<IssuedCookie> {
        let s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let held = s.held.iter().find(|h| h.logon_id == logon_id)?;
        Some(IssuedCookie {
            principal: held.principal.clone(),
            random: held.random?,
        })
    }

    fn flush(&self, principal: &str) {
        let mut s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(h) = s.held.iter_mut().find(|h| h.principal == principal) {
            h.random = None;
        }
    }
}

/// What a presented cookie turned out to be.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReconnectOutcome {
    /// The verifier matches the cookie held for its logon id: the session is given back.
    Valid,
    /// A cookie is held for that logon id; the verifier does not match it.
    BadVerifier,
    /// No cookie is held for that logon id (or the handler keeps none).
    UnknownLogonId,
    /// Too short, or `cbLen` or `Version` other than the only defined ones.
    Malformed,
}

/// `SecurityVerifier = HMAC-MD5(ArcRandomBits, ClientRandom)`. Under enhanced security the
/// client random is 32 zero bytes (5.5).
pub fn security_verifier(random: &[u8; COOKIE_LEN], client_random: &[u8]) -> [u8; COOKIE_LEN] {
    let mut out = [0u8; COOKIE_LEN];
    // HMAC takes a key of any length.
    if let Ok(mut mac) = <Hmac<Md5> as KeyInit>::new_from_slice(random) {
        mac.update(client_random);
        for (d, s) in out.iter_mut().zip(mac.finalize().into_bytes()) {
            *d = s;
        }
    }
    out
}

/// Checks a presented cookie against `store`; with [`ReconnectOutcome::Valid`], also the
/// principal it belongs to.
pub(crate) fn check(
    store: Option<&dyn ReconnectStore>,
    cookie: &AutoReconnectCookie,
    client_random: &[u8],
) -> (ReconnectOutcome, Option<String>) {
    let well_formed = cookie.cb_len == Some(PACKET_LEN) && cookie.version == Some(PACKET_VERSION);
    let presented = cookie
        .security_verifier
        .as_deref()
        .and_then(|v| hex::decode(v).ok());
    let (true, Some(logon_id), Some(presented)) = (well_formed, cookie.logon_id, presented) else {
        return (ReconnectOutcome::Malformed, None);
    };
    let Some(held) = store.and_then(|s| s.lookup(logon_id)) else {
        return (ReconnectOutcome::UnknownLogonId, None);
    };
    if crate::stdsec::ct_eq(&security_verifier(&held.random, client_random), &presented) {
        (ReconnectOutcome::Valid, Some(held.principal))
    } else {
        (ReconnectOutcome::BadVerifier, None)
    }
}

/// The `TS_SAVE_SESSION_INFO_PDU_DATA` that hands out a cookie (2.2.10.1, 2.2.4.2).
pub(crate) fn save_session_info(logon_id: u32, random: &[u8; COOKIE_LEN]) -> Vec<u8> {
    let mut b = Vec::with_capacity(LOGON_EXTENDED_PAD.saturating_add(42));
    b.extend_from_slice(&INFOTYPE_LOGON_EXTENDED_INFO.to_le_bytes());
    b.extend_from_slice(&LOGON_EXTENDED_LEN.to_le_bytes());
    b.extend_from_slice(&LOGON_EX_AUTORECONNECTCOOKIE.to_le_bytes());
    // cbFieldData, then the packet.
    b.extend_from_slice(&PACKET_LEN.to_le_bytes());
    b.extend_from_slice(&PACKET_LEN.to_le_bytes());
    b.extend_from_slice(&PACKET_VERSION.to_le_bytes());
    b.extend_from_slice(&logon_id.to_le_bytes());
    b.extend_from_slice(random);
    b.resize(b.len().saturating_add(LOGON_EXTENDED_PAD), 0);
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The `ARC_SC_PRIVATE_PACKET` of the annotated Save Session Info PDU ([MS-RDPBCGR]
    /// 4.1.21): `Length` 38, logon id 2.
    #[test]
    fn save_session_info_matches_the_annotated_pdu() {
        let random = [
            0xa8, 0x02, 0xe7, 0x25, 0xe2, 0x4c, 0x82, 0xb7, 0x52, 0xa5, 0x53, 0x50, 0x34, 0x98,
            0xa1, 0xa8,
        ];
        let pdu = save_session_info(2, &random);
        let expected = "03000000260001000000 1c000000 1c000000 01000000 02000000\
                        a802e725e24c82b752a553503498a1a8";
        let expected = expected.replace(' ', "");
        assert_eq!(hex::encode(&pdu[..expected.len() / 2]), expected);
        assert_eq!(
            pdu.len(),
            4 + usize::from(LOGON_EXTENDED_LEN) + LOGON_EXTENDED_PAD
        );
        assert!(pdu[expected.len() / 2..].iter().all(|b| *b == 0));
    }

    fn cookie(logon_id: u32, verifier: &[u8]) -> AutoReconnectCookie {
        let mut b = Vec::new();
        for v in [PACKET_LEN, PACKET_VERSION, logon_id] {
            b.extend_from_slice(&v.to_le_bytes());
        }
        b.extend_from_slice(verifier);
        AutoReconnectCookie::parse(&b)
    }

    #[test]
    fn only_the_issued_random_verifies() {
        let store = MemoryReconnectStore::new(2);
        assert_eq!(store.issue("alice", ip(1), [1; 16], 7), 7);
        let random = [9; 32];
        let good = security_verifier(&[1; 16], &random);
        let ask = |c: AutoReconnectCookie, r: &[u8]| check(Some(&store), &c, r);
        assert_eq!(
            ask(cookie(7, &good), &random),
            (ReconnectOutcome::Valid, Some("alice".into()))
        );
        assert_eq!(
            ask(cookie(7, &good), &[0; 32]).0,
            ReconnectOutcome::BadVerifier
        );
        assert_eq!(
            ask(cookie(8, &good), &random).0,
            ReconnectOutcome::UnknownLogonId
        );
        assert_eq!(
            ask(cookie(7, &good[..15]), &random).0,
            ReconnectOutcome::Malformed
        );
        let mut newer = cookie(7, &good);
        newer.version = Some(PACKET_VERSION + 1);
        assert_eq!(ask(newer, &random).0, ReconnectOutcome::Malformed);
        assert_eq!(
            check(None, &cookie(7, &good), &random).0,
            ReconnectOutcome::UnknownLogonId
        );
        // A new cookie for the same principal replaces the old one, under the same id.
        assert_eq!(store.issue("alice", ip(2), [2; 16], 7), 7);
        assert_eq!(
            ask(cookie(7, &good), &random).0,
            ReconnectOutcome::BadVerifier
        );
    }

    #[test]
    fn the_store_is_bounded() {
        let store = MemoryReconnectStore::new(2);
        for (n, who) in ["a", "b", "c"].into_iter().enumerate() {
            assert_eq!(store.issue(who, ip(n as u8), [0; 16], 1), 1 + n as u32);
        }
        assert!(store.lookup(1).is_none());
        assert!(store.lookup(2).is_some() && store.lookup(3).is_some());
    }

    #[test]
    fn a_flushed_cookie_is_refused_and_the_session_keeps_its_number() {
        let store = MemoryReconnectStore::new(4);
        assert_eq!(store.issue("alice", ip(1), [1; 16], 7), 7);
        store.flush("bob");
        assert!(store.lookup(7).is_some());
        store.flush("alice");
        assert_eq!(store.lookup(7), None);
        assert_eq!(store.issue("alice", ip(1), [2; 16], 7), 7);
        assert_eq!(store.lookup(7).map(|c| c.random), Some([2; 16]));
    }

    #[test]
    fn one_source_cannot_push_out_the_others() {
        let store = MemoryReconnectStore::new(8);
        let kept = store.issue("victim", ip(1), [1; 16], 1);
        let ids: Vec<u32> = (0..50)
            .map(|n| store.issue(&format!("user{n}"), ip(2), [0; 16], 1))
            .collect();
        assert!(store.lookup(kept).is_some());
        // A quarter of eight: the source holds its two newest.
        let live: Vec<_> = ids
            .iter()
            .filter(|&&id| store.lookup(id).is_some())
            .collect();
        assert_eq!(live, [&ids[48], &ids[49]]);
    }

    #[test]
    fn an_ipv6_prefix_is_one_source() {
        let store = MemoryReconnectStore::new(8).with_per_source(1);
        let at = |host: u16| IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0, 0, host));
        let first = store.issue("a", at(1), [0; 16], 1);
        let second = store.issue("b", at(2), [0; 16], 1);
        assert!(store.lookup(first).is_none() && store.lookup(second).is_some());
        let mapped = "::ffff:192.0.2.1".parse().unwrap_or(at(3));
        let third = store.issue("c", mapped, [0; 16], 1);
        let fourth = store.issue("d", ip(1), [0; 16], 1);
        assert!(store.lookup(third).is_none() && store.lookup(fourth).is_some());
    }

    fn ip(last: u8) -> IpAddr {
        IpAddr::from([192, 0, 2, last])
    }
}
