//! A failed-login penalty shared by every connection from one client address, as products that
//! keep such a table do (Dovecot's `anvil` penalty, for one).
//!
//! The table only holds what the persona's [`LoginPenalty`] asks for. It is bounded: when it is
//! full, forgotten entries are dropped first and then the oldest one. Time comes from the
//! caller ([`rsh_base::Env::monotonic`]).

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use rsh_base::{CapturedCredential, CapturedSecret};
use sha2::{Digest, Sha256};

use crate::persona::LoginPenalty;

/// Addresses tracked at most.
const CAPACITY: usize = 8192;
/// Credential fingerprints remembered per address.
const REMEMBERED: usize = 10;

#[derive(Debug, Default)]
struct Entry {
    level: usize,
    raised: Duration,
    seen: VecDeque<u64>,
}

/// The penalty table of one decoy.
#[derive(Debug, Default)]
pub struct LoginPenalties {
    inner: Mutex<HashMap<IpAddr, Entry>>,
}

/// The address a penalty is filed under: the IPv4 address, or the IPv6 prefix.
fn key(ip: IpAddr, v6_prefix: u8) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(a) => IpAddr::V4(a),
        IpAddr::V6(a) => {
            let bits = u32::from(v6_prefix.min(128));
            let mask = u128::MAX.checked_shl(128 - bits).unwrap_or(0);
            IpAddr::V6(Ipv6Addr::from_bits(a.to_bits() & mask))
        }
    }
}

/// What identifies an attempt, so that a repeated one can be told from a new guess.
pub(crate) fn fingerprint(c: &CapturedCredential) -> u64 {
    let mut h = Sha256::new();
    h.update(c.username.as_deref().unwrap_or_default().as_bytes());
    h.update([0]);
    match &c.secret {
        CapturedSecret::Plaintext { password } => h.update(password.as_bytes()),
        CapturedSecret::PlaintextBytes { password } => h.update(password),
        CapturedSecret::ChallengeResponse { response, .. } => h.update(response),
        // A secret that cannot be compared is a new attempt every time it differs in shape.
        other => h.update(format!("{other:?}").as_bytes()),
    }
    let d = h.finalize();
    let mut out = [0u8; 8];
    for (o, b) in out.iter_mut().zip(d.iter()) {
        *o = *b;
    }
    u64::from_be_bytes(out)
}

fn forgotten(e: &Entry, now: Duration, cfg: &LoginPenalty) -> bool {
    now.saturating_sub(e.raised) >= Duration::from_secs(cfg.forget_secs)
}

impl LoginPenalties {
    /// An empty table.
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<IpAddr, Entry>> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What an attempt from `ip` starts with: its penalty level (0: none) and how long it
    /// waits before it is answered.
    pub fn lookup(&self, ip: IpAddr, now: Duration, cfg: &LoginPenalty) -> (usize, Duration) {
        let k = key(ip, cfg.ipv6_prefix);
        let mut map = self.lock();
        let Some(e) = map.get(&k) else {
            return (0, Duration::ZERO);
        };
        if forgotten(e, now, cfg) {
            map.remove(&k);
            return (0, Duration::ZERO);
        }
        let last = cfg.delays_ms.len().saturating_sub(1);
        let wait = e
            .level
            .checked_sub(1)
            .and_then(|i| cfg.delays_ms.get(i.min(last)))
            .map_or(Duration::ZERO, |&ms| Duration::from_millis(ms));
        (e.level, wait)
    }

    /// Records a failed attempt whose [`Self::lookup`] returned the level `seen`: the address
    /// is now one level above it, however long the attempt waited in between.
    pub fn failed(
        &self,
        ip: IpAddr,
        fingerprint: u64,
        seen: usize,
        now: Duration,
        cfg: &LoginPenalty,
    ) {
        let k = key(ip, cfg.ipv6_prefix);
        let mut map = self.lock();
        if map.len() >= CAPACITY && !map.contains_key(&k) {
            map.retain(|_, e| !forgotten(e, now, cfg));
            if map.len() >= CAPACITY
                && let Some(oldest) = map.iter().min_by_key(|(_, e)| e.raised).map(|(k, _)| *k)
            {
                map.remove(&oldest);
            }
        }
        let e = map.entry(k).or_default();
        if cfg.repeats_free && e.seen.contains(&fingerprint) {
            // A repeated guess does not raise the level, nor keep it alive.
            e.level = seen.min(cfg.delays_ms.len());
            return;
        }
        if e.seen.len() >= REMEMBERED {
            e.seen.pop_front();
        }
        e.seen.push_back(fingerprint);
        e.level = seen.saturating_add(1).min(cfg.delays_ms.len());
        e.raised = now;
    }

    /// Records a failed attempt that offered nothing to tell it apart from another: each one
    /// raises the level, `nonce` standing for its fingerprint.
    pub(crate) fn failed_anonymous(
        &self,
        ip: IpAddr,
        nonce: [u8; 8],
        seen: usize,
        now: Duration,
        cfg: &LoginPenalty,
    ) {
        self.failed(ip, u64::from_be_bytes(nonce), seen, now, cfg);
    }

    /// A successful login clears the address.
    pub fn succeeded(&self, ip: IpAddr, cfg: &LoginPenalty) {
        self.lock().remove(&key(ip, cfg.ipv6_prefix));
    }

    /// Addresses currently tracked.
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    /// Whether nothing is tracked.
    pub fn is_empty(&self) -> bool {
        self.lock().is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> LoginPenalty {
        LoginPenalty {
            delays_ms: vec![4000, 8000, 15000],
            forget_secs: 15,
            repeats_free: true,
            ipv6_prefix: 48,
        }
    }

    fn s(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    /// One failed attempt that starts at `start` and is judged after its wait.
    fn guess(t: &LoginPenalties, ip: IpAddr, fp: u64, start: Duration, c: &LoginPenalty) -> u64 {
        let (seen, wait) = t.lookup(ip, start, c);
        t.failed(ip, fp, seen, start + wait, c);
        wait.as_secs()
    }

    #[test]
    fn grows_saturates_and_is_forgotten() {
        let t = LoginPenalties::new();
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let c = cfg();
        // Each attempt starts 4 s after the previous one was answered: the level a waiting
        // attempt started with counts, even if the table forgot it while it waited.
        assert_eq!(guess(&t, ip, 1, s(0), &c), 0);
        assert_eq!(guess(&t, ip, 2, s(4), &c), 4);
        assert_eq!(guess(&t, ip, 3, s(12), &c), 8);
        assert_eq!(guess(&t, ip, 4, s(24), &c), 15);
        assert_eq!(guess(&t, ip, 5, s(43), &c), 15);
        assert_eq!(t.lookup(ip, s(62), &c).1, s(15));
        assert_eq!(t.lookup(ip, s(73), &c).1, Duration::ZERO);
        assert!(t.is_empty());
    }

    #[test]
    fn repeats_are_free_and_success_clears() {
        let t = LoginPenalties::new();
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let c = cfg();
        assert_eq!(guess(&t, ip, 7, s(0), &c), 0);
        assert_eq!(guess(&t, ip, 7, s(1), &c), 4);
        assert_eq!(t.lookup(ip, s(9), &c).1, s(4));
        // The repeat did not move the clock either.
        assert_eq!(t.lookup(ip, s(15), &c).1, Duration::ZERO);
        guess(&t, ip, 7, s(20), &c);
        t.succeeded(ip, &c);
        assert_eq!(t.lookup(ip, s(21), &c).1, Duration::ZERO);
    }

    #[test]
    fn v6_prefix_shares_and_table_is_bounded() {
        let t = LoginPenalties::new();
        let c = cfg();
        let a: IpAddr = "2001:db8:1:1::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:ffff::2".parse().unwrap();
        t.failed(a, 1, 0, s(0), &c);
        assert_eq!(t.lookup(b, s(1), &c).1, s(4));
        let other: IpAddr = "2001:db8:2::1".parse().unwrap();
        assert_eq!(t.lookup(other, s(1), &c).1, Duration::ZERO);
        for i in 0..(CAPACITY as u32 + 100) {
            t.failed(IpAddr::V4(std::net::Ipv4Addr::from_bits(i)), 1, 0, s(1), &c);
        }
        assert!(t.len() <= CAPACITY);
    }
}
