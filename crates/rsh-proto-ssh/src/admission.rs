//! Which connections a server takes at all: `MaxStartups`, `PerSourceMaxStartups` and
//! `PerSourcePenalties` of OpenSSH.
//!
//! [`serve_connection`](crate::serve_connection) is given one connection and knows nothing of
//! the others, so this is a component of its own, without I/O, clock or randomness, that
//! whoever accepts connections calls:
//!
//! 1. [`Admission::connect`] with each new connection. A refused one is sent
//!    [`Admission::refusal`] and closed; no engine sees it.
//! 2. [`Admission::authenticated`] when an admitted one authenticates
//!    ([`SshEvent::AuthSuccess`](crate::SshEvent::AuthSuccess)): it no longer counts as
//!    starting up.
//! 3. [`Admission::ended`] when it is over, with [`SshSummary::admission`].
//!
//! Penalties are counted in whole seconds, as the reference counts them. Memory is bounded by
//! the policy's `max_sources_v4` and `max_sources_v6`.
//!
//! [`SshSummary::admission`]: crate::SshSummary::admission

use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// What a server does with connections before it has a session with them. Everything is off
/// unless given.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AdmissionPolicy {
    /// `MaxStartups`: how many connections may be unauthenticated at once.
    pub max_startups: Option<MaxStartups>,
    /// `PerSourceMaxStartups`: the same for one source.
    pub per_source_max_startups: Option<u32>,
    /// `PerSourceNetBlockSize`: IPv4 addresses that share these leading bits are one source.
    pub netblock_v4: u8,
    /// The same for IPv6.
    pub netblock_v6: u8,
    /// `PerSourcePenalties`: sources that misbehave are refused for a while.
    pub penalties: Option<PenaltyPolicy>,
    /// `PerSourcePenaltyExemptList`: addresses or `address/bits` blocks that are never
    /// penalised.
    pub exempt: Vec<String>,
    /// What a refused connection is sent before it is closed.
    pub refusal: String,
}

impl Default for AdmissionPolicy {
    fn default() -> Self {
        Self {
            max_startups: None,
            per_source_max_startups: None,
            netblock_v4: 32,
            netblock_v6: 128,
            penalties: None,
            exempt: Vec::new(),
            refusal: String::new(),
        }
    }
}

/// `MaxStartups begin:rate:full`: from `begin` unauthenticated connections on, a new one is
/// refused with a chance of `rate` percent, rising evenly to certainty at `full`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MaxStartups {
    /// Where refusing starts.
    pub begin: u32,
    /// The chance there, in percent.
    pub rate: u32,
    /// Where every new connection is refused.
    pub full: u32,
}

/// What to do when the table of penalised sources is full.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Overflow {
    /// Forget the penalty that expires first.
    #[default]
    Permissive,
    /// Refuse every new connection of that address family until there is room.
    DenyAll,
}

/// The penalties, in seconds, and the limits of the table that holds them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PenaltyPolicy {
    /// The session's process crashed.
    pub crash_s: u32,
    /// It ended after an authentication attempt that did not succeed.
    pub auth_failed_s: u32,
    /// It ended without any attempt.
    pub no_auth_s: u32,
    /// The login grace time ran out.
    pub grace_exceeded_s: u32,
    /// The configuration refused it (`RefuseConnection`).
    pub refused_s: u32,
    /// A source is refused once it has more than this to serve.
    pub min_s: u32,
    /// Penalties do not add up beyond this.
    pub max_s: u32,
    /// IPv4 sources remembered at most.
    pub max_sources_v4: u32,
    /// IPv6 sources remembered at most.
    pub max_sources_v6: u32,
    /// When the IPv4 table is full.
    #[serde(default)]
    pub overflow_v4: Overflow,
    /// When the IPv6 table is full.
    #[serde(default)]
    pub overflow_v6: Overflow,
}

/// How a connection ended, as far as its source is held to account for it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// It authenticated.
    Authenticated,
    /// An attempt was made that did not succeed (`password`, `publickey` with an algorithm
    /// that is accepted, `keyboard-interactive`, `gssapi-with-mic`, `hostbased`; not
    /// `none`).
    AuthFailed,
    /// Nothing was attempted.
    #[default]
    NoAuth,
    /// The login grace time ran out.
    GraceExceeded,
    /// The server failed while it served it.
    Crashed,
    /// The configuration refused it.
    RefusedByConfig,
}

/// Why a connection is not taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Refused {
    /// Its source has a penalty to serve.
    Penalty,
    /// The penalty table of its address family is full and the policy refuses then.
    PenaltyTableFull,
    /// Too many connections are starting up.
    MaxStartups,
    /// Too many connections of its source are starting up.
    PerSourceMaxStartups,
}

/// An admitted connection, to be given back to [`Admission::ended`].
#[derive(Debug)]
#[must_use = "a ticket that is not given back counts as a starting connection for ever"]
pub struct Ticket {
    source: IpAddr,
    exempt: bool,
    /// It counts against the startup limits.
    starting: bool,
}

impl Ticket {
    /// The source the connection counts for: its address, masked to the netblock.
    pub fn source(&self) -> IpAddr {
        self.source
    }
}

/// A policy that cannot be applied.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AdmissionError {
    /// A block in `exempt` is not `address` or `address/bits`.
    #[error("exempt: {0:?} is not an address or an address/bits block")]
    Block(String),
    /// A netblock size beyond the address length.
    #[error("netblock sizes are at most 32 and 128 bits")]
    Netblock,
    /// `max_startups` without `begin <= full`, `full > 0` and `rate <= 100`.
    #[error("max_startups needs begin <= full, full > 0 and rate <= 100")]
    MaxStartups,
}

#[derive(Debug)]
struct Penalty {
    /// The second until which it is served.
    until: u64,
    /// It has been more than `min_s` long: the source is refused.
    active: bool,
}

/// The penalised sources of one address family.
#[derive(Debug, Default)]
struct Table {
    by_source: HashMap<IpAddr, Penalty>,
    by_expiry: BTreeSet<(u64, IpAddr)>,
}

impl Table {
    fn expire(&mut self, now: u64) {
        while let Some(&(until, source)) = self.by_expiry.first() {
            if until >= now {
                break;
            }
            self.by_expiry.pop_first();
            self.by_source.remove(&source);
        }
    }

    fn penalise(&mut self, now: u64, source: IpAddr, secs: u64, p: &PenaltyPolicy, limit: usize) {
        let min = u64::from(p.min_s);
        match self.by_source.get_mut(&source) {
            Some(penalty) => {
                self.by_expiry.remove(&(penalty.until, source));
                penalty.until = penalty
                    .until
                    .saturating_add(secs)
                    .min(now.saturating_add(u64::from(p.max_s)));
                penalty.active |= penalty.until.saturating_sub(now) > min;
                self.by_expiry.insert((penalty.until, source));
            }
            None => {
                let until = now.saturating_add(secs);
                let active = secs > min;
                self.by_source.insert(source, Penalty { until, active });
                self.by_expiry.insert((until, source));
                while self.by_source.len() > limit {
                    let Some((_, first)) = self.by_expiry.pop_first() else {
                        break;
                    };
                    self.by_source.remove(&first);
                }
            }
        }
    }
}

/// An `address/bits` block.
#[derive(Clone, Copy, Debug)]
struct Block {
    address: IpAddr,
    bits: u8,
}

impl Block {
    fn parse(text: &str) -> Option<Self> {
        let (address, bits) = match text.split_once('/') {
            Some((a, b)) => (a, Some(b)),
            None => (text, None),
        };
        let address: IpAddr = address.trim().parse().ok()?;
        let longest = if address.is_ipv4() { 32 } else { 128 };
        let bits = match bits {
            Some(b) => b.trim().parse().ok().filter(|b| *b <= longest)?,
            None => longest,
        };
        Some(Self { address, bits })
    }

    fn holds(&self, address: IpAddr) -> bool {
        address.is_ipv4() == self.address.is_ipv4()
            && masked(address, self.bits, self.bits) == masked(self.address, self.bits, self.bits)
    }
}

/// `address` with all but its leading `v4` or `v6` bits cleared.
fn masked(address: IpAddr, v4: u8, v6: u8) -> IpAddr {
    match address {
        IpAddr::V4(a) => {
            let drop = 32u32.saturating_sub(u32::from(v4));
            let mask = u32::MAX.checked_shl(drop).unwrap_or(0);
            IpAddr::V4(Ipv4Addr::from(u32::from(a) & mask))
        }
        IpAddr::V6(a) => {
            let drop = 128u32.saturating_sub(u32::from(v6));
            let mask = u128::MAX.checked_shl(drop).unwrap_or(0);
            IpAddr::V6(Ipv6Addr::from(u128::from(a) & mask))
        }
    }
}

/// The state of one listener: who is starting up and who is penalised.
#[derive(Debug)]
pub struct Admission {
    policy: AdmissionPolicy,
    exempt: Vec<Block>,
    starting: u32,
    by_source: HashMap<IpAddr, u32>,
    v4: Table,
    v6: Table,
}

impl AdmissionPolicy {
    /// Whether the policy can be applied.
    ///
    /// # Errors
    ///
    /// See [`AdmissionError`].
    pub fn check(&self) -> Result<(), AdmissionError> {
        if self.netblock_v4 > 32 || self.netblock_v6 > 128 {
            return Err(AdmissionError::Netblock);
        }
        if let Some(m) = self.max_startups
            && (m.full == 0 || m.begin > m.full || m.rate > 100)
        {
            return Err(AdmissionError::MaxStartups);
        }
        match self.exempt.iter().find(|b| Block::parse(b).is_none()) {
            Some(bad) => Err(AdmissionError::Block(bad.clone())),
            None => Ok(()),
        }
    }
}

impl Admission {
    /// Nothing is starting up and nobody is penalised.
    ///
    /// # Errors
    ///
    /// See [`AdmissionPolicy::check`].
    pub fn new(policy: AdmissionPolicy) -> Result<Self, AdmissionError> {
        policy.check()?;
        let exempt = policy
            .exempt
            .iter()
            .filter_map(|b| Block::parse(b))
            .collect();
        Ok(Self {
            policy,
            exempt,
            starting: 0,
            by_source: HashMap::new(),
            v4: Table::default(),
            v6: Table::default(),
        })
    }

    /// What a refused connection is sent before it is closed.
    pub fn refusal(&self) -> &[u8] {
        self.policy.refusal.as_bytes()
    }

    /// Connections admitted and not yet authenticated or ended.
    pub fn starting(&self) -> u32 {
        self.starting
    }

    /// A connection from `peer`. `now` is a monotonic time, the same clock for every call;
    /// `draw` is a uniform random number (it decides which connections `MaxStartups` drops
    /// between `begin` and `full`).
    ///
    /// # Errors
    ///
    /// Why the connection is not taken. A refused connection is not reported to
    /// [`Admission::ended`] and costs its source nothing.
    pub fn connect(&mut self, now: Duration, peer: IpAddr, draw: u32) -> Result<Ticket, Refused> {
        let now = now.as_secs();
        let peer = peer.to_canonical();
        let exempt = self.exempt.iter().any(|b| b.holds(peer));
        let source = masked(peer, self.policy.netblock_v4, self.policy.netblock_v6);
        if let Some(p) = self.policy.penalties
            && !exempt
        {
            self.v4.expire(now);
            self.v6.expire(now);
            let (table, limit, overflow) = match source {
                IpAddr::V4(_) => (&self.v4, p.max_sources_v4, p.overflow_v4),
                IpAddr::V6(_) => (&self.v6, p.max_sources_v6, p.overflow_v6),
            };
            if overflow == Overflow::DenyAll && table.by_source.len() >= size(limit) {
                return Err(Refused::PenaltyTableFull);
            }
            if table.by_source.get(&source).is_some_and(|p| p.active) {
                return Err(Refused::Penalty);
            }
        }
        if let Some(m) = self.policy.max_startups
            && self.starting >= m.begin
            && draw % 100 < drop_percent(m, self.starting)
        {
            return Err(Refused::MaxStartups);
        }
        let mine = self.by_source.get(&source).copied().unwrap_or(0);
        if self
            .policy
            .per_source_max_startups
            .is_some_and(|most| mine >= most)
        {
            return Err(Refused::PerSourceMaxStartups);
        }
        self.starting = self.starting.saturating_add(1);
        self.by_source.insert(source, mine.saturating_add(1));
        Ok(Ticket {
            source,
            exempt,
            starting: true,
        })
    }

    /// The connection has authenticated. Calling it again does nothing.
    pub fn authenticated(&mut self, ticket: &mut Ticket) {
        if !std::mem::take(&mut ticket.starting) {
            return;
        }
        self.starting = self.starting.saturating_sub(1);
        if let Some(n) = self.by_source.get_mut(&ticket.source) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                self.by_source.remove(&ticket.source);
            }
        }
    }

    /// The connection is over. A connection that had authenticated costs its source
    /// nothing, whatever `outcome` says.
    pub fn ended(&mut self, now: Duration, mut ticket: Ticket, outcome: Outcome) {
        let authenticated = !ticket.starting || outcome == Outcome::Authenticated;
        self.authenticated(&mut ticket);
        let Some(p) = self.policy.penalties else {
            return;
        };
        if authenticated || ticket.exempt {
            return;
        }
        let secs = match outcome {
            Outcome::Authenticated => return,
            Outcome::AuthFailed => p.auth_failed_s,
            Outcome::NoAuth => p.no_auth_s,
            Outcome::GraceExceeded => p.grace_exceeded_s,
            Outcome::Crashed => p.crash_s,
            Outcome::RefusedByConfig => p.refused_s,
        };
        if secs == 0 {
            return;
        }
        let now = now.as_secs();
        self.v4.expire(now);
        self.v6.expire(now);
        let (table, limit, overflow) = match ticket.source {
            IpAddr::V4(_) => (&mut self.v4, p.max_sources_v4, p.overflow_v4),
            IpAddr::V6(_) => (&mut self.v6, p.max_sources_v6, p.overflow_v6),
        };
        if overflow == Overflow::DenyAll && table.by_source.len() >= size(limit) {
            return;
        }
        table.penalise(now, ticket.source, u64::from(secs), &p, size(limit));
    }
}

fn size(n: u32) -> usize {
    usize::try_from(n).unwrap_or(usize::MAX)
}

/// The chance, in percent, that `MaxStartups` drops a connection when `starting` (at least
/// `m.begin`) others are starting up: the reference's integer arithmetic.
fn drop_percent(m: MaxStartups, starting: u32) -> u32 {
    if starting >= m.full || m.rate >= 100 {
        return 100;
    }
    let span = u64::from(m.full.saturating_sub(m.begin)).max(1);
    let over = u64::from(starting.saturating_sub(m.begin));
    let rise = u64::from(100u32.saturating_sub(m.rate))
        .saturating_mul(over)
        .checked_div(span)
        .unwrap_or(0);
    u32::try_from(rise)
        .unwrap_or(100)
        .saturating_add(m.rate)
        .min(100)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn policy() -> AdmissionPolicy {
        AdmissionPolicy {
            max_startups: Some(MaxStartups {
                begin: 2,
                rate: 30,
                full: 4,
            }),
            per_source_max_startups: Some(3),
            penalties: Some(PenaltyPolicy {
                crash_s: 90,
                auth_failed_s: 5,
                no_auth_s: 1,
                grace_exceeded_s: 10,
                refused_s: 10,
                min_s: 15,
                max_s: 60,
                max_sources_v4: 3,
                max_sources_v6: 3,
                overflow_v4: Overflow::Permissive,
                overflow_v6: Overflow::DenyAll,
            }),
            exempt: vec!["192.0.2.0/28".to_owned(), "2001:db8::1".to_owned()],
            refusal: "no\r\n".to_owned(),
            ..AdmissionPolicy::default()
        }
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    const AT: fn(u64) -> Duration = Duration::from_secs;

    #[test]
    fn startups_are_limited_and_free_again() {
        let mut a = Admission::new(policy()).unwrap();
        let mut one = a.connect(AT(0), ip("10.0.0.1"), 99).unwrap();
        let two = a.connect(AT(0), ip("10.0.0.2"), 99).unwrap();
        // From `begin` on, the draw decides: 30 percent at 2, 65 at 3, all at 4.
        assert_eq!(
            a.connect(AT(0), ip("10.0.0.3"), 29).err(),
            Some(Refused::MaxStartups)
        );
        let three = a.connect(AT(0), ip("10.0.0.3"), 30).unwrap();
        assert_eq!(
            a.connect(AT(0), ip("10.0.0.4"), 64).err(),
            Some(Refused::MaxStartups)
        );
        let four = a.connect(AT(0), ip("10.0.0.4"), 65).unwrap();
        assert_eq!(
            a.connect(AT(0), ip("10.0.0.5"), 99).err(),
            Some(Refused::MaxStartups)
        );
        assert_eq!(a.starting(), 4);
        a.authenticated(&mut one);
        a.authenticated(&mut one);
        assert_eq!(a.starting(), 3);
        a.ended(AT(1), one, Outcome::Authenticated);
        a.ended(AT(1), two, Outcome::NoAuth);
        a.ended(AT(1), three, Outcome::NoAuth);
        a.ended(AT(1), four, Outcome::NoAuth);
        assert_eq!(a.starting(), 0);
        assert!(a.by_source.is_empty());
    }

    #[test]
    fn one_source_has_its_own_startup_limit() {
        let mut p = policy();
        p.max_startups = None;
        let mut a = Admission::new(p).unwrap();
        let held: Vec<Ticket> = (0..3)
            .map(|_| a.connect(AT(0), ip("10.0.0.1"), 0).unwrap())
            .collect();
        assert_eq!(
            a.connect(AT(0), ip("::ffff:10.0.0.1"), 0).err(),
            Some(Refused::PerSourceMaxStartups)
        );
        let other = a.connect(AT(0), ip("10.0.0.2"), 0).unwrap();
        for t in held.into_iter().chain([other]) {
            a.ended(AT(0), t, Outcome::Authenticated);
        }
        assert!(a.by_source.is_empty());
    }

    fn fail(a: &mut Admission, now: u64, peer: &str, outcome: Outcome) -> Result<(), Refused> {
        let t = a.connect(AT(now), ip(peer), 99)?;
        a.ended(AT(now), t, outcome);
        Ok(())
    }

    #[test]
    fn penalties_add_up_to_a_refusal_that_expires() {
        let mut a = Admission::new(policy()).unwrap();
        // 5, 10, 15 seconds to serve: not yet more than the minimum of 15.
        for _ in 0..3 {
            fail(&mut a, 100, "10.0.0.1", Outcome::AuthFailed).unwrap();
        }
        fail(&mut a, 100, "10.0.0.1", Outcome::NoAuth).unwrap();
        let refused = |a: &mut Admission, now| a.connect(AT(now), ip("10.0.0.1"), 99).err();
        assert_eq!(refused(&mut a, 100), Some(Refused::Penalty));
        assert_eq!(refused(&mut a, 116), Some(Refused::Penalty));
        assert_eq!(refused(&mut a, 117), None);
        // An exempt source is never penalised.
        for _ in 0..50 {
            fail(&mut a, 200, "192.0.2.3", Outcome::Crashed).unwrap();
            fail(&mut a, 200, "2001:db8::1", Outcome::Crashed).unwrap();
        }
        // One failure that is longer than the minimum refuses at once, up to the maximum.
        fail(&mut a, 300, "10.0.0.9", Outcome::Crashed).unwrap();
        assert_eq!(
            fail(&mut a, 390, "10.0.0.9", Outcome::NoAuth),
            Err(Refused::Penalty)
        );
        fail(&mut a, 391, "10.0.0.9", Outcome::NoAuth).unwrap();
    }

    #[test]
    fn a_success_costs_nothing_and_clears_nothing() {
        let mut a = Admission::new(policy()).unwrap();
        for _ in 0..3 {
            fail(&mut a, 0, "10.0.0.1", Outcome::AuthFailed).unwrap();
        }
        let mut t = a.connect(AT(0), ip("10.0.0.1"), 0).unwrap();
        a.authenticated(&mut t);
        a.ended(AT(0), t, Outcome::NoAuth);
        fail(&mut a, 0, "10.0.0.1", Outcome::NoAuth).unwrap();
        assert_eq!(
            fail(&mut a, 0, "10.0.0.1", Outcome::NoAuth),
            Err(Refused::Penalty)
        );
    }

    #[test]
    fn full_tables_forget_the_first_to_expire_or_refuse() {
        let mut a = Admission::new(policy()).unwrap();
        fail(&mut a, 0, "10.0.0.1", Outcome::Crashed).unwrap();
        for peer in ["10.0.0.2", "10.0.0.3", "10.0.0.4"] {
            fail(&mut a, 0, peer, Outcome::GraceExceeded).unwrap();
        }
        // Three are kept; the one that expires last is among them.
        assert_eq!(a.v4.by_source.len(), 3);
        assert_eq!(
            a.connect(AT(0), ip("10.0.0.1"), 0).err(),
            Some(Refused::Penalty)
        );
        for n in 1..=3 {
            let peer = format!("2001:db8:1::{n}");
            fail(&mut a, 0, &peer, Outcome::NoAuth).unwrap();
        }
        assert_eq!(
            a.connect(AT(0), ip("2001:db8:2::1"), 0).err(),
            Some(Refused::PenaltyTableFull)
        );
        assert!(a.connect(AT(2), ip("2001:db8:2::1"), 0).is_ok());
    }

    #[test]
    fn netblocks_are_one_source() {
        let mut p = policy();
        p.netblock_v4 = 24;
        p.netblock_v6 = 64;
        let mut a = Admission::new(p).unwrap();
        for host in 1..=4 {
            let peer = format!("10.1.2.{host}");
            fail(&mut a, 0, &peer, Outcome::AuthFailed).unwrap();
        }
        assert_eq!(
            a.connect(AT(0), ip("10.1.2.200"), 0).err(),
            Some(Refused::Penalty)
        );
        let t = a.connect(AT(0), ip("2001:db8::7"), 0).unwrap();
        assert_eq!(t.source(), ip("2001:db8::"));
        a.ended(AT(0), t, Outcome::NoAuth);
    }

    #[test]
    fn policies_that_cannot_be_applied_are_refused() {
        let bad = |f: &dyn Fn(&mut AdmissionPolicy)| {
            let mut p = policy();
            f(&mut p);
            Admission::new(p).err()
        };
        assert_eq!(bad(&|p| p.netblock_v4 = 33), Some(AdmissionError::Netblock));
        assert_eq!(
            bad(&|p| p.exempt = vec!["10.0.0.0/33".to_owned()]),
            Some(AdmissionError::Block("10.0.0.0/33".to_owned()))
        );
        assert_eq!(
            bad(&|p| p.max_startups = Some(MaxStartups {
                begin: 5,
                rate: 1,
                full: 4
            })),
            Some(AdmissionError::MaxStartups)
        );
        assert_eq!(bad(&|_| ()), None);
    }

    #[derive(Clone, Debug)]
    enum Step {
        Connect(u8, u32),
        Authenticate(usize),
        End(usize, u8),
        Wait(u8),
    }

    fn step() -> impl Strategy<Value = Step> {
        prop_oneof![
            (any::<u8>(), any::<u32>()).prop_map(|(p, d)| Step::Connect(p % 12, d)),
            any::<usize>().prop_map(Step::Authenticate),
            (any::<usize>(), 0u8..6).prop_map(|(i, o)| Step::End(i, o)),
            any::<u8>().prop_map(Step::Wait),
        ]
    }

    proptest! {
        /// Whatever happens in whatever order, the counts match the tickets out, the tables
        /// stay within their limits, and nothing is left once every ticket is back.
        #[test]
        fn the_counts_follow_the_tickets(steps in proptest::collection::vec(step(), 0..200)) {
            let mut a = Admission::new(policy()).unwrap();
            let mut held: Vec<Ticket> = Vec::new();
            let mut now = 0u64;
            for s in steps {
                match s {
                    Step::Connect(p, draw) => {
                        let peer = if p < 8 {
                            format!("10.0.0.{p}")
                        } else {
                            format!("2001:db8::{p}")
                        };
                        if let Ok(t) = a.connect(AT(now), ip(&peer), draw) {
                            held.push(t);
                        }
                    }
                    Step::Authenticate(i) => {
                        let n = held.len().max(1);
                        if let Some(t) = held.get_mut(i % n) {
                            a.authenticated(t);
                        }
                    }
                    Step::End(i, o) => {
                        if !held.is_empty() {
                            let t = held.swap_remove(i % held.len());
                            let outcome = [
                                Outcome::Authenticated,
                                Outcome::AuthFailed,
                                Outcome::NoAuth,
                                Outcome::GraceExceeded,
                                Outcome::Crashed,
                                Outcome::RefusedByConfig,
                            ][usize::from(o)];
                            a.ended(AT(now), t, outcome);
                        }
                    }
                    Step::Wait(s) => now += u64::from(s),
                }
                let starting = held.iter().filter(|t| t.starting).count();
                prop_assert_eq!(a.starting() as usize, starting);
                prop_assert!(starting <= 4);
                prop_assert_eq!(a.by_source.values().sum::<u32>() as usize, starting);
                prop_assert!(a.v4.by_source.len() <= 3 && a.v6.by_source.len() <= 3);
                prop_assert_eq!(a.v4.by_source.len(), a.v4.by_expiry.len());
                prop_assert_eq!(a.v6.by_source.len(), a.v6.by_expiry.len());
            }
            for t in held {
                a.ended(AT(now), t, Outcome::NoAuth);
            }
            prop_assert_eq!(a.starting(), 0);
            prop_assert!(a.by_source.is_empty());
        }
    }
}
