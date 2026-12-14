//! Longest-prefix matching over IPv4 and IPv6 prefixes.
//!
//! [`PrefixTable`] is an immutable, compact structure built once from a list of prefixes
//! (millions are fine) and queried with a binary search. Prefixes are flattened into disjoint
//! elementary intervals, each remembering the most specific prefix that covers it; every
//! prefix remembers the next enclosing prefix, so all covering prefixes of an address are
//! found by walking that chain (at most 33 steps for IPv4, 129 for IPv6).
//!
//! IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) are treated as the IPv4 address they carry,
//! both in entries (prefixes of length 96 or more inside `::ffff:0:0/96`) and in queries,
//! because dual-stack sockets report IPv4 peers in that form.

use std::fmt::Debug;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};

/// Marker for "no prefix" in index arrays.
const NONE: u32 = u32::MAX;

/// Errors raised while building a [`PrefixTable`].
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PrefixTableError {
    /// More distinct prefixes in one address family than the table can index.
    #[error("too many prefixes in one address family ({0})")]
    TooManyPrefixes(usize),
}

/// An address family's integer representation.
trait Addr: Copy + Ord + Debug + Send + Sync + 'static {
    const BITS: u8;
    /// Mask with the top `len` bits set.
    fn prefix_mask(len: u8) -> Self;
    fn and(self, other: Self) -> Self;
    fn or_not(self, mask: Self) -> Self;
    fn succ(self) -> Option<Self>;

    fn network(self, len: u8) -> Self {
        self.and(Self::prefix_mask(len))
    }

    fn last(self, len: u8) -> Self {
        self.or_not(Self::prefix_mask(len))
    }
}

impl Addr for u32 {
    const BITS: u8 = 32;

    fn prefix_mask(len: u8) -> Self {
        let len = u32::from(len.min(32));
        u32::MAX.checked_shl(32 - len).unwrap_or(0)
    }

    fn and(self, other: Self) -> Self {
        self & other
    }

    fn or_not(self, mask: Self) -> Self {
        self | !mask
    }

    fn succ(self) -> Option<Self> {
        self.checked_add(1)
    }
}

impl Addr for u128 {
    const BITS: u8 = 128;

    fn prefix_mask(len: u8) -> Self {
        let len = u32::from(len.min(128));
        u128::MAX.checked_shl(128 - len).unwrap_or(0)
    }

    fn and(self, other: Self) -> Self {
        self & other
    }

    fn or_not(self, mask: Self) -> Self {
        self | !mask
    }

    fn succ(self) -> Option<Self> {
        self.checked_add(1)
    }
}

#[derive(Debug, Clone)]
struct Node<A, V> {
    start: A,
    end: A,
    len: u8,
    /// Index of the next enclosing prefix, or [`NONE`].
    parent: u32,
    value: V,
}

/// One address family of a table.
#[derive(Debug, Clone)]
struct Family<A, V> {
    /// Prefixes sorted by (start, length), unique.
    nodes: Vec<Node<A, V>>,
    /// Starts of elementary intervals, sorted.
    starts: Vec<A>,
    /// Most specific prefix covering each elementary interval, or [`NONE`].
    inner: Vec<u32>,
}

impl<A: Addr, V> Family<A, V> {
    fn empty() -> Self {
        Self {
            nodes: Vec::new(),
            starts: Vec::new(),
            inner: Vec::new(),
        }
    }

    fn build(
        mut items: Vec<(A, u8, V)>,
        merge: &mut impl FnMut(&mut V, V),
    ) -> Result<Self, PrefixTableError> {
        for item in &mut items {
            item.1 = item.1.min(A::BITS);
            item.0 = item.0.network(item.1);
        }
        items.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));

        let mut nodes: Vec<Node<A, V>> = Vec::with_capacity(items.len());
        for (start, len, value) in items {
            if let Some(last) = nodes.last_mut()
                && last.start == start
                && last.len == len
            {
                merge(&mut last.value, value);
                continue;
            }
            nodes.push(Node {
                start,
                end: start.last(len),
                len,
                parent: NONE,
                value,
            });
        }
        if nodes.len() >= NONE as usize {
            return Err(PrefixTableError::TooManyPrefixes(nodes.len()));
        }

        let mut starts: Vec<A> = Vec::with_capacity(nodes.len().saturating_mul(2));
        let mut inner: Vec<u32> = Vec::with_capacity(nodes.len().saturating_mul(2));
        let mut emit = |start: A, idx: u32| match (starts.last(), inner.last_mut()) {
            (Some(last_start), Some(last_idx)) if *last_start == start => *last_idx = idx,
            (_, Some(last_idx)) if *last_idx == idx => {}
            _ => {
                starts.push(start);
                inner.push(idx);
            }
        };

        let mut stack: Vec<u32> = Vec::new();
        for i in 0..nodes.len() {
            let start = nodes[i].start;
            while let Some(&top) = stack.last() {
                let top_end = nodes[top as usize].end;
                if top_end >= start {
                    break;
                }
                stack.pop();
                if let Some(after) = top_end.succ() {
                    emit(after, stack.last().copied().unwrap_or(NONE));
                }
            }
            // `i < NONE` was checked above.
            let idx = i as u32;
            nodes[i].parent = stack.last().copied().unwrap_or(NONE);
            emit(start, idx);
            stack.push(idx);
        }
        while let Some(top) = stack.pop() {
            if let Some(after) = nodes[top as usize].end.succ() {
                emit(after, stack.last().copied().unwrap_or(NONE));
            }
        }

        starts.shrink_to_fit();
        inner.shrink_to_fit();
        Ok(Self {
            nodes,
            starts,
            inner,
        })
    }

    fn innermost(&self, addr: A) -> Option<usize> {
        let pos = self.starts.partition_point(|s| *s <= addr);
        let i = pos.checked_sub(1)?;
        let idx = *self.inner.get(i)?;
        (idx != NONE).then_some(idx as usize)
    }

    /// Covering prefixes of `addr`, most specific first.
    fn chain(&self, addr: A) -> impl Iterator<Item = &Node<A, V>> + '_ {
        let mut cur = self.innermost(addr);
        std::iter::from_fn(move || {
            let node = self.nodes.get(cur?)?;
            cur = (node.parent != NONE).then_some(node.parent as usize);
            Some(node)
        })
    }

    /// Prefixes that contain the whole of `start/len`, most specific first.
    fn covering(&self, start: A, len: u8) -> impl Iterator<Item = &Node<A, V>> + '_ {
        self.chain(start).filter(move |n| n.len <= len)
    }

    /// Prefixes inside `start/len` (including an equal one), in address order.
    fn within(&self, start: A, len: u8) -> impl Iterator<Item = &Node<A, V>> + '_ {
        let start = start.network(len);
        let end = start.last(len);
        let first = self.nodes.partition_point(|n| n.start < start);
        self.nodes[first..]
            .iter()
            .take_while(move |n| n.start <= end)
            .filter(move |n| n.len >= len)
    }
}

/// A match returned by [`PrefixTable`] queries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrefixMatch<'a, V> {
    /// The stored prefix.
    pub prefix: IpNet,
    /// The value stored with it.
    pub value: &'a V,
}

/// Immutable longest-prefix-match table for IPv4 and IPv6 prefixes with a value per prefix.
#[derive(Debug, Clone)]
pub struct PrefixTable<V> {
    v4: Family<u32, V>,
    v6: Family<u128, V>,
}

/// The family-level key of a network: IPv4 as `u32`, IPv6 as `u128`, with IPv4-mapped IPv6
/// prefixes folded into IPv4.
enum Key {
    V4(u32, u8),
    V6(u128, u8),
}

fn key_of(net: IpNet) -> Key {
    match net {
        IpNet::V4(n) => Key::V4(u32::from(n.network()), n.prefix_len()),
        IpNet::V6(n) => {
            let len = n.prefix_len();
            let addr = n.network();
            match addr.to_ipv4_mapped() {
                Some(v4) if len >= 96 => Key::V4(u32::from(v4), len.saturating_sub(96)),
                _ => Key::V6(u128::from(addr), len),
            }
        }
    }
}

/// Canonical form of a prefix as the table stores it: host bits cleared and IPv4-mapped IPv6
/// prefixes (length 96 or more inside `::ffff:0:0/96`) expressed as IPv4.
pub fn canonical_net(net: IpNet) -> IpNet {
    match key_of(net) {
        Key::V4(a, len) => v4_net(a, len),
        Key::V6(a, len) => v6_net(a, len),
    }
}

fn v4_net(start: u32, len: u8) -> IpNet {
    let len = len.min(32);
    match Ipv4Net::new(Ipv4Addr::from(start), len) {
        Ok(n) => IpNet::V4(n.trunc()),
        // Unreachable: `len` is clamped to 32.
        Err(_) => IpNet::V4(Ipv4Net::default()),
    }
}

fn v6_net(start: u128, len: u8) -> IpNet {
    let len = len.min(128);
    match Ipv6Net::new(Ipv6Addr::from(start), len) {
        Ok(n) => IpNet::V6(n.trunc()),
        // Unreachable: `len` is clamped to 128.
        Err(_) => IpNet::V6(Ipv6Net::default()),
    }
}

impl<V> PrefixTable<V> {
    /// An empty table.
    pub fn empty() -> Self {
        Self {
            v4: Family::empty(),
            v6: Family::empty(),
        }
    }

    /// Builds a table. Host bits are cleared; when the same prefix appears more than once,
    /// `merge` folds the later value into the earlier one.
    pub fn build<I>(entries: I, mut merge: impl FnMut(&mut V, V)) -> Result<Self, PrefixTableError>
    where
        I: IntoIterator<Item = (IpNet, V)>,
    {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for (net, value) in entries {
            match key_of(net) {
                Key::V4(a, len) => v4.push((a, len, value)),
                Key::V6(a, len) => v6.push((a, len, value)),
            }
        }
        Ok(Self {
            v4: Family::build(v4, &mut merge)?,
            v6: Family::build(v6, &mut merge)?,
        })
    }

    /// Number of distinct prefixes.
    pub fn len(&self) -> usize {
        self.v4.nodes.len() + self.v6.nodes.len()
    }

    /// True when the table holds no prefix.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The most specific prefix containing `ip`.
    pub fn longest_match(&self, ip: IpAddr) -> Option<PrefixMatch<'_, V>> {
        self.matches_iter(ip).next()
    }

    /// Every prefix containing `ip`, most specific first.
    pub fn matches(&self, ip: IpAddr) -> Vec<PrefixMatch<'_, V>> {
        self.matches_iter(ip).collect()
    }

    /// Every prefix containing `ip`, most specific first, lazily.
    pub fn matches_iter(&self, ip: IpAddr) -> Box<dyn Iterator<Item = PrefixMatch<'_, V>> + '_> {
        match ip.to_canonical() {
            IpAddr::V4(a) => Box::new(self.v4.chain(u32::from(a)).map(|n| PrefixMatch {
                prefix: v4_net(n.start, n.len),
                value: &n.value,
            })),
            IpAddr::V6(a) => Box::new(self.v6.chain(u128::from(a)).map(|n| PrefixMatch {
                prefix: v6_net(n.start, n.len),
                value: &n.value,
            })),
        }
    }

    /// Stored prefixes that contain all of `net` (including an equal one), most specific first.
    pub fn covering(&self, net: IpNet) -> Vec<PrefixMatch<'_, V>> {
        match key_of(net) {
            Key::V4(a, len) => self
                .v4
                .covering(a, len)
                .map(|n| PrefixMatch {
                    prefix: v4_net(n.start, n.len),
                    value: &n.value,
                })
                .collect(),
            Key::V6(a, len) => self
                .v6
                .covering(a, len)
                .map(|n| PrefixMatch {
                    prefix: v6_net(n.start, n.len),
                    value: &n.value,
                })
                .collect(),
        }
    }

    /// Stored prefixes inside `net` (including an equal one), in address order, at most `limit`.
    pub fn within(&self, net: IpNet, limit: usize) -> Vec<PrefixMatch<'_, V>> {
        match key_of(net) {
            Key::V4(a, len) => self
                .v4
                .within(a, len)
                .take(limit)
                .map(|n| PrefixMatch {
                    prefix: v4_net(n.start, n.len),
                    value: &n.value,
                })
                .collect(),
            Key::V6(a, len) => self
                .v6
                .within(a, len)
                .take(limit)
                .map(|n| PrefixMatch {
                    prefix: v6_net(n.start, n.len),
                    value: &n.value,
                })
                .collect(),
        }
    }

    /// Every stored prefix: IPv4 first, then IPv6, each in address order.
    pub fn iter(&self) -> impl Iterator<Item = PrefixMatch<'_, V>> + '_ {
        let v4 = self.v4.nodes.iter().map(|n| PrefixMatch {
            prefix: v4_net(n.start, n.len),
            value: &n.value,
        });
        let v6 = self.v6.nodes.iter().map(|n| PrefixMatch {
            prefix: v6_net(n.start, n.len),
            value: &n.value,
        });
        v4.chain(v6)
    }
}

impl<V> Default for PrefixTable<V> {
    fn default() -> Self {
        Self::empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(s: &str) -> IpNet {
        s.parse().expect("test prefix")
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().expect("test address")
    }

    fn table(entries: &[(&str, u32)]) -> PrefixTable<Vec<u32>> {
        PrefixTable::build(entries.iter().map(|(n, v)| (net(n), vec![*v])), |a, b| {
            a.extend(b)
        })
        .expect("build")
    }

    #[test]
    fn nested_prefixes_match_most_specific_first() {
        let t = table(&[
            ("10.0.0.0/8", 1),
            ("10.1.0.0/16", 2),
            ("10.1.2.0/24", 3),
            ("10.2.0.0/16", 4),
        ]);
        let m = t.matches(ip("10.1.2.3"));
        let lens: Vec<u8> = m.iter().map(|m| m.prefix.prefix_len()).collect();
        assert_eq!(lens, vec![24, 16, 8]);
        assert_eq!(t.longest_match(ip("10.1.3.1")).map(|m| m.value[0]), Some(2));
        assert_eq!(t.longest_match(ip("10.3.0.1")).map(|m| m.value[0]), Some(1));
        assert_eq!(
            t.longest_match(ip("10.2.255.255")).map(|m| m.value[0]),
            Some(4)
        );
        assert!(t.longest_match(ip("11.0.0.0")).is_none());
        assert!(t.longest_match(ip("9.255.255.255")).is_none());
    }

    #[test]
    fn duplicates_merge_and_host_bits_are_cleared() {
        let t = table(&[("192.0.2.77/24", 1), ("192.0.2.0/24", 2)]);
        assert_eq!(t.len(), 1);
        let m = t.longest_match(ip("192.0.2.1")).expect("match");
        assert_eq!(m.prefix, net("192.0.2.0/24"));
        assert_eq!(m.value, &vec![1, 2]);
    }

    #[test]
    fn edges_of_the_address_space() {
        let t = table(&[
            ("0.0.0.0/0", 1),
            ("255.255.255.255/32", 2),
            ("::/0", 3),
            ("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128", 4),
        ]);
        assert_eq!(
            t.longest_match(ip("255.255.255.255")).map(|m| m.value[0]),
            Some(2)
        );
        assert_eq!(
            t.longest_match(ip("255.255.255.254")).map(|m| m.value[0]),
            Some(1)
        );
        assert_eq!(t.longest_match(ip("0.0.0.0")).map(|m| m.value[0]), Some(1));
        assert_eq!(
            t.longest_match(ip("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"))
                .map(|m| m.value[0]),
            Some(4)
        );
        assert_eq!(
            t.longest_match(ip("2001:db8::1")).map(|m| m.value[0]),
            Some(3)
        );
    }

    #[test]
    fn mapped_ipv6_is_treated_as_ipv4() {
        let t = table(&[("203.0.113.0/24", 1), ("::ffff:198.51.100.0/120", 2)]);
        assert_eq!(
            t.longest_match(ip("::ffff:203.0.113.9"))
                .map(|m| m.value[0]),
            Some(1)
        );
        assert_eq!(
            t.longest_match(ip("198.51.100.9")).map(|m| m.value[0]),
            Some(2)
        );
        assert_eq!(
            canonical_net(net("::ffff:198.51.100.0/120")),
            net("198.51.100.0/24")
        );
    }

    #[test]
    fn covering_and_within() {
        let t = table(&[
            ("10.0.0.0/8", 1),
            ("10.1.0.0/16", 2),
            ("10.1.2.0/24", 3),
            ("10.1.3.0/25", 5),
            ("11.0.0.0/8", 4),
        ]);
        let cov: Vec<IpNet> = t
            .covering(net("10.1.2.0/23"))
            .iter()
            .map(|m| m.prefix)
            .collect();
        assert_eq!(cov, vec![net("10.1.0.0/16"), net("10.0.0.0/8")]);
        let within: Vec<IpNet> = t
            .within(net("10.1.0.0/16"), 10)
            .iter()
            .map(|m| m.prefix)
            .collect();
        assert_eq!(
            within,
            vec![net("10.1.0.0/16"), net("10.1.2.0/24"), net("10.1.3.0/25")]
        );
        assert_eq!(t.within(net("10.0.0.0/7"), 2).len(), 2);
    }

    #[test]
    fn empty_table() {
        let t: PrefixTable<u8> = PrefixTable::empty();
        assert!(t.is_empty());
        assert!(t.longest_match(ip("1.2.3.4")).is_none());
        assert!(t.matches(ip("::1")).is_empty());
    }
}
