//! Reassembly of fragmented IP datagrams (IPv4 and IPv6), bounded in count, bytes and time,
//! with the overlap policy and timeout of the destination's persona.

use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::time::Duration;

use super::reasm::Reassembler;
use crate::events::AnomalyKind;
use crate::limits::ExtendedLimits;
use crate::persona::FragmentSpec;

/// Identity of a datagram being reassembled (RFC 791 §3.2, RFC 8200 §4.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct FragKey {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub id: u32,
    /// IPv4 protocol (0 for IPv6, whose key has none).
    pub proto: u8,
}

/// What the first fragment (offset zero) contributes to the reassembled datagram.
#[derive(Clone, Debug)]
pub(crate) struct FirstFrag {
    /// The fragment as received, for quoting in a time-exceeded error.
    pub packet: Vec<u8>,
    /// Header to rebuild the datagram with: the IPv4 header (options included), or the IPv6
    /// fixed header and unfragmentable extension headers.
    pub prefix: Vec<u8>,
    /// IPv6: index in `prefix` of the next-header byte naming the fragment header.
    pub nh_index: usize,
    /// IPv6: next header of the fragmentable part.
    pub next_header: u8,
}

impl FirstFrag {
    fn bytes(&self) -> usize {
        self.packet.len().saturating_add(self.prefix.len())
    }
}

struct Queue {
    store: Reassembler,
    total: Option<u64>,
    first: Option<FirstFrag>,
    deadline: Duration,
    time_exceeded: bool,
    /// The ECN codepoints of the fragments stored, one bit each.
    ecn_seen: u8,
}

impl Queue {
    fn bytes(&self) -> usize {
        self.store
            .bytes()
            .saturating_add(self.first.as_ref().map_or(0, FirstFrag::bytes))
    }
}

/// Result of adding a fragment.
#[derive(Debug, Default)]
pub(crate) struct FragResult {
    /// The datagram is complete: its first fragment and its payload.
    pub complete: Option<(FirstFrag, Vec<u8>)>,
    /// The fragment overlapped data held.
    pub overlapped: bool,
    /// Overlapping bytes differed.
    pub conflict: bool,
    /// The datagram was dropped for this reason.
    pub dropped: Option<AnomalyKind>,
    /// A limit forced a datagram out (or refused this fragment).
    pub limited: bool,
    /// The datagram completed carries the "congestion experienced" mark of a fragment.
    pub congestion: bool,
}

/// A datagram given up on (timeout).
pub(crate) struct Expired {
    pub key: FragKey,
    pub first: Option<FirstFrag>,
    pub time_exceeded: bool,
}

/// A fragment.
pub(crate) struct Fragment<'a> {
    /// Byte offset of the data in the datagram's fragmentable part.
    pub offset: u64,
    /// More fragments follow.
    pub more: bool,
    pub data: &'a [u8],
    /// Present for the fragment at offset zero.
    pub first: Option<FirstFrag>,
    /// Largest fragmentable part the address family allows.
    pub max_payload: u64,
    /// The ECN codepoint of the fragment's IP header.
    pub ecn: u8,
}

/// Every datagram being reassembled by a stack.
#[derive(Default)]
pub(crate) struct Fragments {
    queues: HashMap<FragKey, Queue>,
    timers: BTreeSet<(Duration, FragKey)>,
    bytes: usize,
}

impl Fragments {
    /// Earliest deadline.
    pub(crate) fn next_deadline(&self) -> Option<Duration> {
        self.timers.first().map(|(d, _)| *d)
    }

    /// Datagrams held.
    pub(crate) fn len(&self) -> usize {
        self.queues.len()
    }

    fn remove(&mut self, key: &FragKey) -> Option<Queue> {
        let q = self.queues.remove(key)?;
        self.timers.remove(&(q.deadline, *key));
        self.bytes = self.bytes.saturating_sub(q.bytes());
        Some(q)
    }

    fn evict_oldest(&mut self, keep: &FragKey) -> bool {
        let victim = self.timers.iter().map(|(_, k)| *k).find(|k| k != keep);
        match victim {
            Some(k) => self.remove(&k).is_some(),
            None => false,
        }
    }

    /// Adds one fragment of the datagram `key`.
    pub(crate) fn add(
        &mut self,
        now: Duration,
        key: FragKey,
        spec: &FragmentSpec,
        limits: &ExtendedLimits,
        frag: Fragment<'_>,
    ) -> FragResult {
        let mut r = FragResult::default();
        // Linux keeps the whole 8-byte units of a fragment that others follow.
        let data = match frag.data.len() % 8 {
            odd if odd != 0 && frag.more && spec.trim_unaligned => {
                frag.data.get(..frag.data.len() - odd).unwrap_or(&[])
            }
            _ => frag.data,
        };
        if data.is_empty() {
            if spec.empty_discards {
                self.remove(&key);
                r.dropped = Some(AnomalyKind::FragmentInvalid);
                return r;
            }
            if !frag.data.is_empty() {
                return r;
            }
        }
        let frag = Fragment { data, ..frag };
        let len = u64::try_from(frag.data.len()).unwrap_or(u64::MAX);
        let end = frag.offset.saturating_add(len);
        let invalid = (frag.more && len % 8 != 0)
            || (frag.more && frag.data.len() < usize::from(spec.min_fragment_payload))
            || end > frag.max_payload;
        if invalid {
            self.remove(&key);
            r.dropped = Some(AnomalyKind::FragmentInvalid);
            return r;
        }
        if !self.queues.contains_key(&key) {
            if self.queues.len() >= limits.max_fragment_queues.max(1) {
                self.evict_oldest(&key);
                r.limited = true;
            }
            let deadline = now.saturating_add(Duration::from_millis(u64::from(spec.timeout_ms)));
            self.queues.insert(
                key,
                Queue {
                    store: Reassembler::with_policy(spec.overlap),
                    total: None,
                    first: None,
                    deadline,
                    time_exceeded: spec.time_exceeded,
                    ecn_seen: 0,
                },
            );
            self.timers.insert((deadline, key));
        }
        // Byte budget: make room by dropping the oldest other datagrams.
        let extra = frag
            .data
            .len()
            .saturating_add(frag.first.as_ref().map_or(0, FirstFrag::bytes));
        while self.bytes.saturating_add(extra) > limits.max_fragment_bytes {
            r.limited = true;
            if !self.evict_oldest(&key) {
                break;
            }
        }
        let headroom = limits.max_fragment_bytes.saturating_sub(self.bytes);
        let Some(q) = self.queues.get_mut(&key) else {
            return r;
        };
        let held_end = q.store.ranges().last().map_or(0, |x| x.1);
        let contradicts = match (q.total, frag.more) {
            (Some(t), false) => t != end,
            (Some(t), true) => end > t,
            (None, false) => held_end > end,
            (None, true) => false,
        };
        if contradicts {
            self.remove(&key);
            r.dropped = Some(AnomalyKind::FragmentInvalid);
            return r;
        }
        let before = q.bytes();
        let o = q.store.insert(
            frag.offset,
            frag.data,
            limits.max_fragments_per_datagram.max(1),
            headroom,
        );
        r.overlapped = o.overlapped;
        r.conflict = o.conflict;
        if o.discarded {
            self.remove(&key);
            r.dropped = Some(AnomalyKind::FragmentOverlap);
            return r;
        }
        if !o.stored {
            self.remove(&key);
            r.limited = true;
            return r;
        }
        // A fragment that adds no byte (a repeat of one held) is ignored by Linux before its
        // ECN field is read.
        if q.bytes() > before {
            q.ecn_seen |= 1 << (frag.ecn & 3);
        }
        if !frag.more {
            q.total = Some(end);
        }
        if let Some(f) = frag.first
            && q.first.is_none()
        {
            q.first = Some(f);
        }
        let after = q.bytes();
        self.bytes = self.bytes.saturating_sub(before).saturating_add(after);
        let done = match (q.total, &q.first) {
            (Some(t), Some(_)) => q.store.first_offset() == Some(0) && q.store.covered_to(0) >= t,
            _ => false,
        };
        if done && let Some(mut q) = self.remove(&key) {
            if spec.combine_ecn {
                // Bit 0 stands for "not ECN-capable", bit 3 for "congestion experienced".
                if q.ecn_seen & 1 != 0 && q.ecn_seen & !1 != 0 {
                    r.dropped = Some(AnomalyKind::FragmentInvalid);
                    return r;
                }
                r.congestion = q.ecn_seen & 0b1000 != 0;
            }
            let total = q.total.unwrap_or(0);
            let mut data = q.store.take_from(0).unwrap_or_default();
            data.truncate(usize::try_from(total).unwrap_or(usize::MAX));
            if let Some(first) = q.first.take() {
                r.complete = Some((first, data));
            }
        }
        r
    }

    /// Removes and returns the datagrams whose deadline has passed.
    pub(crate) fn expire(&mut self, now: Duration) -> Vec<Expired> {
        let due: Vec<FragKey> = self
            .timers
            .iter()
            .take_while(|(d, _)| *d <= now)
            .map(|(_, k)| *k)
            .collect();
        due.into_iter()
            .filter_map(|k| {
                self.remove(&k).map(|q| Expired {
                    key: k,
                    first: q.first,
                    time_exceeded: q.time_exceeded,
                })
            })
            .collect()
    }
}
