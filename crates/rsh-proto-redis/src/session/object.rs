//! `OBJECT` and `MEMORY USAGE` (`data_types.object`) for the keys the engine holds: the
//! encoding follows the configured limits, the byte count the persona's memory model. A seed
//! key with a recorded reply keeps it.
//!
//! Encodings are decided from what a key holds now: a hash, set or sorted set that grew past
//! a limit and shrank again reads as compact, which a real server would not.

use bytes::Bytes;

use super::{Done, Session, arg, bulk, count, int, null, parse_int, upper};
use crate::data_types::{HashtableMemory, ObjectSpec};
use crate::keyspace::{Slot, Stored};
use crate::rdb::{CompactLimits, listpack, strict_i64};
use crate::values::format_score;

/// Header of a listpack quicklist node's plain-string value of `len` bytes.
fn sds_header(len: usize) -> u64 {
    match len {
        0..=255 => 3,
        256..=65_535 => 5,
        _ => 9,
    }
}

/// How a value is held.
enum Held {
    Int,
    Embstr,
    Raw,
    /// Listpack of the given bytes.
    Listpack(usize),
    /// Listpack of the given bytes with a time beside each field.
    ListpackEx(usize),
    /// Integer set: element width and count.
    Intset(u64, usize),
    Hashtable,
    /// One quicklist node of the given bytes, or several (`None`).
    Quicklist(Option<usize>),

    Sorted,
    Stream,
}

impl Held {
    fn name<'a>(&self, spec: &'a ObjectSpec) -> &'a str {
        let n = &spec.encodings;
        match self {
            Held::Int => &n.int,
            Held::Embstr => &n.embstr,
            Held::Raw => &n.raw,
            Held::Listpack(_) => &n.listpack,
            Held::ListpackEx(_) => n.listpackex.as_deref().unwrap_or(&n.listpack),
            Held::Intset(..) => &n.intset,
            Held::Hashtable => &n.hashtable,
            Held::Quicklist(_) => &n.quicklist,
            Held::Sorted => &n.sorted,
            Held::Stream => &n.stream,
        }
    }
}

/// A string as it was before a change in place.
#[derive(Clone, Copy, Debug)]
pub(super) struct StringBefore {
    /// The longest it could become without a new allocation.
    room: u64,
    grown: Option<u64>,
}

/// The compact limits in force.
struct Limits {
    compact: CompactLimits,
    zset: (usize, usize),
}

fn hold(spec: &ObjectSpec, l: &Limits, key: &[u8], data: &Stored, raw: bool) -> Held {
    let c = &l.compact;
    match data {
        Stored::Str(v) => {
            if raw {
                Held::Raw
            } else if strict_i64(v).is_some() {
                Held::Int
            } else if v.len() <= spec.embstr_max_value
                && key.len().saturating_add(v.len()) <= spec.embstr_max_total
            {
                Held::Embstr
            } else {
                Held::Raw
            }
        }
        Stored::Hash(kv) => {
            if !kv.fits(c.hash_max_entries, c.hash_max_value) {
                Held::Hashtable
            } else if kv.has_times() && spec.encodings.listpackex.is_some() {
                // The time is 0 for a field without one.
                let times: Vec<String> = kv
                    .iter()
                    .map(|(f, _)| kv.expiry(f).unwrap_or(0).to_string())
                    .collect();
                let lp = listpack(
                    kv.iter()
                        .zip(&times)
                        .flat_map(|((f, v), t)| [&f[..], &v[..], t.as_bytes()]),
                );
                Held::ListpackEx(lp.len())
            } else {
                let lp = listpack(kv.iter().flat_map(|(f, v)| [&f[..], &v[..]]));
                Held::Listpack(lp.len())
            }
        }
        Stored::Set(m) => {
            let ints: Option<Vec<i64>> = m.iter().map(|x| strict_i64(x)).collect();
            if let Some(ints) = ints
                && m.len() <= c.set_max_intset_entries
            {
                let width = if ints.iter().any(|v| i32::try_from(*v).is_err()) {
                    8
                } else if ints.iter().any(|v| i16::try_from(*v).is_err()) {
                    4
                } else {
                    2
                };
                Held::Intset(width, ints.len())
            } else if m.len() <= c.set_max_listpack_entries
                && m.iter().all(|x| x.len() <= c.set_max_listpack_value)
            {
                Held::Listpack(listpack(m.iter().map(|x| &x[..])).len())
            } else {
                Held::Hashtable
            }
        }
        Stored::List(items) => {
            let lp = listpack(items.iter().map(|x| &x[..])).len();
            let fits = match usize::try_from(c.list_max_listpack_size) {
                Ok(n) if n > 0 => items.len() <= n,
                _ => {
                    // The conversion happens on a push that would take the node past its
                    // byte limit: the bytes before it plus the raw length pushed.
                    let class = c.list_max_listpack_size.saturating_neg().clamp(1, 5);
                    let limit = 4096usize << (class - 1);
                    let last = items.back().map_or(0, Bytes::len);
                    let before = listpack(
                        items
                            .iter()
                            .take(items.len().saturating_sub(1))
                            .map(|x| &x[..]),
                    )
                    .len();
                    before.saturating_add(last) <= limit
                }
            };
            if fits {
                Held::Listpack(lp)
            } else {
                let one_node = items.len() == 1;
                Held::Quicklist(one_node.then_some(lp))
            }
        }
        Stored::ZSet(z) => {
            if z.len() <= l.zset.0 && z.longest() <= l.zset.1 {
                let pairs: Vec<(Bytes, String)> = z
                    .iter()
                    .map(|(m, score)| (m.clone(), format_score(score)))
                    .collect();
                let lp = listpack(pairs.iter().flat_map(|(m, s)| [&m[..], s.as_bytes()]));
                Held::Listpack(lp.len())
            } else {
                Held::Sorted
            }
        }
        Stored::Stream(_) => Held::Stream,
    }
}

/// A string holding a HyperLogLog in its sparse representation.
fn sparse_hll(data: &Stored) -> bool {
    matches!(data, Stored::Str(v) if v.starts_with(b"HYLL") && v.get(4) == Some(&1))
}

/// The allocation of a sparse HyperLogLog of `len` bytes: an empty one (18 bytes) is a short
/// string; once an element does not fit, the allocation doubles whenever it is outgrown.
fn hll_allocation(spec: &ObjectSpec, len: usize) -> u64 {
    // Header and terminator of a string allocation.
    const AROUND: u64 = 4;
    let len = u64::try_from(len).unwrap_or(u64::MAX);
    if len <= 18 {
        return len.saturating_add(2);
    }
    let mut allocation = spec.class(18 + AROUND);
    while len > allocation.saturating_sub(AROUND) {
        let need = allocation.saturating_sub(AROUND).saturating_add(1);
        let next = spec.class(need.saturating_mul(2).saturating_add(AROUND));
        if next <= allocation {
            break;
        }
        allocation = next;
    }
    allocation
}

/// Bytes of a string of `len` with the header its length takes, short ones included.
fn sds_size(len: u64) -> u64 {
    let header: u64 = match len {
        0..=31 => 1,
        32..=255 => 3,
        256..=65_535 => 5,
        _ => 9,
    };
    header.saturating_add(len).saturating_add(1)
}

/// The same with a header that holds a free length, which a value and a grown string have.
fn sds_wide_size(len: u64) -> u64 {
    sds_size(len.max(32)).saturating_sub(32u64.saturating_sub(len))
}

fn size(x: usize) -> u64 {
    u64::try_from(x).unwrap_or(u64::MAX)
}

/// A string allocated apart: a short one at its size, a longer one in its size class.
fn apart(spec: &ObjectSpec, len: u64) -> u64 {
    if len < 32 {
        sds_size(len)
    } else {
        spec.class(sds_size(len))
    }
}

/// A hash or set in a hash table of `count` entries holding `entries` bytes.
fn table(h: &HashtableMemory, count: usize, entries: u64) -> u64 {
    let buckets = size(count.checked_next_power_of_two().unwrap_or(count)).max(h.min_buckets);
    h.overhead
        .saturating_add(h.bucket.saturating_mul(buckets))
        .saturating_add(entries)
}

/// The entries of a hash table: a value shares its field's allocation while both are short.
fn hashtable_usage(spec: &ObjectSpec, data: &Stored) -> Option<u64> {
    let h = spec.memory.hashtable.as_ref()?;
    match data {
        Stored::Hash(kv) if !kv.has_times() => {
            let entries = kv.iter().fold(0u64, |total, (f, v)| {
                let (f, v) = (size(f.len()), size(v.len()));
                let together = sds_size(f).saturating_add(sds_wide_size(v));
                let strings = if together <= h.embed_max {
                    together
                } else {
                    let value = if v < 32 {
                        sds_size(v)
                    } else {
                        spec.class(sds_size(v))
                    };
                    sds_wide_size(f)
                        .saturating_add(h.pointer)
                        .saturating_add(value)
                };
                total.saturating_add(h.entry).saturating_add(strings)
            });
            Some(table(h, kv.len(), entries))
        }
        Stored::Set(m) => {
            let entries = m.iter().fold(0u64, |total, x| {
                total
                    .saturating_add(h.entry)
                    .saturating_add(apart(spec, size(x.len())))
            });
            Some(table(h, m.len(), entries))
        }
        _ => None,
    }
}

/// The nodes a list is held in, filled from the head.
fn quicklist_usage(spec: &ObjectSpec, data: &Stored, fill: i64) -> Option<u64> {
    let q = spec.memory.quicklist_nodes.as_ref()?;
    let Stored::List(items) = data else {
        return None;
    };
    // A negative fill is a size limit, a positive one a count limit.
    let (limit, count_limit) = match usize::try_from(fill) {
        Ok(n) if n > 0 => (8192usize, n),
        _ => (
            4096usize << (fill.saturating_neg().clamp(1, 5) - 1),
            usize::MAX,
        ),
    };
    // Bytes of an empty listpack.
    const EMPTY: usize = 7;
    let mut total = q.list;
    let mut node: Option<(usize, usize)> = None;
    let mut first = true;
    let close = |total: &mut u64, node: &mut Option<(usize, usize)>| {
        if let Some((bytes, _)) = node.take() {
            *total = total.saturating_add(q.node).saturating_add(size(bytes));
        }
    };
    for item in items {
        if item.len() > limit {
            // An element larger than a node is held by itself, as it is.
            close(&mut total, &mut node);
            total = total
                .saturating_add(q.node)
                .saturating_add(size(item.len()));
            continue;
        }
        let one = listpack(std::iter::once(&item[..]))
            .len()
            .saturating_sub(EMPTY);
        // The first node is the listpack the list was converted from, which took elements
        // while its bytes and theirs fitted; later nodes also leave the server's margin.
        let margin = if first { 0 } else { 8 };
        match &mut node {
            Some((bytes, count))
                if bytes.saturating_add(item.len()).saturating_add(margin) <= limit
                    && *count < count_limit =>
            {
                *bytes = bytes.saturating_add(one);
                *count = count.saturating_add(1);
            }
            _ => {
                first = node.is_none() && total == q.list;
                close(&mut total, &mut node);
                node = Some((EMPTY.saturating_add(one), 1));
            }
        }
    }
    close(&mut total, &mut node);
    Some(total)
}

fn stream_usage(spec: &ObjectSpec, data: &Stored) -> Option<u64> {
    let m = spec.memory.stream.as_ref()?;
    let Stored::Stream(s) = data else {
        return None;
    };
    let nodes = crate::dump::node_sizes(s);
    let mut total = nodes.iter().fold(m.base, |t, &n| t.saturating_add(size(n)));
    if nodes.len() > 1 {
        total = total
            .saturating_add(m.second_node)
            .saturating_add(m.node.saturating_mul(size(nodes.len() - 2)));
    }
    // `len` and `extra` bytes of a tree node, padded to the next 8.
    let padded = |len: usize, extra: u64| size(len).saturating_add(extra) / 8 * 8;
    for (i, g) in s.groups.iter().enumerate() {
        total = total
            .saturating_add(if i == 0 { m.first_group } else { m.group })
            .saturating_add(padded(g.name.len(), 1));
        for (j, name) in g.consumers.keys().enumerate() {
            total = total
                .saturating_add(if j == 0 { m.first_consumer } else { m.consumer })
                .saturating_add(size(name.len()))
                .saturating_add(padded(name.len(), 4));
        }
        if !g.pending.is_empty() {
            total = total
                .saturating_add(m.first_pending)
                .saturating_add(m.pending.saturating_mul(size(g.pending.len() - 1)));
        }
    }
    Some(total)
}

/// `MEMORY USAGE`; `None`: an encoding the model does not cover. `grown`: the allocation of a
/// string that was given room; `fill`: `list-max-listpack-size`.
fn usage(
    spec: &ObjectSpec,
    key: &[u8],
    slot: &Slot,
    held: &Held,
    grown: Option<u64>,
    fill: i64,
) -> Option<u64> {
    let m = &spec.memory;
    let n = |x: usize| u64::try_from(x).unwrap_or(u64::MAX);
    let long = m
        .key_tiers
        .iter()
        .take_while(|(from, _)| key.len() >= *from)
        .last()
        .map_or(0, |(_, add)| *add);
    let ttl = if slot.expire_at_ms.is_some() {
        m.ttl
    } else {
        0
    };
    let head = m
        .overhead
        .saturating_add(n(key.len()))
        .saturating_add(long)
        .saturating_add(ttl);
    let value_len = match &slot.data {
        Stored::Str(v) => v.len(),
        _ => 0,
    };
    Some(match held {
        Held::Int => head,
        Held::Raw if grown.is_some() => head.saturating_add(grown?),
        Held::Embstr => spec.class(
            m.embstr
                .saturating_add(n(key.len()))
                .saturating_add(n(value_len))
                .saturating_add(long)
                .saturating_add(ttl),
        ),
        Held::Raw if m.sparse_hll_doubles && sparse_hll(&slot.data) => {
            head.saturating_add(hll_allocation(spec, value_len))
        }
        Held::Raw => head.saturating_add(if value_len > 0 && value_len < 32 {
            n(value_len) + 2
        } else {
            spec.class(
                sds_header(value_len)
                    .saturating_add(n(value_len))
                    .saturating_add(1),
            )
        }),
        Held::Listpack(lp) => head.saturating_add(n(*lp)),
        Held::ListpackEx(lp) => head.saturating_add(n(*lp)).saturating_add(m.listpackex?),
        Held::Intset(width, count) => head
            .saturating_add(8)
            .saturating_add(width.saturating_mul(n(*count))),
        Held::Quicklist(one) => match quicklist_usage(spec, &slot.data, fill) {
            Some(nodes) => head.saturating_add(nodes),
            None => head.saturating_add(n((*one)?)).saturating_add(m.quicklist),
        },
        Held::Hashtable => head.saturating_add(hashtable_usage(spec, &slot.data)?),
        Held::Stream => head.saturating_add(stream_usage(spec, &slot.data)?),
        Held::Sorted => return None,
    })
}

impl Session {
    /// `OBJECT ENCODING|FREQ|IDLETIME|REFCOUNT` and `MEMORY USAGE`; `None`: not answered
    /// here.
    pub(super) fn object_cmd(&mut self, canon: &str, args: &[Bytes]) -> Option<Done> {
        let spec = self.p.data_types.object.clone()?;
        let sub = upper(arg(args, 1));
        match (canon, sub.as_str()) {
            ("object", "ENCODING" | "FREQ" | "IDLETIME" | "REFCOUNT") => {}
            ("memory", "USAGE") => {
                let samples = args.len() == 5
                    && upper(arg(args, 3)) == "SAMPLES"
                    && parse_int(arg(args, 4)).is_some_and(|n| n >= 0);
                if args.len() > 3 && !samples {
                    let e = self.p.errors.syntax.clone();
                    return Some(Done::reply(self.err(&e, canon, args)));
                }
            }
            _ => return None,
        }
        let key = args.get(2)?.clone();
        let p = self.p.clone();
        let up = canon.to_ascii_uppercase();
        let db = self.db;
        let seeded = self.view(|v| v.is_seeded(db, &key));
        if seeded && self.find_recorded(&p, &up, args, true).is_some() {
            return None;
        }
        let limits = match (self.rdb_encoding().compact, self.rdb_zset_limits()) {
            (Some(compact), Some(zset)) => Some(Limits { compact, zset }),
            _ => None,
        };
        let found = self.view(|v| {
            v.slot(db, &key).map(|s| {
                let counted = (v.idle_ms(db, &key), v.frequency(db, &key));
                (s, v.is_raw(db, &key), v.grown(db, &key), counted)
            })
        });
        let Some((slot, raw, grown, (idle, frequency))) = found else {
            return Some(Done::reply(null()));
        };
        let lfu = self
            .config_value("maxmemory-policy")
            .is_some_and(|v| v.contains("lfu"));
        Some(match sub.as_str() {
            "REFCOUNT" => Done::reply(int(1)),
            "IDLETIME" => match &spec.idle_unavailable {
                Some(e) if lfu => Done::reply(self.err(e, canon, args)),
                _ => Done::reply(int(i64::try_from(idle / 1000).unwrap_or(i64::MAX))),
            },
            "FREQ" if lfu => Done::reply(int(i64::from(frequency))),
            "FREQ" => Done::reply(self.err(&spec.freq_unavailable, canon, args)),
            "ENCODING" => {
                let held = hold(&spec, limits.as_ref()?, &key, &slot.data, raw);
                Done::reply(bulk(Bytes::from(held.name(&spec).to_owned())))
            }
            _ => {
                let held = hold(&spec, limits.as_ref()?, &key, &slot.data, raw);
                let fill = limits.as_ref()?.compact.list_max_listpack_size;
                let n = usage(&spec, &key, &slot, &held, grown, fill)?;
                Done::reply(count(usize::try_from(n).unwrap_or(usize::MAX)))
            }
        })
    }

    /// Marks the string at `key` as modified in place, which the server holds raw.
    pub(super) fn mark_raw(&mut self, key: &[u8]) {
        let db = self.db;
        self.view(|v| v.mark_raw(db, key));
    }

    /// What the server holds for the string at `key`, asked before it is changed in place;
    /// `None` when there is no string or the persona does not say how one grows.
    pub(super) fn string_before(&mut self, key: &[u8]) -> Option<StringBefore> {
        let spec = self.p.data_types.object.as_ref()?;
        spec.memory.string_preallocation_max?;
        let db = self.db;
        self.view(|v| {
            let slot = v.slot(db, key)?;
            let Stored::Str(s) = &slot.data else {
                return None;
            };
            let len = size(s.len());
            let grown = v.grown(db, key);
            // A string has what its size class leaves; a short one records no free length.
            let room = match grown {
                Some(a) => a.saturating_sub(sds_wide_size(len).saturating_sub(len)),
                None if len < 32 => len,
                None => spec
                    .class(sds_size(len))
                    .saturating_sub(sds_size(len).saturating_sub(len)),
            };
            Some(StringBefore { room, grown })
        })
    }

    /// Records the room of the string at `key` after a change in place.
    pub(super) fn mark_grown(&mut self, key: &[u8], before: Option<StringBefore>) {
        let (Some(before), Some(spec)) = (before, self.p.data_types.object.clone()) else {
            return;
        };
        let Some(max) = spec.memory.string_preallocation_max else {
            return;
        };
        let db = self.db;
        self.view(|v| {
            let Some(Stored::Str(s)) = v.slot(db, key).map(|s| s.data) else {
                return;
            };
            let len = size(s.len());
            let bytes = if len > before.room {
                let want = if len < max {
                    len.saturating_mul(2)
                } else {
                    len.saturating_add(max)
                };
                Some(spec.class(sds_wide_size(want)))
            } else {
                before.grown
            };
            if let Some(bytes) = bytes {
                v.set_grown(db, key, bytes);
            }
        });
    }
}
