//! `OBJECT` and `MEMORY USAGE` (`data_types.object`) for the keys the engine holds: the
//! encoding follows the configured limits, the byte count the persona's memory model. A seed
//! key with a recorded reply keeps it.
//!
//! Encodings are decided from what a key holds now: a hash, set or sorted set that grew past
//! a limit and shrank again reads as compact, which a real server would not.

use bytes::Bytes;

use super::zset::double;
use super::{Done, Reply, Session, arg, bulk, count, int, null, parse_int, upper};
use crate::data_types::{HashtableMemory, MemoryStatsSpec, ObjectSpec};
use crate::keyspace::{Slot, Stored};
use crate::rdb::{CompactLimits, list_nodes, listpack, strict_i64};
use crate::resp::Value;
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
            // A count limit keeps the safety limit on the bytes, a size limit is one.
            let (limit, count_limit) = match usize::try_from(c.list_max_listpack_size) {
                Ok(n) if n > 0 => (8192usize, n),
                _ => {
                    let class = c.list_max_listpack_size.saturating_neg().clamp(1, 5);
                    (4096usize << (class - 1), usize::MAX)
                }
            };
            // The conversion happens on a push that would take the node past its byte
            // limit: the bytes before it plus the raw length pushed.
            let last = items.back().map_or(0, Bytes::len);
            let before = listpack(
                items
                    .iter()
                    .take(items.len().saturating_sub(1))
                    .map(|x| &x[..]),
            )
            .len();
            let fits = items.len() <= count_limit && before.saturating_add(last) <= limit;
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
        Stored::Hash(kv) => {
            let expiring = kv.expiring() > 0;
            // A hash given an expiry needs to be told what one costs.
            let (ttl_embedded, ttl_apart) = match (h.ttl_embedded, h.ttl_apart) {
                (Some(e), Some(a)) => (e, a),
                _ if expiring => return None,
                _ => (0, 0),
            };
            let entries = kv.iter().fold(0u64, |total, (f, v)| {
                let timed = expiring && kv.expiry(f).is_some();
                let (f, v) = (size(f.len()), size(v.len()));
                let together = sds_size(f).saturating_add(sds_wide_size(v));
                let extra = if timed { ttl_embedded } else { 0 };
                let strings = if together.saturating_add(extra) <= h.embed_max {
                    together.saturating_add(extra)
                } else {
                    let value = if v < 32 {
                        sds_size(v)
                    } else {
                        spec.class(sds_size(v))
                    };
                    sds_wide_size(f)
                        .saturating_add(h.pointer)
                        .saturating_add(value)
                        .saturating_add(if timed { ttl_apart } else { 0 })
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
    let nodes = list_nodes(items.iter().map(|x| &x[..]), fill);
    Some(nodes.into_iter().fold(q.list, |total, (plain, items)| {
        let bytes = match items.first() {
            Some(item) if plain => item.len(),
            _ => listpack(items.into_iter()).len(),
        };
        total.saturating_add(q.node).saturating_add(size(bytes))
    }))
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
        Held::Sorted => head.saturating_add(btree_usage(spec, &slot.data)?),
    })
}

/// The tree and table of a large sorted set.
fn btree_usage(spec: &ObjectSpec, data: &Stored) -> Option<u64> {
    let b = spec.memory.btree.as_ref()?;
    let Stored::ZSet(z) = data else {
        return None;
    };
    let n = u64::try_from(z.len()).unwrap_or(u64::MAX);
    let len = |m: &Bytes| u64::try_from(m.len()).unwrap_or(u64::MAX);
    // What a member takes of a leaf, and what it takes by itself.
    let cost = |m: &Bytes| match len(m) {
        l if l >= b.apart_from => (b.apart_entry, spec.class(l)),
        l => (l.saturating_add(b.entry), 0),
    };
    let (bytes, apart) = z.iter().fold((0u64, 0u64), |(bytes, apart), (m, _)| {
        let (in_leaf, alone) = cost(m);
        (bytes.saturating_add(in_leaf), apart.saturating_add(alone))
    });
    // A member of the average length, with what a leaf keeps beside it.
    let member = bytes.div_ceil(n.max(1)).max(1);
    let buckets = n
        .div_ceil(b.bucket_entries.max(1))
        .checked_next_power_of_two()?
        .max(b.min_buckets);
    let table = buckets.saturating_mul(b.bucket);
    let content = |k: u64| k.saturating_mul(member).saturating_add(b.leaf_header);
    let per = (b.leaf_bytes.saturating_sub(b.leaf_header) / member)
        .min(b.leaf_entries)
        .max(1);
    let leaves = n.div_ceil(per);
    if leaves <= 1 {
        // As the only leaf filled, one member at a time.
        let (mut used, mut held, mut leaf) = (0u64, 0u64, 0u64);
        for (m, _) in z.iter() {
            used = used.saturating_add(cost(m).0);
            held = held.saturating_add(1);
            let need = used
                .saturating_add(held.div_ceil(b.growth_group.max(1)))
                .saturating_add(b.growth_header);
            if need > leaf {
                leaf = spec.class(need.saturating_add(b.growth_spare));
            }
        }
        return Some(
            b.single
                .saturating_add(table)
                .saturating_add(leaf)
                .saturating_add(apart),
        );
    }
    let leaf = spec.class(content(per));
    let special = if leaf < b.special_under && leaf - content(per).min(leaf) < b.special_slack {
        spec.class(leaf.saturating_add(1))
    } else {
        leaf
    };
    let mut inner = 0;
    for (i, &(from, at)) in b.inner.iter().enumerate() {
        if leaves < from {
            break;
        }
        inner = at;
        if i + 1 == b.inner.len() {
            let groups = |l: u64| l.div_ceil(b.inner_leaves.max(1));
            inner = inner.saturating_add(
                groups(leaves)
                    .saturating_sub(groups(from))
                    .saturating_mul(b.inner_bytes),
            );
            let mut places = b.pointers_from.max(1);
            while places < leaves {
                inner = inner.saturating_add(places.saturating_mul(b.pointer));
                places = places.saturating_mul(2);
            }
        }
    }
    Some(
        b.several
            .saturating_add(table)
            .saturating_add(special)
            .saturating_add(leaf.saturating_mul(leaves - 2))
            .saturating_add(inner)
            .saturating_add(apart),
    )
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
                // `SAMPLES count`, as many times as it is given.
                let mut at = 3;
                while at < args.len() {
                    let pair = upper(arg(args, at)) == "SAMPLES" && at + 1 < args.len();
                    let count = pair.then(|| parse_int(arg(args, at + 1)));
                    let refused = match count {
                        Some(Some(n)) if n >= 0 => None,
                        Some(None) => Some(self.p.errors.not_integer.clone()),
                        _ => Some(self.p.errors.syntax.clone()),
                    };
                    if let Some(e) = refused {
                        return Some(Done::reply(self.err(&e, canon, args)));
                    }
                    at += 2;
                }
            }
            ("memory", "STATS") if args.len() == 2 => {
                return self.memory_stats(spec.stats.as_ref()?);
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

    /// `MEMORY STATS`: the persona's figures, and what follows from the keys the view holds.
    fn memory_stats(&mut self, spec: &MemoryStatsSpec) -> Option<Done> {
        let databases = self.p.server.databases;
        // Keys and expiring keys of each database that holds any.
        let held: Vec<(u32, u64, u64)> = self.view(|v| {
            (0..databases)
                .filter_map(|db| {
                    let keys = v.keys(db);
                    if keys.is_empty() {
                        return None;
                    }
                    let expiring = keys
                        .iter()
                        .filter(|k| v.slot(db, k).is_some_and(|s| s.expire_at_ms.is_some()))
                        .count();
                    Some((db, size(keys.len()), size(expiring)))
                })
                .collect()
        });
        let slots = |n: u64| {
            if n <= spec.min_slots {
                spec.min_slots
            } else {
                n.saturating_add(1).next_power_of_two()
            }
        };
        let table = |n: u64, base: u64, each: u64| {
            if n == 0 {
                spec.empty_table
            } else {
                base.saturating_add(slots(n).saturating_mul(spec.slot_bytes))
                    .saturating_add(n.saturating_mul(each))
            }
        };
        let mut lut: u64 = 0;
        let mut overhead_of_databases: u64 = 0;
        let mut total_keys: u64 = 0;
        let mut entries = Vec::with_capacity(held.len());
        let number = |n: u64| Value::Integer(i64::try_from(n).unwrap_or(i64::MAX));
        let text = |s: &str| bulk(Bytes::from(s.to_owned()));
        for (db, keys, expiring) in held {
            total_keys = total_keys.saturating_add(keys);
            lut = lut.saturating_add(slots(keys).saturating_mul(spec.slot_bytes));
            if expiring > 0 {
                lut = lut.saturating_add(slots(expiring).saturating_mul(spec.slot_bytes));
            }
            let figures = [
                table(keys, spec.keys_table, spec.per_key),
                table(expiring, spec.expires_table, spec.per_expiry),
                spec.empty_table,
            ];
            overhead_of_databases = figures
                .iter()
                .fold(overhead_of_databases, |a, &b| a.saturating_add(b));
            let pairs = spec
                .table_names
                .iter()
                .zip(figures)
                .map(|(name, n)| (text(name), Reply::V(number(n))))
                .collect();
            entries.push((text(&format!("db.{db}")), self.agg_map(pairs)));
        }
        let built: Vec<Reply> = spec
            .fields
            .iter()
            .map(|(_, r)| self.build(r, &[]))
            .collect();
        // What the computed fields start from, read from the persona's own.
        let figure = |name: &str| {
            spec.fields
                .iter()
                .zip(&built)
                .find(|((n, _), _)| n == name)
                .and_then(|(_, r)| match r {
                    Reply::V(Value::Integer(n)) => u64::try_from(*n).ok(),
                    _ => None,
                })
                .unwrap_or(0)
        };
        let used = figure("total.allocated");
        let startup = figure("startup.allocated");
        let overhead = [
            "startup.allocated",
            "lua.caches",
            "functions.caches",
            "script.VMs",
            "hash.templates",
        ]
        .iter()
        .fold(overhead_of_databases, |a, name| {
            a.saturating_add(figure(name))
        });
        let dataset = used.saturating_sub(overhead);
        // The server works the percentages out in single precision.
        let percent = |part: u64, of: u64| {
            let share = if of == 0 {
                0.0
            } else {
                part as f32 * 100.0 / of as f32
            };
            Reply::V(double(f64::from(share)))
        };
        let mut pairs = Vec::with_capacity(spec.fields.len().saturating_add(entries.len()));
        for ((name, _), value) in spec.fields.iter().zip(built.iter()) {
            if *name == spec.databases_before {
                pairs.append(&mut entries);
            }
            let value = match value {
                Reply::V(Value::Bulk(text)) if spec.doubles.contains(name) => Reply::V(
                    std::str::from_utf8(text)
                        .ok()
                        .and_then(|t| t.parse::<f32>().ok())
                        .map_or_else(|| Value::Bulk(text.clone()), |f| double(f64::from(f))),
                ),
                other => other.clone(),
            };
            let value = match name.as_str() {
                "overhead.db.hashtable.lut" => Reply::V(number(lut)),
                "overhead.total" => Reply::V(number(overhead)),
                "keys.count" => Reply::V(number(total_keys)),
                "keys.bytes-per-key" => {
                    Reply::V(number(dataset.checked_div(total_keys).unwrap_or(0)))
                }
                "dataset.bytes" => Reply::V(number(dataset)),
                "dataset.percentage" => percent(dataset, used.saturating_sub(startup)),
                "peak.percentage" => percent(used, figure("peak.allocated")),
                _ => value,
            };
            pairs.push((text(name), value));
        }
        Some(Done::reply(self.agg_map(pairs)))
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
