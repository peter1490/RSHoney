//! `OBJECT` and `MEMORY USAGE` (`data_types.object`) for the keys the engine holds: the
//! encoding follows the configured limits, the byte count the persona's memory model. A seed
//! key with a recorded reply keeps it.
//!
//! Encodings are decided from what a key holds now: a hash, set or sorted set that grew past
//! a limit and shrank again reads as compact, which a real server would not.

use bytes::Bytes;

use super::{Done, Session, arg, bulk, count, int, null, parse_int, upper};
use crate::data_types::ObjectSpec;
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
            Held::Intset(..) => &n.intset,
            Held::Hashtable => &n.hashtable,
            Held::Quicklist(_) => &n.quicklist,
            Held::Sorted => &n.sorted,
            Held::Stream => &n.stream,
        }
    }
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
            let fits = kv.len() <= c.hash_max_entries
                && kv
                    .iter()
                    .all(|(f, v)| f.len() <= c.hash_max_value && v.len() <= c.hash_max_value);
            if fits {
                let lp = listpack(kv.iter().flat_map(|(f, v)| [&f[..], &v[..]]));
                Held::Listpack(lp.len())
            } else {
                Held::Hashtable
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

/// `MEMORY USAGE`; `None`: an encoding the model does not cover.
fn usage(spec: &ObjectSpec, key: &[u8], slot: &Slot, held: &Held) -> Option<u64> {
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
        Held::Intset(width, count) => head
            .saturating_add(8)
            .saturating_add(width.saturating_mul(n(*count))),
        Held::Quicklist(Some(lp)) => head.saturating_add(n(*lp)).saturating_add(m.quicklist),
        Held::Quicklist(None) | Held::Hashtable | Held::Sorted | Held::Stream => return None,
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
            v.slot(db, &key)
                .map(|s| (s, v.is_raw(db, &key), v.idle_ms(db, &key)))
        });
        let Some((slot, raw, idle)) = found else {
            return Some(Done::reply(null()));
        };
        Some(match sub.as_str() {
            "REFCOUNT" => Done::reply(int(1)),
            "IDLETIME" => Done::reply(int(i64::try_from(idle / 1000).unwrap_or(i64::MAX))),
            "FREQ" => {
                let lfu = self
                    .config_value("maxmemory-policy")
                    .is_some_and(|v| v.contains("lfu"));
                if lfu {
                    return None;
                }
                Done::reply(self.err(&spec.freq_unavailable, canon, args))
            }
            "ENCODING" => {
                let held = hold(&spec, limits.as_ref()?, &key, &slot.data, raw);
                Done::reply(bulk(Bytes::from(held.name(&spec).to_owned())))
            }
            _ => {
                let held = hold(&spec, limits.as_ref()?, &key, &slot.data, raw);
                let n = usage(&spec, &key, &slot, &held)?;
                Done::reply(count(usize::try_from(n).unwrap_or(usize::MAX)))
            }
        })
    }

    /// Marks the string at `key` as modified in place, which the server holds raw.
    pub(super) fn mark_raw(&mut self, key: &[u8]) {
        let db = self.db;
        self.view(|v| v.mark_raw(db, key));
    }
}
