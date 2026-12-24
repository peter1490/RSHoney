//! Stream consumer groups (`data_types.streams.groups`): `XGROUP`, `XINFO`, `XREADGROUP`,
//! `XACK`, `XPENDING`, `XCLAIM`, `XAUTOCLAIM`, `XSETID`, `XDELEX` and `XACKDEL`.
//!
//! Texts and the order of the `XINFO` fields come from the persona; arguments are refused in
//! the order the reference refuses them. A blocked `XREADGROUP` is served by the write that
//! adds an entry, and answered with a refusal when its key or group goes.

use std::sync::Arc;

use bytes::Bytes;

use super::block::BlockOp;
use super::server::Prop;
use super::{Done, KErr, Reply, Session, arg, count, parse_int, raw_text, upper};
use crate::data_types::{GroupSpec, InfoField, StreamSpec};
use crate::keyspace::{Slot, Stored};
use crate::persona::ReplySpec;
use crate::resp::Value;
use crate::stream_data::{CONSUMER_BYTES, GROUP_BYTES, Group, PENDING_BYTES, RefPolicy, Stream};
use crate::values::StreamId;

/// `FULL` lists this many entries and pending entries when `COUNT` says nothing.
const FULL_COUNT: usize = 10;
/// Entries `XAUTOCLAIM` claims when `COUNT` says nothing, and how many pending entries it
/// looks at for each.
const AUTOCLAIM_COUNT: i64 = 100;
const AUTOCLAIM_ATTEMPTS: i64 = 10;
/// The largest `COUNT` of `XAUTOCLAIM`: what fits a count of identifiers in a signed word.
const AUTOCLAIM_MAX: i64 = i64::MAX / 16;

/// Why `XREADGROUP` could not read.
pub(super) enum ReadError {
    Kind(KErr),
    /// The key or the group went while the command waited.
    NoGroup(Bytes),
}

impl std::convert::From<KErr> for ReadError {
    fn from(e: KErr) -> Self {
        ReadError::Kind(e)
    }
}

/// Where `XREADGROUP` reads a stream from: `None`, what the group has not been given (`>`);
/// an identifier, the consumer's pending entries after it.
type ReadFrom = Option<StreamId>;

/// The arguments of `XREADGROUP` that serve a read, now or when it has waited.
#[derive(Clone, Debug)]
pub(crate) struct GroupRead {
    pub(crate) group: Bytes,
    pub(crate) consumer: Bytes,
    pub(crate) limit: Option<usize>,
    pub(crate) noack: bool,
    /// `CLAIM min-idle-time`.
    pub(crate) claim: Option<u64>,
}

fn bulk(b: &Bytes) -> Value {
    Value::Bulk(b.clone())
}

fn id_value(id: StreamId) -> Value {
    Value::Bulk(Bytes::from(id.text()))
}

fn number(n: u64) -> Value {
    Value::Integer(i64::try_from(n).unwrap_or(i64::MAX))
}

fn length(n: usize) -> Value {
    Value::Integer(i64::try_from(n).unwrap_or(i64::MAX))
}

fn entry(id: StreamId, fields: &[(Bytes, Bytes)]) -> Value {
    Value::Array(vec![id_value(id), field_list(fields)])
}

fn field_list(fields: &[(Bytes, Bytes)]) -> Value {
    Value::Array(
        fields
            .iter()
            .flat_map(|(f, v)| [bulk(f), bulk(v)])
            .collect(),
    )
}

/// An identifier a range starts or ends at: `-`, `+`, `id` or `(id`.
fn interval(a: &[u8], start: bool) -> Option<StreamId> {
    match a {
        b"-" => return Some(StreamId::MIN),
        b"+" => return Some(StreamId::MAX),
        _ => {}
    }
    let missing = if start { 0 } else { u64::MAX };
    match a.split_first() {
        Some((b'(', rest)) => {
            let id = StreamId::parse(rest, missing)?;
            if start { id.next() } else { id.prev() }
        }
        _ => StreamId::parse(a, missing),
    }
}

impl Session {
    /// The consumer group commands; `None`: not one of them, or the persona has no groups.
    pub(super) fn group_cmd(&mut self, canon: &str, args: &[Bytes]) -> Option<Done> {
        let p = Arc::clone(&self.p);
        let spec = p.data_types.streams.as_ref()?;
        let g = spec.groups.as_deref()?;
        Some(match canon {
            "xgroup" => self.xgroup(spec, g, canon, args),
            "xinfo" => return self.xinfo(g, canon, args),
            "xreadgroup" => return self.xreadgroup(spec, g, canon, args),
            "xack" => self.xack(spec, canon, args),
            "xpending" => self.xpending(spec, g, canon, args),
            "xclaim" => self.xclaim(spec, g, canon, args),
            "xautoclaim" => self.xautoclaim(spec, g, canon, args),
            "xsetid" => self.xsetid(spec, g, canon, args),
            "xdelex" => self.delete_with_references(spec, g, canon, args, false),
            "xackdel" => self.delete_with_references(spec, g, canon, args, true),
            _ => return None,
        })
    }

    /// A refusal with `{arg}` and `{arg2}` given.
    fn gerr(&mut self, spec: &ReplySpec, canon: &str, args: &[Bytes], extra: &[&[u8]]) -> Done {
        let vars = ["arg", "arg2"]
            .iter()
            .zip(extra)
            .map(|(n, v)| (*n, raw_text(v)))
            .collect();
        Done::reply(self.err_with(spec, canon, args, vars))
    }

    fn kind(&mut self, e: KErr, canon: &str, args: &[Bytes]) -> Done {
        Done::reply(self.kerr(e, canon, args))
    }

    /// Changes the stream at `key` (`None`: no key). `grow` is what it may add; `f` answers
    /// with the bytes it added and removed, both 0 for a change that wakes nobody.
    fn stream_change<R>(
        &mut self,
        key: &[u8],
        grow: usize,
        f: impl FnOnce(Option<&mut Stream>) -> (R, usize, usize),
    ) -> Result<R, KErr> {
        let db = self.db;
        let r = self.view(|v| {
            v.own(db, key)?;
            v.update_slot(db, key, grow, |slot| match slot {
                None => {
                    let (r, ..) = f(None);
                    (Ok(r), 0, 0)
                }
                Some(Slot {
                    data: Stored::Stream(s),
                    ..
                }) => {
                    let (r, added, removed) = f(Some(s));
                    (Ok(r), added, removed)
                }
                Some(_) => (Err(KErr::WrongType), 0, 0),
            })
        });
        r.unwrap_or(Err(KErr::Full))
    }

    /// The group `name` of the stream at `key`, read; `Ok(None)`: no key or no group.
    fn group_peek<R>(
        &self,
        key: &[u8],
        name: &[u8],
        f: impl FnOnce(&Stream, &Group) -> R,
    ) -> Result<Option<R>, KErr> {
        self.speek(key, |s| s.and_then(|s| s.group(name).map(|g| f(s, g))))
    }

    /// Changes group `name` of the stream at `key`; `Ok(None)`: no key or no group.
    fn group_change<R>(
        &mut self,
        key: &[u8],
        name: &[u8],
        grow: usize,
        f: impl FnOnce(&mut Stream, &mut Group) -> (R, usize, usize),
    ) -> Result<Option<R>, KErr> {
        self.stream_change(key, grow, |s| {
            let Some(s) = s else {
                return (None, 0, 0);
            };
            let Some(i) = s.groups.iter().position(|g| g.name == name) else {
                return (None, 0, 0);
            };
            // Out of the stream while both are used.
            let Some(mut group) = s.groups.get_mut(i).map(std::mem::take) else {
                return (None, 0, 0);
            };
            let (r, added, removed) = f(s, &mut group);
            if let Some(slot) = s.groups.get_mut(i) {
                *slot = group;
            }
            (Some(r), added, removed)
        })
    }

    fn xgroup(&mut self, spec: &StreamSpec, g: &GroupSpec, canon: &str, args: &[Bytes]) -> Done {
        let sub = upper(arg(args, 1));
        if sub == "HELP" {
            return Done::reply(self.build(&g.xgroup_help, &[]));
        }
        let syntax = |me: &mut Self| me.gerr(&g.subcommand_syntax, canon, args, &[]);
        let (create, setid) = (sub == "CREATE", sub == "SETID");
        let (mut mkstream, mut entries_read) = (false, None);
        if create || setid {
            let mut i = 5;
            while i < args.len() {
                match upper(arg(args, i)).as_str() {
                    "MKSTREAM" if create => mkstream = true,
                    "ENTRIESREAD" if i + 1 < args.len() => {
                        let Some(n) = parse_int(arg(args, i + 1)) else {
                            return Done::reply(self.err(
                                &self.p.errors.not_integer.clone(),
                                canon,
                                args,
                            ));
                        };
                        if n < -1 {
                            return self.gerr(&g.entries_read_value, canon, args, &[]);
                        }
                        entries_read = u64::try_from(n).ok();
                        i += 1;
                    }
                    _ => return syntax(self),
                }
                i += 1;
            }
        }
        if args.len() < 4 {
            return syntax(self);
        }
        let key = arg(args, 2).to_vec();
        let name = Bytes::copy_from_slice(arg(args, 3));
        let found = match self.speek(&key, |s| s.map(|s| s.group(&name).is_some())) {
            Ok(f) => f,
            Err(e) => return self.kind(e, canon, args),
        };
        if !mkstream {
            let Some(has_group) = found else {
                return self.gerr(&g.needs_key, canon, args, &[]);
            };
            if !has_group && matches!(sub.as_str(), "SETID" | "CREATECONSUMER" | "DELCONSUMER") {
                return self.gerr(&g.nogroup_for_key, canon, args, &[&name, &key]);
            }
        }
        let now = self.now_ms();
        match sub.as_str() {
            "CREATE" | "SETID" => {
                let fits = if create {
                    (5..=8).contains(&args.len())
                } else {
                    args.len() == 5 || args.len() == 7
                };
                if !fits {
                    return syntax(self);
                }
                let given = arg(args, 4);
                let id = if given == b"$" {
                    None
                } else {
                    match StreamId::parse(given, 0) {
                        Some(id) => Some(id),
                        None => {
                            return Done::reply(self.err(&spec.id_invalid, canon, args));
                        }
                    }
                };
                if setid {
                    let r = self.group_change(&key, &name, 0, |s, group| {
                        group.last_id = id.unwrap_or(s.last_id);
                        group.entries_read = entries_read.map(|n| n.min(s.entries_added));
                        ((), 0, 0)
                    });
                    return match r {
                        Ok(_) => Done::reply(self.ok()),
                        Err(e) => self.kind(e, canon, args),
                    };
                }
                if found == Some(true) {
                    return self.gerr(&g.busygroup, canon, args, &[]);
                }
                let grow = name.len() + GROUP_BYTES;
                let db = self.db;
                let r = self.view(|v| {
                    v.update_slot(db, &key, grow, |slot| {
                        let mut new = Stream::default();
                        let fresh = slot.is_none();
                        let s = match slot {
                            None => &mut new,
                            Some(Slot {
                                data: Stored::Stream(s),
                                ..
                            }) => s,
                            Some(_) => return (Err(KErr::WrongType), 0, 0),
                        };
                        let group = Group::new(
                            name.clone(),
                            id.unwrap_or(s.last_id),
                            entries_read.map(|n| n.min(s.entries_added)),
                        );
                        s.groups.push(group);
                        if fresh {
                            *slot = Some(Slot {
                                data: Stored::Stream(new),
                                expire_at_ms: None,
                            });
                        }
                        (Ok(()), grow, 0)
                    })
                });
                match r.unwrap_or(Err(KErr::Full)) {
                    Ok(()) => Done::reply(self.ok()),
                    Err(e) => self.kind(e, canon, args),
                }
            }
            "DESTROY" if args.len() == 4 => {
                let r = self.stream_change(&key, 0, |s| {
                    let Some(s) = s else {
                        return (false, 0, 0);
                    };
                    let Some(i) = s.groups.iter().position(|x| x.name == name) else {
                        return (false, 0, 0);
                    };
                    let gone = s.groups.remove(i).size();
                    (true, 0, gone)
                });
                match r {
                    Ok(gone) => {
                        if !gone {
                            self.prop = Prop::Nothing;
                        }
                        Done::reply(count(usize::from(gone)))
                    }
                    Err(e) => self.kind(e, canon, args),
                }
            }
            "CREATECONSUMER" if args.len() == 5 => {
                let consumer = Bytes::copy_from_slice(arg(args, 4));
                let grow = consumer.len() + CONSUMER_BYTES;
                let r = self.group_change(&key, &name, grow, |_, group| {
                    let new = !group.consumers.contains_key(&consumer);
                    let added = if new {
                        group.touch_consumer(&consumer, now)
                    } else {
                        0
                    };
                    (new, added, 0)
                });
                match r {
                    Ok(new) => Done::reply(count(usize::from(new == Some(true)))),
                    Err(e) => self.kind(e, canon, args),
                }
            }
            "DELCONSUMER" if args.len() == 5 => {
                let consumer = arg(args, 4).to_vec();
                let r = self.group_change(&key, &name, 0, |_, group| {
                    let (n, freed) = group.delete_consumer(&consumer).unwrap_or((0, 0));
                    (n, 0, freed)
                });
                match r {
                    Ok(n) => Done::reply(count(n.unwrap_or(0))),
                    Err(e) => self.kind(e, canon, args),
                }
            }
            _ => syntax(self),
        }
    }

    /// The `XINFO` fields `list` names, each computed by `value`.
    fn info_fields(&self, list: &[InfoField], value: &dyn Fn(&str) -> Option<Value>) -> Value {
        let mut pairs = Vec::with_capacity(list.len());
        for field in list {
            let (name, v) = match field {
                InfoField::Computed(name) => (name, value(name).unwrap_or(Value::Null)),
                InfoField::Config { name, config } => {
                    let n = self
                        .config_value(config)
                        .and_then(|v| v.trim().parse().ok())
                        .unwrap_or(0);
                    (name, Value::Integer(n))
                }
                InfoField::Fixed { name, value } => match self.build(value, &[]) {
                    Reply::V(v) => (name, v),
                    Reply::Raw(_) => (name, Value::Null),
                },
            };
            pairs.push((Value::Bulk(Bytes::from(name.clone())), v));
        }
        if self.proto >= 3 {
            Value::Map(pairs)
        } else {
            Value::Array(pairs.into_iter().flat_map(|(k, v)| [k, v]).collect())
        }
    }

    /// `XINFO`; `None`: `HELP` is the table's and nothing here answers it.
    fn xinfo(&mut self, g: &GroupSpec, canon: &str, args: &[Bytes]) -> Option<Done> {
        let sub = upper(arg(args, 1));
        if sub == "HELP" {
            return Some(Done::reply(self.build(&g.xinfo_help, &[])));
        }
        if !matches!(sub.as_str(), "STREAM" | "GROUPS" | "CONSUMERS") || args.len() < 3 {
            return None;
        }
        let key = arg(args, 2).to_vec();
        match self.speek(&key, |s| s.is_some()) {
            Ok(true) => {}
            Ok(false) => {
                let p = Arc::clone(&self.p);
                return Some(Done::reply(self.err(&p.errors.no_such_key, canon, args)));
            }
            Err(e) => return Some(self.kind(e, canon, args)),
        }
        let now = self.now_ms();
        let max = self.p.limits.max_output_buffer;
        let reply = match sub.as_str() {
            "STREAM" => {
                let mut full = None;
                if args.len() > 3 {
                    if upper(arg(args, 3)) != "FULL" || !matches!(args.len(), 4 | 6) {
                        return Some(self.gerr(&g.subcommand_syntax, canon, args, &[]));
                    }
                    let mut n = Some(FULL_COUNT);
                    if args.len() == 6 {
                        if upper(arg(args, 4)) != "COUNT" {
                            return Some(self.gerr(&g.subcommand_syntax, canon, args, &[]));
                        }
                        let Some(c) = parse_int(arg(args, 5)) else {
                            let p = Arc::clone(&self.p);
                            return Some(Done::reply(self.err(&p.errors.not_integer, canon, args)));
                        };
                        n = match c {
                            0 => None,
                            c => Some(usize::try_from(c).unwrap_or(FULL_COUNT)),
                        };
                    }
                    full = Some(n.unwrap_or(usize::MAX));
                }
                self.speek(&key, |s| s.map(|s| self.stream_info(g, s, full, max)))
            }
            "GROUPS" if args.len() == 3 => self.speek(&key, |s| {
                s.map(|s| {
                    let mut groups: Vec<&Group> = s.groups.iter().collect();
                    groups.sort_by(|a, b| a.name.cmp(&b.name));
                    Value::Array(
                        groups
                            .into_iter()
                            .map(|group| self.group_info(g, s, group))
                            .collect(),
                    )
                })
            }),
            "CONSUMERS" if args.len() == 4 => {
                let name = arg(args, 3).to_vec();
                let found = self.group_peek(&key, &name, |_, group| {
                    Value::Array(
                        group
                            .consumers
                            .iter()
                            .map(|(consumer, c)| {
                                self.info_fields(&g.info.consumer, &|field| match field {
                                    "name" => Some(bulk(consumer)),
                                    "pending" => Some(length(c.pending.len())),
                                    "idle" => Some(number(now.saturating_sub(c.seen_ms))),
                                    "inactive" => {
                                        Some(c.active_ms.map_or(Value::Integer(-1), |t| {
                                            number(now.saturating_sub(t))
                                        }))
                                    }
                                    _ => None,
                                })
                            })
                            .collect(),
                    )
                });
                if matches!(found, Ok(None)) {
                    return Some(self.gerr(&g.nogroup_for_key, canon, args, &[&name, &key]));
                }
                found
            }
            _ => return None,
        };
        Some(match reply {
            Ok(Some(v)) => Done::reply(Reply::V(v)),
            Ok(None) => {
                let p = Arc::clone(&self.p);
                Done::reply(self.err(&p.errors.no_such_key, canon, args))
            }
            Err(e) => self.kind(e, canon, args),
        })
    }

    /// One group of `XINFO GROUPS`.
    fn group_info(&self, g: &GroupSpec, s: &Stream, group: &Group) -> Value {
        self.info_fields(&g.info.group, &|field| match field {
            "name" => Some(bulk(&group.name)),
            "consumers" => Some(length(group.consumers.len())),
            "pending" => Some(length(group.pending.len())),
            "last-delivered-id" => Some(id_value(group.last_id)),
            "entries-read" => Some(group.entries_read.map_or(Value::NullBulk, number)),
            "lag" => Some(s.lag(group).map_or(Value::NullBulk, Value::Integer)),
            "pel-count" => Some(length(group.pending.len())),
            _ => None,
        })
    }

    /// `XINFO STREAM`; `full`: the `COUNT` of `FULL`.
    fn stream_info(&self, g: &GroupSpec, s: &Stream, full: Option<usize>, max: usize) -> Value {
        let (keys, nodes) = s.radix();
        let ends = |last: bool| {
            let mut it = s.entries.iter();
            let e = if last { it.next_back() } else { it.next() };
            e.map_or(Value::NullBulk, |(id, f)| entry(*id, f))
        };
        let list = if full.is_some() {
            &g.info.full
        } else {
            &g.info.stream
        };
        self.info_fields(list, &|field| match field {
            "length" => Some(length(s.len())),
            "radix-tree-keys" => Some(length(keys)),
            "radix-tree-nodes" => Some(length(nodes)),
            "last-generated-id" => Some(id_value(s.last_id)),
            "max-deleted-entry-id" => Some(id_value(s.max_deleted)),
            "entries-added" => Some(number(s.entries_added)),
            "recorded-first-entry-id" => Some(id_value(s.first_id())),
            "first-entry" => Some(ends(false)),
            "last-entry" => Some(ends(true)),
            "entries" => {
                let mut held = 0usize;
                let mut out = Vec::new();
                for (id, f) in s.entries.iter().take(full.unwrap_or(0)) {
                    let e = entry(*id, f);
                    held = held.saturating_add(e.payload_len());
                    out.push(e);
                    // The reply is refused past the limit: copy nothing more for it.
                    if held > max {
                        break;
                    }
                }
                Some(Value::Array(out))
            }
            "groups" => Some(match full {
                None => length(s.groups.len()),
                Some(n) => {
                    let mut groups: Vec<&Group> = s.groups.iter().collect();
                    groups.sort_by(|a, b| a.name.cmp(&b.name));
                    let mut held = 0usize;
                    let mut out = Vec::new();
                    for group in groups {
                        let v = self.full_group(g, s, group, n);
                        held = held.saturating_add(v.payload_len());
                        out.push(v);
                        if held > max {
                            break;
                        }
                    }
                    Value::Array(out)
                }
            }),
            _ => None,
        })
    }

    /// One group of `XINFO STREAM ... FULL`.
    fn full_group(&self, g: &GroupSpec, s: &Stream, group: &Group, n: usize) -> Value {
        self.info_fields(&g.info.full_group, &|field| match field {
            "name" => Some(bulk(&group.name)),
            "last-delivered-id" => Some(id_value(group.last_id)),
            "entries-read" => Some(group.entries_read.map_or(Value::NullBulk, number)),
            "lag" => Some(s.lag(group).map_or(Value::NullBulk, Value::Integer)),
            "pel-count" => Some(length(group.pending.len())),
            "pending" => Some(Value::Array(
                group
                    .pending
                    .iter()
                    .take(n)
                    .map(|(id, p)| {
                        Value::Array(vec![
                            id_value(*id),
                            bulk(&p.consumer),
                            number(p.delivered_ms),
                            number(p.count),
                        ])
                    })
                    .collect(),
            )),
            "consumers" => Some(Value::Array(
                group
                    .consumers
                    .iter()
                    .map(|(name, c)| {
                        self.info_fields(&g.info.full_consumer, &|field| match field {
                            "name" => Some(bulk(name)),
                            "seen-time" => Some(number(c.seen_ms)),
                            "active-time" => Some(c.active_ms.map_or(Value::Integer(-1), number)),
                            "pel-count" => Some(length(c.pending.len())),
                            "pending" => Some(Value::Array(
                                c.pending
                                    .iter()
                                    .take(n)
                                    .filter_map(|id| group.pending.get(id).map(|p| (id, p)))
                                    .map(|(id, p)| {
                                        Value::Array(vec![
                                            id_value(*id),
                                            number(p.delivered_ms),
                                            number(p.count),
                                        ])
                                    })
                                    .collect(),
                            )),
                            _ => None,
                        })
                    })
                    .collect(),
            )),
            _ => None,
        })
    }

    fn xack(&mut self, spec: &StreamSpec, canon: &str, args: &[Bytes]) -> Done {
        let key = arg(args, 1).to_vec();
        let name = arg(args, 2).to_vec();
        match self.group_peek(&key, &name, |_, _| ()) {
            Ok(Some(())) => {}
            Ok(None) => {
                self.prop = Prop::Nothing;
                return Done::reply(count(0));
            }
            Err(e) => return self.kind(e, canon, args),
        }
        let mut ids = Vec::new();
        for a in args.get(3..).unwrap_or(&[]) {
            let Some(id) = StreamId::parse(a, 0) else {
                return Done::reply(self.err(&spec.id_invalid, canon, args));
            };
            ids.push(id);
        }
        let r = self.group_change(&key, &name, 0, |_, group| {
            let n = ids.iter().filter(|id| group.drop_pending(**id)).count();
            (n, 0, n.saturating_mul(PENDING_BYTES))
        });
        match r {
            Ok(n) => {
                let n = n.unwrap_or(0);
                if n == 0 {
                    self.prop = Prop::Nothing;
                }
                Done::reply(count(n))
            }
            Err(e) => self.kind(e, canon, args),
        }
    }

    /// `XPENDING key group [[IDLE min] start end count [consumer]]`.
    fn xpending(&mut self, spec: &StreamSpec, g: &GroupSpec, canon: &str, args: &[Bytes]) -> Done {
        let p = Arc::clone(&self.p);
        let summary = args.len() == 3;
        if !summary && !(6..=9).contains(&args.len()) {
            return Done::reply(self.err(&p.errors.syntax, canon, args));
        }
        let key = arg(args, 1).to_vec();
        let name = arg(args, 2).to_vec();
        let mut extended = None;
        if !summary {
            let mut at = 3;
            let mut min_idle = 0;
            if upper(arg(args, 3)) == "IDLE" {
                let Some(n) = parse_int(arg(args, 4)) else {
                    return Done::reply(self.err(&p.errors.not_integer, canon, args));
                };
                if args.len() < 8 {
                    return Done::reply(self.err(&p.errors.syntax, canon, args));
                }
                min_idle = u64::try_from(n).unwrap_or(0);
                at = 5;
            }
            let Some(limit) = parse_int(arg(args, at + 2)) else {
                return Done::reply(self.err(&p.errors.not_integer, canon, args));
            };
            let limit = usize::try_from(limit).unwrap_or(0);
            let mut range = [StreamId::MIN; 2];
            for (i, slot) in range.iter_mut().enumerate() {
                let text = arg(args, at + i);
                let start = i == 0;
                let Some(id) = interval(text, start) else {
                    // An exclusive bound with nothing beyond it has its own refusal.
                    let missing = if start { 0 } else { u64::MAX };
                    if let Some(c) = p.data_types.core.as_deref()
                        && text
                            .strip_prefix(b"(")
                            .is_some_and(|r| StreamId::parse(r, missing).is_some())
                    {
                        let spec = if start {
                            &c.invalid_start_interval
                        } else {
                            &c.invalid_end_interval
                        };
                        return Done::reply(self.err(spec, canon, args));
                    }
                    return Done::reply(self.err(&spec.id_invalid, canon, args));
                };
                *slot = id;
            }
            let consumer = args.get(at + 3).cloned();
            extended = Some((min_idle, range, limit, consumer));
        }
        let now = self.now_ms();
        let max = p.limits.max_output_buffer;
        let found = self.group_peek(&key, &name, |_, group| match &extended {
            None => summary_of(group),
            Some((min_idle, [start, end], limit, consumer)) => {
                let mut out = Vec::new();
                if start <= end {
                    let mine = consumer.as_ref().map(|c| group.consumers.get(c));
                    let ids: Box<dyn Iterator<Item = StreamId> + '_> = match mine {
                        None => Box::new(group.pending.range(*start..=*end).map(|(id, _)| *id)),
                        Some(Some(c)) => Box::new(c.pending.range(*start..=*end).copied()),
                        Some(None) => Box::new(std::iter::empty()),
                    };
                    let mut held = 0usize;
                    for id in ids {
                        if out.len() >= *limit || held > max {
                            break;
                        }
                        let Some(e) = group.pending.get(&id) else {
                            continue;
                        };
                        let idle = now.saturating_sub(e.delivered_ms);
                        if idle < *min_idle {
                            continue;
                        }
                        held = held.saturating_add(e.consumer.len() + 64);
                        out.push(Value::Array(vec![
                            id_value(id),
                            bulk(&e.consumer),
                            number(idle),
                            number(e.count),
                        ]));
                    }
                }
                Value::Array(out)
            }
        });
        match found {
            Ok(Some(v)) => Done::reply(Reply::V(v)),
            Ok(None) => self.gerr(&g.nogroup, canon, args, &[&key, &name]),
            Err(e) => self.kind(e, canon, args),
        }
    }

    /// `XCLAIM key group consumer min-idle-time id [id ...] [options]`.
    #[allow(clippy::too_many_lines)]
    fn xclaim(&mut self, spec: &StreamSpec, g: &GroupSpec, canon: &str, args: &[Bytes]) -> Done {
        let p = Arc::clone(&self.p);
        let key = arg(args, 1).to_vec();
        let name = arg(args, 2).to_vec();
        match self.group_peek(&key, &name, |_, _| ()) {
            Ok(Some(())) => {}
            Ok(None) => return self.gerr(&g.nogroup, canon, args, &[&key, &name]),
            Err(e) => return self.kind(e, canon, args),
        }
        let consumer = Bytes::copy_from_slice(arg(args, 3));
        let Some(min_idle) = parse_int(arg(args, 4)) else {
            return self.gerr(&g.xclaim_min_idle, canon, args, &[]);
        };
        let min_idle = u64::try_from(min_idle).unwrap_or(0);
        let mut ids = Vec::new();
        let mut i = 5;
        while let Some(id) = args.get(i).and_then(|a| StreamId::parse(a, 0)) {
            ids.push(id);
            i += 1;
        }
        let now = self.now_ms();
        let (mut force, mut justid) = (false, false);
        let (mut retry, mut last_id, mut time) = (None, None, None);
        while i < args.len() {
            let word = upper(arg(args, i));
            let value = args.get(i + 1);
            match (word.as_str(), value) {
                ("FORCE", _) => force = true,
                ("JUSTID", _) => justid = true,
                ("IDLE" | "TIME" | "RETRYCOUNT", Some(v)) => {
                    let Some(n) = parse_int(v) else {
                        let spec = match word.as_str() {
                            "IDLE" => &g.xclaim_idle,
                            "TIME" => &g.xclaim_time,
                            _ => &g.xclaim_retrycount,
                        };
                        return self.gerr(spec, canon, args, &[]);
                    };
                    let now_signed = i64::try_from(now).unwrap_or(i64::MAX);
                    match word.as_str() {
                        "IDLE" => time = Some(now_signed.saturating_sub(n)),
                        "TIME" => time = Some(n),
                        _ => retry = u64::try_from(n).ok(),
                    }
                    i += 1;
                }
                ("LASTID", Some(v)) => {
                    let Some(id) = StreamId::parse(v, 0) else {
                        return Done::reply(self.err(&spec.id_invalid, canon, args));
                    };
                    last_id = Some(id);
                    i += 1;
                }
                _ => return self.gerr(&g.xclaim_option, canon, args, &[arg(args, i)]),
            }
            i += 1;
        }
        // A time before 1970 or after now is now.
        let delivered = time
            .and_then(|t| u64::try_from(t).ok())
            .filter(|t| *t <= now)
            .unwrap_or(now);
        let max = p.limits.max_output_buffer;
        let grow = consumer.len() + CONSUMER_BYTES + ids.len().saturating_mul(PENDING_BYTES);
        let r = self.group_change(&key, &name, grow, |s, group| {
            if let Some(id) = last_id {
                group.last_id = group.last_id.max(id);
            }
            let mut added = group.touch_consumer(&consumer, now);
            let mut removed = 0usize;
            let mut out = Vec::new();
            let mut held = 0usize;
            let mut claimed = false;
            for &id in &ids {
                if held > max {
                    break;
                }
                let held_before = group.pending.get(&id).map(|e| (e.delivered_ms, e.count));
                let Some(fields) = s.entries.get(&id) else {
                    if group.drop_pending(id) {
                        removed += PENDING_BYTES;
                    }
                    continue;
                };
                let count = match held_before {
                    None if !force => continue,
                    None => 1,
                    Some((at, count)) => {
                        if min_idle > 0 && now.saturating_sub(at) < min_idle {
                            continue;
                        }
                        count
                    }
                };
                let count = match retry {
                    Some(n) => n,
                    None if justid => count,
                    None => count.saturating_add(1),
                };
                added = added.saturating_add(group.assign(id, &consumer, delivered, count));
                claimed = true;
                let item = if justid {
                    id_value(id)
                } else {
                    entry(id, fields)
                };
                held = held.saturating_add(item.payload_len());
                out.push(item);
            }
            if claimed && let Some(c) = group.consumers.get_mut(&consumer) {
                c.active_ms = Some(now);
            }
            (Value::Array(out), added, removed)
        });
        match r {
            Ok(Some(v)) => Done::reply(Reply::V(v)),
            Ok(None) => self.gerr(&g.nogroup, canon, args, &[&key, &name]),
            Err(e) => self.kind(e, canon, args),
        }
    }

    /// `XAUTOCLAIM key group consumer min-idle-time start [COUNT count] [JUSTID]`.
    fn xautoclaim(
        &mut self,
        spec: &StreamSpec,
        g: &GroupSpec,
        canon: &str,
        args: &[Bytes],
    ) -> Done {
        let p = Arc::clone(&self.p);
        let Some(min_idle) = parse_int(arg(args, 4)) else {
            return self.gerr(&g.xautoclaim_min_idle, canon, args, &[]);
        };
        let min_idle = u64::try_from(min_idle).unwrap_or(0);
        let Some(start) = interval(arg(args, 5), true) else {
            return Done::reply(self.err(&spec.id_invalid, canon, args));
        };
        let mut limit = AUTOCLAIM_COUNT;
        let mut justid = false;
        let mut i = 6;
        while i < args.len() {
            match upper(arg(args, i)).as_str() {
                "COUNT" if i + 1 < args.len() => {
                    let Some(n) =
                        parse_int(arg(args, i + 1)).filter(|n| (1..=AUTOCLAIM_MAX).contains(n))
                    else {
                        return self.gerr(&g.xautoclaim_count, canon, args, &[]);
                    };
                    limit = n;
                    i += 1;
                }
                "JUSTID" => justid = true,
                _ => return Done::reply(self.err(&p.errors.syntax, canon, args)),
            }
            i += 1;
        }
        let key = arg(args, 1).to_vec();
        let name = arg(args, 2).to_vec();
        let consumer = Bytes::copy_from_slice(arg(args, 3));
        let now = self.now_ms();
        let max = p.limits.max_output_buffer;
        let grow = consumer.len() + CONSUMER_BYTES;
        let r = self.group_change(&key, &name, grow, |s, group| {
            let added = group.touch_consumer(&consumer, now);
            let mut removed = 0usize;
            let mut attempts =
                usize::try_from(limit.saturating_mul(AUTOCLAIM_ATTEMPTS)).unwrap_or(usize::MAX);
            let mut left = usize::try_from(limit).unwrap_or(usize::MAX);
            let (mut out, mut deleted) = (Vec::new(), Vec::new());
            let mut held = 0usize;
            let mut at = Some(start);
            let mut claimed = false;
            while attempts > 0 && left > 0 && held <= max {
                let Some(id) = at.and_then(|a| group.pending.range(a..).next().map(|(id, _)| *id))
                else {
                    break;
                };
                attempts -= 1;
                at = id.next();
                let Some(fields) = s.entries.get(&id) else {
                    if group.drop_pending(id) {
                        removed += PENDING_BYTES;
                    }
                    deleted.push(id_value(id));
                    left -= 1;
                    continue;
                };
                let Some((then, count)) = group.pending.get(&id).map(|e| (e.delivered_ms, e.count))
                else {
                    continue;
                };
                if min_idle > 0 && now.saturating_sub(then) < min_idle {
                    continue;
                }
                let count = if justid {
                    count
                } else {
                    count.saturating_add(1)
                };
                group.assign(id, &consumer, now, count);
                claimed = true;
                let item = if justid {
                    id_value(id)
                } else {
                    entry(id, fields)
                };
                held = held.saturating_add(item.payload_len());
                out.push(item);
                left -= 1;
            }
            let next = at
                .and_then(|a| group.pending.range(a..).next().map(|(id, _)| *id))
                .unwrap_or(StreamId::MIN);
            if claimed && let Some(c) = group.consumers.get_mut(&consumer) {
                c.active_ms = Some(now);
            }
            let reply = Value::Array(vec![
                id_value(next),
                Value::Array(out),
                Value::Array(deleted),
            ]);
            (reply, added, removed)
        });
        match r {
            Ok(Some(v)) => Done::reply(Reply::V(v)),
            Ok(None) => self.gerr(&g.nogroup, canon, args, &[&key, &name]),
            Err(e) => self.kind(e, canon, args),
        }
    }

    /// `XSETID key last-id [ENTRIESADDED n] [MAXDELETEDID id]`.
    fn xsetid(&mut self, spec: &StreamSpec, g: &GroupSpec, canon: &str, args: &[Bytes]) -> Done {
        let p = Arc::clone(&self.p);
        let Some(id) = StreamId::parse(arg(args, 2), 0) else {
            return Done::reply(self.err(&spec.id_invalid, canon, args));
        };
        let (mut added, mut deleted) = (None, StreamId::MIN);
        let mut i = 3;
        while i < args.len() {
            match upper(arg(args, i)).as_str() {
                "ENTRIESADDED" if i + 1 < args.len() => {
                    let Some(n) = parse_int(arg(args, i + 1)) else {
                        return Done::reply(self.err(&p.errors.not_integer, canon, args));
                    };
                    let Ok(n) = u64::try_from(n) else {
                        return self.gerr(&g.xsetid_entries_negative, canon, args, &[]);
                    };
                    added = Some(n);
                }
                "MAXDELETEDID" if i + 1 < args.len() => {
                    let Some(d) = StreamId::parse(arg(args, i + 1), 0) else {
                        return Done::reply(self.err(&spec.id_invalid, canon, args));
                    };
                    deleted = d;
                }
                _ => return Done::reply(self.err(&p.errors.syntax, canon, args)),
            }
            i += 2;
        }
        // Said before the key is looked at.
        if id < deleted {
            return self.gerr(&g.xsetid_below_given, canon, args, &[]);
        }
        let key = arg(args, 1).to_vec();
        let r = self.stream_change(&key, 0, |s| {
            let Some(s) = s else {
                return (Some(&p.errors.no_such_key), 0, 0);
            };
            let top = s.entries.keys().next_back().copied();
            let refused = if id < s.max_deleted {
                Some(&g.xsetid_below_deleted)
            } else if top.is_some_and(|t| id < t) {
                Some(&g.xsetid_below_top)
            } else if added.is_some_and(|n| n < u64::try_from(s.len()).unwrap_or(u64::MAX)) {
                Some(&g.xsetid_entries_length)
            } else {
                None
            };
            if refused.is_none() {
                s.last_id = id;
                if let Some(n) = added {
                    s.entries_added = n;
                    // No group has read more than was ever added.
                    for group in &mut s.groups {
                        group.entries_read = group.entries_read.map(|read| read.min(n));
                    }
                }
                if deleted != StreamId::MIN {
                    s.max_deleted = deleted;
                }
            }
            (refused, 0, 0)
        });
        match r {
            Ok(None) => Done::reply(self.ok()),
            Ok(Some(refused)) => Done::reply(self.err(refused, canon, args)),
            Err(e) => self.kind(e, canon, args),
        }
    }

    /// `XDELEX` and `XACKDEL` (`ack`): each identifier answers 1 (gone), -1 (not there, or
    /// not pending) or 2 (kept, a group still needs it).
    fn delete_with_references(
        &mut self,
        spec: &StreamSpec,
        g: &GroupSpec,
        canon: &str,
        args: &[Bytes],
        ack: bool,
    ) -> Done {
        let p = Arc::clone(&self.p);
        let key = arg(args, 1).to_vec();
        let name = ack.then(|| arg(args, 2).to_vec());
        // The key is looked at before the options: its type, then whether it (and the
        // group) exist at all, in which case no identifier is read.
        let there = match self.speek(&key, |s| {
            s.is_some_and(|s| {
                name.as_ref()
                    .is_none_or(|n| s.groups.iter().any(|x| x.name == n.as_slice()))
            })
        }) {
            Ok(there) => there,
            Err(e) => return self.kind(e, canon, args),
        };
        let mut policy = None;
        let mut found = None;
        let mut i = if ack { 3 } else { 2 };
        // `IDS` may stand anywhere among the policy, and again: the last one counts.
        while i < args.len() {
            let word = upper(arg(args, i));
            if word == "IDS" && i + 1 < args.len() {
                let Some(n) = parse_int(arg(args, i + 1)).filter(|n| *n > 0) else {
                    return self.gerr(&g.numids_positive, canon, args, &[]);
                };
                let n = usize::try_from(n).unwrap_or(usize::MAX);
                if n > args.len() - (i + 2) {
                    return self.gerr(&g.numids_mismatch, canon, args, &[]);
                }
                found = Some((i + 2, n));
                i += 2 + n;
            } else if policy.is_none() && ref_policy(&word).is_some() {
                policy = ref_policy(&word);
                i += 1;
            } else {
                return Done::reply(self.err(&p.errors.syntax, canon, args));
            }
        }
        let Some((start, n)) = found else {
            return Done::reply(self.err(&p.errors.syntax, canon, args));
        };
        let replies = |out: Vec<i64>| {
            Done::reply(Reply::V(Value::Array(
                out.into_iter().map(Value::Integer).collect(),
            )))
        };
        if !there {
            return replies(vec![-1; n]);
        }
        let mut ids = Vec::with_capacity(n);
        for a in args.iter().skip(start).take(n) {
            let Some(id) = StreamId::parse(a, 0) else {
                return Done::reply(self.err(&spec.id_invalid, canon, args));
            };
            ids.push(id);
        }
        let policy = policy.unwrap_or_default();
        let r = self.stream_change(&key, 0, |s| {
            let mut removed = 0usize;
            let Some(s) = s else {
                return (vec![-1i64; ids.len()], 0, 0);
            };
            let group = name
                .as_ref()
                .map(|n| s.groups.iter().position(|x| x.name == n.as_slice()));
            let out = ids
                .iter()
                .map(|&id| {
                    if let Some(group) = group {
                        let acked = group
                            .and_then(|i| s.groups.get_mut(i))
                            .is_some_and(|x| x.drop_pending(id));
                        if !acked {
                            return -1;
                        }
                        removed += PENDING_BYTES;
                    }
                    // References go, and hold an entry, whether it is still there or not.
                    if policy == RefPolicy::Delete {
                        removed += s.drop_references(id);
                    }
                    if policy == RefPolicy::Acked && s.referenced(id) {
                        return 2;
                    }
                    if !s.entries.contains_key(&id) {
                        return if ack { 1 } else { -1 };
                    }
                    removed += s.remove(id).unwrap_or(0);
                    1
                })
                .collect();
            (out, 0, removed)
        });
        match r {
            Ok(out) => replies(out),
            Err(e) => self.kind(e, canon, args),
        }
    }

    /// `XREADGROUP`; `None`: `BLOCK` without `data_types.blocking` (the miss answers).
    fn xreadgroup(
        &mut self,
        spec: &StreamSpec,
        g: &GroupSpec,
        canon: &str,
        args: &[Bytes],
    ) -> Option<Done> {
        let p = Arc::clone(&self.p);
        let (mut limit, mut block, mut claim) = (None, None, None);
        let (mut group, mut noack, mut streams_at) = (None, false, None);
        let mut i = 1;
        while i < args.len() {
            let more = args.len() - i - 1;
            match upper(arg(args, i)).as_str() {
                "BLOCK" if more > 0 => {
                    let b = p.data_types.blocking.as_ref()?;
                    let Some(ms) = parse_int(arg(args, i + 1)) else {
                        return Some(Done::reply(self.err(&b.xread_timeout_invalid, canon, args)));
                    };
                    let Ok(ms) = u64::try_from(ms) else {
                        return Some(Done::reply(self.err(&b.timeout_negative, canon, args)));
                    };
                    block = Some(ms);
                    i += 1;
                }
                "COUNT" if more > 0 => {
                    let Some(n) = parse_int(arg(args, i + 1)) else {
                        return Some(Done::reply(self.err(&p.errors.not_integer, canon, args)));
                    };
                    limit = usize::try_from(n).ok().filter(|&n| n > 0);
                    i += 1;
                }
                "STREAMS" if more > 0 => {
                    if !more.is_multiple_of(2) {
                        return Some(self.gerr(&g.unbalanced, canon, args, &[]));
                    }
                    streams_at = Some(i + 1);
                    break;
                }
                "GROUP" if more >= 2 => {
                    group = Some((
                        Bytes::copy_from_slice(arg(args, i + 1)),
                        Bytes::copy_from_slice(arg(args, i + 2)),
                    ));
                    i += 2;
                }
                "CLAIM" if more > 0 => {
                    let Some(ms) = parse_int(arg(args, i + 1)) else {
                        return Some(self.gerr(&g.claim_not_integer, canon, args, &[]));
                    };
                    let Ok(ms) = u64::try_from(ms) else {
                        return Some(self.gerr(&g.claim_negative, canon, args, &[]));
                    };
                    claim = Some(ms);
                    i += 1;
                }
                "NOACK" => noack = true,
                _ => return Some(Done::reply(self.err(&p.errors.syntax, canon, args))),
            }
            i += 1;
        }
        let Some(at) = streams_at else {
            return Some(Done::reply(self.err(&p.errors.syntax, canon, args)));
        };
        let Some((name, consumer)) = group else {
            return Some(self.gerr(&g.missing_group, canon, args, &[]));
        };
        let rest = args.get(at..).unwrap_or(&[]);
        let half = rest.len() / 2;
        let mut streams = Vec::with_capacity(half);
        for (key, id) in rest.iter().take(half).zip(rest.iter().skip(half)) {
            match self.group_peek(key, &name, |_, _| ()) {
                Ok(Some(())) => {}
                Ok(None) => return Some(self.gerr(&g.nogroup_read, canon, args, &[key, &name])),
                Err(e) => return Some(self.kind(e, canon, args)),
            }
            let from = match &id[..] {
                b">" => None,
                b"$" => return Some(self.gerr(&g.dollar_meaningless, canon, args, &[])),
                b"+" => return Some(self.gerr(&g.plus_meaningless, canon, args, &[])),
                other => match StreamId::parse(other, 0) {
                    Some(id) => Some(id),
                    None => return Some(Done::reply(self.err(&spec.id_invalid, canon, args))),
                },
            };
            streams.push((key.clone(), from));
        }
        let read = GroupRead {
            group: name,
            consumer,
            limit,
            noack,
            claim,
        };
        Some(match self.group_read(&read, &streams) {
            Err(e) => self.read_error(g, e, &read.group, canon, args),
            Ok(Some(v)) => Done::reply(Reply::V(v)),
            Ok(None) => match block {
                Some(ms) => {
                    let keys = streams.into_iter().map(|(k, _)| k).collect();
                    self.block(
                        BlockOp::XReadGroup {
                            keys,
                            read: Box::new(read),
                        },
                        (ms > 0).then_some(ms),
                        args,
                    )
                }
                None => Done::reply(Reply::V(Value::NullArray)),
            },
        })
    }

    pub(super) fn read_error(
        &mut self,
        g: &GroupSpec,
        e: ReadError,
        group: &[u8],
        canon: &str,
        args: &[Bytes],
    ) -> Done {
        match e {
            ReadError::Kind(e) => self.kind(e, canon, args),
            ReadError::NoGroup(key) => self.gerr(&g.nogroup_read, canon, args, &[&key, group]),
        }
    }

    /// What `XREADGROUP` gives from `streams`; `None`: nothing for any of them.
    pub(super) fn group_read(
        &mut self,
        read: &GroupRead,
        streams: &[(Bytes, ReadFrom)],
    ) -> Result<Option<Value>, ReadError> {
        let now = self.now_ms();
        let max = self.p.limits.max_output_buffer;
        let limit = read.limit.unwrap_or(usize::MAX);
        let mut out = Vec::new();
        let mut held = 0usize;
        for (key, from) in streams {
            if held > max {
                break;
            }
            // Room for the pending entries this may add.
            let wanted = self
                .group_peek(key, &read.group, |s, g| match (from, read.noack) {
                    (None, false) => {
                        let new = g
                            .last_id
                            .next()
                            .map_or(0, |a| s.entries.range(a..).take(limit).count());
                        new.saturating_mul(PENDING_BYTES)
                    }
                    _ => 0,
                })?
                .unwrap_or(0);
            let grow = wanted + read.consumer.len() + CONSUMER_BYTES;
            let got = self.group_change(key, &read.group, grow, |s, group| {
                let mut added = group.touch_consumer(&read.consumer, now);
                let mut removed = 0usize;
                let mut entries = Vec::new();
                let Some(after) = from else {
                    let mut gave = false;
                    let mut bytes = 0usize;
                    let claiming = read.claim.is_some();
                    if let Some(min) = read.claim {
                        let mut due: Vec<(u64, StreamId)> = group
                            .pending
                            .iter()
                            .filter(|(_, e)| now.saturating_sub(e.delivered_ms) >= min)
                            .map(|(id, e)| (e.delivered_ms, *id))
                            .collect();
                        due.sort_unstable();
                        for (then, id) in due {
                            if entries.len() >= limit || bytes > max {
                                break;
                            }
                            let Some(fields) = s.entries.get(&id) else {
                                if group.drop_pending(id) {
                                    removed += PENDING_BYTES;
                                }
                                continue;
                            };
                            let before = group.pending.get(&id).map_or(0, |e| e.count);
                            let item = Value::Array(vec![
                                id_value(id),
                                field_list(fields),
                                number(now.saturating_sub(then)),
                                number(before),
                            ]);
                            bytes = bytes.saturating_add(item.payload_len());
                            entries.push(item);
                            added +=
                                group.assign(id, &read.consumer, now, before.saturating_add(1));
                            gave = true;
                        }
                    }
                    if let Some(first) = group.last_id.next() {
                        for (&id, fields) in s.entries.range(first..) {
                            if entries.len() >= limit || bytes > max {
                                break;
                            }
                            let mut item = vec![id_value(id), field_list(fields)];
                            if claiming {
                                item.extend([Value::Integer(0), Value::Integer(0)]);
                            }
                            let item = Value::Array(item);
                            bytes = bytes.saturating_add(item.payload_len());
                            entries.push(item);
                            s.advance(group, id);
                            if !read.noack {
                                added += group.assign(id, &read.consumer, now, 1);
                                gave = true;
                            }
                        }
                    }
                    if gave && let Some(c) = group.consumers.get_mut(&read.consumer) {
                        c.active_ms = Some(now);
                    }
                    let entries = (!entries.is_empty()).then_some(entries);
                    return (entries, added, removed);
                };
                // The consumer's own pending entries after `after`, given once more.
                let ids: Vec<StreamId> = after
                    .next()
                    .and_then(|a| {
                        group
                            .consumers
                            .get(&read.consumer)
                            .map(|c| c.pending.range(a..).take(limit).copied().collect())
                    })
                    .unwrap_or_default();
                let mut bytes = 0usize;
                for id in ids {
                    if bytes > max {
                        break;
                    }
                    let item = match s.entries.get(&id) {
                        Some(fields) => {
                            if let Some(e) = group.pending.get_mut(&id) {
                                e.delivered_ms = now;
                                e.count = e.count.saturating_add(1);
                            }
                            entry(id, fields)
                        }
                        None => Value::Array(vec![id_value(id), Value::NullArray]),
                    };
                    bytes = bytes.saturating_add(item.payload_len());
                    entries.push(item);
                }
                (Some(entries), added, removed)
            })?;
            // A group that went while the command waited is the caller's to refuse.
            let Some(entries) = got else {
                return Err(ReadError::NoGroup(key.clone()));
            };
            if let Some(entries) = entries {
                let entries = Value::Array(entries);
                held = held.saturating_add(entries.payload_len());
                out.push((Value::Bulk(key.clone()), entries));
            }
        }
        if out.is_empty() {
            return Ok(None);
        }
        Ok(Some(if self.proto >= 3 {
            Value::Map(out)
        } else {
            Value::Array(
                out.into_iter()
                    .map(|(k, v)| Value::Array(vec![k, v]))
                    .collect(),
            )
        }))
    }
}

/// The summary form of `XPENDING`.
fn summary_of(group: &Group) -> Value {
    let ends = [
        group.pending.keys().next(),
        group.pending.keys().next_back(),
    ]
    .map(|id| id.map_or(Value::NullBulk, |id| id_value(*id)));
    let holders: Vec<Value> = group
        .consumers
        .iter()
        .filter(|(_, c)| !c.pending.is_empty())
        .map(|(name, c)| {
            Value::Array(vec![
                bulk(name),
                Value::Bulk(Bytes::from(c.pending.len().to_string())),
            ])
        })
        .collect();
    let holders = if holders.is_empty() {
        Value::NullArray
    } else {
        Value::Array(holders)
    };
    let [first, last] = ends;
    Value::Array(vec![length(group.pending.len()), first, last, holders])
}

/// `KEEPREF`, `DELREF` or `ACKED`.
pub(super) fn ref_policy(word: &str) -> Option<RefPolicy> {
    Some(match word {
        "KEEPREF" => RefPolicy::Keep,
        "DELREF" => RefPolicy::Delete,
        "ACKED" => RefPolicy::Acked,
        _ => return None,
    })
}
