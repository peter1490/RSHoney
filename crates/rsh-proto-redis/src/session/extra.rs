//! The set, string, key and hash iteration commands (`data_types.sets`, `key_commands`,
//! `hash_commands`), with the replies and the replication stream Redis 8.12.2 sent
//! (`captured-redis-8.12.2/s9`). Work is bounded by the keyspace limits and by
//! `limits.max_output_buffer`.

use std::collections::{HashSet, VecDeque};

use bytes::Bytes;

use super::server::Prop;
use super::{Done, KErr, Reply, Session, arg, bulk, count, int, null, parse_int, upper};
use crate::data_types::{HashCommandSpec, KeyCommandSpec, SetSpec};
use crate::keyspace::{Slot, Stored, glob_match};
use crate::persona::ReplySpec;
use crate::rdb::strict_i64;
use crate::resp::Value;

/// The largest string `SETRANGE` may make (the server's default `proto-max-bulk-len`).
const MAX_STRING: u64 = 512 * 1024 * 1024;

/// What a scan walks: a hash's fields with their values, or a set's members.
type Scanned = VecDeque<(Bytes, Option<Bytes>)>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum SetOp {
    Inter,
    Union,
    Diff,
}

/// The members as the server lists them: an all-integer set in numeric order, another in the
/// order its members were added.
pub(super) fn set_order(mut members: Vec<Bytes>) -> Vec<Bytes> {
    if members.iter().all(|m| strict_i64(m).is_some()) {
        members.sort_by_key(|m| strict_i64(m));
    }
    members
}

fn bulks(items: Vec<Bytes>) -> Vec<Value> {
    items.into_iter().map(Value::Bulk).collect()
}

fn set_reply(items: Vec<Bytes>) -> Reply {
    Reply::V(Value::Set(bulks(items)))
}

fn array_reply(items: Vec<Bytes>) -> Reply {
    Reply::V(Value::Array(bulks(items)))
}

/// The positions `0..len` of `n` distinct members chosen at random.
pub(super) fn choose(len: usize, n: usize, below: &mut dyn FnMut(usize) -> usize) -> Vec<usize> {
    let mut all: Vec<usize> = (0..len).collect();
    let n = n.min(len);
    for i in 0..n {
        let j = i + below(len - i);
        all.swap(i, j);
    }
    all.truncate(n);
    all
}

impl Session {
    /// The set, string, key and iteration commands; `None`: not one of them, or the persona
    /// has no block for it.
    pub(super) fn extra_cmd(&mut self, canon: &str, args: &[Bytes]) -> Option<Done> {
        Some(match canon {
            "spop" | "srandmember" | "sinter" | "sunion" | "sdiff" | "sinterstore"
            | "sunionstore" | "sdiffstore" | "sintercard" | "smismember" | "smove" => {
                let spec = self.p.data_types.sets.clone()?;
                match canon {
                    "spop" => self.spop(&spec, canon, args),
                    "srandmember" => self.srandmember(&spec, canon, args),
                    "sintercard" => self.sintercard(&spec, canon, args),
                    "smismember" => self.smismember(canon, args),
                    "smove" => self.smove(canon, args),
                    _ => self.set_op(canon, args),
                }
            }
            "setrange" | "getrange" | "substr" | "copy" | "touch" | "expiretime"
            | "pexpiretime" | "getex" => {
                let spec = self.p.data_types.key_commands.clone()?;
                match canon {
                    "setrange" => self.setrange(&spec, canon, args),
                    "copy" => self.copy(&spec, canon, args),
                    "touch" => self.touch_keys(args),
                    "expiretime" | "pexpiretime" => self.expiretime(canon, args),
                    "getex" => self.getex(canon, args),
                    _ => self.getrange(canon, args),
                }
            }
            "hscan" | "sscan" | "hrandfield" | "hstrlen" => {
                let spec = self.p.data_types.hash_commands.clone()?;
                match canon {
                    "hrandfield" => self.hrandfield(&spec, canon, args),
                    "hstrlen" => self.hstrlen(canon, args),
                    _ => self.hash_scan(&spec, canon, args),
                }
            }
            _ => return None,
        })
    }

    fn fail(&mut self, spec: &ReplySpec, canon: &str, args: &[Bytes]) -> Done {
        Done::reply(self.err(spec, canon, args))
    }

    fn syntax_error(&mut self, canon: &str, args: &[Bytes]) -> Done {
        let spec = self.p.errors.syntax.clone();
        self.fail(&spec, canon, args)
    }

    fn not_an_integer(&mut self, canon: &str, args: &[Bytes]) -> Done {
        let spec = self.p.errors.not_integer.clone();
        self.fail(&spec, canon, args)
    }

    /// A random number below `n` (0 when `n` is 0).
    pub(super) fn below(&self, n: usize) -> usize {
        let mut b = [0u8; 8];
        self.env.fill_random(&mut b);
        let n = u64::try_from(n.max(1)).unwrap_or(u64::MAX);
        usize::try_from(u64::from_le_bytes(b) % n).unwrap_or(0)
    }

    fn members(&self, key: &[u8]) -> Result<Option<Vec<Bytes>>, KErr> {
        self.peek_value(key, |slot| match slot.map(|s| &s.data) {
            None => Ok(None),
            Some(Stored::Set(m)) => Ok(Some(m.clone())),
            Some(_) => Err(KErr::WrongType),
        })
    }

    fn hash(&self, key: &[u8]) -> Result<Option<Vec<(Bytes, Bytes)>>, KErr> {
        self.peek_value(key, |slot| match slot.map(|s| &s.data) {
            None => Ok(None),
            Some(Stored::Hash(kv)) => Ok(Some(kv.to_vec())),
            Some(_) => Err(KErr::WrongType),
        })
    }

    /// Stores `members` at `key`, keeping its expiry; an empty set deletes the key.
    fn put_set(&mut self, key: &[u8], members: Vec<Bytes>) -> Result<(), KErr> {
        let db = self.db;
        self.view(|v| {
            if members.is_empty() {
                v.del(db, key).map_err(|_| KErr::Full)?;
                return Ok(());
            }
            let expire_at_ms = v.slot(db, key).and_then(|s| s.expire_at_ms);
            v.set_slot(
                db,
                key,
                Slot {
                    data: Stored::Set(members),
                    expire_at_ms,
                },
            )
            .map_err(|_| KErr::Full)
        })
    }

    fn spop(&mut self, spec: &SetSpec, canon: &str, args: &[Bytes]) -> Done {
        if args.len() > 3 {
            return self.syntax_error(canon, args);
        }
        let want = match args.get(2) {
            None => None,
            Some(a) => match parse_int(a).and_then(|n| usize::try_from(n).ok()) {
                Some(n) => Some(n),
                None => return self.fail(&spec.pop_count, canon, args),
            },
        };
        let key = arg(args, 1).to_vec();
        let members = match self.members(&key) {
            Ok(m) => m,
            Err(e) => return Done::reply(self.kerr(e, canon, args)),
        };
        let Some(mut members) = members.filter(|_| want != Some(0)) else {
            self.prop = Prop::Nothing;
            return Done::reply(match want {
                None => null(),
                Some(_) => set_reply(Vec::new()),
            });
        };
        let n = want.unwrap_or(1).min(members.len());
        let everything = want.is_some() && n == members.len();
        let at = choose(members.len(), n, &mut |m| self.below(m));
        let popped: Vec<Bytes> = at.iter().filter_map(|&i| members.get(i).cloned()).collect();
        let at: HashSet<usize> = at.into_iter().collect();
        let mut i = 0usize;
        members.retain(|_| {
            super::visited();
            let keep = !at.contains(&i);
            i = i.saturating_add(1);
            keep
        });
        if let Err(e) = self.put_set(&key, members) {
            return Done::reply(self.kerr(e, canon, args));
        }
        let key = Bytes::from(key);
        self.prop = Prop::Instead(vec![if everything {
            vec![Bytes::from_static(b"DEL"), key]
        } else {
            let mut c = vec![Bytes::from_static(b"SREM"), key];
            c.extend(popped.iter().cloned());
            c
        }]);
        Done::reply(match want {
            None => bulk(popped.into_iter().next().unwrap_or_default()),
            Some(_) => set_reply(popped),
        })
    }

    /// `n` random picks with repetition, cut off once the reply would pass the output limit.
    pub(super) fn repeats<T>(&self, items: &[T], n: u64, size: impl Fn(&T) -> usize) -> Vec<T>
    where
        T: Clone,
    {
        let mut out = Vec::new();
        let mut bytes = 0usize;
        let max = self.p.limits.max_output_buffer;
        for _ in 0..n {
            let Some(item) = items.get(self.below(items.len())) else {
                break;
            };
            bytes = bytes.saturating_add(size(item)).saturating_add(16);
            out.push(item.clone());
            if bytes > max {
                break;
            }
        }
        out
    }

    fn srandmember(&mut self, spec: &SetSpec, canon: &str, args: &[Bytes]) -> Done {
        if args.len() > 3 {
            return self.syntax_error(canon, args);
        }
        let want = match args.get(2) {
            None => None,
            Some(a) => match parse_int(a) {
                Some(i64::MIN) => return self.fail(&spec.count_range, canon, args),
                Some(n) => Some(n),
                None => return self.not_an_integer(canon, args),
            },
        };
        let members = match self.members(arg(args, 1)) {
            Ok(m) => m.map(set_order),
            Err(e) => return Done::reply(self.kerr(e, canon, args)),
        };
        let Some(n) = want else {
            return Done::reply(match members {
                Some(m) => m
                    .get(self.below(m.len()))
                    .map_or_else(null, |x| bulk(x.clone())),
                None => null(),
            });
        };
        let members = members.unwrap_or_default();
        let picked = if n < 0 {
            self.repeats(&members, n.unsigned_abs(), Bytes::len)
        } else {
            let n = usize::try_from(n).unwrap_or(usize::MAX);
            if n >= members.len() {
                members
            } else {
                choose(members.len(), n, &mut |m| self.below(m))
                    .into_iter()
                    .filter_map(|i| members.get(i).cloned())
                    .collect()
            }
        };
        Done::reply(array_reply(picked))
    }

    /// Reads the sets at `keys` (each distinct key once) and combines them.
    fn combine_sets(&self, op: SetOp, keys: &[Bytes]) -> Result<Vec<Bytes>, KErr> {
        let Some((first, rest)) = keys.split_first() else {
            return Ok(Vec::new());
        };
        let mut read: HashSet<&Bytes> = HashSet::new();
        let head = self.members(first)?.unwrap_or_default();
        read.insert(first);
        Ok(match op {
            SetOp::Union => {
                let mut seen: HashSet<Bytes> = head.iter().cloned().collect();
                let mut out = head;
                for k in rest {
                    if read.insert(k) {
                        for m in self.members(k)?.unwrap_or_default() {
                            if seen.insert(m.clone()) {
                                out.push(m);
                            }
                        }
                    }
                }
                out
            }
            SetOp::Inter => {
                let mut out = head;
                for k in rest {
                    if read.insert(k) {
                        let other: HashSet<Bytes> =
                            self.members(k)?.unwrap_or_default().into_iter().collect();
                        out.retain(|m| other.contains(m));
                    }
                }
                out
            }
            SetOp::Diff => {
                let mut out = head;
                for k in rest {
                    if k == first {
                        out.clear();
                    } else if read.insert(k) {
                        let other: HashSet<Bytes> =
                            self.members(k)?.unwrap_or_default().into_iter().collect();
                        out.retain(|m| !other.contains(m));
                    }
                }
                out
            }
        })
    }

    /// `SINTER`, `SUNION`, `SDIFF` and their `STORE` forms.
    fn set_op(&mut self, canon: &str, args: &[Bytes]) -> Done {
        let store = canon.ends_with("store");
        let op = if canon.starts_with("sinter") {
            SetOp::Inter
        } else if canon.starts_with("sunion") {
            SetOp::Union
        } else {
            SetOp::Diff
        };
        let keys = args.get(if store { 2 } else { 1 }..).unwrap_or(&[]);
        let result = match self.combine_sets(op, keys) {
            Ok(r) => set_order(r),
            Err(e) => return Done::reply(self.kerr(e, canon, args)),
        };
        if !store {
            return Done::reply(set_reply(result));
        }
        let dest = arg(args, 1).to_vec();
        let n = result.len();
        let db = self.db;
        let r = self.view(|v| {
            if result.is_empty() {
                return v.del(db, &dest).map_err(|_| KErr::Full);
            }
            v.set_slot(
                db,
                &dest,
                Slot {
                    data: Stored::Set(result),
                    expire_at_ms: None,
                },
            )
            .map(|()| true)
            .map_err(|_| KErr::Full)
        });
        match r {
            Ok(changed) => {
                if !changed {
                    self.prop = Prop::Nothing;
                }
                Done::reply(count(n))
            }
            Err(e) => Done::reply(self.kerr(e, canon, args)),
        }
    }

    fn sintercard(&mut self, spec: &SetSpec, canon: &str, args: &[Bytes]) -> Done {
        let Some(numkeys) = parse_int(arg(args, 1))
            .and_then(|n| usize::try_from(n).ok())
            .filter(|n| *n > 0)
        else {
            return self.fail(&spec.numkeys_zero, canon, args);
        };
        if numkeys > args.len().saturating_sub(2) {
            let spec = self.p.errors.numkeys_too_large.clone();
            return self.fail(&spec, canon, args);
        }
        let end = numkeys + 2;
        let mut limit = 0usize;
        let mut i = end;
        while i < args.len() {
            if upper(arg(args, i)) != "LIMIT" || i + 1 >= args.len() {
                return self.syntax_error(canon, args);
            }
            limit = match parse_int(arg(args, i + 1)).and_then(|n| usize::try_from(n).ok()) {
                Some(n) => n,
                None => return self.fail(&spec.limit_negative, canon, args),
            };
            i += 2;
        }
        match self.combine_sets(SetOp::Inter, args.get(2..end).unwrap_or(&[])) {
            Ok(r) => Done::reply(count(if limit > 0 {
                r.len().min(limit)
            } else {
                r.len()
            })),
            Err(e) => Done::reply(self.kerr(e, canon, args)),
        }
    }

    fn smismember(&mut self, canon: &str, args: &[Bytes]) -> Done {
        let members: HashSet<Bytes> = match self.members(arg(args, 1)) {
            Ok(m) => m.unwrap_or_default().into_iter().collect(),
            Err(e) => return Done::reply(self.kerr(e, canon, args)),
        };
        let found = args
            .iter()
            .skip(2)
            .map(|m| Value::Integer(i64::from(members.contains(m))))
            .collect();
        Done::reply(Reply::V(Value::Array(found)))
    }

    fn smove(&mut self, canon: &str, args: &[Bytes]) -> Done {
        let (src, dst, member) = (arg(args, 1), arg(args, 2), arg(args, 3).to_vec());
        let none = |s: &mut Self| {
            s.prop = Prop::Nothing;
            Done::reply(int(0))
        };
        let mut from = match self.members(src) {
            Ok(Some(m)) => m,
            Ok(None) => return none(self),
            Err(e) => return Done::reply(self.kerr(e, canon, args)),
        };
        let mut to = match self.members(dst) {
            Ok(m) => m.unwrap_or_default(),
            Err(e) => return Done::reply(self.kerr(e, canon, args)),
        };
        let Some(at) = from.iter().position(|m| m[..] == member[..]) else {
            return none(self);
        };
        if src == dst {
            self.prop = Prop::Nothing;
            return Done::reply(int(1));
        }
        let moved = from.remove(at);
        if !to.contains(&moved) {
            to.push(moved);
        }
        let (src, dst) = (src.to_vec(), dst.to_vec());
        match self
            .put_set(&src, from)
            .and_then(|()| self.put_set(&dst, to))
        {
            Ok(()) => Done::reply(int(1)),
            Err(e) => Done::reply(self.kerr(e, canon, args)),
        }
    }

    fn setrange(&mut self, spec: &KeyCommandSpec, canon: &str, args: &[Bytes]) -> Done {
        let Some(offset) = parse_int(arg(args, 2)) else {
            return self.not_an_integer(canon, args);
        };
        let Ok(offset) = u64::try_from(offset) else {
            return self.fail(&spec.offset_out_of_range, canon, args);
        };
        let key = arg(args, 1).to_vec();
        let value = arg(args, 3).to_vec();
        let old_len = match self.bytes_at(&key) {
            Ok(b) => b.map(|b| b.len()),
            Err(e) => return Done::reply(self.kerr(e, canon, args)),
        };
        if value.is_empty() {
            self.prop = Prop::Nothing;
            return Done::reply(count(old_len.unwrap_or(0)));
        }
        let end = offset.saturating_add(u64::try_from(value.len()).unwrap_or(u64::MAX));
        if end > MAX_STRING {
            return self.fail(&spec.too_long, canon, args);
        }
        let (Ok(offset), Ok(end)) = (usize::try_from(offset), usize::try_from(end)) else {
            return self.fail(&spec.too_long, canon, args);
        };
        // Growing is bounded by the overlay's byte limit before anything is allocated.
        let grow = end.saturating_sub(old_len.unwrap_or(0));
        let db = self.db;
        let before = self.string_before(&key);
        let r = self.view(|v| {
            v.update_slot(db, &key, grow, |slot| {
                let mut current = match slot.as_ref().map(|s| &s.data) {
                    None => Vec::new(),
                    Some(Stored::Str(b)) => b.to_vec(),
                    Some(_) => return (Err(KErr::WrongType), 0, 0),
                };
                let old = current.len();
                if current.len() < end {
                    current.resize(end, 0);
                }
                if let Some(at) = current.get_mut(offset..end) {
                    at.copy_from_slice(&value);
                }
                let len = current.len();
                let data = Stored::Str(Bytes::from(current));
                match slot {
                    Some(s) => s.data = data,
                    None => {
                        *slot = Some(Slot {
                            data,
                            expire_at_ms: None,
                        });
                    }
                }
                (Ok(len), len, old)
            })
        });
        match r.unwrap_or(Err(KErr::Full)) {
            Ok(len) => {
                self.mark_raw(&key);
                self.mark_grown(&key, before);
                Done::reply(count(len))
            }
            Err(e) => Done::reply(self.kerr(e, canon, args)),
        }
    }

    /// `GETRANGE` and `SUBSTR`.
    fn getrange(&mut self, canon: &str, args: &[Bytes]) -> Done {
        let (Some(start), Some(end)) = (parse_int(arg(args, 2)), parse_int(arg(args, 3))) else {
            return self.not_an_integer(canon, args);
        };
        let value = match self.bytes_at(arg(args, 1)) {
            Ok(b) => b.unwrap_or_default(),
            Err(e) => return Done::reply(self.kerr(e, canon, args)),
        };
        let len = i64::try_from(value.len()).unwrap_or(i64::MAX);
        let fix = |i: i64| {
            if i < 0 {
                len.saturating_add(i).max(0)
            } else {
                i
            }
        };
        let out = if start < 0 && end < 0 && start > end {
            Bytes::new()
        } else {
            let (s, e) = (fix(start), fix(end).min(len - 1));
            match (usize::try_from(s), usize::try_from(e)) {
                (Ok(s), Ok(e)) if s <= e && e < value.len() => value.slice(s..=e),
                _ => Bytes::new(),
            }
        };
        Done::reply(bulk(out))
    }

    fn copy(&mut self, spec: &KeyCommandSpec, canon: &str, args: &[Bytes]) -> Done {
        let mut to_db = self.db;
        let mut replace = false;
        let mut i = 3;
        while i < args.len() {
            match upper(arg(args, i)).as_str() {
                "REPLACE" => replace = true,
                "DB" if i + 1 < args.len() => {
                    let Some(n) = parse_int(arg(args, i + 1)) else {
                        return self.not_an_integer(canon, args);
                    };
                    let Some(n) = u32::try_from(n)
                        .ok()
                        .filter(|n| *n < self.p.server.databases)
                    else {
                        let spec = self.p.errors.db_out_of_range.clone();
                        return self.fail(&spec, canon, args);
                    };
                    to_db = n;
                    i += 1;
                }
                _ => return self.syntax_error(canon, args),
            }
            i += 1;
        }
        let (src, dst) = (arg(args, 1).to_vec(), arg(args, 2).to_vec());
        let db = self.db;
        if db == to_db && src == dst {
            return self.fail(&spec.same_object, canon, args);
        }
        let r = self.view(|v| {
            let Some(slot) = v.slot(db, &src) else {
                return Ok(false);
            };
            if !replace && v.exists(to_db, &dst) {
                return Ok(false);
            }
            // A copy is allocated at its length.
            let raw = v.is_raw(db, &src);
            v.set_slot(to_db, &dst, slot).map_err(|_| KErr::Full)?;
            if raw {
                v.mark_raw(to_db, &dst);
            }
            Ok(true)
        });
        match r {
            Ok(copied) => {
                if !copied {
                    self.prop = Prop::Nothing;
                }
                Done::reply(int(i64::from(copied)))
            }
            Err(e) => Done::reply(self.kerr(e, canon, args)),
        }
    }

    fn touch_keys(&mut self, args: &[Bytes]) -> Done {
        let db = self.db;
        let found = self.view(|v| {
            let mut n = 0usize;
            for k in args.iter().skip(1) {
                if v.exists(db, k) {
                    v.touch(db, k);
                    n += 1;
                }
            }
            n
        });
        self.prop = Prop::Nothing;
        Done::reply(count(found))
    }

    fn expiretime(&mut self, canon: &str, args: &[Bytes]) -> Done {
        let at = self.look(arg(args, 1)).map(|s| s.expire_at_ms);
        let n = match at {
            None => -2,
            Some(None) => -1,
            Some(Some(ms)) => {
                let ms = if canon == "pexpiretime" {
                    ms
                } else {
                    ms.saturating_add(500) / 1000
                };
                i64::try_from(ms).unwrap_or(i64::MAX)
            }
        };
        Done::reply(int(n))
    }

    fn getex(&mut self, canon: &str, args: &[Bytes]) -> Done {
        let mut expiry: Option<(Bytes, bool, bool)> = None;
        let mut persist = false;
        let mut i = 2;
        while i < args.len() {
            let option = upper(arg(args, i));
            let taken = expiry.is_some() || persist;
            match option.as_str() {
                "PERSIST" if !taken => persist = true,
                "EX" | "PX" | "EXAT" | "PXAT" if !taken && i + 1 < args.len() => {
                    expiry = Some((
                        args.get(i + 1).cloned().unwrap_or_default(),
                        option.starts_with('P'),
                        option.ends_with("AT"),
                    ));
                    i += 1;
                }
                _ => return self.syntax_error(canon, args),
            }
            i += 1;
        }
        let key = arg(args, 1).to_vec();
        let value = match self.bytes_at(&key) {
            Ok(Some(v)) => v,
            Ok(None) => {
                self.prop = Prop::Nothing;
                return Done::reply(null());
            }
            Err(e) => return Done::reply(self.kerr(e, canon, args)),
        };
        let now = self.now_ms();
        let at = match &expiry {
            None => None,
            Some((n, millis, absolute)) => {
                let Some(n) = parse_int(n) else {
                    return self.not_an_integer(canon, args);
                };
                let Some(at) = Some(n)
                    .filter(|n| *n > 0)
                    .and_then(|n| Self::expiry(now, n, *millis, *absolute))
                    .filter(|at| i64::try_from(*at).is_ok())
                else {
                    let spec = self.p.errors.invalid_expire.clone();
                    return self.fail(&spec, canon, args);
                };
                Some(at)
            }
        };
        let db = self.db;
        let name = Bytes::from(key.clone());
        let r = self.view(|v| {
            let Some(mut slot) = v.slot(db, &key) else {
                return Ok(Prop::Nothing);
            };
            match at {
                Some(at) if at <= now => {
                    v.del(db, &key).map_err(|_| KErr::Full)?;
                    Ok(Prop::Instead(vec![vec![
                        Bytes::from_static(b"DEL"),
                        name.clone(),
                    ]]))
                }
                Some(at) => {
                    let (raw, grown) = (v.is_raw(db, &key), v.grown(db, &key));
                    slot.expire_at_ms = Some(at);
                    v.set_slot(db, &key, slot).map_err(|_| KErr::Full)?;
                    if raw {
                        v.mark_raw(db, &key);
                        if let Some(bytes) = grown {
                            v.set_grown(db, &key, bytes);
                        }
                    }
                    Ok(Prop::Instead(vec![vec![
                        Bytes::from_static(b"PEXPIREAT"),
                        name.clone(),
                        Bytes::from(at.to_string()),
                    ]]))
                }
                None if persist && slot.expire_at_ms.is_some() => {
                    let (raw, grown) = (v.is_raw(db, &key), v.grown(db, &key));
                    slot.expire_at_ms = None;
                    v.set_slot(db, &key, slot).map_err(|_| KErr::Full)?;
                    if raw {
                        v.mark_raw(db, &key);
                        if let Some(bytes) = grown {
                            v.set_grown(db, &key, bytes);
                        }
                    }
                    Ok(Prop::Instead(vec![vec![
                        Bytes::from_static(b"PERSIST"),
                        name.clone(),
                    ]]))
                }
                None => Ok(Prop::Nothing),
            }
        });
        match r {
            Ok(prop) => {
                self.prop = prop;
                Done::reply(bulk(value))
            }
            Err(e) => Done::reply(self.kerr(e, canon, args)),
        }
    }

    /// `HSCAN` and `SSCAN`: the whole value in one pass, as a compact encoding is scanned.
    fn hash_scan(&mut self, spec: &HashCommandSpec, canon: &str, args: &[Bytes]) -> Done {
        if std::str::from_utf8(arg(args, 2))
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .is_none()
        {
            let spec = self.p.errors.invalid_cursor.clone();
            return self.fail(&spec, canon, args);
        }
        let hash = canon == "hscan";
        let items: Result<Option<Scanned>, KErr> = if hash {
            self.hash(arg(args, 1))
                .map(|h| h.map(|kv| kv.into_iter().map(|(f, v)| (f, Some(v))).collect()))
        } else {
            self.members(arg(args, 1))
                .map(|m| m.map(|m| set_order(m).into_iter().map(|x| (x, None)).collect()))
        };
        let items = match items {
            Ok(i) => i,
            Err(e) => return Done::reply(self.kerr(e, canon, args)),
        };
        let reply = |items: Vec<Value>| {
            Done::reply(Reply::V(Value::Array(vec![
                Value::Bulk(Bytes::from_static(b"0")),
                Value::Array(items),
            ])))
        };
        // A missing key answers an empty scan before the options are read.
        let Some(items) = items else {
            return reply(Vec::new());
        };
        let (mut pattern, mut values) = (None, true);
        let mut i = 3;
        while i < args.len() {
            match upper(arg(args, i)).as_str() {
                "MATCH" if i + 1 < args.len() => {
                    pattern = args.get(i + 1).cloned();
                    i += 1;
                }
                "COUNT" if i + 1 < args.len() => {
                    match parse_int(arg(args, i + 1)) {
                        Some(n) if n >= 1 => {}
                        Some(_) => return self.syntax_error(canon, args),
                        None => return self.not_an_integer(canon, args),
                    }
                    i += 1;
                }
                "NOVALUES" if hash => values = false,
                "NOVALUES" => return self.fail(&spec.novalues, canon, args),
                _ => return self.syntax_error(canon, args),
            }
            i += 1;
        }
        let out = items
            .into_iter()
            .filter(|(k, _)| pattern.as_deref().is_none_or(|p| glob_match(p, k, false)))
            .flat_map(|(k, v)| {
                [Some(Value::Bulk(k)), v.filter(|_| values).map(Value::Bulk)]
                    .into_iter()
                    .flatten()
            })
            .collect();
        reply(out)
    }

    fn hrandfield(&mut self, spec: &HashCommandSpec, canon: &str, args: &[Bytes]) -> Done {
        let want = match args.get(2) {
            None => None,
            Some(a) => match parse_int(a) {
                Some(i64::MIN) => return self.fail(&spec.count_range, canon, args),
                Some(n) => Some(n),
                None => return self.not_an_integer(canon, args),
            },
        };
        let values = match args.len() {
            2 | 3 => false,
            4 if upper(arg(args, 3)) == "WITHVALUES" => true,
            _ => return self.syntax_error(canon, args),
        };
        let fields = match self.hash(arg(args, 1)) {
            Ok(h) => h,
            Err(e) => return Done::reply(self.kerr(e, canon, args)),
        };
        let Some(n) = want else {
            return Done::reply(match fields {
                Some(f) => f
                    .get(self.below(f.len()))
                    .map_or_else(null, |(k, _)| bulk(k.clone())),
                None => null(),
            });
        };
        let fields = fields.unwrap_or_default();
        let picked: Vec<(Bytes, Bytes)> = if n < 0 {
            self.repeats(&fields, n.unsigned_abs(), |(k, v)| {
                k.len() + if values { v.len() } else { 0 }
            })
        } else {
            let n = usize::try_from(n).unwrap_or(usize::MAX);
            if n >= fields.len() {
                fields
            } else {
                choose(fields.len(), n, &mut |m| self.below(m))
                    .into_iter()
                    .filter_map(|i| fields.get(i).cloned())
                    .collect()
            }
        };
        let out: Vec<Value> = if !values {
            picked.into_iter().map(|(k, _)| Value::Bulk(k)).collect()
        } else if self.proto >= 3 {
            picked
                .into_iter()
                .map(|(k, v)| Value::Array(vec![Value::Bulk(k), Value::Bulk(v)]))
                .collect()
        } else {
            picked
                .into_iter()
                .flat_map(|(k, v)| [Value::Bulk(k), Value::Bulk(v)])
                .collect()
        };
        Done::reply(Reply::V(Value::Array(out)))
    }

    fn hstrlen(&mut self, canon: &str, args: &[Bytes]) -> Done {
        match self.hash(arg(args, 1)) {
            Ok(h) => Done::reply(count(
                h.and_then(|kv| {
                    kv.iter()
                        .find(|(f, _)| f == arg(args, 2))
                        .map(|(_, v)| v.len())
                })
                .unwrap_or(0),
            )),
            Err(e) => Done::reply(self.kerr(e, canon, args)),
        }
    }
}
