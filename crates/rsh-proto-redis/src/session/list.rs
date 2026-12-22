//! The longer list commands (`data_types.lists`): `LINSERT`, `LPOS`, `LSET`, `LREM`,
//! `LTRIM`, `LMOVE`, `RPOPLPUSH`, `LMPOP`, `LPUSHX` and `RPUSHX`.

use std::collections::VecDeque;

use bytes::Bytes;

use super::server::Prop;
use super::{Done, KErr, Reply, Session, arg, bulk, count, int, null, parse_int, upper};
use crate::data_types::ListSpec;
use crate::keyspace::{Slot, Stored};
use crate::persona::ReplySpec;
use crate::resp::Value;

/// Bytes an element counts for, as [`crate::keyspace::Data::size`] counts it.
fn item_bytes(x: &[u8]) -> usize {
    x.len().saturating_add(8)
}

/// `LEFT` or `RIGHT`: true for the head.
pub(super) fn side(a: &[u8]) -> Option<bool> {
    match upper(a).as_str() {
        "LEFT" => Some(true),
        "RIGHT" => Some(false),
        _ => None,
    }
}

fn take(l: &mut VecDeque<Bytes>, left: bool) -> Option<Bytes> {
    if left { l.pop_front() } else { l.pop_back() }
}

fn put(l: &mut VecDeque<Bytes>, left: bool, x: Bytes) {
    if left {
        l.push_front(x);
    } else {
        l.push_back(x);
    }
}

impl Session {
    /// Runs `f` on the list at `key` (`None`: no key). A list `f` empties is removed. `f`
    /// returns its result with the bytes it added and removed.
    fn lupdate<R>(
        &mut self,
        key: &[u8],
        grow: usize,
        f: impl FnOnce(Option<&mut VecDeque<Bytes>>) -> (R, usize, usize),
    ) -> Result<R, KErr> {
        let db = self.db;
        let r = self.view(|v| {
            v.update_slot(db, key, grow, |slot| {
                let (r, added, removed, empty) = match slot.as_mut().map(|s| &mut s.data) {
                    None => {
                        let (r, ..) = f(None);
                        (Ok(r), 0, 0, false)
                    }
                    Some(Stored::List(l)) => {
                        let (r, added, removed) = f(Some(l));
                        (Ok(r), added, removed, l.is_empty())
                    }
                    Some(_) => (Err(KErr::WrongType), 0, 0, false),
                };
                if empty {
                    *slot = None;
                }
                (r, added, removed)
            })
        });
        r.unwrap_or(Err(KErr::Full))
    }

    fn lerr(&mut self, spec: &ReplySpec, canon: &str, args: &[Bytes]) -> Done {
        Done::reply(self.err(spec, canon, args))
    }

    /// The list commands of this module; `None`: not one of them.
    pub(super) fn list_cmd(&mut self, canon: &str, args: &[Bytes]) -> Option<Done> {
        let spec = self.p.data_types.lists.clone()?;
        Some(match canon {
            "linsert" => self.linsert(canon, args),
            "lpos" => self.lpos(&spec, canon, args),
            "lset" => self.lset(&spec, canon, args),
            "lrem" => self.lrem(canon, args),
            "ltrim" => self.ltrim(canon, args),
            "lpushx" | "rpushx" => self.pushx(canon, args),
            "rpoplpush" => self.move_item(canon, args, false, true),
            "lmove" => match (side(arg(args, 3)), side(arg(args, 4))) {
                (Some(from), Some(to)) => self.move_item(canon, args, from, to),
                _ => self.lerr(&self.p.errors.syntax.clone(), canon, args),
            },
            "lmpop" => match self.parse_mpop(
                args,
                1,
                ("LEFT", "RIGHT"),
                &spec.numkeys_zero,
                &spec.count_zero,
                canon,
            ) {
                Ok((keys, right, n)) => match self.pop_first(&keys, !right, n, canon, args) {
                    Ok(Some((key, items))) => {
                        self.prop = Self::pop_prop(&key, !right, items.len());
                        Done::reply(Self::mpop_list_reply(key, items))
                    }
                    Ok(None) => {
                        self.prop = Prop::Nothing;
                        Done::reply(Reply::V(Value::NullArray))
                    }
                    Err(d) => d,
                },
                Err(d) => d,
            },
            _ => return None,
        })
    }

    /// The first of `keys` holding a list, with up to `n` elements popped from it.
    pub(super) fn pop_first(
        &mut self,
        keys: &[Bytes],
        left: bool,
        n: usize,
        canon: &str,
        args: &[Bytes],
    ) -> Result<Option<(Bytes, Vec<Bytes>)>, Done> {
        for key in keys {
            let r = self.lupdate(key, 0, |l| {
                let Some(l) = l else {
                    return (None, 0, 0);
                };
                let mut out = Vec::new();
                let mut removed = 0usize;
                while out.len() < n {
                    let Some(x) = take(l, left) else { break };
                    removed = removed.saturating_add(item_bytes(&x));
                    out.push(x);
                }
                (Some(out), 0, removed)
            });
            match r {
                Ok(Some(items)) => return Ok(Some((key.clone(), items))),
                Ok(None) => {}
                Err(e) => return Err(Done::reply(self.kerr(e, canon, args))),
            }
        }
        Ok(None)
    }

    /// What a replica gets for a pop of `n` elements (`LMPOP` and its blocking form).
    pub(super) fn pop_prop(key: &Bytes, left: bool, n: usize) -> Prop {
        let name: &[u8] = if left { b"LPOP" } else { b"RPOP" };
        Prop::Instead(vec![vec![
            Bytes::copy_from_slice(name),
            key.clone(),
            Bytes::from(n.to_string()),
        ]])
    }

    pub(super) fn mpop_list_reply(key: Bytes, items: Vec<Bytes>) -> Reply {
        Reply::V(Value::Array(vec![
            Value::Bulk(key),
            Value::Array(items.into_iter().map(Value::Bulk).collect()),
        ]))
    }

    /// `LMOVE`: from one end of `args[1]` to one end of `args[2]`. `Ok(None)`: no source.
    pub(super) fn lmove_now(
        &mut self,
        src: &[u8],
        dst: &[u8],
        from_left: bool,
        to_left: bool,
    ) -> Result<Option<Bytes>, KErr> {
        let db = self.db;
        let (src, dst) = (src.to_vec(), dst.to_vec());
        self.view(|v| {
            // Both types are checked before anything moves.
            let grow = match v.peek_slot(db, &src, |s| match s.map(|s| &s.data) {
                None => Ok(None),
                Some(Stored::List(l)) => {
                    Ok(if from_left { l.front() } else { l.back() }.map(|x| item_bytes(x)))
                }
                Some(_) => Err(KErr::WrongType),
            })? {
                None => return Ok(None),
                Some(n) => n,
            };
            v.peek_slot(db, &dst, |s| match s.map(|s| &s.data) {
                None | Some(Stored::List(_)) => Ok(()),
                Some(_) => Err(KErr::WrongType),
            })?;
            let x = v
                .update_slot(db, &src, 0, |slot| {
                    let (x, empty) = match slot.as_mut().map(|s| &mut s.data) {
                        Some(Stored::List(l)) => (take(l, from_left), l.is_empty()),
                        _ => (None, false),
                    };
                    if empty {
                        *slot = None;
                    }
                    let removed = x.as_deref().map_or(0, item_bytes);
                    (x, 0, removed)
                })
                .map_err(|_| KErr::Full)?;
            let Some(x) = x else { return Ok(None) };
            v.update_slot(db, &dst, grow, |slot| {
                if slot.is_none() {
                    *slot = Some(Slot {
                        data: Stored::List(VecDeque::new()),
                        expire_at_ms: None,
                    });
                }
                match slot.as_mut().map(|s| &mut s.data) {
                    Some(Stored::List(l)) => {
                        put(l, to_left, x.clone());
                        ((), item_bytes(&x), 0)
                    }
                    _ => ((), 0, 0),
                }
            })
            .map_err(|_| KErr::Full)?;
            Ok(Some(x))
        })
    }

    /// `LMOVE` and `RPOPLPUSH`.
    fn move_item(&mut self, canon: &str, args: &[Bytes], from_left: bool, to_left: bool) -> Done {
        match self.lmove_now(arg(args, 1), arg(args, 2), from_left, to_left) {
            Ok(Some(x)) => Done::reply(bulk(x)),
            Ok(None) => {
                self.prop = Prop::Nothing;
                Done::reply(null())
            }
            Err(e) => Done::reply(self.kerr(e, canon, args)),
        }
    }

    fn pushx(&mut self, canon: &str, args: &[Bytes]) -> Done {
        let left = canon == "lpushx";
        let items = args.get(2..).unwrap_or(&[]).to_vec();
        let grow: usize = items.iter().map(|x| item_bytes(x)).sum();
        let r = self.lupdate(arg(args, 1), grow, |l| match l {
            None => (0, 0, 0),
            Some(l) => {
                for x in items {
                    put(l, left, x);
                }
                (l.len(), grow, 0)
            }
        });
        match r {
            Ok(n) => {
                if n == 0 {
                    self.prop = Prop::Nothing;
                }
                Done::reply(count(n))
            }
            Err(e) => Done::reply(self.kerr(e, canon, args)),
        }
    }

    fn linsert(&mut self, canon: &str, args: &[Bytes]) -> Done {
        let before = match upper(arg(args, 2)).as_str() {
            "BEFORE" => true,
            "AFTER" => false,
            _ => return self.lerr(&self.p.errors.syntax.clone(), canon, args),
        };
        let pivot = arg(args, 3).to_vec();
        let item = args.get(4).cloned().unwrap_or_default();
        let grow = item_bytes(&item);
        let r = self.lupdate(arg(args, 1), grow, |l| {
            let Some(l) = l else {
                return (0i64, 0, 0);
            };
            match l.iter().position(|x| x[..] == pivot[..]) {
                None => (-1, 0, 0),
                Some(i) => {
                    l.insert(if before { i } else { i + 1 }, item);
                    (i64::try_from(l.len()).unwrap_or(i64::MAX), grow, 0)
                }
            }
        });
        match r {
            Ok(n) => {
                if n <= 0 {
                    self.prop = Prop::Nothing;
                }
                Done::reply(int(n))
            }
            Err(e) => Done::reply(self.kerr(e, canon, args)),
        }
    }

    fn lpos(&mut self, spec: &ListSpec, canon: &str, args: &[Bytes]) -> Done {
        let (mut rank, mut wanted, mut maxlen) = (1i64, None, 0usize);
        let mut i = 3;
        while i < args.len() {
            let option = upper(arg(args, i));
            if i + 1 >= args.len() || !matches!(option.as_str(), "RANK" | "COUNT" | "MAXLEN") {
                return self.lerr(&self.p.errors.syntax.clone(), canon, args);
            }
            let Some(n) = parse_int(arg(args, i + 1)).filter(|&n| n != i64::MIN) else {
                return self.lerr(&self.p.errors.not_integer.clone(), canon, args);
            };
            match option.as_str() {
                "RANK" if n == 0 => return self.lerr(&spec.rank_zero, canon, args),
                "RANK" => rank = n,
                "COUNT" if n < 0 => return self.lerr(&spec.count_negative, canon, args),
                "COUNT" => wanted = Some(usize::try_from(n).unwrap_or(usize::MAX)),
                _ if n < 0 => return self.lerr(&spec.maxlen_negative, canon, args),
                _ => maxlen = usize::try_from(n).unwrap_or(usize::MAX),
            }
            i += 2;
        }
        let needle = arg(args, 2).to_vec();
        let found = self.peek_value(arg(args, 1), |slot| {
            let l = match slot.map(|s| &s.data) {
                None => return Ok(Vec::new()),
                Some(Stored::List(l)) => l,
                Some(_) => return Err(KErr::WrongType),
            };
            let skip = usize::try_from(rank.unsigned_abs()).unwrap_or(usize::MAX) - 1;
            // Zero: every match.
            let limit = match wanted {
                None => 1,
                Some(0) => usize::MAX,
                Some(n) => n,
            };
            let compare = if maxlen == 0 { usize::MAX } else { maxlen };
            let n = l.len();
            let scan = |i: usize| if rank < 0 { n - 1 - i } else { i };
            Ok((0..n.min(compare))
                .map(scan)
                .filter(|&at| l.get(at).is_some_and(|x| x[..] == needle[..]))
                .skip(skip)
                .take(limit)
                .collect())
        });
        match (found, wanted) {
            (Err(e), _) => Done::reply(self.kerr(e, canon, args)),
            (Ok(v), None) => Done::reply(v.first().map_or_else(null, |&at| count(at))),
            (Ok(v), Some(_)) => Done::reply(Reply::V(Value::Array(
                v.iter()
                    .map(|&at| Value::Integer(i64::try_from(at).unwrap_or(i64::MAX)))
                    .collect(),
            ))),
        }
    }

    fn lset(&mut self, spec: &ListSpec, canon: &str, args: &[Bytes]) -> Done {
        let Some(at) = parse_int(arg(args, 2)) else {
            return self.lerr(&self.p.errors.not_integer.clone(), canon, args);
        };
        let item = args.get(3).cloned().unwrap_or_default();
        let grow = item_bytes(&item);
        let r = self.lupdate(arg(args, 1), grow, |l| {
            let Some(l) = l else {
                return (None, 0, 0);
            };
            let len = i64::try_from(l.len()).unwrap_or(i64::MAX);
            let at = if at < 0 { at.saturating_add(len) } else { at };
            match usize::try_from(at).ok().and_then(|at| l.get_mut(at)) {
                None => (Some(false), 0, 0),
                Some(x) => {
                    let old = item_bytes(x);
                    *x = item;
                    (Some(true), grow, old)
                }
            }
        });
        match r {
            Ok(Some(true)) => Done::reply(self.ok()),
            Ok(Some(false)) => self.lerr(&spec.index_out_of_range, canon, args),
            Ok(None) => self.lerr(&self.p.errors.no_such_key.clone(), canon, args),
            Err(e) => Done::reply(self.kerr(e, canon, args)),
        }
    }

    fn lrem(&mut self, canon: &str, args: &[Bytes]) -> Done {
        let Some(n) = parse_int(arg(args, 2)) else {
            return self.lerr(&self.p.errors.not_integer.clone(), canon, args);
        };
        let needle = arg(args, 3).to_vec();
        let r = self.lupdate(arg(args, 1), 0, |l| {
            let Some(l) = l else {
                return (0usize, 0, 0);
            };
            let limit = match n {
                0 => usize::MAX,
                n => usize::try_from(n.unsigned_abs()).unwrap_or(usize::MAX),
            };
            let mut items: Vec<Bytes> = l.drain(..).collect();
            if n < 0 {
                items.reverse();
            }
            let mut removed = 0usize;
            let mut bytes = 0usize;
            items.retain(|x| {
                let gone = removed < limit && x[..] == needle[..];
                if gone {
                    removed += 1;
                    bytes = bytes.saturating_add(item_bytes(x));
                }
                !gone
            });
            if n < 0 {
                items.reverse();
            }
            l.extend(items);
            (removed, 0, bytes)
        });
        match r {
            Ok(removed) => {
                if removed == 0 {
                    self.prop = Prop::Nothing;
                }
                Done::reply(count(removed))
            }
            Err(e) => Done::reply(self.kerr(e, canon, args)),
        }
    }

    fn ltrim(&mut self, canon: &str, args: &[Bytes]) -> Done {
        let (Some(start), Some(stop)) = (parse_int(arg(args, 2)), parse_int(arg(args, 3))) else {
            return self.lerr(&self.p.errors.not_integer.clone(), canon, args);
        };
        let r = self.lupdate(arg(args, 1), 0, |l| {
            let Some(l) = l else {
                return (0usize, 0, 0);
            };
            let before = l.len();
            let keep = super::norm_range(start, stop, before);
            let mut bytes = 0usize;
            let (first, last) = keep.map_or((before, before), |(a, b)| (a, b + 1));
            for x in l.drain(last.min(before)..) {
                bytes = bytes.saturating_add(item_bytes(&x));
            }
            for x in l.drain(..first.min(l.len())) {
                bytes = bytes.saturating_add(item_bytes(&x));
            }
            (before - l.len(), 0, bytes)
        });
        match r {
            Ok(removed) => {
                if removed == 0 {
                    self.prop = Prop::Nothing;
                }
                Done::reply(self.ok())
            }
            Err(e) => Done::reply(self.kerr(e, canon, args)),
        }
    }

    /// `ReplySpec` of `LMPOP` errors for the blocking form.
    pub(super) fn list_spec(&self) -> Option<ListSpec> {
        self.p.data_types.lists.clone()
    }
}
