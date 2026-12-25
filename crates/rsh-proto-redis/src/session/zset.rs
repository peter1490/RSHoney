//! Sorted sets (`data_types.sorted_sets`): `ZADD`, the `ZRANGE` family, counting, ranks,
//! removal, pops and `ZSCAN`.

use bytes::Bytes;

use super::server::Prop;
use super::{Done, KErr, Reply, Session, arg, count, null, parse_int, upper};
use crate::data_types::SortedSetSpec;
use crate::keyspace::{Slot, Stored, glob_match};
use crate::persona::ReplySpec;
use crate::resp::Value;
use crate::values::{Score, ZSet, format_score, parse_bound, parse_score};

/// Bytes a member counts for in the overlay.
fn member_bytes(m: &[u8]) -> usize {
    m.len().saturating_add(16)
}

/// What a change did to the size of a sorted set.
#[derive(Default)]
pub(super) struct Delta {
    pub(super) added: usize,
    pub(super) removed: usize,
}

impl Delta {
    fn inserted(&mut self, m: &[u8]) {
        self.added = self.added.saturating_add(member_bytes(m));
    }

    fn removed_member(&mut self, m: &[u8]) {
        self.removed = self.removed.saturating_add(member_bytes(m));
    }

    /// A score changed: the same size, but a change.
    fn rescored(&mut self, m: &[u8]) {
        self.inserted(m);
        self.removed_member(m);
    }
}

#[derive(Clone, Copy, PartialEq)]
enum By {
    Rank,
    Score,
    Lex,
}

/// One end of a score range.
#[derive(Clone, Copy)]
struct ScoreBound {
    v: f64,
    open: bool,
}

impl ScoreBound {
    fn parse(s: &[u8]) -> Option<Self> {
        let (open, rest) = match s.split_first() {
            Some((b'(', rest)) => (true, rest),
            _ => (false, s),
        };
        Some(Self {
            v: parse_bound(rest)?,
            open,
        })
    }
}

/// One end of a lexicographic range.
#[derive(Clone)]
enum LexBound {
    Min,
    Max,
    Value(Bytes, bool),
}

impl LexBound {
    fn parse(s: &Bytes) -> Option<Self> {
        match s.first()? {
            b'-' if s.len() == 1 => Some(Self::Min),
            b'+' if s.len() == 1 => Some(Self::Max),
            b'[' => Some(Self::Value(s.slice(1..), false)),
            b'(' => Some(Self::Value(s.slice(1..), true)),
            _ => None,
        }
    }

    fn above_min(&self, m: &[u8]) -> bool {
        match self {
            Self::Min => true,
            Self::Max => false,
            Self::Value(v, open) => {
                if *open {
                    m > &v[..]
                } else {
                    m >= &v[..]
                }
            }
        }
    }

    fn below_max(&self, m: &[u8]) -> bool {
        match self {
            Self::Max => true,
            Self::Min => false,
            Self::Value(v, open) => {
                if *open {
                    m < &v[..]
                } else {
                    m <= &v[..]
                }
            }
        }
    }
}

/// A parsed range.
enum Range {
    Rank(i64, i64),
    Score(ScoreBound, ScoreBound),
    Lex(LexBound, LexBound),
}

/// `start..=stop` of a sequence of `len`, negative counting from the end.
pub(super) fn index_range(len: usize, start: i64, stop: i64) -> Option<(usize, usize)> {
    let len = i64::try_from(len).unwrap_or(i64::MAX);
    let start = if start < 0 {
        len.saturating_add(start).max(0)
    } else {
        start
    };
    let stop = if stop < 0 {
        len.saturating_add(stop)
    } else {
        stop.min(len - 1)
    };
    if start > stop || start >= len || stop < 0 {
        return None;
    }
    Some((usize::try_from(start).ok()?, usize::try_from(stop).ok()?))
}

fn in_range(range: &Range, z: &ZSet, rev: bool) -> Vec<(Bytes, f64)> {
    let pick = |(m, s): (&Bytes, f64)| (m.clone(), s);
    match range {
        Range::Rank(start, stop) => {
            let Some((a, b)) = index_range(z.len(), *start, *stop) else {
                return Vec::new();
            };
            let n = b - a + 1;
            if rev {
                z.iter().rev().skip(a).take(n).map(pick).collect()
            } else {
                z.iter().skip(a).take(n).map(pick).collect()
            }
        }
        Range::Score(min, max) => {
            let keep = |s: f64| {
                (if min.open { s > min.v } else { s >= min.v })
                    && (if max.open { s < max.v } else { s <= max.v })
            };
            let it = z.iter().filter(|(_, s)| keep(*s)).map(pick);
            if rev {
                let mut v: Vec<_> = it.collect();
                v.reverse();
                v
            } else {
                it.collect()
            }
        }
        Range::Lex(min, max) => {
            // As the server walks the set: nothing unless its ends reach into the range, then
            // one run from the first member past the near bound to the first past the far one.
            // With equal scores, which the command expects, this is the lexical range.
            let head = z.iter().next();
            let tail = z.iter().next_back();
            let reaches = head.is_some_and(|(m, _)| max.below_max(m))
                && tail.is_some_and(|(m, _)| min.above_min(m));
            if !reaches {
                return Vec::new();
            }
            if rev {
                z.iter()
                    .rev()
                    .skip_while(|(m, _)| !max.below_max(m))
                    .take_while(|(m, _)| min.above_min(m))
                    .map(pick)
                    .collect()
            } else {
                z.iter()
                    .skip_while(|(m, _)| !min.above_min(m))
                    .take_while(|(m, _)| max.below_max(m))
                    .map(pick)
                    .collect()
            }
        }
    }
}

pub(super) fn double(v: f64) -> Value {
    Value::Double(format_score(v))
}

impl Session {
    /// Runs `f` on the sorted set of `key` (`None`: no key), counting the lookup.
    pub(super) fn zpeek<R>(
        &mut self,
        key: &[u8],
        f: impl FnOnce(Option<&ZSet>) -> R,
    ) -> Result<R, KErr> {
        self.peek_value(key, |slot| match slot.map(|s| &s.data) {
            None => Ok(f(None)),
            Some(Stored::ZSet(z)) => Ok(f(Some(z))),
            Some(_) => Err(KErr::WrongType),
        })
    }

    /// Changes the sorted set of `key` in place: `None` without calling `f` when there is no
    /// key and `create` is false. An emptied set is removed.
    pub(super) fn zupdate<R>(
        &mut self,
        key: &[u8],
        grow: usize,
        create: bool,
        f: impl FnOnce(&mut ZSet, &mut Delta) -> R,
    ) -> Result<Option<R>, KErr> {
        let db = self.db;
        let r = self.view(|v| {
            v.update_slot(db, key, grow, |slot| {
                let mut d = Delta::default();
                let fresh = slot.is_none();
                let r = match slot {
                    None if !create => Ok(None),
                    None => {
                        let mut z = ZSet::default();
                        let r = f(&mut z, &mut d);
                        if !z.is_empty() {
                            *slot = Some(Slot {
                                data: Stored::ZSet(z),
                                expire_at_ms: None,
                            });
                        }
                        Ok(Some(r))
                    }
                    Some(Slot {
                        data: Stored::ZSet(z),
                        ..
                    }) => {
                        let r = f(z, &mut d);
                        let empty = z.is_empty();
                        if empty {
                            *slot = None;
                        }
                        Ok(Some(r))
                    }
                    Some(_) => Err(KErr::WrongType),
                };
                // A new key that stayed empty is no change.
                if fresh && slot.is_none() {
                    (r, 0, 0)
                } else {
                    (r, d.added, d.removed)
                }
            })
        });
        r.unwrap_or(Err(KErr::Full))
    }

    /// The reply of a failed keyspace operation or of a persona text.
    fn zerr(&mut self, spec: &ReplySpec, canon: &str, args: &[Bytes]) -> Done {
        Done::reply(self.err(spec, canon, args))
    }

    /// A range of members, with scores as the protocol gives them.
    pub(super) fn zmembers(&self, items: Vec<(Bytes, f64)>, scores: bool) -> Value {
        if !scores {
            return Value::Array(items.into_iter().map(|(m, _)| Value::Bulk(m)).collect());
        }
        if self.proto >= 3 {
            Value::Array(
                items
                    .into_iter()
                    .map(|(m, s)| Value::Array(vec![Value::Bulk(m), double(s)]))
                    .collect(),
            )
        } else {
            Value::Array(
                items
                    .into_iter()
                    .flat_map(|(m, s)| [Value::Bulk(m), double(s)])
                    .collect(),
            )
        }
    }

    /// The sorted-set commands; `None`: not one of them.
    pub(super) fn zset_cmd(&mut self, canon: &str, args: &[Bytes]) -> Option<Done> {
        let spec = self.p.data_types.sorted_sets.clone()?;
        Some(match canon {
            "zadd" => self.zadd(&spec, canon, args),
            "zincrby" => self.zincrby(&spec, canon, args),
            "zscore" | "zmscore" => self.zscore(canon, args),
            "zcard" => match self.zpeek(arg(args, 1), |z| z.map_or(0, ZSet::len)) {
                Ok(n) => Done::reply(count(n)),
                Err(e) => Done::reply(self.kerr(e, canon, args)),
            },
            "zrank" | "zrevrank" => self.zrank(canon, args),
            "zrange" | "zrevrange" | "zrangebyscore" | "zrevrangebyscore" | "zrangebylex"
            | "zrevrangebylex" => self.zrange(&spec, canon, args),
            "zcount" | "zlexcount" => self.zcount(&spec, canon, args),
            "zrem" => self.zrem(canon, args),
            "zremrangebyrank" | "zremrangebyscore" | "zremrangebylex" => {
                self.zremrange(&spec, canon, args)
            }
            "zpopmin" | "zpopmax" => self.zpop(&spec, canon, args),
            "zmpop" => self.zmpop(&spec, canon, args),
            "zscan" => self.zscan(canon, args),
            _ => return None,
        })
    }

    fn zadd(&mut self, spec: &SortedSetSpec, canon: &str, args: &[Bytes]) -> Done {
        let (mut nx, mut xx, mut gt, mut lt, mut ch, mut incr) =
            (false, false, false, false, false, false);
        let mut i = 2;
        while i < args.len() {
            match upper(arg(args, i)).as_str() {
                "NX" => nx = true,
                "XX" => xx = true,
                "GT" => gt = true,
                "LT" => lt = true,
                "CH" => ch = true,
                "INCR" => incr = true,
                _ => break,
            }
            i += 1;
        }
        let rest = args.get(i..).unwrap_or(&[]);
        if rest.is_empty() || !rest.len().is_multiple_of(2) {
            return self.zerr(&self.p.errors.syntax.clone(), canon, args);
        }
        if nx && xx {
            return self.zerr(&spec.xx_nx, canon, args);
        }
        if (gt && nx) || (lt && nx) || (gt && lt) {
            return self.zerr(&spec.gt_lt_nx, canon, args);
        }
        if incr && rest.len() > 2 {
            return self.zerr(&spec.incr_single, canon, args);
        }
        let mut pairs = Vec::with_capacity(rest.len() / 2);
        for p in rest.chunks(2) {
            let Some(score) = p.first().and_then(|s| parse_score(s)) else {
                return self.zerr(&spec.not_float, canon, args);
            };
            pairs.push((score, p.get(1).cloned().unwrap_or_default()));
        }
        let grow = pairs.iter().map(|(_, m)| member_bytes(m)).sum();
        let key = arg(args, 1).to_vec();
        // (added, updated, the result of INCR, the increment made NaN)
        let r = self.zupdate(&key, grow, true, |z, d| {
            let (mut added, mut updated) = (0usize, 0usize);
            let mut last = None;
            for (score, m) in pairs {
                let old = z.score(&m);
                let new = match old {
                    Some(_) if nx => continue,
                    None if xx => continue,
                    Some(old) if incr => old + score,
                    _ => score,
                };
                let Some(new_score) = Score::new(new) else {
                    return (added, updated, None, true);
                };
                if let Some(old) = old
                    && ((gt && new <= old) || (lt && new >= old))
                {
                    continue;
                }
                last = Some(new);
                match old {
                    None => {
                        d.inserted(&m);
                        z.insert(m, new_score);
                        added += 1;
                    }
                    Some(old) if Score::new(old) != Some(new_score) => {
                        d.rescored(&m);
                        z.insert(m, new_score);
                        updated += 1;
                    }
                    Some(_) => {}
                }
            }
            (added, updated, last, false)
        });
        match r {
            Err(e) => Done::reply(self.kerr(e, canon, args)),
            Ok(Some((_, _, _, true))) => self.zerr(&spec.nan, canon, args),
            Ok(r) => {
                let (added, updated, last, _) = r.unwrap_or((0, 0, None, false));
                if added + updated == 0 {
                    self.prop = Prop::Nothing;
                }
                if incr {
                    Done::reply(Reply::V(last.map_or(Value::Null, double)))
                } else {
                    Done::reply(count(if ch { added + updated } else { added }))
                }
            }
        }
    }

    fn zincrby(&mut self, spec: &SortedSetSpec, canon: &str, args: &[Bytes]) -> Done {
        let Some(by) = parse_score(arg(args, 2)) else {
            return self.zerr(&spec.not_float, canon, args);
        };
        let key = arg(args, 1).to_vec();
        let m = args.get(3).cloned().unwrap_or_default();
        let grow = member_bytes(&m);
        let r = self.zupdate(&key, grow, true, |z, d| {
            let old = z.score(&m);
            let new = old.unwrap_or(0.0) + by;
            let score = Score::new(new)?;
            let changed = old.is_none_or(|o| Score::new(o) != Some(score));
            if old.is_none() {
                d.inserted(&m);
            } else if changed {
                d.rescored(&m);
            }
            if changed {
                z.insert(m, score);
            }
            Some((new, changed))
        });
        match r {
            Err(e) => Done::reply(self.kerr(e, canon, args)),
            Ok(Some(Some((new, changed)))) => {
                if !changed {
                    self.prop = Prop::Nothing;
                }
                Done::reply(Reply::V(double(new)))
            }
            Ok(_) => self.zerr(&spec.nan, canon, args),
        }
    }

    fn zscore(&mut self, canon: &str, args: &[Bytes]) -> Done {
        let members = args.get(2..).unwrap_or(&[]).to_vec();
        let r = self.zpeek(arg(args, 1), |z| {
            members
                .iter()
                .map(|m| z.and_then(|z| z.score(m)).map_or(Value::Null, double))
                .collect::<Vec<_>>()
        });
        match r {
            Err(e) => Done::reply(self.kerr(e, canon, args)),
            Ok(mut v) if canon == "zscore" => Done::reply(Reply::V(v.pop().unwrap_or(Value::Null))),
            Ok(v) => Done::reply(Reply::V(Value::Array(v))),
        }
    }

    fn zrank(&mut self, canon: &str, args: &[Bytes]) -> Done {
        let with_score = match args.len() {
            3 => false,
            4 if upper(arg(args, 3)) == "WITHSCORE" => true,
            4 => return self.zerr(&self.p.errors.syntax.clone(), canon, args),
            _ => return self.zerr(&self.p.errors.wrong_arity.clone(), canon, args),
        };
        let m = args.get(2).cloned().unwrap_or_default();
        let rev = canon == "zrevrank";
        let r = self.zpeek(arg(args, 1), |z| {
            let z = z?;
            let rank = z.rank(&m)?;
            let rank = if rev { z.len() - 1 - rank } else { rank };
            Some((rank, z.score(&m)?))
        });
        match r {
            Err(e) => Done::reply(self.kerr(e, canon, args)),
            Ok(None) if with_score => Done::reply(Reply::V(Value::NullArray)),
            Ok(None) => Done::reply(null()),
            Ok(Some((rank, score))) if with_score => Done::reply(Reply::V(Value::Array(vec![
                Value::Integer(i64::try_from(rank).unwrap_or(i64::MAX)),
                double(score),
            ]))),
            Ok(Some((rank, _))) => Done::reply(count(rank)),
        }
    }

    /// The range of `start` and `stop` read as `by`, or the error to answer.
    fn zparse_range(
        &mut self,
        spec: &SortedSetSpec,
        by: By,
        canon: &str,
        args: &[Bytes],
        start: &Bytes,
        stop: &Bytes,
    ) -> Result<Range, Done> {
        match by {
            By::Rank => match (parse_int(start), parse_int(stop)) {
                (Some(a), Some(b)) => Ok(Range::Rank(a, b)),
                _ => Err(self.zerr(&self.p.errors.not_integer.clone(), canon, args)),
            },
            By::Score => match (ScoreBound::parse(start), ScoreBound::parse(stop)) {
                (Some(a), Some(b)) => Ok(Range::Score(a, b)),
                _ => Err(self.zerr(&spec.score_range, canon, args)),
            },
            By::Lex => match (LexBound::parse(start), LexBound::parse(stop)) {
                (Some(a), Some(b)) => Ok(Range::Lex(a, b)),
                _ => Err(self.zerr(&spec.lex_range, canon, args)),
            },
        }
    }

    fn zrange(&mut self, spec: &SortedSetSpec, canon: &str, args: &[Bytes]) -> Done {
        let generic = canon == "zrange";
        let mut by = match canon {
            "zrangebyscore" | "zrevrangebyscore" => By::Score,
            "zrangebylex" | "zrevrangebylex" => By::Lex,
            _ => By::Rank,
        };
        let mut rev = canon.starts_with("zrevr");
        let (mut limit, mut scores) = (None, false);
        let mut i = 4;
        while i < args.len() {
            let left = args.len() - i - 1;
            match upper(arg(args, i)).as_str() {
                "WITHSCORES" if generic || by != By::Lex => scores = true,
                "LIMIT" if left >= 2 && (generic || by != By::Rank) => {
                    let (Some(off), Some(n)) =
                        (parse_int(arg(args, i + 1)), parse_int(arg(args, i + 2)))
                    else {
                        return self.zerr(&self.p.errors.not_integer.clone(), canon, args);
                    };
                    limit = Some((off, n));
                    i += 2;
                }
                "REV" if generic => rev = true,
                "BYSCORE" if generic && by == By::Rank => by = By::Score,
                "BYLEX" if generic && by == By::Rank => by = By::Lex,
                _ => return self.zerr(&self.p.errors.syntax.clone(), canon, args),
            }
            i += 1;
        }
        if limit.is_some() && by == By::Rank {
            return self.zerr(&spec.limit_without_by, canon, args);
        }
        if scores && by == By::Lex {
            return self.zerr(&spec.bylex_withscores, canon, args);
        }
        // Reversed score and lex ranges are given high end first.
        let (a, b) = if rev && by != By::Rank {
            (3, 2)
        } else {
            (2, 3)
        };
        let start = args.get(a).cloned().unwrap_or_default();
        let stop = args.get(b).cloned().unwrap_or_default();
        let range = match self.zparse_range(spec, by, canon, args, &start, &stop) {
            Ok(r) => r,
            Err(d) => return d,
        };
        let r = self.zpeek(arg(args, 1), |z| {
            z.map_or_else(Vec::new, |z| in_range(&range, z, rev))
        });
        match r {
            Err(e) => Done::reply(self.kerr(e, canon, args)),
            Ok(mut items) => {
                if let Some((off, n)) = limit {
                    let off = usize::try_from(off).unwrap_or(usize::MAX);
                    let n = usize::try_from(n).unwrap_or(usize::MAX);
                    items = items.into_iter().skip(off).take(n).collect();
                }
                Done::reply(Reply::V(self.zmembers(items, scores)))
            }
        }
    }

    fn zcount(&mut self, spec: &SortedSetSpec, canon: &str, args: &[Bytes]) -> Done {
        let by = if canon == "zcount" {
            By::Score
        } else {
            By::Lex
        };
        let start = args.get(2).cloned().unwrap_or_default();
        let stop = args.get(3).cloned().unwrap_or_default();
        let range = match self.zparse_range(spec, by, canon, args, &start, &stop) {
            Ok(r) => r,
            Err(d) => return d,
        };
        let r = self.zpeek(arg(args, 1), |z| {
            z.map_or(0, |z| in_range(&range, z, false).len())
        });
        match r {
            Err(e) => Done::reply(self.kerr(e, canon, args)),
            Ok(n) => Done::reply(count(n)),
        }
    }

    /// Removes `members`; how many were there.
    fn zremove(&mut self, key: &[u8], members: &[Bytes]) -> Result<usize, KErr> {
        let r = self.zupdate(key, 0, false, |z, d| {
            let mut n = 0usize;
            for m in members {
                if z.remove(m).is_some() {
                    d.removed_member(m);
                    n += 1;
                }
            }
            n
        })?;
        let n = r.unwrap_or(0);
        if n == 0 {
            self.prop = Prop::Nothing;
        }
        Ok(n)
    }

    fn zrem(&mut self, canon: &str, args: &[Bytes]) -> Done {
        match self.zremove(arg(args, 1), args.get(2..).unwrap_or(&[])) {
            Ok(n) => Done::reply(count(n)),
            Err(e) => Done::reply(self.kerr(e, canon, args)),
        }
    }

    fn zremrange(&mut self, spec: &SortedSetSpec, canon: &str, args: &[Bytes]) -> Done {
        let by = match canon {
            "zremrangebyrank" => By::Rank,
            "zremrangebyscore" => By::Score,
            _ => By::Lex,
        };
        let start = args.get(2).cloned().unwrap_or_default();
        let stop = args.get(3).cloned().unwrap_or_default();
        let range = match self.zparse_range(spec, by, canon, args, &start, &stop) {
            Ok(r) => r,
            Err(d) => return d,
        };
        let key = arg(args, 1).to_vec();
        let members = match self.zpeek(&key, |z| {
            z.map_or_else(Vec::new, |z| {
                in_range(&range, z, false)
                    .into_iter()
                    .map(|(m, _)| m)
                    .collect::<Vec<_>>()
            })
        }) {
            Ok(m) => m,
            Err(e) => return Done::reply(self.kerr(e, canon, args)),
        };
        match self.zremove(&key, &members) {
            Ok(n) => Done::reply(count(n)),
            Err(e) => Done::reply(self.kerr(e, canon, args)),
        }
    }

    /// Pops up to `n` members; `None` when the key is missing.
    pub(super) fn zpop_members(
        &mut self,
        key: &[u8],
        max: bool,
        n: usize,
    ) -> Result<Option<Vec<(Bytes, f64)>>, KErr> {
        self.zupdate(key, 0, false, |z, d| {
            let mut out = Vec::new();
            while out.len() < n {
                let Some((m, s)) = z.pop(max) else { break };
                d.removed_member(&m);
                out.push((m, s));
            }
            out
        })
    }

    fn zpop(&mut self, spec: &SortedSetSpec, canon: &str, args: &[Bytes]) -> Done {
        let n = match args.len() {
            2 => None,
            3 => match parse_int(arg(args, 2)) {
                Some(n) if n >= 0 => Some(usize::try_from(n).unwrap_or(usize::MAX)),
                _ => return self.zerr(&spec.negative_count, canon, args),
            },
            _ => return self.zerr(&self.p.errors.syntax.clone(), canon, args),
        };
        let max = canon == "zpopmax";
        let r = self.zpop_members(arg(args, 1), max, n.unwrap_or(1));
        match r {
            Err(e) => Done::reply(self.kerr(e, canon, args)),
            Ok(items) => {
                let items = items.unwrap_or_default();
                if items.is_empty() {
                    self.prop = Prop::Nothing;
                }
                // Without a count the pair is flat in both protocols.
                let v = if n.is_none() {
                    Value::Array(
                        items
                            .into_iter()
                            .flat_map(|(m, s)| [Value::Bulk(m), double(s)])
                            .collect(),
                    )
                } else {
                    self.zmembers(items, true)
                };
                Done::reply(Reply::V(v))
            }
        }
    }

    /// The reply of a multi-key pop from `key`: the key and member and score pairs.
    pub(super) fn zmpop_reply(&self, key: Bytes, items: Vec<(Bytes, f64)>) -> Value {
        Value::Array(vec![
            Value::Bulk(key),
            Value::Array(
                items
                    .into_iter()
                    .map(|(m, s)| Value::Array(vec![Value::Bulk(m), double(s)]))
                    .collect(),
            ),
        ])
    }

    /// The write a pop from `key` streams to replicas.
    pub(super) fn zpop_prop(key: &Bytes, max: bool, n: Option<usize>) -> Prop {
        let name: &'static [u8] = if max { b"ZPOPMAX" } else { b"ZPOPMIN" };
        let mut cmd = vec![Bytes::from_static(name), key.clone()];
        if let Some(n) = n {
            cmd.push(Bytes::from(n.to_string()));
        }
        Prop::Instead(vec![cmd])
    }

    fn zmpop(&mut self, spec: &SortedSetSpec, canon: &str, args: &[Bytes]) -> Done {
        let (keys, max, n) = match self.parse_mpop(
            args,
            1,
            ("MIN", "MAX"),
            &spec.numkeys_zero,
            &spec.count_zero,
            canon,
        ) {
            Ok(x) => x,
            Err(d) => return d,
        };
        for key in keys {
            match self.zpop_members(&key, max, n) {
                Err(e) => return Done::reply(self.kerr(e, canon, args)),
                Ok(Some(items)) => {
                    self.prop = Self::zpop_prop(&key, max, Some(items.len()));
                    let v = self.zmpop_reply(key, items);
                    return Done::reply(Reply::V(v));
                }
                Ok(None) => {}
            }
        }
        self.prop = Prop::Nothing;
        Done::reply(Reply::V(Value::NullArray))
    }

    /// `numkeys key… END [COUNT n]`, `numkeys` at `args[at]`: the keys, whether the second
    /// end was named and the count.
    pub(super) fn parse_mpop(
        &mut self,
        args: &[Bytes],
        at: usize,
        ends: (&str, &str),
        numkeys_zero: &ReplySpec,
        count_zero: &ReplySpec,
        canon: &str,
    ) -> Result<(Vec<Bytes>, bool, usize), Done> {
        let syntax = self.p.errors.syntax.clone();
        let n = match parse_int(arg(args, at)) {
            Some(n) if n > 0 => usize::try_from(n).unwrap_or(usize::MAX),
            _ => return Err(self.zerr(numkeys_zero, canon, args)),
        };
        let first = at.saturating_add(1);
        let end = first.saturating_add(n);
        if end >= args.len() {
            return Err(self.zerr(&syntax, canon, args));
        }
        let keys = args.get(first..end).unwrap_or(&[]).to_vec();
        let word = upper(arg(args, end));
        let second = if word == ends.1 {
            true
        } else if word == ends.0 {
            false
        } else {
            return Err(self.zerr(&syntax, canon, args));
        };
        let mut i = end + 1;
        let mut popped = None;
        while i < args.len() {
            if upper(arg(args, i)) != "COUNT" || popped.is_some() || i + 1 >= args.len() {
                return Err(self.zerr(&syntax, canon, args));
            }
            popped = match parse_int(arg(args, i + 1)) {
                Some(c) if c > 0 => Some(usize::try_from(c).unwrap_or(usize::MAX)),
                _ => return Err(self.zerr(count_zero, canon, args)),
            };
            i += 2;
        }
        Ok((keys, second, popped.unwrap_or(1)))
    }

    fn zscan(&mut self, canon: &str, args: &[Bytes]) -> Done {
        if std::str::from_utf8(arg(args, 2))
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .is_none()
        {
            return self.zerr(&self.p.errors.invalid_cursor.clone(), canon, args);
        }
        // The key is looked up before the options are read: none, an empty scan.
        match self.zpeek(arg(args, 1), |z| z.is_some()) {
            Err(e) => return Done::reply(self.kerr(e, canon, args)),
            Ok(false) => {
                return Done::reply(Reply::V(Value::Array(vec![
                    Value::Bulk(Bytes::from_static(b"0")),
                    Value::Array(Vec::new()),
                ])));
            }
            Ok(true) => {}
        }
        let mut pat = None;
        let mut i = 3;
        while i < args.len() {
            let Some(val) = args.get(i + 1) else {
                return self.zerr(&self.p.errors.syntax.clone(), canon, args);
            };
            match upper(arg(args, i)).as_str() {
                "MATCH" => pat = Some(val.clone()),
                "COUNT" => match parse_int(val) {
                    Some(n) if n >= 1 => {}
                    Some(_) => return self.zerr(&self.p.errors.syntax.clone(), canon, args),
                    None => {
                        return self.zerr(&self.p.errors.not_integer.clone(), canon, args);
                    }
                },
                _ => return self.zerr(&self.p.errors.syntax.clone(), canon, args),
            }
            i += 2;
        }
        // The whole set in one pass, as a listpack-encoded set is scanned.
        let r = self.zpeek(arg(args, 1), |z| {
            z.map_or_else(Vec::new, |z| {
                z.iter()
                    .filter(|(m, _)| pat.as_deref().is_none_or(|p| glob_match(p, m, false)))
                    .flat_map(|(m, s)| {
                        [
                            Value::Bulk(m.clone()),
                            Value::Bulk(Bytes::from(format_score(s))),
                        ]
                    })
                    .collect::<Vec<_>>()
            })
        });
        match r {
            Err(e) => Done::reply(self.kerr(e, canon, args)),
            Ok(items) => Done::reply(Reply::V(Value::Array(vec![
                Value::Bulk(Bytes::from_static(b"0")),
                Value::Array(items),
            ]))),
        }
    }
}
