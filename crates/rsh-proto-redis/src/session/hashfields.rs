//! Expiry of hash fields (`data_types.hash_commands.expiry`): `HEXPIRE` and its relatives,
//! `HTTL` and its relatives, `HPERSIST`, `HGETDEL`, `HGETEX` and `HSETEX`, with the order of
//! checks and the replication stream of Redis 8.12.2.

use std::collections::HashSet;

use bytes::Bytes;

use super::server::Prop;
use super::{Done, KErr, Reply, Session, arg, int, parse_int, upper};
use crate::data_types::{CoreSpec, HashExpirySpec};
use crate::hash_value::{HashValue, Rewrite};
use crate::keyspace::{Slot, Stored};
use crate::persona::ReplySpec;
use crate::rdb::CompactLimits;
use crate::resp::Value;

/// The condition words of `HEXPIRE`.
#[derive(Clone, Copy, Default)]
struct Conditions {
    nx: bool,
    xx: bool,
    gt: bool,
    lt: bool,
}

impl Conditions {
    fn set(&mut self, word: &str) -> bool {
        match word {
            "NX" => self.nx = true,
            "XX" => self.xx = true,
            "GT" => self.gt = true,
            "LT" => self.lt = true,
            _ => return false,
        }
        true
    }

    fn exclusive(self) -> bool {
        [self.nx, self.xx, self.gt, self.lt]
            .iter()
            .filter(|b| **b)
            .count()
            > 1
    }

    /// The field with the expiry `cur` takes the time `at`.
    fn allow(self, cur: Option<u64>, at: u64) -> bool {
        !(self.nx && cur.is_some()
            || self.xx && cur.is_none()
            || self.gt && cur.is_none_or(|c| at <= c)
            || self.lt && cur.is_some_and(|c| at >= c))
    }
}

/// An expiry option of `HGETEX` or `HSETEX`.
#[derive(Clone, Copy, PartialEq)]
enum Life {
    /// No option: `HGETEX` leaves the times alone, `HSETEX` takes them away.
    Default,
    At(u64),
    Keep,
    Persist,
}

/// What [`Session::hash_change`] did to the hash.
struct Changed<R> {
    result: R,
    /// Something a watcher or a replica would see.
    logical: bool,
}

/// `true` when the hash is held compact, where fields keep the order of their expiry.
fn compact(limits: Option<&CompactLimits>, h: &HashValue) -> bool {
    limits.is_some_and(|c| h.fits(c.hash_max_entries, c.hash_max_value))
}

/// Gives the field at `field` the expiry `time`; in a large hash without moving it.
fn put_time(h: &mut HashValue, limits: Option<&CompactLimits>, field: &[u8], time: Option<u64>) {
    if compact(limits, h) {
        if let Some(i) = h.iter().position(|(f, _)| f.as_ref() == field) {
            h.set_expiry(i, time, true);
        }
    } else {
        h.set_time(field, time);
    }
}

fn word(s: &str) -> Bytes {
    Bytes::copy_from_slice(s.as_bytes())
}

/// `<command> key <middle…> FIELDS n <fields…>`, as it is propagated.
fn propagated(command: &str, key: &[u8], middle: &[String], fields: &[Bytes]) -> Vec<Bytes> {
    let mut out = vec![word(command), Bytes::copy_from_slice(key)];
    out.extend(middle.iter().map(|m| Bytes::from(m.clone())));
    out.push(word("FIELDS"));
    out.push(Bytes::from(fields.len().to_string()));
    out.extend_from_slice(fields);
    out
}

impl Session {
    fn hfe_err(&mut self, spec: &ReplySpec, canon: &str, args: &[Bytes]) -> Done {
        Done::reply(self.err(spec, canon, args))
    }

    fn hfe_unknown(
        &mut self,
        spec: &HashExpirySpec,
        canon: &str,
        args: &[Bytes],
        i: usize,
    ) -> Done {
        let vars = vec![("arg", crate::session::raw_text(arg(args, i)))];
        Done::reply(self.err_with(&spec.unknown_argument, canon, args, vars))
    }

    fn hfe_arity(&mut self, canon: &str, args: &[Bytes]) -> Done {
        let spec = self.p.errors.wrong_arity.clone();
        self.hfe_err(&spec, canon, args)
    }

    /// Whether `key` holds a hash; the refusal when it holds something else.
    fn hash_there(&mut self, canon: &str, args: &[Bytes]) -> Result<bool, Done> {
        let there = self.peek_value(arg(args, 1), |s| match s.map(|s| &s.data) {
            None => Ok(false),
            Some(Stored::Hash(_)) => Ok(true),
            Some(_) => Err(KErr::WrongType),
        });
        there.map_err(|e| Done::reply(self.kerr(e, canon, args)))
    }

    /// A time argument, as Unix milliseconds.
    fn field_time(
        &mut self,
        spec: &HashExpirySpec,
        canon: &str,
        args: &[Bytes],
        i: usize,
        unit: u64,
        absolute: bool,
    ) -> Result<u64, Done> {
        let Some(n) = parse_int(arg(args, i)) else {
            let e = self.p.errors.not_integer.clone();
            return Err(self.hfe_err(&e, canon, args));
        };
        let Ok(n) = u64::try_from(n) else {
            return Err(self.hfe_err(&spec.negative_time, canon, args));
        };
        let now = self.now_ms();
        n.checked_mul(unit)
            .and_then(|ms| {
                if absolute {
                    Some(ms)
                } else {
                    ms.checked_add(now)
                }
            })
            .filter(|at| *at <= spec.max_time_ms)
            .ok_or_else(|| self.hfe_err(&spec.invalid_time, canon, args))
    }

    /// Changes the hash at `key` in place; `None`: there is none. A hash left empty goes.
    fn hash_change<R>(
        &mut self,
        canon: &str,
        args: &[Bytes],
        grow: usize,
        f: impl FnOnce(&mut HashValue) -> Changed<R>,
    ) -> Result<Option<R>, Done> {
        let (db, key) = (self.db, arg(args, 1).to_vec());
        let done = self.view(|v| {
            v.own(db, &key)?;
            v.update_slot(db, &key, grow, |slot| {
                let Some(Slot {
                    data: Stored::Hash(h),
                    ..
                }) = slot
                else {
                    return (None, 0, 0);
                };
                let before = h.size().max(1);
                let changed = f(h);
                if h.is_empty() {
                    *slot = None;
                    return (Some(changed), 0, before);
                }
                if changed.logical {
                    let after = h.size().max(1);
                    (Some(changed), after, before)
                } else {
                    (Some(changed), 0, 0)
                }
            })
        });
        match done {
            Ok(c) => {
                if c.as_ref().is_none_or(|c| !c.logical) {
                    self.prop = Prop::Nothing;
                }
                Ok(c.map(|c| c.result))
            }
            Err(_) => Err(Done::reply(self.kerr(KErr::Full, canon, args))),
        }
    }

    /// The hash field expiry commands.
    pub(super) fn hash_expiry_cmd(
        &mut self,
        spec: &HashExpirySpec,
        core: &CoreSpec,
        canon: &str,
        args: &[Bytes],
    ) -> Done {
        let done = match canon {
            "hexpire" | "hpexpire" | "hexpireat" | "hpexpireat" => self.hexpire(spec, canon, args),
            "hgetex" => self.hgetex(spec, canon, args),
            "hsetex" => self.hsetex_timed(spec, canon, args),
            _ => self.hash_fields_of(core, canon, args),
        };
        done.unwrap_or_else(|refusal| refusal)
    }

    /// `HTTL`, `HPTTL`, `HEXPIRETIME`, `HPEXPIRETIME`, `HPERSIST` and `HGETDEL`.
    fn hash_fields_of(
        &mut self,
        core: &CoreSpec,
        canon: &str,
        args: &[Bytes],
    ) -> Result<Done, Done> {
        let there = self.hash_there(canon, args)?;
        let fields = self.hash_field_args(core, canon, args, 2, 1)?.to_vec();
        let limits = self.rdb_encoding().compact;
        match canon {
            "hpersist" => {
                let mut out = vec![-2i64; fields.len()];
                let mut gone: Vec<Bytes> = Vec::new();
                self.hash_change(canon, args, 0, |h| {
                    for (f, n) in fields.iter().zip(out.iter_mut()) {
                        if !h.iter().any(|(k, _)| k == f) {
                            continue;
                        }
                        if h.expiry(f).is_none() {
                            *n = -1;
                            continue;
                        }
                        put_time(h, limits.as_ref(), f, None);
                        gone.push(f.clone());
                        *n = 1;
                    }
                    Changed {
                        logical: !gone.is_empty(),
                        result: (),
                    }
                })?;
                if !there {
                    self.prop = Prop::Nothing;
                } else if !gone.is_empty() {
                    let key = arg(args, 1);
                    self.prop = Prop::Instead(vec![propagated("HPERSIST", key, &[], &gone)]);
                }
                Ok(Done::reply(Reply::V(Value::Array(
                    out.into_iter().map(Value::Integer).collect(),
                ))))
            }
            "hgetdel" => {
                let taken = self.hash_change(canon, args, 0, |h| {
                    let want: HashSet<&Bytes> = fields.iter().collect();
                    let mut values = std::collections::HashMap::new();
                    for (k, v) in h.iter() {
                        if want.contains(k) {
                            values.insert(k.clone(), v.clone());
                        }
                    }
                    // A field named twice is there once.
                    let out: Vec<Value> = fields
                        .iter()
                        .map(|f| values.remove(f).map_or(Value::Null, Value::Bulk))
                        .collect();
                    let logical = h.retain(|(k, _)| !want.contains(k));
                    Changed {
                        result: out,
                        logical,
                    }
                })?;
                let out = taken.unwrap_or_else(|| vec![Value::Null; fields.len()]);
                if !there {
                    self.prop = Prop::Nothing;
                }
                Ok(Done::reply(Reply::V(Value::Array(out))))
            }
            _ => {
                let now = self.now_ms();
                let out = self.peek_value(arg(args, 1), |s| {
                    let h = match s.map(|s| &s.data) {
                        Some(Stored::Hash(h)) => Some(h),
                        _ => None,
                    };
                    let present: HashSet<&Bytes> =
                        h.iter().flat_map(|h| h.iter().map(|(k, _)| k)).collect();
                    fields
                        .iter()
                        .map(|f| {
                            if !present.contains(f) {
                                return -2;
                            }
                            let Some(at) = h.and_then(|h| h.expiry(f)) else {
                                return -1;
                            };
                            let at = match canon {
                                "hpexpiretime" => at,
                                "hexpiretime" => at.saturating_add(999) / 1000,
                                "hpttl" => at.saturating_sub(now),
                                _ => at.saturating_sub(now).saturating_add(999) / 1000,
                            };
                            i64::try_from(at).unwrap_or(i64::MAX)
                        })
                        .map(Value::Integer)
                        .collect::<Vec<_>>()
                });
                self.prop = Prop::Nothing;
                Ok(Done::reply(Reply::V(Value::Array(out))))
            }
        }
    }

    fn hexpire(
        &mut self,
        spec: &HashExpirySpec,
        canon: &str,
        args: &[Bytes],
    ) -> Result<Done, Done> {
        let there = self.hash_there(canon, args)?;
        let unit = if canon.starts_with("hp") { 1 } else { 1000 };
        let at = self.field_time(spec, canon, args, 2, unit, canon.ends_with("at"))?;
        let mut when = Conditions::default();
        let mut fields: Option<&[Bytes]> = None;
        let mut i = 3;
        while i < args.len() {
            let option = upper(arg(args, i));
            if option == "FIELDS" {
                if fields.is_some() {
                    return Err(self.hfe_err(&spec.fields_twice, canon, args));
                }
                if args.len() < i.saturating_add(3) {
                    return Err(self.hfe_err(&spec.requires_fields, canon, args));
                }
                let n = match parse_int(arg(args, i + 1)).map(usize::try_from) {
                    Some(Ok(n)) if n > 0 => n,
                    _ => return Err(self.hfe_err(&spec.num_fields, canon, args)),
                };
                let start = i + 2;
                let Some(named) = start.checked_add(n).and_then(|end| args.get(start..end)) else {
                    return Err(self.hfe_err(&spec.field_count, canon, args));
                };
                fields = Some(named);
                i = start.saturating_add(n);
                continue;
            }
            if !when.set(&option) {
                return Err(self.hfe_unknown(spec, canon, args, i));
            }
            i += 1;
        }
        let Some(fields) = fields else {
            return Err(self.hfe_err(&spec.fields_absent, canon, args));
        };
        if when.exclusive() {
            let e = spec.conditions.clone();
            return Err(self.hfe_err(&e, canon, args));
        }
        let now = self.now_ms();
        let limits = self.rdb_encoding().compact;
        let mut out = vec![-2i64; fields.len()];
        let mut timed: Vec<Bytes> = Vec::new();
        let mut gone: Vec<Bytes> = Vec::new();
        self.hash_change(canon, args, fields.len().saturating_mul(24), |h| {
            h.keep_times();
            let present: HashSet<Bytes> = h.iter().map(|(k, _)| k.clone()).collect();
            let mut removed: HashSet<&Bytes> = HashSet::new();
            for (f, n) in fields.iter().zip(out.iter_mut()) {
                if !present.contains(f) || removed.contains(f) {
                    continue;
                }
                if !when.allow(h.expiry(f), at) {
                    *n = 0;
                } else if at <= now {
                    removed.insert(f);
                    gone.push(f.clone());
                    *n = 2;
                } else {
                    put_time(h, limits.as_ref(), f, Some(at));
                    timed.push(f.clone());
                    *n = 1;
                }
            }
            if !removed.is_empty() {
                h.retain(|(k, _)| !removed.contains(k));
            }
            Changed {
                logical: !timed.is_empty() || !gone.is_empty(),
                result: (),
            }
        })?;
        let key = arg(args, 1);
        let mut feed = Vec::new();
        if !gone.is_empty() {
            let mut del = vec![word("HDEL"), Bytes::copy_from_slice(key)];
            del.extend(gone);
            feed.push(del);
        }
        if !timed.is_empty() {
            feed.push(propagated("HPEXPIREAT", key, &[at.to_string()], &timed));
        }
        self.prop = if there && !feed.is_empty() {
            Prop::Instead(feed)
        } else {
            Prop::Nothing
        };
        Ok(Done::reply(Reply::V(Value::Array(
            out.into_iter().map(Value::Integer).collect(),
        ))))
    }

    fn hgetex(&mut self, spec: &HashExpirySpec, canon: &str, args: &[Bytes]) -> Result<Done, Done> {
        let there = self.hash_there(canon, args)?;
        let mut life = Life::Default;
        let mut fields: Option<&[Bytes]> = None;
        let mut i = 2;
        while i < args.len() {
            let option = upper(arg(args, i));
            match option.as_str() {
                "EX" | "PX" | "EXAT" | "PXAT" | "PERSIST" => {
                    if life != Life::Default {
                        return Err(self.hfe_err(&spec.getex_options, canon, args));
                    }
                    if option == "PERSIST" {
                        life = Life::Persist;
                        i += 1;
                    } else {
                        let unit = if option.starts_with('P') { 1 } else { 1000 };
                        let absolute = option.ends_with("AT");
                        life =
                            Life::At(self.field_time(spec, canon, args, i + 1, unit, absolute)?);
                        i += 2;
                    }
                }
                "FIELDS" => {
                    if fields.is_some() {
                        return Err(self.hfe_err(&spec.fields_twice, canon, args));
                    }
                    if args.len() < i.saturating_add(2) {
                        return Err(self.hfe_arity(canon, args));
                    }
                    let n = match parse_int(arg(args, i + 1)).map(usize::try_from) {
                        Some(Ok(n)) if n > 0 => n,
                        _ => return Err(self.hfe_err(&spec.invalid_fields, canon, args)),
                    };
                    let start = i + 2;
                    let Some(named) = start.checked_add(n).and_then(|end| args.get(start..end))
                    else {
                        return Err(self.hfe_err(&spec.field_count, canon, args));
                    };
                    fields = Some(named);
                    i = start.saturating_add(n);
                }
                _ => return Err(self.hfe_unknown(spec, canon, args, i)),
            }
        }
        let Some(fields) = fields else {
            return Err(self.hfe_err(&spec.fields_absent, canon, args));
        };
        let now = self.now_ms();
        let limits = self.rdb_encoding().compact;
        let mut out = vec![Value::Null; fields.len()];
        let mut timed: Vec<Bytes> = Vec::new();
        let mut gone: Vec<Bytes> = Vec::new();
        let mut persisted: Vec<Bytes> = Vec::new();
        self.hash_change(canon, args, fields.len().saturating_mul(24), |h| {
            if life != Life::Default {
                h.keep_times();
            }
            let values: std::collections::HashMap<Bytes, Bytes> =
                h.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
            let mut removed: HashSet<&Bytes> = HashSet::new();
            for (f, slot) in fields.iter().zip(out.iter_mut()) {
                if removed.contains(f) {
                    continue;
                }
                let Some(value) = values.get(f) else {
                    continue;
                };
                *slot = Value::Bulk(value.clone());
                match life {
                    Life::At(at) if at <= now => {
                        removed.insert(f);
                        gone.push(f.clone());
                    }
                    Life::At(at) => {
                        put_time(h, limits.as_ref(), f, Some(at));
                        timed.push(f.clone());
                    }
                    Life::Persist if h.expiry(f).is_some() => {
                        put_time(h, limits.as_ref(), f, None);
                        persisted.push(f.clone());
                    }
                    Life::Persist | Life::Default | Life::Keep => {}
                }
            }
            if !removed.is_empty() {
                h.retain(|(k, _)| !removed.contains(k));
            }
            Changed {
                logical: !(timed.is_empty() && gone.is_empty() && persisted.is_empty()),
                result: (),
            }
        })?;
        let key = arg(args, 1);
        let feed = match life {
            Life::At(at) if !timed.is_empty() => {
                vec![propagated("HPEXPIREAT", key, &[at.to_string()], &timed)]
            }
            _ if !gone.is_empty() => {
                let mut del = vec![word("HDEL"), Bytes::copy_from_slice(key)];
                del.extend(gone);
                vec![del]
            }
            _ if !persisted.is_empty() => vec![propagated("HPERSIST", key, &[], &persisted)],
            _ => Vec::new(),
        };
        self.prop = if there && !feed.is_empty() {
            Prop::Instead(feed)
        } else {
            Prop::Nothing
        };
        Ok(Done::reply(Reply::V(Value::Array(out))))
    }

    fn hsetex_timed(
        &mut self,
        spec: &HashExpirySpec,
        canon: &str,
        args: &[Bytes],
    ) -> Result<Done, Done> {
        let (mut fnx, mut fxx) = (false, false);
        let mut life = Life::Default;
        let mut pairs: Option<&[Bytes]> = None;
        let mut i = 2;
        while i < args.len() {
            let option = upper(arg(args, i));
            match option.as_str() {
                "FNX" | "FXX" => {
                    if fnx || fxx {
                        return Err(self.hfe_err(&spec.setex_conditions, canon, args));
                    }
                    fnx = option == "FNX";
                    fxx = !fnx;
                    i += 1;
                }
                "EX" | "PX" | "EXAT" | "PXAT" | "KEEPTTL" => {
                    if life != Life::Default {
                        return Err(self.hfe_err(&spec.setex_options, canon, args));
                    }
                    if option == "KEEPTTL" {
                        life = Life::Keep;
                        i += 1;
                    } else {
                        let unit = if option.starts_with('P') { 1 } else { 1000 };
                        let absolute = option.ends_with("AT");
                        life =
                            Life::At(self.field_time(spec, canon, args, i + 1, unit, absolute)?);
                        i += 2;
                    }
                }
                "FIELDS" => {
                    if pairs.is_some() {
                        return Err(self.hfe_err(&spec.fields_twice, canon, args));
                    }
                    if args.len() < i.saturating_add(2) {
                        return Err(self.hfe_arity(canon, args));
                    }
                    let n = match parse_int(arg(args, i + 1)).map(usize::try_from) {
                        Some(Ok(n)) if n > 0 => n,
                        _ => return Err(self.hfe_err(&spec.invalid_fields, canon, args)),
                    };
                    let start = i + 2;
                    let Some(named) = n
                        .checked_mul(2)
                        .and_then(|len| start.checked_add(len))
                        .and_then(|end| args.get(start..end))
                    else {
                        return Err(self.hfe_err(&spec.field_count, canon, args));
                    };
                    pairs = Some(named);
                    i = start.saturating_add(named.len());
                }
                _ => return Err(self.hfe_unknown(spec, canon, args, i)),
            }
        }
        let Some(pairs) = pairs else {
            return Err(self.hfe_err(&spec.fields_absent, canon, args));
        };
        let there = self.hash_there(canon, args)?;
        let pairs: Vec<(Bytes, Bytes)> = pairs
            .chunks_exact(2)
            .filter_map(|c| Some((c.first()?.clone(), c.get(1)?.clone())))
            .collect();
        let now = self.now_ms();
        let limits = self.rdb_encoding().compact;
        let grow = pairs
            .iter()
            .map(|(f, v)| f.len().saturating_add(v.len()).saturating_add(40))
            .fold(0usize, usize::saturating_add);
        let write = |h: &mut HashValue| -> bool {
            let present: HashSet<Bytes> = h.iter().map(|(k, _)| k.clone()).collect();
            let found = pairs.iter().filter(|(f, _)| present.contains(f)).count();
            if fnx && found > 0 || fxx && found < pairs.len() {
                return false;
            }
            if matches!(life, Life::At(_)) {
                h.keep_times();
            }
            let mut at: std::collections::HashMap<Bytes, usize> = h
                .iter()
                .enumerate()
                .map(|(i, (f, _))| (f.clone(), i))
                .collect();
            // With no option a field written again loses its expiry there and then.
            let mut times =
                (life == Life::Default && h.expiring() > 0).then(|| Rewrite::new(h.len()));
            for (f, v) in &pairs {
                match at.get(f).copied() {
                    Some(i) => {
                        if let Some(slot) = h.get_mut(i) {
                            slot.1 = v.clone();
                        }
                        if let Some(times) = &mut times {
                            times.written_again(h, i);
                        }
                    }
                    None => {
                        at.insert(f.clone(), h.len());
                        h.push((f.clone(), v.clone()));
                        if let Some(times) = &mut times {
                            times.appended();
                        }
                    }
                }
            }
            if let Some(times) = times {
                let ordered = compact(limits.as_ref(), h);
                times.finish(h, ordered);
            }
            // The times given follow the values, field by field.
            let mut removed: HashSet<&Bytes> = HashSet::new();
            for (f, _) in &pairs {
                match life {
                    Life::At(t) if t <= now => {
                        removed.insert(f);
                    }
                    Life::At(t) => put_time(h, limits.as_ref(), f, Some(t)),
                    Life::Default | Life::Keep | Life::Persist => {}
                }
            }
            if !removed.is_empty() {
                h.retain(|(k, _)| !removed.contains(k));
            }
            true
        };
        let written = if there {
            self.hash_change(canon, args, grow, |h| {
                let done = write(h);
                Changed {
                    result: done,
                    logical: done,
                }
            })?
        } else {
            None
        };
        let written = match written {
            Some(w) => w,
            None => {
                let mut h = HashValue::default();
                let done = write(&mut h);
                if done && !h.is_empty() {
                    let (db, key) = (self.db, arg(args, 1).to_vec());
                    let slot = Slot {
                        data: Stored::Hash(h),
                        expire_at_ms: None,
                    };
                    if self.view(|v| v.set_slot(db, &key, slot)).is_err() {
                        return Err(Done::reply(self.kerr(KErr::Full, canon, args)));
                    }
                }
                done
            }
        };
        if !written {
            self.prop = Prop::Nothing;
            return Ok(Done::reply(int(0)));
        }
        let key = arg(args, 1);
        let names: Vec<Bytes> = pairs.iter().map(|(f, _)| f.clone()).collect();
        self.prop = match life {
            Life::At(t) if t <= now => {
                let mut del = vec![word("HDEL"), Bytes::copy_from_slice(key)];
                del.extend(names);
                Prop::Instead(vec![del])
            }
            Life::At(t) => {
                let mut feed = vec![word("HSETEX"), Bytes::copy_from_slice(key)];
                feed.extend([word("PXAT"), Bytes::from(t.to_string()), word("FIELDS")]);
                feed.push(Bytes::from(pairs.len().to_string()));
                feed.extend(pairs.iter().flat_map(|(f, v)| [f.clone(), v.clone()]));
                Prop::Instead(vec![feed])
            }
            Life::Default | Life::Keep | Life::Persist => Prop::AsSent,
        };
        Ok(Done::reply(int(1)))
    }
}
