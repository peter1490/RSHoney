//! Streams (`data_types.streams`): `XADD`, `XLEN`, `XRANGE`, `XREVRANGE`, `XREAD`,
//! `XDEL` and `XTRIM`. Consumer groups are in [`super::groups`].

use bytes::Bytes;

use super::block::BlockOp;
use super::groups::ref_policy;
use super::server::Prop;
use super::{Done, KErr, Reply, Session, arg, bulk, count, null, parse_int, upper};
use crate::data_types::StreamSpec;
use crate::keyspace::{Slot, Stored};
use crate::persona::ReplySpec;
use crate::resp::Value;
use crate::stream_data::{NodeLimits, RefPolicy, TrimTo};
use crate::values::{Stream, StreamId, entry_bytes, parse_u64};

/// Nodes an approximate trim removes at most when no `LIMIT` says so, in units of
/// `stream-node-max-entries`; the bound without such a setting, and the largest one.
const TRIM_NODES: u64 = 100;
const TRIM_DEFAULT: usize = 10_000;
const TRIM_MAX: usize = 1_000_000;

/// The ID `XADD` asks for.
#[derive(Clone, Copy)]
enum IdArg {
    Auto,
    Seq(u64),
    Exact(StreamId),
}

struct TrimArg {
    what: TrimTo,
    approx: bool,
    /// `LIMIT`; `None`: not given.
    limit: Option<usize>,
    /// Positions of the strategy marker and threshold, for the rewrite.
    marker: Option<usize>,
    threshold: usize,
}

/// The trimming options of `XADD` and `XTRIM` as they come.
#[derive(Default)]
struct Trimming {
    trim: Option<TrimArg>,
    limit: Option<usize>,
}

/// One entry as `XRANGE` gives it.
fn entry_value(id: StreamId, fields: &[(Bytes, Bytes)]) -> Value {
    Value::Array(vec![
        Value::Bulk(Bytes::from(id.text())),
        Value::Array(
            fields
                .iter()
                .flat_map(|(f, v)| [Value::Bulk(f.clone()), Value::Bulk(v.clone())])
                .collect(),
        ),
    ])
}

impl Session {
    /// The entries of `key` (`None`: no key).
    pub(super) fn speek<R>(
        &self,
        key: &[u8],
        f: impl FnOnce(Option<&Stream>) -> R,
    ) -> Result<R, KErr> {
        self.peek_value(key, |slot| match slot.map(|s| &s.data) {
            None => Ok(f(None)),
            Some(Stored::Stream(s)) => Ok(f(Some(s))),
            Some(_) => Err(KErr::WrongType),
        })
    }

    fn serr(&mut self, spec: &ReplySpec, canon: &str, args: &[Bytes]) -> Done {
        Done::reply(self.err(spec, canon, args))
    }

    /// The stream commands; `None`: not one of them.
    pub(super) fn stream_cmd(&mut self, canon: &str, args: &[Bytes]) -> Option<Done> {
        let spec = self.p.data_types.streams.clone()?;
        if spec.groups.is_some()
            && let Some(done) = self.group_cmd(canon, args)
        {
            return Some(done);
        }
        Some(match canon {
            "xadd" => self.xadd(&spec, canon, args),
            "xlen" => match self.speek(arg(args, 1), |s| s.map_or(0, |s| s.entries.len())) {
                Ok(n) => Done::reply(count(n)),
                Err(e) => Done::reply(self.kerr(e, canon, args)),
            },
            "xrange" | "xrevrange" => self.xrange(&spec, canon, args),
            "xread" => return self.xread(&spec, canon, args),
            "xdel" => self.xdel(&spec, canon, args),
            "xtrim" => self.xtrim(&spec, canon, args),
            _ => return None,
        })
    }

    /// `MAXLEN [=|~] count`, `MINID [=|~] id` or `LIMIT count` at `args[i]`, into `t`: the
    /// position after it; `None` when `args[i]` is none of them with an argument after it.
    fn trim_option(
        &mut self,
        spec: &StreamSpec,
        canon: &str,
        args: &[Bytes],
        i: usize,
        t: &mut Trimming,
    ) -> Result<Option<usize>, Done> {
        if i + 1 >= args.len() {
            return Ok(None);
        }
        let maxlen = match upper(arg(args, i)).as_str() {
            "MAXLEN" => true,
            "MINID" => false,
            "LIMIT" => {
                let Some(n) = parse_int(arg(args, i + 1)) else {
                    return Err(self.serr(&self.p.errors.not_integer.clone(), canon, args));
                };
                if n < 0 {
                    let refused = spec.limit_negative.as_ref();
                    let refused = refused.unwrap_or(&self.p.errors.not_integer).clone();
                    return Err(self.serr(&refused, canon, args));
                }
                t.limit = Some(usize::try_from(n).unwrap_or(usize::MAX));
                return Ok(Some(i + 2));
            }
            _ => return Ok(None),
        };
        if t.trim.is_some() {
            let refused = spec.maxlen_and_minid.as_ref();
            let refused = refused.unwrap_or(&self.p.errors.syntax).clone();
            return Err(self.serr(&refused, canon, args));
        }
        let mut j = i + 1;
        let mut marker = None;
        let mut approx = false;
        // `~` or `=` is a marker only with something after it.
        if j + 1 < args.len() && matches!(arg(args, j), b"~" | b"=") {
            approx = arg(args, j) == b"~";
            marker = Some(j);
            j += 1;
        }
        let what = if maxlen {
            match parse_int(arg(args, j)) {
                Some(n) if n >= 0 => TrimTo::Len(usize::try_from(n).unwrap_or(usize::MAX)),
                Some(_) => return Err(self.serr(&spec.maxlen_negative, canon, args)),
                None => return Err(self.serr(&self.p.errors.not_integer.clone(), canon, args)),
            }
        } else {
            match StreamId::parse(arg(args, j), 0) {
                Some(id) => TrimTo::MinId(id),
                None => return Err(self.serr(&spec.id_invalid, canon, args)),
            }
        };
        t.trim = Some(TrimArg {
            what,
            approx,
            limit: None,
            marker,
            threshold: j,
        });
        Ok(Some(j + 1))
    }

    /// The trimming options taken together; `required`: the command does nothing else.
    fn trim_checked(
        &mut self,
        spec: &StreamSpec,
        canon: &str,
        args: &[Bytes],
        t: Trimming,
        required: bool,
    ) -> Result<Option<TrimArg>, Done> {
        let Trimming { mut trim, limit } = t;
        let refused = if trim.is_none() && limit.is_some_and(|n| n > 0) {
            Some(spec.limit_without_strategy.as_ref())
        } else if trim.is_none() && required {
            Some(spec.trim_required.as_ref())
        } else if limit.is_some() && !trim.as_ref().is_some_and(|t| t.approx) {
            Some(Some(&spec.limit_without_approx))
        } else {
            None
        };
        if let Some(refused) = refused {
            let refused = refused.unwrap_or(&self.p.errors.syntax).clone();
            return Err(self.serr(&refused, canon, args));
        }
        if let Some(trim) = &mut trim {
            trim.limit = limit;
        }
        Ok(trim)
    }

    /// `stream-node-max-entries` and `stream-node-max-bytes`.
    fn node_limits(&self) -> NodeLimits {
        let read = |name: &str, or: u64| {
            self.config_value(name)
                .and_then(|v| v.trim().parse().ok())
                .unwrap_or(or)
        };
        let or = NodeLimits::default();
        NodeLimits {
            entries: read("stream-node-max-entries", or.entries),
            bytes: read("stream-node-max-bytes", or.bytes),
        }
    }

    /// Trims `s` as `trim` says; `policy` for what consumer groups hold.
    fn trim_as(
        s: &mut Stream,
        trim: &TrimArg,
        node: NodeLimits,
        policy: RefPolicy,
    ) -> (usize, usize) {
        let limit = match trim.limit {
            Some(n) => n,
            None if trim.approx => match node.entries.saturating_mul(TRIM_NODES) {
                0 => TRIM_DEFAULT,
                n => usize::try_from(n).unwrap_or(TRIM_MAX).min(TRIM_MAX),
            },
            None => 0,
        };
        s.trim(trim.what, trim.approx, limit, policy)
    }

    fn xadd(&mut self, spec: &StreamSpec, canon: &str, args: &[Bytes]) -> Done {
        let mut nomkstream = false;
        let mut trimming = Trimming::default();
        let mut policy = None;
        let refs = spec.groups.is_some();
        let mut i = 2;
        let (id, id_at) = loop {
            let Some(a) = args.get(i) else {
                // What is wrong with the options is said before the missing ID.
                if let Err(d) = self.trim_checked(spec, canon, args, trimming, false) {
                    return d;
                }
                return self.serr(&self.p.errors.wrong_arity.clone(), canon, args);
            };
            match self.trim_option(spec, canon, args, i, &mut trimming) {
                Ok(Some(next)) => {
                    i = next;
                    continue;
                }
                Ok(None) => {}
                Err(d) => return d,
            }
            match upper(a).as_str() {
                "NOMKSTREAM" => {
                    nomkstream = true;
                    i += 1;
                }
                "*" => break (IdArg::Auto, i),
                word if refs && policy.is_none() && ref_policy(word).is_some() => {
                    policy = ref_policy(word);
                    i += 1;
                }
                _ => {
                    let text = std::str::from_utf8(a).unwrap_or("");
                    let parsed = match text.strip_suffix("-*") {
                        Some(ms) => parse_u64(ms).map(IdArg::Seq),
                        None => StreamId::parse(a, 0).map(IdArg::Exact),
                    };
                    let Some(id) = parsed else {
                        return self.serr(&spec.id_invalid, canon, args);
                    };
                    break (id, i);
                }
            }
        };
        let trim = match self.trim_checked(spec, canon, args, trimming, false) {
            Ok(trim) => trim,
            Err(d) => return d,
        };
        let rest = args.get(id_at + 1..).unwrap_or(&[]);
        if rest.is_empty() || !rest.len().is_multiple_of(2) {
            return self.serr(&self.p.errors.wrong_arity.clone(), canon, args);
        }
        let fields: Vec<(Bytes, Bytes)> = rest
            .chunks(2)
            .filter_map(|c| Some((c.first()?.clone(), c.get(1)?.clone())))
            .collect();
        if let IdArg::Exact(id) = id
            && id == StreamId::MIN
        {
            return self.serr(&spec.id_zero, canon, args);
        }
        let now = self.now_ms();
        let node = self.node_limits();
        let policy = policy.unwrap_or_default();
        let db = self.db;
        let key = arg(args, 1).to_vec();
        let grow = entry_bytes(&fields);
        enum Added {
            NoStream,
            TooSmall,
            Exhausted,
            Ok(StreamId, usize),
        }
        let r = self.view(|v| {
            v.update_slot(db, &key, grow, |slot| {
                if slot.is_none() && nomkstream {
                    return (Ok(Added::NoStream), 0, 0);
                }
                let fresh = slot.is_none();
                let mut new = Stream::default();
                let s = match slot {
                    None => &mut new,
                    Some(Slot {
                        data: Stored::Stream(s),
                        ..
                    }) => s,
                    Some(_) => return (Err(KErr::WrongType), 0, 0),
                };
                let last = s.last_id;
                // After the last possible ID nothing is added, whatever ID is asked for.
                if last.next().is_none() {
                    return (Ok(Added::Exhausted), 0, 0);
                }
                let next = match id {
                    IdArg::Auto if now > last.ms => Some(StreamId { ms: now, seq: 0 }),
                    IdArg::Auto => last.next(),
                    IdArg::Seq(ms) if ms > last.ms => Some(StreamId { ms, seq: 0 }),
                    IdArg::Seq(ms) if ms == last.ms => {
                        last.seq.checked_add(1).map(|seq| StreamId { ms, seq })
                    }
                    IdArg::Seq(_) => None,
                    IdArg::Exact(id) => (id > last).then_some(id),
                };
                let Some(next) = next else {
                    return (Ok(Added::TooSmall), 0, 0);
                };
                let added = entry_bytes(&fields);
                s.append(next, fields, node);
                s.last_id = next;
                s.entries_added = s.entries_added.saturating_add(1);
                let removed = trim
                    .as_ref()
                    .map_or(0, |t| Self::trim_as(s, t, node, policy).1);
                let len = s.entries.len();
                if fresh {
                    *slot = Some(Slot {
                        data: Stored::Stream(new),
                        expire_at_ms: None,
                    });
                }
                (Ok(Added::Ok(next, len)), added, removed)
            })
        });
        match r.unwrap_or(Err(KErr::Full)) {
            Err(e) => Done::reply(self.kerr(e, canon, args)),
            Ok(Added::NoStream) => {
                self.prop = Prop::Nothing;
                Done::reply(null())
            }
            Ok(Added::TooSmall) => self.serr(&spec.id_too_small, canon, args),
            Ok(Added::Exhausted) => self.serr(&spec.exhausted, canon, args),
            Ok(Added::Ok(next, len)) => {
                // Replicas get the ID chosen, and an approximate trim as the exact one.
                let mut cmd = args.to_vec();
                if let Some(a) = cmd.get_mut(id_at) {
                    *a = Bytes::from(next.text());
                }
                if let Some(t) = &trim
                    && t.approx
                    && let TrimTo::Len(_) = t.what
                {
                    if let Some(a) = t.marker.and_then(|m| cmd.get_mut(m)) {
                        *a = Bytes::from_static(b"=");
                    }
                    if let Some(a) = cmd.get_mut(t.threshold) {
                        *a = Bytes::from(len.to_string());
                    }
                }
                self.prop = Prop::Instead(vec![cmd]);
                Done::reply(bulk(Bytes::from(next.text())))
            }
        }
    }

    /// A range end: `-`, `+`, `id` or `(id`.
    fn range_id(a: &[u8], start: bool) -> Option<StreamId> {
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

    fn xrange(&mut self, spec: &StreamSpec, canon: &str, args: &[Bytes]) -> Done {
        let rev = canon == "xrevrange";
        let (a, b) = if rev { (3, 2) } else { (2, 3) };
        let (Some(start), Some(end)) = (
            Self::range_id(arg(args, a), true),
            Self::range_id(arg(args, b), false),
        ) else {
            // An exclusive bound with nothing beyond it has its own refusal.
            let p = std::sync::Arc::clone(&self.p);
            if let Some(c) = p.data_types.core.as_deref() {
                for (i, start, spec) in [
                    (a, true, &c.invalid_start_interval),
                    (b, false, &c.invalid_end_interval),
                ] {
                    let text = arg(args, i);
                    let missing = if start { 0 } else { u64::MAX };
                    if Self::range_id(text, start).is_none()
                        && text
                            .strip_prefix(b"(")
                            .is_some_and(|rest| StreamId::parse(rest, missing).is_some())
                    {
                        return Done::reply(self.err(spec, canon, args));
                    }
                }
            }
            return self.serr(&spec.id_invalid, canon, args);
        };
        let mut limit = None;
        if args.len() > 4 {
            if args.len() != 6 || upper(arg(args, 4)) != "COUNT" {
                return self.serr(&self.p.errors.syntax.clone(), canon, args);
            }
            let Some(n) = parse_int(arg(args, 5)) else {
                return self.serr(&self.p.errors.not_integer.clone(), canon, args);
            };
            if n <= 0 {
                return Done::reply(Reply::V(Value::NullArray));
            }
            limit = Some(usize::try_from(n).unwrap_or(usize::MAX));
        }
        let r = self.speek(arg(args, 1), |s| {
            let Some(s) = s.filter(|_| start <= end) else {
                return Vec::new();
            };
            let it = s.entries.range(start..=end);
            let n = limit.unwrap_or(usize::MAX);
            if rev {
                it.rev()
                    .take(n)
                    .map(|(id, f)| entry_value(*id, f))
                    .collect()
            } else {
                it.take(n).map(|(id, f)| entry_value(*id, f)).collect()
            }
        });
        match r {
            Err(e) => Done::reply(self.kerr(e, canon, args)),
            Ok(v) => Done::reply(Reply::V(Value::Array(v))),
        }
    }

    /// The `XREAD` reply for `streams` (key, entries after): `None` when nothing is there.
    pub(super) fn xread_reply(
        &mut self,
        streams: &[(Bytes, StreamId)],
        limit: Option<usize>,
    ) -> Result<Option<Value>, KErr> {
        let mut out = Vec::new();
        let mut held = 0usize;
        for (key, after) in streams {
            // The same stream may be named many times: past the output limit the reply is
            // refused, and nothing more is copied for it.
            if held > self.p.limits.max_output_buffer {
                break;
            }
            let n = limit.unwrap_or(usize::MAX);
            let entries = self.speek(key, |s| {
                let Some((s, from)) = s.zip(after.next()) else {
                    return Vec::new();
                };
                s.entries
                    .range(from..)
                    .take(n)
                    .map(|(id, f)| entry_value(*id, f))
                    .collect()
            })?;
            if !entries.is_empty() {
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

    /// `None`: `BLOCK` without `data_types.blocking` (the miss answers).
    fn xread(&mut self, spec: &StreamSpec, canon: &str, args: &[Bytes]) -> Option<Done> {
        let (mut limit, mut block) = (None, None);
        let mut i = 1;
        loop {
            let word = upper(arg(args, i));
            match word.as_str() {
                "COUNT" if i + 1 < args.len() => {
                    let Some(n) = parse_int(arg(args, i + 1)) else {
                        return Some(self.serr(&self.p.errors.not_integer.clone(), canon, args));
                    };
                    limit = usize::try_from(n).ok().filter(|&n| n > 0);
                    i += 2;
                }
                "BLOCK" if i + 1 < args.len() => {
                    let b = self.p.data_types.blocking.clone()?;
                    let Some(ms) = parse_int(arg(args, i + 1)) else {
                        return Some(self.serr(&b.xread_timeout_invalid, canon, args));
                    };
                    let Ok(ms) = u64::try_from(ms) else {
                        return Some(self.serr(&b.timeout_negative, canon, args));
                    };
                    block = Some(ms);
                    i += 2;
                }
                "STREAMS" if i + 1 < args.len() => break,
                word @ ("GROUP" | "NOACK" | "CLAIM") => {
                    let p = std::sync::Arc::clone(&self.p);
                    // What only `XREADGROUP` takes, when the persona has groups.
                    let refused = spec.groups.as_deref().and_then(|g| match word {
                        "GROUP" if i + 2 < args.len() => Some(&g.group_outside_xreadgroup),
                        "NOACK" => Some(&g.noack_outside_xreadgroup),
                        "CLAIM" if i + 1 < args.len() => Some(&g.claim_outside_xreadgroup),
                        _ => None,
                    });
                    return Some(self.serr(refused.unwrap_or(&p.errors.syntax), canon, args));
                }
                _ => return Some(self.serr(&self.p.errors.syntax.clone(), canon, args)),
            }
        }
        let rest = args.get(i + 1..).unwrap_or(&[]);
        if !rest.len().is_multiple_of(2) {
            return Some(self.serr(&spec.unbalanced, canon, args));
        }
        let half = rest.len() / 2;
        let keys = rest.get(..half).unwrap_or(&[]);
        let ids = rest.get(half..).unwrap_or(&[]);
        let mut streams = Vec::with_capacity(half);
        for (key, id) in keys.iter().zip(ids) {
            let after = if &id[..] == b"$" {
                match self.speek(key, |s| s.map_or(StreamId::MIN, |s| s.last_id)) {
                    Ok(id) => id,
                    Err(e) => return Some(Done::reply(self.kerr(e, canon, args))),
                }
            } else if &id[..] == b"+" && self.p.data_types.core.is_some() {
                // The last entry: read from the one before it.
                match self.speek(key, |s| {
                    s.and_then(|s| {
                        s.entries
                            .iter()
                            .next_back()
                            .and_then(|(id, _)| id.prev())
                            .or(Some(s.last_id))
                    })
                    .unwrap_or(StreamId::MAX)
                }) {
                    Ok(id) => id,
                    Err(e) => return Some(Done::reply(self.kerr(e, canon, args))),
                }
            } else {
                match StreamId::parse(id, 0) {
                    Some(id) => id,
                    None => {
                        let gt = spec.groups.as_deref().filter(|_| &id[..] == b">");
                        let refused = gt.map_or(&spec.id_invalid, |g| &g.gt_outside_group);
                        return Some(self.serr(refused, canon, args));
                    }
                }
            };
            streams.push((key.clone(), after));
        }
        match self.xread_reply(&streams, limit) {
            Err(e) => Some(Done::reply(self.kerr(e, canon, args))),
            Ok(Some(v)) => Some(Done::reply(Reply::V(v))),
            Ok(None) => match block {
                Some(ms) => Some(self.block(
                    BlockOp::XRead { streams, limit },
                    (ms > 0).then_some(ms),
                    args,
                )),
                None => Some(Done::reply(Reply::V(Value::NullArray))),
            },
        }
    }

    fn xdel(&mut self, spec: &StreamSpec, canon: &str, args: &[Bytes]) -> Done {
        let mut ids = Vec::new();
        for a in args.get(2..).unwrap_or(&[]) {
            let Some(id) = StreamId::parse(a, 0) else {
                return self.serr(&spec.id_invalid, canon, args);
            };
            ids.push(id);
        }
        let db = self.db;
        let key = arg(args, 1).to_vec();
        let r = self.view(|v| {
            v.update_slot(db, &key, 0, |slot| match slot {
                None => (Ok(0), 0, 0),
                Some(Slot {
                    data: Stored::Stream(s),
                    ..
                }) => {
                    let (mut n, mut bytes) = (0usize, 0usize);
                    for id in &ids {
                        if let Some(b) = s.remove(*id) {
                            n += 1;
                            bytes = bytes.saturating_add(b);
                        }
                    }
                    (Ok(n), 0, bytes)
                }
                Some(_) => (Err(KErr::WrongType), 0, 0),
            })
        });
        match r.unwrap_or(Err(KErr::Full)) {
            Err(e) => Done::reply(self.kerr(e, canon, args)),
            Ok(n) => {
                if n == 0 {
                    self.prop = Prop::Nothing;
                }
                Done::reply(count(n))
            }
        }
    }

    fn xtrim(&mut self, spec: &StreamSpec, canon: &str, args: &[Bytes]) -> Done {
        let syntax = self.p.errors.syntax.clone();
        // With consumer groups, what to do about their references may stand on either side.
        let refs = spec.groups.is_some();
        let mut policy = None;
        let mut trimming = Trimming::default();
        let mut i = 2;
        while i < args.len() {
            match self.trim_option(spec, canon, args, i, &mut trimming) {
                Ok(Some(next)) => {
                    i = next;
                    continue;
                }
                Ok(None) => {}
                Err(d) => return d,
            }
            match upper(arg(args, i)).as_str() {
                word if refs && policy.is_none() && ref_policy(word).is_some() => {
                    policy = ref_policy(word);
                    i += 1;
                }
                _ => return self.serr(&syntax, canon, args),
            }
        }
        let trim = match self.trim_checked(spec, canon, args, trimming, true) {
            Ok(Some(trim)) => trim,
            Ok(None) => return self.serr(&syntax, canon, args),
            Err(d) => return d,
        };
        let policy = policy.unwrap_or_default();
        let node = self.node_limits();
        let db = self.db;
        let key = arg(args, 1).to_vec();
        let r = self.view(|v| {
            v.update_slot(db, &key, 0, |slot| match slot {
                None => (Ok(0), 0, 0),
                Some(Slot {
                    data: Stored::Stream(s),
                    ..
                }) => {
                    let (n, bytes) = Self::trim_as(s, &trim, node, policy);
                    (Ok(n), 0, bytes)
                }
                Some(_) => (Err(KErr::WrongType), 0, 0),
            })
        });
        match r.unwrap_or(Err(KErr::Full)) {
            Err(e) => Done::reply(self.kerr(e, canon, args)),
            Ok(n) => {
                if n == 0 {
                    self.prop = Prop::Nothing;
                }
                Done::reply(count(n))
            }
        }
    }
}
