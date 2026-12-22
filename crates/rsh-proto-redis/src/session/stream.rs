//! Streams (`data_types.streams`): `XADD`, `XLEN`, `XRANGE`, `XREVRANGE`, `XREAD`,
//! `XDEL` and `XTRIM`. Consumer groups are not kept.

use bytes::Bytes;

use super::block::BlockOp;
use super::server::Prop;
use super::{Done, KErr, Reply, Session, arg, bulk, count, null, parse_int, upper};
use crate::data_types::StreamSpec;
use crate::keyspace::{Slot, Stored};
use crate::persona::ReplySpec;
use crate::resp::Value;
use crate::values::{Stream, StreamId, entry_bytes, parse_u64};

/// Entries per node of an approximately trimmed stream when the persona names no
/// `stream-node-max-entries`.
const DEFAULT_NODE: u64 = 100;

/// The ID `XADD` asks for.
#[derive(Clone, Copy)]
enum IdArg {
    Auto,
    Seq(u64),
    Exact(StreamId),
}

#[derive(Clone, Copy)]
enum Trim {
    Len(usize),
    MinId(StreamId),
}

struct TrimArg {
    what: Trim,
    approx: bool,
    limit: Option<usize>,
    /// Positions of the strategy marker and threshold, for the rewrite.
    marker: Option<usize>,
    threshold: usize,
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

/// Removes from the oldest end what `trim` says. Returns the number removed and the bytes.
fn trim_stream(s: &mut Stream, trim: &TrimArg, node: u64) -> (usize, usize) {
    let len = s.entries.len();
    let over = match trim.what {
        Trim::Len(n) => len.saturating_sub(n),
        Trim::MinId(id) => s.entries.range(..id).count(),
    };
    let mut n = if trim.approx {
        // Whole nodes only, as approximate trimming removes them.
        let node = usize::try_from(node.max(1)).unwrap_or(usize::MAX);
        (over / node).saturating_mul(node)
    } else {
        over
    };
    if let Some(limit) = trim.limit {
        n = n.min(limit);
    }
    let ids: Vec<StreamId> = s.entries.keys().copied().take(n).collect();
    let mut bytes = 0usize;
    for id in &ids {
        bytes = bytes.saturating_add(s.remove(*id).unwrap_or(0));
    }
    (ids.len(), bytes)
}

impl Session {
    /// The entries of `key` (`None`: no key).
    fn speek<R>(&mut self, key: &[u8], f: impl FnOnce(Option<&Stream>) -> R) -> Result<R, KErr> {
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

    /// `MAXLEN|MINID [=|~] threshold [LIMIT count]` from `args[i]`; the next position.
    fn trim_arg(
        &mut self,
        spec: &StreamSpec,
        canon: &str,
        args: &[Bytes],
        i: usize,
    ) -> Result<(TrimArg, usize), Done> {
        let maxlen = upper(arg(args, i)) == "MAXLEN";
        let mut j = i + 1;
        let mut marker = None;
        let approx = match arg(args, j) {
            b"~" => {
                marker = Some(j);
                j += 1;
                true
            }
            b"=" => {
                marker = Some(j);
                j += 1;
                false
            }
            _ => false,
        };
        let Some(t) = args.get(j) else {
            return Err(self.serr(&self.p.errors.syntax.clone(), canon, args));
        };
        let what = if maxlen {
            match parse_int(t) {
                Some(n) if n >= 0 => Trim::Len(usize::try_from(n).unwrap_or(usize::MAX)),
                Some(_) => return Err(self.serr(&spec.maxlen_negative, canon, args)),
                None => return Err(self.serr(&self.p.errors.not_integer.clone(), canon, args)),
            }
        } else {
            match StreamId::parse(t, 0) {
                Some(id) => Trim::MinId(id),
                None => return Err(self.serr(&spec.id_invalid, canon, args)),
            }
        };
        let threshold = j;
        j += 1;
        let mut limit = None;
        if upper(arg(args, j)) == "LIMIT" && j + 1 < args.len() {
            if !approx {
                return Err(self.serr(&spec.limit_without_approx, canon, args));
            }
            let Some(n) = parse_int(arg(args, j + 1)).filter(|&n| n >= 0) else {
                return Err(self.serr(&self.p.errors.not_integer.clone(), canon, args));
            };
            limit = Some(usize::try_from(n).unwrap_or(usize::MAX)).filter(|&n| n > 0);
            j += 2;
        }
        Ok((
            TrimArg {
                what,
                approx,
                limit,
                marker,
                threshold,
            },
            j,
        ))
    }

    /// `stream-node-max-entries`.
    fn node_entries(&self) -> u64 {
        self.config_value("stream-node-max-entries")
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(DEFAULT_NODE)
    }

    fn xadd(&mut self, spec: &StreamSpec, canon: &str, args: &[Bytes]) -> Done {
        let mut nomkstream = false;
        let mut trim = None;
        let mut i = 2;
        let (id, id_at) = loop {
            let Some(a) = args.get(i) else {
                return self.serr(&self.p.errors.wrong_arity.clone(), canon, args);
            };
            match upper(a).as_str() {
                "NOMKSTREAM" => {
                    nomkstream = true;
                    i += 1;
                }
                "MAXLEN" | "MINID" => match self.trim_arg(spec, canon, args, i) {
                    Ok((t, next)) => {
                        trim = Some(t);
                        i = next;
                    }
                    Err(d) => return d,
                },
                "*" => break (IdArg::Auto, i),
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
        let node = self.node_entries();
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
                s.entries.insert(next, fields);
                s.last_id = next;
                s.entries_added = s.entries_added.saturating_add(1);
                let removed = trim.as_ref().map_or(0, |t| trim_stream(s, t, node).1);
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
                    && let Trim::Len(_) = t.what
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
                    None => return Some(self.serr(&spec.id_invalid, canon, args)),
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
        if !matches!(upper(arg(args, 2)).as_str(), "MAXLEN" | "MINID") {
            return self.serr(&self.p.errors.syntax.clone(), canon, args);
        }
        let (trim, next) = match self.trim_arg(spec, canon, args, 2) {
            Ok(t) => t,
            Err(d) => return d,
        };
        if next != args.len() {
            return self.serr(&self.p.errors.syntax.clone(), canon, args);
        }
        let node = self.node_entries();
        let db = self.db;
        let key = arg(args, 1).to_vec();
        let r = self.view(|v| {
            v.update_slot(db, &key, 0, |slot| match slot {
                None => (Ok(0), 0, 0),
                Some(Slot {
                    data: Stored::Stream(s),
                    ..
                }) => {
                    let (n, bytes) = trim_stream(s, &trim, node);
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
