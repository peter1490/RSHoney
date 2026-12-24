//! The core commands a persona's `data_types.core` block covers: the small ones computed on
//! the keyspace, and the captured answers of those the decoy does not carry out (`MIGRATE`,
//! hash field expiry, stream groups). Nothing here contacts anyone.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::time::Duration;

use bytes::Bytes;

use super::acl::Denied;
use super::server::Prop;
use super::{Done, KErr, Reply, Session, arg, bulk, count, int, null, parse_int, upper};
use crate::data_types::CoreSpec;
use crate::events::EndReason;
use crate::hash_value::HashValue;
use crate::keyspace::{Slot, Stored};
use crate::persona::ReplySpec;
use crate::resp::Value;
use crate::values::{Score, ZSet, parse_score};

/// Fixed-point decimal of `INCRBYFLOAT`: 17 places, as the server prints.
const SCALE: i128 = 100_000_000_000_000_000;
const PLACES: i64 = 17;

/// The product of the two lengths `LCS` looks at, at most.
const LCS_CELLS: usize = 4 << 20;

/// Keys one `SORT` looks up through its patterns, at most.
const SORT_LOOKUPS: usize = 1 << 16;

/// State of `CLIENT TRACKING`.
#[derive(Clone, Debug, Default)]
pub(super) struct Tracking {
    on: bool,
    bcast: bool,
    optin: bool,
    optout: bool,
    noloop: bool,
    caching: Option<bool>,
    redirect: i64,
    prefixes: Vec<Bytes>,
}

/// A number as the server reads a float.
pub(super) enum Float {
    Finite(i128),
    Infinite,
    Invalid,
    /// Beyond what is computed here.
    Huge,
}

/// Parses `s` as `strtold` accepts it: no leading space, `inf`, hexadecimal integers.
pub(super) fn parse_decimal(s: &[u8]) -> Float {
    if s.is_empty() || s.len() > 5 * 1024 {
        return Float::Invalid;
    }
    let (neg, body) = match s.split_first() {
        Some((b'-', r)) => (true, r),
        Some((b'+', r)) => (false, r),
        _ => (false, s),
    };
    if body.eq_ignore_ascii_case(b"inf") || body.eq_ignore_ascii_case(b"infinity") {
        return Float::Infinite;
    }
    let sign = |v: i128| if neg { -v } else { v };
    if body.len() > 2 && body.get(..2).is_some_and(|p| p.eq_ignore_ascii_case(b"0x")) {
        let digits = body.get(2..).unwrap_or(&[]);
        let mut v: i128 = 0;
        for &c in digits {
            let Some(d) = char::from(c).to_digit(16) else {
                return Float::Invalid;
            };
            v = match v.checked_mul(16).and_then(|v| v.checked_add(i128::from(d))) {
                Some(v) => v,
                None => return Float::Huge,
            };
        }
        return v
            .checked_mul(SCALE)
            .map_or(Float::Huge, |v| Float::Finite(sign(v)));
    }
    let (mantissa, exp) = match body.iter().position(|&c| c == b'e' || c == b'E') {
        Some(i) => (
            body.get(..i).unwrap_or(&[]),
            Some(body.get(i + 1..).unwrap_or(&[])),
        ),
        None => (body, None),
    };
    let exp: i64 = match exp {
        None => 0,
        Some(e) => {
            let (eneg, digits) = match e.split_first() {
                Some((b'-', r)) => (true, r),
                Some((b'+', r)) => (false, r),
                _ => (false, e),
            };
            if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
                return Float::Invalid;
            }
            let v = digits.iter().fold(0i64, |v, &d| {
                v.saturating_mul(10)
                    .saturating_add(i64::from(d - b'0'))
                    .min(1 << 30)
            });
            if eneg { -v } else { v }
        }
    };
    let (whole, frac) = match mantissa.iter().position(|&c| c == b'.') {
        Some(i) => (
            mantissa.get(..i).unwrap_or(&[]),
            mantissa.get(i + 1..).unwrap_or(&[]),
        ),
        None => (mantissa, &[][..]),
    };
    if whole.is_empty() && frac.is_empty() || !whole.iter().chain(frac).all(u8::is_ascii_digit) {
        return Float::Invalid;
    }
    // The value is `digits * 10^(exp - frac.len())`, kept as a multiple of 10^-17.
    let mut v: i128 = 0;
    let shift = exp.saturating_add(PLACES) - i64::try_from(frac.len()).unwrap_or(i64::MAX);
    let digits = whole.iter().chain(frac);
    let total = whole.len() + frac.len();
    let keep = if shift < 0 {
        total.saturating_sub(usize::try_from(shift.unsigned_abs()).unwrap_or(usize::MAX))
    } else {
        total
    };
    for &d in digits.take(keep) {
        v = match v
            .checked_mul(10)
            .and_then(|v| v.checked_add(i128::from(d - b'0')))
        {
            Some(v) => v,
            None => return Float::Huge,
        };
    }
    if v != 0 {
        for _ in 0..shift.clamp(0, 64) {
            v = match v.checked_mul(10) {
                Some(v) => v,
                None => return Float::Huge,
            };
        }
        if shift > 64 {
            return Float::Huge;
        }
    }
    Float::Finite(sign(v))
}

/// `%.17Lf` with the trailing zeros taken off.
pub(super) fn format_decimal(v: i128) -> String {
    let sign = if v < 0 { "-" } else { "" };
    let a = v.unsigned_abs();
    let scale = SCALE.unsigned_abs();
    let (whole, frac) = (a / scale, a % scale);
    let mut s = format!("{sign}{whole}");
    if frac != 0 {
        let f = format!("{frac:017}");
        s.push('.');
        s.push_str(f.trim_end_matches('0'));
    }
    s
}

/// Members with scores of a set or sorted set, for the combinations.
fn scored(slot: Option<&Stored>) -> Option<Vec<(Bytes, f64)>> {
    match slot {
        None => Some(Vec::new()),
        Some(Stored::ZSet(z)) => Some(z.iter().map(|(m, s)| (m.clone(), s)).collect()),
        Some(Stored::Set(m)) => Some(m.iter().map(|m| (m.clone(), 1.0)).collect()),
        Some(_) => None,
    }
}

/// `a + b`, with the sum of opposite infinities zero.
fn add_scores(a: f64, b: f64) -> f64 {
    let s = a + b;
    if s.is_nan() { 0.0 } else { s }
}

impl Session {
    pub(super) fn core_reply(
        &mut self,
        spec: &ReplySpec,
        canon: &str,
        args: &[Bytes],
        extra: &[&str],
    ) -> Done {
        let names = ["arg", "arg2", "arg3"];
        let vars = names
            .iter()
            .zip(extra)
            .map(|(n, v)| (*n, (*v).to_owned()))
            .collect();
        Done::reply(self.err_with(spec, canon, args, vars))
    }

    fn syntax(&mut self, canon: &str, args: &[Bytes]) -> Done {
        let p = std::sync::Arc::clone(&self.p);
        Done::reply(self.err(&p.errors.syntax, canon, args))
    }

    pub(super) fn not_int(&mut self, canon: &str, args: &[Bytes]) -> Done {
        let p = std::sync::Arc::clone(&self.p);
        Done::reply(self.err(&p.errors.not_integer, canon, args))
    }

    fn arity(&mut self, canon: &str, args: &[Bytes]) -> Done {
        let p = std::sync::Arc::clone(&self.p);
        Done::reply(self.err(&p.errors.wrong_arity, canon, args))
    }

    fn wrong(&mut self, canon: &str, args: &[Bytes]) -> Done {
        Done::reply(self.kerr(KErr::WrongType, canon, args))
    }

    fn ok_done(&self) -> Done {
        Done::reply(self.ok())
    }

    /// The commands of `data_types.core`; `None`: not one of them, as without the block.
    pub(super) fn core_cmd(&mut self, canon: &str, args: &[Bytes]) -> Option<Done> {
        let p = std::sync::Arc::clone(&self.p);
        let c = p.data_types.core.as_deref()?;
        Some(match canon {
            "wait" | "waitaof" => self.wait(c, canon, args),
            "bgsave" => {
                let schedule = arg(args, 1).eq_ignore_ascii_case(b"SCHEDULE");
                if args.len() == 1 || args.len() == 2 && schedule {
                    return None;
                }
                self.syntax(canon, args)
            }
            "swapdb" => self.swapdb(c, canon, args),
            "msetnx" => self.msetnx(canon, args),
            "msetex" => self.msetex(c, canon, args),
            "incrbyfloat" | "hincrbyfloat" => return self.incr_float(c, canon, args),
            "delex" => return self.delex(c, canon, args),
            "digest" => match self.read(arg(args, 1)).map(|s| s.data) {
                None => Done::reply(null()),
                Some(Stored::Str(v)) => Done::reply(bulk(Bytes::from(digest_of(&v)))),
                Some(_) => self.wrong(canon, args),
            },
            "set" => return self.set_if(c, canon, args),
            "lcs" => return self.lcs(c, canon, args),
            "sort" | "sort_ro" => return self.sort(c, canon, args),
            "zunion" | "zinter" | "zdiff" | "zunionstore" | "zinterstore" | "zdiffstore"
            | "zintercard" => return self.zcombine(c, canon, args),
            "zrangestore" => return self.zrangestore(canon, args),
            "zrandmember" => return self.zrandmember(c, canon, args),
            "pubsub" => return self.pubsub(c, canon, args),
            "client" => return self.client_more(c, canon, args),
            "acl" => return self.acl_more(c, canon, args),
            "command" => return self.command_more(c, canon, args),
            "lolwut" => return self.lolwut(c, canon, args),
            "slowlog" => {
                return self
                    .slowlog_cmd(args)
                    .or_else(|| self.slowlog_more(c, canon, args));
            }
            "latency" => return self.latency_more(c, canon, args),
            "migrate" => return self.migrate(c, canon, args),
            "restore" | "restore-asking" => {
                return match &c.dump {
                    Some(dump) => self.restore_cmd(c, dump, canon, args),
                    None => self.restore(c, canon, args),
                };
            }
            "dump" if c.dump.is_some() => self.dump_cmd(c.dump.as_deref()?, args),
            "dump" => {
                if self.read(arg(args, 1)).is_some() {
                    return None;
                }
                Done::reply(null())
            }
            "httl" | "hpttl" | "hexpiretime" | "hpexpiretime" | "hpersist" | "hexpire"
            | "hpexpire" | "hexpireat" | "hpexpireat" | "hgetdel" | "hgetex" | "hsetex" => {
                let hash = p.data_types.hash_commands.as_ref()?;
                if let Some(expiry) = &hash.expiry {
                    self.hash_expiry_cmd(expiry, c, canon, args)
                } else if canon == "hsetex" {
                    return self.hsetex(c, canon, args);
                } else {
                    return self.hash_fields(c, canon, args);
                }
            }
            "xgroup" | "xinfo" | "xack" | "xpending" | "xclaim" | "xautoclaim" | "xreadgroup"
            | "xsetid" => return self.stream_groups(c, canon, args),
            "geodist" | "geopos" | "geohash" | "geosearch" if p.data_types.geo.is_none() => {
                return self.geo(canon, args);
            }
            "script" => {
                let sub = upper(arg(args, 1));
                match sub.as_str() {
                    "KILL" if args.len() == 2 => self.core_reply(&c.notbusy, canon, args, &[]),
                    "FLUSH" if args.len() >= 3 => {
                        let mode = arg(args, 2);
                        if args.len() == 3
                            && (mode.eq_ignore_ascii_case(b"SYNC")
                                || mode.eq_ignore_ascii_case(b"ASYNC"))
                        {
                            return None;
                        }
                        self.core_reply(&c.flush_option, canon, args, &[])
                    }
                    "DEBUG" if args.len() == 3 => {
                        let spec = c.script_arguments.as_ref()?;
                        if ["YES", "SYNC", "NO"].contains(&upper(arg(args, 2)).as_str()) {
                            return None;
                        }
                        self.core_reply(&spec.debug_mode, canon, args, &[])
                    }
                    _ => return None,
                }
            }
            "function" => return self.function(c, canon, args),
            "fcall" | "fcall_ro" => return self.fcall(c, canon, args),
            _ => return None,
        })
    }

    /// How long `WAIT` and `WAITAOF` block before answering, when they would.
    pub(super) fn wait_delay(&self, canon: &str, args: &[Bytes]) -> Option<Duration> {
        self.p.data_types.core.as_ref()?;
        if self.multi.is_some() {
            return None;
        }
        let (waiting, timeout) = match canon {
            "wait" => (parse_int(arg(args, 1))? > 0, parse_int(arg(args, 2))?),
            _ => {
                let local = parse_int(arg(args, 1))?;
                let replicas = parse_int(arg(args, 2))?;
                if local > 1 || local != 0 && !self.appendonly() {
                    return None;
                }
                (replicas > 0, parse_int(arg(args, 3))?)
            }
        };
        let cap = self.p.limits.max_wait_ms;
        let t = u64::try_from(timeout).ok()?;
        waiting.then(|| Duration::from_millis(if t == 0 { cap } else { t.min(cap) }))
    }

    fn appendonly(&self) -> bool {
        self.config_value("appendonly")
            .is_some_and(|v| v.eq_ignore_ascii_case("yes"))
    }

    fn wait(&mut self, c: &CoreSpec, canon: &str, args: &[Bytes]) -> Done {
        // A replica refuses `WAIT`, as the persona's read-only block says.
        if canon == "wait"
            && self.replica_of().is_some()
            && let Some(spec) = self
                .p
                .data_types
                .readonly
                .as_ref()
                .and_then(|r| r.wait.clone())
        {
            return Done::reply(self.err(&spec, canon, args));
        }
        let timeout_at = if canon == "wait" { 2 } else { 3 };
        if canon == "waitaof" {
            let (Some(local), Some(replicas)) = (parse_int(arg(args, 1)), parse_int(arg(args, 2)))
            else {
                return self.not_int(canon, args);
            };
            if !(0..=1).contains(&local) {
                return self.core_reply(&c.waitaof_range, canon, args, &[]);
            }
            if replicas < 0 {
                return self.not_int(canon, args);
            }
            if local == 1 && !self.appendonly() {
                return self.core_reply(&c.waitaof_local, canon, args, &[]);
            }
        } else if parse_int(arg(args, 1)).is_none() {
            return self.not_int(canon, args);
        }
        match parse_int(arg(args, timeout_at)) {
            None => return self.core_reply(&c.timeout_invalid, canon, args, &[]),
            Some(t) if t < 0 => return self.core_reply(&c.timeout_negative, canon, args, &[]),
            Some(_) => {}
        }
        // No replica acknowledged anything.
        Done::reply(if canon == "wait" {
            int(0)
        } else {
            Reply::V(Value::Array(vec![Value::Integer(0), Value::Integer(0)]))
        })
    }

    fn swapdb(&mut self, c: &CoreSpec, canon: &str, args: &[Bytes]) -> Done {
        let p = std::sync::Arc::clone(&self.p);
        let Some(a) = parse_int(arg(args, 1)) else {
            return self.core_reply(&c.first_db_index, canon, args, &[]);
        };
        let Some(b) = parse_int(arg(args, 2)) else {
            return self.core_reply(&c.second_db_index, canon, args, &[]);
        };
        let dbs = i64::from(p.server.databases);
        if !(0..dbs).contains(&a) || !(0..dbs).contains(&b) {
            return Done::reply(self.err(&p.errors.db_out_of_range, canon, args));
        }
        let (a, b) = (
            u32::try_from(a).unwrap_or_default(),
            u32::try_from(b).unwrap_or_default(),
        );
        self.admin("SWAPDB", args);
        if a == b {
            return self.ok_done();
        }
        match self.view(|v| v.swap(a, b)) {
            Ok(()) => self.ok_done(),
            Err(_) => Done::reply(self.kerr(KErr::Full, canon, args)),
        }
    }

    /// Stores every pair; false when the overlay cannot hold them.
    fn store_pairs(&mut self, pairs: &[(Bytes, Bytes)], expire_at_ms: Option<u64>) -> bool {
        let db = self.db;
        self.view(|v| {
            pairs.iter().all(|(k, val)| {
                v.set_slot(
                    db,
                    k,
                    Slot {
                        data: Stored::Str(val.clone()),
                        expire_at_ms,
                    },
                )
                .is_ok()
            })
        })
    }

    fn any_exists(&mut self, pairs: &[(Bytes, Bytes)]) -> bool {
        let db = self.db;
        self.view(|v| pairs.iter().any(|(k, _)| v.exists(db, k)))
    }

    fn msetnx(&mut self, canon: &str, args: &[Bytes]) -> Done {
        if args.len().is_multiple_of(2) {
            return self.arity(canon, args);
        }
        let pairs = pairs_of(args.get(1..).unwrap_or(&[]));
        if self.any_exists(&pairs) {
            self.prop = Prop::Nothing;
            return Done::reply(int(0));
        }
        if !self.store_pairs(&pairs, None) {
            return Done::reply(self.kerr(KErr::Full, canon, args));
        }
        Done::reply(int(1))
    }

    fn msetex(&mut self, c: &CoreSpec, canon: &str, args: &[Bytes]) -> Done {
        let n = match parse_int(arg(args, 1)) {
            Some(n) if n > 0 => usize::try_from(n).unwrap_or(usize::MAX),
            _ => return self.core_reply(&c.msetex_numkeys, canon, args, &[]),
        };
        let end = n.checked_mul(2).and_then(|x| x.checked_add(2));
        let Some(end) = end.filter(|&e| e <= args.len()) else {
            return self.core_reply(&c.msetex_pairs, canon, args, &[]);
        };
        let (mut nx, mut xx, mut keepttl) = (false, false, false);
        let mut exp: Option<(i64, bool, bool)> = None;
        let mut i = end;
        while i < args.len() {
            let opt = upper(arg(args, i));
            match opt.as_str() {
                "NX" if !xx => nx = true,
                "XX" if !nx => xx = true,
                "KEEPTTL" if exp.is_none() => keepttl = true,
                "EX" | "PX" | "EXAT" | "PXAT" if exp.is_none() && !keepttl => {
                    let Some(v) = args.get(i + 1) else {
                        return self.syntax(canon, args);
                    };
                    let Some(x) = parse_int(v) else {
                        return self.not_int(canon, args);
                    };
                    if x <= 0 {
                        let p = std::sync::Arc::clone(&self.p);
                        return Done::reply(self.err(&p.errors.invalid_expire, canon, args));
                    }
                    exp = Some((x, opt.starts_with('P'), opt.ends_with("AT")));
                    i += 1;
                }
                _ => return self.syntax(canon, args),
            }
            i += 1;
        }
        let pairs = pairs_of(args.get(2..end).unwrap_or(&[]));
        let db = self.db;
        let existing = self.view(|v| pairs.iter().filter(|(k, _)| v.exists(db, k)).count());
        if (nx && existing > 0) || (xx && existing < pairs.len()) {
            self.prop = Prop::Nothing;
            return Done::reply(int(0));
        }
        let now = self.now_ms();
        let at = match exp {
            Some((x, ms, abs)) => match Self::expiry(now, x, ms, abs) {
                Some(t) => Some(t),
                None => {
                    let p = std::sync::Arc::clone(&self.p);
                    return Done::reply(self.err(&p.errors.invalid_expire, canon, args));
                }
            },
            None => None,
        };
        for (k, val) in &pairs {
            let keep = keepttl.then(|| self.read(k).and_then(|s| s.expire_at_ms));
            let one = [(k.clone(), val.clone())];
            if !self.store_pairs(&one, at.or_else(|| keep.flatten())) {
                return Done::reply(self.kerr(KErr::Full, canon, args));
            }
        }
        if let Some(at) = at {
            self.prop = Prop::Instead(
                pairs
                    .iter()
                    .map(|(k, v)| {
                        vec![
                            Bytes::from_static(b"SET"),
                            k.clone(),
                            v.clone(),
                            Bytes::from_static(b"PXAT"),
                            Bytes::from(at.to_string()),
                        ]
                    })
                    .collect(),
            );
        }
        Done::reply(int(1))
    }

    /// `None`: a value beyond what is computed here.
    fn incr_float(&mut self, c: &CoreSpec, canon: &str, args: &[Bytes]) -> Option<Done> {
        let hash = canon == "hincrbyfloat";
        let by = match parse_decimal(arg(args, if hash { 3 } else { 2 })) {
            Float::Finite(v) => v,
            Float::Infinite => {
                let spec = if hash { &c.hash_nan_inf } else { &c.nan_inf };
                return Some(self.core_reply(spec, canon, args, &[]));
            }
            Float::Invalid => return Some(self.core_reply(&c.not_float, canon, args, &[])),
            Float::Huge => return None,
        };
        let key = Bytes::copy_from_slice(arg(args, 1));
        let field = Bytes::copy_from_slice(arg(args, 2));
        let current = match self.read(&key) {
            None => None,
            Some(Slot {
                data: Stored::Str(b),
                expire_at_ms,
            }) if !hash => Some((Some(b), HashValue::default(), expire_at_ms)),
            Some(Slot {
                data: Stored::Hash(kv),
                expire_at_ms,
            }) if hash => Some((
                kv.iter().find(|(f, _)| *f == field).map(|(_, v)| v.clone()),
                kv,
                expire_at_ms,
            )),
            Some(_) => return Some(self.wrong(canon, args)),
        };
        let (old, mut kv, expire_at_ms) = current.unwrap_or((None, HashValue::default(), None));
        let cur = match old.as_deref().map(parse_decimal) {
            None => 0,
            Some(Float::Finite(v)) => v,
            Some(Float::Huge) => return None,
            Some(_) => {
                let spec = if hash {
                    &c.hash_not_float
                } else {
                    &c.not_float
                };
                return Some(self.core_reply(spec, canon, args, &[]));
            }
        };
        let text = Bytes::from(format_decimal(cur.checked_add(by)?));
        let data = if hash {
            match kv.iter_mut().find(|(f, _)| *f == field) {
                Some((_, v)) => *v = text.clone(),
                None => kv.push((field.clone(), text.clone())),
            }
            Stored::Hash(kv)
        } else {
            Stored::Str(text.clone())
        };
        let db = self.db;
        let stored = self.view(|v| v.set_slot(db, &key, Slot { data, expire_at_ms }));
        if stored.is_err() {
            return Some(Done::reply(self.kerr(KErr::Full, canon, args)));
        }
        // Replicas get the result, not the increment.
        self.prop = Prop::Instead(vec![if hash {
            vec![
                Bytes::from_static(b"HSETEX"),
                key,
                Bytes::from_static(b"KEEPTTL"),
                Bytes::from_static(b"FIELDS"),
                Bytes::from_static(b"1"),
                field,
                text.clone(),
            ]
        } else {
            vec![
                Bytes::from_static(b"SET"),
                key,
                text.clone(),
                Bytes::from_static(b"KEEPTTL"),
            ]
        }]);
        Some(Done::reply(bulk(text)))
    }

    /// `DELEX` with the value conditions.
    fn delex(&mut self, c: &CoreSpec, canon: &str, args: &[Bytes]) -> Option<Done> {
        // The number of arguments is checked before the key is looked at.
        if !matches!(args.len(), 2 | 4) {
            let p = std::sync::Arc::clone(&self.p);
            return Some(Done::reply(self.err(&p.errors.wrong_arity, canon, args)));
        }
        let key = arg(args, 1).to_vec();
        let slot = self.read(&key);
        let Some(slot) = slot else {
            self.prop = Prop::Nothing;
            return Some(Done::reply(int(0)));
        };
        let cond = match args.len() {
            2 => None,
            4 => {
                let op = upper(arg(args, 2));
                let value = arg(args, 3);
                match op.as_str() {
                    "IFEQ" | "IFNE" => {
                        let Stored::Str(cur) = &slot.data else {
                            return Some(self.core_reply(&c.delex_type, canon, args, &[]));
                        };
                        Some((cur.as_ref() == value) == (op == "IFEQ"))
                    }
                    "IFDEQ" | "IFDNE" => {
                        let Stored::Str(cur) = &slot.data else {
                            return Some(self.core_reply(&c.delex_type, canon, args, &[]));
                        };
                        if value.len() != DIGEST_LEN {
                            return Some(self.core_reply(&c.digest_format, canon, args, &[]));
                        }
                        let same = digest_of(cur).as_bytes().eq_ignore_ascii_case(value);
                        Some(same == (op == "IFDEQ"))
                    }
                    _ => {
                        if !matches!(slot.data, Stored::Str(_)) {
                            return Some(self.core_reply(&c.delex_type, canon, args, &[]));
                        }
                        return Some(self.core_reply(&c.delex_condition, canon, args, &[]));
                    }
                }
            }
            _ => return None,
        };
        if cond == Some(false) {
            self.prop = Prop::Nothing;
            return Some(Done::reply(int(0)));
        }
        let db = self.db;
        match self.view(|v| v.del(db, &key)) {
            Ok(true) => {
                self.prop = Prop::Instead(vec![vec![Bytes::from_static(b"DEL"), Bytes::from(key)]]);
                Some(Done::reply(int(1)))
            }
            Ok(false) => Some(Done::reply(int(0))),
            Err(_) => Some(Done::reply(self.kerr(KErr::Full, canon, args))),
        }
    }

    /// `SET` with a value or digest condition; `None`: without a condition, as before.
    fn set_if(&mut self, c: &CoreSpec, canon: &str, args: &[Bytes]) -> Option<Done> {
        let cond_at = (3..args.len()).find(|&i| {
            ["IFEQ", "IFNE", "IFDEQ", "IFDNE"]
                .iter()
                .any(|o| arg(args, i).eq_ignore_ascii_case(o.as_bytes()))
        })?;
        let op = upper(arg(args, cond_at));
        let Some(mut want) = args.get(cond_at + 1).cloned() else {
            return Some(self.syntax(canon, args));
        };
        let (mut get, mut keepttl) = (false, false);
        let mut exp: Option<(i64, bool, bool)> = None;
        let mut i = 3;
        while i < args.len() {
            let opt = upper(arg(args, i));
            // The same condition may be repeated; the last value counts.
            if opt == op && i + 1 < args.len() {
                want = args.get(i + 1).cloned().unwrap_or_default();
                i += 2;
                continue;
            }
            match opt.as_str() {
                "GET" => get = true,
                "KEEPTTL" if exp.is_none() => keepttl = true,
                "EX" | "PX" | "EXAT" | "PXAT" if exp.is_none() && !keepttl => {
                    let Some(x) = args.get(i + 1).and_then(|v| parse_int(v)) else {
                        return Some(self.not_int(canon, args));
                    };
                    if x <= 0 {
                        let p = std::sync::Arc::clone(&self.p);
                        return Some(Done::reply(self.err(&p.errors.invalid_expire, canon, args)));
                    }
                    exp = Some((x, opt.starts_with('P'), opt.ends_with("AT")));
                    i += 1;
                }
                _ => return Some(self.syntax(canon, args)),
            }
            i += 1;
        }
        let key = arg(args, 1).to_vec();
        let (old, old_ttl) = match self.read(&key) {
            None => (None, None),
            Some(Slot {
                data: Stored::Str(b),
                expire_at_ms,
            }) => (Some(b), expire_at_ms),
            Some(_) => return Some(self.wrong(canon, args)),
        };
        let by_digest = op.starts_with("IFD");
        if by_digest && old.is_some() && want.len() != DIGEST_LEN {
            return Some(self.core_reply(&c.digest_format, canon, args, &[]));
        }
        let wants_equal = op.ends_with("EQ");
        let matches = match &old {
            None => !wants_equal,
            Some(cur) if by_digest => {
                digest_of(cur).as_bytes().eq_ignore_ascii_case(&want) == wants_equal
            }
            Some(cur) => (*cur == want) == wants_equal,
        };
        let reply = |s: &Session, written: bool, old: Option<Bytes>| match (get, written) {
            (true, _) => Done::reply(Reply::V(old.map_or(Value::Null, Value::Bulk))),
            (false, true) => Done::reply(s.ok()),
            (false, false) => Done::reply(null()),
        };
        if !matches {
            self.prop = Prop::Nothing;
            return Some(reply(self, false, old));
        }
        let now = self.now_ms();
        let at = match exp {
            Some((x, ms, abs)) => match Self::expiry(now, x, ms, abs) {
                Some(t) => Some(t),
                None => {
                    let p = std::sync::Arc::clone(&self.p);
                    return Some(Done::reply(self.err(&p.errors.invalid_expire, canon, args)));
                }
            },
            None if keepttl => old_ttl,
            None => None,
        };
        let val = Bytes::copy_from_slice(arg(args, 2));
        let db = self.db;
        let set = self.view(|v| {
            v.set_slot(
                db,
                &key,
                Slot {
                    data: Stored::Str(val.clone()),
                    expire_at_ms: at,
                },
            )
        });
        if set.is_err() {
            return Some(Done::reply(self.kerr(KErr::Full, canon, args)));
        }
        let mut sent = vec![Bytes::from_static(b"SET"), Bytes::from(key), val];
        if let Some(t) = at {
            sent.push(Bytes::from_static(b"PXAT"));
            sent.push(Bytes::from(t.to_string()));
        }
        self.prop = Prop::Instead(vec![sent]);
        Some(reply(self, true, old))
    }

    fn lcs(&mut self, c: &CoreSpec, canon: &str, args: &[Bytes]) -> Option<Done> {
        let (mut want_len, mut idx, mut with_len, mut min_len) = (false, false, false, 0i64);
        let mut i = 3;
        while i < args.len() {
            match upper(arg(args, i)).as_str() {
                "LEN" => want_len = true,
                "IDX" => idx = true,
                "WITHMATCHLEN" => with_len = true,
                "MINMATCHLEN" => {
                    let Some(n) = args.get(i + 1).and_then(|v| parse_int(v)) else {
                        return Some(self.not_int(canon, args));
                    };
                    min_len = n.max(0);
                    i += 1;
                }
                _ => return Some(self.syntax(canon, args)),
            }
            i += 1;
        }
        let mut text = [Bytes::new(), Bytes::new()];
        for (slot, key) in text.iter_mut().zip([arg(args, 1), arg(args, 2)]) {
            match self.read(key) {
                None => {}
                Some(Slot {
                    data: Stored::Str(b),
                    ..
                }) => *slot = b,
                Some(_) => return Some(self.core_reply(&c.lcs_type, canon, args, &[])),
            }
        }
        if want_len && idx {
            return Some(self.core_reply(&c.lcs_both, canon, args, &[]));
        }
        let [a, b] = text;
        if a.len().checked_mul(b.len()).is_none_or(|x| x > LCS_CELLS) {
            return None;
        }
        let (length, matches, common) = lcs_of(&a, &b);
        Some(Done::reply(if want_len {
            count(length)
        } else if idx {
            let items = matches
                .into_iter()
                .filter(|m| i64::try_from(m.len).is_ok_and(|l| l >= min_len.max(1)))
                .map(|m| {
                    let pair = |start: usize| {
                        Value::Array(vec![
                            Value::Integer(i64::try_from(start).unwrap_or(0)),
                            Value::Integer(i64::try_from(start + m.len - 1).unwrap_or(0)),
                        ])
                    };
                    let mut one = vec![pair(m.a), pair(m.b)];
                    if with_len {
                        one.push(Value::Integer(i64::try_from(m.len).unwrap_or(0)));
                    }
                    Value::Array(one)
                })
                .collect();
            Reply::V(Value::Map(vec![
                (
                    Value::Bulk(Bytes::from_static(b"matches")),
                    Value::Array(items),
                ),
                (
                    Value::Bulk(Bytes::from_static(b"len")),
                    Value::Integer(i64::try_from(length).unwrap_or(0)),
                ),
            ]))
        } else {
            bulk(Bytes::from(common))
        }))
    }

    /// `SORT`, with `BY` and `GET` patterns over strings and hash fields.
    fn sort(&mut self, c: &CoreSpec, canon: &str, args: &[Bytes]) -> Option<Done> {
        let (mut desc, mut alpha, mut nosort) = (false, false, false);
        let (mut offset, mut limit) = (0i64, -1i64);
        let mut by: Option<Bytes> = None;
        let mut gets: Vec<Bytes> = Vec::new();
        let mut store: Option<Bytes> = None;
        let mut i = 2;
        while i < args.len() {
            let opt = upper(arg(args, i));
            match opt.as_str() {
                "ASC" => desc = false,
                "DESC" => desc = true,
                "ALPHA" => alpha = true,
                "LIMIT" if i + 2 < args.len() => {
                    let (Some(o), Some(n)) =
                        (parse_int(arg(args, i + 1)), parse_int(arg(args, i + 2)))
                    else {
                        return Some(self.not_int(canon, args));
                    };
                    (offset, limit) = (o, n);
                    i += 2;
                }
                "BY" if i + 1 < args.len() => {
                    let pattern = args.get(i + 1)?;
                    // A pattern without `*` asks for no sorting at all.
                    nosort = !pattern.contains(&b'*');
                    by = (!nosort).then(|| pattern.clone());
                    i += 1;
                }
                "GET" if i + 1 < args.len() => {
                    gets.push(args.get(i + 1)?.clone());
                    i += 1;
                }
                "STORE" if canon == "sort" && i + 1 < args.len() => {
                    store = args.get(i + 1).cloned();
                    i += 1;
                }
                _ => return Some(self.syntax(canon, args)),
            }
            i += 1;
        }
        let mut items: Vec<Bytes> = match self.read(arg(args, 1)).map(|s| s.data) {
            None => Vec::new(),
            Some(Stored::List(l)) => l.into_iter().collect(),
            Some(Stored::Set(m)) => m,
            Some(Stored::ZSet(z)) => z.iter().map(|(m, _)| m.clone()).collect(),
            Some(_) => return Some(self.wrong(canon, args)),
        };
        // Lookups through patterns are bounded in number and in the bytes of their names.
        let patterns: usize = gets
            .iter()
            .chain(&by)
            .filter(|p| p.contains(&b'*'))
            .map(|p| p.len())
            .sum();
        let names: usize = items.iter().map(Bytes::len).sum();
        let lookups = items.len().saturating_mul(gets.len().saturating_add(1));
        let name_bytes = items
            .len()
            .saturating_mul(patterns)
            .saturating_add(names.saturating_mul(gets.len().saturating_add(1)));
        if patterns > 0 && (lookups > SORT_LOOKUPS || name_bytes > self.p.limits.max_output_buffer)
        {
            return None;
        }
        if !nosort {
            let mut keyed = Vec::with_capacity(items.len());
            for m in items {
                let weight = match &by {
                    Some(p) => self.pattern_value(p, &m),
                    None => Some(m.clone()),
                };
                let (number, text) = if alpha {
                    (0.0, weight.unwrap_or_default())
                } else {
                    let number = match weight {
                        None => 0.0,
                        Some(w) => match parse_score(&w) {
                            Some(v) => v,
                            None => {
                                return Some(self.core_reply(&c.sort_not_double, canon, args, &[]));
                            }
                        },
                    };
                    (number, Bytes::new())
                };
                keyed.push((number, text, m));
            }
            keyed.sort_by(|a, b| {
                a.0.partial_cmp(&b.0)
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then_with(|| a.1.cmp(&b.1))
                    .then_with(|| a.2.cmp(&b.2))
            });
            items = keyed.into_iter().map(|(_, _, m)| m).collect();
            if desc {
                items.reverse();
            }
        }
        let skip = usize::try_from(offset).unwrap_or(0);
        let take = usize::try_from(limit).unwrap_or(usize::MAX);
        let max = self.p.limits.max_output_buffer;
        let mut total = 0usize;
        let mut out: Vec<Option<Bytes>> = Vec::new();
        for m in items.into_iter().skip(skip).take(take) {
            let values: Vec<Option<Bytes>> = if gets.is_empty() {
                vec![Some(m)]
            } else {
                gets.iter()
                    .map(|p| {
                        if p.as_ref() == b"#" {
                            Some(m.clone())
                        } else {
                            self.pattern_value(p, &m)
                        }
                    })
                    .collect()
            };
            for v in values {
                total = total.saturating_add(v.as_ref().map_or(0, Bytes::len) + 16);
                if total > max {
                    return Some(Done::many(Vec::new()).closing(EndReason::OutputLimit));
                }
                out.push(v);
            }
        }
        let Some(dest) = store else {
            return Some(Done::reply(Reply::V(Value::Array(
                out.into_iter()
                    .map(|v| v.map_or(Value::NullBulk, Value::Bulk))
                    .collect(),
            ))));
        };
        let db = self.db;
        let n = out.len();
        let stored = self.view(|v| {
            if out.is_empty() {
                v.del(db, &dest).map(|_| ())
            } else {
                let list = out.into_iter().map(Option::unwrap_or_default).collect();
                v.set_slot(
                    db,
                    &dest,
                    Slot {
                        data: Stored::List(list),
                        expire_at_ms: None,
                    },
                )
            }
        });
        Some(match stored {
            Ok(()) => Done::reply(count(n)),
            Err(_) => Done::reply(self.kerr(KErr::Full, canon, args)),
        })
    }

    /// `ZUNION`, `ZINTER`, `ZDIFF`, their `STORE` forms and `ZINTERCARD`.
    fn zcombine(&mut self, c: &CoreSpec, canon: &str, args: &[Bytes]) -> Option<Done> {
        self.p.data_types.sorted_sets.as_ref()?;
        let store = canon.ends_with("store");
        let card = canon == "zintercard";
        let kind = if canon.starts_with("zunion") {
            "union"
        } else if canon.starts_with("zdiff") {
            "diff"
        } else {
            "inter"
        };
        let at = if store { 2 } else { 1 };
        let Some(n) = parse_int(arg(args, at)) else {
            return Some(self.not_int(canon, args));
        };
        if n < 1 {
            return Some(self.core_reply(&c.needs_key, canon, args, &[]));
        }
        let first = at + 1;
        let n = usize::try_from(n).unwrap_or(usize::MAX);
        let Some(end) = first.checked_add(n).filter(|&e| e <= args.len()) else {
            return Some(self.syntax(canon, args));
        };
        let keys = args.get(first..end).unwrap_or(&[]).to_vec();
        // The keys are looked at before the options.
        let mut inputs = Vec::with_capacity(keys.len());
        for k in &keys {
            match self.peek_value(k, |s| scored(s.map(|s| &s.data))) {
                Some(v) => inputs.push(v),
                None => return Some(self.wrong(canon, args)),
            }
        }
        let mut weights = vec![1.0f64; keys.len()];
        let (mut with_scores, mut aggregate, mut limit) = (false, "SUM", 0usize);
        let mut i = end;
        while i < args.len() {
            let opt = upper(arg(args, i));
            match opt.as_str() {
                "WEIGHTS" if !card && kind != "diff" && i + keys.len() < args.len() => {
                    for (j, w) in weights.iter_mut().enumerate() {
                        let Some(v) = parse_score(arg(args, i + 1 + j)) else {
                            return Some(self.core_reply(&c.weight_not_float, canon, args, &[]));
                        };
                        *w = v;
                    }
                    i += keys.len();
                }
                "AGGREGATE" if !card && kind != "diff" && i + 1 < args.len() => {
                    aggregate = match upper(arg(args, i + 1)).as_str() {
                        "SUM" => "SUM",
                        "MIN" => "MIN",
                        "MAX" => "MAX",
                        _ => return Some(self.syntax(canon, args)),
                    };
                    i += 1;
                }
                "WITHSCORES" if !card && !store => with_scores = true,
                "LIMIT" if card && i + 1 < args.len() => {
                    let Some(l) = parse_int(arg(args, i + 1)) else {
                        return Some(self.not_int(canon, args));
                    };
                    if l < 0 {
                        return Some(self.core_reply(&c.limit_negative, canon, args, &[]));
                    }
                    limit = usize::try_from(l).unwrap_or(usize::MAX);
                    i += 1;
                }
                _ => return Some(self.syntax(canon, args)),
            }
            i += 1;
        }
        // Scores per member, in one pass over the inputs.
        let mut found: BTreeMap<Bytes, (f64, usize)> = BTreeMap::new();
        for (idx, input) in inputs.iter().enumerate() {
            let w = weights.get(idx).copied().unwrap_or(1.0);
            for (m, s) in input {
                let v = s * w;
                let v = if v.is_nan() { 0.0 } else { v };
                match found.get_mut(m) {
                    None if kind == "union" || idx == 0 => {
                        found.insert(m.clone(), (v, 1));
                    }
                    None => {}
                    Some((score, seen)) => {
                        if kind == "diff" {
                            if idx > 0 {
                                *seen = 0;
                            }
                        } else if kind == "inter" && *seen != idx {
                            // Missed an earlier input.
                        } else {
                            *score = match aggregate {
                                "MIN" => score.min(v),
                                "MAX" => score.max(v),
                                _ => add_scores(*score, v),
                            };
                            *seen += 1;
                        }
                    }
                }
            }
        }
        let total = inputs.len();
        let mut result: Vec<(Bytes, f64)> = found
            .into_iter()
            .filter(|(_, (_, seen))| match kind {
                "inter" => *seen == total,
                "diff" => *seen > 0,
                _ => true,
            })
            .map(|(m, (s, _))| (m, s))
            .collect();
        result.sort_by(|a, b| {
            a.1.partial_cmp(&b.1)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.0.cmp(&b.0))
        });
        if card {
            let n = if limit > 0 {
                result.len().min(limit)
            } else {
                result.len()
            };
            return Some(Done::reply(count(n)));
        }
        if store {
            let dest = arg(args, 1).to_vec();
            return Some(self.store_zset(canon, args, &dest, result));
        }
        Some(Done::reply(Reply::V(self.zmembers(result, with_scores))))
    }

    /// Replaces `dest` with a sorted set of `items`; none: deletes it.
    fn store_zset(
        &mut self,
        canon: &str,
        args: &[Bytes],
        dest: &[u8],
        items: Vec<(Bytes, f64)>,
    ) -> Done {
        let n = items.len();
        let mut z = ZSet::default();
        for (m, s) in items {
            if let Some(s) = Score::new(s) {
                z.insert(m, s);
            }
        }
        let db = self.db;
        let dest = dest.to_vec();
        let stored = self.view(|v| {
            if z.is_empty() {
                v.del(db, &dest).map(|_| ())
            } else {
                v.set_slot(
                    db,
                    &dest,
                    Slot {
                        data: Stored::ZSet(z),
                        expire_at_ms: None,
                    },
                )
            }
        });
        match stored {
            Ok(()) => Done::reply(count(n)),
            Err(_) => Done::reply(self.kerr(KErr::Full, canon, args)),
        }
    }

    /// `ZRANGESTORE`: what `ZRANGE` of the same arguments answers, stored.
    fn zrangestore(&mut self, canon: &str, args: &[Bytes]) -> Option<Done> {
        self.p.data_types.sorted_sets.as_ref()?;
        let dest = arg(args, 1).to_vec();
        let mut query = vec![
            Bytes::from_static(b"ZRANGE"),
            args.get(2).cloned().unwrap_or_default(),
        ];
        query.extend(args.get(3..).unwrap_or(&[]).iter().cloned());
        query.push(Bytes::from_static(b"WITHSCORES"));
        if args
            .get(5..)
            .unwrap_or(&[])
            .iter()
            .any(|a| a.eq_ignore_ascii_case(b"WITHSCORES"))
        {
            return Some(self.syntax(canon, args));
        }
        let proto = std::mem::replace(&mut self.proto, 2);
        let done = self.zset_cmd("zrange", &query);
        self.proto = proto;
        let done = done?;
        let Some(Reply::V(Value::Array(items))) = done.replies.first() else {
            return Some(done);
        };
        let pairs: Vec<(Bytes, f64)> = items
            .chunks(2)
            .filter_map(|c| match c {
                [Value::Bulk(m), Value::Double(s)] => Some((m.clone(), parse_score(s.as_bytes())?)),
                _ => None,
            })
            .collect();
        Some(self.store_zset(canon, args, &dest, pairs))
    }

    fn zrandmember(&mut self, c: &CoreSpec, canon: &str, args: &[Bytes]) -> Option<Done> {
        let _ = c;
        self.p.data_types.sorted_sets.as_ref()?;
        let want = match args.get(2) {
            None => None,
            Some(a) => match parse_int(a) {
                Some(n) if n != i64::MIN => Some(n),
                _ => return Some(self.not_int(canon, args)),
            },
        };
        if args.len() > 4 {
            return Some(self.syntax(canon, args));
        }
        let with_scores = match args.get(3) {
            None => false,
            Some(a) if a.eq_ignore_ascii_case(b"WITHSCORES") => true,
            Some(_) => return Some(self.syntax(canon, args)),
        };
        let members = match self.peek_value(arg(args, 1), |s| match s.map(|s| &s.data) {
            None => Some(None),
            Some(Stored::ZSet(z)) => Some(Some(
                z.iter().map(|(m, s)| (m.clone(), s)).collect::<Vec<_>>(),
            )),
            Some(_) => None,
        }) {
            Some(m) => m,
            None => return Some(self.wrong(canon, args)),
        };
        let Some(n) = want else {
            return Some(Done::reply(match members {
                Some(m) => m
                    .get(self.below(m.len()))
                    .map_or_else(null, |(x, _)| bulk(x.clone())),
                None => null(),
            }));
        };
        let members = members.unwrap_or_default();
        let picked = if n < 0 {
            self.repeats(&members, n.unsigned_abs(), |(m, _)| m.len())
        } else {
            let n = usize::try_from(n).unwrap_or(usize::MAX);
            if n >= members.len() {
                members
            } else {
                super::extra::choose(members.len(), n, &mut |m| self.below(m))
                    .into_iter()
                    .filter_map(|i| members.get(i).cloned())
                    .collect()
            }
        };
        Some(Done::reply(Reply::V(self.zmembers(picked, with_scores))))
    }

    /// `PUBSUB`: the decoy's channels are the connection's own.
    fn pubsub(&mut self, c: &CoreSpec, canon: &str, args: &[Bytes]) -> Option<Done> {
        let sub = upper(arg(args, 1));
        let own = |channels: &BTreeSet<Bytes>, pattern: Option<&Bytes>| -> Vec<Value> {
            channels
                .iter()
                .filter(|ch| pattern.is_none_or(|p| crate::keyspace::glob_match(p, ch, false)))
                .map(|ch| Value::Bulk(ch.clone()))
                .collect()
        };
        let numbers = |channels: &BTreeSet<Bytes>| {
            args.iter()
                .skip(2)
                .flat_map(|ch| {
                    [
                        Value::Bulk(ch.clone()),
                        Value::Integer(i64::from(channels.contains(ch))),
                    ]
                })
                .collect()
        };
        // More arguments than the subcommand reads.
        if (matches!(sub.as_str(), "CHANNELS" | "SHARDCHANNELS") && args.len() > 3)
            || (sub == "NUMPAT" && args.len() > 2)
        {
            let typed = super::lossy(arg(args, 1));
            return Some(self.core_reply(&c.subcommand_arity, canon, args, &[&typed]));
        }
        Some(Done::reply(Reply::V(match sub.as_str() {
            "CHANNELS" if args.len() <= 3 => Value::Array(own(&self.channels, args.get(2))),
            "SHARDCHANNELS" if args.len() <= 3 => Value::Array(own(&self.shard, args.get(2))),
            "NUMSUB" => Value::Array(numbers(&self.channels)),
            "SHARDNUMSUB" => Value::Array(numbers(&self.shard)),
            "NUMPAT" if args.len() == 2 => {
                Value::Integer(i64::try_from(self.patterns.len()).unwrap_or(i64::MAX))
            }
            _ => return None,
        })))
    }

    fn known_client_type(t: &[u8]) -> bool {
        ["normal", "master", "replica", "slave", "pubsub"]
            .iter()
            .any(|k| t.eq_ignore_ascii_case(k.as_bytes()))
    }

    fn own_type(&self) -> &'static str {
        if self.channels.is_empty() && self.patterns.is_empty() && self.shard.is_empty() {
            "normal"
        } else {
            "pubsub"
        }
    }

    /// The `CLIENT` subcommands the plain handler does not know, and the captured refusals of
    /// the ones it does.
    fn client_more(&mut self, c: &CoreSpec, canon: &str, args: &[Bytes]) -> Option<Done> {
        let sub = upper(arg(args, 1));
        let third = upper(arg(args, 2));
        Some(match sub.as_str() {
            "PAUSE" if args.len() <= 4 => {
                match parse_int(arg(args, 2)) {
                    None => return Some(self.core_reply(&c.timeout_invalid, canon, args, &[])),
                    Some(t) if t < 0 => {
                        return Some(self.core_reply(&c.timeout_negative, canon, args, &[]));
                    }
                    Some(_) => {}
                }
                if args.len() == 4 && !["WRITE", "ALL"].contains(&upper(arg(args, 3)).as_str()) {
                    return Some(self.core_reply(&c.pause_mode, canon, args, &[]));
                }
                self.admin("CLIENT PAUSE", args);
                self.ok_done()
            }
            "UNPAUSE" if args.len() == 2 => self.ok_done(),
            "NO-EVICT" | "NO-TOUCH" if args.len() == 3 => {
                if third == "ON" || third == "OFF" {
                    self.ok_done()
                } else {
                    self.syntax(canon, args)
                }
            }
            "UNBLOCK" if (3..=4).contains(&args.len()) => self.unblock(c, canon, args),
            "UNBLOCK" if args.len() > 4 => self.core_reply(&c.subcommand_arity, canon, args, &[]),
            "GETREDIR" if args.len() == 2 => Done::reply(int(if self.tracking.on {
                self.tracking.redirect
            } else {
                -1
            })),
            "TRACKING" if args.len() >= 3 => self.tracking(c, canon, args),
            "CACHING" if args.len() == 3 => self.caching(c, canon, args),
            "TRACKINGINFO" if args.len() == 2 => self.tracking_info(),
            "KILL" if args.len() >= 4 => {
                let filters = args.get(2..).unwrap_or(&[]);
                for f in filters.chunks(2) {
                    let (k, v) = (upper(arg(f, 0)), arg(f, 1));
                    let bad = match k.as_str() {
                        "ID" => !parse_int(v).is_some_and(|n| n > 0),
                        "TYPE" => !Self::known_client_type(v),
                        "USER" => !self.acl_user_exists(v),
                        "MAXAGE" => !parse_int(v).is_some_and(|n| n > 0),
                        "ADDR" | "LADDR" | "SKIPME" => false,
                        // The filters are read in order: an unknown one ends the reading.
                        _ => return None,
                    };
                    if bad && f.len() == 2 {
                        let text = super::lossy(v);
                        let spec = match k.as_str() {
                            "ID" => &c.client_id_positive,
                            "TYPE" => &c.client_type_unknown,
                            "USER" => &c.client_no_user,
                            _ if parse_int(v).is_some() => c
                                .client_maxage_positive
                                .as_ref()
                                .unwrap_or(&c.client_maxage),
                            _ => &c.client_maxage,
                        };
                        return Some(self.core_reply(spec, canon, args, &[&text]));
                    }
                }
                return None;
            }
            "LIST" if args.len() > 2 => return self.client_list(c, canon, args),
            "SETINFO" if args.len() == 4 => {
                let attr = arg(args, 2).to_ascii_lowercase();
                let value = crate::persona::before_zero(arg(args, 3));
                if (attr == b"lib-name" || attr == b"lib-ver")
                    && value.iter().any(|&b| !(b'!'..=b'~').contains(&b))
                {
                    // Named as the client spelled it.
                    let attr = super::lossy(arg(args, 2));
                    self.core_reply(&c.client_info_chars, canon, args, &[&attr])
                } else {
                    return None;
                }
            }
            _ => return None,
        })
    }

    fn client_list(&mut self, c: &CoreSpec, canon: &str, args: &[Bytes]) -> Option<Done> {
        let filter = upper(arg(args, 2));
        let shown = match filter.as_str() {
            "TYPE" if args.len() == 4 => {
                let t = arg(args, 3);
                if !Self::known_client_type(t) {
                    let text = super::lossy(t);
                    return Some(self.core_reply(&c.client_type_unknown, canon, args, &[&text]));
                }
                t.eq_ignore_ascii_case(self.own_type().as_bytes())
            }
            "ID" if args.len() >= 4 => {
                let mut mine = false;
                for a in args.get(3..).unwrap_or(&[]) {
                    let Some(n) = parse_int(a) else {
                        return Some(self.core_reply(&c.client_invalid_id, canon, args, &[]));
                    };
                    mine |= u64::try_from(n).is_ok_and(|n| n == self.client_id);
                }
                mine
            }
            _ => return Some(self.syntax(canon, args)),
        };
        let line = if shown {
            let p = std::sync::Arc::clone(&self.p);
            let mut line = self.render(&p.replies.client_info, &[]);
            line.push('\n');
            line
        } else {
            String::new()
        };
        Some(Done::reply(self.text_reply(line)))
    }

    fn unblock(&mut self, c: &CoreSpec, canon: &str, args: &[Bytes]) -> Done {
        let Some(id) = parse_int(arg(args, 2)) else {
            return self.not_int(canon, args);
        };
        let error = match args.get(3).map(|a| upper(a)).as_deref() {
            None | Some("TIMEOUT") => false,
            Some("ERROR") => true,
            Some(_) => return self.core_reply(&c.unblock_reason, canon, args, &[]),
        };
        let Ok(client) = u64::try_from(id) else {
            return Done::reply(int(0));
        };
        let reply = if error {
            self.build(&c.unblocked, &[])
        } else {
            Reply::V(Value::NullArray)
        };
        let h = std::sync::Arc::clone(&self.h);
        let turn = h.store().serving();
        let waiter = self.view(|v| {
            let w = v.waiting();
            w.of_client(client).and_then(|id| w.remove(id))
        });
        drop(turn);
        match waiter {
            Some(w) => {
                let _ = w.tx.send(vec![reply]);
                Done::reply(int(1))
            }
            None => Done::reply(int(0)),
        }
    }

    fn tracking(&mut self, c: &CoreSpec, canon: &str, args: &[Bytes]) -> Done {
        let on = match upper(arg(args, 2)).as_str() {
            "ON" => true,
            "OFF" => false,
            _ => return self.syntax(canon, args),
        };
        let mut t = Tracking {
            on,
            ..Tracking::default()
        };
        let mut i = 3;
        while i < args.len() {
            match upper(arg(args, i)).as_str() {
                "BCAST" => t.bcast = true,
                "OPTIN" => t.optin = true,
                "OPTOUT" => t.optout = true,
                "NOLOOP" => t.noloop = true,
                "PREFIX" if i + 1 < args.len() => {
                    if t.prefixes.len() < self.p.limits.max_subscriptions {
                        t.prefixes
                            .push(args.get(i + 1).cloned().unwrap_or_default());
                    }
                    i += 1;
                }
                "REDIRECT" if i + 1 < args.len() => {
                    let Some(id) = parse_int(arg(args, i + 1)) else {
                        return self.not_int(canon, args);
                    };
                    if id != 0 && u64::try_from(id).ok() != Some(self.client_id) {
                        return self.core_reply(&c.tracking_redirect, canon, args, &[]);
                    }
                    t.redirect = id;
                    i += 1;
                }
                _ => return self.syntax(canon, args),
            }
            i += 1;
        }
        if on {
            if self.tracking.on && self.tracking.bcast != t.bcast {
                return self.core_reply(&c.tracking_switch, canon, args, &[]);
            }
            if !t.bcast && !t.prefixes.is_empty() {
                return self.core_reply(&c.tracking_prefix, canon, args, &[]);
            }
            if t.optin && t.optout {
                return self.core_reply(&c.tracking_optin_optout, canon, args, &[]);
            }
            if t.bcast && (t.optin || t.optout) {
                return self.core_reply(&c.tracking_bcast_opt, canon, args, &[]);
            }
            self.tracking = t;
        } else {
            self.tracking = Tracking::default();
        }
        self.ok_done()
    }

    fn caching(&mut self, c: &CoreSpec, canon: &str, args: &[Bytes]) -> Done {
        if !self.tracking.on || !(self.tracking.optin || self.tracking.optout) {
            return self.core_reply(&c.caching_mode, canon, args, &[]);
        }
        match upper(arg(args, 2)).as_str() {
            "YES" if self.tracking.optin => self.tracking.caching = Some(true),
            "YES" => return self.core_reply(&c.caching_yes, canon, args, &[]),
            "NO" if self.tracking.optout => self.tracking.caching = Some(false),
            "NO" => return self.core_reply(&c.caching_no, canon, args, &[]),
            _ => return self.syntax(canon, args),
        }
        self.ok_done()
    }

    fn tracking_info(&mut self) -> Done {
        let t = &self.tracking;
        let mut flags = vec![if t.on { "on" } else { "off" }];
        for (set, name) in [
            (t.bcast, "bcast"),
            (t.optin, "optin"),
            (t.optout, "optout"),
            (t.caching == Some(true), "caching-yes"),
            (t.caching == Some(false), "caching-no"),
            (t.noloop, "noloop"),
        ] {
            if set {
                flags.push(name);
            }
        }
        let key = |s: &'static str| Value::Bulk(Bytes::from_static(s.as_bytes()));
        Done::reply(Reply::V(Value::Map(vec![
            (
                key("flags"),
                Value::Set(flags.into_iter().map(key).collect()),
            ),
            (
                key("redirect"),
                Value::Integer(if t.on { t.redirect } else { -1 }),
            ),
            (
                key("prefixes"),
                Value::Array(t.prefixes.iter().cloned().map(Value::Bulk).collect()),
            ),
        ])))
    }

    /// `ACL GENPASS`, and the captured refusals of `CAT` and `DRYRUN`.
    fn acl_more(&mut self, c: &CoreSpec, canon: &str, args: &[Bytes]) -> Option<Done> {
        let sub = upper(arg(args, 1));
        match sub.as_str() {
            "GENPASS" | "CAT" if args.len() > 3 => {
                Some(self.core_reply(&c.subcommand_arity, canon, args, &[]))
            }
            "GENPASS" => {
                let bits = match args.get(2) {
                    None => 256,
                    Some(a) => match parse_int(a) {
                        Some(n) => n,
                        None => return Some(self.not_int(canon, args)),
                    },
                };
                if !(1..=4096).contains(&bits) {
                    return Some(self.core_reply(&c.genpass_bits, canon, args, &[]));
                }
                let chars = usize::try_from(bits).unwrap_or(0).div_ceil(4);
                let mut random = vec![0u8; chars.div_ceil(2)];
                self.env.fill_random(&mut random);
                let mut text = hex::encode(random);
                text.truncate(chars);
                Some(Done::reply(bulk(Bytes::from(text))))
            }
            "CAT" if args.len() == 3 => {
                let want = arg(args, 2).to_ascii_lowercase();
                let t = self.p.table()?;
                let category = |v: &Value| match v {
                    Value::Simple(b) | Value::Bulk(b) => {
                        Some(b.strip_prefix(b"@").unwrap_or(b).to_ascii_lowercase())
                    }
                    _ => None,
                };
                let names: Vec<Value> = t
                    .list
                    .iter()
                    .filter(|(_, entry)| {
                        entry_field(entry, 6)
                            .is_some_and(|c| c.iter().any(|v| category(v) == Some(want.clone())))
                    })
                    .map(|(n, _)| Value::Bulk(Bytes::from(n.clone())))
                    .collect();
                if names.is_empty() {
                    let text = super::lossy(arg(args, 2));
                    return Some(self.core_reply(&c.unknown_category, canon, args, &[&text]));
                }
                Some(Done::reply(Reply::V(Value::Array(names))))
            }
            "DRYRUN" if args.len() >= 4 => {
                if !self.acl_user_exists(arg(args, 2)) {
                    let text = super::lossy(arg(args, 2));
                    return Some(self.core_reply(&c.dryrun_user, canon, args, &[&text]));
                }
                let p = std::sync::Arc::clone(&self.p);
                let Some(spec) = Self::resolve(&p, &upper(arg(args, 3))) else {
                    let text = super::lossy(arg(args, 3));
                    return Some(self.core_reply(&c.dryrun_command, canon, args, &[&text]));
                };
                let words = args.get(3..).unwrap_or(&[]);
                let command = match Self::full_name(&p, words) {
                    Some(command) => command,
                    // A container alone is looked up as itself; a word it has no subcommand
                    // for finds nothing.
                    None if words.len() == 1 => spec.name.to_ascii_lowercase(),
                    None => {
                        let text = super::lossy(arg(args, 3));
                        return Some(self.core_reply(&c.dryrun_command, canon, args, &[&text]));
                    }
                };
                // `AUTH`, `HELLO` and the like are open to everybody.
                let open = spec.flags.iter().any(|f| f == "no_auth" || f == "no-auth");
                let table = p.table();
                let entry = table.as_ref().and_then(|t| t.by_name.get(&command));
                let arity = entry.and_then(|e| entry_int(e, 1)).unwrap_or(spec.arity);
                if !super::arity_ok(arity, words.len()) {
                    let p = std::sync::Arc::clone(&self.p);
                    let shown = command.as_bytes().to_vec();
                    return Some(Done::reply(self.err(
                        &p.errors.wrong_arity,
                        &super::lossy(&shown),
                        words,
                    )));
                }
                if open {
                    return Some(self.ok_done());
                }
                let entry = entry?;
                let keys = keys_of(&command, entry, words)?;
                let categories = command_categories(entry);
                let user = super::lossy(arg(args, 2));
                Some(
                    match self.acl_dryrun(&user, &command, &categories, &keys, words)? {
                        Ok(()) => self.ok_done(),
                        Err(Denied::Command) => {
                            self.core_reply(&c.dryrun_no_command, canon, args, &[&user, &command])
                        }
                        Err(Denied::Channel(channel)) => {
                            let channel = super::lossy(&channel);
                            let spec = c.dryrun_no_channel.as_ref()?;
                            self.core_reply(spec, canon, args, &[&user, &channel])
                        }
                        Err(Denied::Key(key)) => {
                            let key = super::lossy(&key);
                            self.core_reply(&c.dryrun_no_key, canon, args, &[&user, &key])
                        }
                    },
                )
            }
            _ => None,
        }
    }

    /// `LOLWUT [VERSION n [size…]]`.
    fn lolwut(&mut self, c: &CoreSpec, canon: &str, args: &[Bytes]) -> Option<Done> {
        let p = std::sync::Arc::clone(&self.p);
        let spec = p.data_types.lolwut.as_ref()?;
        let named = args.len() >= 3 && arg(args, 1).eq_ignore_ascii_case(b"VERSION");
        let version = if named {
            let Some(n) = parse_int(arg(args, 2)) else {
                return Some(self.core_reply(&spec.not_integer, canon, args, &[]));
            };
            n
        } else {
            spec.default_version
        };
        let Some(drawn) = spec.versions.iter().find(|v| v.version == version) else {
            return Some(self.core_reply(&spec.other, canon, args, &[]));
        };
        let sizes = args.get(3..).filter(|_| named).unwrap_or_default();
        if drawn.sizes && !sizes.is_empty() {
            if sizes.iter().any(|a| parse_int(a).is_none()) {
                return Some(self.core_reply(&spec.not_integer, canon, args, &[]));
            }
            return None;
        }
        let mut random = [0u8; 8];
        self.env.fill_random(&mut random);
        let at =
            u64::from_le_bytes(random).checked_rem(u64::try_from(drawn.outputs.len()).ok()?)?;
        let text = drawn.outputs.get(usize::try_from(at).ok()?)?;
        let _ = c;
        Some(Done::reply(Reply::V(Value::Verbatim {
            format: *b"txt",
            text: Bytes::copy_from_slice(text.as_bytes()),
        })))
    }

    /// `COMMAND GETKEYS`, `GETKEYSANDFLAGS` (from the table's key specifications) and an
    /// unknown `LIST FILTERBY`.
    fn command_more(&mut self, c: &CoreSpec, canon: &str, args: &[Bytes]) -> Option<Done> {
        let sub = upper(arg(args, 1));
        match sub.as_str() {
            "LIST" if args.len() == 5 => {
                let by = upper(arg(args, 3));
                if upper(arg(args, 2)) != "FILTERBY"
                    || !["MODULE", "ACLCAT", "PATTERN"].contains(&by.as_str())
                {
                    return Some(self.syntax(canon, args));
                }
                None
            }
            "GETKEYS" | "GETKEYSANDFLAGS" if args.len() >= 3 => {
                let with_flags = sub.ends_with("FLAGS");
                let name = arg(args, 2).to_ascii_lowercase();
                let t = self.p.table()?;
                let Some(mut entry) = t.by_name.get(&super::lossy(&name)).cloned() else {
                    return Some(self.core_reply(&c.getkeys_command, canon, args, &[]));
                };
                let mut words = args.get(2..).unwrap_or(&[]);
                if let Some(subname) = words.get(1) {
                    let full = format!(
                        "{}|{}",
                        super::lossy(&name),
                        super::lossy(&subname.to_ascii_lowercase())
                    );
                    if let Some(e) = t.by_name.get(&full) {
                        entry = e.clone();
                    }
                }
                let Some(arity) = entry_int(&entry, 1) else {
                    return Some(self.core_reply(&c.getkeys_command, canon, args, &[]));
                };
                if !super::arity_ok(arity, words.len()) {
                    return Some(self.core_reply(&c.getkeys_arity, canon, args, &[]));
                }
                words = args.get(2..).unwrap_or(&[]);
                let name = super::lossy(&name);
                let keys = keys_of(&name, &entry, words)?;
                if keys.is_empty() && !no_mandatory_keys(&name) {
                    // A command that has keys, none of which can be read from these words.
                    let has_keys = entry_field(&entry, 8).is_some_and(|specs| {
                        // The channel of `SPUBLISH` is located like a key and is none.
                        specs.iter().any(|spec| !is_channel(spec))
                    });
                    let text = c.getkeys_invalid.as_ref().filter(|_| has_keys);
                    return Some(self.core_reply(
                        text.unwrap_or(&c.getkeys_none),
                        canon,
                        args,
                        &[],
                    ));
                }
                let items = keys
                    .into_iter()
                    .map(|KeyRef { key, flags, .. }| {
                        if !with_flags {
                            return Value::Bulk(key);
                        }
                        Value::Array(vec![
                            Value::Bulk(key),
                            Value::Set(
                                flags
                                    .into_iter()
                                    .map(|f| Value::Simple(Bytes::from(f)))
                                    .collect(),
                            ),
                        ])
                    })
                    .collect();
                Some(Done::reply(Reply::V(Value::Array(items))))
            }
            _ => None,
        }
    }

    fn slowlog_more(&mut self, c: &CoreSpec, canon: &str, args: &[Bytes]) -> Option<Done> {
        let sub = upper(arg(args, 1));
        match sub.as_str() {
            "GET" if args.len() > 3 => Some(self.core_reply(&c.subcommand_arity, canon, args, &[])),
            "GET" if args.len() == 3 => Some(match parse_int(arg(args, 2)) {
                Some(n) if n >= -1 => Done::reply(Reply::V(Value::Array(Vec::new()))),
                _ => self.core_reply(&c.slowlog_count, canon, args, &[]),
            }),
            _ => None,
        }
    }

    fn latency_more(&mut self, c: &CoreSpec, canon: &str, args: &[Bytes]) -> Option<Done> {
        match upper(arg(args, 1)).as_str() {
            "GRAPH" if args.len() == 3 => {
                let text = super::lossy(arg(args, 2));
                Some(self.core_reply(&c.latency_no_samples, canon, args, &[&text]))
            }
            // Nothing is ever recorded, so there is nothing to reset.
            "RESET" if args.len() >= 3 => Some(Done::reply(int(0))),
            // A name that is no command has no histogram.
            "HISTOGRAM" if args.len() >= 3 => {
                let p = std::sync::Arc::clone(&self.p);
                let unknown = args.iter().skip(2).all(|name| {
                    !name.contains(&b'|') && Session::resolve(&p, &upper(name)).is_none()
                });
                unknown.then(|| Done::reply(Reply::V(Value::Map(Vec::new()))))
            }
            _ => None,
        }
    }

    /// `MIGRATE`: the target is recorded and never contacted.
    fn migrate(&mut self, c: &CoreSpec, canon: &str, args: &[Bytes]) -> Option<Done> {
        let m = match Migrate::parse(args) {
            Ok(m) => m,
            Err(MigrateError::Syntax) => return Some(self.syntax(canon, args)),
            Err(MigrateError::NotInteger) => return Some(self.not_int(canon, args)),
        };
        let db = self.db;
        let existing = self.view(|v| m.keys.iter().filter(|k| v.exists(db, k)).count());
        self.admin("MIGRATE", args);
        if existing == 0 {
            return Some(self.core_reply(&c.migrate_nokey, canon, args, &[]));
        }
        let own = self.conn.local.port();
        let to_self = parse_int(&m.port).is_some_and(|p| u16::try_from(p) == Ok(own))
            && self.names_this_server(&m.host);
        let spec = if to_self {
            &c.migrate_self
        } else {
            &c.migrate_unreachable
        };
        Some(self.core_reply(spec, canon, args, &[]))
    }

    fn names_this_server(&self, host: &[u8]) -> bool {
        let host = String::from_utf8_lossy(host);
        host.eq_ignore_ascii_case("localhost")
            || host.parse::<std::net::IpAddr>().is_ok_and(|ip| {
                ip.is_loopback() || ip.is_unspecified() || ip == self.conn.local.ip()
            })
    }

    /// How long `MIGRATE` waits for a target that does not answer, when it would.
    pub(super) fn migrate_delay(&self, args: &[Bytes]) -> Option<Duration> {
        self.p.data_types.core.as_ref()?;
        if self.multi.is_some() {
            return None;
        }
        let m = Migrate::parse(args).ok()?;
        let db = self.db;
        if !self.view(|v| m.keys.iter().any(|k| v.exists(db, k))) {
            return None;
        }
        // The server's own default when the timeout is not positive.
        let t = u64::try_from(m.timeout)
            .ok()
            .filter(|&t| t > 0)
            .unwrap_or(1000);
        Some(Duration::from_millis(t.min(self.p.limits.max_wait_ms)))
    }

    /// `RESTORE`: an existing key and a payload that does not check are refused; a payload
    /// that checks is not loaded.
    fn restore(&mut self, c: &CoreSpec, canon: &str, args: &[Bytes]) -> Option<Done> {
        let Some(ttl) = parse_int(arg(args, 2)) else {
            return Some(self.not_int(canon, args));
        };
        let replace = args
            .get(4..)
            .unwrap_or(&[])
            .iter()
            .any(|a| a.eq_ignore_ascii_case(b"REPLACE"));
        if !replace && self.read(arg(args, 1)).is_some() {
            return Some(self.core_reply(&c.restore_busykey, canon, args, &[]));
        }
        if ttl < 0 {
            return Some(self.core_reply(&c.restore_ttl, canon, args, &[]));
        }
        if crate::rdb::payload_checks(arg(args, 3)) {
            return None;
        }
        Some(self.core_reply(&c.restore_payload, canon, args, &[]))
    }

    /// The `FIELDS n field…` of the hash field commands; `Err` is the refusal.
    pub(super) fn hash_field_args<'a>(
        &mut self,
        c: &CoreSpec,
        canon: &str,
        args: &'a [Bytes],
        at: usize,
        per: usize,
    ) -> Result<&'a [Bytes], Done> {
        if !arg(args, at).eq_ignore_ascii_case(b"FIELDS") {
            return Err(self.core_reply(&c.fields_missing, canon, args, &[]));
        }
        let n = match parse_int(arg(args, at + 1)) {
            Some(n) if n > 0 => usize::try_from(n).unwrap_or(usize::MAX),
            _ => return Err(self.core_reply(&c.fields_positive, canon, args, &[])),
        };
        let rest = args.get(at + 2..).unwrap_or(&[]);
        if n.checked_mul(per) != Some(rest.len()) {
            return Err(self.core_reply(&c.fields_mismatch, canon, args, &[]));
        }
        Ok(rest)
    }

    /// The hash field expiry commands where no time is set: a key or field that is missing,
    /// reading times of fields that have none, and `HGETDEL` and `HGETEX` without options.
    fn hash_fields(&mut self, c: &CoreSpec, canon: &str, args: &[Bytes]) -> Option<Done> {
        self.p.data_types.hash_commands.as_ref()?;
        let at = match canon {
            "hexpire" | "hpexpire" | "hexpireat" | "hpexpireat" | "hgetex" => {
                (2..args.len()).find(|&i| arg(args, i).eq_ignore_ascii_case(b"FIELDS"))?
            }
            _ => 2,
        };
        let fields = match self.hash_field_args(c, canon, args, at, 1) {
            Ok(f) => f.to_vec(),
            Err(done) => return Some(done),
        };
        let hash = match self.read(arg(args, 1)).map(|s| s.data) {
            None => None,
            Some(Stored::Hash(kv)) => Some(kv),
            Some(_) => return Some(self.wrong(canon, args)),
        };
        let value = |f: &Bytes| {
            hash.as_ref()
                .and_then(|kv| kv.iter().find(|(k, _)| k == f))
                .map(|(_, v)| v.clone())
        };
        Some(match canon {
            "httl" | "hpttl" | "hexpiretime" | "hpexpiretime" | "hpersist" => {
                let v = fields
                    .iter()
                    .map(|f| Value::Integer(if value(f).is_some() { -1 } else { -2 }))
                    .collect();
                self.prop = Prop::Nothing;
                Done::reply(Reply::V(Value::Array(v)))
            }
            "hexpire" | "hpexpire" | "hexpireat" | "hpexpireat" => {
                if hash.is_some() {
                    return None;
                }
                self.prop = Prop::Nothing;
                Done::reply(Reply::V(Value::Array(
                    fields.iter().map(|_| Value::Integer(-2)).collect(),
                )))
            }
            // Where the options would set an expiry of a field that exists: not modelled.
            "hgetex" if (at != 2 || args.len() != fields.len() + 4) && hash.is_some() => {
                return None;
            }
            _ => {
                let out: Vec<Value> = fields
                    .iter()
                    .map(|f| value(f).map_or(Value::Null, Value::Bulk))
                    .collect();
                if canon == "hgetdel" && hash.is_some() {
                    let key = arg(args, 1).to_vec();
                    let gone: HashSet<&Bytes> = fields.iter().collect();
                    let db = self.db;
                    let removed = self.view(|v| {
                        let Some(mut slot) = v.slot(db, &key) else {
                            return Ok(false);
                        };
                        let Stored::Hash(kv) = &mut slot.data else {
                            return Ok(false);
                        };
                        let before = kv.len();
                        kv.retain(|(k, _)| !gone.contains(k));
                        if kv.len() == before {
                            return Ok(false);
                        }
                        if kv.is_empty() {
                            v.del(db, &key).map(|_| true)
                        } else {
                            v.set_slot(db, &key, slot).map(|()| true)
                        }
                    });
                    match removed {
                        Ok(true) => {}
                        Ok(false) => self.prop = Prop::Nothing,
                        Err(_) => return Some(Done::reply(self.kerr(KErr::Full, canon, args))),
                    }
                } else {
                    self.prop = Prop::Nothing;
                }
                Done::reply(Reply::V(Value::Array(out)))
            }
        })
    }

    /// `HSETEX` without an expiry.
    fn hsetex(&mut self, c: &CoreSpec, canon: &str, args: &[Bytes]) -> Option<Done> {
        self.p.data_types.hash_commands.as_ref()?;
        let (mut fnx, mut fxx) = (false, false);
        let mut at = 2;
        loop {
            match upper(arg(args, at)).as_str() {
                "FNX" if !fxx => fnx = true,
                "FXX" if !fnx => fxx = true,
                "FIELDS" => break,
                _ => return None,
            }
            at += 1;
        }
        let pairs = match self.hash_field_args(c, canon, args, at, 2) {
            Ok(f) => pairs_of(f),
            Err(done) => return Some(done),
        };
        let key = arg(args, 1).to_vec();
        let (mut kv, expire_at_ms) = match self.read(&key) {
            None => (HashValue::default(), None),
            Some(Slot {
                data: Stored::Hash(kv),
                expire_at_ms,
            }) => (kv, expire_at_ms),
            Some(_) => return Some(self.wrong(canon, args)),
        };
        let mut at: HashMap<Bytes, usize> = kv
            .iter()
            .enumerate()
            .map(|(i, (f, _))| (f.clone(), i))
            .collect();
        let present = pairs.iter().filter(|(f, _)| at.contains_key(f)).count();
        if fnx && present > 0 || fxx && present < pairs.len() {
            self.prop = Prop::Nothing;
            return Some(Done::reply(int(0)));
        }
        for (f, v) in pairs {
            match at.get(&f).and_then(|&i| kv.get_mut(i)) {
                Some(slot) => slot.1 = v,
                None => {
                    at.insert(f.clone(), kv.len());
                    kv.push((f, v));
                }
            }
        }
        let db = self.db;
        let slot = Slot {
            data: Stored::Hash(kv),
            expire_at_ms,
        };
        Some(match self.view(|v| v.set_slot(db, &key, slot)) {
            Ok(()) => Done::reply(int(1)),
            Err(_) => Done::reply(self.kerr(KErr::Full, canon, args)),
        })
    }

    /// The value `pattern` names for `element`: the key with `*` replaced by it, or a field of
    /// the hash named before `->`.
    fn pattern_value(&self, pattern: &[u8], element: &[u8]) -> Option<Bytes> {
        let star = pattern.iter().position(|&c| c == b'*')?;
        let (head, tail) = pattern.split_at_checked(star)?;
        let tail = tail.get(1..).unwrap_or(&[]);
        let arrow = tail.windows(2).position(|w| w == b"->");
        let (tail, field) = match arrow {
            Some(i) if i + 2 < tail.len() => (tail.get(..i)?, tail.get(i + 2..)),
            _ => (tail, None),
        };
        let key = [head, element, tail].concat();
        self.peek_value(&key, |s| match (s.map(|s| &s.data), field) {
            (Some(Stored::Str(v)), None) => Some(v.clone()),
            (Some(Stored::Hash(kv)), Some(field)) => kv
                .iter()
                .find(|(f, _)| f.as_ref() == field)
                .map(|(_, v)| v.clone()),
            _ => None,
        })
    }

    /// Consumer group commands where the key holds no stream.
    fn stream_groups(&mut self, c: &CoreSpec, canon: &str, args: &[Bytes]) -> Option<Done> {
        // A persona with consumer groups answers these itself, keys or no keys.
        if self.p.data_types.streams.as_ref()?.groups.is_some() {
            return None;
        }
        let p = std::sync::Arc::clone(&self.p);
        let sub = upper(arg(args, 1));
        let (key, group) = match canon {
            "xgroup" => match sub.as_str() {
                "CREATE" | "DESTROY" | "SETID" | "CREATECONSUMER" | "DELCONSUMER"
                    if args.len() >= 4 =>
                {
                    (2, 3)
                }
                _ => return None,
            },
            "xinfo" => match sub.as_str() {
                "STREAM" | "GROUPS" | "CONSUMERS" if args.len() >= 3 => (2, 3),
                _ => return None,
            },
            "xreadgroup" => {
                if !sub.eq_ignore_ascii_case("GROUP") || args.len() < 6 {
                    return None;
                }
                let streams =
                    (4..args.len()).find(|&i| arg(args, i).eq_ignore_ascii_case(b"STREAMS"))?;
                (streams + 1, 2)
            }
            _ => (1, 2),
        };
        let name = arg(args, key).to_vec();
        match self.read(&name).map(|s| s.data) {
            Some(Stored::Stream(_)) => return None,
            Some(_) => return Some(self.wrong(canon, args)),
            None => {}
        }
        let (k, g) = (super::lossy(&name), super::lossy(arg(args, group)));
        Some(match canon {
            "xack" => Done::reply(int(0)),
            "xinfo" | "xsetid" => Done::reply(self.err(&p.errors.no_such_key, canon, args)),
            "xgroup" => {
                if sub == "CREATE" {
                    if args
                        .iter()
                        .skip(5)
                        .any(|a| a.eq_ignore_ascii_case(b"MKSTREAM"))
                    {
                        return None;
                    }
                    if let Some(i) =
                        (5..args.len()).find(|&i| arg(args, i).eq_ignore_ascii_case(b"ENTRIESREAD"))
                        && parse_int(arg(args, i + 1)).is_none()
                    {
                        return Some(self.not_int(canon, args));
                    }
                }
                self.core_reply(&c.xgroup_needs_key, canon, args, &[])
            }
            "xreadgroup" => self.core_reply(&c.nogroup_read, canon, args, &[&k, &g]),
            _ => self.core_reply(&c.nogroup, canon, args, &[&k, &g]),
        })
    }

    /// Geographic reads of a key that does not exist.
    fn geo(&mut self, canon: &str, args: &[Bytes]) -> Option<Done> {
        if self.read(arg(args, 1)).is_some() {
            return None;
        }
        let each = || args.iter().skip(2);
        Some(Done::reply(Reply::V(match canon {
            "geodist" if args.len() >= 4 => Value::Null,
            "geopos" => Value::Array(each().map(|_| Value::NullArray).collect()),
            "geohash" => Value::Array(each().map(|_| Value::Null).collect()),
            "geosearch" if args.len() >= 6 => Value::Array(Vec::new()),
            _ => return None,
        })))
    }
}

fn pairs_of(args: &[Bytes]) -> Vec<(Bytes, Bytes)> {
    args.chunks(2)
        .filter_map(|c| Some((c.first()?.clone(), c.get(1)?.clone())))
        .collect()
}

/// Characters of a digest condition: only the length is checked.
const DIGEST_LEN: usize = 16;

/// The digest of a string value: its XXH3, in hexadecimal.
fn digest_of(value: &[u8]) -> String {
    format!("{:016x}", twox_hash::XxHash3_64::oneshot(value))
}

/// One common run of `LCS`, as `IDX` reports it.
struct Match {
    a: usize,
    b: usize,
    len: usize,
}

/// The length, the matching runs (from the end) and the common subsequence of `a` and `b`.
fn lcs_of(a: &[u8], b: &[u8]) -> (usize, Vec<Match>, Vec<u8>) {
    let (n, m) = (a.len(), b.len());
    let width = m + 1;
    let mut table = vec![0u32; (n + 1) * width];
    let at = |i: usize, j: usize| i * width + j;
    for i in 1..=n {
        for j in 1..=m {
            let v = if a.get(i - 1) == b.get(j - 1) {
                table.get(at(i - 1, j - 1)).copied().unwrap_or(0) + 1
            } else {
                table
                    .get(at(i - 1, j))
                    .copied()
                    .unwrap_or(0)
                    .max(table.get(at(i, j - 1)).copied().unwrap_or(0))
            };
            if let Some(cell) = table.get_mut(at(i, j)) {
                *cell = v;
            }
        }
    }
    let length = table.get(at(n, m)).map_or(0, |&v| v as usize);
    let mut out = Vec::with_capacity(length);
    let mut matches: Vec<Match> = Vec::new();
    let (mut i, mut j) = (n, m);
    let cell = |i: usize, j: usize| table.get(at(i, j)).copied().unwrap_or(0);
    while i > 0 && j > 0 {
        if a.get(i - 1) == b.get(j - 1) {
            out.extend(a.get(i - 1));
            match matches.last_mut() {
                Some(last) if last.a == i && last.b == j => {
                    last.a = i - 1;
                    last.b = j - 1;
                    last.len += 1;
                }
                _ => matches.push(Match {
                    a: i - 1,
                    b: j - 1,
                    len: 1,
                }),
            }
            i -= 1;
            j -= 1;
        } else if cell(i - 1, j) > cell(i, j - 1) {
            i -= 1;
        } else {
            j -= 1;
        }
    }
    out.reverse();
    (length, matches, out)
}

pub(super) fn entry_int(entry: &Value, at: usize) -> Option<i64> {
    match entry {
        Value::Array(f) => match f.get(at) {
            Some(Value::Integer(n)) => Some(*n),
            _ => None,
        },
        _ => None,
    }
}

fn entry_field(entry: &Value, at: usize) -> Option<&[Value]> {
    match entry {
        Value::Array(f) => match f.get(at) {
            Some(Value::Array(v) | Value::Set(v)) => Some(v),
            _ => None,
        },
        _ => None,
    }
}

fn map_get<'a>(v: &'a Value, name: &str) -> Option<&'a Value> {
    match v {
        Value::Map(pairs) => pairs
            .iter()
            .find(|(k, _)| text_of(k) == Some(name.as_bytes()))
            .map(|(_, v)| v),
        _ => None,
    }
}

fn text_of(v: &Value) -> Option<&[u8]> {
    match v {
        Value::Simple(b) | Value::Bulk(b) => Some(b),
        _ => None,
    }
}

fn int_of(v: Option<&Value>) -> Option<i64> {
    match v {
        Some(Value::Integer(n)) => Some(*n),
        _ => None,
    }
}

/// The ACL categories of a command (element 6 of its `COMMAND` entry), without the `@`.
pub(super) fn command_categories(entry: &Value) -> Vec<String> {
    entry_field(entry, 6).map_or_else(Vec::new, |list| {
        list.iter()
            .filter_map(text_of)
            .map(|b| String::from_utf8_lossy(b.strip_prefix(b"@").unwrap_or(b)).into_owned())
            .collect()
    })
}

/// A key of a command line: where it stands, and what the command does with it (the flags
/// of `COMMAND GETKEYSANDFLAGS`).
pub(super) struct KeyRef {
    /// Position in the command line.
    pub(super) at: usize,
    pub(super) key: Bytes,
    pub(super) flags: Vec<String>,
}

/// The keys of a command by the table's key specifications (element 8 of its `COMMAND` entry),
/// with their flags; `None`: not computed here. The commands whose keys or flags depend on the
/// arguments are read as the server's own functions read them.
pub(super) fn keys_of(name: &str, entry: &Value, words: &[Bytes]) -> Option<Vec<KeyRef>> {
    if let Some(out) = argument_keys(name, words) {
        return Some(out);
    }
    let argc = i64::try_from(words.len()).ok()?;
    let at = |i: i64| {
        let i = usize::try_from(i).ok()?;
        words.get(i).map(|k| (i, k.clone()))
    };
    let flag_names = |spec: &Value| -> Vec<String> {
        match map_get(spec, "flags") {
            Some(Value::Set(v) | Value::Array(v)) => v
                .iter()
                .filter_map(|f| text_of(f).map(|b| String::from_utf8_lossy(b).into_owned()))
                // What the server's functions for these commands do not report.
                .filter(|f| f != "variable_flags" && f != "incomplete")
                .collect(),
            _ => Vec::new(),
        }
    };
    let mut out: Vec<KeyRef> = Vec::new();
    let push = |out: &mut Vec<KeyRef>, found: Option<(usize, Bytes)>, flags: &[String]| {
        out.extend(found.map(|(at, key)| KeyRef {
            at,
            key,
            flags: flags.to_vec(),
        }));
    };
    for spec in entry_field(entry, 8)? {
        if is_channel(spec) {
            continue;
        }
        let flags = flag_names(spec);
        let search = map_get(spec, "begin_search")?;
        let how = map_get(search, "spec")?;
        let begin = match text_of(map_get(search, "type")?)? {
            b"index" => int_of(map_get(how, "index"))?,
            b"keyword" => {
                let word = text_of(map_get(how, "keyword")?)?.to_vec();
                let from = int_of(map_get(how, "startfrom"))?;
                let is_word = |i: i64| at(i).is_some_and(|(_, a)| a.eq_ignore_ascii_case(&word));
                let found = if from >= 0 {
                    (from..argc).find(|&i| is_word(i))
                } else {
                    (1..=argc.saturating_add(from)).rev().find(|&i| is_word(i))
                };
                match found {
                    Some(i) => i.saturating_add(1),
                    None => continue,
                }
            }
            _ => continue,
        };
        let find = map_get(spec, "find_keys")?;
        let how = map_get(find, "spec")?;
        match text_of(map_get(find, "type")?)? {
            b"range" => {
                let last = int_of(map_get(how, "lastkey"))?;
                let step = int_of(map_get(how, "keystep"))?.max(1);
                let limit = int_of(map_get(how, "limit"))?;
                // As many names as values follow `STREAMS`: otherwise none is read.
                if limit > 1 && (argc - begin).rem_euclid(limit) != 0 {
                    return Some(Vec::new());
                }
                let end = if last >= 0 {
                    begin.saturating_add(last)
                } else if limit > 1 {
                    begin + (argc - begin) / limit - 1
                } else {
                    argc + last
                };
                let mut i = begin;
                while i <= end && i < argc {
                    push(&mut out, at(i), &flags);
                    i += step;
                }
            }
            b"keynum" => {
                let numidx = int_of(map_get(how, "keynumidx"))?;
                let first = int_of(map_get(how, "firstkey"))?;
                let step = int_of(map_get(how, "keystep"))?.max(1);
                let n = at(begin + numidx).and_then(|(_, a)| parse_int(&a));
                let mut i = begin.saturating_add(first);
                // A count that is none, or names keys past the end, gives no key at all.
                let least = i64::from(!no_mandatory_keys(name));
                let Some(n) = n.filter(|&n| {
                    n >= least
                        && n.checked_sub(1)
                            .and_then(|more| more.checked_mul(step))
                            .and_then(|span| span.checked_add(i))
                            .is_some_and(|last| n == 0 || last < argc)
                }) else {
                    return Some(Vec::new());
                };
                for _ in 0..n.clamp(0, argc) {
                    push(&mut out, at(i), &flags);
                    i += step;
                }
            }
            _ => return None,
        }
    }
    // `MIGRATE … "" … KEYS k…` names its keys after the option.
    if name == "migrate" {
        let Ok(m) = Migrate::parse(words) else {
            return Some(Vec::new());
        };
        let flags = out.first().map(|k| k.flags.clone()).unwrap_or_default();
        let first = if words.get(3).is_some_and(|k| k.is_empty()) {
            words.len().saturating_sub(m.keys.len())
        } else {
            3
        };
        out = m
            .keys
            .into_iter()
            .enumerate()
            .map(|(i, key)| KeyRef {
                at: first.saturating_add(i),
                key,
                flags: flags.clone(),
            })
            .collect();
    }
    Some(out)
}

/// A key specification of a shard channel, which is located like a key and is none.
fn is_channel(spec: &Value) -> bool {
    match map_get(spec, "flags") {
        Some(Value::Set(v) | Value::Array(v)) => v.iter().any(|f| text_of(f) == Some(b"not_key")),
        _ => false,
    }
}

/// A command that runs with no key at all.
fn no_mandatory_keys(name: &str) -> bool {
    matches!(
        name,
        "eval" | "eval_ro" | "evalsha" | "evalsha_ro" | "fcall" | "fcall_ro"
    )
}

/// The keys of the commands whose keys or flags depend on the arguments; `None`: another
/// command.
fn argument_keys(name: &str, words: &[Bytes]) -> Option<Vec<KeyRef>> {
    let is = |i: usize, w: &str| {
        words
            .get(i)
            .is_some_and(|a| a.eq_ignore_ascii_case(w.as_bytes()))
    };
    let key = |at: usize, flags: &[&str]| {
        words.get(at).map(|k| KeyRef {
            at,
            key: k.clone(),
            flags: flags.iter().map(|f| (*f).to_owned()).collect(),
        })
    };
    let conditional = |i: usize| ["ifeq", "ifne", "ifdeq", "ifdne"].iter().any(|w| is(i, w));
    let argc = words.len();
    Some(match name {
        "set" => {
            let flags: &[&str] = if (3..argc).any(|i| is(i, "get")) {
                &["RW", "access", "update"]
            } else if (3..argc).any(conditional) {
                &["RW", "update"]
            } else {
                &["OW", "update"]
            };
            key(1, flags).into_iter().collect()
        }
        "delex" => {
            let flags: &[&str] = if conditional(2) {
                &["RW", "delete"]
            } else {
                &["RM", "delete"]
            };
            key(1, flags).into_iter().collect()
        }
        "bitfield" => {
            let mut i = 2;
            let mut reads_only = true;
            while i < argc {
                let after = argc.saturating_sub(i).saturating_sub(1);
                if is(i, "get") && after >= 2 {
                    i = i.saturating_add(3);
                } else if is(i, "overflow") && after >= 1 {
                    i = i.saturating_add(2);
                } else {
                    // A write, or what cannot be read.
                    reads_only = false;
                    break;
                }
            }
            let flags: &[&str] = if reads_only {
                &["RO", "access"]
            } else {
                &["RW", "access", "update"]
            };
            key(1, flags).into_iter().collect()
        }
        "sort_ro" => key(1, &["RO", "access"]).into_iter().collect(),
        "sort" => {
            let mut store = None;
            let mut i = 2;
            while i < argc {
                if is(i, "limit") {
                    i = i.saturating_add(3);
                } else if is(i, "get") || is(i, "by") {
                    i = i.saturating_add(2);
                } else {
                    // The last `STORE` is the one.
                    if is(i, "store") && i.saturating_add(1) < argc {
                        store = Some(i.saturating_add(1));
                    }
                    i = i.saturating_add(1);
                }
            }
            key(1, &["RO", "access"])
                .into_iter()
                .chain(store.and_then(|at| key(at, &["OW", "update"])))
                .collect()
        }
        "georadius" | "georadiusbymember" => {
            let mut store = None;
            let mut i = 5;
            while i < argc {
                if (is(i, "store") || is(i, "storedist")) && i.saturating_add(1) < argc {
                    store = Some(i.saturating_add(1));
                    i = i.saturating_add(1);
                }
                i = i.saturating_add(1);
            }
            key(1, &["RO", "access"])
                .into_iter()
                .chain(store.and_then(|at| key(at, &["OW", "update"])))
                .collect()
        }
        _ => return None,
    })
}

/// The parts of a `MIGRATE`.
struct Migrate {
    host: Bytes,
    port: Bytes,
    keys: Vec<Bytes>,
    timeout: i64,
}

enum MigrateError {
    Syntax,
    NotInteger,
}

impl Migrate {
    fn parse(args: &[Bytes]) -> Result<Self, MigrateError> {
        if args.len() < 6 {
            return Err(MigrateError::Syntax);
        }
        let get = |i: usize| args.get(i).cloned().unwrap_or_default();
        let (key, db, timeout) = (get(3), get(4), get(5));
        parse_int(&db).ok_or(MigrateError::NotInteger)?;
        let timeout = parse_int(&timeout).ok_or(MigrateError::NotInteger)?;
        let mut keys = None;
        let mut i = 6;
        while i < args.len() {
            match upper(arg(args, i)).as_str() {
                "COPY" | "REPLACE" => {}
                "AUTH" if i + 1 < args.len() => i += 1,
                "AUTH2" if i + 2 < args.len() => i += 2,
                "KEYS" => {
                    if !key.is_empty() {
                        return Err(MigrateError::Syntax);
                    }
                    keys = Some(args.get(i + 1..).unwrap_or(&[]).to_vec());
                    break;
                }
                _ => return Err(MigrateError::Syntax),
            }
            i += 1;
        }
        let keys = keys.unwrap_or_else(|| {
            if key.is_empty() {
                Vec::new()
            } else {
                vec![key]
            }
        });
        Ok(Self {
            host: get(1),
            port: get(2),
            keys,
            timeout,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn value(s: &str) -> Option<i128> {
        match parse_decimal(s.as_bytes()) {
            Float::Finite(v) => Some(v),
            _ => None,
        }
    }

    #[test]
    fn decimals_print_as_the_server_prints_them() {
        let add = |a: &str, b: &str| format_decimal(value(a).unwrap() + value(b).unwrap());
        assert_eq!(add("6", "1.5"), "7.5");
        assert_eq!(add("10", "0.1"), "10.1");
        assert_eq!(add("10.1", "-5"), "5.1");
        assert_eq!(add("5000", "0.3"), "5000.3");
        assert_eq!(add("0.1", "0.2"), "0.3");
        assert_eq!(add("2.0e2", "5.1"), "205.1");
        assert_eq!(add("205.1", "0x10"), "221.1");
        assert_eq!(add("-1.5", "1.5"), "0");
        assert_eq!(add("1e-18", "0"), "0");
        assert!(matches!(parse_decimal(b"nan"), Float::Invalid));
        assert!(matches!(parse_decimal(b" 1"), Float::Invalid));
        assert!(matches!(parse_decimal(b"-inf"), Float::Infinite));
        assert!(matches!(parse_decimal(b"1e400"), Float::Huge));
    }

    #[test]
    fn longest_common_subsequence_and_its_runs() {
        let (len, runs, common) = lcs_of(b"ohmytext", b"mynewtext");
        assert_eq!((len, common.as_slice()), (6, &b"mytext"[..]));
        let runs: Vec<(usize, usize, usize)> = runs.iter().map(|m| (m.a, m.b, m.len)).collect();
        // Captured: the runs from the end, `[4,7]/[5,8]` then `[2,3]/[0,1]`.
        assert_eq!(runs, vec![(4, 5, 4), (2, 0, 2)]);
    }

    proptest! {
        #[test]
        fn decimal_parsing_never_panics(s in proptest::collection::vec(any::<u8>(), 0..64)) {
            if let Float::Finite(v) = parse_decimal(&s) {
                let _ = format_decimal(v);
            }
        }

        #[test]
        fn decimal_text_round_trips(v in -1_000_000_000_000_000_000_000_000i128..1_000_000_000_000_000_000_000_000) {
            prop_assert_eq!(value(&format_decimal(v)), Some(v));
        }

        #[test]
        fn lcs_is_a_subsequence_of_both(a in "[abc]{0,40}", b in "[abc]{0,40}") {
            let (len, _, common) = lcs_of(a.as_bytes(), b.as_bytes());
            prop_assert_eq!(len, common.len());
            let sub = |of: &[u8]| {
                let mut it = of.iter();
                common.iter().all(|c| it.any(|x| x == c))
            };
            prop_assert!(sub(a.as_bytes()) && sub(b.as_bytes()));
        }
    }
}
