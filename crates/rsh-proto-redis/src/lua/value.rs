//! Values, tables and how numbers are written.

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use super::parse::{Body, Name};

/// A Lua value. Tables and functions are indices into the script's own arenas, so that no
/// cycle of references can outlive it.
#[derive(Clone, Debug, Default)]
pub(super) enum Val {
    #[default]
    Nil,
    Bool(bool),
    Num(f64),
    Str(Rc<[u8]>),
    Table(usize),
    Function(usize),
    /// A function of the sandbox, by its full name.
    Builtin(Rc<str>),
    /// `cjson.null`.
    Null,
}

impl Val {
    pub(super) fn str(s: impl AsRef<[u8]>) -> Val {
        Val::Str(Rc::from(s.as_ref()))
    }

    pub(super) fn type_name(&self) -> &'static str {
        match self {
            Val::Nil => "nil",
            Val::Bool(_) => "boolean",
            Val::Num(_) => "number",
            Val::Str(_) => "string",
            Val::Table(_) => "table",
            Val::Function(_) | Val::Builtin(_) => "function",
            Val::Null => "userdata",
        }
    }

    pub(super) fn truthy(&self) -> bool {
        !matches!(self, Val::Nil | Val::Bool(false))
    }

    /// Equality without metamethods.
    pub(super) fn same(&self, other: &Val) -> bool {
        match (self, other) {
            (Val::Nil, Val::Nil) | (Val::Null, Val::Null) => true,
            (Val::Bool(a), Val::Bool(b)) => a == b,
            (Val::Num(a), Val::Num(b)) => a == b,
            (Val::Str(a), Val::Str(b)) => a == b,
            (Val::Table(a), Val::Table(b)) | (Val::Function(a), Val::Function(b)) => a == b,
            (Val::Builtin(a), Val::Builtin(b)) => a == b,
            _ => false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) enum Key {
    Bool(bool),
    /// The bits of a number, zero normalised.
    Num(u64),
    Str(Rc<[u8]>),
    Table(usize),
    Function(usize),
    Builtin(Rc<str>),
    Null,
}

impl Key {
    /// `None` for `nil` and for a number that is not one.
    pub(super) fn of(v: &Val) -> Option<Key> {
        Some(match v {
            Val::Nil => return None,
            Val::Bool(b) => Key::Bool(*b),
            Val::Num(n) if n.is_nan() => return None,
            Val::Num(n) => Key::Num(if *n == 0.0 { 0 } else { n.to_bits() }),
            Val::Str(s) => Key::Str(Rc::clone(s)),
            Val::Table(i) => Key::Table(*i),
            Val::Function(i) => Key::Function(*i),
            Val::Builtin(n) => Key::Builtin(Rc::clone(n)),
            Val::Null => Key::Null,
        })
    }

    pub(super) fn value(&self) -> Val {
        match self {
            Key::Bool(b) => Val::Bool(*b),
            Key::Num(n) => Val::Num(f64::from_bits(*n)),
            Key::Str(s) => Val::Str(Rc::clone(s)),
            Key::Table(i) => Val::Table(*i),
            Key::Function(i) => Val::Function(*i),
            Key::Builtin(n) => Val::Builtin(Rc::clone(n)),
            Key::Null => Val::Null,
        }
    }
}

/// The index of an array part `v` names: a positive integer.
fn array_index(v: &Val) -> Option<usize> {
    match v {
        Val::Num(n) if *n >= 1.0 && *n <= f64::from(u32::MAX) && n.fract() == 0.0 => {
            // The bounds above make the conversion exact.
            usize::try_from(*n as u64).ok()
        }
        _ => None,
    }
}

/// The largest size of an array part (`MAXASIZE`).
const MAX_ARRAY: usize = 1 << 26;

/// A place of the hash part. A key set to `nil` keeps its place.
#[derive(Clone, Default)]
struct Place {
    key: Option<Key>,
    value: Val,
}

/// A table laid out as Lua 5.1 lays one out (`ltable.c`): an array part, and a hash part whose
/// places are chosen by the same hashes, so that walking the table visits the keys in the
/// reference's order. Where the reference orders by address (tables and functions as keys)
/// every run of it differs, and so may this.
#[derive(Default)]
pub(super) struct Table {
    /// The array part: the values of the keys `1..=array.len()`, `nil` where there is none.
    pub array: Vec<Val>,
    /// The hash part: empty, or a power of two places.
    places: Vec<Place>,
    /// The place of every key of the hash part.
    index: HashMap<Key, usize>,
    /// A free place is looked for below this one.
    free: usize,
    /// Places walked and keys moved since [`Table::take_work`].
    work: usize,
    pub readonly: bool,
    /// Reading a key it does not have is an error (the globals).
    pub strict: bool,
    /// A table of the sandbox: the order of its keys is not the reference's.
    pub unordered: bool,
    /// The keys of a table of the sandbox in the reference's order, when it is known.
    pub order: Vec<Rc<[u8]>>,
    /// Its metatable, a table of the interpreter.
    pub meta: Option<usize>,
}

/// `l` with `2^l >= n`, the smallest.
fn ceil_log2(n: usize) -> usize {
    usize::try_from(usize::BITS - n.saturating_sub(1).leading_zeros()).unwrap_or(0)
}

/// The hash of a string (`luaS_newlstr`). The server's Lua hashes every byte, where stock
/// Lua 5.1 skips some of a long string: measured against the reference.
fn string_hash(s: &[u8]) -> u32 {
    // The length as C's `unsigned int` holds it.
    s.iter().rev().fold(s.len() as u32, |h, &c| {
        h ^ (h << 5).wrapping_add(h >> 2).wrapping_add(u32::from(c))
    })
}

/// The place a key belongs in, of `size` places (`mainposition`).
fn home(key: &Key, size: usize) -> usize {
    let mask = size.saturating_sub(1);
    let odd = mask | 1;
    let text = |s: &[u8]| usize::try_from(string_hash(s)).unwrap_or(0) & mask;
    match key {
        Key::Str(s) => text(s),
        Key::Bool(b) => usize::from(*b) & mask,
        Key::Num(bits) if f64::from_bits(*bits) == 0.0 => 0,
        Key::Num(bits) => {
            // The two halves of the double, added.
            let sum = (*bits as u32).wrapping_add((*bits >> 32) as u32);
            usize::try_from(sum).unwrap_or(0) % odd
        }
        Key::Builtin(name) => text(name.as_bytes()),
        Key::Table(i) | Key::Function(i) => i % odd,
        Key::Null => 0,
    }
}

impl Key {
    /// The index of an array part the key could be.
    fn array_candidate(&self) -> Option<usize> {
        array_index(&self.value()).filter(|&i| i <= MAX_ARRAY)
    }

    #[allow(clippy::cast_precision_loss)]
    fn index(i: usize) -> Key {
        Key::Num((i as f64).to_bits())
    }
}

impl Table {
    /// A table made with room for `array` items and `hash` keys (`lua_createtable`).
    pub(super) fn with_sizes(array: usize, hash: usize) -> Self {
        let mut t = Table::default();
        t.resize(array, hash);
        t.work = 0;
        t
    }

    /// A table whose array part is exactly `items`.
    pub(super) fn of_items(items: Vec<Val>) -> Self {
        Table {
            array: items,
            ..Table::default()
        }
    }

    pub(super) fn get(&self, key: &Val) -> Val {
        if let Some(v) = array_index(key).and_then(|i| self.array.get(i - 1)) {
            return v.clone();
        }
        Key::of(key)
            .and_then(|k| self.index.get(&k))
            .and_then(|&i| self.places.get(i))
            .map_or(Val::Nil, |p| p.value.clone())
    }

    pub(super) fn field(&self, name: &str) -> Val {
        self.get(&Val::str(name))
    }

    /// Whether the key is one the table has a value for.
    fn missing(&self, i: usize) -> bool {
        let value = match self.array.get(i.wrapping_sub(1)) {
            Some(v) => Some(v),
            None => self
                .index
                .get(&Key::index(i))
                .and_then(|&at| self.places.get(at))
                .map(|p| &p.value),
        };
        matches!(value, None | Some(Val::Nil))
    }

    /// The value slot of `key`, making room for it (`luaH_set`).
    fn slot(&mut self, key: &Key) -> Option<&mut Val> {
        // A new size holds the key it was made for: a second try always places it.
        for _ in 0..3 {
            if let Some(i) = key.array_candidate().filter(|&i| i <= self.array.len()) {
                return self.array.get_mut(i - 1);
            }
            let at = match self.index.get(key) {
                Some(&at) => Some(at),
                None => self.claim(key),
            };
            if let Some(at) = at {
                return self.places.get_mut(at).map(|p| &mut p.value);
            }
            self.rehash(key);
        }
        None
    }

    /// A free place (`getfreepos`): one no key has ever had since the last resize.
    fn free_place(&mut self) -> Option<usize> {
        while self.free > 0 {
            self.free -= 1;
            self.work = self.work.saturating_add(1);
            if self.places.get(self.free).is_some_and(|p| p.key.is_none()) {
                return Some(self.free);
            }
        }
        None
    }

    /// The place a new key takes (`newkey`); `None`: the table has to grow.
    fn claim(&mut self, key: &Key) -> Option<usize> {
        let size = self.places.len();
        if size == 0 {
            return None;
        }
        let mut at = home(key, size);
        let occupant = self.places.get(at)?;
        if !matches!(occupant.value, Val::Nil) {
            let theirs = occupant.key.as_ref().map(|k| home(k, size))?;
            let free = self.free_place()?;
            if theirs == at {
                // The occupant is where it belongs: the new key takes the free place.
                at = free;
            } else {
                // The occupant is not: it moves, and the new key has its place.
                let moved = std::mem::take(self.places.get_mut(at)?);
                if let Some(k) = &moved.key {
                    self.index.insert(k.clone(), free);
                }
                *self.places.get_mut(free)? = moved;
            }
        }
        let place = self.places.get_mut(at)?;
        if let Some(old) = place.key.replace(key.clone()) {
            // A key set to `nil` loses its place to the new one.
            self.index.remove(&old);
        }
        self.index.insert(key.clone(), at);
        Some(at)
    }

    /// New sizes for both parts, counted with the key to come (`rehash`).
    fn rehash(&mut self, extra: &Key) {
        let mut counts = [0usize; 27];
        let mut integers = 0usize;
        let mut total = 1usize;
        let mut count = |k: usize, integers: &mut usize| {
            if let Some(c) = counts.get_mut(ceil_log2(k)) {
                *c += 1;
                *integers += 1;
            }
        };
        for (i, v) in self.array.iter().enumerate() {
            if !matches!(v, Val::Nil) {
                total += 1;
                count(i + 1, &mut integers);
            }
        }
        for p in &self.places {
            if !matches!(p.value, Val::Nil) {
                total += 1;
                if let Some(k) = p.key.as_ref().and_then(Key::array_candidate) {
                    count(k, &mut integers);
                }
            }
        }
        if let Some(k) = extra.array_candidate() {
            count(k, &mut integers);
        }
        // `computesizes`: the largest power of two more than half of which would be used.
        let (mut below, mut to_array, mut size, mut two) = (0, 0, 0, 1usize);
        for &n in &counts {
            if two / 2 >= integers {
                break;
            }
            if n > 0 {
                below += n;
                if below > two / 2 {
                    size = two;
                    to_array = below;
                }
            }
            if below == integers {
                break;
            }
            two = two.saturating_mul(2);
        }
        self.resize(size, total.saturating_sub(to_array));
    }

    /// Both parts at their new sizes (`resize`).
    pub(super) fn resize(&mut self, array: usize, hash: usize) {
        let old_array = self.array.len();
        self.work = self
            .work
            .saturating_add(old_array.max(array))
            .saturating_add(self.places.len())
            .saturating_add(hash);
        if array > old_array {
            self.array.resize(array, Val::Nil);
        }
        let size = if hash == 0 {
            0
        } else {
            hash.next_power_of_two()
        };
        let old = std::mem::replace(&mut self.places, vec![Place::default(); size]);
        self.index.clear();
        self.free = size;
        if array < old_array {
            let gone = self.array.split_off(array);
            for (i, v) in gone.into_iter().enumerate() {
                if !matches!(v, Val::Nil)
                    && let Some(slot) = self.slot(&Key::index(array + i + 1))
                {
                    *slot = v;
                }
            }
        }
        // From the last place to the first.
        for p in old.into_iter().rev() {
            if !matches!(p.value, Val::Nil)
                && let Some(k) = p.key
                && let Some(slot) = self.slot(&k)
            {
                *slot = p.value;
            }
        }
    }

    /// The number of places of the hash part.
    pub(super) fn hash_size(&self) -> usize {
        self.places.len()
    }

    /// Sets `t[key]`, also to `nil`; `false` for a key no table takes.
    pub(super) fn set(&mut self, key: &Val, value: Val) -> bool {
        let Some(k) = Key::of(key) else {
            return false;
        };
        match self.slot(&k) {
            Some(slot) => {
                *slot = value;
                true
            }
            None => false,
        }
    }

    /// Places walked and keys moved since the last call.
    pub(super) fn take_work(&mut self) -> usize {
        std::mem::take(&mut self.work)
    }

    /// `#t`: a border, found as `luaH_getn` does.
    pub(super) fn len(&self) -> usize {
        let n = self.array.len();
        if matches!(self.array.last(), Some(Val::Nil)) {
            let (mut low, mut high) = (0, n);
            while high - low > 1 {
                let mid = low + (high - low) / 2;
                if self.missing(mid) {
                    high = mid;
                } else {
                    low = mid;
                }
            }
            return low;
        }
        if self.places.is_empty() {
            return n;
        }
        let (mut low, mut high) = (n, n + 1);
        while !self.missing(high) {
            low = high;
            high = high.saturating_mul(2);
            if high > i32::MAX as usize {
                // "Built with bad purposes": the first key missing.
                let mut i = 1;
                while !self.missing(i) {
                    i += 1;
                }
                return i - 1;
            }
        }
        while high - low > 1 {
            let mid = low + (high - low) / 2;
            if self.missing(mid) {
                high = mid;
            } else {
                low = mid;
            }
        }
        low
    }

    /// The pair after `key` (`nil`: the first); `Err` for a key that is not there.
    pub(super) fn next(&self, key: &Val) -> Result<Option<(Val, Val)>, ()> {
        self.next_counted(key).map(|(pair, _)| pair)
    }

    /// [`Table::next`], and how many empty places it walked over.
    pub(super) fn next_counted(&self, key: &Val) -> Result<(Option<(Val, Val)>, usize), ()> {
        if !self.order.is_empty() {
            return self.next_in_order(key);
        }
        let from = match key {
            Val::Nil => 0,
            k => match array_index(k).filter(|&i| i <= self.array.len()) {
                Some(i) => i,
                None => {
                    let at = Key::of(k)
                        .and_then(|k| self.index.get(&k).copied())
                        .ok_or(())?;
                    self.array.len().saturating_add(at).saturating_add(1)
                }
            },
        };
        for (i, v) in self.array.iter().enumerate().skip(from) {
            if !matches!(v, Val::Nil) {
                #[allow(clippy::cast_precision_loss)]
                let k = Val::Num(i.saturating_add(1) as f64);
                return Ok((Some((k, v.clone())), i - from));
            }
        }
        let start = from.saturating_sub(self.array.len());
        let empty = self.array.len().saturating_sub(from);
        for (at, p) in self.places.iter().enumerate().skip(start) {
            if !matches!(p.value, Val::Nil)
                && let Some(k) = &p.key
            {
                let pair = (k.value(), p.value.clone());
                return Ok((Some(pair), empty.saturating_add(at - start)));
            }
        }
        Ok((
            None,
            empty.saturating_add(self.places.len().saturating_sub(start)),
        ))
    }

    /// [`Table::next_counted`] of a table that has an order of its own.
    fn next_in_order(&self, key: &Val) -> Result<(Option<(Val, Val)>, usize), ()> {
        let from = match key {
            Val::Nil => 0,
            Val::Str(s) => self.order.iter().position(|k| k == s).ok_or(())? + 1,
            _ => return Err(()),
        };
        for (at, k) in self.order.iter().enumerate().skip(from) {
            let key = Val::Str(Rc::clone(k));
            let value = self.get(&key);
            if !matches!(value, Val::Nil) {
                return Ok((Some((key, value)), at));
            }
        }
        Ok((None, self.order.len()))
    }
}

/// A variable a closure can share.
pub(super) type Cell = Rc<RefCell<Val>>;

pub(super) struct Closure {
    pub body: Rc<Body>,
    pub upvalues: Rc<Vec<(Name, Cell)>>,
}

/// `v` as C's `%.{digits}g` writes it.
pub(super) fn format_g(v: f64, digits: usize) -> String {
    if v.is_infinite() {
        return if v < 0.0 { "-inf" } else { "inf" }.into();
    }
    if v.is_nan() {
        return if v.is_sign_negative() { "-nan" } else { "nan" }.into();
    }
    let digits = digits.clamp(1, 40);
    let sci = format!("{v:.*e}", digits - 1);
    let Some((mantissa, exp)) = sci.split_once('e') else {
        return sci;
    };
    let exp: i32 = exp.parse().unwrap_or(0);
    let trim = |s: &str| {
        if s.contains('.') {
            s.trim_end_matches('0').trim_end_matches('.').to_owned()
        } else {
            s.to_owned()
        }
    };
    let below = i32::try_from(digits).unwrap_or(i32::MAX);
    if exp < -4 || exp >= below {
        let sign = if exp < 0 { '-' } else { '+' };
        format!("{}e{sign}{:02}", trim(mantissa), exp.unsigned_abs())
    } else {
        let decimals = usize::try_from(below.saturating_sub(1).saturating_sub(exp)).unwrap_or(0);
        trim(&format!("{v:.decimals$}"))
    }
}

/// A number as the server writes a command argument a script gives as one (`fpconv_dtoa`).
pub(super) fn format_shortest(v: f64) -> String {
    const EXACT: f64 = 9_007_199_254_740_992.0;
    if !v.is_finite() {
        return format_g(v, 17);
    }
    if v.fract() == 0.0 && v.abs() <= EXACT {
        // Exact: an integer of at most 53 bits.
        return format!("{}", v as i64);
    }
    // The digits and the power of ten of the last of them; zero is an integer above.
    let Some((digits, last)) = crate::dtoa::digits(v.abs()) else {
        return format_g(v, 17);
    };
    let count = i64::try_from(digits.len()).unwrap_or(1);
    let k = i64::from(last);
    let exp = k + count - 1;
    let negative = v < 0.0;
    let sign = if negative { "-" } else { "" };
    let trailing = if negative { 6 } else { 7 };
    let magnitude = exp.abs();
    let zeros = |n: i64| "0".repeat(usize::try_from(n).unwrap_or(0).min(64));
    if k >= 0 && magnitude < count + trailing {
        return format!("{sign}{digits}{}", zeros(k));
    }
    if k < 0 && (k > -7 || magnitude < 4) {
        let offset = count + k;
        if offset <= 0 {
            return format!("{sign}0.{}{digits}", zeros(-offset));
        }
        let at = usize::try_from(offset).unwrap_or(0).min(digits.len());
        let (whole, frac) = digits.split_at(at);
        return format!("{sign}{whole}.{frac}");
    }
    let (first, rest) = digits.split_at(1.min(digits.len()));
    let dot = if rest.is_empty() { "" } else { "." };
    let es = if exp < 0 { '-' } else { '+' };
    format!("{sign}{first}{dot}{rest}e{es}{magnitude}")
}
