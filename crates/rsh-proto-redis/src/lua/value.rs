//! Values, tables and how numbers are written.

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use super::parse::{Body, Name};

/// A Lua value. Tables and functions are indices into the script's own arenas, so that no
/// cycle of references can outlive it.
#[derive(Clone, Debug)]
pub(super) enum Val {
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

#[derive(Default)]
pub(super) struct Table {
    /// The values of the keys `1..=array.len()`.
    pub array: Vec<Val>,
    pub(super) slots: HashMap<Key, usize>,
    /// The other keys in the order they were first set; a removed one keeps its slot.
    pub(super) entries: Vec<(Key, Val)>,
    /// Entries that hold a value.
    pub(super) live: usize,
    pub readonly: bool,
    /// Reading a key it does not have is an error (the globals).
    pub strict: bool,
}

impl Table {
    pub(super) fn get(&self, key: &Val) -> Val {
        if let Some(v) = array_index(key).and_then(|i| self.array.get(i - 1)) {
            return v.clone();
        }
        Key::of(key)
            .and_then(|k| self.slots.get(&k))
            .and_then(|&i| self.entries.get(i))
            .map_or(Val::Nil, |(_, v)| v.clone())
    }

    pub(super) fn field(&self, name: &str) -> Val {
        self.get(&Val::str(name))
    }

    fn put(&mut self, key: Key, value: Val) {
        let present = !matches!(value, Val::Nil);
        match self.slots.get(&key).and_then(|&i| self.entries.get_mut(i)) {
            Some((_, v)) => {
                let was = !matches!(v, Val::Nil);
                *v = value;
                match (was, present) {
                    (false, true) => self.live += 1,
                    (true, false) => self.live = self.live.saturating_sub(1),
                    _ => {}
                }
            }
            None if present => {
                self.slots.insert(key.clone(), self.entries.len());
                self.entries.push((key, value));
                self.live += 1;
            }
            None => {}
        }
    }

    /// Sets `t[key]`; `false` for a key no table takes.
    pub(super) fn set(&mut self, key: &Val, value: Val) -> bool {
        if let Some(i) = array_index(key) {
            if let Some(slot) = self.array.get_mut(i - 1) {
                *slot = value;
                return true;
            }
            if i == self.array.len().saturating_add(1) && !matches!(value, Val::Nil) {
                if let Some(k) = Key::of(key) {
                    self.put(k, Val::Nil);
                }
                self.array.push(value);
                // Keys that now continue the array move into it.
                loop {
                    #[allow(clippy::cast_precision_loss)]
                    let next = Val::Num((self.array.len().saturating_add(1)) as f64);
                    let v = self.get(&next);
                    let (false, Some(k)) = (matches!(v, Val::Nil), Key::of(&next)) else {
                        break;
                    };
                    self.put(k, Val::Nil);
                    self.array.push(v);
                }
                return true;
            }
        }
        let Some(k) = Key::of(key) else {
            return false;
        };
        self.put(k, value);
        true
    }

    /// `#t`: a border, found as `luaH_getn` does.
    pub(super) fn len(&self) -> usize {
        let n = self.array.len();
        if matches!(self.array.last(), Some(Val::Nil)) {
            let (mut low, mut high) = (0, n);
            while high - low > 1 {
                let mid = low + (high - low) / 2;
                if matches!(self.array.get(mid - 1), Some(Val::Nil) | None) {
                    high = mid;
                } else {
                    low = mid;
                }
            }
            return low;
        }
        let mut j = n;
        #[allow(clippy::cast_precision_loss)]
        while !matches!(self.get(&Val::Num((j.saturating_add(1)) as f64)), Val::Nil) {
            j = j.saturating_add(1);
        }
        j
    }

    /// Whether walking it has one possible order: the reference walks the keys outside the
    /// array part in the order of its hash table, which is not reproduced.
    pub(super) fn ordered(&self) -> bool {
        self.live <= 1
    }

    /// The pair after `key` (`nil`: the first); `Err` for a key that is not there.
    pub(super) fn next(&self, key: &Val) -> Result<Option<(Val, Val)>, ()> {
        let (array_from, entries_from) = match key {
            Val::Nil => (0, 0),
            k => match array_index(k).filter(|&i| i <= self.array.len()) {
                Some(i) => (i, 0),
                None => {
                    let slot = Key::of(k)
                        .and_then(|k| self.slots.get(&k).copied())
                        .ok_or(())?;
                    (self.array.len(), slot.saturating_add(1))
                }
            },
        };
        for (i, v) in self.array.iter().enumerate().skip(array_from) {
            if !matches!(v, Val::Nil) {
                #[allow(clippy::cast_precision_loss)]
                return Ok(Some((Val::Num(i.saturating_add(1) as f64), v.clone())));
            }
        }
        Ok(self
            .entries
            .iter()
            .skip(entries_from)
            .find(|(_, v)| !matches!(v, Val::Nil))
            .map(|(k, v)| (k.value(), v.clone())))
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
    let sci = format!("{:e}", v.abs());
    let Some((mantissa, exp)) = sci.split_once('e') else {
        return sci;
    };
    let digits: String = mantissa.chars().filter(char::is_ascii_digit).collect();
    let exp: i64 = exp.parse().unwrap_or(0);
    let count = i64::try_from(digits.len()).unwrap_or(1);
    // The power of ten of the last digit.
    let k = exp - (count - 1);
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
