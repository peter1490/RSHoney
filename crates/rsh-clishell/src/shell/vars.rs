//! Shell variables: scalars and arrays with their export marks.
//!
//! The store is copy-on-write, so that the snapshot a subshell, a pipeline element or a
//! command substitution takes costs a pointer until that subshell changes something.
//! Names, values, elements and the total size are bounded by [`Limits`].

use std::collections::BTreeMap;
use std::sync::Arc;

use indexmap::IndexMap;

use crate::limits::Limits;

/// Key of an array element.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Key {
    Index(u64),
    Name(String),
}

impl std::fmt::Display for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Index(i) => write!(f, "{i}"),
            Self::Name(n) => f.write_str(n),
        }
    }
}

#[derive(Clone, Debug)]
enum Value {
    /// Declared or marked for export, without a value.
    Unset,
    Scalar(Arc<str>),
    Indexed(Arc<BTreeMap<u64, Arc<str>>>),
    Assoc(Arc<IndexMap<String, Arc<str>>>),
}

/// What an array element costs besides its bytes.
const ELEMENT_COST: usize = 8;

/// The one measure of an array element (`key`: associative arrays only), used to add it to
/// the store and to take it out again.
fn element_size(key: Option<&str>, value: &str) -> usize {
    key.map_or(0, str::len)
        .saturating_add(value.len())
        .saturating_add(ELEMENT_COST)
}

#[derive(Clone, Debug)]
struct Var {
    value: Value,
    exported: bool,
    readonly: bool,
}

impl Var {
    fn size(&self) -> usize {
        match &self.value {
            Value::Unset => 0,
            Value::Scalar(s) => s.len(),
            Value::Indexed(a) => a.values().map(|v| element_size(None, v)).sum(),
            Value::Assoc(a) => a.iter().map(|(k, v)| element_size(Some(k), v)).sum(),
        }
    }
}

/// Why a variable could not be stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VarError {
    /// Too many names, or too many elements in one array.
    TooMany,
    /// The store's total size bound.
    Memory,
    /// A string key on an indexed array, or the reverse.
    Subscript,
    /// The variable is read-only.
    ReadOnly,
}

/// One variable as it was, for `local` and `name=value command`.
#[derive(Clone, Debug)]
pub struct Saved(Option<Var>);

/// The variables of one shell.
#[derive(Clone, Debug, Default)]
pub struct Vars {
    map: Arc<IndexMap<String, Var>>,
    bytes: usize,
    /// A read-only variable something tried to change, until it is reported.
    refused: Option<String>,
}

fn cut(value: &str, max: usize) -> Arc<str> {
    if value.len() <= max {
        return Arc::from(value);
    }
    let mut end = max;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    Arc::from(value.get(..end).unwrap_or_default())
}

impl Vars {
    /// Bytes the store holds, as counted against its bound.
    pub fn memory(&self) -> usize {
        self.bytes
    }

    /// The value of a scalar, or element 0 of an array.
    pub fn get(&self, name: &str) -> Option<&str> {
        match &self.map.get(name)?.value {
            Value::Unset => None,
            Value::Scalar(s) => Some(s),
            Value::Indexed(a) => a.get(&0).map(AsRef::as_ref),
            Value::Assoc(a) => a.get("0").map(AsRef::as_ref),
        }
    }

    pub fn is_array(&self, name: &str) -> bool {
        matches!(
            self.map.get(name).map(|v| &v.value),
            Some(Value::Indexed(_) | Value::Assoc(_))
        )
    }

    pub fn is_assoc(&self, name: &str) -> bool {
        matches!(self.map.get(name).map(|v| &v.value), Some(Value::Assoc(_)))
    }

    /// Replaces the variable `name` (keeping nothing of the old one but its export mark),
    /// within the bounds.
    fn put(&mut self, name: &str, value: Value, limits: &Limits) -> Result<(), VarError> {
        let old = self.map.get(name);
        if old.is_none() && self.map.len() >= limits.max_variables {
            return Err(VarError::TooMany);
        }
        if old.is_some_and(|v| v.readonly) {
            return Err(self.refuse(name));
        }
        let old_size = old.map_or(0, Var::size);
        let exported = old.is_some_and(|v| v.exported);
        let new = Var {
            value,
            exported,
            readonly: false,
        };
        let size = new.size();
        let name_size = if old.is_none() { name.len() } else { 0 };
        let total = self.bytes.saturating_sub(old_size) + size + name_size;
        if size > old_size && total > limits.max_variable_memory {
            return Err(VarError::Memory);
        }
        self.bytes = total;
        Arc::make_mut(&mut self.map).insert(name.to_owned(), new);
        Ok(())
    }

    fn refuse(&mut self, name: &str) -> VarError {
        self.refused.get_or_insert_with(|| name.to_owned());
        VarError::ReadOnly
    }

    /// The first name a read-only mark refused since the last call.
    pub fn take_refused(&mut self) -> Option<String> {
        self.refused.take()
    }

    pub fn is_readonly(&self, name: &str) -> bool {
        self.map.get(name).is_some_and(|v| v.readonly)
    }

    /// Marks an existing variable read-only; nothing takes the mark off again.
    pub fn set_readonly(&mut self, name: &str) {
        if !self.is_readonly(name)
            && self.map.contains_key(name)
            && let Some(v) = Arc::make_mut(&mut self.map).get_mut(name)
        {
            v.readonly = true;
        }
    }

    /// The names of the read-only variables.
    pub fn readonly_names(&self) -> impl Iterator<Item = &str> {
        self.map
            .iter()
            .filter(|(_, v)| v.readonly)
            .map(|(k, _)| k.as_str())
    }

    /// `name=value`. On an array this sets element 0.
    pub fn set(&mut self, name: &str, value: &str, limits: &Limits) -> Result<(), VarError> {
        if self.is_array(name) {
            let key = if self.is_assoc(name) {
                Key::Name("0".to_owned())
            } else {
                Key::Index(0)
            };
            return self.set_element(name, &key, value, limits);
        }
        self.put(
            name,
            Value::Scalar(cut(value, limits.max_variable_bytes)),
            limits,
        )
    }

    /// Declares a variable without giving it a value (`export x`, `declare -a x`). An
    /// existing value is kept; `array` turns a scalar into element 0 of an array.
    pub fn declare(
        &mut self,
        name: &str,
        array: Option<bool>,
        limits: &Limits,
    ) -> Result<(), VarError> {
        let current = self.map.get(name).map(|v| v.value.clone());
        let value = match (array, current) {
            (None, Some(_)) => return Ok(()),
            (None, None) => Value::Unset,
            (Some(false), Some(Value::Indexed(_))) | (Some(true), Some(Value::Assoc(_))) => {
                return Ok(());
            }
            (Some(false), Some(Value::Scalar(s))) => {
                Value::Indexed(Arc::new(BTreeMap::from([(0, s)])))
            }
            (Some(true), Some(Value::Scalar(s))) => {
                Value::Assoc(Arc::new(IndexMap::from([("0".to_owned(), s)])))
            }
            (Some(false), Some(Value::Unset) | None) => Value::Indexed(Arc::default()),
            (Some(true), Some(Value::Unset) | None) => Value::Assoc(Arc::default()),
            (Some(_), Some(_)) => return Err(VarError::Subscript),
        };
        self.put(name, value, limits)
    }

    /// The variable as it is now.
    pub fn save(&self, name: &str) -> Saved {
        Saved(self.map.get(name).cloned())
    }

    /// Puts a variable back as [`Self::save`] found it (bounds do not apply: it was there).
    pub fn restore(&mut self, name: &str, saved: Saved) {
        self.remove(name);
        if let Some(v) = saved.0 {
            self.bytes = self.bytes.saturating_add(v.size() + name.len());
            Arc::make_mut(&mut self.map).insert(name.to_owned(), v);
        }
    }

    /// Removes a variable, unless it is read-only (see [`Self::take_refused`]).
    pub fn unset(&mut self, name: &str) {
        if self.is_readonly(name) {
            self.refuse(name);
            return;
        }
        self.remove(name);
    }

    fn remove(&mut self, name: &str) {
        if let Some(v) = self.map.get(name) {
            self.bytes = self.bytes.saturating_sub(v.size() + name.len());
            Arc::make_mut(&mut self.map).shift_remove(name);
        }
    }

    pub fn set_exported(&mut self, name: &str, on: bool) {
        if self.map.get(name).is_some_and(|v| v.exported != on)
            && let Some(v) = Arc::make_mut(&mut self.map).get_mut(name)
        {
            v.exported = on;
        }
    }

    pub fn is_exported(&self, name: &str) -> bool {
        self.map.get(name).is_some_and(|v| v.exported)
    }

    /// Exported scalars in the order they were first set: what a child process sees.
    pub fn exported(&self) -> impl Iterator<Item = (&str, &str)> {
        self.map.iter().filter_map(|(k, v)| match &v.value {
            Value::Scalar(s) if v.exported => Some((k.as_str(), s.as_ref())),
            _ => None,
        })
    }

    /// Every scalar.
    pub fn scalars(&self) -> impl Iterator<Item = (&str, &str)> {
        self.map.iter().filter_map(|(k, v)| match &v.value {
            Value::Scalar(s) => Some((k.as_str(), s.as_ref())),
            _ => None,
        })
    }

    /// The variables of a child shell: the exported ones only.
    pub fn child(&self) -> Self {
        let map: IndexMap<String, Var> = self
            .map
            .iter()
            .filter(|(_, v)| v.exported && matches!(v.value, Value::Scalar(_)))
            // The mark is the parent shell's own.
            .map(|(k, v)| {
                let mut v = v.clone();
                v.readonly = false;
                (k.clone(), v)
            })
            .collect();
        let bytes = map.iter().map(|(k, v)| k.len() + v.size()).sum();
        Self {
            map: Arc::new(map),
            bytes,
            refused: None,
        }
    }

    /// Elements in order; a scalar is a one-element array.
    pub fn values(&self, name: &str) -> Vec<Arc<str>> {
        match self.map.get(name).map(|v| &v.value) {
            None | Some(Value::Unset) => Vec::new(),
            Some(Value::Scalar(s)) => vec![s.clone()],
            Some(Value::Indexed(a)) => a.values().cloned().collect(),
            Some(Value::Assoc(a)) => a.values().cloned().collect(),
        }
    }

    /// The keys of [`Self::values`].
    pub fn keys(&self, name: &str) -> Vec<Key> {
        match self.map.get(name).map(|v| &v.value) {
            None | Some(Value::Unset) => Vec::new(),
            Some(Value::Scalar(_)) => vec![Key::Index(0)],
            Some(Value::Indexed(a)) => a.keys().map(|k| Key::Index(*k)).collect(),
            Some(Value::Assoc(a)) => a.keys().map(|k| Key::Name(k.clone())).collect(),
        }
    }

    /// One past the highest index of an indexed array (what `a+=(…)` and `a[-1]` use).
    pub fn end_index(&self, name: &str) -> u64 {
        match self.map.get(name).map(|v| &v.value) {
            Some(Value::Scalar(_)) => 1,
            Some(Value::Indexed(a)) => a.keys().next_back().map_or(0, |k| k.saturating_add(1)),
            _ => 0,
        }
    }

    pub fn element(&self, name: &str, key: &Key) -> Option<&str> {
        match (&self.map.get(name)?.value, key) {
            (Value::Scalar(s), Key::Index(0)) => Some(s),
            (Value::Indexed(a), Key::Index(i)) => a.get(i).map(AsRef::as_ref),
            (Value::Assoc(a), Key::Name(k)) => a.get(k).map(AsRef::as_ref),
            _ => None,
        }
    }

    /// `name[key]=value`, creating the array (indexed unless it is already associative).
    pub fn set_element(
        &mut self,
        name: &str,
        key: &Key,
        value: &str,
        limits: &Limits,
    ) -> Result<(), VarError> {
        let value = cut(value, limits.max_variable_bytes);
        let key = match key {
            Key::Name(k) => &Key::Name(cut(k, limits.max_variable_bytes).as_ref().to_owned()),
            Key::Index(_) => key,
        };
        let key_text = match key {
            Key::Name(k) => Some(k.as_str()),
            Key::Index(_) => None,
        };
        if !self.map.contains_key(name) && self.map.len() >= limits.max_variables {
            return Err(VarError::TooMany);
        }
        let array = if let Key::Name(_) = key {
            if !self.is_assoc(name) {
                return Err(VarError::Subscript);
            }
            Some(true)
        } else {
            (!self.is_assoc(name)).then_some(false)
        };
        let Some(assoc) = array else {
            return Err(VarError::Subscript);
        };
        self.declare(name, Some(assoc), limits)?;
        if self.is_readonly(name) {
            return Err(self.refuse(name));
        }
        let old = self.element(name, key).map(|v| element_size(key_text, v));
        let total = self
            .bytes
            .saturating_add(element_size(key_text, &value))
            .saturating_sub(old.unwrap_or(0));
        if total > self.bytes && total > limits.max_variable_memory {
            return Err(VarError::Memory);
        }
        let Some(var) = Arc::make_mut(&mut self.map).get_mut(name) else {
            return Err(VarError::Subscript);
        };
        match (&mut var.value, key) {
            (Value::Indexed(a), Key::Index(i)) => {
                if old.is_none() && a.len() >= limits.max_array_elements {
                    return Err(VarError::TooMany);
                }
                Arc::make_mut(a).insert(*i, value);
            }
            (Value::Assoc(a), Key::Name(k)) => {
                if old.is_none() && a.len() >= limits.max_array_elements {
                    return Err(VarError::TooMany);
                }
                Arc::make_mut(a).insert(k.clone(), value);
            }
            _ => return Err(VarError::Subscript),
        }
        self.bytes = total;
        Ok(())
    }

    /// `unset 'name[key]'`.
    pub fn unset_element(&mut self, name: &str, key: &Key) {
        let key_text = match key {
            Key::Name(k) => Some(k.as_str()),
            Key::Index(_) => None,
        };
        if self.is_readonly(name) {
            self.refuse(name);
            return;
        }
        let Some(value) = self.element(name, key) else {
            return;
        };
        let (bare, element) = (value.len(), element_size(key_text, value));
        let Some(var) = Arc::make_mut(&mut self.map).get_mut(name) else {
            return;
        };
        let freed = match (&mut var.value, key) {
            (Value::Indexed(a), Key::Index(i)) => {
                Arc::make_mut(a).remove(i);
                element
            }
            (Value::Assoc(a), Key::Name(k)) => {
                Arc::make_mut(a).shift_remove(k);
                element
            }
            (Value::Scalar(_), _) => {
                var.value = Value::Unset;
                bare
            }
            _ => return,
        };
        self.bytes = self.bytes.saturating_sub(freed);
    }

    /// Empties `name` and makes it an array of the given kind (before `name=(…)`).
    pub fn clear_array(
        &mut self,
        name: &str,
        assoc: bool,
        limits: &Limits,
    ) -> Result<(), VarError> {
        let value = if assoc {
            Value::Assoc(Arc::default())
        } else {
            Value::Indexed(Arc::default())
        };
        self.put(name, value, limits)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lim() -> Limits {
        Limits {
            max_variables: 4,
            max_variable_bytes: 8,
            max_array_elements: 3,
            max_variable_memory: 64,
            ..Limits::default()
        }
    }

    #[test]
    fn snapshots_are_independent() {
        let l = lim();
        let mut a = Vars::default();
        a.set("x", "1", &l).unwrap();
        a.set_element("a", &Key::Index(2), "two", &l).unwrap();
        let b = a.clone();
        a.set("x", "2", &l).unwrap();
        a.set_element("a", &Key::Index(2), "new", &l).unwrap();
        assert_eq!(b.get("x"), Some("1"));
        assert_eq!(b.element("a", &Key::Index(2)), Some("two"));
    }

    #[test]
    fn bounds() {
        let l = lim();
        let mut v = Vars::default();
        v.set("x", "0123456789abcdef", &l).unwrap();
        assert_eq!(v.get("x"), Some("01234567"), "a long value is cut");
        for i in 0..3 {
            v.set_element("a", &Key::Index(i), "e", &l).unwrap();
        }
        assert_eq!(
            v.set_element("a", &Key::Index(9), "e", &l),
            Err(VarError::TooMany)
        );
        v.set("y", "1", &l).unwrap();
        v.set("z", "1", &l).unwrap();
        assert_eq!(v.set("w", "1", &l), Err(VarError::TooMany));
        // Total size: eight-byte values until the store is full.
        let l = Limits {
            max_variables: 100,
            ..lim()
        };
        let mut v = Vars::default();
        let mut full = false;
        for i in 0..100 {
            if v.set(&format!("v{i}"), "01234567", &l) == Err(VarError::Memory) {
                full = true;
                break;
            }
        }
        assert!(full);
        // What is there can still shrink and be removed.
        v.set("v0", "", &l).unwrap();
        v.unset("v1");
        v.set("v1", "x", &l).unwrap();
    }

    /// What the store says it holds against what it holds.
    fn recount(v: &Vars) -> usize {
        v.map.iter().map(|(k, x)| k.len() + x.size()).sum()
    }

    #[test]
    fn keys_count_and_are_given_back() {
        let l = Limits {
            max_variable_bytes: 4096,
            max_variable_memory: 8192,
            max_array_elements: 10_000,
            ..Limits::default()
        };
        let mut v = Vars::default();
        v.declare("m", Some(true), &l).unwrap();
        let mut held = 0;
        for i in 0..100 {
            let key = Key::Name(format!("{i:0>1000}"));
            if v.set_element("m", &key, "", &l).is_ok() {
                held += 1;
            }
        }
        assert_eq!(held, 8, "a thousand-byte key is a thousand bytes");
        assert_eq!(v.memory(), recount(&v));
        v.unset("m");
        assert_eq!(v.memory(), 0);
        // Giving back more than was taken would let the next round hold more.
        for _ in 0..1000 {
            v.declare("m", Some(true), &l).unwrap();
            v.set_element("m", &Key::Name("k".repeat(100)), "x", &l)
                .unwrap();
            v.set("keep", &"y".repeat(100), &l).unwrap();
            v.unset("m");
            assert_eq!(v.memory(), recount(&v));
        }
        assert_eq!(v.memory(), 104);
    }

    proptest::proptest! {
        #[test]
        fn the_count_matches_the_content(ops in proptest::collection::vec(
            (0u8..8, 0u8..3, 0u8..4, "[a-z]{0,12}"), 0..200)) {
            let l = Limits {
                max_variable_bytes: 8,
                max_variable_memory: 96,
                ..Limits::default()
            };
            let mut v = Vars::default();
            let mut saved = Vec::new();
            for (op, name, key, text) in ops {
                let name = ["a", "bb", "ccc"][usize::from(name)];
                let index = if v.is_assoc(name) {
                    Key::Name(format!("{text}{key}"))
                } else {
                    Key::Index(u64::from(key))
                };
                match op {
                    0 => drop(v.set(name, &text, &l)),
                    1 => drop(v.set_element(name, &index, &text, &l)),
                    2 => v.unset(name),
                    3 => v.unset_element(name, &index),
                    4 => drop(v.declare(name, Some(key % 2 == 0), &l)),
                    5 => drop(v.clear_array(name, key % 2 == 0, &l)),
                    6 => saved.push((name, v.save(name))),
                    _ => {
                        if let Some((n, s)) = saved.pop() {
                            v.restore(n, s);
                        }
                    }
                }
                proptest::prop_assert_eq!(v.memory(), recount(&v));
                proptest::prop_assert_eq!(v.child().memory(), recount(&v.child()));
            }
        }
    }

    #[test]
    fn children_see_exports_only() {
        let l = lim();
        let mut v = Vars::default();
        v.set("a", "1", &l).unwrap();
        v.set("b", "2", &l).unwrap();
        v.set_exported("b", true);
        v.set("b", "3", &l).unwrap();
        let c = v.child();
        assert_eq!(c.get("a"), None);
        assert_eq!(c.get("b"), Some("3"));
        assert!(c.is_exported("b"));
    }
}
