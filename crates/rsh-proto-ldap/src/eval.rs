//! Filter evaluation over directory entries, with RFC 4511 three-valued logic, per-syntax
//! matching from the schema, the persona's rules for unknown attributes and unsupported
//! matching rules, and a work budget so pathological filters cannot burn CPU.

use std::borrow::Cow;
use std::cell::Cell;
use std::collections::HashSet;
use std::time::SystemTime;

use serde::{Deserialize, Serialize};

use crate::dn::Dn;
use crate::filter::{Ava, Extensible, Filter, SubstringPart, Substrings};
use crate::schema::{self, RuleKind, Schema, Syntax, base_name};
use crate::store::{DirectoryStore, Entry, EntryId};

/// Three-valued filter result.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Tri {
    True,
    False,
    Undefined,
}

impl Tri {
    fn not(self) -> Tri {
        match self {
            Tri::True => Tri::False,
            Tri::False => Tri::True,
            Tri::Undefined => Tri::Undefined,
        }
    }
}

/// How an assertion on an attribute the schema does not know evaluates.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnknownEval {
    Undefined,
    False,
    /// Compare under the schema's default syntax, as for a known attribute.
    Evaluate,
}

/// Matching behaviour as data. Persona section `matching`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MatchingPolicy {
    /// Assertions on attributes the schema does not list.
    pub unknown_attribute: UnknownEval,
    /// Extensible matches naming a rule the schema does not list.
    pub unsupported_rule: UnknownEval,
    /// Approximate matches: `evaluate` compares as equality.
    pub approx: UnknownEval,
    /// `(objectClass=*)` is true for every entry, even one without the attribute.
    pub objectclass_always_present: bool,
    /// Assertions on attributes hidden from the requester evaluate to Undefined (otherwise
    /// they are evaluated, which leaks their values).
    pub hidden_is_undefined: bool,
    /// Maximum hops for in-chain matches.
    pub max_chain_depth: u32,
    /// Maximum entries visited by one in-chain match.
    pub max_chain_nodes: u32,
}

/// The work budget ran out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Exhausted;

/// An entry as seen by the evaluator: a stored entry (with id, so constructed attributes
/// apply) or an overlay/root entry without one.
#[derive(Clone, Copy, Debug)]
pub struct EntryView<'a> {
    pub entry: &'a Entry,
    pub id: Option<EntryId>,
}

/// Predicate hiding a canonical key on a given entry.
type EntryHiddenFn<'a> = dyn Fn(&str, &Entry) -> bool + Sync + 'a;

/// Evaluation context.
pub struct Evaluator<'a> {
    pub store: &'a dyn DirectoryStore,
    pub policy: &'a MatchingPolicy,
    /// Canonical keys hidden from the requester.
    pub hidden: &'a (dyn Fn(&str) -> bool + Sync),
    /// Canonical keys hidden from the requester on a given entry (self-only attributes).
    pub entry_hidden: Option<&'a EntryHiddenFn<'a>>,
    pub now: SystemTime,
    steps: Cell<u64>,
    max_steps: u64,
}

impl<'a> Evaluator<'a> {
    pub fn new(
        store: &'a dyn DirectoryStore,
        policy: &'a MatchingPolicy,
        hidden: &'a (dyn Fn(&str) -> bool + Sync),
        now: SystemTime,
        max_steps: u64,
    ) -> Self {
        Self {
            store,
            policy,
            hidden,
            entry_hidden: None,
            now,
            steps: Cell::new(0),
            max_steps,
        }
    }

    /// Adds a per-entry hiding rule.
    pub fn with_entry_hidden(mut self, f: &'a (dyn Fn(&str, &Entry) -> bool + Sync)) -> Self {
        self.entry_hidden = Some(f);
        self
    }

    fn is_hidden(&self, key: &str, view: EntryView<'_>) -> bool {
        (self.hidden)(key) || self.entry_hidden.is_some_and(|f| f(key, view.entry))
    }

    /// Steps used so far.
    pub fn steps(&self) -> u64 {
        self.steps.get()
    }

    fn schema(&self) -> &Schema {
        self.store.schema()
    }

    fn step(&self, n: u64) -> Result<(), Exhausted> {
        let s = self.steps.get().saturating_add(n);
        self.steps.set(s);
        if s > self.max_steps {
            Err(Exhausted)
        } else {
            Ok(())
        }
    }

    /// All values of canonical `key` on `view`: stored values, then constructed ones.
    pub fn values<'v>(&self, view: EntryView<'v>, key: &str) -> Vec<Cow<'v, [u8]>> {
        let mut out: Vec<Cow<'v, [u8]>> = Vec::new();
        if let Some(a) = view.entry.get(key) {
            out.extend(a.values.iter().map(|v| Cow::Borrowed(&*v.bytes)));
        }
        if let Some(id) = view.id {
            let schema = self.schema();
            for (ri, r) in self.store.constructed_rules().iter().enumerate() {
                if schema.canonical(r.attribute()) == key {
                    out.extend(
                        self.store
                            .constructed_values(id, ri, self.now)
                            .into_iter()
                            .map(Cow::Owned),
                    );
                }
            }
        }
        out
    }

    /// Evaluates `f` on `view`.
    pub fn eval(&self, f: &Filter, view: EntryView<'_>) -> Result<Tri, Exhausted> {
        self.step(1)?;
        Ok(match f {
            Filter::And(items) => {
                let mut acc = Tri::True;
                for i in items {
                    match self.eval(i, view)? {
                        Tri::False => return Ok(Tri::False),
                        Tri::Undefined => acc = Tri::Undefined,
                        Tri::True => {}
                    }
                }
                acc
            }
            Filter::Or(items) => {
                let mut acc = Tri::False;
                for i in items {
                    match self.eval(i, view)? {
                        Tri::True => return Ok(Tri::True),
                        Tri::Undefined => acc = Tri::Undefined,
                        Tri::False => {}
                    }
                }
                acc
            }
            Filter::Not(i) => self.eval(i, view)?.not(),
            Filter::Equality(a) => self.equality(a, view)?,
            Filter::Approx(a) => match self.policy.approx {
                UnknownEval::Evaluate => self.equality(a, view)?,
                UnknownEval::False => Tri::False,
                UnknownEval::Undefined => Tri::Undefined,
            },
            Filter::GreaterOrEqual(a) => self.ordering(a, view, true)?,
            Filter::LessOrEqual(a) => self.ordering(a, view, false)?,
            Filter::Present(a) => self.present(a, view),
            Filter::Substrings(s) => self.substrings(s, view)?,
            Filter::Extensible(e) => self.extensible(e, view)?,
            Filter::Unknown { .. } => Tri::Undefined,
        })
    }

    /// Resolves an attribute description to its key, or the early result when the
    /// attribute is hidden or unknown.
    fn key_for(&self, desc: &[u8], view: EntryView<'_>) -> Result<String, Tri> {
        let text = String::from_utf8_lossy(desc);
        let schema = self.schema();
        let key = schema.canonical(&text);
        if self.policy.hidden_is_undefined && self.is_hidden(&key, view) {
            return Err(Tri::Undefined);
        }
        let constructed = self
            .store
            .constructed_rules()
            .iter()
            .any(|r| schema.canonical(r.attribute()) == key);
        if !schema.is_known(&text) && !constructed {
            match self.policy.unknown_attribute {
                UnknownEval::Undefined => return Err(Tri::Undefined),
                UnknownEval::False => return Err(Tri::False),
                UnknownEval::Evaluate => {}
            }
        }
        Ok(key)
    }

    fn present(&self, desc: &[u8], view: EntryView<'_>) -> Tri {
        let schema = self.schema();
        let key = schema.canonical(&String::from_utf8_lossy(desc));
        if key == "objectclass" && self.policy.objectclass_always_present {
            return Tri::True;
        }
        if self.policy.hidden_is_undefined && self.is_hidden(&key, view) {
            return Tri::Undefined;
        }
        if self.values(view, &key).is_empty() {
            Tri::False
        } else {
            Tri::True
        }
    }

    fn equality(&self, a: &Ava, view: EntryView<'_>) -> Result<Tri, Exhausted> {
        let key = match self.key_for(&a.attribute, view) {
            Ok(k) => k,
            Err(t) => return Ok(t),
        };
        if !self.schema().has_equality(&key) {
            return Ok(Tri::Undefined);
        }
        let syntax = self.schema().syntax(&key);
        self.match_syntax(syntax, &key, &a.value, view)
    }

    fn match_syntax(
        &self,
        syntax: Syntax,
        key: &str,
        assertion: &[u8],
        view: EntryView<'_>,
    ) -> Result<Tri, Exhausted> {
        let Some(want) = self.schema().normalize_syntax(syntax, assertion) else {
            return Ok(Tri::Undefined);
        };
        let values = self.values(view, key);
        self.step(values.len() as u64)?;
        let mut acc = Tri::False;
        for v in values {
            match self.schema().normalize_syntax(syntax, &v) {
                Some(n) if n == want => return Ok(Tri::True),
                Some(_) => {}
                None => acc = Tri::Undefined,
            }
        }
        Ok(acc)
    }

    fn ordering(&self, a: &Ava, view: EntryView<'_>, ge: bool) -> Result<Tri, Exhausted> {
        let key = match self.key_for(&a.attribute, view) {
            Ok(k) => k,
            Err(t) => return Ok(t),
        };
        if !self.schema().has_ordering(&key) {
            return Ok(Tri::Undefined);
        }
        let syntax = self.schema().syntax(&key);
        self.order_values(syntax, &key, &a.value, view, ge)
    }

    fn order_values(
        &self,
        syntax: Syntax,
        key: &str,
        assertion: &[u8],
        view: EntryView<'_>,
        ge: bool,
    ) -> Result<Tri, Exhausted> {
        let Some(want) = self.schema().normalize_syntax(syntax, assertion) else {
            return Ok(Tri::Undefined);
        };
        let values = self.values(view, key);
        self.step(values.len() as u64)?;
        let mut acc = Tri::False;
        for v in values {
            let Some(n) = self.schema().normalize_syntax(syntax, &v) else {
                acc = Tri::Undefined;
                continue;
            };
            match schema::compare_normalized(syntax, &n, &want) {
                Some(o) if (ge && o.is_ge()) || (!ge && o.is_le()) => return Ok(Tri::True),
                Some(_) => {}
                None => acc = Tri::Undefined,
            }
        }
        Ok(acc)
    }

    fn substrings(&self, s: &Substrings, view: EntryView<'_>) -> Result<Tri, Exhausted> {
        let key = match self.key_for(&s.attribute, view) {
            Ok(k) => k,
            Err(t) => return Ok(t),
        };
        if !self.schema().has_substrings(&key) {
            return Ok(Tri::Undefined);
        }
        let syntax = self.schema().syntax(&key);
        if !schema::supports_substrings(syntax) {
            return Ok(Tri::Undefined);
        }
        // Validate ordering: initial first, final last, at most one each.
        let n = s.parts.len();
        let mut initial = None;
        let mut any = Vec::new();
        let mut fin = None;
        for (i, p) in s.parts.iter().enumerate() {
            match p {
                SubstringPart::Initial(v) if i == 0 => initial = Some(v),
                SubstringPart::Final(v) if i + 1 == n => fin = Some(v),
                SubstringPart::Any(v) => any.push(v),
                _ => return Ok(Tri::Undefined),
            }
        }
        // Substring components are normalised like values but without trimming meaning
        // across boundaries; case folding is what matters for case-ignore syntaxes.
        let norm_part = |v: &[u8]| -> Option<Vec<u8>> {
            match syntax {
                Syntax::Dn => Some(v.to_ascii_lowercase()),
                _ => self.schema().normalize_syntax(syntax, v),
            }
        };
        let init = match initial.map(|v| norm_part(v)) {
            Some(None) => return Ok(Tri::Undefined),
            Some(Some(x)) => Some(x),
            None => None,
        };
        let fin = match fin.map(|v| norm_part(v)) {
            Some(None) => return Ok(Tri::Undefined),
            Some(Some(x)) => Some(x),
            None => None,
        };
        let mut anys = Vec::new();
        for a in any {
            match norm_part(a) {
                Some(x) => anys.push(x),
                None => return Ok(Tri::Undefined),
            }
        }
        let values = self.values(view, &key);
        self.step(values.len() as u64 * (anys.len() as u64 + 1))?;
        for v in values {
            let Some(nv) = self.schema().normalize_syntax(syntax, &v) else {
                continue;
            };
            let mut pos = 0usize;
            let mut end = nv.len();
            if let Some(i) = &init {
                if !nv.starts_with(i) {
                    continue;
                }
                pos = i.len();
            }
            if let Some(f) = &fin {
                if !nv.ends_with(f) || nv.len() < pos + f.len() {
                    continue;
                }
                end = nv.len() - f.len();
            }
            let mut ok = true;
            for a in &anys {
                let hay = nv.get(pos..end).unwrap_or_default();
                match find(hay, a) {
                    Some(at) => pos += at + a.len(),
                    None => {
                        ok = false;
                        break;
                    }
                }
            }
            if ok {
                return Ok(Tri::True);
            }
        }
        Ok(Tri::False)
    }

    fn extensible(&self, e: &Extensible, view: EntryView<'_>) -> Result<Tri, Exhausted> {
        let rule = match &e.rule {
            Some(r) => match self.schema().rule(&String::from_utf8_lossy(r)) {
                Some(k) => Some(k),
                None => {
                    return Ok(match self.policy.unsupported_rule {
                        UnknownEval::False => Tri::False,
                        _ => Tri::Undefined,
                    });
                }
            },
            None => None,
        };
        let mut acc = Tri::False;
        let mut merge = |t: Tri| -> bool {
            match t {
                Tri::True => return true,
                Tri::Undefined => acc = Tri::Undefined,
                Tri::False => {}
            }
            false
        };
        match &e.attribute {
            Some(desc) => {
                let key = match self.key_for(desc, view) {
                    Ok(k) => k,
                    Err(t) => return Ok(t),
                };
                let t = self.apply_rule(rule, &key, &e.value, view)?;
                if merge(t) {
                    return Ok(Tri::True);
                }
            }
            None => {
                let keys: Vec<String> = view
                    .entry
                    .attributes
                    .iter()
                    .map(|a| a.key.to_string())
                    .filter(|k| !self.is_hidden(k, view))
                    .collect();
                for k in keys {
                    let t = self.apply_rule(rule, &k, &e.value, view)?;
                    if merge(t) {
                        return Ok(Tri::True);
                    }
                }
            }
        }
        if e.dn_attributes
            && let Ok(dn) = Dn::parse(view.entry.dn.as_bytes())
        {
            let want_key = e
                .attribute
                .as_ref()
                .map(|a| self.schema().canonical(&String::from_utf8_lossy(a)));
            for rdn in &dn.rdns {
                for ava in rdn {
                    let k = self.schema().canonical(&ava.attr);
                    if want_key.as_ref().is_some_and(|w| *w != k) {
                        continue;
                    }
                    let syntax = match rule {
                        Some(RuleKind::Equality(s)) => s,
                        _ => self.schema().syntax(&k),
                    };
                    self.step(1)?;
                    if let (Some(a), Some(b)) = (
                        self.schema().normalize_syntax(syntax, &ava.value),
                        self.schema().normalize_syntax(syntax, &e.value),
                    ) && a == b
                    {
                        return Ok(Tri::True);
                    }
                }
            }
        }
        Ok(acc)
    }

    fn apply_rule(
        &self,
        rule: Option<RuleKind>,
        key: &str,
        assertion: &[u8],
        view: EntryView<'_>,
    ) -> Result<Tri, Exhausted> {
        match rule {
            None => {
                let syntax = self.schema().syntax(key);
                self.match_syntax(syntax, key, assertion, view)
            }
            Some(RuleKind::Equality(s)) => self.match_syntax(s, key, assertion, view),
            Some(RuleKind::Ordering(s)) => self.order_values(s, key, assertion, view, true),
            Some(RuleKind::BitAnd) | Some(RuleKind::BitOr) => {
                let Some(want) = schema::parse_int(assertion) else {
                    return Ok(Tri::Undefined);
                };
                let values = self.values(view, key);
                self.step(values.len() as u64)?;
                let mut acc = Tri::False;
                for v in values {
                    let Some(n) = schema::parse_int(&v) else {
                        acc = Tri::Undefined;
                        continue;
                    };
                    let hit = if rule == Some(RuleKind::BitAnd) {
                        n & want == want
                    } else {
                        n & want != 0
                    };
                    if hit {
                        return Ok(Tri::True);
                    }
                }
                Ok(acc)
            }
            Some(RuleKind::InChain) => self.in_chain(key, assertion, view),
        }
    }

    fn in_chain(&self, key: &str, assertion: &[u8], view: EntryView<'_>) -> Result<Tri, Exhausted> {
        let schema = self.schema();
        let Ok(target) = schema.normalize_dn(assertion) else {
            return Ok(Tri::Undefined);
        };
        let mut seen: HashSet<String> = HashSet::new();
        let mut frontier: Vec<Vec<u8>> = self
            .values(view, key)
            .into_iter()
            .map(Cow::into_owned)
            .collect();
        let mut depth = 0u32;
        while !frontier.is_empty() && depth < self.policy.max_chain_depth.max(1) {
            let mut next = Vec::new();
            for v in frontier {
                self.step(1)?;
                let Ok(n) = schema.normalize_dn(&v) else {
                    continue;
                };
                if n == target {
                    return Ok(Tri::True);
                }
                if seen.len() >= self.policy.max_chain_nodes as usize || !seen.insert(n.clone()) {
                    continue;
                }
                if let Some(id) = self.store.lookup(&n)
                    && let Some(entry) = self.store.entry(id)
                {
                    let child = EntryView {
                        entry,
                        id: Some(id),
                    };
                    next.extend(self.values(child, key).into_iter().map(Cow::into_owned));
                }
            }
            frontier = next;
            depth += 1;
        }
        Ok(Tri::False)
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Canonical key of an attribute description (options removed).
pub fn key_of(schema: &Schema, desc: &[u8]) -> String {
    schema.canonical(&base_name(&String::from_utf8_lossy(desc)))
}
