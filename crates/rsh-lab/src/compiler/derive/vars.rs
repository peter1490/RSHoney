//! The variables of an answer put together from the parts of two answers.
//!
//! Every compiled answer names its variables from `v1` again, so one name can mean a clock in
//! one answer and a request id in the other. A part taken from the other answer keeps the
//! generator it was captured with: its variable is the source's one only where both answers
//! hold the same generator at the same kept place (the value is then one value of the server),
//! and gets a name of its own otherwise.

use std::collections::HashMap;
use std::ops::Range;

use indexmap::IndexMap;
use rsh_profile::TemplateSource;
use rsh_profile::spec::VariableSpec;

use super::canon;
use crate::compiler::emit::Span;
use crate::compiler::provenance::SpanKind;

/// How deep one variable may read another.
const DEPTH: u8 = 8;

/// A variable's definition without the templates it reads through, which name other variables.
pub(super) fn bare(v: &VariableSpec) -> VariableSpec {
    let mut out = v.clone();
    for t in nested_mut(&mut out) {
        *t = TemplateSource::Text(String::new());
    }
    out
}

/// The templates a variable's definition reads other variables through.
pub(super) fn nested(v: &VariableSpec) -> impl Iterator<Item = &TemplateSource> {
    v.template
        .iter()
        .chain(v.digest.iter().map(|d| &d.of))
        .chain(v.reflect.iter().filter_map(|r| r.otherwise.as_ref()))
}

fn nested_mut(v: &mut VariableSpec) -> impl Iterator<Item = &mut TemplateSource> {
    v.template
        .iter_mut()
        .chain(v.digest.iter_mut().map(|d| &mut d.of))
        .chain(v.reflect.iter_mut().filter_map(|r| r.otherwise.as_mut()))
}

/// The places of the names of the `${…}` expressions of `text`, in order.
fn names_in(text: &str) -> Vec<Range<usize>> {
    let mut out = Vec::new();
    let mut at = 0usize;
    while let Some(found) = text.get(at..).and_then(|t| t.find('$')) {
        let dollar = at.saturating_add(found);
        let tail = text.get(dollar..).unwrap_or_default();
        if tail.starts_with("$$") {
            at = dollar.saturating_add(2);
            continue;
        }
        let Some(close) = tail.find('}').filter(|_| tail.starts_with("${")) else {
            at = dollar.saturating_add(1);
            continue;
        };
        let expr = tail.get(2..close).unwrap_or_default();
        let head = expr.split('|').next().unwrap_or_default();
        let start = dollar
            .saturating_add(2)
            .saturating_add(head.len().saturating_sub(head.trim_start().len()));
        out.push(start..start.saturating_add(head.trim().len()));
        at = dollar.saturating_add(close).saturating_add(1);
    }
    out
}

/// The variables of `vars` that `t` reads, in order of appearance.
fn reads(t: &TemplateSource, vars: &IndexMap<String, VariableSpec>) -> Vec<String> {
    match t {
        TemplateSource::Bytes(_) => Vec::new(),
        TemplateSource::Parts(ps) => ps.iter().flat_map(|p| reads(p, vars)).collect(),
        TemplateSource::Text(s) => names_in(s)
            .into_iter()
            .filter_map(|r| s.get(r))
            .filter(|n| vars.contains_key(*n))
            .map(str::to_owned)
            .collect(),
    }
}

/// `t` with the names of `names` written for those they replace.
fn rewrite(t: &TemplateSource, names: &HashMap<String, String>) -> TemplateSource {
    match t {
        TemplateSource::Bytes(b) => TemplateSource::Bytes(b.clone()),
        TemplateSource::Parts(ps) => {
            TemplateSource::Parts(ps.iter().map(|p| rewrite(p, names)).collect())
        }
        TemplateSource::Text(s) => {
            let mut out = String::with_capacity(s.len());
            let mut done = 0usize;
            for r in names_in(s) {
                let Some(new) = s.get(r.clone()).and_then(|n| names.get(n)) else {
                    continue;
                };
                out.push_str(s.get(done..r.start).unwrap_or_default());
                out.push_str(new);
                done = r.end;
            }
            out.push_str(s.get(done..).unwrap_or_default());
            TemplateSource::Text(out)
        }
    }
}

/// The variables of a source answer, to which the parts of another answer are added.
pub(super) struct Merge<'a> {
    other: &'a IndexMap<String, VariableSpec>,
    /// The source's variables, and those the taken parts brought.
    pub vars: IndexMap<String, VariableSpec>,
    /// The other answer's names, as they read in the merged one.
    names: HashMap<String, String>,
}

impl<'a> Merge<'a> {
    pub fn new(
        source: &IndexMap<String, VariableSpec>,
        other: &'a IndexMap<String, VariableSpec>,
    ) -> Merge<'a> {
        Merge {
            other,
            vars: source.clone(),
            names: HashMap::new(),
        }
    }

    /// The source writes `kept` where the other answer writes `there`: where both read the same
    /// generator, the other answer's parts read the source's variable. Call this for every kept
    /// place before taking a part.
    pub fn kept(&mut self, kept: &TemplateSource, there: &TemplateSource) {
        self.align(kept, there, 0);
    }

    fn align(&mut self, kept: &TemplateSource, there: &TemplateSource, depth: u8) {
        if depth >= DEPTH {
            return;
        }
        let ours = reads(kept, &self.vars);
        let theirs = reads(there, self.other);
        if ours.len() != theirs.len() {
            return;
        }
        for (mine, its) in ours.into_iter().zip(theirs) {
            let same = |name: &str, vars: &IndexMap<String, VariableSpec>| {
                canon(&TemplateSource::Text(format!("${{{name}}}")), vars, 0)
            };
            if self.names.contains_key(&its) || same(&mine, &self.vars) != same(&its, self.other) {
                continue;
            }
            let ours: Vec<TemplateSource> = self
                .vars
                .get(&mine)
                .map(|v| nested(v).cloned().collect())
                .unwrap_or_default();
            let theirs: Vec<TemplateSource> = self
                .other
                .get(&its)
                .map(|v| nested(v).cloned().collect())
                .unwrap_or_default();
            self.names.insert(its, mine);
            for (a, b) in ours.iter().zip(&theirs) {
                self.align(a, b, depth.saturating_add(1));
            }
        }
    }

    /// `t`, a part of the other answer, as it reads in the merged one.
    pub fn take(&mut self, t: &TemplateSource) -> TemplateSource {
        for name in reads(t, self.other) {
            self.add(&name, 0);
        }
        rewrite(t, &self.names)
    }

    /// Brings the other answer's variable `name` in, under a name the source does not use.
    fn add(&mut self, name: &str, depth: u8) {
        if depth >= DEPTH || self.names.contains_key(name) {
            return;
        }
        let Some(spec) = self.other.get(name) else {
            return;
        };
        let mut new = name.to_owned();
        let mut k = 1u32;
        while self.vars.contains_key(&new) || (new != name && self.other.contains_key(&new)) {
            k = k.saturating_add(1);
            new = format!("{name}_{k}");
        }
        self.names.insert(name.to_owned(), new.clone());
        let mut spec = spec.clone();
        let read: Vec<String> = nested(&spec).flat_map(|t| reads(t, self.other)).collect();
        for inner in read {
            self.add(&inner, depth.saturating_add(1));
        }
        for t in nested_mut(&mut spec) {
            *t = rewrite(t, &self.names);
        }
        self.vars.insert(new, spec);
    }

    /// The provenance spans of a taken part, naming the merged variables.
    pub fn spans(&self, spans: &mut [Span]) {
        for s in spans {
            let SpanKind::Field { expr, .. } = &mut s.kind else {
                continue;
            };
            let head = expr.split('|').next().unwrap_or_default().trim();
            if let Some(new) = self.names.get(head)
                && new != head
            {
                *expr = format!("{new}{}", expr.get(head.len()..).unwrap_or_default());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vars(entries: &[(&str, &str)]) -> IndexMap<String, VariableSpec> {
        entries
            .iter()
            .map(|(n, yaml)| {
                (
                    (*n).to_owned(),
                    serde_yaml_ng::from_str(yaml).expect("variable"),
                )
            })
            .collect()
    }

    fn text(s: &str) -> TemplateSource {
        TemplateSource::Text(s.to_owned())
    }

    fn said(t: &TemplateSource, vars: &IndexMap<String, VariableSpec>) -> String {
        canon(t, vars, 0)
    }

    #[test]
    fn a_name_that_means_something_else_is_changed_and_a_shared_value_is_not() {
        let source = vars(&[("v1", "literal: clock"), ("v2", "literal: modified")]);
        let other = vars(&[("v1", "literal: clock"), ("v2", "literal: request-id")]);
        let mut merge = Merge::new(&source, &other);
        merge.kept(&text("Date: ${v1}"), &text("Date: ${v1}"));
        let taken = merge.take(&text("X: ${v2 | html} at ${v1} $${v2}"));
        assert_eq!(taken, text("X: ${v2_2 | html} at ${v1} $${v2}"));
        assert_eq!(
            said(&taken, &merge.vars),
            said(&text("X: ${v2 | html} at ${v1} $${v2}"), &other)
        );
        assert_eq!(merge.vars.keys().collect::<Vec<_>>(), ["v1", "v2", "v2_2"]);
    }

    #[test]
    fn a_value_the_kept_part_shares_under_another_name_stays_one_value() {
        let source = vars(&[("v1", "literal: clock"), ("v2", "literal: nonce")]);
        let other = vars(&[("v1", "literal: nonce"), ("v2", "literal: other")]);
        let mut merge = Merge::new(&source, &other);
        // The source keeps the line that holds the nonce; the other answer calls it `v1`.
        merge.kept(&text("X-Nonce: ${v2}"), &text("X-Nonce: ${v1}"));
        assert_eq!(
            merge.take(&text("nonce ${v1} ${v2}")),
            text("nonce ${v2} ${v2_2}")
        );
    }

    #[test]
    fn what_a_variable_reads_through_moves_with_it() {
        let source = vars(&[("v1", "literal: clock"), ("v2", "literal: modified")]);
        let other = vars(&[
            ("v2", "literal: request-id"),
            ("v3", "template: 'id-${v2}'"),
        ]);
        let mut merge = Merge::new(&source, &other);
        let taken = merge.take(&text("X: ${v3}"));
        assert_eq!(said(&taken, &merge.vars), said(&text("X: ${v3}"), &other));
        assert_eq!(merge.vars["v3"].template, Some(text("id-${v2_2}")));
        assert_eq!(
            merge.vars.keys().collect::<Vec<_>>(),
            ["v1", "v2", "v2_2", "v3"]
        );
    }
}
