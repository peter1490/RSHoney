//! Values the reference fixes once per server instance.
//!
//! Some values are the same in every answer of one running server and differ in the next one:
//! an order chosen when it started, a delimiter it drew then. One instance cannot show them,
//! because every run sends the same bytes. Captures of the same probes from another instance
//! can: a capture given to `compile` that no analysis was made from is taken as such evidence
//! and compiled into nothing else.
//!
//! Two shapes are adopted, each only when every probe that shows it says the same:
//!
//! * a header value that is a comma-separated list, in another order in the other instance;
//! * a lower-case hexadecimal token of [`MIN_TOKEN`] characters or more in a header value,
//!   written at least twice in its answer (a delimiter), replaced by another of the same
//!   length in the other instance.
//!
//! Each becomes a variable of the profile with the decoy's lifetime: a decoy draws one of the
//! observed orders, or a fresh token; a replica compared with the captures renders the captured
//! value (`VariableSpec::reference`).

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use rsh_profile::ByteLit;
use rsh_profile::spec::{HexSpec, OneOfSpec, RandomSpec, ValueScope, VariableSpec};

use crate::capture::view::{Captures, RunView};
use crate::compiler::Source;
use crate::compiler::ir::MsgIr;
use crate::compiler::plan::ProbeIr;
use crate::segment::{Message, SegmentOptions, segment};

/// Shortest token taken for a delimiter.
const MIN_TOKEN: usize = 12;
/// Longest token taken for one.
const MAX_TOKEN: usize = 128;

/// A source without the captures its analysis was not made from, and those captures.
pub(crate) fn split(sources: &[Source]) -> (Vec<Source>, Vec<Captures>) {
    let mut own = Vec::with_capacity(sources.len());
    let mut other = Vec::with_capacity(sources.len());
    for s in sources {
        let analysed: BTreeSet<&str> = s.analysis.captures.iter().map(|c| c.id.as_str()).collect();
        let listed = |m: &crate::capture::view::CaptureMeta| analysed.contains(m.id.as_str());
        if !s.captures.meta.iter().any(listed) || s.captures.meta.iter().all(listed) {
            own.push(s.clone());
            other.push(Captures::default());
            continue;
        }
        let part = |keep: bool| {
            let mut out = Captures::default();
            let mut place = BTreeMap::new();
            for (i, m) in s.captures.meta.iter().enumerate() {
                if listed(m) == keep {
                    place.insert(i, out.meta.len());
                    out.meta.push(m.clone());
                }
            }
            for r in &s.captures.runs {
                if let Some(&capture) = place.get(&r.capture) {
                    out.runs.push(RunView {
                        capture,
                        ..r.clone()
                    });
                }
            }
            out
        };
        // The directories stay as given: a recompilation reads the same evidence again.
        own.push(Source {
            analysis: s.analysis.clone(),
            captures: part(true),
            analysis_path: s.analysis_path.clone(),
            capture_dirs: s.capture_dirs.clone(),
        });
        other.push(part(false));
    }
    (own, other)
}

/// One place of an exemplar answer that holds a per-instance value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Place {
    pub probe: usize,
    pub exchange: usize,
    /// In the exemplar's received bytes.
    pub at: Range<usize>,
    pub var: String,
}

/// What the other instances show.
#[derive(Debug, Default)]
pub(crate) struct Instances {
    pub places: Vec<Place>,
    /// The profile variables the places read.
    pub vars: BTreeMap<String, VariableSpec>,
    pub notes: Vec<String>,
}

impl Instances {
    /// The places of one answer.
    pub fn of(&self, probe: usize, exchange: usize) -> impl Iterator<Item = &Place> {
        self.places
            .iter()
            .filter(move |p| p.probe == probe && p.exchange == exchange)
    }
}

/// How two instances differ in one value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Shape {
    Order,
    Token,
}

/// What one value of the exemplar's instance was in the others.
#[derive(Default)]
struct Seen {
    /// Instance → the values it had.
    others: BTreeMap<(usize, usize), BTreeSet<Vec<u8>>>,
    places: Vec<(usize, usize, Range<usize>)>,
}

/// A list header of one answer: probe, exchange, header name, value and where it stands.
type ListAt = (usize, usize, Vec<u8>, Vec<u8>, Range<usize>);
/// A token one answer repeats: probe, exchange, token and where it stands.
type TokenAt = (usize, usize, Vec<u8>, Vec<Range<usize>>);
/// A list another instance holds in another order: header name, value, the answer
/// `(probe, exchange)` and the other value.
type Changed = (Vec<u8>, Vec<u8>, (usize, usize), Vec<u8>);

/// Compares the exemplar answers with the same probes' answers in other instances. `others`
/// is aligned with the sources (`ProbeIr::src`). A value another instance shows to differ is a
/// variable wherever it is written, also in the answers of probes the other instances were not
/// asked.
pub(crate) fn find(probes: &[ProbeIr<'_>], others: &[Captures]) -> Instances {
    let mut seen: BTreeMap<(Shape, Vec<u8>), Seen> = BTreeMap::new();
    // Every list header and every repeated token of the compiled instance, whether or not
    // another instance was asked the same probe.
    let mut lists: Vec<ListAt> = Vec::new();
    let mut repeated: Vec<TokenAt> = Vec::new();
    // Order values: what the same header held in the other instances.
    let mut changed: Vec<Changed> = Vec::new();
    for (pi, p) in probes.iter().enumerate() {
        let Some(run) = p.runs.first() else {
            continue;
        };
        let other = others.get(p.src);
        let here = segment(&run.rx, &SegmentOptions::default());
        for (k, msg) in p.msgs.iter().enumerate() {
            let Some((index, mine)) = here
                .messages
                .iter()
                .enumerate()
                .find(|(_, m)| start_of(m) == Some(msg.range.start))
            else {
                continue;
            };
            for (name, value) in list_headers(mine, &run.rx) {
                if literal(msg, &value)
                    && let Some(old) = run.rx.get(value.clone())
                {
                    lists.push((pi, k, name, old.to_vec(), value));
                }
            }
            let mut found = Vec::new();
            for (name, value, token) in tokens(mine, &run.rx) {
                let Some(t) = run.rx.get(token.clone()) else {
                    continue;
                };
                let all = places_of(&run.rx, &msg.range, t);
                if all.len() < 2 || !all.iter().all(|a| literal(msg, a)) {
                    continue;
                }
                repeated.push((pi, k, t.to_vec(), all.clone()));
                found.push((name, value, token, all));
            }
            let Some(other) = other else {
                continue;
            };
            for r in other.runs.iter().filter(|r| r.run.probe == p.model.probe) {
                let there = segment(&r.rx, &SegmentOptions::default());
                let Some(theirs) = there.messages.get(index) else {
                    continue;
                };
                let instance = (p.src, r.capture);
                for (name, value) in list_headers(mine, &run.rx) {
                    if let Some(old) = run.rx.get(value)
                        && let Some(new) = only_header(theirs, &r.rx, &name)
                    {
                        changed.push((name.clone(), old.to_vec(), instance, new.to_vec()));
                    }
                }
                for (name, value, token, all) in &found {
                    let (Some(old), Some(t)) =
                        (run.rx.get(value.clone()), run.rx.get(token.clone()))
                    else {
                        continue;
                    };
                    let Some(new) = only_header(theirs, &r.rx, name) else {
                        continue;
                    };
                    let prefix = token.start.saturating_sub(value.start);
                    let suffix = value.end.saturating_sub(token.end);
                    let Some(t2) = other_token(old, new, prefix, suffix) else {
                        continue;
                    };
                    let end = theirs.body.last().map_or(r.rx.len(), |u| u.range.end);
                    let start = start_of(theirs).unwrap_or(0);
                    if t2 == t || places_of(&r.rx, &(start..end), t2).len() != all.len() {
                        continue;
                    }
                    let entry = seen.entry((Shape::Token, t.to_vec())).or_default();
                    entry
                        .others
                        .entry(instance)
                        .or_default()
                        .insert(t2.to_vec());
                }
            }
        }
    }
    // Every place of a token another instance drew differently.
    for (pi, k, t, all) in repeated {
        if let Some(entry) = seen.get_mut(&(Shape::Token, t)) {
            entry.places.extend(all.into_iter().map(|a| (pi, k, a)));
        }
    }
    // A list value is per-instance when some instance has it in another order; every probe that
    // shows the value in that header counts, whether or not another instance was asked it.
    let reordered: BTreeSet<(Vec<u8>, Vec<u8>)> = changed
        .iter()
        .filter(|(_, old, _, new)| old != new && same_items(old, new))
        .map(|(name, old, ..)| (name.clone(), old.clone()))
        .collect();
    for (name, old, instance, new) in changed {
        if reordered.contains(&(name, old.clone())) {
            let entry = seen.entry((Shape::Order, old)).or_default();
            entry.others.entry(instance).or_default().insert(new);
        }
    }
    for (pi, k, name, old, at) in lists {
        if reordered.contains(&(name, old.clone())) {
            seen.entry((Shape::Order, old))
                .or_default()
                .places
                .push((pi, k, at));
        }
    }

    let mut out = Instances::default();
    let mut taken: BTreeSet<(usize, usize, usize)> = BTreeSet::new();
    for ((shape, value), s) in seen {
        let shown = String::from_utf8_lossy(&value).into_owned();
        let contradicted = s.others.values().any(|v| v.len() != 1)
            || (shape == Shape::Order
                && s.others.values().flatten().any(|v| !same_items(&value, v)));
        if contradicted {
            out.notes.push(format!(
                "instance value {shown:?}: refused, one other instance shows it two ways, so it \
                 is not one value of the server"
            ));
            continue;
        }
        let mut observed = vec![value.clone()];
        for v in s.others.values().flatten() {
            if !observed.contains(v) {
                observed.push(v.clone());
            }
        }
        if observed.len() < 2 {
            continue;
        }
        let random = match shape {
            Shape::Order => RandomSpec::OneOf(OneOfSpec {
                values: observed.iter().cloned().map(ByteLit).collect(),
                weights: Vec::new(),
            }),
            Shape::Token => RandomSpec::Hex(HexSpec {
                bytes: value.len() / 2,
                upper: false,
            }),
        };
        let name = format!("inst{}", out.vars.len().saturating_add(1));
        let mut used = false;
        for (probe, exchange, at) in s.places {
            if taken.insert((probe, exchange, at.start)) {
                out.places.push(Place {
                    probe,
                    exchange,
                    at,
                    var: name.clone(),
                });
                used = true;
            }
        }
        if !used {
            continue;
        }
        out.notes.push(format!(
            "instance value {name}: {shown:?} in the compiled instance, {} in {} other instance(s); \
             drawn once per decoy",
            observed
                .iter()
                .skip(1)
                .map(|v| format!("{:?}", String::from_utf8_lossy(v)))
                .collect::<Vec<_>>()
                .join(", "),
            s.others.len()
        ));
        out.vars.insert(
            name,
            VariableSpec {
                random: Some(random),
                scope: ValueScope::Decoy,
                reference: Some(ByteLit(value)),
                ..VariableSpec::default()
            },
        );
    }
    out
}

/// Where a message starts in the bytes it was segmented from.
fn start_of(m: &Message) -> Option<usize> {
    m.status.as_ref().map(|u| u.range.start)
}

/// The value range of a header line: after the colon and its spaces, before the line ending.
fn value_range(line: &Range<usize>, rx: &[u8]) -> Option<Range<usize>> {
    let bytes = rx.get(line.clone())?;
    let colon = bytes.iter().position(|&b| b == b':')?;
    let mut from = colon.checked_add(1)?;
    while bytes.get(from) == Some(&b' ') {
        from = from.checked_add(1)?;
    }
    let mut to = bytes.len();
    while to > from && matches!(bytes.get(to.checked_sub(1)?), Some(b'\r' | b'\n')) {
        to = to.checked_sub(1)?;
    }
    Some(line.start.checked_add(from)?..line.start.checked_add(to)?)
}

/// The value of the header called `name` when the message has exactly one.
fn only_header<'a>(m: &Message, rx: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    let mut found = m.headers.iter().filter(|(n, _)| n == name);
    let (_, unit) = found.next()?;
    if found.next().is_some() {
        return None;
    }
    rx.get(value_range(&unit.range, rx)?)
}

/// Headers, by name, that occur once and hold a comma-separated list.
fn list_headers(m: &Message, rx: &[u8]) -> Vec<(Vec<u8>, Range<usize>)> {
    m.headers
        .iter()
        .filter(|(n, _)| m.headers.iter().filter(|(o, _)| o == n).count() == 1)
        .filter_map(|(n, u)| {
            let value = value_range(&u.range, rx)?;
            rx.get(value.clone())?
                .contains(&b',')
                .then(|| (n.clone(), value))
        })
        .collect()
}

/// Whether two lists hold the same items.
fn same_items(a: &[u8], b: &[u8]) -> bool {
    let items = |v: &[u8]| {
        let mut out: Vec<Vec<u8>> = v
            .split(|&c| c == b',')
            .map(|i| i.trim_ascii().to_vec())
            .collect();
        out.sort_unstable();
        out
    };
    a.len() == b.len() && items(a) == items(b)
}

/// The hexadecimal tokens of the header values: (header name, value range, token range).
fn tokens(m: &Message, rx: &[u8]) -> Vec<(Vec<u8>, Range<usize>, Range<usize>)> {
    let mut out = Vec::new();
    for (name, unit) in &m.headers {
        let Some(value) = value_range(&unit.range, rx) else {
            continue;
        };
        let Some(bytes) = rx.get(value.clone()) else {
            continue;
        };
        let mut from = None;
        for (i, b) in bytes
            .iter()
            .copied()
            .chain(std::iter::once(b' '))
            .enumerate()
        {
            if b.is_ascii_alphanumeric() {
                from.get_or_insert(i);
                continue;
            }
            let Some(start) = from.take() else {
                continue;
            };
            let word = bytes.get(start..i).unwrap_or_default();
            if (MIN_TOKEN..=MAX_TOKEN).contains(&word.len())
                && word.len() % 2 == 0
                && word
                    .iter()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(c))
            {
                let token = value.start.saturating_add(start)..value.start.saturating_add(i);
                out.push((name.clone(), value.clone(), token));
            }
        }
    }
    out
}

/// The token standing in `new` where `old` has one, the rest of the value being the same.
fn other_token<'a>(old: &[u8], new: &'a [u8], prefix: usize, suffix: usize) -> Option<&'a [u8]> {
    if old.len() != new.len() {
        return None;
    }
    let end = new.len().checked_sub(suffix)?;
    let same = old.get(..prefix)? == new.get(..prefix)? && old.get(end..)? == new.get(end..)?;
    let token = new.get(prefix..end)?;
    (same
        && token
            .iter()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(c)))
    .then_some(token)
}

/// Where `word` stands inside `within` of `rx`.
fn places_of(rx: &[u8], within: &Range<usize>, word: &[u8]) -> Vec<Range<usize>> {
    let mut out = Vec::new();
    let mut from = within.start;
    while let Some(found) = rx
        .get(from..within.end.min(rx.len()))
        .and_then(|h| crate::util::find(h, word))
    {
        let at = from.saturating_add(found);
        out.push(at..at.saturating_add(word.len()));
        from = at.saturating_add(word.len().max(1));
    }
    out
}

/// Whether no field of the message overlaps `at`.
fn literal(msg: &MsgIr, at: &Range<usize>) -> bool {
    !msg.parts()
        .iter()
        .any(|p| p.field.is_some() && p.range.start < at.end && at.start < p.range.end)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reordered_list_holds_the_same_items() {
        assert!(same_items(b"GET,POST,HEAD", b"POST,HEAD,GET"));
        assert!(!same_items(b"GET,POST,HEAD", b"GET,POST,TRAC"));
        assert!(!same_items(b"GET, POST", b"GET,POST"));
    }

    #[test]
    fn the_token_of_another_instance_stands_in_the_same_place() {
        let old = b"multipart/byteranges; boundary=2ee41e9ebee372f7";
        let new = b"multipart/byteranges; boundary=30e576381a9af48d";
        assert_eq!(other_token(old, new, 31, 0), Some(&b"30e576381a9af48d"[..]));
        assert_eq!(other_token(old, b"multipart/byteranges", 31, 0), None);
        assert_eq!(other_token(b"a=0123", b"b=4567", 2, 0), None);
    }

    #[test]
    fn a_word_is_found_wherever_it_stands() {
        let rx = b"--abc\r\nx\r\n--abc--";
        assert_eq!(places_of(rx, &(0..rx.len()), b"abc"), vec![2..5, 12..15]);
        assert_eq!(places_of(rx, &(0..4), b"abc"), Vec::<Range<usize>>::new());
    }
}
