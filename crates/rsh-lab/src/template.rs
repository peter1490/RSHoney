//! Template induction: from several values of one aligned segment, find the bytes common to all
//! of them (literals) and the variable slots between them, with each slot's span in each value.
//! Also the inverse: match a value against a template.
//!
//! Heuristics, applied until stable after a byte-level diff against the first value:
//! * a literal of one or two alphanumeric bytes between two slots is a coincidence and is folded
//!   into the slots (random tokens share letters by chance);
//! * a slot that touches an alphanumeric literal edge absorbs that literal's alphanumeric run,
//!   so slots cover whole tokens (`web01`/`web02`, not `1`/`2`);
//! * two slots separated by a single joiner byte (`- _ . : / +`) become one slot, so GUIDs,
//!   times and addresses stay whole.

use std::ops::Range;

use similar::{Algorithm, DiffOp, capture_diff_slices};

use crate::util::is_alnum;

/// Values longer than this are not diffed: the whole value becomes one slot.
pub const MAX_INDUCE_BYTES: usize = 256 * 1024;

const JOINERS: &[u8] = b"-_.:/+";

/// A template part.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Part {
    Lit(Vec<u8>),
    Slot,
}

/// Result of [`induce`]: the parts and, for each value, the span of each part.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Induced {
    pub parts: Vec<Part>,
    pub layouts: Vec<Vec<Range<usize>>>,
}

impl Induced {
    /// Indices of the slot parts.
    pub fn slots(&self) -> Vec<usize> {
        self.parts
            .iter()
            .enumerate()
            .filter(|(_, p)| matches!(p, Part::Slot))
            .map(|(i, _)| i)
            .collect()
    }

    /// Value of part `part` in value `run`.
    pub fn span(&self, run: usize, part: usize) -> Range<usize> {
        self.layouts
            .get(run)
            .and_then(|l| l.get(part))
            .cloned()
            .unwrap_or(0..0)
    }
}

#[derive(Clone, Debug)]
struct Lit {
    /// Range in the reference value.
    range: Range<usize>,
    /// Start of the literal in every value (index 0 is the reference).
    starts: Vec<usize>,
}

impl Lit {
    fn len(&self) -> usize {
        self.range.len()
    }
}

fn single_slot(values: &[&[u8]]) -> Induced {
    Induced {
        parts: vec![Part::Slot],
        layouts: values
            .iter()
            .map(|v| std::iter::once(0..v.len()).collect())
            .collect(),
    }
}

fn byte_map(a: &[u8], b: &[u8]) -> Vec<Option<usize>> {
    let mut map = vec![None; a.len()];
    for op in capture_diff_slices(Algorithm::Myers, a, b) {
        if let DiffOp::Equal {
            old_index,
            new_index,
            len,
        } = op
        {
            for k in 0..len {
                if let Some(s) = map.get_mut(old_index + k) {
                    *s = Some(new_index + k);
                }
            }
        }
    }
    map
}

struct State<'a> {
    values: &'a [&'a [u8]],
    lits: Vec<Lit>,
}

impl State<'_> {
    fn reference(&self) -> &[u8] {
        self.values.first().copied().unwrap_or(&[])
    }

    fn lit_bytes(&self, k: usize) -> &[u8] {
        self.lits
            .get(k)
            .and_then(|l| self.reference().get(l.range.clone()))
            .unwrap_or(&[])
    }

    /// Span of gap `k` (before literal `k`; `k == lits.len()` is the trailing gap) in value `r`.
    fn gap(&self, k: usize, r: usize) -> Range<usize> {
        let len = self.values.get(r).map_or(0, |v| v.len());
        let start = if k == 0 {
            0
        } else {
            self.lits
                .get(k - 1)
                .map_or(0, |l| l.starts.get(r).copied().unwrap_or(0) + l.len())
        };
        let end = self
            .lits
            .get(k)
            .map_or(len, |l| l.starts.get(r).copied().unwrap_or(len));
        start..end.max(start)
    }

    fn gap_nonempty(&self, k: usize) -> bool {
        (0..self.values.len()).any(|r| !self.gap(k, r).is_empty())
    }

    fn gap_bytes(&self, k: usize, r: usize) -> &[u8] {
        let g = self.gap(k, r);
        self.values.get(r).and_then(|v| v.get(g)).unwrap_or(&[])
    }

    fn demote_weak(&mut self) -> bool {
        for k in 0..self.lits.len() {
            let bytes = self.lit_bytes(k);
            let weak = bytes.len() <= 2 && bytes.iter().all(|&b| is_alnum(b));
            if weak && self.gap_nonempty(k) && self.gap_nonempty(k + 1) {
                self.lits.remove(k);
                return true;
            }
        }
        false
    }

    fn merge_joiners(&mut self) -> bool {
        for k in 0..self.lits.len() {
            let bytes = self.lit_bytes(k);
            let joiner = bytes.len() == 1 && bytes.first().is_some_and(|b| JOINERS.contains(b));
            if joiner && self.gap_nonempty(k) && self.gap_nonempty(k + 1) {
                self.lits.remove(k);
                return true;
            }
        }
        false
    }

    fn absorb(&mut self) -> bool {
        for k in 0..=self.lits.len() {
            if !self.gap_nonempty(k) {
                continue;
            }
            let n = self.values.len();
            // Left literal's trailing alphanumeric run.
            if k > 0 {
                let starts_alnum =
                    (0..n).any(|r| self.gap_bytes(k, r).first().is_some_and(|&b| is_alnum(b)));
                let bytes = self.lit_bytes(k - 1);
                let tail = bytes.iter().rev().take_while(|&&b| is_alnum(b)).count();
                if starts_alnum && tail > 0 {
                    if tail >= bytes.len() {
                        self.lits.remove(k - 1);
                    } else if let Some(l) = self.lits.get_mut(k - 1) {
                        l.range.end -= tail;
                    }
                    return true;
                }
            }
            // Right literal's leading alphanumeric run.
            if k < self.lits.len() {
                let ends_alnum =
                    (0..n).any(|r| self.gap_bytes(k, r).last().is_some_and(|&b| is_alnum(b)));
                let bytes = self.lit_bytes(k);
                let head = bytes.iter().take_while(|&&b| is_alnum(b)).count();
                if ends_alnum && head > 0 {
                    if head >= bytes.len() {
                        self.lits.remove(k);
                    } else if let Some(l) = self.lits.get_mut(k) {
                        l.range.start += head;
                        for s in &mut l.starts {
                            *s += head;
                        }
                    }
                    return true;
                }
            }
        }
        false
    }

    fn build(&self) -> Induced {
        let n = self.values.len();
        let mut parts = Vec::new();
        let mut layouts: Vec<Vec<Range<usize>>> = vec![Vec::new(); n];
        for k in 0..=self.lits.len() {
            if self.gap_nonempty(k) {
                parts.push(Part::Slot);
                for (r, l) in layouts.iter_mut().enumerate() {
                    l.push(self.gap(k, r));
                }
            }
            if let Some(lit) = self.lits.get(k) {
                parts.push(Part::Lit(self.lit_bytes(k).to_vec()));
                for (r, l) in layouts.iter_mut().enumerate() {
                    let s = lit.starts.get(r).copied().unwrap_or(0);
                    l.push(s..s + lit.len());
                }
            }
        }
        Induced { parts, layouts }
    }
}

/// Induces a template from `values` (the first one is the reference).
pub fn induce(values: &[&[u8]]) -> Induced {
    let Some(&v0) = values.first() else {
        return Induced {
            parts: Vec::new(),
            layouts: Vec::new(),
        };
    };
    if values.iter().all(|v| *v == v0) {
        return if v0.is_empty() {
            Induced {
                parts: Vec::new(),
                layouts: vec![Vec::new(); values.len()],
            }
        } else {
            Induced {
                parts: vec![Part::Lit(v0.to_vec())],
                layouts: values
                    .iter()
                    .map(|v| std::iter::once(0..v.len()).collect())
                    .collect(),
            }
        };
    }
    if values.iter().any(|v| v.len() > MAX_INDUCE_BYTES) {
        return single_slot(values);
    }
    let maps: Vec<Vec<Option<usize>>> = values.iter().skip(1).map(|v| byte_map(v0, v)).collect();
    let at = |r: usize, p: usize| -> Option<usize> {
        if r == 0 {
            Some(p)
        } else {
            maps.get(r - 1).and_then(|m| m.get(p).copied().flatten())
        }
    };
    let n = values.len();
    let matched = |p: usize| (0..n).all(|r| at(r, p).is_some());
    let mut lits = Vec::new();
    let mut p = 0usize;
    while p < v0.len() {
        if !matched(p) {
            p += 1;
            continue;
        }
        let start = p;
        p += 1;
        while p < v0.len() && matched(p) && (0..n).all(|r| at(r, p) == at(r, p - 1).map(|x| x + 1))
        {
            p += 1;
        }
        let starts: Vec<usize> = (0..n).map(|r| at(r, start).unwrap_or(0)).collect();
        lits.push(Lit {
            range: start..p,
            starts,
        });
    }
    let mut st = State { values, lits };
    let mut guard = 0usize;
    while guard < 100_000 && (st.demote_weak() || st.absorb() || st.merge_joiners()) {
        guard += 1;
    }
    st.build()
}

/// Position of a byte in template coordinates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Coord {
    Lit { part: usize, off: usize },
    Slot { part: usize },
}

fn coord_start(parts: &[Part], layout: &[Range<usize>], pos: usize) -> Option<Coord> {
    for (k, (p, span)) in parts.iter().zip(layout.iter()).enumerate() {
        match p {
            Part::Slot if span.start == pos || span.contains(&pos) => {
                return Some(Coord::Slot { part: k });
            }
            Part::Lit(_) if span.contains(&pos) => {
                return Some(Coord::Lit {
                    part: k,
                    off: pos - span.start,
                });
            }
            _ => {}
        }
    }
    None
}

fn coord_last(parts: &[Part], layout: &[Range<usize>], pos: usize) -> Option<Coord> {
    for (k, (p, span)) in parts.iter().zip(layout.iter()).enumerate() {
        if span.contains(&pos) {
            return Some(match p {
                Part::Slot => Coord::Slot { part: k },
                Part::Lit(_) => Coord::Lit {
                    part: k,
                    off: pos - span.start,
                },
            });
        }
    }
    None
}

/// Widens the template so that, in every value, the span `spans[r]` becomes one slot (used
/// when a recogniser finds a date, a persona fact or a reflection around a slot). Returns the
/// index of that slot, or `None` when the spans do not sit at the same template position in
/// every value.
pub fn widen(ind: &mut Induced, spans: &[Range<usize>]) -> Option<usize> {
    if spans.len() != ind.layouts.len() || spans.iter().any(Range::is_empty) {
        return None;
    }
    let mut start_c = None;
    let mut end_c = None;
    for (layout, span) in ind.layouts.iter().zip(spans) {
        let s = coord_start(&ind.parts, layout, span.start)?;
        let e = coord_last(&ind.parts, layout, span.end - 1)?;
        if *start_c.get_or_insert(s) != s || *end_c.get_or_insert(e) != e {
            return None;
        }
    }
    let (s, e) = (start_c?, end_c?);
    let (ps, pe) = match (s, e) {
        (
            Coord::Lit { part: a, .. } | Coord::Slot { part: a },
            Coord::Lit { part: b, .. } | Coord::Slot { part: b },
        ) => (a, b),
    };
    if pe < ps {
        return None;
    }
    let mut parts = Vec::new();
    let mut layouts: Vec<Vec<Range<usize>>> = vec![Vec::new(); ind.layouts.len()];
    for (k, p) in ind.parts.iter().enumerate().take(ps) {
        parts.push(p.clone());
        for (r, l) in layouts.iter_mut().enumerate() {
            l.push(ind.span(r, k));
        }
    }
    if let Coord::Lit { part, off } = s
        && off > 0
        && let Some(Part::Lit(b)) = ind.parts.get(part)
    {
        parts.push(Part::Lit(b.get(..off).unwrap_or(&[]).to_vec()));
        for (r, l) in layouts.iter_mut().enumerate() {
            let sp = ind.span(r, part);
            l.push(sp.start..sp.start + off);
        }
    }
    parts.push(Part::Slot);
    for (r, l) in layouts.iter_mut().enumerate() {
        let a = match s {
            Coord::Lit { part, off } => ind.span(r, part).start + off,
            Coord::Slot { part } => ind.span(r, part).start,
        };
        let b = match e {
            Coord::Lit { part, off } => ind.span(r, part).start + off + 1,
            Coord::Slot { part } => ind.span(r, part).end,
        };
        l.push(a..b.max(a));
    }
    if let Coord::Lit { part, off } = e
        && let Some(Part::Lit(b)) = ind.parts.get(part)
        && off + 1 < b.len()
    {
        parts.push(Part::Lit(b.get(off + 1..).unwrap_or(&[]).to_vec()));
        for (r, l) in layouts.iter_mut().enumerate() {
            let sp = ind.span(r, part);
            l.push(sp.start + off + 1..sp.end);
        }
    }
    for k in pe + 1..ind.parts.len() {
        if let Some(p) = ind.parts.get(k) {
            parts.push(p.clone());
            for (r, l) in layouts.iter_mut().enumerate() {
                l.push(ind.span(r, k));
            }
        }
    }
    *ind = Induced { parts, layouts };
    merge_adjacent_slots(ind);
    // The new slot is the one whose span in value 0 starts at spans[0].start.
    let s0 = spans.first()?.start;
    ind.parts
        .iter()
        .enumerate()
        .find(|(k, p)| matches!(p, Part::Slot) && ind.span(0, *k).contains(&s0))
        .map(|(k, _)| k)
}

fn merge_adjacent_slots(ind: &mut Induced) {
    let mut k = 0;
    while k + 1 < ind.parts.len() {
        if matches!(ind.parts.get(k), Some(Part::Slot))
            && matches!(ind.parts.get(k + 1), Some(Part::Slot))
        {
            ind.parts.remove(k + 1);
            for l in &mut ind.layouts {
                if k + 1 < l.len() {
                    let next = l.remove(k + 1);
                    if let Some(cur) = l.get_mut(k) {
                        cur.end = next.end.max(cur.end);
                    }
                }
            }
        } else {
            k += 1;
        }
    }
}

/// A template part for matching, with length bounds on slots.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MPart<'a> {
    Lit(&'a [u8]),
    Slot { min: usize, max: usize },
}

/// Where and why a value does not match a template.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MatchFailure {
    /// Index of the part that could not be matched (`parts.len()` for trailing bytes).
    pub part: usize,
    /// Offset in the value.
    pub at: usize,
}

/// Matches `value` against `parts`; returns the span of every part.
///
/// Slots are matched leftmost-shortest within their length bounds; a final literal is anchored
/// at the end of the value.
pub fn match_parts(parts: &[MPart<'_>], value: &[u8]) -> Result<Vec<Range<usize>>, MatchFailure> {
    let mut spans: Vec<Range<usize>> = Vec::with_capacity(parts.len());
    let mut pos = 0usize;
    let mut pending: Option<(usize, usize, usize)> = None;
    for (i, part) in parts.iter().enumerate() {
        match part {
            MPart::Slot { min, max } => {
                if let Some((si, pmin, pmax)) = pending {
                    // Adjacent slots: the earlier one gets its minimum.
                    let end = pos.saturating_add(pmin).min(value.len());
                    if let Some(s) = spans.get_mut(si) {
                        *s = pos..end;
                    }
                    pos = end;
                    let _ = pmax;
                }
                pending = Some((i, *min, *max));
                spans.push(pos..pos);
            }
            MPart::Lit(l) => {
                if let Some((si, min, max)) = pending.take() {
                    let last = i + 1 == parts.len();
                    let found = if last {
                        value
                            .len()
                            .checked_sub(l.len())
                            .filter(|&x| x >= pos && value.get(x..) == Some(*l))
                            .filter(|&x| (min..=max).contains(&(x - pos)))
                    } else {
                        let from = pos.saturating_add(min);
                        value.get(from..).and_then(|rest| {
                            crate::util::find(rest, l)
                                .map(|o| from + o)
                                .filter(|&x| x - pos <= max)
                        })
                    };
                    let Some(x) = found else {
                        return Err(MatchFailure { part: i, at: pos });
                    };
                    if let Some(s) = spans.get_mut(si) {
                        *s = pos..x;
                    }
                    spans.push(x..x + l.len());
                    pos = x + l.len();
                } else if value.get(pos..).is_some_and(|rest| rest.starts_with(l)) {
                    spans.push(pos..pos + l.len());
                    pos += l.len();
                } else {
                    return Err(MatchFailure { part: i, at: pos });
                }
            }
        }
    }
    if let Some((si, min, max)) = pending {
        let len = value.len().saturating_sub(pos);
        if !(min..=max).contains(&len) {
            return Err(MatchFailure { part: si, at: pos });
        }
        if let Some(s) = spans.get_mut(si) {
            *s = pos..value.len();
        }
        pos = value.len();
    }
    if pos != value.len() {
        return Err(MatchFailure {
            part: parts.len(),
            at: pos,
        });
    }
    Ok(spans)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn show(ind: &Induced, r: usize, values: &[&[u8]]) -> Vec<String> {
        ind.parts
            .iter()
            .enumerate()
            .map(|(k, p)| {
                let s = String::from_utf8_lossy(&values[r][ind.span(r, k)]).into_owned();
                match p {
                    Part::Lit(_) => s,
                    Part::Slot => format!("<{s}>"),
                }
            })
            .collect()
    }

    fn check_layouts(ind: &Induced, values: &[&[u8]]) {
        for (r, v) in values.iter().enumerate() {
            let mut pos = 0;
            for (k, p) in ind.parts.iter().enumerate() {
                let sp = ind.span(r, k);
                assert_eq!(sp.start, pos, "parts tile value {r}");
                if let Part::Lit(b) = p {
                    assert_eq!(&v[sp.clone()], &b[..]);
                }
                pos = sp.end;
            }
            assert_eq!(pos, v.len());
        }
    }

    #[test]
    fn random_cookie_is_one_slot() {
        let values: Vec<&[u8]> = vec![
            b"Set-Cookie: SID=3fa9c1d2e4b5a6f7; Path=/\r\n",
            b"Set-Cookie: SID=b1c2d3e4f5061728; Path=/\r\n",
            b"Set-Cookie: SID=0a9b8c7d6e5f4a3b; Path=/\r\n",
        ];
        let ind = induce(&values);
        check_layouts(&ind, &values);
        assert_eq!(
            show(&ind, 0, &values),
            vec!["Set-Cookie: SID=", "<3fa9c1d2e4b5a6f7>", "; Path=/\r\n"]
        );
    }

    #[test]
    fn hostnames_absorb_token() {
        let values: Vec<&[u8]> = vec![b"X-Served-By: web01\r\n", b"X-Served-By: web02\r\n"];
        let ind = induce(&values);
        check_layouts(&ind, &values);
        assert_eq!(
            show(&ind, 1, &values),
            vec!["X-Served-By: ", "<web02>", "\r\n"]
        );
    }

    #[test]
    fn time_and_guid_joined() {
        let values: Vec<&[u8]> = vec![
            b"t=18:39:00 id=1b4e28ba-2fa1-11d2-883f-0016d3cca427;",
            b"t=21:02:13 id=6fa459ea-ee8a-3ca4-894e-db77e160355e;",
            b"t=09:14:55 id=16fd2706-8baf-433b-82eb-8c7fada847da;",
        ];
        let ind = induce(&values);
        check_layouts(&ind, &values);
        let s = show(&ind, 0, &values);
        assert!(s.contains(&"<18:39:00>".to_owned()), "{s:?}");
        assert!(
            s.contains(&"<1b4e28ba-2fa1-11d2-883f-0016d3cca427>".to_owned()),
            "{s:?}"
        );
    }

    #[test]
    fn variable_length_and_empty() {
        let values: Vec<&[u8]> = vec![b"n=9;", b"n=10;", b"n=;"];
        let ind = induce(&values);
        check_layouts(&ind, &values);
        assert_eq!(show(&ind, 1, &values), vec!["n=", "<10>", ";"]);
        let values: Vec<&[u8]> = vec![b"abc", b"xyz"];
        let ind = induce(&values);
        assert_eq!(ind.parts, vec![Part::Slot]);
        let values: Vec<&[u8]> = vec![b"same", b"same"];
        assert_eq!(induce(&values).parts, vec![Part::Lit(b"same".to_vec())]);
        assert!(induce(&[]).parts.is_empty());
    }

    #[test]
    fn widen_to_date() {
        let values: Vec<&[u8]> = vec![
            b"Date: Mon, 14 Dec 2026 18:39:00 GMT\r\n",
            b"Date: Mon, 14 Dec 2026 18:39:05 GMT\r\n",
        ];
        let mut ind = induce(&values);
        check_layouts(&ind, &values);
        let spans = vec![6..35, 6..35];
        let k = widen(&mut ind, &spans).unwrap();
        check_layouts(&ind, &values);
        assert_eq!(ind.span(0, k), 6..35);
        assert_eq!(
            show(&ind, 0, &values),
            vec!["Date: ", "<Mon, 14 Dec 2026 18:39:00 GMT>", "\r\n"]
        );
        // Inconsistent spans are refused.
        let mut ind2 = induce(&values);
        assert!(widen(&mut ind2, &[6..35, 7..35]).is_none());
    }

    #[test]
    fn matching() {
        let parts = vec![
            MPart::Lit(b"SID="),
            MPart::Slot { min: 4, max: 4 },
            MPart::Lit(b"; x"),
        ];
        assert_eq!(match_parts(&parts, b"SID=abcd; x").unwrap()[1], 4..8);
        assert_eq!(match_parts(&parts, b"SID=abc; x").unwrap_err().part, 2);
        assert_eq!(match_parts(&parts, b"SIX=abcd; x").unwrap_err().part, 0);
        let parts = vec![
            MPart::Lit(b"a"),
            MPart::Slot {
                min: 0,
                max: usize::MAX,
            },
        ];
        assert_eq!(match_parts(&parts, b"abc").unwrap()[1], 1..3);
        let parts = vec![MPart::Lit(b"a")];
        assert_eq!(match_parts(&parts, b"ab").unwrap_err().part, 1);
        let parts = vec![MPart::Slot { min: 0, max: 9 }, MPart::Lit(b"\r\n")];
        assert_eq!(match_parts(&parts, b"x\r\ny\r\n").unwrap()[0], 0..4);
    }
}
