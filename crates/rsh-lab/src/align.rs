//! Alignment of unit sequences (body lines, generic lines) across runs.
//!
//! Units that are byte-identical in every run anchor the alignment. Between two anchors, if every
//! run has the same number of units they are aligned one by one; otherwise the gap becomes one
//! merged row whose value in each run is the concatenation of its units (possibly empty).

use std::ops::Range;

use similar::{Algorithm, DiffOp, capture_diff_slices};

/// Sequences longer than this are not diffed; they are aligned only if all lengths are equal.
pub const MAX_DIFF_UNITS: usize = 50_000;

/// One aligned row: for each run, a range of unit indices.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    /// Stable key: `<i>` for a row tied to reference unit `i`, `<a>-<b>` for a merged gap over
    /// reference units `a..b`, `+<a>` for units inserted before reference unit `a`.
    pub key: String,
    pub per_run: Vec<Range<usize>>,
}

/// Maps every reference index to its equal counterpart in `other`, when there is one.
fn equal_map(reference: &[&[u8]], other: &[&[u8]]) -> Vec<Option<usize>> {
    let mut map = vec![None; reference.len()];
    if reference.len() > MAX_DIFF_UNITS || other.len() > MAX_DIFF_UNITS {
        if reference.len() == other.len() {
            for (i, slot) in map.iter_mut().enumerate() {
                if reference.get(i) == other.get(i) {
                    *slot = Some(i);
                }
            }
        }
        return map;
    }
    let ops = capture_diff_slices(Algorithm::Myers, reference, other);
    for op in ops {
        if let DiffOp::Equal {
            old_index,
            new_index,
            len,
        } = op
        {
            for k in 0..len {
                if let Some(slot) = map.get_mut(old_index + k) {
                    *slot = Some(new_index + k);
                }
            }
        }
    }
    map
}

/// Aligns `runs` (each a sequence of unit byte strings); run 0 is the reference.
pub fn align(runs: &[Vec<&[u8]>]) -> Vec<Row> {
    let Some(reference) = runs.first() else {
        return Vec::new();
    };
    let n = reference.len();
    let maps: Vec<Vec<Option<usize>>> = runs
        .iter()
        .enumerate()
        .map(|(r, seq)| {
            if r == 0 {
                (0..n).map(Some).collect()
            } else {
                equal_map(reference, seq)
            }
        })
        .collect();
    let stable: Vec<bool> = (0..n)
        .map(|i| maps.iter().all(|m| m.get(i).copied().flatten().is_some()))
        .collect();
    let mut rows = Vec::new();
    // Previous anchor: reference index and per-run index (exclusive starts of the next gap).
    let mut prev_ref = 0usize;
    let mut prev_run: Vec<usize> = vec![0; runs.len()];
    for i in 0..=n {
        let anchor = i < n && stable.get(i).copied().unwrap_or(false);
        if i < n && !anchor {
            continue;
        }
        // Gap [prev_ref, i) in the reference and [prev_run[r], next_r) in run r.
        let next: Vec<usize> = runs
            .iter()
            .enumerate()
            .map(|(r, seq)| {
                if i < n {
                    maps.get(r)
                        .and_then(|m| m.get(i).copied().flatten())
                        .unwrap_or(seq.len())
                } else {
                    seq.len()
                }
            })
            .collect();
        let gaps: Vec<Range<usize>> = prev_run
            .iter()
            .zip(next.iter())
            .map(|(&a, &b)| a..b.max(a))
            .collect();
        if gaps.iter().any(|g| !g.is_empty()) {
            let len0 = gaps.first().map_or(0, ExactSizeIterator::len);
            if gaps.iter().all(|g| g.len() == len0) {
                for k in 0..len0 {
                    rows.push(Row {
                        key: format!("{}", prev_ref + k),
                        per_run: gaps.iter().map(|g| g.start + k..g.start + k + 1).collect(),
                    });
                }
            } else {
                let key = if i > prev_ref {
                    format!("{prev_ref}-{i}")
                } else {
                    format!("+{i}")
                };
                rows.push(Row {
                    key,
                    per_run: gaps.clone(),
                });
            }
        }
        if i < n {
            rows.push(Row {
                key: format!("{i}"),
                per_run: next.iter().map(|&j| j..j + 1).collect(),
            });
            prev_ref = i + 1;
            prev_run = next.iter().map(|&j| j + 1).collect();
        }
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seqs(v: &[&[&'static str]]) -> Vec<Vec<&'static [u8]>> {
        v.iter()
            .map(|s| s.iter().map(|x| x.as_bytes()).collect())
            .collect()
    }

    #[test]
    fn equal_gaps_align_one_by_one() {
        let runs = seqs(&[
            &["a", "x1", "b", "y1"],
            &["a", "x2", "b", "y2"],
            &["a", "x3", "b", "y3"],
        ]);
        let rows = align(&runs);
        let keys: Vec<&str> = rows.iter().map(|r| r.key.as_str()).collect();
        assert_eq!(keys, vec!["0", "1", "2", "3"]);
        assert_eq!(rows[1].per_run, vec![1..2, 1..2, 1..2]);
    }

    #[test]
    fn unequal_gaps_merge() {
        let runs = seqs(&[&["a", "x", "b"], &["a", "x", "y", "z", "b"], &["a", "b"]]);
        let rows = align(&runs);
        let keys: Vec<&str> = rows.iter().map(|r| r.key.as_str()).collect();
        assert_eq!(keys, vec!["0", "1-2", "2"]);
        assert_eq!(rows[1].per_run, vec![1..2, 1..4, 1..1]);
        assert_eq!(rows[2].per_run, vec![2..3, 4..5, 1..2]);
    }

    #[test]
    fn insertion_only() {
        let runs = seqs(&[&["a", "b"], &["a", "q", "b"]]);
        let rows = align(&runs);
        let keys: Vec<&str> = rows.iter().map(|r| r.key.as_str()).collect();
        assert_eq!(keys, vec!["0", "+1", "1"]);
        assert_eq!(rows[1].per_run, vec![1..1, 1..2]);
    }

    #[test]
    fn trailing_gap_and_empty() {
        let runs = seqs(&[&["a"], &["a", "t"]]);
        let rows = align(&runs);
        assert_eq!(rows.last().unwrap().per_run, vec![1..1, 1..2]);
        assert!(align(&[]).is_empty());
        let runs = seqs(&[&[], &[]]);
        assert!(align(&runs).is_empty());
    }
}
