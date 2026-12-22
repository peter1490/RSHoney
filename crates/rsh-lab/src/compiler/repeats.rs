//! An answer that repeats what the client sent is compiled as an echo or not at all.
//!
//! A value the probe draws (a random string, a persona fact) is read back by the analysis and
//! compiled as an echo of the request. A value the probe writes as it is cannot be: every run
//! sends the same bytes, so an answer holding them looks like a constant, and a route made
//! from it would tell the next client a word they never sent. Such a probe is not compiled.
//!
//! Only the fields of urlencoded forms are looked at, and only in the answer to the request
//! that carries them: that is where a server writes them back. A later page naming the account
//! that signed in shows who the account is, which the flow of the session already guards.
//! A word is taken for an echo when that answer holds it on its own (not inside a longer word,
//! a path or an address) and no answer of the same path to a request without it does: then it
//! is not part of what the page says.

use std::collections::HashSet;

use crate::analysis::classify::sources;
use crate::capture::view::RunView;
use crate::compiler::generate::form_values;
use crate::compiler::plan::ProbeIr;

/// Shortest value looked for: a shorter one is in any page by chance.
const MIN_ECHO_LEN: usize = 3;

/// The probes (positions in `probes`) whose answer repeats a value they write as it is, with
/// the value and the field.
pub(crate) fn repeated_literals(probes: &[ProbeIr<'_>]) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    for (pi, p) in probes.iter().enumerate() {
        let (Some(exchanges), Some(run)) = (p.exchanges.first(), p.runs.first()) else {
            continue;
        };
        let drawn: HashSet<String> = sources(run, usize::MAX)
            .into_iter()
            .filter_map(|(s, _)| s.strip_prefix("form:").map(str::to_owned))
            .collect();
        'exchanges: for e in exchanges {
            for (name, value) in form_values(&e.view) {
                let name = String::from_utf8_lossy(&name).into_owned();
                if value.len() < MIN_ECHO_LEN || drawn.contains(&name) {
                    continue;
                }
                if !stands_alone(answer_to(run, e.tx.start), &value)
                    || said_anyway(probes, path(&e.view.target), &value)
                {
                    continue;
                }
                out.push((
                    pi,
                    format!(
                        "the answer repeats {:?}, which the probe writes as it is in the form \
                         field {name}: nothing tells an echo of it from what the page says; \
                         draw the value to compile it",
                        String::from_utf8_lossy(&value)
                    ),
                ));
                break 'exchanges;
            }
        }
    }
    out
}

/// What the server sent after the step that wrote the byte `at` of the run's requests, up to
/// the next step that writes.
fn answer_to(run: &RunView, at: usize) -> &[u8] {
    let at = u64::try_from(at).unwrap_or(u64::MAX);
    let mut steps = run.run.steps.iter();
    if !steps.any(|s| s.tx.is_some_and(|[from, to]| from <= at && at < to)) {
        return &[];
    }
    let mut got = steps
        .take_while(|s| s.tx.is_none())
        .map(|s| run.step_rx_range(s.index))
        .filter(|r| !r.is_empty());
    let Some(first) = got.next() else {
        return &[];
    };
    let end = got.map(|r| r.end).max().unwrap_or(first.end).max(first.end);
    run.rx.get(first.start..end).unwrap_or_default()
}

/// The part of a request-target before `?`.
fn path(target: &[u8]) -> &[u8] {
    target.split(|&b| b == b'?').next().unwrap_or_default()
}

/// Whether an answer of `asked` to a request that does not send `value` holds it on its own.
fn said_anyway(probes: &[ProbeIr<'_>], asked: &[u8], value: &[u8]) -> bool {
    probes.iter().any(|q| {
        let (Some(exchanges), Some(run)) = (q.exchanges.first(), q.runs.first()) else {
            return false;
        };
        exchanges.iter().any(|e| path(&e.view.target) == asked)
            && !exchanges.iter().any(|e| {
                form_values(&e.view).iter().any(|(_, v)| v == value)
                    || crate::util::find(&e.view.target, value).is_some()
            })
            && stands_alone(&run.rx, value)
    })
}

/// Whether `hay` holds `word` other than as a part of a longer word, path or address.
fn stands_alone(hay: &[u8], word: &[u8]) -> bool {
    let joins = |b: Option<&u8>| {
        b.is_some_and(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/' | b'@')
        })
    };
    let mut from = 0usize;
    while let Some(found) = hay.get(from..).and_then(|h| crate::util::find(h, word)) {
        let at = from.saturating_add(found);
        let before = at.checked_sub(1).and_then(|i| hay.get(i));
        let after = hay.get(at.saturating_add(word.len()));
        if !joins(before) && !joins(after) {
            return true;
        }
        from = at.saturating_add(1);
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_word_inside_a_longer_one_is_not_an_echo() {
        let page = b"<a href=\"/wp-admin/\">admin.php</a> <b>administrator</b> user_admin";
        assert!(!stands_alone(page, b"admin"));
        assert!(stands_alone(page, b"administrator"));
        assert!(stands_alone(
            b"The username <strong>admin</strong> is not registered",
            b"admin"
        ));
        assert!(stands_alone(b"admin", b"admin"));
        assert!(!stands_alone(b"", b"admin"));
    }
}
