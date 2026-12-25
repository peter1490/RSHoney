//! An answer that repeats what the client sent is compiled as an echo or not at all.
//!
//! A value the probe draws (a random string, a persona fact) is read back by the analysis and
//! compiled as an echo of the request. A value the probe writes as it is cannot be: every run
//! sends the same bytes, so an answer holding them looks like a constant, and a route made
//! from it would tell the next client a word they never sent. Such a probe is not compiled,
//! unless the configuration has `echo_written_values` and another probe, asking the same thing
//! with a drawn value, shows where the field is written back: its answer holds that value
//! between the same bytes, as many times.
//!
//! Only the fields of urlencoded forms are looked at, and only in the answer to the request
//! that carries them: that is where a server writes them back. A later page naming the account
//! that signed in shows who the account is, which the flow of the session already guards.
//! A word is taken for an echo when that answer holds it on its own (not inside a longer word,
//! a path or an address) and no answer of the same path to a request without it does: then it
//! is not part of what the page says.

use std::ops::Range;

use crate::analysis::classify::sources;
use crate::capture::view::RunView;
use crate::compiler::generate::form_values;
use crate::compiler::plan::ProbeIr;

/// Shortest value looked for: a shorter one is in any page by chance.
const MIN_ECHO_LEN: usize = 3;

/// Bytes that must agree on each side of a place for it to be the place another probe shows.
const CONTEXT: usize = 8;

/// A value a probe writes as it is and its answer repeats.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Repeated {
    /// Position in `probes`.
    pub probe: usize,
    /// The exchange whose request carries the field.
    pub exchange: usize,
    pub name: String,
    pub value: Vec<u8>,
}

impl Repeated {
    /// Why the probe is not compiled when nothing shows the echo.
    pub fn message(&self) -> String {
        format!(
            "the answer repeats {:?}, which the probe writes as it is in the form field {}: \
             nothing tells an echo of it from what the page says; draw the value to compile it",
            String::from_utf8_lossy(&self.value),
            self.name
        )
    }
}

/// The places of a probe's answer that another probe, which draws the field, shows to be the
/// field written back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Echoed {
    pub probe: usize,
    pub exchange: usize,
    pub name: String,
    /// Where the value stands in the exemplar's received bytes, in order.
    pub at: Vec<Range<usize>>,
    /// The probe that shows it (`set/probe`).
    pub shown_by: String,
}

/// The values the answers repeat though their probes write them as they are.
pub(crate) fn repeated_literals(probes: &[ProbeIr<'_>]) -> Vec<Repeated> {
    let mut out = Vec::new();
    for (pi, p) in probes.iter().enumerate() {
        let (Some(exchanges), Some(run)) = (p.exchanges.first(), p.runs.first()) else {
            continue;
        };
        let drawn = drawn_fields(run);
        for (k, e) in exchanges.iter().enumerate() {
            for (name, value) in form_values(&e.view) {
                let name = String::from_utf8_lossy(&name).into_owned();
                if value.len() < MIN_ECHO_LEN || drawn.iter().any(|(n, _)| *n == name) {
                    continue;
                }
                let answer = run.rx.get(answer_to(run, e.tx.start)).unwrap_or_default();
                if !stands_alone(answer, &value)
                    || said_anyway(probes, path(&e.view.target), &value)
                {
                    continue;
                }
                out.push(Repeated {
                    probe: pi,
                    exchange: k,
                    name,
                    value,
                });
            }
        }
    }
    out
}

/// The form fields a run draws: (name, value).
fn drawn_fields(run: &RunView) -> Vec<(String, String)> {
    sources(run, usize::MAX)
        .into_iter()
        .filter_map(|(s, v)| s.strip_prefix("form:").map(|n| (n.to_owned(), v)))
        .collect()
}

/// The places of `r`'s value that another probe shows to be the field written back: one that
/// asks the same path with the same method, draws the field, is answered with the same status
/// line, and holds its drawn value as many times, each time between the same bytes. `None`
/// when no probe shows every place.
pub(crate) fn echoed_by_a_sibling(probes: &[ProbeIr<'_>], r: &Repeated) -> Option<Echoed> {
    // A value an application would escape in a page reads differently once echoed.
    if r.value
        .iter()
        .any(|b| matches!(b, b'<' | b'>' | b'&' | b'"' | b'\''))
    {
        return None;
    }
    let p = probes.get(r.probe)?;
    let e = p.exchanges.first()?.get(r.exchange)?;
    let run = p.runs.first()?;
    let span = answer_to(run, e.tx.start);
    let answer = run.rx.get(span.clone())?;
    let here = places(answer, &r.value, true);
    for (qi, q) in probes.iter().enumerate() {
        let (Some(exchanges), Some(other)) = (q.exchanges.first(), q.runs.first()) else {
            continue;
        };
        if qi == r.probe {
            continue;
        }
        let drawn = drawn_fields(other);
        for f in exchanges {
            if f.view.method != e.view.method || path(&f.view.target) != path(&e.view.target) {
                continue;
            }
            let Some((_, theirs)) = form_values(&f.view)
                .into_iter()
                .find(|(n, _)| n.as_slice() == r.name.as_bytes())
            else {
                continue;
            };
            if theirs.len() < MIN_ECHO_LEN
                || !drawn
                    .iter()
                    .any(|(n, v)| *n == r.name && v.as_bytes() == theirs.as_slice())
            {
                continue;
            }
            let Some(said) = other.rx.get(answer_to(other, f.tx.start)) else {
                continue;
            };
            if !shows_the_places((answer, &here, r.value.len()), (said, &theirs)) {
                continue;
            }
            return Some(Echoed {
                probe: r.probe,
                exchange: r.exchange,
                name: r.name.clone(),
                at: here
                    .iter()
                    .map(|&a| {
                        let from = span.start.saturating_add(a);
                        from..from.saturating_add(r.value.len())
                    })
                    .collect(),
                shown_by: format!("{}/{}", q.set, q.model.probe),
            });
        }
    }
    None
}

/// Whether the answer `said`, to a request that drew `theirs`, shows that the places `here` of
/// `answer` (each `len` bytes) are the field written back: the same status line, the drawn
/// value as many times, each time between the same bytes.
fn shows_the_places(
    (answer, here, len): (&[u8], &[usize], usize),
    (said, theirs): (&[u8], &[u8]),
) -> bool {
    if status_line(said) != status_line(answer) {
        return false;
    }
    let there = places(said, theirs, false);
    if there.is_empty() || there.len() != here.len() {
        return false;
    }
    here.iter().zip(&there).all(|(&a, &b)| {
        let before = common_end(answer.get(..a), said.get(..b));
        let after = common_start(
            answer.get(a.saturating_add(len)..),
            said.get(b.saturating_add(theirs.len())..),
        );
        before >= CONTEXT && after >= CONTEXT
    })
}

/// The status line of an answer.
fn status_line(answer: &[u8]) -> &[u8] {
    answer.split(|&b| b == b'\n').next().unwrap_or_default()
}

/// How many bytes two slices share at their end.
fn common_end(a: Option<&[u8]>, b: Option<&[u8]>) -> usize {
    let (Some(a), Some(b)) = (a, b) else {
        return 0;
    };
    a.iter()
        .rev()
        .zip(b.iter().rev())
        .take_while(|(x, y)| x == y)
        .count()
}

/// How many bytes two slices share at their start.
fn common_start(a: Option<&[u8]>, b: Option<&[u8]>) -> usize {
    let (Some(a), Some(b)) = (a, b) else {
        return 0;
    };
    a.iter().zip(b.iter()).take_while(|(x, y)| x == y).count()
}

/// What the server sent after the step that wrote the byte `at` of the run's requests, up to
/// the next step that writes: a range of the received bytes.
fn answer_to(run: &RunView, at: usize) -> Range<usize> {
    let at = u64::try_from(at).unwrap_or(u64::MAX);
    let mut steps = run.run.steps.iter();
    if !steps.any(|s| s.tx.is_some_and(|[from, to]| from <= at && at < to)) {
        return 0..0;
    }
    let mut got = steps
        .take_while(|s| s.tx.is_none())
        .map(|s| run.step_rx_range(s.index))
        .filter(|r| !r.is_empty());
    let Some(first) = got.next() else {
        return 0..0;
    };
    let end = got.map(|r| r.end).max().unwrap_or(first.end).max(first.end);
    first.start..end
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
    !places(hay, word, true).is_empty()
}

/// Where `hay` holds `word`; with `alone`, only where it is not a part of a longer word, path
/// or address.
fn places(hay: &[u8], word: &[u8], alone: bool) -> Vec<usize> {
    let joins = |b: Option<&u8>| {
        b.is_some_and(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/' | b'@')
        })
    };
    let mut out = Vec::new();
    if word.is_empty() {
        return out;
    }
    let mut from = 0usize;
    while let Some(found) = hay.get(from..).and_then(|h| crate::util::find(h, word)) {
        let at = from.saturating_add(found);
        let before = at.checked_sub(1).and_then(|i| hay.get(i));
        let after = hay.get(at.saturating_add(word.len()));
        if !alone || (!joins(before) && !joins(after)) {
            out.push(at);
        }
        from = at.saturating_add(word.len());
    }
    out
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

    #[test]
    fn a_drawn_value_shows_where_a_written_one_is_echoed() {
        let page = |status: &str, text: &str| format!("HTTP/1.1 {status}\r\n\r\n{text}");
        let written = page(
            "200 OK",
            "<p>The name <b>mallory</b> is not registered.</p>",
        );
        let here = places(written.as_bytes(), b"mallory", true);
        assert_eq!(here.len(), 1);
        let shows = |said: String, theirs: &str| {
            shows_the_places(
                (written.as_bytes(), &here, 7),
                (said.as_bytes(), theirs.as_bytes()),
            )
        };
        let name = |n: &str| format!("<p>The name <b>{n}</b> is not registered.</p>");
        assert!(shows(page("200 OK", &name("q7Ab2x")), "q7Ab2x"));
        // Another status, another sentence, or the value a second time: another answer.
        assert!(!shows(page("403 Forbidden", &name("q7Ab2x")), "q7Ab2x"));
        assert!(!shows(
            page("200 OK", "<p>The password of <b>q7Ab2x</b> is wrong.</p>"),
            "q7Ab2x"
        ));
        assert!(!shows(
            page("200 OK", &format!("{}q7Ab2x", name("q7Ab2x"))),
            "q7Ab2x"
        ));
        assert!(!shows(page("200 OK", &name("someone")), "q7Ab2x"));
    }
}
