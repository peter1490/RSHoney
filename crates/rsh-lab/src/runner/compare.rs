//! A reference's answer beside the decoy's, for a replayed request.
//!
//! Both sides are bytes an attacker had a hand in. Nothing is interpreted beyond splitting an
//! HTTP message into its status line, header lines and body; what the reference itself varies
//! between two answers (and `Date`) is not a difference.

use super::wire::Comparison;
use crate::util::escape_bytes;

/// Most differences listed.
pub const MAX_DIFFERENCES: usize = 20;
/// Most bytes of one difference.
pub const MAX_DIFFERENCE_BYTES: usize = 480;
/// Most header lines looked at.
const MAX_HEADERS: usize = 200;
/// Input bytes of one excerpt.
const EXCERPT: usize = 48;

/// What a comparison found.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Compared {
    /// `None` when there is nothing to compare with.
    pub comparison: Option<Comparison>,
    /// Where they differ.
    pub differences: Vec<String>,
    /// What the reader should know about the comparison.
    pub detail: Option<String>,
}

struct Message<'a> {
    status: &'a [u8],
    headers: Vec<(&'a [u8], &'a [u8])>,
    body: &'a [u8],
}

fn split_at_first<'a>(hay: &'a [u8], needle: &[u8]) -> Option<(&'a [u8], &'a [u8])> {
    let at = crate::util::find(hay, needle)?;
    Some((hay.get(..at)?, hay.get(at.checked_add(needle.len())?..)?))
}

/// The parts of an HTTP/1 response; `None` for anything else.
fn parse(bytes: &[u8]) -> Option<Message<'_>> {
    if !bytes.starts_with(b"HTTP/") {
        return None;
    }
    let (head, body) = split_at_first(bytes, b"\r\n\r\n").unwrap_or((bytes, &[]));
    let (status, mut rest) = split_at_first(head, b"\r\n").unwrap_or((head, &[]));
    let mut headers = Vec::new();
    while !rest.is_empty() && headers.len() < MAX_HEADERS {
        let (line, after) = split_at_first(rest, b"\r\n").unwrap_or((rest, &[]));
        rest = after;
        let colon = line.iter().position(|b| *b == b':').unwrap_or(line.len());
        headers.push(line.split_at(colon));
    }
    Some(Message {
        status,
        headers,
        body,
    })
}

/// The status code of a response.
pub fn status_code(bytes: &[u8]) -> Option<u16> {
    let line = parse(bytes)?.status;
    let code = line.split(|b| *b == b' ').nth(1)?;
    std::str::from_utf8(code).ok()?.parse().ok()
}

fn excerpt(data: &[u8], from: usize) -> String {
    escape_bytes(data.get(from..).unwrap_or_default(), EXCERPT)
}

/// A header value as kept (from its colon on), without the colon.
fn shown(value: &[u8]) -> String {
    excerpt(value, usize::from(value.first() == Some(&b':')))
}

fn push(out: &mut Vec<String>, mut text: String) {
    if out.len() >= MAX_DIFFERENCES {
        return;
    }
    if text.len() > MAX_DIFFERENCE_BYTES {
        let mut cut = MAX_DIFFERENCE_BYTES;
        while cut > 0 && !text.is_char_boundary(cut) {
            cut -= 1;
        }
        text.truncate(cut);
    }
    out.push(text);
}

fn first_difference(a: &[u8], b: &[u8]) -> usize {
    a.iter()
        .zip(b)
        .position(|(x, y)| x != y)
        .unwrap_or_else(|| a.len().min(b.len()))
}

fn body_difference(out: &mut Vec<String>, reference: &[u8], decoy: &[u8]) {
    if reference != decoy {
        let at = first_difference(reference, decoy);
        push(
            out,
            format!(
                "body: reference {} bytes, decoy {} bytes, first difference at byte {at}: \
                 `{}` / `{}`",
                reference.len(),
                decoy.len(),
                excerpt(reference, at),
                excerpt(decoy, at)
            ),
        );
    }
}

fn names(headers: &[(&[u8], &[u8])]) -> String {
    headers
        .iter()
        .map(|(n, _)| escape_bytes(n, EXCERPT))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Compares the answers the reference gave to one request (`reference`, one per repetition,
/// the first compared) with the decoy's `decoy`.
pub fn compare(reference: &[Vec<u8>], decoy: Option<&[u8]>) -> Compared {
    let Some(first) = reference.first().filter(|r| !r.is_empty()) else {
        return Compared {
            comparison: Some(Comparison::NoAnswer),
            ..Compared::default()
        };
    };
    let Some(decoy) = decoy else {
        return Compared {
            detail: Some("the decoy's answer was not kept".into()),
            ..Compared::default()
        };
    };
    let mut differences = Vec::new();
    let mut detail = None;
    let others: Vec<Message<'_>> = reference.iter().skip(1).filter_map(|r| parse(r)).collect();
    match (parse(first), parse(decoy)) {
        (Some(r), Some(d)) => {
            if r.status != d.status {
                push(
                    &mut differences,
                    format!(
                        "status line: reference `{}` / decoy `{}`",
                        excerpt(r.status, 0),
                        excerpt(d.status, 0)
                    ),
                );
            }
            let same_names = r.headers.len() == d.headers.len()
                && r.headers.iter().zip(&d.headers).all(|(a, b)| a.0 == b.0);
            if !same_names {
                push(
                    &mut differences,
                    format!(
                        "header names and order: reference [{}] / decoy [{}]",
                        names(&r.headers),
                        names(&d.headers)
                    ),
                );
            }
            // Values are compared name by name, the n-th of a name with the n-th.
            let nth = |headers: &[(&[u8], &[u8])], name: &[u8], n: usize| {
                headers
                    .iter()
                    .filter(|h| h.0.eq_ignore_ascii_case(name))
                    .nth(n)
                    .map(|h| h.1.to_vec())
            };
            let mut seen: Vec<&[u8]> = Vec::new();
            for (name, value) in &r.headers {
                let n = seen.iter().filter(|s| s.eq_ignore_ascii_case(name)).count();
                seen.push(name);
                let varies = name.eq_ignore_ascii_case(b"date")
                    || others
                        .iter()
                        .any(|o| nth(&o.headers, name, n).as_deref() != Some(*value));
                if varies {
                    continue;
                }
                if let Some(theirs) = nth(&d.headers, name, n)
                    && theirs != *value
                {
                    push(
                        &mut differences,
                        format!(
                            "header {}: reference `{}` / decoy `{}`",
                            escape_bytes(name, EXCERPT),
                            shown(value),
                            shown(&theirs)
                        ),
                    );
                }
            }
            if others.iter().all(|o| o.body == r.body) {
                body_difference(&mut differences, r.body, d.body);
            } else {
                detail = Some("the reference's body varies between answers: not compared".into());
            }
        }
        (Some(r), None) => {
            detail = Some("only the body of the decoy's answer was kept: bodies compared".into());
            if others.iter().all(|o| o.body == r.body) {
                body_difference(&mut differences, r.body, decoy);
            } else {
                detail = Some("the reference's body varies between answers: not compared".into());
            }
        }
        (None, _) => body_difference(&mut differences, first, decoy),
    }
    Compared {
        comparison: Some(if differences.is_empty() {
            Comparison::Identical
        } else {
            Comparison::Different
        }),
        differences,
        detail,
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    const REFERENCE: &[u8] =
        b"HTTP/1.1 200 OK\r\nServer: a\r\nDate: Mon\r\nContent-Length: 2\r\n\r\nhi";

    fn one(decoy: &[u8]) -> Compared {
        compare(&[REFERENCE.to_vec()], Some(decoy))
    }

    #[test]
    fn the_date_is_not_a_difference() {
        let decoy = b"HTTP/1.1 200 OK\r\nServer: a\r\nDate: Tue\r\nContent-Length: 2\r\n\r\nhi";
        assert_eq!(one(decoy).comparison, Some(Comparison::Identical));
    }

    #[test]
    fn status_names_values_and_body_are() {
        let decoy = b"HTTP/1.1 404 Not Found\r\nserver: a\r\nContent-Length: 3\r\n\r\nhoo";
        let got = one(decoy);
        assert_eq!(got.comparison, Some(Comparison::Different));
        let all = got.differences.join("\n");
        for part in [
            "status line",
            "header names and order",
            "header Content-Length: reference ` 2` / decoy ` 3`",
            "first difference at byte 1",
        ] {
            assert!(all.contains(part), "{part}: {all}");
        }
    }

    #[test]
    fn what_the_reference_varies_is_not_compared() {
        let again = b"HTTP/1.1 200 OK\r\nServer: b\r\nDate: Mon\r\nContent-Length: 2\r\n\r\nyo";
        let decoy = b"HTTP/1.1 200 OK\r\nServer: c\r\nDate: Mon\r\nContent-Length: 2\r\n\r\nzz";
        let got = compare(&[REFERENCE.to_vec(), again.to_vec()], Some(decoy));
        assert_eq!(got.comparison, Some(Comparison::Identical));
        assert!(got.detail.unwrap().contains("varies"));
    }

    #[test]
    fn missing_sides_are_said() {
        assert_eq!(
            compare(&[], Some(b"x")).comparison,
            Some(Comparison::NoAnswer)
        );
        assert_eq!(
            compare(&[Vec::new()], Some(b"x")).comparison,
            Some(Comparison::NoAnswer)
        );
        let none = compare(&[REFERENCE.to_vec()], None);
        assert_eq!(none.comparison, None);
        assert!(none.detail.is_some());
        let body_only = one(b"hi");
        assert_eq!(body_only.comparison, Some(Comparison::Identical));
        assert!(body_only.detail.unwrap().contains("only the body"));
    }

    #[test]
    fn status_codes() {
        assert_eq!(status_code(REFERENCE), Some(200));
        assert_eq!(status_code(b"HTTP/1.1 abc\r\n\r\n"), None);
        assert_eq!(status_code(b"junk"), None);
    }

    fn message() -> impl Strategy<Value = Vec<u8>> {
        prop_oneof![
            proptest::collection::vec(any::<u8>(), 0..300),
            proptest::collection::vec(
                prop_oneof![
                    Just(b"HTTP/1.1 200 OK".to_vec()),
                    Just(b"\r\n".to_vec()),
                    Just(b": ".to_vec()),
                    Just(b"Name".to_vec()),
                    proptest::collection::vec(any::<u8>(), 0..20),
                ],
                0..40
            )
            .prop_map(|parts| {
                let mut out = b"HTTP/".to_vec();
                out.extend(parts.concat());
                out
            }),
        ]
    }

    proptest! {
        #[test]
        fn any_bytes_are_compared_within_bounds(
            reference in proptest::collection::vec(message(), 0..4),
            decoy in proptest::option::of(message()),
        ) {
            let got = compare(&reference, decoy.as_deref());
            prop_assert!(got.differences.len() <= MAX_DIFFERENCES);
            prop_assert!(got.differences.iter().all(|d| d.len() <= MAX_DIFFERENCE_BYTES));
            if let Some(r) = reference.first() {
                let _ = status_code(r);
                if !r.is_empty() {
                    let same = compare(std::slice::from_ref(r), Some(r));
                    prop_assert_eq!(same.comparison, Some(Comparison::Identical));
                }
            }
        }
    }
}
