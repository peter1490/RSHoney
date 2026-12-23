//! Whether the reference answers `HEAD` as it answers `GET` (`head_as_get` of the profile).
//!
//! Set only on evidence: every captured answer to a `HEAD` ends at its head, and every `HEAD`
//! probe that has a `GET` twin (the same target, version and header lines) got the same status
//! line and the same header names, in the same order, as that `GET`. At least one such pair is
//! needed. Header values are not compared: the differ already holds each probe to its own.

use crate::compiler::plan::ProbeIr;
use crate::util::find;

/// Longest answer head examined.
const MAX_HEAD: usize = 64 * 1024;

/// What the captures show.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeadEvidence {
    pub as_get: bool,
    /// Why, for the compile report.
    pub note: String,
}

/// Status line and header names (lower case, in order) of the final head in `rx`, with the
/// offset where it ends. `None` when `rx` holds no complete HTTP head.
fn final_head(rx: &[u8]) -> Option<(Vec<u8>, Vec<Vec<u8>>, usize)> {
    let mut at = 0usize;
    loop {
        let rest = rx.get(at..)?;
        if !rest.starts_with(b"HTTP/") {
            return None;
        }
        let window = rest.get(..rest.len().min(MAX_HEAD))?;
        let crlf = find(window, b"\r\n\r\n").map(|i| i.saturating_add(4));
        let lf = find(window, b"\n\n").map(|i| i.saturating_add(2));
        let len = match (crlf, lf) {
            (Some(a), Some(b)) => a.min(b),
            (a, b) => a.or(b)?,
        };
        let head = window.get(..len)?;
        let mut lines = head
            .split(|&c| c == b'\n')
            .map(|l| l.strip_suffix(b"\r").unwrap_or(l));
        let status = lines.next()?.to_vec();
        at = at.saturating_add(len);
        if status
            .split(|&c| c == b' ')
            .nth(1)
            .is_some_and(|c| c.starts_with(b"1"))
        {
            continue;
        }
        let names = lines
            .filter(|l| !l.is_empty())
            .map(|l| {
                l.split(|&c| c == b':')
                    .next()
                    .unwrap_or_default()
                    .to_ascii_lowercase()
            })
            .collect();
        return Some((status, names, at));
    }
}

/// The request of a probe that sends exactly one.
fn single<'a>(p: &'a ProbeIr<'_>) -> Option<&'a rsh_profile::HttpRequestView> {
    match p.exchanges.first()?.as_slice() {
        [e] if e.parsed => Some(&e.view),
        _ => None,
    }
}

/// Reads the evidence from the prepared probes.
pub fn evidence(probes: &[ProbeIr<'_>]) -> HeadEvidence {
    let no = |note: String| HeadEvidence {
        as_get: false,
        note,
    };
    let of = |method: &'static [u8]| {
        probes.iter().filter_map(move |p| {
            let view = single(p)?;
            (view.method.as_ref() == method).then_some((p, view))
        })
    };
    let (mut heads, mut pairs) = (0usize, 0usize);
    for (h, hv) in of(b"HEAD") {
        for r in &h.runs {
            if r.rx.is_empty() {
                continue;
            }
            match final_head(&r.rx) {
                Some((_, _, end)) if end == r.rx.len() => heads = heads.saturating_add(1),
                Some(_) => {
                    return no(format!(
                        "{}/{}: the answer to HEAD has bytes after its head",
                        h.set, h.model.probe
                    ));
                }
                None => {}
            }
        }
        let twin = of(b"GET").find(|(g, gv)| {
            g.src == h.src
                && gv.target == hv.target
                && gv.version == hv.version
                && gv.headers == hv.headers
        });
        let Some((g, _)) = twin else {
            continue;
        };
        let answer = |p: &ProbeIr<'_>| p.runs.first().and_then(|r| final_head(&r.rx));
        let (Some((hs, hn, _)), Some((gs, gn, _))) = (answer(h), answer(g)) else {
            continue;
        };
        if hs != gs || hn != gn {
            return no(format!(
                "{set}/{head} and {set}/{get} are answered differently ({})",
                if hs == gs {
                    "header names or order"
                } else {
                    "status line"
                },
                set = h.set,
                head = h.model.probe,
                get = g.model.probe,
            ));
        }
        pairs = pairs.saturating_add(1);
    }
    if pairs == 0 {
        return no("no HEAD probe has a GET twin in the captures".into());
    }
    HeadEvidence {
        as_get: true,
        note: format!(
            "{pairs} HEAD/GET pair(s) agree; {heads} answer(s) to HEAD end at their head"
        ),
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::final_head;

    #[test]
    fn the_final_head_skips_interim_answers() {
        let rx = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nServer: x\r\nContent-Length: 2\r\n\r\nhi";
        let (status, names, end) = final_head(rx).unwrap();
        assert_eq!(status, b"HTTP/1.1 200 OK");
        assert_eq!(names, [b"server".to_vec(), b"content-length".to_vec()]);
        assert_eq!(end, rx.len() - 2);
        assert!(final_head(b"HTTP/1.1 200 OK\r\nServer: x\r\n").is_none());
        assert!(final_head(b"SSH-2.0\r\n\r\n").is_none());
    }

    proptest! {
        #[test]
        fn any_bytes_give_no_head_or_one_within_them(
            tail in proptest::collection::vec(any::<u8>(), 0..300)
        ) {
            let mut rx = b"HTTP/1.1 ".to_vec();
            rx.extend_from_slice(&tail);
            if let Some((_, _, end)) = final_head(&rx) {
                prop_assert!(end <= rx.len());
            }
            prop_assert!(final_head(&tail).is_none_or(|(_, _, end)| end <= tail.len()));
        }
    }
}
