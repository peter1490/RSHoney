//! Answers that belong to the surface they were captured on: one that names its own scheme or
//! port (a redirect to `http://…` sent in clear, say), or that sends the client to the same
//! resource on the other surface, is not what the server says on the other surface. Nor is the
//! answer of a generalised rule when the server gave one of its requests another status there,
//! or when a rule of the other surface answers the same requests with another page of the same
//! status.

use std::collections::HashMap;

use bytes::Bytes;
use rsh_profile::spec::{ConditionSpec, MatchSpec, RouteSpec};

use crate::compiler::RouteMembers;
use crate::compiler::plan::ProbeIr;

/// Ports a URL leaves out for its scheme.
const DEFAULT_PORTS: [u16; 2] = [80, 443];

/// A request, byte for byte.
type Request<'a> = (&'a [u8], &'a [u8], &'a [u8], &'a [(Bytes, Bytes)], &'a [u8]);

/// The request of exchange `k` of `p` and the status code it was answered with.
fn exchange<'a>(p: &'a ProbeIr<'_>, k: usize) -> Option<(Request<'a>, &'a [u8])> {
    let view = &p.exchanges.first()?.get(k)?.view;
    let answer = p.runs.first()?.rx.get(p.msgs.get(k)?.range.clone())?;
    let status = answer.split(|&b| b == b' ').nth(1)?.get(..3)?;
    Some((
        (
            &view.method,
            &view.target,
            &view.version,
            &view.headers,
            &view.body,
        ),
        status,
    ))
}

/// The conditions of a rule, the surface apart.
fn asked(route: &RouteSpec) -> Vec<&ConditionSpec> {
    match &route.when {
        Some(ConditionSpec::All(all)) => all.iter().collect::<Vec<_>>(),
        other => other.iter().collect(),
    }
    .into_iter()
    .filter(|c| !matches!(c, ConditionSpec::Tls(_)))
    .collect()
}

/// Whether two class rules take the same requests and give them different pages of one status.
fn other_page(a: &RouteSpec, b: &RouteSpec) -> bool {
    matches!(a.matcher, MatchSpec::Class(_))
        && matches!(b.matcher, MatchSpec::Class(_))
        && a.response.status == b.response.status
        && a.response.body != b.response.body
        && asked(a) == asked(b)
}

/// Holds to their surface the class rules that the rules of the other surface show to be
/// surface-specific.
fn keep_pages_apart(
    routes: &mut [RouteSpec],
    route_members: &[RouteMembers],
    probes: &[ProbeIr<'_>],
) {
    let surface_of = |id: &str| -> Option<bool> {
        let (_, members, _) = route_members.iter().find(|m| m.0 == id)?;
        let mut tls = members
            .iter()
            .filter_map(|&(pi, _)| Some(!probes.get(pi)?.runs.first()?.run.tls.is_empty()));
        let first = tls.next()?;
        tls.all(|t| t == first).then_some(first)
    };
    let surfaces: Vec<Option<bool>> = routes.iter().map(|r| surface_of(&r.id)).collect();
    let apart: Vec<(usize, bool)> = routes
        .iter()
        .zip(&surfaces)
        .enumerate()
        .filter_map(|(i, (route, surface))| {
            let ours = (*surface)?;
            routes
                .iter()
                .zip(&surfaces)
                .any(|(other, theirs)| *theirs == Some(!ours) && other_page(route, other))
                .then_some((i, ours))
        })
        .collect();
    for (i, tls) in apart {
        if let Some(route) = routes.get_mut(i) {
            require(route, ConditionSpec::Tls(tls));
        }
    }
}

/// Restricts to its surface every route that was captured on one surface only and whose
/// captured answer names the scheme or the port of that surface, or moves the client to the
/// same resource on the other one. A class or parametric rule is restricted too when the very
/// request of one of its members was answered with another status on the other surface: the
/// requests it generalises to would not be answered there as it answers them.
pub(crate) fn keep_to_surface(
    routes: &mut [RouteSpec],
    route_members: &[RouteMembers],
    probes: &[ProbeIr<'_>],
) {
    keep_pages_apart(routes, route_members, probes);
    // What each request was answered with, per surface.
    let mut answered: HashMap<Request<'_>, Vec<(bool, &[u8])>> = HashMap::new();
    for p in probes {
        let Some(tls) = p.runs.first().map(|r| !r.run.tls.is_empty()) else {
            continue;
        };
        for k in 0..p.msgs.len() {
            if let Some((request, status)) = exchange(p, k) {
                answered.entry(request).or_default().push((tls, status));
            }
        }
    }
    for (id, members, _) in route_members {
        let mut surfaces = members.iter().filter_map(|&(pi, _)| {
            let run = probes.get(pi)?.runs.first()?;
            Some(!run.run.tls.is_empty())
        });
        let Some(tls) = surfaces.next() else {
            continue;
        };
        if surfaces.any(|other| other != tls) {
            continue;
        }
        let named = members.iter().any(|&(pi, k)| {
            probes.get(pi).is_some_and(|p| {
                let Some(run) = p.runs.first() else {
                    return false;
                };
                let Some(answer) = p.msgs.get(k).and_then(|m| run.rx.get(m.range.clone())) else {
                    return false;
                };
                let mut hosts = vec![run.run.target.vhost.clone().into_bytes()];
                let sent = p.exchanges.first().and_then(|e| e.get(k));
                if let Some(sent) = sent {
                    hosts.extend(
                        sent.view
                            .headers
                            .iter()
                            .filter(|(n, _)| n.eq_ignore_ascii_case(b"host"))
                            .map(|(_, v)| without_port(v.trim_ascii()).to_vec()),
                    );
                }
                names_surface(answer, tls, &hosts, run.run.target.port)
                    || sent.is_some_and(|sent| moves_over(answer, tls, &hosts, &sent.view.target))
            })
        });
        let differs = members.iter().any(|&(pi, k)| {
            probes
                .get(pi)
                .and_then(|p| exchange(p, k))
                .is_some_and(|(request, status)| {
                    answered.get(&request).is_some_and(|all| {
                        all.iter().any(|&(t, other)| t != tls && other != status)
                    })
                })
        });
        for route in routes.iter_mut().filter(|r| &r.id == id) {
            let generalised = matches!(
                route.matcher,
                MatchSpec::Class(_) | MatchSpec::Parametric(_)
            );
            if named || (differs && generalised) {
                require(route, ConditionSpec::Tls(tls));
            }
        }
    }
}

/// Adds `condition` to what `route` requires.
pub(crate) fn require(route: &mut RouteSpec, condition: ConditionSpec) {
    route.when = Some(match route.when.take() {
        None => condition,
        Some(ConditionSpec::All(mut all)) => {
            if !all.contains(&condition) {
                all.push(condition);
            }
            ConditionSpec::All(all)
        }
        Some(other) => ConditionSpec::All(vec![other, condition]),
    });
}

/// A `Host` value without its port.
fn without_port(host: &[u8]) -> &[u8] {
    match host.iter().rposition(|&b| b == b':') {
        Some(at) if host[at + 1..].iter().all(u8::is_ascii_digit) => &host[..at],
        _ => host,
    }
}

/// Whether `answer` holds a URL of one of `hosts` with the scheme of the surface (`https` when
/// `tls`), written plainly, percent-encoded or as in JSON, or names one of them with the
/// surface's `port` when URLs do not leave it out.
fn names_surface(answer: &[u8], tls: bool, hosts: &[Vec<u8>], port: u16) -> bool {
    let answer = answer.to_ascii_lowercase();
    let scheme = if tls { "https" } else { "http" };
    hosts.iter().filter(|h| !h.is_empty()).any(|host| {
        let host = host.to_ascii_lowercase();
        let urls = ["://", "%3a%2f%2f", ":\\/\\/"].iter().any(|separator| {
            let needle = [scheme.as_bytes(), separator.as_bytes(), host.as_slice()].concat();
            // Not the start of a longer host name.
            found_before(&answer, &needle, |next| {
                !(next.is_ascii_alphanumeric() || matches!(next, b'-' | b'.'))
            })
        });
        let ported = !DEFAULT_PORTS.contains(&port)
            && found_before(
                &answer,
                &[host.as_slice(), format!(":{port}").as_bytes()].concat(),
                |next| !next.is_ascii_digit(),
            );
        urls || ported
    })
}

/// Whether `answer`, sent over the surface `tls` to a request for `target`, moves the client
/// to that very resource of one of `hosts` on the other surface. Served there, it would send
/// the client back to where it already is.
fn moves_over(answer: &[u8], tls: bool, hosts: &[Vec<u8>], target: &[u8]) -> bool {
    let head = crate::util::find(answer, b"\r\n\r\n").map_or(answer, |end| &answer[..end + 2]);
    let head = head.to_ascii_lowercase();
    let other = if tls { "http" } else { "https" };
    hosts.iter().filter(|h| !h.is_empty()).any(|host| {
        let line = [
            b"\r\nlocation: ".as_slice(),
            other.as_bytes(),
            b"://",
            host,
            target,
            b"\r\n",
        ]
        .concat()
        .to_ascii_lowercase();
        crate::util::find(&head, &line).is_some()
    })
}

/// Whether `needle` occurs in `haystack` followed by the end or by a byte `then` accepts.
fn found_before(haystack: &[u8], needle: &[u8], then: impl Fn(u8) -> bool) -> bool {
    haystack
        .windows(needle.len().max(1))
        .enumerate()
        .any(|(at, window)| {
            window == needle
                && haystack
                    .get(at + needle.len())
                    .is_none_or(|&next| then(next))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hosts() -> Vec<Vec<u8>> {
        vec![b"www.example.test".to_vec()]
    }

    #[test]
    fn an_answer_names_its_own_scheme_or_port() {
        let clear = b"HTTP/1.1 301 Moved\r\nLocation: http://www.example.test/dir/\r\n\r\n";
        assert!(names_surface(clear, false, &hosts(), 80));
        assert!(!names_surface(clear, true, &hosts(), 443));
        for own in [
            "Location: HTTPS://WWW.Example.Test/",
            "Location: /login?redirect_to=https%3A%2F%2Fwww.example.test%2Fadmin",
            r#"{"url":"https:\/\/www.example.test"}"#,
        ] {
            assert!(names_surface(own.as_bytes(), true, &hosts(), 443), "{own}");
        }
        // Another host, a longer name, no URL at all.
        for other in [
            "http://www.w3.org/2005/Atom",
            "http://www.example.test.evil.test/",
            "see www.example.test",
        ] {
            assert!(
                !names_surface(other.as_bytes(), false, &hosts(), 80),
                "{other}"
            );
        }
        assert!(names_surface(
            b"Location: //www.example.test:8080/x",
            false,
            &hosts(),
            8080
        ));
        assert!(!names_surface(
            b"www.example.test:80800",
            false,
            &hosts(),
            8080
        ));
        assert!(!names_surface(b"www.example.test:80", false, &hosts(), 80));
        let upgrade = b"HTTP/1.1 302 Found\r\nLocation: https://www.example.test/login\r\n\r\n";
        assert!(moves_over(upgrade, false, &hosts(), b"/login"));
        assert!(!names_surface(upgrade, false, &hosts(), 80));
        // Another resource, and the surface the client is already on.
        assert!(!moves_over(upgrade, false, &hosts(), b"/admin"));
        assert!(!moves_over(upgrade, true, &hosts(), b"/login"));
        assert_eq!(without_port(b"a.test:8080"), b"a.test");
        assert_eq!(without_port(b"[::1]"), b"[::1]");
    }
}
