//! Answers that name the host they were asked for.
//!
//! A server that redirects `/docs` to `http://<host>/docs/` usually takes `<host>` from the
//! `Host` header. One capture cannot show it: every run of a probe sends the same `Host`, so the
//! name looks like a constant. Probes that send other names (the reference's own, another name,
//! an address) show it: the answers name what they were asked with.
//!
//! Redirects with the same status and header names are taken as one code path: a server's
//! own directory redirect and an application's redirect to its configured address answer with
//! different headers. The echo is adopted for a path when at least [`MIN_HOSTS`] different
//! `Host` values are named back by its captured directory redirects (a `Location` of exactly
//! `scheme://<Host><path>/`, with the query) and none of them names anything else. The place in
//! the `Location`, and the same text in the body, are then compiled from the request.
//!
//! The echo holds only for the shapes of `Host` the captures show written back ([`Shape`]): a
//! name in upper case or with a port is read from the request only when such a `Host` was
//! captured, and then as the reference wrote it (in lower case, without the port, or as sent).
//! Every other value, and a request without a `Host`, gets the server's own name from the
//! persona facts, as if the answer did not name the request's host at all.
//!
//! An error page may also write the host, without the port, in its text (`Server at <host> Port
//! 80`). A place of a body is known by the bytes on each side of it. It is adopted when at
//! least [`MIN_HOSTS`] different hosts are written there in answer to their own requests and no
//! answer to a well-formed `Host` writes anything else there; it is then compiled from the
//! request (`req.host_name`), in the shapes captured. Only a `Host` that is a name or an address
//! counts, as [`rsh_profile::HostForm`] tells them apart.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use rsh_profile::{HostForm, RequestShape, host_name};

use crate::compiler::plan::ProbeIr;
use crate::util::{escape_bytes, find as find_bytes};

/// Different `Host` values that must be named back before the echo is adopted.
const MIN_HOSTS: usize = 2;
/// Most places of one answer compiled as the echo.
const MAX_PLACES: usize = 8;
/// Bytes before and after a host in a body that say which place it is.
const BEFORE: usize = 10;
const AFTER: usize = 6;
/// Fewest bytes before a host, and the shortest host looked for: less is met by chance.
const MIN_BEFORE: usize = 4;
const MIN_NAME: usize = 4;
/// Longest text read between the two sides of a place.
const MAX_NAME: usize = 255;

/// One place where an answer names the host it was asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Place {
    pub probe: usize,
    pub exchange: usize,
    /// In the received stream of the exemplar run.
    pub at: Range<usize>,
    /// In the body, where the value is escaped.
    pub in_body: bool,
    pub shape: Shape,
}

/// How the reference writes a `Host` back, and the values it was seen to do it for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Shape {
    /// The `Host` without its port.
    pub name_only: bool,
    /// In lower case.
    pub lower: bool,
    /// Regular expression that all of the value must match: the captured shapes.
    pub only: String,
}

/// What captured answers show about the writing of a `Host`.
#[derive(Clone, Copy, Debug, Default)]
struct Seen {
    upper_kept: bool,
    upper_lowered: bool,
    port_kept: bool,
    port_dropped: bool,
    brackets: bool,
}

impl Seen {
    /// Notes how `written` writes `host` back. `false` when it is no way to write it.
    fn note(&mut self, host: &[u8], written: &[u8]) -> bool {
        let name = host_name(host);
        let upper = name.iter().any(u8::is_ascii_uppercase);
        let port = name.len() < host.len();
        let (lowered, dropped) = if written == host {
            (false, false)
        } else if upper && written == host.to_ascii_lowercase() {
            (true, false)
        } else if port && written == name {
            (false, true)
        } else if port && upper && written == name.to_ascii_lowercase() {
            (true, true)
        } else {
            return false;
        };
        self.upper_kept |= upper && !lowered;
        self.upper_lowered |= lowered;
        self.port_kept |= port && !dropped;
        self.port_dropped |= dropped;
        self.brackets |= name.first() == Some(&b'[');
        true
    }

    /// The writing all the noted answers share, or why they share none.
    fn shape(&self) -> Result<Shape, &'static str> {
        if self.upper_kept && self.upper_lowered {
            return Err("some answers keep the case of the Host and some write it in lower case");
        }
        if self.port_kept && self.port_dropped {
            return Err("some answers keep the port of the Host and some drop it");
        }
        let letters = if self.upper_kept || self.upper_lowered {
            "A-Za-z"
        } else {
            "a-z"
        };
        let label = format!("[{letters}0-9-]+");
        let mut name = format!("{label}(?:\\.{label})*");
        if self.brackets {
            name = format!("(?:{name}|\\[[0-9A-Fa-f:.]+\\])");
        }
        let only = if self.port_kept {
            format!("{name}(?::[0-9]{{1,5}})?")
        } else {
            name
        };
        Ok(Shape {
            name_only: self.port_dropped,
            lower: self.upper_lowered,
            only,
        })
    }
}

/// What [`find`] found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Hosts {
    pub places: Vec<Place>,
    pub notes: Vec<String>,
}

impl Hosts {
    pub fn of(&self, probe: usize, exchange: usize) -> impl Iterator<Item = &Place> {
        self.places
            .iter()
            .filter(move |p| p.probe == probe && p.exchange == exchange)
    }
}

/// One captured answer to a request with a `Host`, as far as redirects are concerned.
#[derive(Debug)]
struct Redirect<'a> {
    probe: usize,
    exchange: usize,
    host: &'a [u8],
    target: &'a [u8],
    /// The `Location` value and where it is in the received stream.
    location: &'a [u8],
    location_at: usize,
    /// The body and where it is.
    body: &'a [u8],
    body_at: usize,
    /// Status code and header names, without those of the connection.
    shape: Vec<Vec<u8>>,
}

/// What a directory redirect of `target` names, or `None` when `location` is not one.
fn authority<'a>(target: &[u8], location: &'a [u8]) -> Option<&'a [u8]> {
    let (path, query) = match target.iter().position(|&b| b == b'?') {
        Some(at) => (target.get(..at)?, target.get(at..)?),
        None => (target, &[][..]),
    };
    if !path.starts_with(b"/") || path.ends_with(b"/") {
        return None;
    }
    let rest = location
        .strip_prefix(b"http://")
        .or_else(|| location.strip_prefix(b"https://"))?;
    let rest = rest.strip_suffix(query)?;
    let rest = rest.strip_suffix(b"/")?.strip_suffix(path)?;
    (!rest.is_empty() && !rest.contains(&b'/')).then_some(rest)
}

/// The places of the captured answers that name the request's `Host`.
pub(crate) fn find(probes: &[ProbeIr<'_>]) -> Hosts {
    let redirects: Vec<Redirect<'_>> = probes
        .iter()
        .enumerate()
        .flat_map(|(probe, p)| redirects_of(probe, p))
        .collect();
    let mut out = decide(&redirects);
    let answers: Vec<Answer<'_>> = probes
        .iter()
        .enumerate()
        .flat_map(|(probe, p)| answers_of(probe, p))
        .collect();
    named_in_bodies(&answers, &mut out);
    out
}

/// The body of one answer to a request whose `Host` is a name or an address.
#[derive(Debug)]
struct Answer<'a> {
    probe: usize,
    exchange: usize,
    /// The `Host` without its port.
    name: &'a [u8],
    body: &'a [u8],
    body_at: usize,
}

fn answers_of<'a>(probe: usize, p: &'a ProbeIr<'_>) -> Vec<Answer<'a>> {
    let mut out = Vec::new();
    let (Some(run), Some(exchanges)) = (p.runs.first(), p.exchanges.first()) else {
        return out;
    };
    for (k, (e, msg)) in exchanges.iter().zip(&p.msgs).enumerate() {
        if !matches!(
            RequestShape::of(&e.view.headers).host(),
            HostForm::Name | HostForm::Address
        ) {
            continue;
        }
        let Some(host) = e
            .view
            .headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(b"host"))
            .map(|(_, v)| v.trim_ascii())
        else {
            continue;
        };
        let body_at = msg.body.first().map_or(0, |b| b.range.start);
        let body_end = msg.body.last().map_or(0, |b| b.range.end);
        out.push(Answer {
            probe,
            exchange: k,
            name: host_name(host),
            body: run.rx.get(body_at..body_end).unwrap_or(&[]),
            body_at,
        });
    }
    out
}

/// A byte a host name or address may hold.
fn of_a_host(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':' | b'[' | b']')
}

/// The bytes around `at..end` on the same line.
fn around(body: &[u8], at: usize, end: usize) -> (&[u8], &[u8]) {
    let before = body.get(at.saturating_sub(BEFORE)..at).unwrap_or_default();
    let before = before
        .rsplit(|&b| b == b'\n' || b == b'\r')
        .next()
        .unwrap_or_default();
    let after = body
        .get(end..body.len().min(end.saturating_add(AFTER)))
        .unwrap_or_default();
    let after = after
        .split(|&b| b == b'\n' || b == b'\r')
        .next()
        .unwrap_or_default();
    (before, after)
}

/// Every place of `needle` in `hay`.
fn places_of<'a>(hay: &'a [u8], needle: &'a [u8]) -> impl Iterator<Item = usize> + 'a {
    let mut from = 0usize;
    std::iter::from_fn(move || {
        if needle.is_empty() {
            return None;
        }
        let at = from.checked_add(find_bytes(hay.get(from..)?, needle)?)?;
        from = at.saturating_add(1);
        Some(at)
    })
}

/// The bytes before and after a place of a body.
type Sides<'a> = (&'a [u8], &'a [u8]);

/// Adds the places of bodies that write the host they were asked for.
fn named_in_bodies(answers: &[Answer<'_>], out: &mut Hosts) {
    // (bytes before, bytes after) -> the hosts written there, each in answer to its own request.
    let mut seen: BTreeMap<Sides<'_>, BTreeSet<&[u8]>> = BTreeMap::new();
    let taken: BTreeSet<(usize, usize, usize)> = out
        .places
        .iter()
        .map(|p| (p.probe, p.exchange, p.at.start))
        .collect();
    for a in answers.iter().filter(|a| a.name.len() >= MIN_NAME) {
        for at in places_of(a.body, a.name).take(MAX_PLACES) {
            let end = at.saturating_add(a.name.len());
            let (before, after) = around(a.body, at, end);
            if before.len() < MIN_BEFORE
                || before.last().is_some_and(|&b| of_a_host(b) && b != b':')
                || after.first().is_none_or(|&b| of_a_host(b) && b != b':')
                || taken.contains(&(a.probe, a.exchange, a.body_at.saturating_add(at)))
            {
                continue;
            }
            seen.entry((before, after)).or_default().insert(a.name);
        }
    }
    let mut places = Vec::new();
    for ((before, after), names) in seen.iter().filter(|(_, n)| n.len() >= MIN_HOSTS) {
        let shown = format!(
            "{:?} and {:?}",
            escape_bytes(before, 32),
            escape_bytes(after, 32)
        );
        let mut found = Vec::new();
        let mut writing = Seen::default();
        let contradiction = answers.iter().find_map(|a| {
            for occurrence in places_of(a.body, before) {
                let start = occurrence.saturating_add(before.len());
                let rest = a.body.get(start..).unwrap_or_default();
                let rest = rest.get(..rest.len().min(MAX_NAME + AFTER)).unwrap_or(rest);
                let Some(len) = find_bytes(rest, after) else {
                    continue;
                };
                let written = rest.get(..len).unwrap_or_default();
                if writing.note(a.name, written) {
                    let at = a.body_at.saturating_add(start);
                    found.push((a.probe, a.exchange, at..at.saturating_add(len)));
                } else if written.iter().all(|&b| of_a_host(b)) {
                    return Some((a.name, written));
                }
            }
            None
        });
        match contradiction {
            Some((name, written)) => out.notes.push(format!(
                "host echo: refused for the place between {shown}: asked for {} it writes {}",
                escape_bytes(name, 64),
                escape_bytes(written, 64)
            )),
            None => match writing.shape() {
                Err(why) => out.notes.push(format!(
                    "host echo: refused for the place between {shown}: {why}"
                )),
                Ok(shape) => {
                    out.notes.push(format!(
                        "host echo: the place between {shown} writes the host asked for ({} values captured)",
                        names.len()
                    ));
                    places.extend(found.into_iter().map(|(probe, exchange, at)| Place {
                        probe,
                        exchange,
                        at,
                        in_body: true,
                        // A body names the host without its port.
                        shape: Shape {
                            name_only: true,
                            ..shape.clone()
                        },
                    }));
                }
            },
        }
    }
    places.retain(|p| !taken.contains(&(p.probe, p.exchange, p.at.start)));
    out.places.extend(places);
}

fn redirects_of<'a>(probe: usize, p: &'a ProbeIr<'_>) -> Vec<Redirect<'a>> {
    let mut out = Vec::new();
    let (Some(run), Some(exchanges)) = (p.runs.first(), p.exchanges.first()) else {
        return out;
    };
    for (k, (e, msg)) in exchanges.iter().zip(&p.msgs).enumerate() {
        let Some(host) = e
            .view
            .headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(b"host"))
            .map(|(_, v)| v.as_ref())
            .filter(|v| !v.is_empty())
        else {
            continue;
        };
        let is_redirect = msg
            .status
            .as_ref()
            .and_then(|s| s.parts.first())
            .and_then(|f| run.rx.get(f.range.start..))
            .and_then(|line| line.split(|&b| b == b' ').nth(1))
            .is_some_and(|code| code.first() == Some(&b'3'));
        if !is_redirect {
            continue;
        }
        let location = msg.headers.iter().find_map(|h| {
            let from = h.parts.first()?.range.start;
            let to = h.parts.last()?.range.end;
            let line = run.rx.get(from..to)?;
            let colon = line.iter().position(|&b| b == b':')?;
            if !line.get(..colon)?.eq_ignore_ascii_case(b"location") {
                return None;
            }
            let after = line.get(colon.checked_add(1)?..)?;
            let value = after.trim_ascii();
            let lead = after.len().checked_sub(after.trim_ascii_start().len())?;
            Some((
                value,
                from.checked_add(colon)?.checked_add(1)?.checked_add(lead)?,
            ))
        });
        let Some((location, location_at)) = location else {
            continue;
        };
        let body_at = msg.body.first().map_or(0, |b| b.range.start);
        let body_end = msg.body.last().map_or(0, |b| b.range.end);
        let shape = std::iter::once(
            msg.status
                .as_ref()
                .and_then(|s| s.parts.first())
                .and_then(|f| run.rx.get(f.range.start..))
                .and_then(|line| line.split(|&b| b == b' ').nth(1))
                .unwrap_or_default()
                .to_vec(),
        )
        .chain(msg.headers.iter().filter_map(|h| {
            let from = h.parts.first()?.range.start;
            let line = run.rx.get(from..)?;
            let colon = line.iter().position(|&b| b == b':')?;
            let name = line.get(..colon)?.to_ascii_lowercase();
            (name != b"connection" && name != b"keep-alive").then_some(name)
        }))
        .collect();
        out.push(Redirect {
            shape,
            probe,
            exchange: k,
            host,
            target: &e.view.target,
            location,
            location_at,
            body: run.rx.get(body_at..body_end).unwrap_or(&[]),
            body_at,
        });
    }
    out
}

fn decide(redirects: &[Redirect<'_>]) -> Hosts {
    let mut out = Hosts::default();
    let mut paths: BTreeMap<&[Vec<u8>], Vec<&Redirect<'_>>> = BTreeMap::new();
    for r in redirects {
        if authority(r.target, r.location).is_some() {
            paths.entry(&r.shape).or_default().push(r);
        }
    }
    for members in paths.values() {
        adopt(members, &mut out);
    }
    out
}

/// Adds the places of one code path when its captures show the echo.
fn adopt(members: &[&Redirect<'_>], out: &mut Hosts) {
    let mut named: BTreeSet<&[u8]> = BTreeSet::new();
    let mut writing = Seen::default();
    for r in members {
        let Some(authority) = authority(r.target, r.location) else {
            continue;
        };
        if !writing.note(r.host, authority) {
            out.notes.push(format!(
                "host echo: refused: the redirect of {} asked with Host {} names {}",
                escape_bytes(r.target, 80),
                escape_bytes(r.host, 64),
                escape_bytes(authority, 64)
            ));
            return;
        }
        named.insert(authority);
    }
    let target = members
        .first()
        .map_or_else(String::new, |r| escape_bytes(r.target, 80));
    if named.len() < MIN_HOSTS {
        out.notes.push(format!(
            "host echo: not adopted for redirects like that of {target}: {} Host value(s) captured, {MIN_HOSTS} needed",
            named.len()
        ));
        return;
    }
    let shape = match writing.shape() {
        Ok(shape) => shape,
        Err(why) => {
            out.notes.push(format!(
                "host echo: refused for redirects like that of {target}: {why}"
            ));
            return;
        }
    };
    let mut places = Vec::new();
    for r in members {
        let Some(authority) = authority(r.target, r.location) else {
            continue;
        };
        // The authority in the `Location` follows the scheme.
        let Some(start) = find_bytes(r.location, b"://").map(|i| i.saturating_add(3)) else {
            continue;
        };
        let at = r.location_at.saturating_add(start);
        places.push(Place {
            probe: r.probe,
            exchange: r.exchange,
            at: at..at.saturating_add(authority.len()),
            in_body: false,
            shape: shape.clone(),
        });
        // The same redirect written in the body.
        let Some(written) = r.location.get(start.saturating_sub(3)..) else {
            continue;
        };
        let mut from = 0usize;
        let mut count = 0usize;
        while let Some(found) = r.body.get(from..).and_then(|b| find_bytes(b, written)) {
            let at = r
                .body_at
                .saturating_add(from)
                .saturating_add(found)
                .saturating_add(3);
            places.push(Place {
                probe: r.probe,
                exchange: r.exchange,
                at: at..at.saturating_add(authority.len()),
                in_body: true,
                shape: shape.clone(),
            });
            from = from.saturating_add(found).saturating_add(written.len());
            count = count.saturating_add(1);
            if count >= MAX_PLACES {
                break;
            }
        }
    }
    out.notes.push(format!(
        "host echo: redirects like that of {target} name the Host{}{} ({} values captured)",
        if shape.name_only {
            " without its port"
        } else {
            ""
        },
        if shape.lower { " in lower case" } else { "" },
        named.len()
    ));
    out.places.extend(places);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn redirect<'a>(host: &'a str, target: &'a str, location: &'a str) -> Redirect<'a> {
        Redirect {
            probe: 0,
            exchange: 0,
            host: host.as_bytes(),
            target: target.as_bytes(),
            location: location.as_bytes(),
            location_at: 100,
            body: b"<a href=\"http://a.example/docs/\">",
            body_at: 200,
            shape: vec![b"301".to_vec(), b"location".to_vec()],
        }
    }

    #[test]
    fn a_directory_redirect_names_the_host() {
        assert_eq!(
            authority(b"/docs?x=1", b"http://a.example/docs/?x=1"),
            Some(&b"a.example"[..])
        );
        assert_eq!(
            authority(b"/a/b", b"https://192.0.2.1/a/b/"),
            Some(&b"192.0.2.1"[..])
        );
        assert_eq!(authority(b"/docs", b"http://a.example/other/"), None);
        assert_eq!(authority(b"/docs/", b"http://a.example/docs/"), None);
        assert_eq!(authority(b"/docs", b"/docs/"), None);
        assert_eq!(authority(b"/docs", b"http:///docs/"), None);
    }

    #[test]
    fn two_hosts_named_back_adopt_the_echo_and_one_does_not() {
        let one = decide(&[redirect("a.example", "/docs", "http://a.example/docs/")]);
        assert!(one.places.is_empty());
        let two = decide(&[
            redirect("a.example", "/docs", "http://a.example/docs/"),
            redirect("192.0.2.1", "/docs", "http://192.0.2.1/docs/"),
        ]);
        // The first answer also writes it in its body; the second body names the first host.
        assert_eq!(two.places.len(), 3);
        let location = two.places.first().expect("a place");
        assert_eq!((location.at.clone(), location.in_body), (107..116, false));
        let body = two.places.get(1).expect("a place");
        assert_eq!((body.at.clone(), body.in_body), (216..225, true));
    }

    #[test]
    fn another_code_path_is_judged_on_its_own() {
        let mut app = redirect("a.example", "/about", "http://a.example/about/");
        app.shape.push(b"x-redirect-by".to_vec());
        let found = decide(&[
            redirect("a.example", "/docs", "http://a.example/docs/"),
            redirect("192.0.2.1", "/docs", "http://192.0.2.1/docs/"),
            app,
        ]);
        assert!(found.places.iter().all(|p| p.at.start >= 100));
        assert_eq!(found.places.len(), 3);
    }

    fn answer<'a>(probe: usize, name: &'a str, body: &'a str) -> Answer<'a> {
        Answer {
            probe,
            exchange: 0,
            name: name.as_bytes(),
            body: body.as_bytes(),
            body_at: 50,
        }
    }

    #[test]
    fn a_body_that_writes_the_host_it_was_asked_for() {
        let mut out = Hosts::default();
        named_in_bodies(
            &[
                answer(0, "a.example", "<i>Server at a.example Port 80</i>"),
                answer(1, "192.0.2.1", "<i>Server at 192.0.2.1 Port 80</i>"),
                answer(2, "a.example", "<i>Server at a.example Port 80</i>"),
                // A host inside a longer name is another thing.
                answer(3, "ample", "see www.example.org now"),
            ],
            &mut out,
        );
        let places: Vec<(usize, Range<usize>, bool)> = out
            .places
            .iter()
            .map(|p| (p.probe, p.at.clone(), p.shape.name_only))
            .collect();
        assert_eq!(
            places,
            vec![(0, 63..72, true), (1, 63..72, true), (2, 63..72, true)]
        );
    }

    #[test]
    fn one_host_or_a_contradiction_adopts_no_place() {
        let mut out = Hosts::default();
        named_in_bodies(
            &[answer(0, "a.example", "Server at a.example Port 80")],
            &mut out,
        );
        assert!(out.places.is_empty() && out.notes.is_empty());
        named_in_bodies(
            &[
                answer(0, "a.example", "Server at a.example Port 80"),
                answer(1, "b.example", "Server at b.example Port 80"),
                answer(2, "c.example", "Server at a.example Port 80"),
            ],
            &mut out,
        );
        assert!(out.places.is_empty());
        assert!(
            out.notes.iter().any(|n| n.contains("refused")),
            "{:?}",
            out.notes
        );
    }

    /// The echo holds for the shapes of `Host` that captured answers write back, and no more.
    fn shape_of(redirects: &[(&str, &str)]) -> Option<Shape> {
        let owned: Vec<(String, String)> = redirects
            .iter()
            .map(|(host, written)| ((*host).to_owned(), format!("http://{written}/docs/")))
            .collect();
        let found = decide(
            &owned
                .iter()
                .map(|(host, location)| redirect(host, "/docs", location))
                .collect::<Vec<_>>(),
        );
        found.places.first().map(|p| p.shape.clone())
    }

    fn accepts(shape: &Shape, host: &str) -> bool {
        regex::bytes::Regex::new(&format!(r"\A(?:{})\z", shape.only))
            .expect("a pattern")
            .is_match(host.as_bytes())
    }

    #[test]
    fn only_captured_shapes_of_a_host_are_echoed() {
        let plain =
            shape_of(&[("a.example", "a.example"), ("192.0.2.1", "192.0.2.1")]).expect("adopted");
        assert!(!plain.lower && !plain.name_only);
        assert!(accepts(&plain, "other.example") && accepts(&plain, "198.51.100.7"));
        for host in [
            "a.example:8080",
            "A.Example",
            "[::1]",
            "a_b",
            "a.example.",
            "",
        ] {
            assert!(!accepts(&plain, host), "{host}");
        }
        // Captures that show a port dropped and a name lowered teach both.
        let learned = shape_of(&[("a.example:8080", "a.example"), ("B.Example", "b.example")])
            .expect("adopted");
        assert!(learned.lower && learned.name_only);
        assert!(accepts(&learned, "Other.Example"));
        // Kept ports are accepted with any number.
        let kept = shape_of(&[
            ("a.example:8080", "a.example:8080"),
            ("b.example", "b.example"),
        ])
        .expect("adopted");
        assert!(!kept.name_only && accepts(&kept, "c.example:81") && !accepts(&kept, "c:x"));
        // Answers that disagree about case or port refuse the echo.
        assert_eq!(
            shape_of(&[("A.example", "a.example"), ("B.example", "B.example")]),
            None
        );
        assert_eq!(
            shape_of(&[
                ("a.example:81", "a.example"),
                ("b.example:81", "b.example:81")
            ]),
            None
        );
    }

    #[test]
    fn a_redirect_that_names_something_else_refuses_it() {
        let found = decide(&[
            redirect("a.example", "/docs", "http://a.example/docs/"),
            redirect("b.example", "/docs", "http://b.example/docs/"),
            redirect("c.example", "/docs", "http://a.example/docs/"),
        ]);
        assert!(found.places.is_empty());
        assert!(found.notes.iter().any(|n| n.contains("refused")));
    }
}
