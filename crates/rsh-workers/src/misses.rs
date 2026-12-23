//! Which events are requests a decoy's profile could not answer exactly, and what is kept of
//! one: a [`MissSighting`], counted by [`rsh_store::state::misses`] into the records rsh-api
//! serves.
//!
//! **A miss is what the farm says is one**: an HTTP event whose `rshoney.response.miss` is
//! there, answered by the nearest class rule (`degraded`), by a twin, or by nothing (no
//! `basis`). Nothing else is judged: an event without that member (exact and class answers,
//! requests on a session already on a twin, requests never answered, answers of the
//! connection policy, killed decoys) is no miss. Other engines (SSH, MySQL, PostgreSQL) are
//! not read.
//!
//! **Shape.** One record per profile version and shape. A shape is: the method as sent; the
//! HTTP version; the path, normalised as below; the query parameter names (not their values),
//! normalised the same way, sorted and without repeats; why the profile missed (the reason
//! and the rule, route or handler it names, not an error text); and the near routes.
//!
//! **What a record holds of the request** (`target`, and one request line made of it): the
//! path, the names of the query parameters and of path parameters. Every value is hidden,
//! whatever its name, and so is `user:password@` in front of a host. What does not read as
//! `name=value` is hidden whole. A path keeps what it holds outside `name=value` and `;`
//! parameters: a token written as a segment stays. The whole request is in the object store.
//!
//! **Path normalisation.** A scheme and authority in front are dropped. The path is cut at
//! `/`, empty segments kept. In each segment: percent-escapes are written in lower case;
//! `;parameters` become `;{m}`; a segment of digits only is `{n}`; a UUID is `{uuid}`; a name
//! (before a short extension) of 8 or more hexadecimal digits with at least one decimal digit
//! is `{hex}`; a name made of letters and digits mixed through (12 or more characters passing
//! three times or more between letters and digits, or 10 or more in both cases passing twice)
//! is `{token}`; any other run of two or more digits is `{n}`. A
//! segment still longer than 64 characters is `{long}`; after 16 segments the rest is
//! `{more}`. Case is kept (a server may tell the difference).

use std::fmt::Write as _;

use rsh_core::event::Dataset;
use rsh_core::{DecoyId, Event, ProfileRef, SessionId, Sha256Digest};
use rsh_store::state::misses::{MissBasis, MissRequest, MissSighting};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Most characters of a path or a query that are looked at.
const MAX_INPUT: usize = 4096;
/// Most characters of a target kept in a record.
const MAX_TARGET: usize = 2048;
/// Most characters of an excerpt.
const MAX_EXCERPT: usize = 512;
/// Most path segments told apart.
const MAX_SEGMENTS: usize = 16;
/// Longest segment told apart.
const MAX_SEGMENT: usize = 64;
/// Most query names told apart, and the longest one.
const MAX_NAMES: usize = 16;
const MAX_NAME: usize = 32;
/// Longest parameter name a record shows.
const MAX_SHOWN_NAME: usize = 64;
/// Most near routes in a shape, and the longest name of a route, rule or reason.
const MAX_NEAR: usize = 8;
const MAX_ROUTE: usize = 128;

/// What stands for a value, which may be a secret.
const REDACTED: &str = "[redacted]";

/// The sighting `event` makes, when the farm says its request was missed. `key` identifies an
/// event that has no identifier of its own.
pub fn sighting(key: &str, event: &Event) -> Option<MissSighting> {
    if event.event.dataset != Dataset::Http {
        return None;
    }
    let response = event.rshoney.response.as_ref()?;
    let miss = response.extra.get("miss")?.as_object()?;
    if response.extra.get("answered").and_then(Value::as_bool) == Some(false) {
        return None;
    }
    let basis = match response.extra.get("basis").map(Value::as_str) {
        None => MissBasis::None,
        Some(Some("degraded")) => MissBasis::Degraded,
        Some(Some("twin")) => MissBasis::Twin,
        Some(_) => return None,
    };
    let why = miss.get("reason")?;
    let reason = word(why.get("reason")?.as_str()?, MAX_ROUTE);
    if reason.is_empty() {
        return None;
    }
    let decoy = event.rshoney.decoy.as_ref();
    let profile: ProfileRef = decoy?.profile.as_deref()?.parse().ok()?;
    let near: Vec<String> = miss
        .get("near")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .take(MAX_NEAR)
                .map(|s| word(s, MAX_ROUTE))
                .collect()
        })
        .unwrap_or_default();

    let http = event.http.as_ref();
    let method = http
        .and_then(|h| h.request.as_ref())
        .and_then(|r| r.method.as_deref())
        .map(|m| word(m, 32));
    let version = http
        .and_then(|h| h.version.as_deref())
        .map(|v| word(v, 8))
        .unwrap_or_default();
    let url = event.url.as_ref();
    let path = url.and_then(|u| u.path.as_deref()).unwrap_or_default();
    let query = url.and_then(|u| u.query.as_deref());
    let original = url.and_then(|u| u.original.as_deref()).unwrap_or_default();

    let mut detail = String::new();
    for member in ["rule", "route", "handler"] {
        if let Some(v) = why.get(member).and_then(Value::as_str) {
            detail = format!("{detail}{member}={};", word(v, MAX_ROUTE));
        }
    }
    let mut near_sorted = near.clone();
    near_sorted.sort_unstable();
    let shape = shape_digest(&[
        method.as_deref().unwrap_or_default(),
        &version,
        &normalise_path(path),
        &query_names(query.unwrap_or_default()).join("&"),
        &reason,
        &detail,
        &near_sorted.join(","),
    ]);

    let target = (!original.is_empty()).then(|| printable(&masked_target(original), MAX_TARGET));
    let excerpt = printable(
        &format!(
            "{} {} HTTP/{version}",
            method.as_deref().unwrap_or("?"),
            target.as_deref().unwrap_or("?"),
        ),
        MAX_EXCERPT,
    );
    let capture = event.rshoney.capture.as_ref().map(|c| &c.extra);
    let kept = |name: &str| capture.and_then(|c| c.get(name));
    // Only bytes a replay can send again: complete, and the ones received.
    let exact = kept("request_truncated").and_then(Value::as_bool) == Some(false)
        && kept("request_form").and_then(Value::as_str) == Some("exact");
    let request_sha256: Option<Sha256Digest> = exact
        .then(|| kept("request_sha256").and_then(Value::as_str))
        .flatten()
        .and_then(|s| s.parse().ok());
    let access = (request_sha256.is_some()
        && kept("request_access").and_then(Value::as_str) == Some("credential"))
    .then(|| "credential".to_owned());

    let identity = event
        .event
        .id
        .as_deref()
        .filter(|id| !id.is_empty())
        .unwrap_or(key);
    Some(MissSighting {
        event: Sha256Digest::of(identity.as_bytes()).0,
        at: event.timestamp,
        profile,
        shape,
        reason,
        near_route: near.into_iter().next(),
        basis,
        request: MissRequest {
            protocol: "http".into(),
            method,
            target,
            excerpt,
            request_sha256,
            access,
        },
        decoy: decoy
            .and_then(|d| d.id.as_deref())
            .and_then(|s| s.parse::<DecoyId>().ok()),
        session: event
            .rshoney
            .session
            .as_ref()
            .and_then(|s| s.id.as_deref())
            .and_then(|s| s.parse::<SessionId>().ok()),
        source: event.source.as_ref().and_then(|s| s.ip),
    })
}

fn shape_digest(fields: &[&str]) -> [u8; 32] {
    let mut h = Sha256::new();
    for f in fields {
        h.update(u64::try_from(f.len()).unwrap_or(u64::MAX).to_be_bytes());
        h.update(f.as_bytes());
    }
    h.finalize().into()
}

/// `s` cut to `max` characters.
fn cut(s: &str, max: usize) -> &str {
    s.char_indices()
        .nth(max)
        .map_or(s, |(i, _)| s.get(..i).unwrap_or_default())
}

/// A short name: cut, and printable.
fn word(s: &str, max: usize) -> String {
    printable(cut(s, max), max)
}

/// `s` with control and direction characters written out, at most `max` characters.
fn printable(s: &str, max: usize) -> String {
    let mut out = String::new();
    let mut n = 0_usize;
    for c in s.chars() {
        let escape = c.is_control()
            || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}');
        let width = if escape {
            c.escape_unicode().count()
        } else {
            1
        };
        if n.saturating_add(width) > max {
            break;
        }
        n = n.saturating_add(width);
        if escape {
            let _ = write!(out, "{}", c.escape_unicode());
        } else {
            out.push(c);
        }
    }
    out
}

fn percent_decoded(s: &str) -> String {
    let mut out = Vec::with_capacity(s.len());
    let mut rest = s.as_bytes();
    while let Some((&b, tail)) = rest.split_first() {
        let hex = |x: u8| char::from(x).to_digit(16);
        if b == b'%'
            && let Some((&[h, l], after)) = tail.split_first_chunk::<2>()
            && let (Some(h), Some(l)) = (hex(h), hex(l))
        {
            out.push(u8::try_from(h * 16 + l).unwrap_or(b'?'));
            rest = after;
        } else {
            out.push(b);
            rest = tail;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Whether `name` reads as a parameter's name, which a record shows: decoded once it holds
/// only the characters names are made of, it is short, and it does not look like a value
/// (digits, an identifier, a token).
fn is_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_SHOWN_NAME
        && percent_decoded(name)
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.[]$".contains(&b))
        && !matches!(
            normalise_word(name).as_str(),
            "{n}" | "{uuid}" | "{hex}" | "{token}"
        )
}

/// One parameter with its value hidden: `name=[redacted]`, or all of it hidden when it does
/// not read as `name=value` (JSON, a bare string, `%3D`, Base64 with its padding).
fn masked_parameter(part: &str) -> String {
    match part.split_once('=') {
        _ if part.is_empty() => String::new(),
        Some((name, "")) if is_name(name) => format!("{name}="),
        Some((name, value)) if is_name(name) && !value.bytes().all(|b| b == b'=') => {
            format!("{name}={REDACTED}")
        }
        _ => REDACTED.to_owned(),
    }
}

/// `text` cut at `&` and `;`, each part through `part` (which is told whether it is the
/// first), the separators kept.
fn masked_parts(text: &str, part: impl Fn(&str, bool) -> String) -> String {
    let mut out = String::new();
    for (i, piece) in text.split_inclusive(['&', ';']).enumerate() {
        let bare = piece.strip_suffix(['&', ';']).unwrap_or(piece);
        out.push_str(&part(bare, i == 0));
        out.push_str(piece.strip_prefix(bare).unwrap_or_default());
    }
    out
}

/// A path segment without the values of its parameters. One that holds `=` or `;` (matrix
/// parameters) keeps the name in front and the parameters' names; one that holds them only
/// percent-encoded is hidden whole.
fn masked_segment(segment: &str) -> String {
    let holds = |s: &str| s.contains(['=', ';']);
    if !holds(segment) {
        return if holds(&percent_decoded(segment)) {
            REDACTED.to_owned()
        } else {
            segment.to_owned()
        };
    }
    masked_parts(segment, |part, first| {
        // The segment's own name, before its parameters.
        if first && !part.contains('=') && !holds(&percent_decoded(part)) {
            part.to_owned()
        } else {
            masked_parameter(part)
        }
    })
}

/// The target as a record shows it: no `user:password@`, no value of a query parameter, no
/// value of a path parameter. The whole request is in the object store: that is where one
/// reads it.
fn masked_target(target: &str) -> String {
    let target = cut(target, MAX_INPUT);
    // Where a host is named: after `scheme://` or `//`, or in front of a target that has no
    // path of its own (`user@host:port`).
    let scheme = target
        .split_once("://")
        .filter(|(scheme, _)| !scheme.contains(['/', '?', '#', '=', ';', '&']));
    let (front, rest) = match scheme {
        Some((scheme, rest)) => (format!("{scheme}://"), rest),
        None => match target.strip_prefix("//") {
            Some(rest) => ("//".to_owned(), rest),
            None => (String::new(), target),
        },
    };
    let names_host = !front.is_empty() || !rest.starts_with('/');
    let authority = rest.split('/').next().unwrap_or_default();
    let (front, rest) = match authority.rsplit_once('@') {
        Some((userinfo, _)) if names_host => (
            format!("{front}{REDACTED}@"),
            rest.get(userinfo.len().saturating_add(1)..)
                .unwrap_or_default(),
        ),
        _ => (front, rest),
    };
    let (path, query) = match rest.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (rest, None),
    };
    let path = path
        .split('/')
        .map(masked_segment)
        .collect::<Vec<_>>()
        .join("/");
    match query {
        None => format!("{front}{path}"),
        Some(q) => format!(
            "{front}{path}?{}",
            masked_parts(q, |part, _| masked_parameter(part))
        ),
    }
}

fn is_uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
}

/// One name (a segment without its extension, or a query name) with what varies replaced.
fn normalise_word(s: &str) -> String {
    if s.is_empty() {
        return String::new();
    }
    if s.bytes().all(|b| b.is_ascii_digit()) {
        return "{n}".into();
    }
    if is_uuid(s) {
        return "{uuid}".into();
    }
    let digit = s.bytes().any(|b| b.is_ascii_digit());
    if digit && s.len() >= 8 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return "{hex}".into();
    }
    if digit && s.bytes().all(|b| b.is_ascii_alphanumeric()) {
        // Digits and letters mixed through, not a word with a number after it.
        let changes = s
            .as_bytes()
            .windows(2)
            .filter(|w| matches!(w, [a, b] if a.is_ascii_digit() != b.is_ascii_digit()))
            .count();
        let upper = s.bytes().any(|b| b.is_ascii_uppercase());
        let lower = s.bytes().any(|b| b.is_ascii_lowercase());
        if (s.len() >= 12 && changes >= 3) || (s.len() >= 10 && upper && lower && changes >= 2) {
            return "{token}".into();
        }
    }
    let mut out = String::with_capacity(s.len());
    let mut digits = String::new();
    // A percent-escape is not a number: its two characters stay.
    let mut escape = 0_u8;
    let flush = |digits: &mut String, out: &mut String| {
        if digits.len() >= 2 {
            out.push_str("{n}");
        } else {
            out.push_str(digits);
        }
        digits.clear();
    };
    for c in s.chars() {
        if escape > 0 {
            escape -= 1;
            out.push(c.to_ascii_lowercase());
        } else if c.is_ascii_digit() {
            digits.push(c);
        } else {
            flush(&mut digits, &mut out);
            if c == '%' {
                escape = 2;
            }
            out.push(c);
        }
    }
    flush(&mut digits, &mut out);
    out
}

fn normalise_segment(segment: &str) -> String {
    let (segment, parameters) = match segment.split_once(';') {
        Some((s, _)) => (s, ";{m}"),
        None => (segment, ""),
    };
    let (name, extension) = match segment.rsplit_once('.') {
        Some((n, e))
            if !n.is_empty()
                && (1..=8).contains(&e.len())
                && e.bytes().all(|b| b.is_ascii_alphanumeric()) =>
        {
            (n, Some(e))
        }
        _ => (segment, None),
    };
    let mut out = normalise_word(name);
    if let Some(e) = extension {
        out.push('.');
        out.push_str(e);
    }
    out.push_str(parameters);
    if out.chars().count() > MAX_SEGMENT {
        return "{long}".into();
    }
    printable(&out, MAX_SEGMENT)
}

/// The path of a shape (see the module).
pub fn normalise_path(path: &str) -> String {
    let path = cut(path, MAX_INPUT);
    let path = match path.split_once("://") {
        Some((scheme, rest)) if !scheme.contains('/') => {
            rest.find('/').and_then(|i| rest.get(i..)).unwrap_or("/")
        }
        _ => path,
    };
    let path = path.split(['?', '#']).next().unwrap_or_default();
    let mut segments = path.split('/');
    let mut out: Vec<String> = segments
        .by_ref()
        .take(MAX_SEGMENTS + 1)
        .map(normalise_segment)
        .collect();
    if segments.next().is_some() {
        out.push("{more}".into());
    }
    out.join("/")
}

/// The query names of a shape: normalised, sorted, without repeats.
pub fn query_names(query: &str) -> Vec<String> {
    let mut names: Vec<String> = cut(query, MAX_INPUT)
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let name = p.split_once('=').map_or(p, |(n, _)| n);
            let name = normalise_word(name);
            if name.chars().count() > MAX_NAME {
                "{long}".into()
            } else {
                printable(&name, MAX_NAME)
            }
        })
        .collect();
    names.sort_unstable();
    names.dedup();
    if names.len() > MAX_NAMES {
        names.truncate(MAX_NAMES);
        names.push("{more}".into());
    }
    names
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn what_varies_freely_is_replaced_and_the_rest_is_kept() {
        for (path, shape) in [
            ("/", "/"),
            ("/api/nope", "/api/nope"),
            ("/api/v2/x", "/api/v2/x"),
            ("//api//", "//api//"),
            (
                "/users/12345/report-2024-01-01.pdf",
                "/users/{n}/report-{n}-{n}-{n}.pdf",
            ),
            (
                "/users/9/report-2025-12-31.pdf",
                "/users/{n}/report-{n}-{n}-{n}.pdf",
            ),
            ("/o/550e8400-e29b-41d4-a716-446655440000", "/o/{uuid}"),
            ("/s/deadbeef01.js", "/s/{hex}.js"),
            ("/p/aB3dEf9kQz.php", "/p/{token}.php"),
            ("/p/2fiUkQ8sJq5Kj8fBnDuL5xLlNqP", "/p/{token}"),
            ("/a;jsessionid=12/b", "/a;{m}/b"),
            ("/cgi-bin/%2E%2e/etc/passwd", "/cgi-bin/%2e%2e/etc/passwd"),
            ("http://eve:pw@host:8080/admin", "/admin"),
            ("/index.php", "/index.php"),
            ("/nmaplowercheck1700000000", "/nmaplowercheck{n}"),
        ] {
            assert_eq!(normalise_path(path), shape, "{path}");
        }
        let long = format!("/{}", "a".repeat(100));
        assert_eq!(normalise_path(&long), "/{long}");
        let deep = "/a".repeat(100);
        assert!(normalise_path(&deep).ends_with("/{more}"));
    }

    #[test]
    fn query_names_not_values() {
        assert_eq!(query_names("id=1&debug=true"), ["debug", "id"]);
        assert_eq!(query_names("debug=false&id=2&id=3"), ["debug", "id"]);
        assert_eq!(query_names("_=1700000000"), ["_"]);
        assert_eq!(query_names("x7Kq9aB3dQ=1"), ["{token}"]);
        assert_eq!(query_names(""), Vec::<String>::new());
        let many: Vec<String> = (b'a'..=b'z').map(|c| char::from(c).to_string()).collect();
        assert_eq!(query_names(&many.join("&")).len(), MAX_NAMES + 1);
    }

    #[test]
    fn no_value_of_a_target_is_shown() {
        for (target, kept) in [
            (
                "/x?user=admin&password=Atk-Query-7",
                "/x?user=[redacted]&password=[redacted]",
            ),
            (
                "/x?q=1&file=../../etc/passwd&debug=&a[]=2",
                "/x?q=[redacted]&file=[redacted]&debug=&a[]=[redacted]",
            ),
            ("/x?p%61ssword=abc", "/x?p%61ssword=[redacted]"),
            (
                "/x?a=1;b=2&&c=3",
                "/x?a=[redacted];b=[redacted]&&c=[redacted]",
            ),
            // Nothing that reads as `name=value`.
            ("/x?hunter2", "/x?[redacted]"),
            ("/x?{\"password\":\"x\"}", "/x?[redacted]"),
            ("/x?{\"a\":\"b=c\"}", "/x?[redacted]"),
            ("/x?password%3Dhunter2", "/x?[redacted]"),
            ("/x?password%3Dhunter2=1", "/x?[redacted]"),
            ("/x?dXNlcjpwYXNz==", "/x?[redacted]"),
            ("/x?QWxhZGRpbjpvcGVuIHNlc2FtZQ=", "/x?[redacted]"),
            // Path parameters.
            (
                "/a;jsessionid=AB12/b;AB12?PWD=1",
                "/a;jsessionid=[redacted]/b;[redacted]?PWD=[redacted]",
            ),
            ("/reset/token=abc", "/reset/token=[redacted]"),
            ("/x%3Bpassword%3Dhunter2/y", "/[redacted]/y"),
            // Who is named in front of the host.
            ("http://eve:hunter2@h/admin", "http://[redacted]@h/admin"),
            (
                "http://eve:hu?n#t@h/a?b=c",
                "http://[redacted]@h/a?b=[redacted]",
            ),
            ("//eve:hunter2@h/x", "//[redacted]@h/x"),
            ("eve:hunter2@h:443", "[redacted]@h:443"),
            // What is left as it is.
            (
                "/users/bob@example.com/x.pdf",
                "/users/bob@example.com/x.pdf",
            ),
            ("*", "*"),
        ] {
            assert_eq!(masked_target(target), kept, "{target}");
        }
    }

    /// A real farm event of a miss, asking for `target`.
    fn asking_for(target: &str) -> Event {
        let fixture = include_str!("../tests/fixtures/misses/illustrative-farm-events.jsonl");
        let mut event: Event =
            serde_json::from_str(fixture.lines().next().expect("an event")).expect("an event");
        let url = event.url.as_mut().expect("url");
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        url.path = Some(path.to_owned());
        url.query = Some(query.to_owned());
        url.original = Some(target.to_owned());
        event
    }

    /// A parameter holding `value`, written one of the ways an attacker may.
    fn written(form: u8, name: &str, value: &str) -> String {
        match form {
            0 => format!("{name}={value}"),
            1 => value.to_owned(),
            2 => format!("{value}=="),
            3 => format!("{name}%3D{value}"),
            4 => format!("{{\"{name}\":\"{value}\"}}"),
            5 => format!("%7B%22{name}%22%3A%22{value}%22%7D"),
            6 => format!("{name}={name}={value}"),
            _ => format!("{name}%3D{value}={value}"),
        }
    }

    proptest! {
        #[test]
        fn no_value_reaches_the_record(
            // Names and values from alphabets apart, so that a value found is a value shown.
            parts in prop::collection::vec(
                (0_u8..8, "[a-m]{1,8}", "[Q-Z]{4,12}", prop::bool::ANY), 1..12),
            at in 0_u8..4,
        ) {
            let mut list = String::new();
            for (form, name, value, semicolon) in &parts {
                if !list.is_empty() {
                    list.push(if *semicolon { ';' } else { '&' });
                }
                list.push_str(&written(*form, name, value));
            }
            let first = &parts[0].2;
            let target = match at {
                0 => format!("/p?{list}"),
                1 => format!("/p;{list}/q"),
                2 => format!("/p;{list}?{list}"),
                _ => format!("http://{first}:{first}@h/p?{list}"),
            };
            let s = sighting("key", &asking_for(&target)).expect("a miss");
            let kept = serde_json::to_string(&s.request).expect("json");
            for (_, _, value, _) in &parts {
                prop_assert!(!kept.contains(value.as_str()), "{value} of {target} in {kept}");
            }
        }

        #[test]
        fn any_path_and_query_give_a_bounded_shape(path in ".{0,600}", query in ".{0,600}") {
            let p = normalise_path(&path);
            prop_assert!(p.chars().count() <= (MAX_SEGMENTS + 2) * (MAX_SEGMENT + 1) * 10);
            let n = query_names(&query);
            prop_assert!(n.len() <= MAX_NAMES + 1);
            let m = masked_target(&format!("{path}?{query}"));
            let _ = printable(&m, MAX_TARGET);
            prop_assert!(printable(&m, MAX_TARGET).chars().count() <= MAX_TARGET);
        }

        #[test]
        fn a_number_in_a_segment_does_not_change_the_shape(a in 0_u64.., b in 0_u64.., v in ".{0,40}", w in ".{0,40}") {
            prop_assert_eq!(
                normalise_path(&format!("/users/{a}/x")),
                normalise_path(&format!("/users/{b}/x"))
            );
            let value = |v: &str| v.replace(['&', '#'], "");
            prop_assert_eq!(
                query_names(&format!("id={}", value(&v))),
                query_names(&format!("id={}", value(&w)))
            );
        }
    }
}
