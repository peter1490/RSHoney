//! The HTTP request as the runtime sees it, and bounded parsers over it.

use std::sync::OnceLock;

use base64::Engine as _;
use bytes::Bytes;
use serde::{Deserialize, Serialize};

use crate::spec::{CanonicalSpec, CanonicalStep, NormaliseSpec};

/// The anomaly of a view whose bytes the engine could not delimit as a request.
pub const UNPARSEABLE: &str = "unparseable";
/// Longest method token taken from such bytes.
const MAX_TOKEN_METHOD: usize = 32;
/// Longest target token taken from them.
const MAX_TOKEN_TARGET: usize = 1024;
/// Most engine anomalies carried into their view.
const MAX_UNPARSEABLE_ANOMALIES: usize = 64;

/// The one spelling of an anomaly in a request view, and so in `anomaly` conditions: the
/// engine's serde tag (`kind`, or `cause` for why bytes could not be delimited), or the
/// name of a unit variant, in kebab case (`bare_lf` is `bare-lf`).
pub fn anomaly_name<T: Serialize>(anomaly: &T) -> String {
    let tag = match serde_json::to_value(anomaly) {
        Ok(serde_json::Value::String(s)) => Some(s),
        Ok(serde_json::Value::Object(m)) => ["kind", "cause", "type"]
            .iter()
            .find_map(|k| m.get(*k).and_then(serde_json::Value::as_str))
            .map(str::to_owned)
            .or_else(|| m.keys().next().cloned()),
        _ => None,
    };
    tag.map_or_else(|| "unknown".to_owned(), |t| t.replace('_', "-"))
}

/// A parsed HTTP request, raw bytes preserved. Built by the HTTP engine (or the farm).
///
/// Nothing here is trusted: names, values and the body may be arbitrary bytes.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpRequestView {
    /// Method token, as sent.
    #[serde(with = "crate::lit::bytes_serde")]
    pub method: Bytes,
    /// Request-target, as sent.
    #[serde(with = "crate::lit::bytes_serde")]
    pub target: Bytes,
    /// HTTP version token, as sent (for example `HTTP/1.1`).
    #[serde(with = "crate::lit::bytes_serde")]
    pub version: Bytes,
    /// Header lines in arrival order, name casing preserved.
    #[serde(with = "crate::lit::bytes_serde::pairs")]
    pub headers: Vec<(Bytes, Bytes)>,
    /// The body bytes the engine read (possibly a prefix).
    #[serde(with = "crate::lit::bytes_serde")]
    pub body: Bytes,
    /// Total body length declared or observed (may exceed `body.len()`).
    pub body_length: u64,
    /// Parser anomalies reported by the engine (`bare-lf`, `duplicate-host`, …).
    pub anomalies: Vec<String>,
}

impl HttpRequestView {
    /// A request with `HTTP/1.1`, no headers and no body.
    pub fn new(method: impl Into<Bytes>, target: impl Into<Bytes>) -> Self {
        Self {
            method: method.into(),
            target: target.into(),
            version: Bytes::from_static(b"HTTP/1.1"),
            ..Default::default()
        }
    }

    /// Sets the version token.
    pub fn with_version(mut self, version: impl Into<Bytes>) -> Self {
        self.version = version.into();
        self
    }

    /// Appends a header line.
    pub fn with_header(mut self, name: impl Into<Bytes>, value: impl Into<Bytes>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    /// Sets the body and its length.
    pub fn with_body(mut self, body: impl Into<Bytes>) -> Self {
        self.body = body.into();
        self.body_length = u64::try_from(self.body.len()).unwrap_or(u64::MAX);
        self
    }

    /// Adds an anomaly.
    pub fn with_anomaly(mut self, anomaly: impl Into<String>) -> Self {
        self.anomalies.push(anomaly.into());
        self
    }

    /// Whether this is the view of an HTTP/2 request. An HTTP/1 request line that names
    /// `HTTP/2` is not one: the engine reports its version as an anomaly.
    pub fn is_http2(&self) -> bool {
        self.version.as_ref() == b"HTTP/2"
            && !self.anomalies.iter().any(|a| {
                matches!(
                    a.as_str(),
                    UNPARSEABLE | "bad-version" | "non-canonical-version"
                )
            })
    }

    /// The view of bytes an HTTP/1 engine could not delimit as a request: the first two
    /// tokens of the first line as method and target, no version, header or body, and the
    /// anomalies `unparseable`, the cause, then the engine's own. Profile bundles are
    /// compiled against this shape.
    ///
    /// `cause` and `anomalies` are the engine's serde values ([`anomaly_name`]).
    pub fn unparseable<C: Serialize, A: Serialize>(
        raw: &Bytes,
        cause: &C,
        anomalies: &[A],
    ) -> Self {
        let line = raw
            .iter()
            .position(|&b| b == b'\n' || b == b'\r')
            .and_then(|end| raw.get(..end))
            .unwrap_or(raw);
        let blank = |b: &u8| *b == b' ' || *b == b'\t';
        let method_end = line
            .iter()
            .position(blank)
            .unwrap_or(line.len())
            .min(MAX_TOKEN_METHOD);
        let mut at = method_end;
        while line.get(at).is_some_and(blank) {
            at = at.saturating_add(1);
        }
        let rest = line.get(at..).unwrap_or_default();
        let target_len = rest
            .iter()
            .position(blank)
            .unwrap_or(rest.len())
            .min(MAX_TOKEN_TARGET);
        let mut names = vec![UNPARSEABLE.to_owned(), anomaly_name(cause)];
        for a in anomalies.iter().take(MAX_UNPARSEABLE_ANOMALIES) {
            let name = anomaly_name(a);
            if !names.contains(&name) {
                names.push(name);
            }
        }
        Self {
            method: raw.slice(..method_end),
            target: Bytes::copy_from_slice(rest.get(..target_len).unwrap_or_default()),
            anomalies: names,
            ..Self::default()
        }
    }

    /// The view of an HTTP/2 (or HTTP/3) request, from its decoded field list in arrival
    /// order, pseudo-header fields included. Names are kept as received.
    ///
    /// * `:method` becomes `method`; `:path` becomes `target` (for a `CONNECT` without
    ///   `:path`, `:authority` does);
    /// * `:authority` becomes a `host` header placed first, unless a `host` field is present;
    /// * several `cookie` fields are joined with `; ` into the first (RFC 9113 §8.2.3);
    /// * `version` is `HTTP/2` (change it with [`HttpRequestView::with_version`]);
    /// * deviations from RFC 9113 §8.3 are anomalies: `h2-missing-method`,
    ///   `h2-missing-path`, `h2-missing-scheme`, `h2-duplicate-pseudo`,
    ///   `h2-pseudo-after-regular`, `h2-unknown-pseudo`, `h2-uppercase-name`,
    ///   `h2-connection-header`, `h2-te-not-trailers`, `h2-host-authority-mismatch`.
    pub fn from_h2(fields: &[(Bytes, Bytes)], body: Bytes, body_length: u64) -> Self {
        let mut anomalies: Vec<String> = Vec::new();
        let mut note = |a: &str| {
            if !anomalies.iter().any(|x| x == a) {
                anomalies.push(a.to_owned());
            }
        };
        let mut method: Option<Bytes> = None;
        let mut path: Option<Bytes> = None;
        let mut authority: Option<Bytes> = None;
        let mut scheme = false;
        let mut regular_seen = false;
        let mut headers: Vec<(Bytes, Bytes)> = Vec::with_capacity(fields.len());
        // Where the joined cookie stands, and its value once there is more than one field: built
        // once, so that the work grows with what was sent and not with the square of it.
        let mut cookie_at: Option<usize> = None;
        let mut cookies: Vec<u8> = Vec::new();
        for (name, value) in fields {
            if let Some(pseudo) = name.strip_prefix(b":") {
                if regular_seen {
                    note("h2-pseudo-after-regular");
                }
                let slot = match pseudo {
                    b"method" => Some(&mut method),
                    b"path" => Some(&mut path),
                    b"authority" => Some(&mut authority),
                    b"scheme" => {
                        if scheme {
                            note("h2-duplicate-pseudo");
                        }
                        scheme = true;
                        None
                    }
                    b"protocol" => None,
                    _ => {
                        note("h2-unknown-pseudo");
                        None
                    }
                };
                if let Some(slot) = slot {
                    if slot.is_some() {
                        note("h2-duplicate-pseudo");
                    } else {
                        *slot = Some(value.clone());
                    }
                }
                continue;
            }
            regular_seen = true;
            if name.iter().any(u8::is_ascii_uppercase) {
                note("h2-uppercase-name");
            }
            let lower = name.to_ascii_lowercase();
            match lower.as_slice() {
                b"connection" | b"keep-alive" | b"proxy-connection" | b"transfer-encoding"
                | b"upgrade" => note("h2-connection-header"),
                b"te" if !value.eq_ignore_ascii_case(b"trailers") => note("h2-te-not-trailers"),
                _ => {}
            }
            if lower == b"cookie" {
                if let Some(at) = cookie_at {
                    if cookies.is_empty()
                        && let Some((_, first)) = headers.get(at)
                    {
                        cookies.extend_from_slice(first);
                    }
                    cookies.extend_from_slice(b"; ");
                    cookies.extend_from_slice(value);
                    continue;
                }
                cookie_at = Some(headers.len());
            }
            headers.push((name.clone(), value.clone()));
        }
        if !cookies.is_empty()
            && let Some((_, v)) = cookie_at.and_then(|at| headers.get_mut(at))
        {
            *v = Bytes::from(cookies);
        }
        let connect = method.as_deref() == Some(b"CONNECT");
        if method.is_none() {
            note("h2-missing-method");
        }
        if !connect && path.is_none() {
            note("h2-missing-path");
        }
        if !connect && !scheme {
            note("h2-missing-scheme");
        }
        let host = headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(b"host"))
            .map(|(_, v)| v.clone());
        match (&authority, host) {
            (Some(a), None) => headers.insert(0, (Bytes::from_static(b"host"), a.clone())),
            (Some(a), Some(h)) if *a != h => note("h2-host-authority-mismatch"),
            _ => {}
        }
        let target = match (path, connect) {
            (Some(p), _) => p,
            (None, true) => authority.unwrap_or_default(),
            (None, false) => Bytes::new(),
        };
        Self {
            method: method.unwrap_or_default(),
            target,
            version: Bytes::from_static(b"HTTP/2"),
            headers,
            body,
            body_length,
            anomalies,
        }
    }
}

/// Splits a request-target into path and query.
///
/// For absolute-form (`http://host/p?q`) the path starts after the authority.
pub(crate) fn split_target(target: &[u8]) -> (&[u8], Option<&[u8]>) {
    let mut rest = target;
    for scheme in [&b"http://"[..], b"https://"] {
        if rest.len() >= scheme.len() && rest[..scheme.len()].eq_ignore_ascii_case(scheme) {
            let after = &rest[scheme.len()..];
            let end = after
                .iter()
                .position(|&c| c == b'/' || c == b'?')
                .unwrap_or(after.len());
            rest = &after[end..];
            break;
        }
    }
    match rest.iter().position(|&c| c == b'?') {
        Some(q) => (&rest[..q], Some(&rest[q + 1..])),
        None => (rest, None),
    }
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn is_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

fn percent_decode(input: &[u8], only_unreserved: bool, plus_as_space: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while let Some(&b) = input.get(i) {
        if b == b'%' {
            if let (Some(&h), Some(&l)) = (input.get(i + 1), input.get(i + 2))
                && let (Some(h), Some(l)) = (hex_val(h), hex_val(l))
            {
                let v = (h << 4) | l;
                if !only_unreserved || is_unreserved(v) {
                    out.push(v);
                    i += 3;
                    continue;
                }
            }
            out.push(b);
        } else if b == b'+' && plus_as_space {
            out.push(b' ');
        } else {
            out.push(b);
        }
        i += 1;
    }
    out
}

fn uppercase_percent(input: &[u8]) -> Vec<u8> {
    let mut out = input.to_vec();
    let mut i = 0;
    while i + 2 < out.len() {
        if out[i] == b'%' && hex_val(out[i + 1]).is_some() && hex_val(out[i + 2]).is_some() {
            out[i + 1] = out[i + 1].to_ascii_uppercase();
            out[i + 2] = out[i + 2].to_ascii_uppercase();
            i += 3;
        } else {
            i += 1;
        }
    }
    out
}

/// RFC 3986 §5.2.4 `remove_dot_segments`.
fn remove_dot_segments(input: &[u8]) -> Vec<u8> {
    let mut inp: &[u8] = input;
    let mut out: Vec<u8> = Vec::with_capacity(input.len());
    while !inp.is_empty() {
        if inp.starts_with(b"../") {
            inp = &inp[3..];
        } else if inp.starts_with(b"./") || inp.starts_with(b"/./") {
            inp = &inp[2..];
        } else if inp == b"/." {
            inp = b"/";
        } else if inp.starts_with(b"/../") || inp == b"/.." {
            inp = if inp.len() == 3 { b"/" } else { &inp[3..] };
            match out.iter().rposition(|&c| c == b'/') {
                Some(p) => out.truncate(p),
                None => out.clear(),
            }
        } else if inp == b"." || inp == b".." {
            inp = b"";
        } else {
            let start = usize::from(inp.first() == Some(&b'/'));
            let end = inp
                .get(start..)
                .and_then(|r| r.iter().position(|&c| c == b'/'))
                .map_or(inp.len(), |p| p + start);
            out.extend_from_slice(&inp[..end]);
            inp = &inp[end..];
        }
    }
    out
}

fn merge_slashes(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    for &b in input {
        if b == b'/' && out.last() == Some(&b'/') {
            continue;
        }
        out.push(b);
    }
    out
}

/// Applies normalisation steps in order.
pub(crate) fn normalise(steps: &[NormaliseSpec], input: &[u8]) -> Vec<u8> {
    let mut cur = input.to_vec();
    for s in steps {
        cur = match s {
            NormaliseSpec::PercentDecodeUnreserved => percent_decode(&cur, true, false),
            NormaliseSpec::PercentDecode => percent_decode(&cur, false, false),
            NormaliseSpec::UppercasePercent => uppercase_percent(&cur),
            NormaliseSpec::DotSegments => remove_dot_segments(&cur),
            NormaliseSpec::MergeSlashes => merge_slashes(&cur),
            NormaliseSpec::BackslashToSlash => cur
                .iter()
                .map(|&b| if b == b'\\' { b'/' } else { b })
                .collect(),
            NormaliseSpec::Lowercase => cur.to_ascii_lowercase(),
        };
    }
    cur
}

/// The path of `path` after every step of `steps`, or `None` when the steps refuse it: a
/// malformed percent escape, a decoded control character, `?`, `#` or `%`, or dot segments
/// that climb above the root. A refused spelling is never treated as another one.
fn canonical_path(steps: &[CanonicalStep], path: &[u8]) -> Option<Vec<u8>> {
    let mut cur = path.to_vec();
    for s in steps {
        cur = match s {
            CanonicalStep::PercentDecodeUnreserved => {
                well_formed_escapes(&cur)?;
                percent_decode(&cur, true, false)
            }
            CanonicalStep::PercentDecode => {
                well_formed_escapes(&cur)?;
                let out = percent_decode(&cur, false, false);
                // A decoded `%` would read as an escape where the target is looked up.
                if out
                    .iter()
                    .any(|&b| b < 0x20 || b == 0x7f || b == b'?' || b == b'#' || b == b'%')
                {
                    return None;
                }
                out
            }
            CanonicalStep::MergeSlashes => merge_slashes(&cur),
            CanonicalStep::DotSegments => {
                if climbs_above_root(&cur) {
                    return None;
                }
                remove_dot_segments(&cur)
            }
            CanonicalStep::BackslashToSlash => cur
                .iter()
                .map(|&b| if b == b'\\' { b'/' } else { b })
                .collect(),
            CanonicalStep::Lowercase => cur.to_ascii_lowercase(),
            CanonicalStep::TrailingSlash => {
                let mut out = cur;
                if out.len() > 1 && out.last() == Some(&b'/') {
                    out.pop();
                }
                out
            }
        };
    }
    cur.starts_with(b"/").then_some(cur)
}

fn well_formed_escapes(path: &[u8]) -> Option<()> {
    let mut rest = path;
    while let Some(at) = rest.iter().position(|&b| b == b'%') {
        let digits = rest.get(at.saturating_add(1)..at.saturating_add(3))?;
        if !digits.iter().all(|&d| hex_val(d).is_some()) {
            return None;
        }
        rest = rest.get(at.saturating_add(3)..).unwrap_or(&[]);
    }
    Some(())
}

/// Whether a `..` segment of an absolute path has no segment to remove.
fn climbs_above_root(path: &[u8]) -> bool {
    let mut depth = 0usize;
    for seg in path.split(|&b| b == b'/') {
        match seg {
            // The empty segment before the leading slash, and repeated slashes.
            b"" | b"." => {}
            b".." => match depth.checked_sub(1) {
                Some(d) => depth = d,
                None => return true,
            },
            _ => depth = depth.saturating_add(1),
        }
    }
    false
}

/// A `Host` value without its port: `a.example:8080` is `a.example`, `[::1]:80` is `[::1]`. A
/// value with no port is returned as it is. This is what `req.host_name` renders.
pub fn host_name(value: &[u8]) -> &[u8] {
    let after = value
        .iter()
        .rposition(|&b| b == b':')
        .unwrap_or(value.len());
    let port = value.get(after.saturating_add(1)..).unwrap_or_default();
    let bracketed_after = value.iter().rposition(|&b| b == b']');
    // A colon inside `[..]` is part of the address.
    if bracketed_after.is_some_and(|b| b > after) || !port.iter().all(u8::is_ascii_digit) {
        return value;
    }
    value.get(..after).unwrap_or(value)
}

/// The target that `spec` treats `target` as, when that is another one: what the profile looks
/// up when no route answers the request as it was spelled. `None` when nothing changes or the
/// steps refuse the spelling. The query is kept as it was sent.
pub fn canonical_target(spec: &CanonicalSpec, target: &[u8]) -> Option<Vec<u8>> {
    if spec.is_empty() {
        return None;
    }
    let absolute = [&b"http://"[..], b"https://"].iter().any(|s| {
        target
            .get(..s.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(s))
    });
    if absolute && !spec.absolute_form {
        return None;
    }
    let (path, query) = split_target(target);
    let path: &[u8] = if absolute && path.is_empty() {
        b"/"
    } else {
        path
    };
    if !path.starts_with(b"/") {
        return None;
    }
    let mut out = canonical_path(&spec.path, path)?;
    if let Some(q) = query {
        out.push(b'?');
        out.extend_from_slice(q);
    }
    (out != target).then_some(out)
}

/// Parses `a=b&c=d` (form or query), decoding `%XX` and `+`. At most `max` pairs.
pub(crate) fn parse_urlencoded(input: &[u8], max: usize) -> Vec<(Vec<u8>, Vec<u8>)> {
    input
        .split(|&b| b == b'&')
        .filter(|p| !p.is_empty())
        .take(max)
        .map(|pair| {
            let (k, v) = match pair.iter().position(|&b| b == b'=') {
                Some(eq) => (&pair[..eq], &pair[eq + 1..]),
                None => (pair, &b""[..]),
            };
            (
                percent_decode(k, false, true),
                percent_decode(v, false, true),
            )
        })
        .collect()
}

/// The first position of `needle` in `hay`.
fn position(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Text of the first leaf element called `name` in `body`: one of that name that holds another
/// element is passed over. One pass over the body.
pub(crate) fn element_text<'b>(body: &'b [u8], name: &[u8]) -> Option<&'b [u8]> {
    let open = [b"<", name, b">"].concat();
    let close = [b"</", name, b">"].concat();
    let mut rest = body;
    loop {
        let start = position(rest, &open)?.checked_add(open.len())?;
        rest = rest.get(start..)?;
        let end = rest.iter().position(|&c| c == b'<')?;
        if rest.get(end..)?.starts_with(&close) {
            return rest.get(..end);
        }
    }
}

/// Parses `Cookie` header values (`a=b; c=d`). Values are kept raw. At most `max` pairs.
pub(crate) fn parse_cookies<'a>(
    values: impl Iterator<Item = &'a [u8]>,
    max: usize,
) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut out = Vec::new();
    for v in values {
        for part in v.split(|&b| b == b';') {
            if out.len() >= max {
                return out;
            }
            let part = part.trim_ascii();
            if part.is_empty() {
                continue;
            }
            match part.iter().position(|&b| b == b'=') {
                Some(eq) => out.push((
                    part[..eq].trim_ascii().to_vec(),
                    part[eq + 1..].trim_ascii().to_vec(),
                )),
                None => out.push((part.to_vec(), Vec::new())),
            }
        }
    }
    out
}

/// Decodes `Authorization: Basic …` into (user, password).
pub(crate) fn parse_basic(value: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let value = value.trim_ascii();
    if value.len() < 6 || !value[..6].eq_ignore_ascii_case(b"basic ") {
        return None;
    }
    let token = value[6..].trim_ascii();
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(token)
        .ok()?;
    let colon = decoded.iter().position(|&b| b == b':')?;
    Some((decoded[..colon].to_vec(), decoded[colon + 1..].to_vec()))
}

/// Pre-computed and lazily parsed parts of a request.
pub(crate) struct RequestParts<'a> {
    pub view: &'a HttpRequestView,
    pub path: &'a [u8],
    pub query: Option<&'a [u8]>,
    /// Lower-cased header names (at most `max_headers`).
    pub names_lc: Vec<Vec<u8>>,
    /// Body prefix visible to matchers.
    pub body: &'a [u8],
    max_fields: usize,
    query_params: OnceLock<Vec<(Vec<u8>, Vec<u8>)>>,
    form: OnceLock<Vec<(Vec<u8>, Vec<u8>)>>,
    cookies: OnceLock<Vec<(Vec<u8>, Vec<u8>)>>,
    json: OnceLock<Option<serde_json::Map<String, serde_json::Value>>>,
}

impl<'a> RequestParts<'a> {
    pub(crate) fn new(
        view: &'a HttpRequestView,
        max_headers: usize,
        max_body: usize,
        max_fields: usize,
    ) -> Self {
        let (path, query) = split_target(&view.target);
        let names_lc = view
            .headers
            .iter()
            .take(max_headers)
            .map(|(n, _)| n.to_ascii_lowercase())
            .collect();
        let body = &view.body[..view.body.len().min(max_body)];
        Self {
            view,
            path,
            query,
            names_lc,
            body,
            max_fields,
            query_params: OnceLock::new(),
            form: OnceLock::new(),
            cookies: OnceLock::new(),
            json: OnceLock::new(),
        }
    }

    /// Header lines considered (bounded).
    pub(crate) fn headers(&self) -> impl Iterator<Item = (&'a [u8], &'a [u8], &[u8])> + '_ {
        self.view
            .headers
            .iter()
            .zip(self.names_lc.iter())
            .map(|((n, v), lc)| (n.as_ref(), v.as_ref(), lc.as_slice()))
    }

    /// Values of headers whose lower-cased name is `lc_name`.
    pub(crate) fn header_values<'s>(
        &'s self,
        lc_name: &'s [u8],
    ) -> impl Iterator<Item = &'a [u8]> + 's {
        self.headers()
            .filter(move |(_, _, lc)| *lc == lc_name)
            .map(|(_, v, _)| v)
    }

    /// First value of a header.
    pub(crate) fn header(&self, lc_name: &[u8]) -> Option<&'a [u8]> {
        self.header_values(lc_name).next()
    }

    pub(crate) fn query_params(&self) -> &[(Vec<u8>, Vec<u8>)] {
        self.query_params
            .get_or_init(|| parse_urlencoded(self.query.unwrap_or(b""), self.max_fields))
    }

    pub(crate) fn form(&self) -> &[(Vec<u8>, Vec<u8>)] {
        self.form
            .get_or_init(|| parse_urlencoded(self.body, self.max_fields))
    }

    pub(crate) fn cookies(&self) -> &[(Vec<u8>, Vec<u8>)] {
        self.cookies
            .get_or_init(|| parse_cookies(self.header_values(b"cookie"), self.max_fields))
    }

    /// Text of the first `<name>…</name>` element of the body that holds no element, as it
    /// was sent (entity references are not resolved). `None` without one.
    pub(crate) fn xml_text(&self, name: &[u8]) -> Option<&'a [u8]> {
        element_text(self.body, name)
    }

    /// Top-level string (or scalar) member of a JSON object body.
    pub(crate) fn json_member(&self, name: &str) -> Option<Vec<u8>> {
        let obj = self
            .json
            .get_or_init(
                || match serde_json::from_slice::<serde_json::Value>(self.body) {
                    Ok(serde_json::Value::Object(m)) => Some(m),
                    _ => None,
                },
            )
            .as_ref()?;
        crate::template::scalar_bytes(obj.get(name)?)
    }

    pub(crate) fn field<'s>(list: &'s [(Vec<u8>, Vec<u8>)], name: &[u8]) -> Option<&'s [u8]> {
        list.iter()
            .find(|(k, _)| k.as_slice() == name)
            .map(|(_, v)| v.as_slice())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookie_fields_of_an_http2_request_are_joined_in_order() {
        let field = |n: &str, v: &str| {
            (
                Bytes::copy_from_slice(n.as_bytes()),
                Bytes::copy_from_slice(v.as_bytes()),
            )
        };
        let joined = |values: &[&str]| {
            let mut fields = vec![field(":method", "GET"), field(":path", "/")];
            for v in values {
                fields.push(field("cookie", v));
                fields.push(field("x-between", "1"));
            }
            let view = HttpRequestView::from_h2(&fields, Bytes::new(), 0);
            let cookies: Vec<Bytes> = view
                .headers
                .iter()
                .filter(|(n, _)| n.as_ref() == b"cookie")
                .map(|(_, v)| v.clone())
                .collect();
            assert!(cookies.len() <= 1);
            cookies.into_iter().next()
        };
        assert_eq!(joined(&[]), None);
        assert_eq!(joined(&["a=1"]).as_deref(), Some(&b"a=1"[..]));
        assert_eq!(
            joined(&["a=1", "b=2", "c=3"]).as_deref(),
            Some(&b"a=1; b=2; c=3"[..])
        );
        assert_eq!(joined(&["", "", "c"]).as_deref(), Some(&b"; ; c"[..]));
        // Many fields cost what they hold: joined one by one, these are 20 GB of copies.
        let many = vec!["0123456789"; 60_000];
        assert_eq!(joined(&many).map(|v| v.len()), Some(60_000 * 12 - 2));
    }

    #[test]
    fn a_host_without_its_port() {
        for (host, name) in [
            ("a.example", "a.example"),
            ("a.example:8080", "a.example"),
            ("a.example:", "a.example"),
            ("192.0.2.1:80", "192.0.2.1"),
            ("[::1]", "[::1]"),
            ("[::1]:80", "[::1]"),
            ("a.example:abc", "a.example:abc"),
            (":80", ""),
            ("", ""),
        ] {
            assert_eq!(host_name(host.as_bytes()), name.as_bytes(), "{host}");
        }
    }

    #[test]
    fn an_element_is_the_first_leaf_of_its_name() {
        for (body, want) in [
            ("<r><name>a</name><name>b</name></r>", Some("a")),
            (
                "<r><name><first>q</first></name><name>v</name></r>",
                Some("v"),
            ),
            ("<name><name>inner</name></name>", Some("inner")),
            ("<r><name></name></r>", Some("")),
            ("<name><first>q</first></name>", None),
            ("<name>unclosed", None),
            ("<name>a</other>", None),
            ("", None),
        ] {
            assert_eq!(
                element_text(body.as_bytes(), b"name"),
                want.map(str::as_bytes),
                "{body}"
            );
        }
        // Many openings that lead nowhere, at the size of an inspected body.
        let hostile = "<name><x>".repeat(8192);
        assert_eq!(element_text(hostile.as_bytes(), b"name"), None);
    }

    #[test]
    fn target_split() {
        assert_eq!(split_target(b"/a/b?x=1"), (&b"/a/b"[..], Some(&b"x=1"[..])));
        assert_eq!(split_target(b"/a"), (&b"/a"[..], None));
        assert_eq!(
            split_target(b"HTTP://h:80/p?q"),
            (&b"/p"[..], Some(&b"q"[..]))
        );
        assert_eq!(split_target(b"http://h"), (&b""[..], None));
        assert_eq!(split_target(b"*"), (&b"*"[..], None));
    }

    #[test]
    fn normalisation() {
        use NormaliseSpec::*;
        assert_eq!(normalise(&[DotSegments], b"/a/b/../c/./d"), b"/a/c/d");
        assert_eq!(normalise(&[DotSegments], b"/../../x"), b"/x");
        assert_eq!(
            normalise(&[PercentDecodeUnreserved], b"/%41%2F%7e"),
            b"/A%2F~"
        );
        assert_eq!(normalise(&[PercentDecode], b"/%41%2F%zz%"), b"/A/%zz%");
        assert_eq!(normalise(&[UppercasePercent], b"%2f%zz"), b"%2F%zz");
        assert_eq!(normalise(&[MergeSlashes, Lowercase], b"//A///B"), b"/a/b");
        assert_eq!(normalise(&[BackslashToSlash], b"\\a\\b"), b"/a/b");
    }

    #[test]
    fn fields() {
        let q = parse_urlencoded(b"a=1&b=%41+B&c&&d=", 10);
        assert_eq!(
            q,
            vec![
                (b"a".to_vec(), b"1".to_vec()),
                (b"b".to_vec(), b"A B".to_vec()),
                (b"c".to_vec(), vec![]),
                (b"d".to_vec(), vec![])
            ]
        );
        assert_eq!(parse_urlencoded(b"a=1&b=2&c=3", 2).len(), 2);
        let c = parse_cookies([&b"a=1; b = 2;c"[..], b"d=4"].into_iter(), 10);
        assert_eq!(c.len(), 4);
        assert_eq!(c[1], (b"b".to_vec(), b"2".to_vec()));
        assert_eq!(
            parse_basic(b"Basic YWRtaW46cDpzcw=="),
            Some((b"admin".to_vec(), b"p:ss".to_vec()))
        );
        assert_eq!(parse_basic(b"Bearer x"), None);
    }
}
