//! Observation fields that conditions can refer to, and their extraction.
//!
//! A field yields zero or more values; a condition on a field holds when any value matches.

use std::borrow::Cow;
use std::collections::BTreeSet;

use rsh_base::CapturedSecret;

use crate::body::{self, Params, Problems, Sink};
use crate::limits::Limits;
use crate::observation::{HttpObservation, Observation};
use crate::transform::{Val, url_decode};

/// A field of an [`Observation`], as named in rule files.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Field {
    /// `protocol`
    Protocol,
    /// `http.method`
    HttpMethod,
    /// `http.target`: raw request target.
    HttpTarget,
    /// `http.path`: raw path (target before `?`) then the caller's decoded variants.
    HttpPath,
    /// `http.query`: raw query (after `?`) then the caller's decoded variants.
    HttpQuery,
    /// `http.header.<name>`: values of a header, name compared case-insensitively.
    HttpHeader(String),
    /// `http.header_names`: every header name, original casing, in order.
    HttpHeaderNames,
    /// `http.header_values`: every header value.
    HttpHeaderValues,
    /// `http.header_order`: one value, the header names joined by `,`, original casing.
    HttpHeaderOrder,
    /// `http.param.<name>`: values of a query or form parameter (form-decoded once).
    HttpParam(String),
    /// `http.args`: every query and form parameter value (form-decoded once).
    HttpArgs,
    /// `http.params_incomplete`: why `http.param.*` and `http.args` may not show all that a
    /// server would see: `limit`, `body_limit`, `malformed`, `irregular`, `value_cut`. No
    /// value when they do.
    HttpParamsIncomplete,
    /// `http.body`: the body prefix.
    HttpBody,
    /// `http.body_len`: full body length (number), else the prefix length.
    HttpBodyLen,
    /// `http.body_sha256`
    HttpBodySha256,
    /// `http.status`: response status (number).
    HttpStatus,
    /// `http.version`
    HttpVersion,
    /// `command`: each command line.
    Command,
    /// `banner`: each client banner.
    Banner,
    /// `credential.username`
    CredUsername,
    /// `credential.password`: plaintext passwords only.
    CredPassword,
    /// `credential.mechanism`
    CredMechanism,
    /// `credential.domain`
    CredDomain,
    /// `payload`: raw payload bytes.
    Payload,
    /// `payload_len` (number).
    PayloadLen,
    /// `conn.src_ip`
    ConnSrcIp,
    /// `conn.src_port` (number).
    ConnSrcPort,
    /// `conn.dst_ip`
    ConnDstIp,
    /// `conn.dst_port` (number).
    ConnDstPort,
    /// `conn.transport`
    ConnTransport,
    /// `conn.tls`: `true` or `false`.
    ConnTls,
    /// `conn.sni`
    ConnSni,
    /// `conn.alpn`
    ConnAlpn,
    /// `fingerprint.<name>`
    Fingerprint(String),
    /// `decoy.product`
    DecoyProduct,
    /// `decoy.version`
    DecoyVersion,
    /// `decoy.persona`
    DecoyPersona,
    /// `annotation.pack`
    AnnotationPack,
    /// `annotation.route`
    AnnotationRoute,
    /// `annotation.stage`
    AnnotationStage,
}

/// Field names accepted in rule files (`<name>` is free text).
pub const FIELD_NAMES: &[&str] = &[
    "protocol",
    "http.method",
    "http.target",
    "http.path",
    "http.query",
    "http.header.<name>",
    "http.header_names",
    "http.header_values",
    "http.header_order",
    "http.param.<name>",
    "http.args",
    "http.params_incomplete",
    "http.body",
    "http.body_len",
    "http.body_sha256",
    "http.status",
    "http.version",
    "command",
    "banner",
    "credential.username",
    "credential.password",
    "credential.mechanism",
    "credential.domain",
    "payload",
    "payload_len",
    "conn.src_ip",
    "conn.src_port",
    "conn.dst_ip",
    "conn.dst_port",
    "conn.transport",
    "conn.tls",
    "conn.sni",
    "conn.alpn",
    "fingerprint.<name>",
    "decoy.product",
    "decoy.version",
    "decoy.persona",
    "annotation.pack",
    "annotation.route",
    "annotation.stage",
];

impl Field {
    /// Parses a rule-file field name.
    pub fn parse(name: &str) -> Result<Field, String> {
        let param = |prefix: &str| -> Option<Result<String, String>> {
            let rest = name.strip_prefix(prefix)?;
            if rest.is_empty() {
                Some(Err(format!("field `{name}` needs a name after `{prefix}`")))
            } else {
                Some(Ok(rest.to_owned()))
            }
        };
        if let Some(r) = param("http.header.") {
            return r.map(|n| Field::HttpHeader(n.to_ascii_lowercase()));
        }
        if let Some(r) = param("http.param.") {
            return r.map(Field::HttpParam);
        }
        if let Some(r) = param("fingerprint.") {
            return r.map(Field::Fingerprint);
        }
        Ok(match name {
            "protocol" => Field::Protocol,
            "http.method" => Field::HttpMethod,
            "http.target" => Field::HttpTarget,
            "http.path" => Field::HttpPath,
            "http.query" => Field::HttpQuery,
            "http.header_names" => Field::HttpHeaderNames,
            "http.header_values" => Field::HttpHeaderValues,
            "http.header_order" => Field::HttpHeaderOrder,
            "http.args" => Field::HttpArgs,
            "http.params_incomplete" => Field::HttpParamsIncomplete,
            "http.body" => Field::HttpBody,
            "http.body_len" => Field::HttpBodyLen,
            "http.body_sha256" => Field::HttpBodySha256,
            "http.status" => Field::HttpStatus,
            "http.version" => Field::HttpVersion,
            "command" => Field::Command,
            "banner" => Field::Banner,
            "credential.username" => Field::CredUsername,
            "credential.password" => Field::CredPassword,
            "credential.mechanism" => Field::CredMechanism,
            "credential.domain" => Field::CredDomain,
            "payload" => Field::Payload,
            "payload_len" => Field::PayloadLen,
            "conn.src_ip" => Field::ConnSrcIp,
            "conn.src_port" => Field::ConnSrcPort,
            "conn.dst_ip" => Field::ConnDstIp,
            "conn.dst_port" => Field::ConnDstPort,
            "conn.transport" => Field::ConnTransport,
            "conn.tls" => Field::ConnTls,
            "conn.sni" => Field::ConnSni,
            "conn.alpn" => Field::ConnAlpn,
            "decoy.product" => Field::DecoyProduct,
            "decoy.version" => Field::DecoyVersion,
            "decoy.persona" => Field::DecoyPersona,
            "annotation.pack" => Field::AnnotationPack,
            "annotation.route" => Field::AnnotationRoute,
            "annotation.stage" => Field::AnnotationStage,
            other => {
                return Err(format!(
                    "unknown field `{other}`, expected one of: {}",
                    FIELD_NAMES.join(", ")
                ));
            }
        })
    }

    /// The rule-file name of this field.
    pub fn name(&self) -> String {
        match self {
            Field::HttpHeader(n) => format!("http.header.{n}"),
            Field::HttpParam(n) => format!("http.param.{n}"),
            Field::Fingerprint(n) => format!("fingerprint.{n}"),
            other => {
                let s = match other {
                    Field::Protocol => "protocol",
                    Field::HttpMethod => "http.method",
                    Field::HttpTarget => "http.target",
                    Field::HttpPath => "http.path",
                    Field::HttpQuery => "http.query",
                    Field::HttpHeaderNames => "http.header_names",
                    Field::HttpHeaderValues => "http.header_values",
                    Field::HttpHeaderOrder => "http.header_order",
                    Field::HttpArgs => "http.args",
                    Field::HttpParamsIncomplete => "http.params_incomplete",
                    Field::HttpBody => "http.body",
                    Field::HttpBodyLen => "http.body_len",
                    Field::HttpBodySha256 => "http.body_sha256",
                    Field::HttpStatus => "http.status",
                    Field::HttpVersion => "http.version",
                    Field::Command => "command",
                    Field::Banner => "banner",
                    Field::CredUsername => "credential.username",
                    Field::CredPassword => "credential.password",
                    Field::CredMechanism => "credential.mechanism",
                    Field::CredDomain => "credential.domain",
                    Field::Payload => "payload",
                    Field::PayloadLen => "payload_len",
                    Field::ConnSrcIp => "conn.src_ip",
                    Field::ConnSrcPort => "conn.src_port",
                    Field::ConnDstIp => "conn.dst_ip",
                    Field::ConnDstPort => "conn.dst_port",
                    Field::ConnTransport => "conn.transport",
                    Field::ConnTls => "conn.tls",
                    Field::ConnSni => "conn.sni",
                    Field::ConnAlpn => "conn.alpn",
                    Field::DecoyProduct => "decoy.product",
                    Field::DecoyVersion => "decoy.version",
                    Field::DecoyPersona => "decoy.persona",
                    Field::AnnotationPack => "annotation.pack",
                    Field::AnnotationRoute => "annotation.route",
                    Field::AnnotationStage => "annotation.stage",
                    Field::HttpHeader(_) | Field::HttpParam(_) | Field::Fingerprint(_) => "",
                };
                s.to_owned()
            }
        }
    }

    /// Extracts the field's values from an observation, bounded by `limits`.
    ///
    /// `parsed` holds the request parameters of this observation once they are needed, so
    /// that a library with many `http.param.<name>` views parses a body only once. Parameter
    /// fields are bounded by `max_params`, not by `max_values_per_field`, which would hide
    /// all but the first ones.
    pub(crate) fn extract<'o>(
        &self,
        obs: &'o Observation,
        limits: &Limits,
        parsed: &mut Option<Parsed>,
    ) -> Vec<Val<'o>> {
        let cap = limits.max_value_len;
        let max = limits.max_values_per_field;
        let b = |s: &'o [u8]| Val::Bytes(Cow::Borrowed(s.get(..s.len().min(cap)).unwrap_or(&[])));
        let o = |v: Vec<u8>| {
            let mut v = v;
            v.truncate(cap);
            Val::Bytes(Cow::Owned(v))
        };
        let http = obs.http.as_ref();
        let mut out: Vec<Val<'o>> = Vec::new();
        match self {
            Field::Protocol => out.push(b(obs.protocol.as_bytes())),
            Field::HttpMethod => out.extend(http.map(|h| b(h.method.as_bytes()))),
            Field::HttpTarget => out.extend(http.map(|h| b(&h.target))),
            Field::HttpPath => {
                if let Some(h) = http {
                    out.push(b(split_target(origin_form(&h.target)).0));
                    out.extend(h.path_variants.iter().map(|p| b(p.as_bytes())));
                }
            }
            Field::HttpQuery => {
                if let Some(h) = http {
                    if let Some(q) = split_target(origin_form(&h.target)).1 {
                        out.push(b(q));
                    }
                    out.extend(h.query_variants.iter().map(|q| b(q.as_bytes())));
                }
            }
            Field::HttpHeader(name) => {
                if let Some(h) = http {
                    out.extend(
                        h.headers
                            .iter()
                            .filter(|x| x.name.eq_ignore_ascii_case(name))
                            .map(|x| b(&x.value)),
                    );
                }
            }
            Field::HttpHeaderNames => {
                if let Some(h) = http {
                    out.extend(h.headers.iter().map(|x| b(x.name.as_bytes())));
                }
            }
            Field::HttpHeaderValues => {
                if let Some(h) = http {
                    out.extend(h.headers.iter().map(|x| b(&x.value)));
                }
            }
            Field::HttpHeaderOrder => {
                if let Some(h) = http {
                    let mut s = Vec::new();
                    for (i, x) in h.headers.iter().enumerate() {
                        if i > 0 {
                            s.push(b',');
                        }
                        s.extend_from_slice(x.name.as_bytes());
                        if s.len() > cap {
                            break;
                        }
                    }
                    out.push(o(s));
                }
            }
            Field::HttpParam(name) => {
                if let Some(h) = http {
                    let all = parsed.get_or_insert_with(|| params(h, limits, &self.wanted()));
                    let named = all.pairs.iter().filter(|(k, _)| k == name.as_bytes());
                    out.extend(named.map(|(_, v)| o(v.clone())));
                }
            }
            Field::HttpArgs => {
                if let Some(h) = http {
                    let all = parsed.get_or_insert_with(|| params(h, limits, &self.wanted()));
                    out.extend(all.pairs.iter().map(|(_, v)| o(v.clone())));
                }
            }
            Field::HttpParamsIncomplete => {
                if let Some(h) = http {
                    let all = parsed.get_or_insert_with(|| params(h, limits, &self.wanted()));
                    out.extend(all.problems.names().map(|n| b(n.as_bytes())));
                }
            }
            Field::HttpBody => out.extend(http.map(|h| b(&h.body_prefix))),
            Field::HttpBodyLen => out.extend(
                http.map(|h| Val::Num(h.body_len.unwrap_or(h.body_prefix.len() as u64) as f64)),
            ),
            Field::HttpBodySha256 => {
                out.extend(
                    http.and_then(|h| h.body_sha256.as_ref())
                        .map(|s| b(s.as_bytes())),
                );
            }
            Field::HttpStatus => {
                out.extend(http.and_then(|h| h.status).map(|s| Val::Num(f64::from(s))));
            }
            Field::HttpVersion => {
                out.extend(
                    http.and_then(|h| h.version.as_ref())
                        .map(|s| b(s.as_bytes())),
                );
            }
            Field::Command => out.extend(obs.commands.iter().map(|c| b(c.as_bytes()))),
            Field::Banner => out.extend(obs.banners.iter().map(|c| b(c.as_bytes()))),
            Field::CredUsername => out.extend(
                obs.credentials
                    .iter()
                    .filter_map(|c| c.username.as_ref())
                    .map(|u| b(u.as_bytes())),
            ),
            Field::CredPassword => {
                out.extend(obs.credentials.iter().filter_map(|c| match &c.secret {
                    CapturedSecret::Plaintext { password } => Some(b(password.as_bytes())),
                    CapturedSecret::PlaintextBytes { password } => Some(b(password)),
                    _ => None,
                }));
            }
            Field::CredMechanism => {
                out.extend(obs.credentials.iter().map(|c| b(c.mechanism.as_bytes())));
            }
            Field::CredDomain => out.extend(
                obs.credentials
                    .iter()
                    .filter_map(|c| c.domain.as_ref())
                    .map(|u| b(u.as_bytes())),
            ),
            Field::Payload => {
                if !obs.payload.is_empty() {
                    out.push(b(&obs.payload));
                }
            }
            Field::PayloadLen => out.push(Val::Num(obs.payload.len() as f64)),
            Field::ConnSrcIp => out.extend(
                obs.connection
                    .src_ip
                    .map(|ip| o(ip.to_string().into_bytes())),
            ),
            Field::ConnSrcPort => {
                out.extend(obs.connection.src_port.map(|p| Val::Num(f64::from(p))));
            }
            Field::ConnDstIp => out.extend(
                obs.connection
                    .dst_ip
                    .map(|ip| o(ip.to_string().into_bytes())),
            ),
            Field::ConnDstPort => {
                out.extend(obs.connection.dst_port.map(|p| Val::Num(f64::from(p))));
            }
            Field::ConnTransport => {
                out.extend(obs.connection.transport.as_ref().map(|s| b(s.as_bytes())));
            }
            Field::ConnTls => out.extend(obs.connection.tls.map(|t| {
                b(if t {
                    b"true".as_slice()
                } else {
                    b"false".as_slice()
                })
            })),
            Field::ConnSni => out.extend(obs.connection.sni.as_ref().map(|s| b(s.as_bytes()))),
            Field::ConnAlpn => out.extend(obs.connection.alpn.as_ref().map(|s| b(s.as_bytes()))),
            Field::Fingerprint(name) => {
                out.extend(obs.fingerprints.get(name).map(|s| b(s.as_bytes())));
            }
            Field::DecoyProduct => out.extend(obs.decoy.product.as_ref().map(|s| b(s.as_bytes()))),
            Field::DecoyVersion => out.extend(obs.decoy.version.as_ref().map(|s| b(s.as_bytes()))),
            Field::DecoyPersona => out.extend(obs.decoy.persona.as_ref().map(|s| b(s.as_bytes()))),
            Field::AnnotationPack => out.extend(
                obs.annotations
                    .iter()
                    .filter_map(|a| a.pack.as_ref())
                    .map(|s| b(s.as_bytes())),
            ),
            Field::AnnotationRoute => out.extend(
                obs.annotations
                    .iter()
                    .filter_map(|a| a.route.as_ref())
                    .map(|s| b(s.as_bytes())),
            ),
            Field::AnnotationStage => out.extend(
                obs.annotations
                    .iter()
                    .filter_map(|a| a.stage)
                    .map(|s| b(s.as_str().as_bytes())),
            ),
        }
        out.truncate(match self {
            Field::HttpParam(_) | Field::HttpArgs => limits.max_params.saturating_mul(2),
            _ => max,
        });
        out
    }

    /// The parameter name this field asks for, if any.
    fn wanted(&self) -> BTreeSet<Vec<u8>> {
        match self {
            Field::HttpParam(name) => BTreeSet::from([name.as_bytes().to_vec()]),
            _ => BTreeSet::new(),
        }
    }
}

/// Strips `scheme://authority` from an absolute-form target.
pub(crate) fn origin_form(target: &[u8]) -> &[u8] {
    let lower: Vec<u8> = target.iter().take(8).map(u8::to_ascii_lowercase).collect();
    let skip = if lower.starts_with(b"http://") {
        7
    } else if lower.starts_with(b"https://") {
        8
    } else {
        return target;
    };
    let rest = target.get(skip..).unwrap_or(&[]);
    match rest.iter().position(|b| *b == b'/') {
        Some(p) => rest.get(p..).unwrap_or(&[]),
        None => b"/",
    }
}

/// Splits a raw request target into path and optional query (after `?`).
pub(crate) fn split_target(target: &[u8]) -> (&[u8], Option<&[u8]>) {
    match target.iter().position(|b| *b == b'?') {
        Some(q) => (
            target.get(..q).unwrap_or(&[]),
            Some(target.get(q + 1..).unwrap_or(&[])),
        ),
        None => (target, None),
    }
}

/// Form-decodes once: `+` → space, then percent-decoding.
fn form_decode(input: &[u8], cap: usize) -> Vec<u8> {
    let plus: Vec<u8> = input
        .iter()
        .map(|b| if *b == b'+' { b' ' } else { *b })
        .collect();
    url_decode(&plus, cap)
}

/// The parameters of one request.
#[derive(Clone, Debug, Default)]
pub(crate) struct Parsed {
    pub pairs: Params,
    /// Why `pairs` may not be all there is.
    pub problems: Problems,
}

/// The pairs of a query or URL-encoded body.
fn form_pairs(s: &[u8], sink: &mut Sink<'_>) {
    for pair in s.split(|b| *b == b'&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.iter().position(|b| *b == b'=') {
            Some(e) => (
                pair.get(..e).unwrap_or(&[]),
                pair.get(e + 1..).unwrap_or(&[]),
            ),
            None => (pair, &[][..]),
        };
        // One byte more than is kept, so that the sink sees a cut.
        let room = sink.cap.saturating_add(1);
        sink.push(&form_decode(k, room), &form_decode(v, room));
    }
}

/// Query parameters, then body parameters: URL-encoded form, `multipart/form-data` or JSON,
/// as the `Content-Type` says. Names in `wanted` are kept past `max_params`.
pub(crate) fn params(h: &HttpObservation, limits: &Limits, wanted: &BTreeSet<Vec<u8>>) -> Parsed {
    let mut pairs = Params::new();
    let mut sink = Sink {
        out: &mut pairs,
        cap: limits.max_value_len,
        max: limits.max_params,
        wanted,
        problems: Problems::default(),
    };
    if let Some(q) = split_target(&h.target).1 {
        form_pairs(q, &mut sink);
    }
    let body = h
        .body_prefix
        .get(..h.body_prefix.len().min(limits.max_body_bytes))
        .unwrap_or_default();
    let cut = h.body_prefix.len() > body.len() || h.body_len.is_some_and(|n| n > body.len() as u64);
    let content_types = h
        .headers
        .iter()
        .filter(|x| x.name.eq_ignore_ascii_case("content-type"));
    for header in content_types {
        let value = header.value.trim_ascii();
        let media = value
            .split(|b| *b == b';')
            .next()
            .unwrap_or_default()
            .trim_ascii()
            .to_ascii_lowercase();
        if media.starts_with(b"application/x-www-form-urlencoded") {
            form_pairs(body, &mut sink);
        } else if media == b"multipart/form-data" {
            let Some(boundary) = body::boundary(value) else {
                if !body.is_empty() {
                    sink.problems.add(Problems::MALFORMED);
                }
                continue;
            };
            body::multipart(body, &boundary, &mut sink);
        } else if media.ends_with(b"/json") || media.ends_with(b"+json") {
            body::json(body, &mut sink);
        } else {
            continue;
        }
        if cut {
            sink.problems.add(Problems::BODY_LIMIT);
        }
        break;
    }
    let problems = sink.problems;
    Parsed { pairs, problems }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::observation::HttpHeader;

    fn values(f: &str, obs: &Observation) -> Vec<Vec<u8>> {
        Field::parse(f)
            .unwrap()
            .extract(obs, &Limits::default(), &mut None)
            .iter()
            .map(|v| v.bytes().into_owned())
            .collect()
    }

    #[test]
    fn parse_and_name_round_trip() {
        for n in FIELD_NAMES {
            let n = n.replace("<name>", "x");
            assert_eq!(Field::parse(&n).unwrap().name(), n);
        }
        assert!(
            Field::parse("http.header.")
                .unwrap_err()
                .contains("needs a name")
        );
        assert!(
            Field::parse("http.nope")
                .unwrap_err()
                .contains("unknown field `http.nope`")
        );
        assert_eq!(
            Field::parse("http.header.User-Agent").unwrap(),
            Field::HttpHeader("user-agent".into())
        );
    }

    #[test]
    fn http_fields() {
        let obs = Observation {
            protocol: "http".into(),
            http: Some(HttpObservation {
                method: "POST".into(),
                target: b"/a/b?x=1&y=%2e+z&x=2".to_vec(),
                path_variants: vec!["/a/b".into()],
                headers: vec![
                    HttpHeader::new("Host", "h"),
                    HttpHeader::new("Content-Type", "application/x-www-form-urlencoded"),
                    HttpHeader::new("X-A", "1"),
                    HttpHeader::new("x-a", "2"),
                ],
                body_prefix: b"f=v+w".to_vec(),
                status: Some(404),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(
            values("http.path", &obs),
            vec![b"/a/b".to_vec(), b"/a/b".to_vec()]
        );
        assert_eq!(
            values("http.query", &obs),
            vec![b"x=1&y=%2e+z&x=2".to_vec()]
        );
        assert_eq!(
            values("http.header.x-a", &obs),
            vec![b"1".to_vec(), b"2".to_vec()]
        );
        assert_eq!(
            values("http.header_order", &obs),
            vec![b"Host,Content-Type,X-A,x-a".to_vec()]
        );
        assert_eq!(
            values("http.param.x", &obs),
            vec![b"1".to_vec(), b"2".to_vec()]
        );
        assert_eq!(values("http.param.y", &obs), vec![b". z".to_vec()]);
        assert_eq!(values("http.param.f", &obs), vec![b"v w".to_vec()]);
        assert_eq!(values("http.status", &obs), vec![b"404".to_vec()]);
        assert_eq!(values("http.body_len", &obs), vec![b"5".to_vec()]);
        assert!(values("command", &obs).is_empty());
    }
}
