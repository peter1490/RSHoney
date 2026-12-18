//! An HTTP/2 request seen as an HTTP/1-shaped request (method, target, version, ordered
//! header list, body), the shape request matchers written for HTTP/1 consume.

use bytes::Bytes;
use serde::{Deserialize, Serialize};

use crate::persona::Violation;
use crate::types::H2Request;

/// Where pseudo-header fields go in [`H1RequestView::headers`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PseudoFields {
    /// Kept, with their `:` names, where they were on the wire (usually first).
    #[default]
    Keep,
    /// Left out (they are still in `method`, `target` and `pseudo`).
    Drop,
}

/// Mapping options for [`h1_request_view_with`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct H1ViewOptions {
    /// The `version` of the view.
    pub version: Bytes,
    pub pseudo: PseudoFields,
    /// Add `host: <:authority>` before the first regular field when the request has
    /// `:authority` and no `host` field (what an HTTP/1 client would have sent).
    pub host_from_authority: bool,
}

impl Default for H1ViewOptions {
    fn default() -> Self {
        Self {
            version: Bytes::from_static(b"HTTP/2"),
            pseudo: PseudoFields::Keep,
            host_from_authority: true,
        }
    }
}

/// An HTTP/2 request in HTTP/1 shape.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct H1RequestView {
    /// `:method`, empty when absent.
    pub method: Bytes,
    /// `:path`; for CONNECT without `:path`, `:authority` (the HTTP/1 authority form).
    pub target: Bytes,
    pub version: Bytes,
    /// Fields in wire order, names and values as received, per [`H1ViewOptions`].
    pub headers: Vec<(Bytes, Bytes)>,
    /// Every pseudo-header field in wire order (`:protocol` and unknown ones included).
    pub pseudo: Vec<(Bytes, Bytes)>,
    /// The body as delivered (empty for a streamed request).
    pub body: Bytes,
    /// Body bytes received, kept or not.
    pub body_length: u64,
    /// The request-level violations delivered with the request, as their persona names
    /// (`pseudo_header_after_regular`, ...).
    pub anomalies: Vec<String>,
}

/// [`h1_request_view_with`] with default options.
pub fn h1_request_view(req: &H2Request) -> H1RequestView {
    h1_request_view_with(req, &H1ViewOptions::default())
}

/// Maps an HTTP/2 request to the HTTP/1 shape.
pub fn h1_request_view_with(req: &H2Request, opts: &H1ViewOptions) -> H1RequestView {
    let mut method = None;
    let mut path = None;
    let mut authority = None;
    let mut pseudo = Vec::new();
    let mut headers = Vec::with_capacity(req.fields.len().saturating_add(1));
    let mut first_regular = None;
    let mut has_host = false;
    for f in &req.fields {
        if f.name.first() == Some(&b':') {
            match f.name.as_ref() {
                b":method" => method = method.or_else(|| Some(f.value.clone())),
                b":path" => path = path.or_else(|| Some(f.value.clone())),
                b":authority" => authority = authority.or_else(|| Some(f.value.clone())),
                _ => {}
            }
            pseudo.push((f.name.clone(), f.value.clone()));
            if opts.pseudo == PseudoFields::Keep {
                headers.push((f.name.clone(), f.value.clone()));
            }
        } else {
            if first_regular.is_none() {
                first_regular = Some(headers.len());
            }
            has_host |= f.name.eq_ignore_ascii_case(b"host");
            headers.push((f.name.clone(), f.value.clone()));
        }
    }
    if opts.host_from_authority
        && !has_host
        && let Some(a) = &authority
    {
        let at = first_regular.unwrap_or(headers.len());
        headers.insert(at, (Bytes::from_static(b"host"), a.clone()));
    }
    let method = method.unwrap_or_default();
    let target = match path {
        Some(p) => p,
        None if method.as_ref() == b"CONNECT" => authority.clone().unwrap_or_default(),
        None => Bytes::new(),
    };
    H1RequestView {
        method,
        target,
        version: opts.version.clone(),
        headers,
        pseudo,
        body: req.body.clone(),
        body_length: req.meta.body_bytes_received.max(req.body.len() as u64),
        anomalies: req.anomalies.iter().map(|v| violation_name(*v)).collect(),
    }
}

/// The persona name of a violation (its serde name, `snake_case`).
pub fn violation_name(v: Violation) -> String {
    let debug = format!("{v:?}");
    let mut out = String::with_capacity(debug.len().saturating_add(8));
    for (i, c) in debug.chars().enumerate() {
        if c.is_ascii_uppercase() {
            if i > 0 {
                out.push('_');
            }
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hpack::{DecodedField, FieldRepresentation};
    use crate::types::StreamMeta;

    fn f(n: &str, v: &str) -> DecodedField {
        DecodedField {
            name: Bytes::copy_from_slice(n.as_bytes()),
            value: Bytes::copy_from_slice(v.as_bytes()),
            representation: FieldRepresentation::Indexed,
            index: None,
            huffman_name: false,
            huffman_value: false,
        }
    }

    #[test]
    fn maps_pseudo_headers() {
        let req = H2Request {
            stream_id: 1,
            fields: vec![
                f(":method", "GET"),
                f(":scheme", "https"),
                f(":authority", "h"),
                f(":path", "/x"),
                f("accept", "*/*"),
            ],
            body: Bytes::new(),
            trailers: Vec::new(),
            meta: StreamMeta::default(),
            anomalies: vec![Violation::PseudoHeaderAfterRegular],
        };
        let v = h1_request_view(&req);
        assert_eq!(v.method, "GET");
        assert_eq!(v.target, "/x");
        assert_eq!(v.headers.len(), 6);
        assert_eq!(v.headers[4].0, "host");
        assert_eq!(v.anomalies, vec!["pseudo_header_after_regular"]);
        let opts = H1ViewOptions {
            pseudo: PseudoFields::Drop,
            ..H1ViewOptions::default()
        };
        let v = h1_request_view_with(&req, &opts);
        assert_eq!(v.headers[0].0, "host");
        assert_eq!(v.pseudo.len(), 4);
    }
}
