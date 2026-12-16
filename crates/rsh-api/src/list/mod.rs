//! Uniform list endpoints: filter (`q`), sort, cursor pagination, time range, export.
//!
//! Every list endpoint accepts the same query parameters ([`ListParams`]) and answers either a
//! [`Page`] (JSON) or a streamed export (CSV or JSON lines, `format=csv|jsonl`). The parameters
//! are parsed against the endpoint's field catalog ([`FieldSet`]) into a [`ListQuery`]: a typed
//! filter tree, a sort specification, a keyset position and a limit. Stores receive the
//! `ListQuery`; nothing from the query string reaches a store as text.

pub mod eval;
pub mod export;
pub mod fields;
pub mod filter;

use std::collections::BTreeMap;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use schemars::JsonSchema;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{ApiError, ErrorCode, FieldProblem, Location};
pub use fields::{FieldDef, FieldSet, FieldType};
pub use filter::{Filter, FilterLimits};
use rsh_core::Timestamp;

/// Static description of a list endpoint.
#[derive(Clone, Copy, Debug)]
pub struct ListSpec {
    /// Field catalog.
    pub fields: fn() -> &'static FieldSet,
    /// Sort applied when `sort` is absent (`-started_at`).
    pub default_sort: &'static str,
}

/// One sort key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SortKey {
    /// Field index in the catalog.
    pub field: usize,
    /// Descending order.
    pub descending: bool,
}

/// Sort specification: up to three keys, then the identifier.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct SortSpec {
    /// Keys, most significant first.
    pub keys: Vec<SortKey>,
}

/// Most sort keys.
pub const MAX_SORT_KEYS: usize = 3;

impl SortSpec {
    /// Parses `field,-other` against `set`.
    pub fn parse(text: &str, set: &FieldSet) -> Result<Self, ApiError> {
        let mut keys = Vec::new();
        for part in text.split(',').filter(|p| !p.is_empty()) {
            let (name, descending) = match part.strip_prefix('-') {
                Some(n) => (n, true),
                None => (part.strip_prefix('+').unwrap_or(part), false),
            };
            let Some((i, def)) = set.get(name) else {
                return Err(sort_error(format!(
                    "unknown sort field `{}`",
                    crate::error::clip(name, 64)
                )));
            };
            if !def.sortable {
                return Err(sort_error(format!("`{}` is not sortable", def.name)));
            }
            keys.push(SortKey {
                field: i,
                descending,
            });
            if keys.len() > MAX_SORT_KEYS {
                return Err(sort_error(format!("at most {MAX_SORT_KEYS} sort keys")));
            }
        }
        Ok(Self { keys })
    }
}

fn sort_error(message: String) -> ApiError {
    ApiError::new(ErrorCode::InvalidSort).field(FieldProblem::new(Location::Query, "sort", message))
}

/// A keyset position: sort values of the last row returned, and its identifier.
#[derive(Clone, Debug, PartialEq)]
pub struct CursorPos {
    /// Sort values (JSON scalars, `null` for a missing value).
    pub keys: Vec<Value>,
    /// Row identifier.
    pub id: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CursorWire {
    v: u8,
    f: String,
    k: Vec<Value>,
    i: String,
}

/// Longest accepted cursor, bytes.
pub const MAX_CURSOR_BYTES: usize = 2048;

impl CursorPos {
    /// Opaque text form bound to the query `fingerprint`.
    pub fn encode(&self, fingerprint: &str) -> String {
        let wire = CursorWire {
            v: 1,
            f: fingerprint.to_owned(),
            k: self.keys.clone(),
            i: self.id.clone(),
        };
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&wire).unwrap_or_default())
    }

    /// Parses a cursor issued for the query `fingerprint` with `n_keys` sort keys.
    pub fn decode(text: &str, fingerprint: &str, n_keys: usize) -> Result<Self, ApiError> {
        let bad = |m: &str| {
            ApiError::new(ErrorCode::InvalidCursor).field(FieldProblem::new(
                Location::Query,
                "cursor",
                m,
            ))
        };
        if text.len() > MAX_CURSOR_BYTES {
            return Err(bad("cursor too long"));
        }
        let bytes = URL_SAFE_NO_PAD
            .decode(text)
            .map_err(|_| bad("not a cursor issued by this API"))?;
        let wire: CursorWire =
            serde_json::from_slice(&bytes).map_err(|_| bad("not a cursor issued by this API"))?;
        if wire.v != 1 || wire.k.len() != n_keys || wire.i.len() > 256 {
            return Err(bad("not a cursor issued by this API"));
        }
        if wire.f != fingerprint {
            return Err(bad("the cursor belongs to another query"));
        }
        if wire.k.iter().any(|v| v.is_array() || v.is_object()) {
            return Err(bad("not a cursor issued by this API"));
        }
        Ok(Self {
            keys: wire.k,
            id: wire.i,
        })
    }
}

/// A parsed list request, handed to stores.
#[derive(Clone, Debug)]
pub struct ListQuery {
    /// Field catalog the filter and sort refer to.
    pub fields: &'static FieldSet,
    /// Filter (time range and programmatic constraints included).
    pub filter: Option<Filter>,
    /// Sort.
    pub sort: SortSpec,
    /// Rows strictly after this position.
    pub after: Option<CursorPos>,
    /// Page size.
    pub limit: usize,
    /// Binds cursors to the query that issued them.
    pub fingerprint: String,
}

impl ListQuery {
    /// A query returning everything in default order (internal scans).
    pub fn all(fields: &'static FieldSet, limit: usize) -> Self {
        Self {
            fields,
            filter: None,
            sort: SortSpec::default(),
            after: None,
            limit,
            fingerprint: String::new(),
        }
    }

    /// Adds a constraint with AND.
    pub fn and(mut self, f: Option<Filter>) -> Self {
        self.filter = Filter::and_opt(self.filter.take(), f);
        self
    }
}

/// A page as returned by a store.
#[derive(Clone, Debug)]
pub struct PageOut<T> {
    /// Rows.
    pub items: Vec<T>,
    /// Position after the last row, when more follow.
    pub next: Option<CursorPos>,
    /// Matching rows, when the store knows it cheaply.
    pub total: Option<u64>,
}

impl<T> PageOut<T> {
    /// Maps the rows.
    pub fn map<U>(self, f: impl FnMut(T) -> U) -> PageOut<U> {
        PageOut {
            items: self.items.into_iter().map(f).collect(),
            next: self.next,
            total: self.total,
        }
    }
}

/// A page of a list endpoint (schema `<Item>Page`).
#[derive(Clone, Debug, Serialize, JsonSchema)]
#[schemars(rename = "{T}Page")]
pub struct Page<T> {
    /// Rows.
    pub items: Vec<T>,
    /// Pass as `cursor` to get the next page; absent on the last page.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    /// Number of matching rows, when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total: Option<u64>,
}

/// Response format of a list endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum ExportFormat {
    /// One page of JSON.
    #[default]
    Json,
    /// Every matching row as CSV, streamed.
    Csv,
    /// Every matching row as JSON lines, streamed.
    Jsonl,
}

/// The query parameters every list endpoint accepts (documentation and parsing).
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListParams {
    /// Filter expression (see the filter grammar in the API description). At most 4096 bytes.
    pub q: Option<String>,
    /// Sort: comma-separated field names, `-` for descending (`-started_at,source.ip`).
    pub sort: Option<String>,
    /// Opaque cursor from `next_cursor`, at most 2048 bytes.
    #[schemars(length(max = MAX_CURSOR_BYTES))]
    pub cursor: Option<String>,
    /// Page size, 1–500 (default 50). Ignored by exports.
    #[schemars(range(min = 1, max = 500))]
    pub limit: Option<u32>,
    /// `json` (default), `csv` or `jsonl`. CSV and JSON lines stream every matching row.
    pub format: Option<ExportFormat>,
    /// Start of the time range (RFC 3339), on the catalog's time field.
    pub from: Option<Timestamp>,
    /// End of the time range (RFC 3339, exclusive).
    pub to: Option<Timestamp>,
}

/// No endpoint-specific parameters.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NoParams {}

/// Limits applied to list requests.
#[derive(Clone, Copy, Debug)]
pub struct ListLimits {
    /// Default page size.
    pub default_limit: usize,
    /// Largest page size.
    pub max_limit: usize,
    /// Longest time range.
    pub max_span: std::time::Duration,
    /// Filter caps.
    pub filter: FilterLimits,
    /// Most rows in one export.
    pub max_export_rows: usize,
}

impl Default for ListLimits {
    fn default() -> Self {
        Self {
            default_limit: 50,
            max_limit: 500,
            max_span: std::time::Duration::from_secs(400 * 24 * 3600),
            filter: FilterLimits::default(),
            max_export_rows: 100_000,
        }
    }
}

const LIST_KEYS: &[&str] = &["q", "sort", "cursor", "limit", "format", "from", "to"];

/// A parsed list request: the store query, the response format and endpoint-specific params.
#[derive(Clone, Debug)]
pub struct ListRequest<E = NoParams> {
    /// The store query.
    pub query: ListQuery,
    /// Response format.
    pub format: ExportFormat,
    /// Endpoint-specific parameters.
    pub extra: E,
}

/// Whether `raw` (a query string) percent-decodes to UTF-8. Lossy decoding would silently
/// change what the caller asked for, so such queries are refused instead.
pub fn query_is_utf8(raw: &str) -> bool {
    fn hex(c: u8) -> Option<u8> {
        char::from(c)
            .to_digit(16)
            .and_then(|d| u8::try_from(d).ok())
    }
    let b = raw.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0usize;
    while let Some(&c) = b.get(i) {
        if c == b'%'
            && let (Some(h), Some(l)) = (
                b.get(i.saturating_add(1)).copied().and_then(hex),
                b.get(i.saturating_add(2)).copied().and_then(hex),
            )
        {
            out.push((h << 4) | l);
            i = i.saturating_add(3);
            continue;
        }
        out.push(c);
        i = i.saturating_add(1);
    }
    std::str::from_utf8(&out).is_ok()
}

fn query_err(field: &str, message: impl Into<String>) -> ApiError {
    ApiError::invalid_param(Location::Query, field, message)
}

impl<E: DeserializeOwned + Default> ListRequest<E> {
    /// Parses a raw query string for the operation `op_id` described by `spec`.
    pub fn parse(
        raw: Option<&str>,
        op_id: &str,
        spec: &ListSpec,
        limits: &ListLimits,
    ) -> Result<Self, ApiError> {
        let pairs: Vec<(String, String)> = match raw {
            None | Some("") => Vec::new(),
            Some(r) if !query_is_utf8(r) => {
                return Err(ApiError::new(ErrorCode::InvalidParameter)
                    .detail("the query string is not UTF-8 once decoded"));
            }
            Some(r) => serde_urlencoded::from_str(r).map_err(|_| {
                ApiError::new(ErrorCode::InvalidParameter).detail("malformed query string")
            })?,
        };
        let mut known: BTreeMap<String, String> = BTreeMap::new();
        let mut rest: Vec<(String, String)> = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        for (k, v) in pairs {
            if !seen.insert(k.clone()) {
                return Err(query_err(&k, "repeated parameter"));
            }
            if LIST_KEYS.contains(&k.as_str()) {
                known.insert(k, v);
            } else {
                rest.push((k, v));
            }
        }
        let rest_text = serde_urlencoded::to_string(&rest).unwrap_or_default();
        let extra: E = serde_urlencoded::from_str(&rest_text).map_err(|_| {
            let names: Vec<String> = rest
                .iter()
                .map(|(k, _)| crate::error::clip(k, 64))
                .collect();
            ApiError::new(ErrorCode::InvalidParameter).detail(format!(
                "unknown or invalid parameter(s): {}",
                names.join(", ")
            ))
        })?;

        let set = (spec.fields)();
        let q = known.get("q").cloned().unwrap_or_default();
        let filter = filter::parse(&q, set, limits.filter).map_err(filter::problems_to_error)?;

        let sort_text = known
            .get("sort")
            .cloned()
            .unwrap_or_else(|| spec.default_sort.to_owned());
        let sort = SortSpec::parse(&sort_text, set)?;

        let limit = match known.get("limit") {
            None => limits.default_limit,
            Some(v) => {
                let n: usize = v
                    .parse()
                    .map_err(|_| query_err("limit", "expects an integer"))?;
                if n == 0 || n > limits.max_limit {
                    return Err(query_err(
                        "limit",
                        format!("expects 1 to {}", limits.max_limit),
                    ));
                }
                n
            }
        };
        let format = match known.get("format").map(String::as_str) {
            None | Some("json") => ExportFormat::Json,
            Some("csv") => ExportFormat::Csv,
            Some("jsonl") => ExportFormat::Jsonl,
            Some(_) => return Err(query_err("format", "expects json, csv or jsonl")),
        };
        let ts = |k: &str| -> Result<Option<Timestamp>, ApiError> {
            known
                .get(k)
                .map(|v| {
                    Timestamp::parse(v).map_err(|_| {
                        ApiError::new(ErrorCode::InvalidTimeRange).field(FieldProblem::new(
                            Location::Query,
                            k,
                            "expects an RFC 3339 date-time",
                        ))
                    })
                })
                .transpose()
        };
        let from = ts("from")?;
        let to = ts("to")?;
        let mut time_filter = None;
        if from.is_some() || to.is_some() {
            let Some(tf) = set.time_field else {
                return Err(ApiError::new(ErrorCode::InvalidTimeRange)
                    .detail("this list has no time field; `from` and `to` do not apply"));
            };
            if let (Some(f), Some(t)) = (from, to) {
                if f > t {
                    return Err(
                        ApiError::new(ErrorCode::InvalidTimeRange).detail("`from` is after `to`")
                    );
                }
                if t.duration_since(f).is_some_and(|d| d > limits.max_span) {
                    return Err(ApiError::new(ErrorCode::InvalidTimeRange)
                        .detail("the time range is too long"));
                }
            }
            let mut parts = Vec::new();
            if let Some(f) = from {
                parts.push(Filter::Term(filter::Term {
                    field: Some(tf),
                    predicate: filter::Predicate::Date(filter::Cmp::Ge, f),
                }));
            }
            if let Some(t) = to {
                parts.push(Filter::Term(filter::Term {
                    field: Some(tf),
                    predicate: filter::Predicate::Date(filter::Cmp::Lt, t),
                }));
            }
            time_filter = Some(Filter::And(parts));
        }

        let mut fp = sha2::Sha256::default();
        {
            use sha2::Digest;
            for part in [
                op_id,
                &q,
                &sort_text,
                known.get("from").map(String::as_str).unwrap_or(""),
                known.get("to").map(String::as_str).unwrap_or(""),
                &rest_text,
            ] {
                fp.update(part.as_bytes());
                fp.update([0u8]);
            }
        }
        let fingerprint = {
            use sha2::Digest;
            hex::encode(fp.finalize())[..16].to_owned()
        };
        let after = known
            .get("cursor")
            .map(|c| CursorPos::decode(c, &fingerprint, sort.keys.len()))
            .transpose()?;

        Ok(Self {
            query: ListQuery {
                fields: set,
                filter: Filter::and_opt(filter, time_filter),
                sort,
                after,
                limit,
                fingerprint,
            },
            format,
            extra,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::OnceLock;

    fn set() -> &'static FieldSet {
        static S: OnceLock<FieldSet> = OnceLock::new();
        S.get_or_init(|| {
            FieldSet::builder("/id")
                .keyword("id", "/id", "id")
                .sortable()
                .date("at", "/at", "time")
                .sortable()
                .time()
                .build()
        })
    }

    const SPEC: ListSpec = ListSpec {
        fields: set,
        default_sort: "-at",
    };

    #[test]
    fn query_utf8() {
        assert!(query_is_utf8("q=vuln%3ACVE&x=%C3%A9"));
        assert!(query_is_utf8("q=100%"));
        assert!(!query_is_utf8("q=%FF%FE"));
        assert!(!query_is_utf8("q=%C3"));
    }

    #[test]
    fn parses_and_binds_cursor() {
        let l = ListLimits::default();
        let r: ListRequest = ListRequest::parse(Some("q=id:x&limit=5"), "op", &SPEC, &l).unwrap();
        assert_eq!(r.query.limit, 5);
        let pos = CursorPos {
            keys: vec![Value::Null],
            id: "x".into(),
        };
        let c = pos.encode(&r.query.fingerprint);
        let ok: ListRequest =
            ListRequest::parse(Some(&format!("q=id:x&limit=5&cursor={c}")), "op", &SPEC, &l)
                .unwrap();
        assert_eq!(ok.query.after, Some(pos));
        let err =
            ListRequest::<NoParams>::parse(Some(&format!("q=id:y&cursor={c}")), "op", &SPEC, &l);
        assert!(err.is_err());
    }

    #[test]
    fn rejects_bad_params() {
        let l = ListLimits::default();
        for q in [
            "limit=0",
            "limit=9999",
            "format=xml",
            "sort=nope",
            "q=(",
            "zzz=1",
            "q=a&q=b",
            "from=2026-02-01T00:00:00Z&to=2026-01-01T00:00:00Z",
            "cursor=%%%",
        ] {
            assert!(
                ListRequest::<NoParams>::parse(Some(q), "op", &SPEC, &l).is_err(),
                "{q}"
            );
        }
    }
}
