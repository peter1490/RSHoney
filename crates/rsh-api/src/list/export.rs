//! List responses: one JSON page, or every matching row streamed as CSV or JSON lines.
//!
//! Exports pull pages from the store one at a time and write them to the response body as
//! they come, so memory stays bounded whatever the result size; a row cap bounds the work.
//! CSV cells that a spreadsheet would read as a formula (`=`, `+`, `-`, `@`, tab, carriage
//! return) are prefixed with `'`: exported values are attacker-controlled (user agents, paths,
//! user names) and end up in analysts' spreadsheets.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{HeaderValue, header};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use rsh_base::BoxFuture;
use serde::Serialize;
use serde_json::Value;

use crate::error::ApiError;
use crate::list::eval::{scalar_text, values_at};
use crate::list::{ExportFormat, FieldSet, ListQuery, Page, PageOut};

/// Where a list endpoint reads its pages from.
pub trait ListSource<T>: Send + Sync + 'static {
    /// One page for `query`.
    fn page(&self, query: ListQuery) -> BoxFuture<'static, Result<PageOut<T>, ApiError>>;
}

impl<T, F> ListSource<T> for F
where
    F: Fn(ListQuery) -> BoxFuture<'static, Result<PageOut<T>, ApiError>> + Send + Sync + 'static,
{
    fn page(&self, query: ListQuery) -> BoxFuture<'static, Result<PageOut<T>, ApiError>> {
        self(query)
    }
}

/// Escapes one CSV cell (RFC 4180 quoting plus the formula guard).
pub fn csv_cell(value: &str) -> String {
    let guarded = match value.chars().next() {
        Some('=' | '+' | '-' | '@' | '\t' | '\r') => format!("'{value}"),
        _ => value.to_owned(),
    };
    if guarded.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", guarded.replace('"', "\"\""))
    } else {
        guarded
    }
}

fn csv_header(set: &FieldSet) -> String {
    let mut line = set
        .exported()
        .map(|f| csv_cell(&f.name))
        .collect::<Vec<_>>()
        .join(",");
    line.push_str("\r\n");
    line
}

fn csv_row(set: &FieldSet, row: &Value) -> String {
    let mut line = set
        .exported()
        .map(|f| {
            let parts: Vec<String> = values_at(row, &f.pointer)
                .into_iter()
                .filter_map(scalar_text)
                .collect();
            csv_cell(&parts.join("; "))
        })
        .collect::<Vec<_>>()
        .join(",");
    line.push_str("\r\n");
    line
}

fn render<T: Serialize>(format: ExportFormat, set: &FieldSet, items: &[T]) -> Bytes {
    let mut out = String::new();
    for item in items {
        let v = serde_json::to_value(item).unwrap_or(Value::Null);
        match format {
            ExportFormat::Csv => out.push_str(&csv_row(set, &v)),
            _ => {
                out.push_str(&serde_json::to_string(&v).unwrap_or_default());
                out.push('\n');
            }
        }
    }
    Bytes::from(out)
}

struct ExportState<T> {
    source: Arc<dyn ListSource<T>>,
    query: ListQuery,
    pending: Option<Bytes>,
    remaining: usize,
    done: bool,
    format: ExportFormat,
}

/// Builds the response for a list request.
pub async fn respond<T: Serialize + Send + 'static>(
    query: ListQuery,
    format: ExportFormat,
    source: Arc<dyn ListSource<T>>,
    max_rows: usize,
) -> Result<Response, ApiError> {
    let fingerprint = query.fingerprint.clone();
    if format == ExportFormat::Json {
        let page = source.page(query).await?;
        let body = Page {
            items: page.items,
            next_cursor: page.next.map(|p| p.encode(&fingerprint)),
            total: page.total,
        };
        return Ok(axum::Json(body).into_response());
    }
    // Exports read the store in pages of 500.
    let mut q = query;
    q.limit = 500.min(max_rows.max(1));
    let set = q.fields;
    let first = source.page(q.clone()).await?;
    let mut prefix = String::new();
    if format == ExportFormat::Csv {
        prefix.push_str(&csv_header(set));
    }
    let take = first.items.len().min(max_rows);
    let mut first_bytes = prefix.into_bytes();
    first_bytes.extend_from_slice(&render(format, set, &first.items[..take]));
    let remaining = max_rows.saturating_sub(take);
    q.after = first.next.clone();
    let state = ExportState {
        source,
        done: first.next.is_none() || remaining == 0,
        query: q,
        pending: Some(Bytes::from(first_bytes)),
        remaining,
        format,
    };
    let stream = futures::stream::unfold(state, |mut st| async move {
        if let Some(b) = st.pending.take() {
            return Some((Ok::<Bytes, std::io::Error>(b), st));
        }
        if st.done {
            return None;
        }
        match st.source.page(st.query.clone()).await {
            Ok(page) => {
                let take = page.items.len().min(st.remaining);
                st.remaining = st.remaining.saturating_sub(take);
                let bytes = render(st.format, st.query.fields, &page.items[..take]);
                st.query.after = page.next.clone();
                st.done = page.next.is_none() || st.remaining == 0;
                Some((Ok(bytes), st))
            }
            Err(e) => {
                tracing::warn!(error = %e, "export stopped by a store error");
                st.done = true;
                Some((Err(std::io::Error::other("export interrupted")), st))
            }
        }
    });
    let mut resp = Body::from_stream(stream).into_response();
    let (ctype, ext) = match format {
        ExportFormat::Csv => ("text/csv; charset=utf-8", "csv"),
        _ => ("application/x-ndjson", "jsonl"),
    };
    let h = resp.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(ctype));
    if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"export.{ext}\"")) {
        h.insert(header::CONTENT_DISPOSITION, v);
    }
    if let Ok(v) = HeaderValue::from_str(&max_rows.to_string()) {
        h.insert("x-export-row-limit", v);
    }
    Ok(resp)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_guards_formulas_and_quotes() {
        assert_eq!(csv_cell("=cmd|' /C calc'!A0"), "'=cmd|' /C calc'!A0");
        assert_eq!(csv_cell("a,b"), "\"a,b\"");
        assert_eq!(csv_cell("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(csv_cell("-1"), "'-1");
        assert_eq!(csv_cell("plain"), "plain");
    }
}
