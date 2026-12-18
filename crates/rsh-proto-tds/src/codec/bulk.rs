//! Bulk-load data (`BULK_LOAD` messages): the client's `COLMETADATA`, then `ROW` / `NBCROW`
//! tokens, then `DONE`, decoded into columns and text-rendered rows with bounded memory.

use serde::{Deserialize, Serialize};

use super::token::{Token, for_each_token};
use super::types::{TypeInfo, render_value};

/// A column of the loaded data.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BulkColumn {
    /// Name.
    pub name: String,
    /// Type.
    pub type_info: TypeInfo,
}

/// Decoded bulk-load data.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BulkLoad {
    /// Columns of the last `COLMETADATA`.
    pub columns: Vec<BulkColumn>,
    /// Rows kept, values rendered as text (`None`: NULL), each capped.
    pub rows: Vec<Vec<Option<String>>>,
    /// Rows received (kept or not).
    pub row_count: u64,
    /// Rows were dropped beyond the limit, or values were cut.
    pub truncated: bool,
    /// A `DONE` token ended the data.
    pub done: bool,
    /// Why decoding stopped before the end of the message.
    pub error: Option<String>,
    /// Bytes not decoded.
    pub undecoded_len: usize,
    /// Message length.
    pub raw_len: usize,
}

/// Bounds of [`decode`].
#[derive(Clone, Copy, Debug)]
pub struct BulkLimits {
    /// Rows kept.
    pub max_rows: usize,
    /// Characters kept per value.
    pub max_value_chars: usize,
    /// Largest single value decoded.
    pub max_value_bytes: usize,
}

/// Decodes a `BULK_LOAD` payload.
pub fn decode(payload: &[u8], tds_version: u32, limits: BulkLimits) -> BulkLoad {
    let mut out = BulkLoad {
        raw_len: payload.len(),
        ..BulkLoad::default()
    };
    let mut types: Vec<TypeInfo> = Vec::new();
    let (used, error) = for_each_token(payload, tds_version, limits.max_value_bytes, |t| match t {
        Token::ColMetadata { columns } => {
            let cols = columns.unwrap_or_default();
            types = cols.iter().map(|c| c.type_info.clone()).collect();
            out.columns = cols
                .into_iter()
                .map(|c| BulkColumn {
                    name: c.name,
                    type_info: c.type_info,
                })
                .collect();
        }
        Token::Row { values, .. } => {
            out.row_count = out.row_count.saturating_add(1);
            if out.rows.len() >= limits.max_rows {
                out.truncated = true;
                return;
            }
            let row = types
                .iter()
                .zip(&values)
                .map(|(t, v)| {
                    render_value(t, v).map(|s| {
                        if s.chars().count() > limits.max_value_chars {
                            out.truncated = true;
                            s.chars().take(limits.max_value_chars).collect()
                        } else {
                            s
                        }
                    })
                })
                .collect();
            out.rows.push(row);
        }
        Token::Done { .. } => out.done = true,
        _ => {}
    });
    out.error = error;
    out.undecoded_len = payload.len().saturating_sub(used);
    out
}
