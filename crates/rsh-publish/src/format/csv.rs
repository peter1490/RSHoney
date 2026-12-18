//! CSV (RFC 4180), safe to open in a spreadsheet.
//!
//! Every text cell is quoted, embedded quotes are doubled, control and bidirectional characters
//! are made visible (a cell never spans lines), and with `formula_guard` (on by default) a cell
//! starting with `=`, `+`, `-`, `@`, tab or carriage return is prefixed with `'`.

use serde::{Deserialize, Serialize};

use super::{FormatError, LineEnding, Rendered, apply_entry_limit};
use crate::compiler::{CompiledFeed, FeedEntry};
use crate::escape::{csv_cell, defang_domain, defang_ip, defang_url};
use crate::indicator::IndicatorValue;

/// A CSV column.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CsvColumn {
    /// Indicator kind.
    Kind,
    /// Value (with the algorithm for hashes, `method:value` for fingerprints).
    Value,
    /// Confidence.
    Confidence,
    /// First sighting.
    FirstSeen,
    /// Last sighting.
    LastSeen,
    /// Expiry.
    Expires,
    /// Source class.
    SourceClass,
    /// Furthest exploit stage.
    Stage,
    /// Honey credential used.
    HoneyCredential,
    /// Tags, joined.
    Tags,
    /// Vulnerabilities, joined.
    Vulns,
    /// Session references, joined.
    Sessions,
}

impl CsvColumn {
    fn name(self) -> &'static str {
        match self {
            CsvColumn::Kind => "kind",
            CsvColumn::Value => "value",
            CsvColumn::Confidence => "confidence",
            CsvColumn::FirstSeen => "first_seen",
            CsvColumn::LastSeen => "last_seen",
            CsvColumn::Expires => "expires",
            CsvColumn::SourceClass => "source_class",
            CsvColumn::Stage => "stage",
            CsvColumn::HoneyCredential => "honey_credential",
            CsvColumn::Tags => "tags",
            CsvColumn::Vulns => "vulns",
            CsvColumn::Sessions => "sessions",
        }
    }

    /// Every column, in the default order.
    pub fn all() -> Vec<CsvColumn> {
        use CsvColumn::*;
        vec![
            Kind,
            Value,
            Confidence,
            FirstSeen,
            LastSeen,
            Expires,
            SourceClass,
            Stage,
            HoneyCredential,
            Tags,
            Vulns,
            Sessions,
        ]
    }
}

/// CSV layout.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CsvDescriptor {
    /// Field delimiter: `,`, `;`, tab or `|`.
    pub delimiter: char,
    /// Line terminator (RFC 4180 uses CRLF).
    pub line_ending: LineEnding,
    /// Write a header row.
    pub header: bool,
    /// Prefix formula-looking cells with `'`.
    pub formula_guard: bool,
    /// Columns, in order.
    pub columns: Vec<CsvColumn>,
    /// Separator inside list cells (tags, sessions).
    pub list_separator: String,
    /// Longest cell, in bytes (cut with a visible marker).
    pub max_cell_bytes: usize,
    /// Defang URLs, domains and addresses (for human readers).
    pub defang: bool,
    /// Most rows (lowest priority dropped first).
    pub max_entries: Option<usize>,
}

impl Default for CsvDescriptor {
    fn default() -> Self {
        Self {
            delimiter: ',',
            line_ending: LineEnding::CrLf,
            header: true,
            formula_guard: true,
            columns: CsvColumn::all(),
            list_separator: ";".to_owned(),
            max_cell_bytes: 4096,
            defang: false,
            max_entries: None,
        }
    }
}

fn value_cell(e: &FeedEntry, defang: bool) -> String {
    let v = e.indicator.value_string();
    if !defang {
        return v;
    }
    match &e.indicator {
        IndicatorValue::Url { .. } => defang_url(&v),
        IndicatorValue::Domain { .. } => defang_domain(&v),
        IndicatorValue::Address { .. } | IndicatorValue::Network { .. } => defang_ip(&v),
        _ => v,
    }
}

/// Renders the feed as CSV.
pub fn render(feed: &CompiledFeed, d: &CsvDescriptor) -> Result<Rendered, FormatError> {
    if !matches!(d.delimiter, ',' | ';' | '\t' | '|') {
        return Err(FormatError::Descriptor(
            "delimiter must be , ; tab or |".into(),
        ));
    }
    if d.columns.is_empty() {
        return Err(FormatError::Descriptor("at least one column".into()));
    }
    if d.list_separator.is_empty() || d.list_separator.chars().any(|c| c == '"' || c.is_control()) {
        return Err(FormatError::Descriptor("invalid list_separator".into()));
    }
    let eol = d.line_ending.as_str();
    let delim = d.delimiter.to_string();
    let mut out = Rendered::default();
    let all: Vec<&FeedEntry> = feed.entries.iter().collect();
    let entries = apply_entry_limit(all, d.max_entries, &mut out.skipped);
    let mut text = String::new();
    if d.header {
        let row: Vec<&str> = d.columns.iter().map(|c| c.name()).collect();
        text.push_str(&row.join(&delim));
        text.push_str(eol);
    }
    let cell = |s: &str| csv_cell(s, d.formula_guard, d.max_cell_bytes);
    for e in &entries {
        let mut row = Vec::with_capacity(d.columns.len());
        for c in &d.columns {
            row.push(match c {
                CsvColumn::Kind => cell(e.indicator.kind().as_str()),
                CsvColumn::Value => {
                    let v = value_cell(e, d.defang);
                    match &e.indicator {
                        IndicatorValue::FileHash { algorithm, .. } => {
                            cell(&format!("{}:{v}", algorithm.as_str()))
                        }
                        _ => cell(&v),
                    }
                }
                CsvColumn::Confidence => e.confidence.to_string(),
                CsvColumn::FirstSeen => cell(&e.first_seen.to_rfc3339()),
                CsvColumn::LastSeen => cell(&e.last_seen.to_rfc3339()),
                CsvColumn::Expires => cell(&e.expires.to_rfc3339()),
                CsvColumn::SourceClass => cell(e.source_class.as_str()),
                CsvColumn::Stage => cell(
                    &e.max_stage
                        .map(|s| {
                            serde_json::to_value(s)
                                .ok()
                                .and_then(|v| v.as_str().map(str::to_owned))
                                .unwrap_or_default()
                        })
                        .unwrap_or_default(),
                ),
                CsvColumn::HoneyCredential => e.honey_credential.to_string(),
                CsvColumn::Tags => cell(
                    &e.tags
                        .iter()
                        .map(String::as_str)
                        .collect::<Vec<_>>()
                        .join(&d.list_separator),
                ),
                CsvColumn::Vulns => cell(
                    &e.vulns
                        .iter()
                        .map(String::as_str)
                        .collect::<Vec<_>>()
                        .join(&d.list_separator),
                ),
                CsvColumn::Sessions => cell(&e.sessions.join(&d.list_separator)),
            });
        }
        text.push_str(&row.join(&delim));
        text.push_str(eol);
    }
    out.written = entries.len();
    out.bytes = text.into_bytes();
    Ok(out)
}
