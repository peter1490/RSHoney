//! One entry per line, for firewall and proxy external threat feeds.
//!
//! Products differ in line ending, comment syntax, maximum entries and maximum line length, so
//! all of these are [`PlainListDescriptor`] fields. [`PlainListDescriptor::generic`] is a
//! neutral starting point, not any vendor's profile: check the consuming product's
//! documentation and set the fields accordingly.

use serde::{Deserialize, Serialize};

use super::{FormatError, LineEnding, Rendered, SkipReason, Skipped, apply_entry_limit};
use crate::compiler::CompiledFeed;
use crate::indicator::{IndicatorKind, IndicatorValue};

/// Which list.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlainListKind {
    /// Addresses and networks.
    Addresses,
    /// URLs.
    Urls,
    /// Domains.
    Domains,
}

/// Formatting rules of one consuming product.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlainListDescriptor {
    /// Which list.
    pub list: PlainListKind,
    /// Line terminator.
    #[serde(default)]
    pub line_ending: LineEnding,
    /// Comment prefix (for example `#`). When absent, no header is written.
    #[serde(default)]
    pub comment_prefix: Option<String>,
    /// Whether to write a header (feed name, generation time, entry count) as comments.
    #[serde(default)]
    pub header: bool,
    /// Most entries written (lowest priority dropped first).
    #[serde(default)]
    pub max_entries: Option<usize>,
    /// Longest line accepted, in bytes, terminator excluded. Longer entries are skipped, never
    /// cut.
    #[serde(default)]
    pub max_line_length: Option<usize>,
    /// Write single addresses as `/32` or `/128` networks.
    #[serde(default)]
    pub address_as_cidr: bool,
    /// Write URLs without their `scheme://` prefix.
    #[serde(default)]
    pub url_strip_scheme: bool,
    /// Terminate the last line.
    #[serde(default = "default_true")]
    pub trailing_newline: bool,
}

fn default_true() -> bool {
    true
}

impl PlainListDescriptor {
    /// LF line endings, `#` comments with a header, no entry or length limit.
    pub fn generic(list: PlainListKind) -> Self {
        Self {
            list,
            line_ending: LineEnding::Lf,
            comment_prefix: Some("#".to_owned()),
            header: true,
            max_entries: None,
            max_line_length: None,
            address_as_cidr: false,
            url_strip_scheme: false,
            trailing_newline: true,
        }
    }

    fn validate(&self) -> Result<(), FormatError> {
        if let Some(p) = &self.comment_prefix
            && (p.is_empty() || p.len() > 8 || !p.bytes().all(|b| (0x21..=0x7e).contains(&b)))
        {
            return Err(FormatError::Descriptor(
                "comment_prefix must be 1-8 printable ASCII characters".into(),
            ));
        }
        if self.max_line_length == Some(0) {
            return Err(FormatError::Descriptor(
                "max_line_length must be positive".into(),
            ));
        }
        Ok(())
    }
}

fn line_for(v: &IndicatorValue, d: &PlainListDescriptor) -> Option<String> {
    match (d.list, v) {
        (PlainListKind::Addresses, IndicatorValue::Address { value }) => {
            Some(if d.address_as_cidr {
                crate::net::Cidr::host(*value).to_string()
            } else {
                value.to_string()
            })
        }
        (PlainListKind::Addresses, IndicatorValue::Network { value }) => Some(value.to_string()),
        (PlainListKind::Urls, IndicatorValue::Url { value }) => Some(if d.url_strip_scheme {
            value
                .split_once("://")
                .map(|(_, rest)| rest.to_owned())
                .unwrap_or_else(|| value.clone())
        } else {
            value.clone()
        }),
        (PlainListKind::Domains, IndicatorValue::Domain { value }) => Some(value.clone()),
        _ => None,
    }
}

/// Renders one list.
pub fn render(feed: &CompiledFeed, d: &PlainListDescriptor) -> Result<Rendered, FormatError> {
    d.validate()?;
    let eol = d.line_ending.as_str();
    let kinds: &[IndicatorKind] = match d.list {
        PlainListKind::Addresses => &[IndicatorKind::Address, IndicatorKind::Network],
        PlainListKind::Urls => &[IndicatorKind::Url],
        PlainListKind::Domains => &[IndicatorKind::Domain],
    };
    let mut out = Rendered::default();
    let mut lines = Vec::new();
    let candidates: Vec<_> = feed.entries_of(kinds).collect();
    let mut eligible = Vec::with_capacity(candidates.len());
    for e in candidates {
        let Some(line) = line_for(&e.indicator, d) else {
            continue;
        };
        // Canonical values are printable ASCII without spaces; anything else is refused here
        // rather than trusted.
        let comment_clash = d
            .comment_prefix
            .as_deref()
            .is_some_and(|p| line.starts_with(p));
        if line.is_empty() || comment_clash || !line.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
            out.skipped.push(Skipped {
                key: e.key(),
                reason: SkipReason::UnsafeCharacters,
            });
            continue;
        }
        if d.max_line_length.is_some_and(|m| line.len() > m) {
            out.skipped.push(Skipped {
                key: e.key(),
                reason: SkipReason::LineTooLong,
            });
            continue;
        }
        eligible.push((e, line));
    }
    let entries: Vec<_> = eligible.iter().map(|(e, _)| *e).collect();
    let kept = apply_entry_limit(entries, d.max_entries, &mut out.skipped);
    let kept_keys: std::collections::BTreeSet<String> = kept.iter().map(|e| e.key()).collect();
    for (e, line) in eligible {
        if kept_keys.contains(&e.key()) {
            lines.push(line);
        }
    }
    let mut text = String::new();
    if let (true, Some(prefix)) = (d.header, d.comment_prefix.as_deref()) {
        let name: String = feed
            .name
            .chars()
            .take(128)
            .map(|c| if (' '..='~').contains(&c) { c } else { '?' })
            .collect();
        for h in [
            format!("{prefix} feed: {} ({name})", feed.feed_id),
            format!("{prefix} generated: {}", feed.generated_at.to_rfc3339()),
            format!("{prefix} entries: {}", lines.len()),
        ] {
            text.push_str(&h);
            text.push_str(eol);
        }
    }
    let n = lines.len();
    for (i, line) in lines.into_iter().enumerate() {
        text.push_str(&line);
        if d.trailing_newline || i.saturating_add(1) < n {
            text.push_str(eol);
        }
    }
    out.written = n;
    out.bytes = text.into_bytes();
    Ok(out)
}
