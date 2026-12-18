//! JSON lines: one [`FeedEntry`](crate::FeedEntry) per line, through serde.
//!
//! JSON escaping is serde's; U+2028 and U+2029 are additionally escaped so a line is also safe
//! to embed in JavaScript and to split on any line terminator.

use super::Rendered;
use crate::compiler::CompiledFeed;
use crate::escape::json_line_safe;

/// Renders the feed as JSON lines (LF-terminated), in canonical order.
pub fn render(feed: &CompiledFeed) -> Rendered {
    let mut text = String::new();
    for e in &feed.entries {
        let line = serde_json::to_string(e).unwrap_or_default();
        text.push_str(&json_line_safe(line));
        text.push('\n');
    }
    Rendered {
        bytes: text.into_bytes(),
        written: feed.entries.len(),
        skipped: Vec::new(),
    }
}
