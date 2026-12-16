//! Plain-text tables for people. Every cell and header is escaped with
//! [`super::sanitize::sanitize`] at render time, whatever built it.

use serde_json::Value;

use super::sanitize::{clip_chars, sanitize};

/// Default widest cell, in characters (`--wide` lifts it).
pub const DEFAULT_CELL_WIDTH: usize = 60;
/// Most columns a generic table shows.
const MAX_GENERIC_COLUMNS: usize = 10;
/// Rows sampled to choose generic columns.
const SAMPLE_ROWS: usize = 50;

/// A table: headers and rows of raw (unescaped) text.
#[derive(Clone, Debug, Default)]
pub struct Table {
    headers: Vec<String>,
    rows: Vec<Vec<String>>,
}

impl Table {
    /// A table with these column headers.
    pub fn new<S: Into<String>>(headers: impl IntoIterator<Item = S>) -> Self {
        Self {
            headers: headers.into_iter().map(Into::into).collect(),
            rows: Vec::new(),
        }
    }

    /// Adds a row (missing cells render empty, extra cells are dropped).
    pub fn row(&mut self, cells: Vec<String>) {
        self.rows.push(cells);
    }

    /// Number of rows.
    pub fn len(&self) -> usize {
        self.rows.len()
    }

    /// Whether the table has no rows.
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// Renders the table; `max_cell` clips every cell (None: no clipping).
    pub fn render(&self, max_cell: Option<usize>) -> String {
        let prep = |s: &str| {
            let clean = sanitize(s);
            match max_cell {
                Some(m) => clip_chars(&clean, m),
                None => clean,
            }
        };
        let headers: Vec<String> = self
            .headers
            .iter()
            .map(|h| prep(&h.to_uppercase()))
            .collect();
        let rows: Vec<Vec<String>> = self
            .rows
            .iter()
            .map(|r| {
                (0..headers.len())
                    .map(|i| r.get(i).map(|c| prep(c)).unwrap_or_default())
                    .collect()
            })
            .collect();
        let mut widths: Vec<usize> = headers.iter().map(|h| h.chars().count()).collect();
        for r in &rows {
            for (w, c) in widths.iter_mut().zip(r) {
                *w = (*w).max(c.chars().count());
            }
        }
        let mut out = String::new();
        let mut line = |cells: &[String]| {
            let mut l = String::new();
            for (i, (c, w)) in cells.iter().zip(&widths).enumerate() {
                l.push_str(c);
                if i + 1 < cells.len() {
                    let pad = w.saturating_sub(c.chars().count()) + 2;
                    l.extend(std::iter::repeat_n(' ', pad));
                }
            }
            out.push_str(l.trim_end());
            out.push('\n');
        };
        line(&headers);
        for r in &rows {
            line(r);
        }
        out
    }
}

/// Text of a JSON value for a cell: strings as they are, `-` for null or absent, scalars
/// joined by commas for arrays of scalars, compact JSON otherwise.
pub fn cell(v: Option<&Value>) -> String {
    match v {
        None | Some(Value::Null) => "-".to_owned(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Bool(b)) => b.to_string(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Array(a)) if a.iter().all(|x| !x.is_object() && !x.is_array()) => {
            if a.is_empty() {
                return "-".to_owned();
            }
            a.iter()
                .map(|x| cell(Some(x)))
                .collect::<Vec<_>>()
                .join(",")
        }
        Some(other) => serde_json::to_string(other).unwrap_or_default(),
    }
}

/// Cell text of the value at JSON pointer `ptr` in `row`.
pub fn at(row: &Value, ptr: &str) -> String {
    cell(row.pointer(ptr))
}

/// A table of `items` with the given (header, JSON pointer) columns.
pub fn columns(items: &[Value], cols: &[(&str, &str)]) -> Table {
    let mut t = Table::new(cols.iter().map(|(h, _)| *h));
    for it in items {
        t.row(cols.iter().map(|(_, p)| at(it, p)).collect());
    }
    t
}

/// A table of arbitrary objects: the top-level keys holding scalars, in order of first
/// appearance (at most ten columns, `id` first when present).
pub fn generic(items: &[Value]) -> Table {
    let mut keys: Vec<String> = Vec::new();
    for it in items.iter().take(SAMPLE_ROWS) {
        if let Value::Object(m) = it {
            for (k, v) in m {
                let scalar = !v.is_object()
                    && !(v.is_array()
                        && v.as_array().is_some_and(|a| a.iter().any(Value::is_object)));
                if scalar && !keys.contains(k) {
                    keys.push(k.clone());
                }
            }
        }
    }
    if let Some(pos) = keys.iter().position(|k| k == "id") {
        let id = keys.remove(pos);
        keys.insert(0, id);
    }
    keys.truncate(MAX_GENERIC_COLUMNS);
    if keys.is_empty() {
        let mut t = Table::new(["value"]);
        for it in items {
            t.row(vec![cell(Some(it))]);
        }
        return t;
    }
    let mut t = Table::new(keys.iter().map(String::as_str));
    for it in items {
        t.row(keys.iter().map(|k| cell(it.get(k))).collect());
    }
    t
}

/// A two-column FIELD / VALUE table of an object's top-level members (other values: one row).
pub fn key_values(v: &Value) -> Table {
    let mut t = Table::new(["field", "value"]);
    match v {
        Value::Object(m) => {
            for (k, x) in m {
                t.row(vec![k.clone(), cell(Some(x))]);
            }
        }
        other => t.row(vec!["value".to_owned(), cell(Some(other))]),
    }
    t
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn renders_aligned_and_escaped() {
        let mut t = Table::new(["id", "name"]);
        t.row(vec!["a".into(), "x\u{1b}[31m".into()]);
        t.row(vec!["bbb".into(), "y".into()]);
        let s = t.render(None);
        assert_eq!(s, "ID   NAME\na    x\\u{1b}[31m\nbbb  y\n");
    }

    #[test]
    fn generic_columns_put_id_first() {
        let items = vec![json!({"name": "n", "id": "i", "nested": {"a": 1}, "tags": ["a", "b"]})];
        let t = generic(&items);
        assert_eq!(t.render(None), "ID  NAME  TAGS\ni   n     a,b\n");
    }

    #[test]
    fn clips_cells() {
        let mut t = Table::new(["v"]);
        t.row(vec!["abcdefgh".into()]);
        assert_eq!(t.render(Some(4)), "V\nabc…\n");
    }
}
