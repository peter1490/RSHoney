//! The README's dataset and column tables are generated from the code. This test fails when they
//! are stale; `RSH_UPDATE_README=1 cargo test --test readme` rewrites them in place.

use std::path::PathBuf;

use rsh_core::Dataset;
use rsh_core::event::columns;
use rsh_core::schema::event_schema;
use serde_json::Value;

const DATASETS: (&str, &str) = ("<!-- datasets:begin -->", "<!-- datasets:end -->");
const COLUMNS: (&str, &str) = ("<!-- columns:begin -->", "<!-- columns:end -->");

fn readme_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("README.md")
}

fn cell(text: &str) -> String {
    text.replace('|', "\\|").replace('\n', " ")
}

fn dataset_table() -> String {
    let schema = event_schema();
    let descriptions = schema
        .pointer("/$defs/Dataset/oneOf")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let describe = |name: &str| {
        descriptions
            .iter()
            .find(|v| v.get("const").and_then(Value::as_str) == Some(name))
            .and_then(|v| v.get("description").and_then(Value::as_str))
            .unwrap_or("")
            .to_owned()
    };
    let mut out = String::from(
        "| `event.dataset` | What it records | Detail section | `event.kind` | `event.category` |\n\
         |---|---|---|---|---|\n",
    );
    for d in Dataset::ALL {
        let categories: Vec<String> = d
            .default_categories()
            .iter()
            .map(|c| format!("`{}`", c.as_str()))
            .collect();
        out.push_str(&format!(
            "| `{}` | {} | `{}` | `{}` | {} |\n",
            d.as_str(),
            cell(&describe(d.as_str())),
            d.primary_section(),
            d.default_kind().as_str(),
            categories.join(", "),
        ));
    }
    out
}

fn column_table() -> String {
    let mut out = String::from(
        "| # | Column | Type | Null | Low card. | Source | Description |\n\
         |---|---|---|---|---|---|---|\n",
    );
    for (i, c) in columns().enumerate() {
        out.push_str(&format!(
            "| {} | `{}` | {:?} | {} | {} | `{}` | {} |\n",
            i + 1,
            c.name,
            c.ty,
            if c.nullable { "yes" } else { "" },
            if c.low_cardinality { "yes" } else { "" },
            c.source,
            cell(c.description),
        ));
    }
    out
}

/// Replaces the text between `markers` with `body`.
fn splice(text: &str, markers: (&str, &str), body: &str) -> String {
    let start = text
        .find(markers.0)
        .unwrap_or_else(|| panic!("README lacks {}", markers.0));
    let end = text
        .find(markers.1)
        .unwrap_or_else(|| panic!("README lacks {}", markers.1));
    assert!(start < end, "markers out of order");
    let head = &text[..start + markers.0.len()];
    let tail = &text[end..];
    format!("{head}\n{body}{tail}")
}

#[test]
fn readme_tables_are_fresh() {
    let path = readme_path();
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let fresh = splice(
        &splice(&text, DATASETS, &dataset_table()),
        COLUMNS,
        &column_table(),
    );
    if std::env::var_os("RSH_UPDATE_README").is_some() {
        std::fs::write(&path, &fresh).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        return;
    }
    assert!(
        text == fresh,
        "README tables are stale: run `RSH_UPDATE_README=1 cargo test --test readme` in crates/rsh-core"
    );
}

#[test]
fn readme_names_every_dataset_and_column() {
    let text = std::fs::read_to_string(readme_path()).unwrap_or_default();
    for d in Dataset::ALL {
        assert!(
            text.contains(&format!("`{}`", d.as_str())),
            "{} missing",
            d.as_str()
        );
    }
    for c in columns() {
        assert!(
            text.contains(&format!("`{}`", c.name)),
            "{} missing",
            c.name
        );
    }
}
