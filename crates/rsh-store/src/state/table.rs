//! Table descriptions shared by the PostgreSQL backend, the in-memory double and the DDL.
//!
//! Every entity table has the same metadata columns — `id uuid` (a typed rsh-core identifier),
//! `revision` (optimistic concurrency, starts at 1), `created_at`, `updated_at`, `deleted_at`
//! (soft delete) — followed by the entity's own columns. Tables flagged `history` also keep
//! `<table>_history` with one JSON snapshot per revision.

use std::fmt::Write as _;

use rsh_core::Timestamp;
use serde::Serialize;

use super::value::{SqlType, SqlValue};

/// One entity column.
#[derive(Clone, Copy, Debug)]
pub struct ColumnSpec {
    /// Name.
    pub name: &'static str,
    /// Type.
    pub ty: SqlType,
    /// Whether `NULL` is accepted.
    pub nullable: bool,
    /// Accepted values of a closed vocabulary (empty: any).
    pub allowed: fn() -> Vec<&'static str>,
}

/// A row-level rule beyond types and nullability.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Check {
    /// When both columns are set they differ (two-person rule, no self-links).
    Distinct(&'static str, &'static str),
}

/// A table.
#[derive(Debug)]
pub struct TableSpec {
    /// Table name.
    pub name: &'static str,
    /// Prefix of the identifiers stored in `id`.
    pub id_prefix: &'static str,
    /// Entity columns, after the metadata columns.
    pub columns: &'static [ColumnSpec],
    /// Unique column sets (rows soft-deleted do not count; `NULL`s are distinct).
    pub unique: &'static [&'static [&'static str]],
    /// Foreign keys: column, referenced table (its `id`).
    pub references: &'static [(&'static str, &'static str)],
    /// Row rules.
    pub checks: &'static [Check],
    /// Extra (non-unique) indexes.
    pub indexes: &'static [&'static [&'static str]],
    /// Indexes added by a migration after the one that created the table (which never
    /// changes): [`TableSpec::later_ddl`].
    pub later_indexes: &'static [&'static [&'static str]],
    /// Columns (nullable ones) added by a migration after the one that created the table:
    /// [`TableSpec::later_columns_ddl`].
    pub later_columns: &'static [&'static str],
    /// Whether rows are soft-deleted (else delete removes them).
    pub soft_delete: bool,
    /// Whether every revision is kept in `<table>_history`.
    pub history: bool,
}

/// Metadata columns, usable in list conditions.
pub const META_COLUMNS: &[(&str, SqlType)] = &[
    ("id", SqlType::Uuid),
    ("revision", SqlType::BigInt),
    ("created_at", SqlType::Timestamp),
    ("updated_at", SqlType::Timestamp),
    ("deleted_at", SqlType::Timestamp),
];

impl TableSpec {
    /// Position of an entity column.
    pub fn column_index(&self, name: &str) -> Option<usize> {
        self.columns.iter().position(|c| c.name == name)
    }

    /// Type of a column (metadata or entity), if it exists.
    pub fn column_type(&self, name: &str) -> Option<SqlType> {
        META_COLUMNS
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, t)| *t)
            .or_else(|| self.columns.iter().find(|c| c.name == name).map(|c| c.ty))
    }

    /// Name of the history table.
    pub fn history_table(&self) -> String {
        format!("{}_history", self.name)
    }

    /// Checks a row against types, nullability, vocabularies, values PostgreSQL refuses and
    /// row rules; returns it normalised (timestamps truncated to microseconds).
    pub fn validate_row(&self, row: Vec<SqlValue>) -> Result<Vec<SqlValue>, String> {
        if row.len() != self.columns.len() {
            return Err(format!(
                "{}: {} values for {} columns",
                self.name,
                row.len(),
                self.columns.len()
            ));
        }
        let mut out = Vec::with_capacity(row.len());
        for (c, v) in self.columns.iter().zip(row) {
            if v.is_null() && !c.nullable {
                return Err(format!("{}.{} must not be null", self.name, c.name));
            }
            if !v.matches(c.ty) {
                return Err(format!("{}.{}: value of the wrong type", self.name, c.name));
            }
            if let Some(p) = v.problem() {
                return Err(format!("{}.{}: {p}", self.name, c.name));
            }
            if let SqlValue::Text(s) = &v {
                let allowed = (c.allowed)();
                if !allowed.is_empty() && !allowed.contains(&s.as_str()) {
                    return Err(format!("{}.{}: value not in vocabulary", self.name, c.name));
                }
            }
            out.push(v.normalised());
        }
        for check in self.checks {
            match check {
                Check::Distinct(a, b) => {
                    let (Some(ia), Some(ib)) = (self.column_index(a), self.column_index(b)) else {
                        continue;
                    };
                    if let (Some(x), Some(y)) = (out.get(ia), out.get(ib))
                        && !x.is_null()
                        && x == y
                    {
                        return Err(format!("{}: {a} and {b} must differ", self.name));
                    }
                }
            }
        }
        Ok(out)
    }

    /// The `ALTER TABLE` statements of [`TableSpec::later_columns`], one a line, for the
    /// migration that adds them.
    pub fn later_columns_ddl(&self) -> String {
        self.columns
            .iter()
            .filter(|c| self.later_columns.contains(&c.name))
            .map(|c| {
                format!(
                    "ALTER TABLE {} ADD COLUMN IF NOT EXISTS {} {};\n",
                    self.name,
                    c.name,
                    c.ty.pg()
                )
            })
            .collect()
    }

    /// The `CREATE INDEX` statements of [`TableSpec::later_indexes`], one a line, for the
    /// migration that adds them.
    pub fn later_ddl(&self) -> String {
        self.later_indexes
            .iter()
            .map(|cols| self.index_ddl(cols))
            .collect()
    }

    fn index_ddl(&self, cols: &[&str]) -> String {
        format!(
            "CREATE INDEX IF NOT EXISTS {}_{}_idx ON {} ({});\n",
            self.name,
            cols.join("_"),
            self.name,
            cols.join(", ")
        )
    }

    /// `CREATE TABLE IF NOT EXISTS …` plus its indexes (and the history table), as written in
    /// the migrations. Used to write migrations and to check them (`state::migrations` tests).
    pub fn ddl(&self) -> String {
        let mut s = String::new();
        let _ = writeln!(s, "CREATE TABLE IF NOT EXISTS {} (", self.name);
        let mut lines = vec![
            "    id uuid PRIMARY KEY".to_string(),
            "    revision bigint NOT NULL CHECK (revision > 0)".to_string(),
            "    created_at timestamptz NOT NULL".to_string(),
            "    updated_at timestamptz NOT NULL".to_string(),
            "    deleted_at timestamptz".to_string(),
        ];
        for c in self.columns {
            if self.later_columns.contains(&c.name) {
                continue;
            }
            let mut l = format!("    {} {}", c.name, c.ty.pg());
            if !c.nullable {
                l.push_str(" NOT NULL");
            }
            if c.ty == SqlType::TextArray && !c.nullable {
                l.push_str(" DEFAULT '{}'");
            }
            if let Some((_, t)) = self.references.iter().find(|(col, _)| *col == c.name) {
                let _ = write!(l, " REFERENCES {t} (id)");
            }
            let allowed = (c.allowed)();
            if !allowed.is_empty() {
                let list: Vec<String> = allowed.iter().map(|v| format!("'{v}'")).collect();
                let _ = write!(l, " CHECK ({} IN ({}))", c.name, list.join(", "));
            }
            lines.push(l);
        }
        for check in self.checks {
            match check {
                Check::Distinct(a, b) => lines.push(format!(
                    "    CONSTRAINT {}_{a}_{b}_distinct CHECK ({a} IS NULL OR {b} IS NULL OR {a} <> {b})",
                    self.name
                )),
            }
        }
        let _ = writeln!(s, "{}\n);", lines.join(",\n"));
        for cols in self.unique {
            let where_ = if self.soft_delete {
                " WHERE deleted_at IS NULL"
            } else {
                ""
            };
            let _ = writeln!(
                s,
                "CREATE UNIQUE INDEX IF NOT EXISTS {}_{}_key ON {} ({}){where_};",
                self.name,
                cols.join("_"),
                self.name,
                cols.join(", ")
            );
        }
        let mut indexed: Vec<Vec<&str>> = self.indexes.iter().map(|c| c.to_vec()).collect();
        for (col, _) in self.references {
            let already = self.unique.iter().any(|u| u.first() == Some(col))
                || indexed.iter().any(|i| i.first() == Some(col));
            if !already {
                indexed.push(vec![col]);
            }
        }
        for cols in indexed {
            s.push_str(&self.index_ddl(&cols));
        }
        if self.history {
            let _ = writeln!(
                s,
                "CREATE TABLE IF NOT EXISTS {} (\n    id uuid NOT NULL,\n    revision bigint NOT NULL,\n    \
                 operation text NOT NULL CHECK (operation IN ('insert', 'update', 'delete', 'restore')),\n    \
                 changed_at timestamptz NOT NULL,\n    changed_by text NOT NULL,\n    \
                 snapshot jsonb NOT NULL,\n    PRIMARY KEY (id, revision)\n);",
                self.history_table()
            );
        }
        s
    }
}

/// Metadata of a stored row.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Meta {
    /// Revision: 1 on insert, +1 on every update, delete or restore.
    pub revision: i64,
    /// Insert time (the writer's clock, microseconds).
    pub created_at: Timestamp,
    /// Last change.
    pub updated_at: Timestamp,
    /// Soft-delete time.
    pub deleted_at: Option<Timestamp>,
}

/// A stored row: id, metadata and entity columns in [`TableSpec::columns`] order.
#[derive(Clone, Debug, PartialEq)]
pub struct StoredRow {
    /// Identifier.
    pub id: uuid::Uuid,
    /// Metadata.
    pub meta: Meta,
    /// Entity columns.
    pub values: Vec<SqlValue>,
}

/// A history entry.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct HistoryEntry {
    /// Revision this snapshot is of.
    pub revision: i64,
    /// What happened.
    pub operation: HistoryOp,
    /// When.
    pub changed_at: Timestamp,
    /// Who (principal).
    pub changed_by: String,
    /// The row after the change, as JSON (`{column: value}` plus metadata).
    pub snapshot: serde_json::Value,
}

/// History operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HistoryOp {
    /// Inserted.
    Insert,
    /// Updated.
    Update,
    /// Soft-deleted.
    Delete,
    /// Restored after a soft delete.
    Restore,
}

impl HistoryOp {
    /// Stored text.
    pub fn as_str(self) -> &'static str {
        match self {
            HistoryOp::Insert => "insert",
            HistoryOp::Update => "update",
            HistoryOp::Delete => "delete",
            HistoryOp::Restore => "restore",
        }
    }

    /// Parses stored text.
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "insert" => HistoryOp::Insert,
            "update" => HistoryOp::Update,
            "delete" => HistoryOp::Delete,
            "restore" => HistoryOp::Restore,
            _ => return None,
        })
    }
}

/// History snapshot of a row.
pub fn snapshot(spec: &TableSpec, row: &StoredRow) -> serde_json::Value {
    let mut m = serde_json::Map::new();
    m.insert("id".into(), serde_json::Value::String(row.id.to_string()));
    m.insert(
        "revision".into(),
        serde_json::Value::from(row.meta.revision),
    );
    m.insert(
        "deleted_at".into(),
        row.meta.deleted_at.map_or(serde_json::Value::Null, |t| {
            serde_json::Value::String(t.to_string())
        }),
    );
    for (c, v) in spec.columns.iter().zip(&row.values) {
        m.insert(c.name.into(), v.to_json());
    }
    serde_json::Value::Object(m)
}
