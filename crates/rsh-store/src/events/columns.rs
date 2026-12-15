//! The column registry: every column the events table has, in order, built from
//! [`rsh_core::event::columns()`] plus three columns the store owns.
//!
//! Query builders name columns by string; [`ColumnRef::by_name`] is the only way to turn a name
//! into something that reaches SQL, so an identifier in generated SQL always comes from this
//! registry, never from the caller.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::OnceLock;

use rsh_core::event::{ColumnType, FlatRow, FlatValue};

/// Where a column comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ColumnOrigin {
    /// One of rsh-core's flat columns (`event::columns()`).
    Event,
    /// Maintained by this crate.
    Store,
}

/// One column of the events table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ColumnInfo {
    /// Name.
    pub name: &'static str,
    /// Logical type.
    pub ty: ColumnType,
    /// May be null.
    pub nullable: bool,
    /// Few distinct values.
    pub low_cardinality: bool,
    /// Origin.
    pub origin: ColumnOrigin,
    /// Whether rows returned by queries may include it (`store_text` is search-only).
    pub selectable: bool,
    /// What it holds.
    pub description: &'static str,
}

/// Name of the deduplication key column: `event.id`, or a digest of the event when it has none.
pub const KEY_COLUMN: &str = "store_event_key";
/// Name of the column holding when the row was written (assigned by the writer's clock).
pub const INSERTED_AT_COLUMN: &str = "store_inserted_at";
/// Name of the full-text haystack column.
pub const TEXT_COLUMN: &str = "store_text";

/// Columns concatenated (ASCII lower-cased, newline-separated) into `store_text` for
/// [`crate::events::Filter::Text`].
pub const TEXT_SOURCES: &[&str] = &[
    "url_original",
    "user_agent_original",
    "process_command_line",
    "rshoney_ssh_exec_command",
    "rshoney_db_statement",
    "rshoney_line_argument",
    "rshoney_ldap_filter",
    "dns_question_name",
    "file_name",
    "rshoney_smb_path",
    "rshoney_artifact_source_url",
];

/// Longest `store_text`, bytes (truncated at a character boundary).
pub const MAX_TEXT_BYTES: usize = 64 << 10;

const STORE_COLUMNS: &[ColumnInfo] = &[
    ColumnInfo {
        name: KEY_COLUMN,
        ty: ColumnType::String,
        nullable: false,
        low_cardinality: false,
        origin: ColumnOrigin::Store,
        selectable: true,
        description: "Deduplication key: event.id, or h: plus the SHA-256 of event_json.",
    },
    ColumnInfo {
        name: INSERTED_AT_COLUMN,
        ty: ColumnType::Timestamp,
        nullable: false,
        low_cardinality: false,
        origin: ColumnOrigin::Store,
        selectable: true,
        description: "When the store wrote the row (writer clock); orders the live feed.",
    },
    ColumnInfo {
        name: TEXT_COLUMN,
        ty: ColumnType::String,
        nullable: false,
        low_cardinality: false,
        origin: ColumnOrigin::Store,
        selectable: false,
        description: "Full-text haystack: free-text columns, ASCII lower-cased.",
    },
];

struct Registry {
    columns: Vec<ColumnInfo>,
    by_name: HashMap<&'static str, u16>,
    event_count: usize,
}

fn registry() -> &'static Registry {
    static REG: OnceLock<Registry> = OnceLock::new();
    REG.get_or_init(|| {
        let mut columns: Vec<ColumnInfo> = rsh_core::event::columns()
            .map(|c| ColumnInfo {
                name: c.name,
                ty: c.ty,
                nullable: c.nullable,
                low_cardinality: c.low_cardinality,
                origin: ColumnOrigin::Event,
                selectable: true,
                description: c.description,
            })
            .collect();
        let event_count = columns.len();
        columns.extend_from_slice(STORE_COLUMNS);
        let by_name = columns
            .iter()
            .enumerate()
            .filter_map(|(i, c)| u16::try_from(i).ok().map(|i| (c.name, i)))
            .collect();
        Registry {
            columns,
            by_name,
            event_count,
        }
    })
}

/// A column of the registry. Cheap to copy; only obtainable from the registry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ColumnRef(u16);

impl ColumnRef {
    /// The column with this exact name.
    pub fn by_name(name: &str) -> Option<ColumnRef> {
        registry().by_name.get(name).copied().map(ColumnRef)
    }

    /// Its description.
    pub fn info(self) -> &'static ColumnInfo {
        // The index was produced by the registry itself, so it is in bounds; fall back to the
        // first column rather than panic.
        let reg = registry();
        reg.columns
            .get(usize::from(self.0))
            .unwrap_or(&STORE_COLUMNS[0])
    }

    /// Its name.
    pub fn name(self) -> &'static str {
        self.info().name
    }

    /// Its type.
    pub fn ty(self) -> ColumnType {
        self.info().ty
    }

    /// Position in the table.
    pub fn index(self) -> usize {
        usize::from(self.0)
    }

    /// Every column, in table order.
    pub fn all() -> impl Iterator<Item = ColumnRef> {
        (0..registry().columns.len())
            .filter_map(|i| u16::try_from(i).ok())
            .map(ColumnRef)
    }

    /// rsh-core's flat columns only, in order.
    pub fn event_columns() -> impl Iterator<Item = ColumnRef> {
        (0..registry().event_count)
            .filter_map(|i| u16::try_from(i).ok())
            .map(ColumnRef)
    }

    /// Number of rsh-core flat columns.
    pub fn event_column_count() -> usize {
        registry().event_count
    }
}

/// Canonical text of an address as the store keeps it: IPv4-mapped IPv6 addresses read back as
/// IPv4 (the column type is `IPv6`, so the two spellings are one value).
pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

/// The address as the 16 bytes ClickHouse stores and orders by.
pub fn ip_to_v6(ip: IpAddr) -> Ipv6Addr {
    match ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped(),
        IpAddr::V6(v6) => v6,
    }
}

/// Normalises a flat value to what the store returns for it (canonical IP text).
pub fn normalise_value(col: ColumnRef, v: FlatValue) -> FlatValue {
    match (col.ty(), v) {
        (ColumnType::Ip, FlatValue::String(s)) => match s.parse::<IpAddr>() {
            Ok(ip) => FlatValue::String(canonical_ip(ip).to_string()),
            Err(_) => FlatValue::String(s),
        },
        (_, v) => v,
    }
}

/// Builds the full-text haystack of a row.
pub fn text_haystack(row: &FlatRow) -> String {
    let mut out = String::new();
    for name in TEXT_SOURCES {
        if let Some(FlatValue::String(s)) = row.get(name) {
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(s);
            if out.len() >= MAX_TEXT_BYTES {
                break;
            }
        }
    }
    if out.len() > MAX_TEXT_BYTES {
        let mut cut = MAX_TEXT_BYTES;
        while cut > 0 && !out.is_char_boundary(cut) {
            cut -= 1;
        }
        out.truncate(cut);
    }
    out.make_ascii_lowercase();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_matches_core_and_appends_store_columns() {
        let core: Vec<&str> = rsh_core::event::columns().map(|c| c.name).collect();
        let ours: Vec<&str> = ColumnRef::event_columns().map(|c| c.name()).collect();
        assert_eq!(core, ours);
        assert_eq!(ColumnRef::all().count(), core.len() + STORE_COLUMNS.len());
        for c in ColumnRef::all() {
            assert!(
                crate::config::is_identifier(c.name()),
                "column name {} is not a plain identifier",
                c.name()
            );
            assert_eq!(ColumnRef::by_name(c.name()), Some(c));
        }
        assert!(ColumnRef::by_name("nope").is_none());
        assert!(ColumnRef::by_name("timestamp; DROP TABLE events").is_none());
        for name in TEXT_SOURCES {
            assert!(ColumnRef::by_name(name).is_some(), "{name}");
        }
    }

    #[test]
    fn ip_canonicalisation() {
        let mapped: IpAddr = "::ffff:203.0.113.5".parse().unwrap();
        assert_eq!(canonical_ip(mapped).to_string(), "203.0.113.5");
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        assert_eq!(canonical_ip(v6), v6);
    }

    #[test]
    fn haystack_is_bounded_and_lowercase() {
        let row = FlatRow(vec![
            ("url_original", FlatValue::String("/A/B".into())),
            ("user_agent_original", FlatValue::String("X".repeat(70_000))),
            ("file_name", FlatValue::String("ÉÉ".into())),
        ]);
        let h = text_haystack(&row);
        assert!(h.len() <= MAX_TEXT_BYTES);
        assert!(h.starts_with("/a/b\nxxx"));
    }
}
