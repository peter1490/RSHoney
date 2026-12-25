//! The column registry: every column the events table has, in order, built from
//! [`rsh_core::event::columns()`], three columns the store owns, and the columns the store
//! derives from the event document (the client SYN, `rshoney.connection.client_syn`).
//!
//! Query builders name columns by string; [`ColumnRef::by_name`] is the only way to turn a name
//! into something that reaches SQL, so an identifier in generated SQL always comes from this
//! registry, never from the caller.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::OnceLock;

use rsh_core::event::{ClientSynDetail, ColumnType, FlatRow, FlatValue};
use serde::Deserialize;

/// Where a column comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ColumnOrigin {
    /// One of rsh-core's flat columns (`event::columns()`).
    Event,
    /// Maintained by this crate.
    Store,
    /// Taken by this crate from the event document. Not part of the default projection:
    /// queries name these columns to get them.
    Derived,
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

type SynValue = fn(&ClientSynDetail) -> FlatValue;

const fn syn(
    name: &'static str,
    ty: ColumnType,
    low_cardinality: bool,
    description: &'static str,
    value: SynValue,
) -> (ColumnInfo, SynValue) {
    let info = ColumnInfo {
        name,
        ty,
        nullable: true,
        low_cardinality,
        origin: ColumnOrigin::Derived,
        selectable: true,
        description,
    };
    (info, value)
}

fn text(v: Option<&String>) -> FlatValue {
    v.map_or(FlatValue::Null, |x| FlatValue::String(x.clone()))
}

fn number<T: Into<u64>>(v: Option<T>) -> FlatValue {
    v.map_or(FlatValue::Null, |x| FlatValue::UInt(x.into()))
}

fn flag(v: Option<bool>) -> FlatValue {
    v.map_or(FlatValue::Null, FlatValue::Bool)
}

use ColumnType as C;

/// The flat column set of the client SYN. Appended after the store's own columns, so that an
/// existing table gains them with `ADD COLUMN`. Every value is as received (hostile data).
#[rustfmt::skip]
const SYN_COLUMNS: &[(ColumnInfo, SynValue)] = &[
    syn("rshoney_connection_client_syn_headers", C::String, false,
        "Client SYN: IP and TCP headers verbatim, hexadecimal.", |s| text(s.headers.as_ref())),
    syn("rshoney_connection_client_syn_port_state", C::String, true,
        "Client SYN: state of the port hit.", |s| text(s.port_state.as_ref())),
    syn("rshoney_connection_client_syn_ip_version", C::UInt16, false,
        "Client SYN: IP version.", |s| number(s.ip.as_ref().and_then(|i| i.version))),
    syn("rshoney_connection_client_syn_ip_ttl", C::UInt16, false,
        "Client SYN: TTL or hop limit.", |s| number(s.ip.as_ref().and_then(|i| i.ttl))),
    syn("rshoney_connection_client_syn_ip_tos", C::UInt16, false,
        "Client SYN: TOS or traffic class.", |s| number(s.ip.as_ref().and_then(|i| i.tos))),
    syn("rshoney_connection_client_syn_ip_df", C::Bool, false,
        "Client SYN: don't-fragment bit.", |s| flag(s.ip.as_ref().and_then(|i| i.df))),
    syn("rshoney_connection_client_syn_ip_id", C::UInt16, false,
        "Client SYN: IP identification.", |s| number(s.ip.as_ref().and_then(|i| i.id))),
    syn("rshoney_connection_client_syn_ip_total_length", C::UInt16, false,
        "Client SYN: IP total length.", |s| number(s.ip.as_ref().and_then(|i| i.total_length))),
    syn("rshoney_connection_client_syn_ip_options", C::String, false,
        "Client SYN: IPv4 options or IPv6 extension headers, hexadecimal.",
        |s| text(s.ip.as_ref().and_then(|i| i.options.as_ref()))),
    syn("rshoney_connection_client_syn_ip_flow_label", C::UInt32, false,
        "Client SYN: IPv6 flow label.", |s| number(s.ip.as_ref().and_then(|i| i.flow_label))),
    syn("rshoney_connection_client_syn_window", C::UInt16, false,
        "Client SYN: TCP window.", |s| number(s.window)),
    syn("rshoney_connection_client_syn_seq", C::UInt32, false,
        "Client SYN: sequence number.", |s| number(s.seq)),
    syn("rshoney_connection_client_syn_ack", C::UInt32, false,
        "Client SYN: acknowledgment number.", |s| number(s.ack)),
    syn("rshoney_connection_client_syn_flags", C::String, true,
        "Client SYN: TCP flags as letters.", |s| text(s.flags.as_ref())),
    syn("rshoney_connection_client_syn_x2", C::UInt16, false,
        "Client SYN: TCP reserved bits.", |s| number(s.x2)),
    syn("rshoney_connection_client_syn_urgent", C::UInt16, false,
        "Client SYN: urgent pointer.", |s| number(s.urgent)),
    syn("rshoney_connection_client_syn_layout", C::String, false,
        "Client SYN: TCP option layout, wire order.", |s| text(s.layout.as_ref())),
    syn("rshoney_connection_client_syn_mss", C::UInt16, false,
        "Client SYN: MSS offered.", |s| number(s.mss)),
    syn("rshoney_connection_client_syn_window_scale", C::UInt16, false,
        "Client SYN: window-scale shift offered.", |s| number(s.window_scale)),
    syn("rshoney_connection_client_syn_sack_permitted", C::Bool, false,
        "Client SYN: SACK permitted.", |s| flag(s.sack_permitted)),
    syn("rshoney_connection_client_syn_timestamp_value", C::UInt32, false,
        "Client SYN: timestamp option, TSval.", |s| number(s.timestamp.map(|t| t.0))),
    syn("rshoney_connection_client_syn_timestamp_echo", C::UInt32, false,
        "Client SYN: timestamp option, TSecr.", |s| number(s.timestamp.map(|t| t.1))),
    syn("rshoney_connection_client_syn_options_malformed", C::Bool, false,
        "Client SYN: the options area was malformed.", |s| flag(s.options_malformed)),
    syn("rshoney_connection_client_syn_data_after_eol", C::Bool, false,
        "Client SYN: data followed an end-of-options byte.", |s| flag(s.data_after_eol)),
    syn("rshoney_connection_client_syn_ecn_setup", C::Bool, false,
        "Client SYN: ECN setup (ECE and CWR).", |s| flag(s.ecn_setup)),
    syn("rshoney_connection_client_syn_payload_len", C::UInt64, false,
        "Client SYN: payload bytes carried.", |s| number(s.payload_len)),
];

/// The expression that reads a derived column out of `event_json`: the column's `DEFAULT` in
/// ClickHouse, so that a row written before the column existed has its value too. `None` for
/// a column that is not derived.
pub(crate) fn derived_default(c: &ColumnInfo) -> Option<String> {
    if c.origin != ColumnOrigin::Derived {
        return None;
    }
    let field = c.name.strip_prefix("rshoney_connection_client_syn_")?;
    let path = match field.strip_prefix("ip_") {
        Some(f) => format!("'ip', '{f}'"),
        // The two values of the timestamp option are an array in the document.
        None if field == "timestamp_value" => "'timestamp', 1".to_owned(),
        None if field == "timestamp_echo" => "'timestamp', 2".to_owned(),
        None => format!("'{field}'"),
    };
    let ty = match c.ty {
        ColumnType::String | ColumnType::Json => "String",
        ColumnType::UInt16 => "UInt16",
        ColumnType::UInt32 => "UInt32",
        ColumnType::UInt64 => "UInt64",
        ColumnType::Int64 => "Int64",
        ColumnType::Float64 => "Float64",
        ColumnType::Bool => "Bool",
        _ => return None,
    };
    Some(format!(
        "JSONExtract(`event_json`, 'rshoney', 'connection', 'client_syn', {path}, \
         'Nullable({ty})')"
    ))
}

/// The values of the derived columns, in registry order, read from an event document. All
/// null when it has no client SYN, or one this build cannot read.
pub(crate) fn derived_values(event_json: &str) -> Vec<FlatValue> {
    #[derive(Deserialize)]
    struct Doc {
        rshoney: Option<Sections>,
    }
    #[derive(Deserialize)]
    struct Sections {
        connection: Option<Connection>,
    }
    #[derive(Deserialize)]
    struct Connection {
        client_syn: Option<ClientSynDetail>,
    }
    // Most events carry none: those are not parsed again.
    let syn = event_json
        .contains("\"client_syn\"")
        .then(|| serde_json::from_str::<Doc>(event_json).ok())
        .flatten()
        .and_then(|d| d.rshoney?.connection?.client_syn);
    SYN_COLUMNS
        .iter()
        .map(|(_, value)| syn.as_ref().map_or(FlatValue::Null, value))
        .collect()
}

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
        columns.extend(SYN_COLUMNS.iter().map(|(info, _)| *info));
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

    /// The columns derived from the event document, in order.
    pub fn derived_columns() -> impl Iterator<Item = ColumnRef> {
        ColumnRef::all().filter(|c| c.info().origin == ColumnOrigin::Derived)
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
        assert_eq!(
            ColumnRef::all().count(),
            core.len() + STORE_COLUMNS.len() + SYN_COLUMNS.len()
        );
        assert_eq!(ColumnRef::derived_columns().count(), SYN_COLUMNS.len());
        for (i, c) in ColumnRef::derived_columns().enumerate() {
            assert_eq!(c.index(), core.len() + STORE_COLUMNS.len() + i);
        }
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
