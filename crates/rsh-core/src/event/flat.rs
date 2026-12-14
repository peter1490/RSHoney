//! Stable flat projection of an [`Event`] for a column store.
//!
//! [`columns()`] is the static, ordered column list with types; [`Event::to_flat_row`] returns
//! one value per column, in the same order. The store crate derives its DDL from `columns()`.
//! Columns are only ever appended: renaming or removing one is a schema migration.
//!
//! The last column, `event_json`, holds the whole event as canonical JSON (with any clear-text
//! secret redacted), so the row is lossless even for fields that have no column of their own.
//! No column ever carries a clear-text secret.

use std::fmt::Display;
use std::net::IpAddr;

use serde::Serialize;

use crate::event::Event;
use crate::timestamp::Timestamp;

/// Logical column type. The store maps it to its own types (for example ClickHouse
/// `String`, `UInt16`, `DateTime64(9, 'UTC')`, `IPv6`, `Array(String)`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ColumnType {
    /// UTF-8 text.
    String,
    /// Unsigned 16-bit integer.
    UInt16,
    /// Unsigned 32-bit integer.
    UInt32,
    /// Unsigned 64-bit integer.
    UInt64,
    /// Signed 64-bit integer.
    Int64,
    /// 64-bit float.
    Float64,
    /// Boolean.
    Bool,
    /// UTC timestamp, nanosecond precision.
    Timestamp,
    /// IP address in text form (v4 or v6).
    Ip,
    /// Array of text values (never null; empty when absent).
    StringArray,
    /// JSON document as text.
    Json,
}

/// One column of the flat projection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Column {
    /// Column name (`snake_case`, unique).
    pub name: &'static str,
    /// Logical type.
    pub ty: ColumnType,
    /// Whether the value may be null.
    pub nullable: bool,
    /// Storage hint: few distinct values (dictionary-encode).
    pub low_cardinality: bool,
    /// Dotted path of the event field it comes from.
    pub source: &'static str,
    /// What it holds.
    pub description: &'static str,
}

/// A value of the flat projection.
#[derive(Clone, Debug, PartialEq)]
pub enum FlatValue {
    /// Absent.
    Null,
    /// Boolean.
    Bool(bool),
    /// Unsigned integer (`UInt16`, `UInt32`, `UInt64`).
    UInt(u64),
    /// Signed integer.
    Int(i64),
    /// Float.
    Float(f64),
    /// Text (`String`, `Ip`, `Json`).
    String(String),
    /// Timestamp.
    Timestamp(Timestamp),
    /// Array of text.
    StringArray(Vec<String>),
}

impl FlatValue {
    /// Whether this value is acceptable for a column of type `ty`.
    pub fn fits(&self, column: &Column) -> bool {
        match (self, column.ty) {
            (FlatValue::Null, _) => column.nullable,
            (FlatValue::Bool(_), ColumnType::Bool) => true,
            (FlatValue::UInt(v), ColumnType::UInt16) => *v <= u64::from(u16::MAX),
            (FlatValue::UInt(v), ColumnType::UInt32) => *v <= u64::from(u32::MAX),
            (FlatValue::UInt(_), ColumnType::UInt64) => true,
            (FlatValue::Int(_), ColumnType::Int64) => true,
            (FlatValue::Float(f), ColumnType::Float64) => f.is_finite(),
            (FlatValue::String(_), ColumnType::String | ColumnType::Json) => true,
            (FlatValue::String(s), ColumnType::Ip) => s.parse::<IpAddr>().is_ok(),
            (FlatValue::Timestamp(_), ColumnType::Timestamp) => true,
            (FlatValue::StringArray(_), ColumnType::StringArray) => true,
            _ => false,
        }
    }
}

/// One row: `(column name, value)` pairs in [`columns()`] order.
#[derive(Clone, Debug, PartialEq)]
pub struct FlatRow(pub Vec<(&'static str, FlatValue)>);

impl FlatRow {
    /// Value of the named column.
    pub fn get(&self, name: &str) -> Option<&FlatValue> {
        self.0.iter().find(|(n, _)| *n == name).map(|(_, v)| v)
    }
}

struct ColumnDef {
    column: Column,
    extract: fn(&Event) -> FlatValue,
}

const N: u8 = 1; // nullable
const L: u8 = 2; // low cardinality
const NL: u8 = N | L;
const R: u8 = 0; // required, high cardinality
const RL: u8 = L; // required, low cardinality

const fn def(
    name: &'static str,
    ty: ColumnType,
    flags: u8,
    source: &'static str,
    description: &'static str,
    extract: fn(&Event) -> FlatValue,
) -> ColumnDef {
    ColumnDef {
        column: Column {
            name,
            ty,
            nullable: flags & N != 0,
            low_cardinality: flags & L != 0,
            source,
            description,
        },
        extract,
    }
}

fn s(v: Option<&String>) -> FlatValue {
    v.map_or(FlatValue::Null, |x| FlatValue::String(x.clone()))
}

fn d<T: Display>(v: Option<T>) -> FlatValue {
    v.map_or(FlatValue::Null, |x| FlatValue::String(x.to_string()))
}

fn u<T: Into<u64>>(v: Option<T>) -> FlatValue {
    v.map_or(FlatValue::Null, |x| FlatValue::UInt(x.into()))
}

fn i(v: Option<i64>) -> FlatValue {
    v.map_or(FlatValue::Null, FlatValue::Int)
}

fn f(v: Option<f64>) -> FlatValue {
    match v {
        Some(x) if x.is_finite() => FlatValue::Float(x),
        _ => FlatValue::Null,
    }
}

fn b(v: Option<bool>) -> FlatValue {
    v.map_or(FlatValue::Null, FlatValue::Bool)
}

fn t(v: Option<Timestamp>) -> FlatValue {
    v.map_or(FlatValue::Null, FlatValue::Timestamp)
}

fn a<T: ToString>(v: Option<&Vec<T>>) -> FlatValue {
    FlatValue::StringArray(v.map_or_else(Vec::new, |x| x.iter().map(ToString::to_string).collect()))
}

use ColumnType as C;

#[rustfmt::skip]
static DEFS: &[ColumnDef] = &[
    // --- Envelope --------------------------------------------------------------------------
    def("timestamp", C::Timestamp, R, "@timestamp", "When the activity happened (UTC).",
        |e| FlatValue::Timestamp(e.timestamp)),
    def("event_id", C::String, N, "event.id", "Unique event identifier.",
        |e| s(e.event.id.as_ref())),
    def("event_dataset", C::String, RL, "event.dataset", "Dataset (payload type).",
        |e| FlatValue::String(e.event.dataset.as_str().to_owned())),
    def("event_kind", C::String, NL, "event.kind", "ECS kind.",
        |e| d(e.event.kind.as_ref())),
    def("event_category", C::StringArray, RL, "event.category", "ECS categories.",
        |e| a(e.event.category.as_ref())),
    def("event_type", C::StringArray, RL, "event.type", "ECS types.",
        |e| a(e.event.event_type.as_ref())),
    def("event_action", C::String, NL, "event.action", "Action.",
        |e| s(e.event.action.as_ref())),
    def("event_outcome", C::String, NL, "event.outcome", "Outcome.",
        |e| d(e.event.outcome.as_ref())),
    def("event_severity", C::Int64, N, "event.severity", "Numeric severity.",
        |e| i(e.event.severity)),
    def("event_duration", C::UInt64, N, "event.duration", "Duration, nanoseconds.",
        |e| u(e.event.duration)),
    def("event_ingested", C::Timestamp, N, "event.ingested", "When the pipeline ingested it.",
        |e| t(e.event.ingested)),
    // --- Source and destination ------------------------------------------------------------
    def("source_ip", C::Ip, N, "source.ip", "Attacker (or twin) address.",
        |e| d(e.source.as_ref().and_then(|x| x.ip))),
    def("source_port", C::UInt16, N, "source.port", "Source port.",
        |e| u(e.source.as_ref().and_then(|x| x.port))),
    def("source_domain", C::String, N, "source.domain", "Source domain (reverse DNS).",
        |e| s(e.source.as_ref().and_then(|x| x.domain.as_ref()))),
    def("source_bytes", C::UInt64, N, "source.bytes", "Bytes sent by the source.",
        |e| u(e.source.as_ref().and_then(|x| x.bytes))),
    def("source_packets", C::UInt64, N, "source.packets", "Packets sent by the source.",
        |e| u(e.source.as_ref().and_then(|x| x.packets))),
    def("source_as_number", C::UInt32, N, "source.as.number", "Source autonomous system.",
        |e| u(e.source.as_ref().and_then(|x| x.autonomous_system.as_ref()).and_then(|x| x.number))),
    def("source_as_organization_name", C::String, NL, "source.as.organization.name",
        "Holder of the source autonomous system.",
        |e| s(e.source.as_ref().and_then(|x| x.autonomous_system.as_ref())
            .and_then(|x| x.organization.as_ref()).and_then(|x| x.name.as_ref()))),
    def("source_geo_country_iso_code", C::String, NL, "source.geo.country_iso_code",
        "Source country.",
        |e| s(e.source.as_ref().and_then(|x| x.geo.as_ref()).and_then(|x| x.country_iso_code.as_ref()))),
    def("destination_ip", C::Ip, N, "destination.ip", "Decoy (or outbound target) address.",
        |e| d(e.destination.as_ref().and_then(|x| x.ip))),
    def("destination_port", C::UInt16, N, "destination.port", "Destination port.",
        |e| u(e.destination.as_ref().and_then(|x| x.port))),
    def("destination_domain", C::String, N, "destination.domain", "Destination domain.",
        |e| s(e.destination.as_ref().and_then(|x| x.domain.as_ref()))),
    def("destination_bytes", C::UInt64, N, "destination.bytes", "Bytes sent by the destination.",
        |e| u(e.destination.as_ref().and_then(|x| x.bytes))),
    def("destination_packets", C::UInt64, N, "destination.packets",
        "Packets sent by the destination.",
        |e| u(e.destination.as_ref().and_then(|x| x.packets))),
    // --- Network and related ---------------------------------------------------------------
    def("network_transport", C::String, NL, "network.transport", "Transport.",
        |e| s(e.network.as_ref().and_then(|x| x.transport.as_ref()))),
    def("network_protocol", C::String, NL, "network.protocol", "Application protocol.",
        |e| s(e.network.as_ref().and_then(|x| x.protocol.as_ref()))),
    def("network_direction", C::String, NL, "network.direction", "Direction.",
        |e| s(e.network.as_ref().and_then(|x| x.direction.as_ref()))),
    def("network_community_id", C::String, N, "network.community_id", "Community ID flow hash.",
        |e| s(e.network.as_ref().and_then(|x| x.community_id.as_ref()))),
    def("related_ip", C::StringArray, R, "related.ip", "Every IP address in the event.",
        |e| a(e.related.as_ref().and_then(|x| x.ip.as_ref()))),
    def("related_user", C::StringArray, R, "related.user", "Every user name in the event.",
        |e| a(e.related.as_ref().and_then(|x| x.user.as_ref()))),
    def("related_hash", C::StringArray, R, "related.hash", "Every hash in the event.",
        |e| a(e.related.as_ref().and_then(|x| x.hash.as_ref()))),
    // --- TLS -------------------------------------------------------------------------------
    def("tls_version", C::String, NL, "tls.version", "TLS version.",
        |e| s(e.tls.as_ref().and_then(|x| x.version.as_ref()))),
    def("tls_cipher", C::String, NL, "tls.cipher", "Negotiated cipher suite.",
        |e| s(e.tls.as_ref().and_then(|x| x.cipher.as_ref()))),
    def("tls_established", C::Bool, N, "tls.established", "Handshake completed.",
        |e| b(e.tls.as_ref().and_then(|x| x.established))),
    def("tls_next_protocol", C::String, NL, "tls.next_protocol", "Negotiated ALPN.",
        |e| s(e.tls.as_ref().and_then(|x| x.next_protocol.as_ref()))),
    def("tls_client_server_name", C::String, N, "tls.client.server_name", "SNI.",
        |e| s(e.tls.as_ref().and_then(|x| x.client.as_ref()).and_then(|x| x.server_name.as_ref()))),
    def("tls_client_ja3", C::String, N, "tls.client.ja3", "JA3.",
        |e| s(e.tls.as_ref().and_then(|x| x.client.as_ref()).and_then(|x| x.ja3.as_ref()))),
    def("tls_client_ja4", C::String, N, "tls.client.ja4", "JA4.",
        |e| s(e.tls.as_ref().and_then(|x| x.client.as_ref()).and_then(|x| x.ja4.as_ref()))),
    def("tls_server_ja3s", C::String, N, "tls.server.ja3s", "JA3S of our server hello.",
        |e| s(e.tls.as_ref().and_then(|x| x.server.as_ref()).and_then(|x| x.ja3s.as_ref()))),
    // --- HTTP, URL, user agent, user ---------------------------------------------------------
    def("http_version", C::String, NL, "http.version", "HTTP version.",
        |e| s(e.http.as_ref().and_then(|x| x.version.as_ref()))),
    def("http_request_method", C::String, NL, "http.request.method", "Method as sent.",
        |e| s(e.http.as_ref().and_then(|x| x.request.as_ref()).and_then(|x| x.method.as_ref()))),
    def("http_request_body_bytes", C::UInt64, N, "http.request.body.bytes", "Request body size.",
        |e| u(e.http.as_ref().and_then(|x| x.request.as_ref()).and_then(|x| x.body.as_ref())
            .and_then(|x| x.bytes))),
    def("http_response_status_code", C::UInt16, N, "http.response.status_code", "Status code.",
        |e| u(e.http.as_ref().and_then(|x| x.response.as_ref()).and_then(|x| x.status_code))),
    def("http_response_body_bytes", C::UInt64, N, "http.response.body.bytes",
        "Response body size.",
        |e| u(e.http.as_ref().and_then(|x| x.response.as_ref()).and_then(|x| x.body.as_ref())
            .and_then(|x| x.bytes))),
    def("url_original", C::String, N, "url.original", "Request target as sent.",
        |e| s(e.url.as_ref().and_then(|x| x.original.as_ref()))),
    def("url_path", C::String, N, "url.path", "Path.",
        |e| s(e.url.as_ref().and_then(|x| x.path.as_ref()))),
    def("url_query", C::String, N, "url.query", "Query string.",
        |e| s(e.url.as_ref().and_then(|x| x.query.as_ref()))),
    def("url_domain", C::String, N, "url.domain", "Host part.",
        |e| s(e.url.as_ref().and_then(|x| x.domain.as_ref()))),
    def("user_agent_original", C::String, N, "user_agent.original", "User agent as sent.",
        |e| s(e.user_agent.as_ref().and_then(|x| x.original.as_ref()))),
    def("user_name", C::String, N, "user.name", "User name presented.",
        |e| s(e.user.as_ref().and_then(|x| x.name.as_ref()))),
    def("user_domain", C::String, N, "user.domain", "Domain, realm or database.",
        |e| s(e.user.as_ref().and_then(|x| x.domain.as_ref()))),
    // --- DNS, process, file, rule --------------------------------------------------------------
    def("dns_question_name", C::String, N, "dns.question.name", "Name queried.",
        |e| s(e.dns.as_ref().and_then(|x| x.question.as_ref()).and_then(|x| x.name.as_ref()))),
    def("dns_question_type", C::String, NL, "dns.question.type", "Record type queried.",
        |e| s(e.dns.as_ref().and_then(|x| x.question.as_ref()).and_then(|x| x.record_type.as_ref()))),
    def("dns_response_code", C::String, NL, "dns.response_code", "Response code.",
        |e| s(e.dns.as_ref().and_then(|x| x.response_code.as_ref()))),
    def("process_command_line", C::String, N, "process.command_line", "Command line.",
        |e| s(e.process.as_ref().and_then(|x| x.command_line.as_ref()))),
    def("process_working_directory", C::String, N, "process.working_directory",
        "Working directory.",
        |e| s(e.process.as_ref().and_then(|x| x.working_directory.as_ref()))),
    def("process_exit_code", C::Int64, N, "process.exit_code", "Exit code.",
        |e| i(e.process.as_ref().and_then(|x| x.exit_code))),
    def("file_name", C::String, N, "file.name", "File name.",
        |e| s(e.file.as_ref().and_then(|x| x.name.as_ref()))),
    def("file_path", C::String, N, "file.path", "File path.",
        |e| s(e.file.as_ref().and_then(|x| x.path.as_ref()))),
    def("file_size", C::UInt64, N, "file.size", "File size.",
        |e| u(e.file.as_ref().and_then(|x| x.size))),
    def("file_mime_type", C::String, NL, "file.mime_type", "Sniffed MIME type.",
        |e| s(e.file.as_ref().and_then(|x| x.mime_type.as_ref()))),
    def("file_hash_sha256", C::String, N, "file.hash.sha256", "SHA-256 of the file.",
        |e| s(e.file.as_ref().and_then(|x| x.hash.as_ref()).and_then(|x| x.sha256.as_ref()))),
    def("rule_name", C::String, NL, "rule.name", "Rule behind an alert.",
        |e| s(e.rule.as_ref().and_then(|x| x.name.as_ref()))),
    // --- rshoney common block ----------------------------------------------------------------
    def("rshoney_decoy_id", C::String, N, "rshoney.decoy.id", "Decoy.",
        |e| s(e.rshoney.decoy.as_ref().and_then(|x| x.id.as_ref()))),
    def("rshoney_decoy_persona", C::String, NL, "rshoney.decoy.persona", "Persona name.",
        |e| s(e.rshoney.decoy.as_ref().and_then(|x| x.persona.as_ref()))),
    def("rshoney_decoy_profile", C::String, NL, "rshoney.decoy.profile", "Profile `name@version`.",
        |e| s(e.rshoney.decoy.as_ref().and_then(|x| x.profile.as_ref()))),
    def("rshoney_decoy_exposure", C::String, NL, "rshoney.decoy.exposure", "Exposure class.",
        |e| d(e.rshoney.decoy.as_ref().and_then(|x| x.exposure))),
    def("rshoney_sensor_id", C::String, NL, "rshoney.sensor.id", "Sensor.",
        |e| s(e.rshoney.sensor.as_ref().and_then(|x| x.id.as_ref()))),
    def("rshoney_session_id", C::String, N, "rshoney.session.id", "Session.",
        |e| s(e.rshoney.session.as_ref().and_then(|x| x.id.as_ref()))),
    def("rshoney_transaction_id", C::String, N, "rshoney.transaction.id", "Transaction.",
        |e| s(e.rshoney.transaction.as_ref().and_then(|x| x.id.as_ref()))),
    def("rshoney_transaction_sequence", C::UInt64, N, "rshoney.transaction.sequence",
        "Position of the transaction in its session.",
        |e| u(e.rshoney.transaction.as_ref().and_then(|x| x.sequence))),
    def("rshoney_actor_id", C::String, N, "rshoney.actor.id", "Actor.",
        |e| s(e.rshoney.actor.as_ref().and_then(|x| x.id.as_ref()))),
    def("rshoney_actor_confidence", C::Float64, N, "rshoney.actor.confidence",
        "Confidence of the actor attribution.",
        |e| f(e.rshoney.actor.as_ref().and_then(|x| x.confidence))),
    def("rshoney_response_source", C::String, NL, "rshoney.response.source",
        "Component that answered.",
        |e| d(e.rshoney.response.as_ref().and_then(|x| x.source))),
    def("rshoney_response_fidelity", C::String, NL, "rshoney.response.fidelity",
        "Exactness of the answer.",
        |e| d(e.rshoney.response.as_ref().and_then(|x| x.fidelity))),
    def("rshoney_response_route", C::String, NL, "rshoney.response.route", "Route matched.",
        |e| s(e.rshoney.response.as_ref().and_then(|x| x.route.as_ref()))),
    def("rshoney_attribution_vuln", C::StringArray, RL, "rshoney.attribution.vuln",
        "CVE identifiers.",
        |e| a(e.rshoney.attribution.as_ref().and_then(|x| x.vuln.as_ref()))),
    def("rshoney_attribution_stage", C::String, NL, "rshoney.attribution.stage",
        "Exploit stage reached.",
        |e| d(e.rshoney.attribution.as_ref().and_then(|x| x.stage.flatten()))),
    def("rshoney_attribution_technique", C::StringArray, RL, "rshoney.attribution.technique",
        "ATT&CK techniques.",
        |e| a(e.rshoney.attribution.as_ref().and_then(|x| x.technique.as_ref()))),
    def("rshoney_attribution_tool", C::String, NL, "rshoney.attribution.tool", "Tool identified.",
        |e| s(e.rshoney.attribution.as_ref().and_then(|x| x.tool.as_ref()).and_then(Option::as_ref))),
    def("rshoney_attribution_source_class", C::String, NL, "rshoney.attribution.source_class",
        "Source class.",
        |e| d(e.rshoney.attribution.as_ref().and_then(|x| x.source_class.flatten()))),
    def("rshoney_attribution_confidence", C::Float64, N, "rshoney.attribution.confidence",
        "Confidence of the attribution.",
        |e| f(e.rshoney.attribution.as_ref().and_then(|x| x.confidence.flatten()))),
    def("rshoney_novelty", C::Float64, N, "rshoney.novelty", "Novelty score.",
        |e| f(e.rshoney.novelty)),
    def("rshoney_capture_pcap", C::String, N, "rshoney.capture.pcap", "Packet capture URI.",
        |e| s(e.rshoney.capture.as_ref().and_then(|x| x.pcap.as_ref()))),
    def("rshoney_capture_request_body_sha256", C::String, N,
        "rshoney.capture.request_body_sha256", "Request body digest.",
        |e| s(e.rshoney.capture.as_ref().and_then(|x| x.request_body_sha256.as_ref()))),
    def("rshoney_capture_response_body_sha256", C::String, N,
        "rshoney.capture.response_body_sha256", "Response body digest.",
        |e| s(e.rshoney.capture.as_ref().and_then(|x| x.response_body_sha256.as_ref()))),
    // --- rshoney per-dataset keys ---------------------------------------------------------------
    def("rshoney_connection_phase", C::String, NL, "rshoney.connection.phase", "Open or close.",
        |e| d(e.rshoney.connection.as_ref().and_then(|x| x.phase))),
    def("rshoney_connection_close_reason", C::String, NL, "rshoney.connection.close_reason",
        "Why the connection closed.",
        |e| s(e.rshoney.connection.as_ref().and_then(|x| x.close_reason.as_ref()))),
    def("rshoney_tls_client_hello_sha256", C::String, N, "rshoney.tls.client_hello.sha256",
        "Digest of the raw client hello.",
        |e| s(e.rshoney.tls.as_ref().and_then(|x| x.client_hello.as_ref()).and_then(|x| x.sha256.as_ref()))),
    def("rshoney_http_header_order", C::String, N, "rshoney.http.header_order",
        "Request header names in order.",
        |e| s(e.rshoney.http.as_ref().and_then(|x| x.header_order.as_ref()))),
    def("rshoney_http_ja4h", C::String, N, "rshoney.http.ja4h", "JA4H.",
        |e| s(e.rshoney.http.as_ref().and_then(|x| x.ja4h.as_ref()))),
    def("rshoney_line_protocol", C::String, NL, "rshoney.line.protocol", "Line protocol.",
        |e| s(e.rshoney.line.as_ref().and_then(|x| x.protocol.as_ref()))),
    def("rshoney_line_verb", C::String, NL, "rshoney.line.verb", "Command verb.",
        |e| s(e.rshoney.line.as_ref().and_then(|x| x.verb.as_ref()))),
    def("rshoney_line_argument", C::String, N, "rshoney.line.argument", "Command argument.",
        |e| s(e.rshoney.line.as_ref().and_then(|x| x.argument.as_ref()))),
    def("rshoney_line_reply_code", C::UInt16, N, "rshoney.line.reply_code", "Reply code sent.",
        |e| u(e.rshoney.line.as_ref().and_then(|x| x.reply_code))),
    def("rshoney_ssh_client_version", C::String, NL, "rshoney.ssh.client_version",
        "SSH client identification string.",
        |e| s(e.rshoney.ssh.as_ref().and_then(|x| x.client_version.as_ref()))),
    def("rshoney_ssh_hassh", C::String, N, "rshoney.ssh.hassh", "HASSH.",
        |e| s(e.rshoney.ssh.as_ref().and_then(|x| x.hassh.as_ref()))),
    def("rshoney_ssh_channel_request", C::String, NL, "rshoney.ssh.channel.request",
        "Channel request type.",
        |e| s(e.rshoney.ssh.as_ref().and_then(|x| x.channel.as_ref()).and_then(|x| x.request.as_ref()))),
    def("rshoney_ssh_exec_command", C::String, N, "rshoney.ssh.exec.command", "Exec command.",
        |e| s(e.rshoney.ssh.as_ref().and_then(|x| x.exec.as_ref()).and_then(|x| x.command.as_ref()))),
    def("rshoney_rdp_cookie", C::String, N, "rshoney.rdp.cookie", "RDP routing cookie.",
        |e| s(e.rshoney.rdp.as_ref().and_then(|x| x.cookie.as_ref()))),
    def("rshoney_rdp_requested_protocols", C::StringArray, RL, "rshoney.rdp.requested_protocols",
        "RDP protocols requested.",
        |e| a(e.rshoney.rdp.as_ref().and_then(|x| x.requested_protocols.as_ref()))),
    def("rshoney_smb_dialect", C::String, NL, "rshoney.smb.dialect", "SMB dialect.",
        |e| s(e.rshoney.smb.as_ref().and_then(|x| x.dialect.as_ref()))),
    def("rshoney_smb_command", C::String, NL, "rshoney.smb.command", "SMB command.",
        |e| s(e.rshoney.smb.as_ref().and_then(|x| x.command.as_ref()))),
    def("rshoney_smb_share", C::String, N, "rshoney.smb.share", "SMB share.",
        |e| s(e.rshoney.smb.as_ref().and_then(|x| x.share.as_ref()))),
    def("rshoney_smb_path", C::String, N, "rshoney.smb.path", "Path inside the share.",
        |e| s(e.rshoney.smb.as_ref().and_then(|x| x.path.as_ref()))),
    def("rshoney_ike_exchange", C::String, NL, "rshoney.ike.exchange", "IKE exchange type.",
        |e| s(e.rshoney.ike.as_ref().and_then(|x| x.exchange.as_ref()))),
    def("rshoney_ike_vendor_ids", C::StringArray, R, "rshoney.ike.vendor_ids",
        "IKE vendor IDs, hexadecimal.",
        |e| a(e.rshoney.ike.as_ref().and_then(|x| x.vendor_ids.as_ref()))),
    def("rshoney_snmp_version", C::String, NL, "rshoney.snmp.version", "SNMP version.",
        |e| s(e.rshoney.snmp.as_ref().and_then(|x| x.version.as_ref()))),
    def("rshoney_snmp_pdu", C::String, NL, "rshoney.snmp.pdu", "SNMP PDU type.",
        |e| s(e.rshoney.snmp.as_ref().and_then(|x| x.pdu.as_ref()))),
    def("rshoney_snmp_oids", C::StringArray, R, "rshoney.snmp.oids", "OIDs requested.",
        |e| a(e.rshoney.snmp.as_ref().and_then(|x| x.oids.as_ref()))),
    def("rshoney_ldap_operation", C::String, NL, "rshoney.ldap.operation", "LDAP operation.",
        |e| s(e.rshoney.ldap.as_ref().and_then(|x| x.operation.as_ref()))),
    def("rshoney_ldap_base_dn", C::String, N, "rshoney.ldap.base_dn", "LDAP base DN.",
        |e| s(e.rshoney.ldap.as_ref().and_then(|x| x.base_dn.as_ref()))),
    def("rshoney_ldap_filter", C::String, N, "rshoney.ldap.filter", "LDAP search filter.",
        |e| s(e.rshoney.ldap.as_ref().and_then(|x| x.filter.as_ref()))),
    def("rshoney_db_system", C::String, NL, "rshoney.db.system", "Database system.",
        |e| s(e.rshoney.db.as_ref().and_then(|x| x.system.as_ref()))),
    def("rshoney_db_statement", C::String, N, "rshoney.db.statement", "Statement text.",
        |e| s(e.rshoney.db.as_ref().and_then(|x| x.statement.as_ref()))),
    def("rshoney_credential_service", C::String, NL, "rshoney.credential.service",
        "Service attacked.",
        |e| s(e.rshoney.credential.as_ref().and_then(|x| x.service.as_ref()))),
    def("rshoney_credential_mechanism", C::String, NL, "rshoney.credential.mechanism",
        "Authentication mechanism.",
        |e| s(e.rshoney.credential.as_ref().and_then(|x| x.mechanism.as_ref()))),
    def("rshoney_credential_secret_kind", C::String, NL, "rshoney.credential.secret_kind",
        "Form of the secret.",
        |e| d(e.rshoney.credential.as_ref().and_then(|x| x.secret_kind))),
    def("rshoney_credential_secret_hash", C::String, N, "rshoney.credential.secret_hash",
        "Keyed hash of the secret (no clear text).",
        |e| s(e.rshoney.credential.as_ref().and_then(|x| x.secret_hash.as_ref()))),
    def("rshoney_credential_public_key_fingerprint_sha256", C::String, N,
        "rshoney.credential.public_key_fingerprint_sha256", "Public-key fingerprint.",
        |e| s(e.rshoney.credential.as_ref().and_then(|x| x.public_key_fingerprint_sha256.as_ref()))),
    def("rshoney_credential_result", C::String, NL, "rshoney.credential.result",
        "Accepted or rejected.",
        |e| d(e.rshoney.credential.as_ref().and_then(|x| x.result))),
    def("rshoney_credential_honey_account", C::Bool, N, "rshoney.credential.honey_account",
        "User name is a honey account.",
        |e| b(e.rshoney.credential.as_ref().and_then(|x| x.honey_account))),
    def("rshoney_command_interface", C::String, NL, "rshoney.command.interface",
        "Shell, CLI, webshell…",
        |e| s(e.rshoney.command.as_ref().and_then(|x| x.interface.as_ref()))),
    def("rshoney_command_synthetic", C::Bool, N, "rshoney.command.synthetic",
        "Output generated without a reference.",
        |e| b(e.rshoney.command.as_ref().and_then(|x| x.synthetic))),
    def("rshoney_artifact_id", C::String, N, "rshoney.artifact.id", "Artifact.",
        |e| s(e.rshoney.artifact.as_ref().and_then(|x| x.id.as_ref()))),
    def("rshoney_artifact_origin", C::String, NL, "rshoney.artifact.origin",
        "Upload, fetch or dropped.",
        |e| d(e.rshoney.artifact.as_ref().and_then(|x| x.origin))),
    def("rshoney_artifact_source_url", C::String, N, "rshoney.artifact.source_url",
        "Where a fetched artifact came from.",
        |e| s(e.rshoney.artifact.as_ref().and_then(|x| x.source_url.as_ref()))),
    def("rshoney_outbound_verdict", C::String, NL, "rshoney.outbound.verdict",
        "Egress verdict.",
        |e| d(e.rshoney.outbound.as_ref().and_then(|x| x.verdict))),
    def("rshoney_honeytoken_id", C::String, N, "rshoney.honeytoken.id", "Honeytoken.",
        |e| s(e.rshoney.honeytoken.as_ref().and_then(|x| x.id.as_ref()))),
    def("rshoney_honeytoken_kind", C::String, NL, "rshoney.honeytoken.kind", "Token kind.",
        |e| d(e.rshoney.honeytoken.as_ref().and_then(|x| x.kind))),
    def("rshoney_honeytoken_action", C::String, NL, "rshoney.honeytoken.action",
        "Emitted or tripped.",
        |e| d(e.rshoney.honeytoken.as_ref().and_then(|x| x.action))),
    def("rshoney_twin_id", C::String, N, "rshoney.twin.id", "Twin instance.",
        |e| s(e.rshoney.twin.as_ref().and_then(|x| x.id.as_ref()))),
    def("rshoney_twin_state", C::String, NL, "rshoney.twin.state", "Twin state.",
        |e| d(e.rshoney.twin.as_ref().and_then(|x| x.state))),
    def("rshoney_alert_id", C::String, N, "rshoney.alert.id", "Alert.",
        |e| s(e.rshoney.alert.as_ref().and_then(|x| x.id.as_ref()))),
    def("rshoney_alert_severity", C::String, NL, "rshoney.alert.severity", "Alert severity.",
        |e| d(e.rshoney.alert.as_ref().and_then(|x| x.severity))),
    def("rshoney_anomaly_code", C::String, NL, "rshoney.anomaly.code", "Anomaly code.",
        |e| s(e.rshoney.anomaly.as_ref().and_then(|x| x.code.as_ref()))),
    // --- Whole document ------------------------------------------------------------------------
    def("event_json", C::Json, R, "(whole event)",
        "The whole event as JSON, clear-text secrets redacted.",
        |e| FlatValue::String(if e.has_clear_secret() {
            e.redacted().to_json_string()
        } else {
            e.to_json_string()
        })),
];

/// The flat columns, in order.
pub fn columns() -> impl ExactSizeIterator<Item = &'static Column> {
    DEFS.iter().map(|d| &d.column)
}

impl Event {
    /// The event as one row of [`columns()`], in order. Never carries a clear-text secret.
    pub fn to_flat_row(&self) -> FlatRow {
        FlatRow(
            DEFS.iter()
                .map(|d| (d.column.name, (d.extract)(self)))
                .collect(),
        )
    }
}
