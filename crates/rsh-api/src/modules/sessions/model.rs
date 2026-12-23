//! Session records, the search catalog and the events-store port.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::{Arc, LazyLock};

use parking_lot::RwLock;
use rsh_base::BoxFuture;
use rsh_core::event::Event;
use rsh_core::vocab::{AttackStage, ResponseSource, Severity, SourceClass};
use rsh_core::{ActorId, SessionId, Sha256Digest, Timestamp, TransactionId};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::marks;
use crate::list::eval::select;
use crate::list::{FieldSet, FieldType, ListQuery, PageOut};
use crate::store::StoreError;

/// What a session list row holds.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct SessionSummary {
    /// Identifier.
    pub id: SessionId,
    /// First event.
    pub started_at: Timestamp,
    /// Last event.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended_at: Option<Timestamp>,
    /// Decoy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decoy_id: Option<String>,
    /// Sensor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sensor_id: Option<String>,
    /// Source address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_ip: Option<IpAddr>,
    /// Destination port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination_port: Option<u16>,
    /// Application protocol.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    /// Profile `name@version`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    /// Transactions.
    pub transaction_count: u64,
    /// Which sources answered.
    #[serde(default)]
    pub response_sources: Vec<ResponseSource>,
    /// Furthest attack stage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_stage: Option<AttackStage>,
    /// Vulnerabilities attributed.
    #[serde(default)]
    pub vulns: Vec<String>,
    /// Source class.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_class: Option<SourceClass>,
    /// Actor cluster.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_id: Option<ActorId>,
    /// Severity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<Severity>,
    /// Credential attempts.
    pub credential_count: u64,
    /// Packet capture in the object store.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capture_sha256: Option<Sha256Digest>,
}

/// One transaction of a session.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct TransactionRecord {
    /// Identifier.
    pub id: TransactionId,
    /// Time.
    pub at: Timestamp,
    /// The event (secrets redacted when served).
    pub event: Event,
    /// Raw request bytes in the object store.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_sha256: Option<Sha256Digest>,
    /// Raw response bytes in the object store.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_sha256: Option<Sha256Digest>,
}

/// A stored session: summary and transactions.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SessionRecord {
    /// Summary.
    #[serde(flatten)]
    pub summary: SessionSummary,
    /// Transactions, in order.
    pub transactions: Vec<TransactionRecord>,
}

/// Why a session store call failed.
pub type SessionStoreError = StoreError;

/// A protected credential record of a session, as the credentials stage stored it (rsh-store's
/// `credential_records`): capture context, the user name as received and the shape of the
/// secret. No clear secret and no sealed material are ever in it; the reveal path is in the
/// credentials module.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CredentialRecordView {
    /// rsh-credintel record identifier (`cred_…`).
    pub record_id: String,
    /// Capture time.
    pub observed_at: Timestamp,
    /// Engine protocol (`ssh`, `http`…).
    pub service: String,
    /// Mechanism (`password`, `ntlm`, `basic`…).
    pub mechanism: String,
    /// User name as received (attacker-supplied text).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// Domain, realm or database as received (attacker-supplied text).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_domain: Option<String>,
    /// Client-declared workstation (attacker-supplied text).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workstation: Option<String>,
    /// Kind of secret (`none`, `plaintext`, `challenge_response`, `hash`, `public_key`).
    pub secret_kind: String,
    /// Scheme of a challenge–response or hash, algorithm of a public key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_scheme: Option<String>,
    /// Keyed hash of the full secret, `<key id>:<hex>` (grouping and equality only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_hash: Option<String>,
    /// SHA-256 fingerprint of an offered public key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key_fingerprint: Option<String>,
    /// Length of the secret as received, bytes.
    pub secret_len: u64,
    /// Whether sealed material includes an offline-cracking line.
    pub crackable: bool,
    /// Whether a sealed copy of the secret exists (revealed only through the credentials module).
    pub sealed: bool,
}

/// An enrichment result for the session's source that completed after its events were
/// processed (rsh-store's `enrichment_updates`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct EnrichmentUpdateView {
    /// When the enrichment completed.
    pub enriched_at: Timestamp,
    /// Source address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_ip: Option<IpAddr>,
    /// Fields that differ from the context the events were processed with.
    #[serde(default)]
    pub changed: Vec<String>,
    /// Autonomous system.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asn: Option<u32>,
    /// Its organisation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub as_org: Option<String>,
    /// Country (ISO 3166 alpha-2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    /// Reverse DNS name (data from the network, not checked by the API).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reverse_dns: Option<String>,
    /// Whether the name resolves back to the address.
    pub reverse_dns_confirmed: bool,
    /// Network classes (`hosting`, `tor`, `research_scanner`…).
    #[serde(default)]
    pub classes: Vec<String>,
    /// Whether the address is on an allow-list.
    pub allow_listed: bool,
}

/// What the pipeline recorded about a session beside its events.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct SessionIntake {
    /// Protected credential records, oldest first.
    #[serde(default)]
    pub credential_records: Vec<CredentialRecordView>,
    /// Late enrichment updates, oldest first.
    #[serde(default)]
    pub enrichment_updates: Vec<EnrichmentUpdateView>,
}

/// Read side of the events store.
pub trait SessionStore: Send + Sync + 'static {
    /// Sessions matching `query` (fields of [`session_fields`]).
    fn search<'a>(
        &'a self,
        query: &'a ListQuery,
    ) -> BoxFuture<'a, Result<PageOut<SessionSummary>, StoreError>>;
    /// One session with at most `max_transactions` transactions (and whether more exist).
    fn get<'a>(
        &'a self,
        id: SessionId,
        max_transactions: usize,
    ) -> BoxFuture<'a, Result<Option<(SessionRecord, bool)>, StoreError>>;
    /// [`SessionStore::search`] for a caller who may read what is withheld. A search hides,
    /// from a filter over the text of events (`event.*`, free text), the events that carry a
    /// mark for their text ([`super::marks::hides_text`]); this one does not. By default the
    /// same as `search`.
    fn search_cleartext<'a>(
        &'a self,
        query: &'a ListQuery,
    ) -> BoxFuture<'a, Result<PageOut<SessionSummary>, StoreError>> {
        self.search(query)
    }
    /// Whether one event between `from` and `to` names the object `sha` and carries a mark
    /// ([`super::marks::MARK_TEXTS`]). Used to decide whether a captured file is withheld, so
    /// an implementation must not answer from the client's words. By default it cannot be
    /// asked, and the file is withheld.
    fn marked_naming<'a>(
        &'a self,
        sha: &'a Sha256Digest,
        from: Timestamp,
        to: Timestamp,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        let _ = (sha, from, to);
        Box::pin(async {
            Err(StoreError::Unavailable(
                "this session store cannot be asked about marks".to_owned(),
            ))
        })
    }
    /// The protected credential records and late enrichment of a session, at most `max` of
    /// each (stores that keep none answer empty).
    fn intake<'a>(
        &'a self,
        id: SessionId,
        max: usize,
    ) -> BoxFuture<'a, Result<SessionIntake, StoreError>> {
        let _ = (id, max);
        Box::pin(async { Ok(SessionIntake::default()) })
    }
}

/// In-memory [`SessionStore`] (tests, development), bounded.
pub struct MemorySessionStore {
    rows: RwLock<Vec<(String, SessionRecord, Value)>>,
    capacity: usize,
}

impl Default for MemorySessionStore {
    fn default() -> Self {
        Self::new(100_000)
    }
}

impl MemorySessionStore {
    /// A store holding at most `capacity` sessions.
    pub fn new(capacity: usize) -> Self {
        Self {
            rows: RwLock::new(Vec::new()),
            capacity,
        }
    }

    /// Adds or replaces a session.
    pub fn insert(&self, record: SessionRecord) -> Result<(), StoreError> {
        let id = record.summary.id.to_string();
        let json =
            serde_json::to_value(&record).map_err(|e| StoreError::Unavailable(e.to_string()))?;
        let mut rows = self.rows.write();
        if let Some(r) = rows.iter_mut().find(|r| r.0 == id) {
            *r = (id, record, json);
            return Ok(());
        }
        if rows.len() >= self.capacity {
            return Err(StoreError::Full);
        }
        rows.push((id, record, json));
        Ok(())
    }
}

impl MemorySessionStore {
    fn select_page(&self, query: &ListQuery, hide: bool) -> PageOut<SessionSummary> {
        let rows = self.rows.read();
        // A search over the text of events does not look at those hidden from it.
        let shown: Vec<Value> = if hide && marks::searches_text(query) {
            rows.iter()
                .map(|(_, r, _)| {
                    let mut r = r.clone();
                    r.transactions.retain(|t| !marks::hides_text(&t.event));
                    serde_json::to_value(&r).unwrap_or(Value::Null)
                })
                .collect()
        } else {
            Vec::new()
        };
        let sel = if shown.is_empty() {
            select(rows.iter().map(|(id, _, j)| (id.as_str(), j)), query)
        } else {
            select(
                rows.iter().zip(&shown).map(|((id, _, _), j)| (id.as_str(), j)),
                query,
            )
        };
        let index: std::collections::HashMap<&str, &SessionRecord> =
            rows.iter().map(|(id, r, _)| (id.as_str(), r)).collect();
        PageOut {
            items: sel
                .ids
                .iter()
                .filter_map(|id| index.get(id.as_str()).map(|r| r.summary.clone()))
                .collect(),
            next: sel.next,
            total: Some(sel.total),
        }
    }
}

impl SessionStore for MemorySessionStore {
    fn marked_naming<'a>(
        &'a self,
        sha: &'a Sha256Digest,
        from: Timestamp,
        to: Timestamp,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(async move {
            let hex = sha.to_hex();
            Ok(self.rows.read().iter().any(|(_, r, _)| {
                r.transactions.iter().any(|t| {
                    t.event.timestamp >= from
                        && t.event.timestamp <= to
                        && serde_json::to_string(&t.event).is_ok_and(|e| {
                            e.contains(&hex) && marks::MARK_TEXTS.iter().any(|m| e.contains(m))
                        })
                })
            }))
        })
    }

    fn search<'a>(
        &'a self,
        query: &'a ListQuery,
    ) -> BoxFuture<'a, Result<PageOut<SessionSummary>, StoreError>> {
        Box::pin(async move { Ok(self.select_page(query, true)) })
    }

    fn search_cleartext<'a>(
        &'a self,
        query: &'a ListQuery,
    ) -> BoxFuture<'a, Result<PageOut<SessionSummary>, StoreError>> {
        Box::pin(async move { Ok(self.select_page(query, false)) })
    }

    fn get<'a>(
        &'a self,
        id: SessionId,
        max_transactions: usize,
    ) -> BoxFuture<'a, Result<Option<(SessionRecord, bool)>, StoreError>> {
        Box::pin(async move {
            let key = id.to_string();
            Ok(self
                .rows
                .read()
                .iter()
                .find(|r| r.0 == key)
                .map(|(_, r, _)| {
                    let mut r = r.clone();
                    let more = r.transactions.len() > max_transactions;
                    r.transactions.truncate(max_transactions);
                    (r, more)
                }))
        })
    }
}

fn s(v: &Value, p: &str) -> Option<String> {
    v.pointer(p).and_then(Value::as_str).map(str::to_owned)
}

fn parse<T: serde::de::DeserializeOwned>(v: &Value, p: &str) -> Option<T> {
    v.pointer(p).and_then(|x| T::deserialize(x).ok())
}

/// Builds a record from events (ordered by time); fields come from the first event that has them,
/// except the furthest stage and the severity (the highest `rshoney.alert.severity` of the
/// session's events: a session no alert covers has none), and each transaction's request and
/// response digests come from its event's `rshoney.capture`.
pub fn record_from_events(
    id: SessionId,
    events: Vec<(TransactionId, Event)>,
) -> Option<SessionRecord> {
    let first = events.first()?;
    let mut summary = SessionSummary {
        id,
        started_at: first.1.timestamp,
        ended_at: events.last().map(|e| e.1.timestamp),
        decoy_id: None,
        sensor_id: None,
        source_ip: None,
        destination_port: None,
        protocol: None,
        profile: None,
        transaction_count: u64::try_from(events.len()).unwrap_or(u64::MAX),
        response_sources: Vec::new(),
        max_stage: None,
        vulns: Vec::new(),
        source_class: None,
        actor_id: None,
        severity: None,
        credential_count: 0,
        capture_sha256: None,
    };
    let mut sources = BTreeSet::new();
    let mut vulns = BTreeSet::new();
    for (_, e) in &events {
        let v = serde_json::to_value(e).unwrap_or(Value::Null);
        summary.decoy_id = summary
            .decoy_id
            .take()
            .or_else(|| s(&v, "/rshoney/decoy/id"));
        summary.sensor_id = summary
            .sensor_id
            .take()
            .or_else(|| s(&v, "/rshoney/sensor/id"));
        summary.source_ip = summary.source_ip.or_else(|| parse(&v, "/source/ip"));
        summary.destination_port = summary
            .destination_port
            .or_else(|| parse(&v, "/destination/port"));
        summary.protocol = summary
            .protocol
            .take()
            .or_else(|| s(&v, "/network/protocol"));
        summary.profile = summary
            .profile
            .take()
            .or_else(|| s(&v, "/rshoney/decoy/profile"));
        summary.actor_id = summary.actor_id.or_else(|| parse(&v, "/rshoney/actor/id"));
        summary.source_class = summary
            .source_class
            .or_else(|| parse(&v, "/rshoney/attribution/source_class"));
        // The farm reports the sealed manifest on the connection close.
        summary.capture_sha256 = summary
            .capture_sha256
            .or_else(|| parse(&v, "/rshoney/capture/manifest_sha256"))
            .or_else(|| parse(&v, "/rshoney/capture/pcap"));
        if let Some(src) = parse::<ResponseSource>(&v, "/rshoney/response/source") {
            sources.insert(src);
        }
        if let Some(sev) = parse::<Severity>(&v, "/rshoney/alert/severity") {
            summary.severity = Some(summary.severity.map_or(sev, |m| m.max(sev)));
        }
        if let Some(stage) = parse::<AttackStage>(&v, "/rshoney/attribution/stage") {
            summary.max_stage = Some(summary.max_stage.map_or(stage, |m| m.max(stage)));
        }
        if let Some(list) = parse::<Vec<String>>(&v, "/rshoney/attribution/vuln") {
            vulns.extend(list);
        }
        if v.pointer("/rshoney/credential")
            .is_some_and(|c| !c.is_null())
        {
            summary.credential_count = summary.credential_count.saturating_add(1);
        }
    }
    summary.response_sources = sources.into_iter().collect();
    summary.vulns = vulns.into_iter().collect();
    let transactions = events
        .into_iter()
        .map(|(tid, e)| {
            let capture = e.rshoney.capture.as_ref();
            let digest = |s: Option<&String>| s.and_then(|s| s.parse::<Sha256Digest>().ok());
            TransactionRecord {
                id: tid,
                at: e.timestamp,
                request_sha256: digest(capture.and_then(|c| c.request_body_sha256.as_ref())),
                response_sha256: digest(capture.and_then(|c| c.response_body_sha256.as_ref())),
                event: e,
            }
        })
        .collect();
    Some(SessionRecord {
        summary,
        transactions,
    })
}

fn column_type(ty: rsh_core::event::ColumnType) -> FieldType {
    use rsh_core::event::ColumnType as C;
    match ty {
        C::Ip => FieldType::Ip,
        C::Timestamp => FieldType::Date,
        C::Bool => FieldType::Boolean,
        C::UInt16 | C::UInt32 | C::UInt64 | C::Int64 | C::Float64 => FieldType::Number,
        _ => FieldType::Keyword,
    }
}

/// The session search catalog: summary fields (sortable, exported) and every column of the
/// event schema, matched against any transaction of the session.
pub fn session_fields() -> &'static FieldSet {
    static SET: LazyLock<FieldSet> = LazyLock::new(|| {
        let mut b = FieldSet::builder("/id")
            .keyword("id", "/id", "Session identifier.")
            .date("started_at", "/started_at", "First event.")
            .sortable()
            .time()
            .date("ended_at", "/ended_at", "Last event.")
            .sortable()
            .keyword("decoy", "/decoy_id", "Decoy identifier.")
            .sortable()
            .keyword("sensor", "/sensor_id", "Sensor identifier.")
            .ip("source.ip", "/source_ip", "Source address.")
            .sortable()
            .number("destination.port", "/destination_port", "Destination port.")
            .sortable()
            .keyword("protocol", "/protocol", "Application protocol.")
            .sortable()
            .keyword("profile", "/profile", "Profile `name@version`.")
            .number(
                "transactions",
                "/transaction_count",
                "Transactions in the session.",
            )
            .sortable()
            .enumeration(
                "response_source",
                "/response_sources",
                "Source that answered.",
                crate::enum_values!(ResponseSource),
            )
            .enumeration(
                "stage",
                "/max_stage",
                "Furthest attack stage.",
                crate::enum_values!(AttackStage),
            )
            .sortable()
            .keyword("vuln", "/vulns", "Attributed vulnerability.")
            .enumeration(
                "source_class",
                "/source_class",
                "Source class.",
                crate::enum_values!(SourceClass),
            )
            .keyword("actor", "/actor_id", "Actor cluster.")
            .enumeration(
                "severity",
                "/severity",
                "Severity.",
                crate::enum_values!(Severity),
            )
            .sortable()
            .number("credentials", "/credential_count", "Credential attempts.")
            .free_text("/transactions/*/event/url/original")
            .free_text("/transactions/*/event/user_agent/original")
            .free_text("/transactions/*/event/rshoney/ssh/exec/command")
            .free_text("/transactions/*/event/process/command_line");
        for c in rsh_core::event::columns() {
            let name = format!("event.{}", c.source.trim_start_matches('@'));
            let pointer = format!("/transactions/*/event/{}", c.source.replace('.', "/"));
            b = b
                .field(&name, column_type(c.ty), &pointer, c.description)
                .not_exported();
        }
        b.build()
    });
    &SET
}

/// Shared handle on the store (the default is the in-memory one).
pub type SessionStorePort = Arc<dyn SessionStore>;
