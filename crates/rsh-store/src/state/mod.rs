//! State store (PostgreSQL): configuration, fleet, intelligence objects, cases, users,
//! approvals and the audit log (docs/05 §7).
//!
//! * [`model`] declares the entities; each is a typed record with an rsh-core identifier.
//! * [`StateStore`] is the object-safe row-level API, [`StateStoreExt`] the typed one.
//! * [`PgStateStore`] is the PostgreSQL backend ([`migrate`] applies the migrations);
//!   [`MemoryStateStore`] is the double.
//! * [`migrations`] holds the versioned, checksummed SQL.

pub mod api;
pub mod audit;
pub mod entity;
pub mod memory;
pub mod migrations;
pub mod misses;
pub mod model;
pub mod pg;
pub mod pipeline;
pub mod query;
pub mod recording;
pub mod records;
pub mod table;
pub mod value;

pub use api::{
    Applied, ChangeSet, Cond, ListQuery, Op, OutboxInput, OutboxMessage, OutboxRewrite, Page,
    RowPage, SortedRecords, StateLimits, StateStore, StateStoreExt,
};
pub use audit::{AuditInput, AuditRecord, AuditVerification};
pub use entity::{Entity, Versioned};
pub use memory::MemoryStateStore;
pub use pg::{MigrationReport, PgStateStore, migrate};
pub use pipeline::{
    AlertDetails, CredentialRow, EnrichmentRow, FindingRow, QuarantineRow, SessionRow,
    SourceLinkRow, VisitRow,
};
pub use query::{
    AggregateValue, RowAggregate, RowCursor, RowFilter, RowQuery, RowSort, SortOrder, SortedPage,
    TextOp,
};
pub use recording::{RecordingObjectRow, RecordingRow, RecordingStatus};
pub use records::{ApiRecord, api_collection_range, api_record_id, api_record_row, api_records};
pub use table::{HistoryEntry, HistoryOp, Meta, StoredRow, TableSpec};
pub use value::{Doc, SqlType, SqlValue};
