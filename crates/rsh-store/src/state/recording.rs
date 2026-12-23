//! Which sessions recorded which stored objects (migration 0007). The captures bucket holds
//! content-addressed objects, so two sessions that sent the same bytes share one object:
//! retention, legal holds and erasures need to know who names what.
//!
//! A row of [`RecordingRow`] is written from the last event of a session (or of an aggregate),
//! which carries the digest of the sealed manifest; the pass of the API reads the manifest and
//! writes a [`RecordingObjectRow`] per object it names. Rows are purged with their recording.

use rsh_core::Timestamp;

use super::entity::{entity, kinds, vocab};

/// Identifier kinds of the recording tables.
pub mod kind {
    use super::kinds;

    kinds! {
        /// The recording of one session.
        Recording => "rec",
        /// An object one recording names.
        RecordingObject => "rob",
    }
}

vocab! {
    /// Where the objects of a recording stand.
    pub enum RecordingStatus {
        /// Known from the session's last event; its manifest not read yet.
        Registered => "registered",
        /// Its objects are in `recording_objects`.
        Listed => "listed",
        /// Its manifest was missing or unreadable for too long; still tried again, seldom.
        Unreadable => "unreadable",
    }
}

entity! {
    /// The recording of one session or aggregate.
    pub struct RecordingRow {
        table: "recordings",
        id: kind::Recording,
        fields: {
            /// The session.
            session_id: String,
            /// Whether it is the summary of an aggregate of datagrams.
            aggregate: bool,
            /// Digest of the sealed manifest (the object that names the others).
            manifest_sha256: String,
            /// Time of the last event.
            last_event: Timestamp,
            /// Source address of the session, for erasure.
            source_ip: Option<ipnet::IpNet>,
            /// Where its objects stand.
            status: RecordingStatus,
            /// Times the manifest was looked for in vain.
            tries: i64,
            /// Not looked at again before.
            next_try: Timestamp,
            /// Built from the session's row, no last event having registered it: until it is
            /// listed, no object is deleted.
            from_session: bool,
            /// The farm node that recorded it marks the bytes it offers to the store again.
            marks_reoffers: bool,
        },
        unique: [["session_id", "manifest_sha256"]],
        references: [],
        checks: [],
        indexes: [["status", "next_try"], ["status", "last_event"], ["manifest_sha256"], ["source_ip"], ["marks_reoffers", "last_event"]],
        soft_delete: false,
        history: false,
    }
}

entity! {
    /// An object a recording names.
    pub struct RecordingObjectRow {
        table: "recording_objects",
        id: kind::RecordingObject,
        fields: {
            /// The object.
            sha256: String,
            /// The recording that names it (the identifier of its row).
            recording: String,
            /// Its session.
            session_id: String,
        },
        unique: [["sha256", "recording"]],
        references: [],
        checks: [],
        indexes: [["recording"], ["session_id"]],
        soft_delete: false,
        history: false,
    }
}

/// The recording tables, in creation order.
pub fn tables() -> Vec<&'static super::table::TableSpec> {
    use super::entity::Entity;
    vec![RecordingRow::TABLE, RecordingObjectRow::TABLE]
}
