//! Helpers of the SQL database services (PostgreSQL and MySQL): their event bounds, the
//! bridge limits of their descriptors, and the typed events they emit (command, database
//! detail, file, anomaly). The generic pieces they use (TLS with capture, the engine-to-bus
//! queue, stored objects, the password guard) are re-exported from the shared modules.
//! Nothing here is visible to the client: every byte a client sees comes from an engine
//! persona, a dialect descriptor or a TLS persona (rule R1).

use rsh_core::event::{
    AnomalyDetail, ArtifactDetail, ArtifactOrigin, CommandDetail, CommandExecution, DatabaseDetail,
    Event, File, FileArtifact, Hashes, Payload, Process,
};
use serde::Deserialize;
use serde_json::{Map, Value};

use crate::events::{Basis, annotate_response};
use crate::services::SessionCtx;

pub use crate::shared::auth::REDACTED;
pub use crate::shared::credentials::{MAX_SECRET_CANDIDATES, SecretGuard, any_account_for};
pub use crate::shared::descriptor::load_descriptor as load_yaml;
pub use crate::shared::pump::{
    BodyCapture, EventPush, EventQueue, Item, QueueTask, StoredObject, count_request, store_bytes,
};
pub use crate::shared::tls::{
    ServiceTls as DbTls, StartTls as CapturingUpgrader, TlsRef, resolve_tls,
};

/// Longest text (in characters) copied from client input into an event field.
pub const MAX_EVENT_TEXT: usize = 4096;
/// Most items of a list (parameters, startup options, targets) copied into an event.
pub const MAX_EVENT_ITEMS: usize = 64;
/// Name of the engine-to-bus queue in `events_dropped` events.
pub const EVENT_QUEUE: &str = "db-bridge";

/// Parses a descriptor text as YAML (a superset of JSON).
pub fn parse_yaml<T: serde::de::DeserializeOwned>(text: &str) -> Result<T, String> {
    serde_yaml_ng::from_str(text).map_err(|e| e.to_string())
}

/// Bounds of the bridge between an engine and the event bus. Not visible to the client.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BridgeLimits {
    /// Engine events queued between the engine and the bus; past it events are dropped and
    /// counted (`events_dropped`).
    pub event_queue: usize,
    /// How long a cancelled session may take to send the persona's shutdown answer before
    /// the connection is dropped, in milliseconds.
    pub cancel_grace_ms: u64,
    /// How long a session waits for room in that queue before it reads more, so that a flood
    /// does not drop its credentials, in milliseconds.
    #[serde(default = "crate::shared::pump::default_credential_wait_ms")]
    pub credential_wait_ms: u64,
}

// ---------------------------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------------------------

/// A `rshoney.db` event.
pub fn database_event(ctx: &SessionCtx, detail: DatabaseDetail) -> Event {
    ctx.emitter.event(Payload::Database(detail))
}

/// A `rshoney.command` event for one statement (a new transaction) with the basis of its
/// answer.
pub fn command_event(
    ctx: &SessionCtx,
    sequence: u64,
    command_line: String,
    basis: Option<Basis>,
    route: Option<&str>,
    extra: Map<String, Value>,
) -> Event {
    let name = command_line
        .split_whitespace()
        .next()
        .map(|w| cap(&w.to_ascii_uppercase(), 64));
    let process = Process {
        command_line: Some(command_line),
        name,
        ..Process::default()
    };
    let mut detail = CommandDetail {
        interface: Some("sql".into()),
        sequence: Some(sequence),
        synthetic: Some(matches!(basis, Some(Basis::Synthetic))),
        ..CommandDetail::default()
    };
    detail.extra.extend(extra);
    let mut event = ctx
        .emitter
        .transaction_event(Payload::Command(CommandExecution {
            process,
            detail: Some(detail),
        }));
    // Nothing was sent for a command that was not run.
    if let Some(basis) = basis {
        annotate_response(&mut event, basis, route);
    }
    event
}

/// What a file event says about a captured object.
#[derive(Clone, Debug, Default)]
pub struct FileFacts {
    /// Name the attacker gave (copy target, path, label).
    pub name: Option<String>,
    /// The object the recording kept.
    pub stored: Option<StoredObject>,
    /// SHA-256 (hex) of every byte received, when known (may differ from the stored
    /// object's when the store cut it).
    pub sha256: Option<String>,
    /// Bytes received.
    pub size: u64,
    /// Protocol details.
    pub extra: Map<String, Value>,
}

/// The `rshoney.file` event of a captured object.
pub fn file_event(ctx: &SessionCtx, via: &str, origin: ArtifactOrigin, facts: FileFacts) -> Event {
    let FileFacts {
        name,
        stored,
        sha256,
        size,
        extra,
    } = facts;
    let mut artifact = ArtifactDetail {
        origin: Some(origin),
        names: name.clone().map(|n| vec![n]),
        via: Some(via.to_owned()),
        object: stored.as_ref().map(StoredObject::object_ref),
        ..ArtifactDetail::default()
    };
    artifact.extra.extend(extra);
    let sha = sha256.or_else(|| stored.as_ref().map(|s| s.sha256.clone()));
    ctx.emitter.event(Payload::File(FileArtifact {
        file: File {
            name,
            size: Some(size),
            mime_type: Some("application/octet-stream".into()),
            hash: sha.map(|s| Hashes {
                sha256: Some(s),
                ..Hashes::default()
            }),
            ..File::default()
        },
        artifact,
    }))
}

/// The anomaly event of a protocol anomaly.
pub fn anomaly_event(ctx: &SessionCtx, protocol: &str, code: &str, detail: &str) -> Event {
    ctx.emitter.event(Payload::Anomaly(AnomalyDetail {
        protocol: Some(protocol.to_owned()),
        code: Some(cap(code, 128)),
        detail: Some(cap(detail, MAX_EVENT_TEXT)),
        ..AnomalyDetail::default()
    }))
}

/// The snake-case label of a serde unit enum value or of a tagged enum's tag field.
pub fn label<T: serde::Serialize>(v: &T, tag: &str) -> String {
    crate::shared::text::label(v, &[tag])
}

/// A compact JSON rendering of a value for an event detail, bounded.
pub fn json_text<T: serde::Serialize>(v: &T) -> String {
    cap(
        &serde_json::to_string(v).unwrap_or_default(),
        MAX_EVENT_TEXT,
    )
}

// ---------------------------------------------------------------------------------------------
// Text
// ---------------------------------------------------------------------------------------------

pub use crate::shared::text::{cap, hex_capped};

/// Bytes as text (non-UTF-8 replaced), at most [`MAX_EVENT_TEXT`] characters.
pub fn lossy(b: &[u8]) -> String {
    crate::shared::text::lossy(b, MAX_EVENT_TEXT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_helpers_are_bounded() {
        let long = "é".repeat(MAX_EVENT_TEXT * 2);
        assert_eq!(cap(&long, 10).chars().count(), 10);
        assert_eq!(lossy(long.as_bytes()).chars().count(), MAX_EVENT_TEXT);
        assert_eq!(lossy(b"a\xffb"), "a\u{fffd}b");
        assert_eq!(hex_capped(&[1, 2, 3], 2), "0102");
    }

    #[test]
    fn labels_of_tagged_and_unit_enums() {
        #[derive(serde::Serialize)]
        #[serde(rename_all = "snake_case")]
        enum Unit {
            ClientClosed,
        }
        #[derive(serde::Serialize)]
        #[serde(tag = "reason", rename_all = "snake_case")]
        enum Tagged {
            Timeout { state: String },
        }
        assert_eq!(label(&Unit::ClientClosed, "reason"), "client_closed");
        assert_eq!(
            label(
                &Tagged::Timeout {
                    state: "idle".into()
                },
                "reason"
            ),
            "timeout"
        );
    }

    proptest::proptest! {
        #[test]
        fn lossy_never_panics(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..20000)) {
            let s = lossy(&bytes);
            proptest::prop_assert!(s.chars().count() <= MAX_EVENT_TEXT);
        }
    }
}
