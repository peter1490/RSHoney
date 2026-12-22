//! Helpers of the Windows services (SMB and RDP): their event bound, the per-session event
//! budget, and the anomaly and stored-object events they emit. The generic pieces (the
//! bridge between an engine's synchronous callbacks and the session's event task, the NTLM
//! factory, credential events) are re-exported from the shared modules.
//!
//! Nothing here is visible to the client: every byte a client sees comes from an engine
//! persona or an NTLM or TLS persona named by a descriptor (rule R1).

use rsh_core::Dataset;
use rsh_core::event::{AnomalyDetail, Event, ObjectRef, Payload};
use rsh_recorder::BodyRole;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};

use crate::services::SessionCtx;

pub use crate::shared::credentials::{any_account_for, credential_event, ntlm_factory};
pub use crate::shared::descriptor::load_descriptor;
pub use crate::shared::pump::{Bridge, count_request};
pub use crate::shared::text::hex_capped;

/// Longest text (in characters) copied from client input into an event field.
pub const MAX_EVENT_TEXT: usize = 1024;

// ---------------------------------------------------------------------------------------------
// Descriptors
// ---------------------------------------------------------------------------------------------

/// Parses a descriptor text as YAML (a superset of JSON).
pub fn parse_descriptor<T: DeserializeOwned>(text: &str) -> Result<T, String> {
    serde_yaml_ng::from_str(text).map_err(|e| e.to_string())
}

/// The events one session may still publish. A quarter of them is kept for what the client
/// did (credentials, files, commands), so that anomalies and other protocol events cannot
/// crowd those out.
#[derive(Debug)]
pub struct Budget {
    left: u64,
    kept: u64,
    queue: &'static str,
}

/// Whether `event` may use the part of the budget that is kept.
fn is_kept(event: &Event) -> bool {
    matches!(
        event.dataset(),
        Dataset::Credential
            | Dataset::Command
            | Dataset::File
            | Dataset::Honeytoken
            | Dataset::Outbound
    )
}

impl Budget {
    /// A budget of `max` events; drops are reported as queue `queue`.
    pub fn new(max: u64, queue: &'static str) -> Self {
        Self {
            left: max,
            kept: max / 4,
            queue,
        }
    }

    /// Takes `event`'s place in the budget; `false` when it has none left for it.
    fn take(&mut self, event: &Event) -> bool {
        let floor = if is_kept(event) { 0 } else { self.kept };
        let room = self.left > floor;
        if room {
            self.left = self.left.saturating_sub(1);
        }
        room
    }

    /// Publishes `event` while the budget lasts.
    pub async fn emit(&mut self, ctx: &SessionCtx, event: Box<Event>) {
        if !self.take(&event) {
            ctx.emitter.withdraw(&event);
            ctx.emitter.event_dropped(self.queue);
            return;
        }
        crate::shared::boxed::emit(&ctx.emitter, event).await;
    }
}

// ---------------------------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------------------------

/// The anomaly event of a protocol anomaly. `code` is the engine's anomaly kind; `extra`
/// goes to `rshoney.anomaly` as is.
pub fn anomaly_event(
    ctx: &SessionCtx,
    protocol: &str,
    code: &str,
    detail: &str,
    excerpt: Option<&[u8]>,
    extra: Map<String, Value>,
) -> Event {
    let mut a = AnomalyDetail {
        protocol: Some(protocol.to_owned()),
        code: Some(code.to_owned()),
        detail: Some(capped_str(detail)),
        ..AnomalyDetail::default()
    };
    for (k, v) in extra {
        a.extra.insert(k, v);
    }
    if let Some(raw) = excerpt.filter(|r| !r.is_empty()) {
        a.extra
            .insert("excerpt_hex".into(), Value::String(hex_capped(raw, 256)));
    }
    ctx.emitter.event(Payload::Anomaly(a))
}

/// Stores `bytes` in the session's recording as `label`; the reference for events.
pub async fn store_object(
    ctx: &SessionCtx,
    role: BodyRole,
    label: &str,
    media_type: &str,
    bytes: &[u8],
) -> Option<ObjectRef> {
    crate::shared::pump::store_bytes(ctx, role, &capped_str(label), media_type, bytes)
        .await
        .map(|s| s.object_ref())
}

/// The snake-case label of a serde unit enum value (engine kinds, reasons), or the `reason`
/// or `kind` tag of a tagged one.
pub fn label<T: serde::Serialize>(v: &T) -> String {
    crate::shared::text::label(v, &["reason", "kind"])
}

/// At most [`MAX_EVENT_TEXT`] characters of `s`, control characters replaced.
pub fn capped_str(s: &str) -> String {
    crate::shared::text::cap_clean(s, MAX_EVENT_TEXT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_is_capped_and_cleaned() {
        let long = "a".repeat(MAX_EVENT_TEXT * 2);
        assert_eq!(capped_str(&long).chars().count(), MAX_EVENT_TEXT);
        assert_eq!(capped_str("a\r\nb"), "a\u{fffd}\u{fffd}b");
        assert_eq!(hex_capped(&[1, 2, 3], 2), "0102");
        assert_eq!(hex_capped(&[], 2), "");
    }

    #[test]
    fn anomalies_cannot_take_what_is_kept_for_files_and_commands() {
        let emitter = crate::events::tests::emitter();
        let anomaly = emitter.event(Payload::Anomaly(AnomalyDetail::default()));
        let file = emitter.event(Payload::File(Default::default()));
        let command = emitter.event(Payload::Command(Default::default()));
        let mut budget = Budget::new(8, "test");
        assert_eq!((0..20).filter(|_| budget.take(&anomaly)).count(), 6);
        assert!(budget.take(&file));
        assert!(budget.take(&command));
        assert!(!budget.take(&file), "the budget is spent");
    }

    #[test]
    fn labels_of_tagged_and_unit_values() {
        #[derive(serde::Serialize)]
        #[serde(rename_all = "snake_case")]
        enum U {
            ClientClosed,
        }
        #[derive(serde::Serialize)]
        #[serde(tag = "reason", rename_all = "snake_case")]
        enum T {
            ServerClosed { detail: String },
        }
        assert_eq!(label(&U::ClientClosed), "client_closed");
        assert_eq!(
            label(&T::ServerClosed { detail: "x".into() }),
            "server_closed"
        );
        assert_eq!(label(&3u8), "unknown");
    }

    proptest::proptest! {
        #[test]
        fn text_helpers_never_panic(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..4096)) {
            let s = String::from_utf8_lossy(&bytes);
            proptest::prop_assert!(capped_str(&s).chars().count() <= MAX_EVENT_TEXT);
            proptest::prop_assert!(hex_capped(&bytes, 64).len() <= 128);
        }
    }
}
