//! Building blocks shared by the Windows services (`smb` here, `rdp` next door): descriptor
//! loading, the NTLM token-exchange factory, the bounded bridge between an engine's
//! synchronous callbacks and the session's event task, the per-session event budget, and the
//! event builders.
//!
//! Nothing here is visible to the client: every byte a client sees comes from an engine
//! persona or an NTLM or TLS persona named by a descriptor (rule R1).

use std::sync::Arc;

use parking_lot::Mutex;
use rsh_base::{AuthDecision, AuthPolicy, CapturedCredential, TokenExchangeFactory};
use rsh_core::event::{AnomalyDetail, CredentialAttempt, Event, ObjectRef, Payload};
use rsh_recorder::{BodyMeta, BodyRole};
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};
use tokio::sync::mpsc;

use crate::events::Emitter;
use crate::metrics::{DecoyCounter, Metrics};
use crate::services::{DecoyContext, SessionCtx};
use crate::shared::auth::HoneyAuth;

/// Longest text (in characters) copied from client input into an event field.
pub const MAX_EVENT_TEXT: usize = 1024;

// ---------------------------------------------------------------------------------------------
// Descriptors
// ---------------------------------------------------------------------------------------------

/// Parses descriptor `kind`/`name` from the catalogue as YAML (or JSON). A missing descriptor
/// is an error naming it: the service never falls back to a default.
pub fn load_descriptor<T: DeserializeOwned>(
    ctx: &DecoyContext<'_>,
    kind: &str,
    name: &str,
) -> Result<T, String> {
    let text = ctx
        .catalog
        .descriptor(kind, name)
        .map_err(|e| e.to_string())?;
    parse_descriptor(&text).map_err(|e| format!("descriptor {kind}/{name}: {e}"))
}

/// Parses a descriptor text as YAML (a superset of JSON).
pub fn parse_descriptor<T: DeserializeOwned>(text: &str) -> Result<T, String> {
    serde_yaml_ng::from_str(text).map_err(|e| e.to_string())
}

/// Whether some enabled account of the decoy persona accepts `service`.
pub fn any_account_for(ctx: &DecoyContext<'_>, service: &str) -> bool {
    ctx.persona.persona.accounts.iter().any(|a| {
        !a.disabled
            && a.services
                .iter()
                .any(|s| s == "*" || s.eq_ignore_ascii_case(service))
    })
}

/// The NTLM/SPNEGO exchange factory of the catalogue's NTLM persona `name`, deciding with
/// `auth`.
pub fn ntlm_factory(
    ctx: &DecoyContext<'_>,
    name: &str,
    auth: Arc<HoneyAuth>,
) -> Result<Arc<dyn TokenExchangeFactory>, String> {
    let persona = ctx.catalog.ntlm_persona(name).map_err(|e| e.to_string())?;
    let factory = rsh_proto_ntlm::NtlmFactory::new(
        persona,
        auth as Arc<dyn AuthPolicy>,
        ctx.shared.env.clone(),
    )
    .map_err(|e| format!("NTLM persona {name}: {e}"))?;
    Ok(Arc::new(factory))
}

// ---------------------------------------------------------------------------------------------
// Bridge and budget
// ---------------------------------------------------------------------------------------------

/// The bounded queue between an engine's synchronous callbacks (which must not block) and
/// the session's event task. A full queue drops the item; the drop is counted and reported
/// by the node ([`Emitter::event_dropped`]).
pub struct Bridge<W> {
    tx: Mutex<Option<mpsc::Sender<W>>>,
    emitter: Arc<Emitter>,
    queue: &'static str,
}

impl<W> std::fmt::Debug for Bridge<W> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Bridge")
            .field("queue", &self.queue)
            .finish_non_exhaustive()
    }
}

impl<W: Send + 'static> Bridge<W> {
    /// A bridge of `capacity` items and its receiving end.
    pub fn new(
        emitter: Arc<Emitter>,
        capacity: usize,
        queue: &'static str,
    ) -> (Arc<Self>, mpsc::Receiver<W>) {
        let (tx, rx) = mpsc::channel(capacity.max(1));
        (
            Arc::new(Self {
                tx: Mutex::new(Some(tx)),
                emitter,
                queue,
            }),
            rx,
        )
    }

    /// Queues `item` without waiting.
    pub fn push(&self, item: W) {
        let sent = match self.tx.lock().as_ref() {
            Some(tx) => tx.try_send(item).is_ok(),
            None => false,
        };
        if !sent {
            self.emitter.event_dropped(self.queue);
        }
    }

    /// Closes the queue: the receiver ends once it has taken what was queued.
    pub fn close(&self) {
        drop(self.tx.lock().take());
    }
}

/// The events one session may still publish.
#[derive(Debug)]
pub struct Budget {
    left: u64,
    queue: &'static str,
}

impl Budget {
    /// A budget of `max` events; drops are reported as queue `queue`.
    pub fn new(max: u64, queue: &'static str) -> Self {
        Self { left: max, queue }
    }

    /// Publishes `event` while the budget lasts.
    pub async fn emit(&mut self, ctx: &SessionCtx, event: Event) {
        if self.left == 0 {
            ctx.emitter.event_dropped(self.queue);
            return;
        }
        self.left = self.left.saturating_sub(1);
        ctx.emitter.emit(event).await;
    }
}

// ---------------------------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------------------------

/// The credential event of an attempt; `extra` goes to `rshoney.credential` as is.
pub fn credential_event(
    ctx: &SessionCtx,
    honey: &HoneyAuth,
    service: &str,
    credential: &CapturedCredential,
    decision: Option<&AuthDecision>,
    extra: Map<String, Value>,
) -> Event {
    let mut attempt = CredentialAttempt::from_captured(service, credential, decision);
    attempt.credential.honey_account = Some(
        credential
            .username
            .as_deref()
            .is_some_and(|u| honey.is_honey(u)),
    );
    for (k, v) in extra {
        attempt.credential.extra.insert(k, v);
    }
    ctx.emitter.event(Payload::Credential(attempt))
}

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
    if bytes.is_empty() {
        return None;
    }
    let mut meta = BodyMeta::new(role);
    meta.label = Some(capped_str(label));
    meta.media_type = Some(media_type.to_owned());
    match ctx.recorder.store_body(meta, bytes).await {
        Ok(entry) => Some(ObjectRef {
            sha256: Some(entry.sha256.to_hex()),
            size: Some(entry.size),
            truncated: Some(entry.truncated),
            ..ObjectRef::default()
        }),
        Err(e) => {
            tracing::debug!(error = %e, label, "object not stored");
            None
        }
    }
}

/// Counts a handled request for the node and the decoy.
pub fn count_request(ctx: &SessionCtx) {
    Metrics::inc(&ctx.metrics.requests);
    ctx.metrics.decoy(&ctx.conn.decoy_id, DecoyCounter::Request);
}

/// The snake-case label of a serde unit enum value (engine kinds, reasons).
pub fn label<T: serde::Serialize>(v: &T) -> String {
    match serde_json::to_value(v) {
        Ok(Value::String(s)) => s,
        Ok(Value::Object(m)) => m
            .get("reason")
            .or_else(|| m.get("kind"))
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_owned(),
        _ => "unknown".to_owned(),
    }
}

// ---------------------------------------------------------------------------------------------
// Text
// ---------------------------------------------------------------------------------------------

/// At most [`MAX_EVENT_TEXT`] characters of `s`, control characters replaced.
pub fn capped_str(s: &str) -> String {
    s.chars()
        .take(MAX_EVENT_TEXT)
        .map(|c| if c.is_control() { '\u{fffd}' } else { c })
        .collect()
}

/// The first `max` bytes of `b` in hexadecimal.
pub fn hex_capped(b: &[u8], max: usize) -> String {
    hex::encode(b.get(..max.min(b.len())).unwrap_or(&[]))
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
