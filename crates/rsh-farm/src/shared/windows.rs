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

use crate::events::Emitter;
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

/// The kinds of event a share of the budget is kept for: what the client did.
const KEPT: [Dataset; 5] = [
    Dataset::Credential,
    Dataset::Command,
    Dataset::File,
    Dataset::Honeytoken,
    Dataset::Outbound,
];

/// The events one session may still publish. Each kind of what the client did ([`KEPT`]) has
/// a share of its own, which nothing else can use: a flood of files or of credentials leaves
/// the commands and the outbound attempts theirs. What is left is for any event, those kinds
/// included once their share is used.
#[derive(Debug)]
pub struct Budget {
    any: u64,
    own: [u64; KEPT.len()],
    queue: &'static str,
}

impl Budget {
    /// A budget of `max` events, `kept` of them for each kind the client did (absent: a
    /// twentieth of `max`, at least one; never more than a fifth). Drops are reported as
    /// queue `queue`.
    pub fn new(max: u64, kept: Option<u64>, queue: &'static str) -> Self {
        let kinds = u64::try_from(KEPT.len()).unwrap_or(u64::MAX).max(1);
        let share = kept.unwrap_or((max / 20).max(1)).min(max / kinds);
        Self {
            any: max.saturating_sub(share.saturating_mul(kinds)),
            own: [share; KEPT.len()],
            queue,
        }
    }

    /// Takes `event`'s place in the budget; `false` when it has none left for it.
    fn take(&mut self, event: &Event) -> bool {
        let own = KEPT
            .iter()
            .position(|kind| *kind == event.dataset())
            .and_then(|i| self.own.get_mut(i));
        let left = match own {
            Some(own) if *own > 0 => own,
            _ => &mut self.any,
        };
        let room = *left > 0;
        *left = left.saturating_sub(1);
        room
    }

    /// Whether `event` may be published; one that may not is counted, and reports nothing.
    fn admit(&mut self, emitter: &Emitter, event: &Event) -> bool {
        let room = self.take(event);
        if !room {
            emitter.withdraw(event);
            emitter.event_dropped(self.queue);
        }
        room
    }

    /// Publishes `event` while the budget lasts.
    pub async fn emit(&mut self, ctx: &SessionCtx, event: Box<Event>) {
        if self.admit(&ctx.emitter, &event) {
            crate::shared::boxed::emit(&ctx.emitter, event).await;
        }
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
    fn a_flood_of_one_kind_leaves_every_other_its_share() {
        let emitter = crate::events::tests::emitter();
        let anomaly = emitter.event(Payload::Anomaly(AnomalyDetail::default()));
        let kinds = [
            emitter.event(Payload::Credential(Default::default())),
            emitter.event(Payload::Command(Default::default())),
            emitter.event(Payload::File(Default::default())),
            emitter.event(Payload::Honeytoken(Default::default())),
            emitter.event(Payload::Outbound(Default::default())),
        ];
        assert_eq!(
            kinds.iter().map(Event::dataset).collect::<Vec<_>>(),
            KEPT.to_vec()
        );
        // Anomalies, then each kind in turn, flood a budget of 100 events with shares of 3.
        for flooding in std::iter::once(&anomaly).chain(&kinds) {
            let mut budget = Budget::new(100, Some(3), "test");
            let taken = (0..500).filter(|_| budget.take(flooding)).count();
            let own = if flooding.dataset() == Dataset::Anomaly {
                0
            } else {
                3
            };
            assert_eq!(taken, 85 + own, "{:?}", flooding.dataset());
            assert!(!budget.take(&anomaly));
            for kind in kinds.iter().filter(|k| k.dataset() != flooding.dataset()) {
                let left = (0..10).filter(|_| budget.take(kind)).count();
                assert_eq!(left, 3, "{:?}", kind.dataset());
            }
        }
    }

    #[test]
    fn a_budget_is_never_exceeded() {
        let emitter = crate::events::tests::emitter();
        let anomaly = emitter.event(Payload::Anomaly(AnomalyDetail::default()));
        let file = emitter.event(Payload::File(Default::default()));
        for (max, kept) in [
            (0, None),
            (1, None),
            (8, None),
            (8, Some(u64::MAX)),
            (500, None),
        ] {
            let mut budget = Budget::new(max, kept, "test");
            let taken = (0..1000)
                .flat_map(|_| [&anomaly, &file])
                .filter(|e| budget.take(e))
                .count();
            assert!(
                u64::try_from(taken).unwrap_or(u64::MAX) <= max,
                "{max} {kept:?}"
            );
        }
        // A share is at most a fifth; by default a twentieth, and one at least.
        assert_eq!(Budget::new(500, None, "test").own, [25; 5]);
        assert_eq!(Budget::new(8, None, "test").own, [1; 5]);
        assert_eq!(Budget::new(8, Some(u64::MAX), "test").own, [1; 5]);
    }

    #[test]
    fn a_credential_the_budget_refuses_reports_nothing() {
        use rsh_base::{CapturedCredential, CapturedSecret};
        use rsh_core::event::CredentialAttempt;
        let emitter = crate::events::tests::emitter();
        let secret = CapturedSecret::Plaintext {
            password: "Budget-19".to_owned(),
        };
        let captured = CapturedCredential {
            mechanism: "password".into(),
            username: None,
            domain: None,
            workstation: None,
            secret: secret.clone(),
        };
        let event = emitter.event(Payload::Credential(CredentialAttempt::from_captured(
            "smb", &captured, None,
        )));
        assert!(emitter.reported().holds(&secret));
        assert!(!Budget::new(0, None, "test").admit(&emitter, &event));
        assert!(!emitter.reported().holds(&secret));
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
