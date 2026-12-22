//! Pins: a person asks to be notified when a session or an actor shows activity again.
//!
//! A pin belongs to its creator (only they see or change it) and always expires. The event
//! pipeline calls [`notify_pins`] with each live event; matching pins go to the
//! [`PinNotifier`] port (production: the delivery engine of `rsh-publish`, chat or e-mail).
//! Notifications carry identifiers and addresses only, never attacker text.

use std::net::IpAddr;
use std::sync::LazyLock;
use std::time::Duration;

use parking_lot::Mutex;
use rsh_base::BoxFuture;
use rsh_core::{ActorId, SessionId, Timestamp};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::app::{AppState, Ctx};
use crate::audit::AuditEvent;
use crate::error::{ApiError, ErrorCode};
use crate::etag::RecordMeta;
use crate::ids::PinId;
use crate::list::FieldSet;
use crate::macros::api_enum;
use crate::modules::shared::{Resource, Stored, View, repo_of};
use crate::store::Repository;

use super::{LiveEvent, LiveKind};

/// Default lifetime of a pin.
pub const DEFAULT_PIN_LIFETIME: Duration = Duration::from_secs(30 * 86_400);
/// Longest lifetime of a pin.
pub const MAX_PIN_LIFETIME: Duration = Duration::from_secs(90 * 86_400);
/// Most pins examined per live event.
pub const MAX_PINS_SCANNED: usize = 100_000;

api_enum! {
    /// What a pin follows.
    pub enum PinTargetKind {
        /// A session.
        Session => "session",
        /// An actor cluster.
        Actor => "actor",
    }
}

/// A pin.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Pin {
    /// Identifier (assigned when absent).
    #[serde(default)]
    pub id: Option<PinId>,
    /// Kind of target.
    pub target: PinTargetKind,
    /// Session (`ses_…`) or actor (`act_…`) identifier.
    pub target_id: String,
    /// Note (at most 500 characters).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Expiry (default 30 days on creation, at most 90 days ahead; required on replacement).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<Timestamp>,
}

impl Pin {
    /// Whether the pin is live at `now`.
    pub fn active(&self, now: Timestamp) -> bool {
        self.expires_at.is_some_and(|e| e > now)
    }
}

impl Resource for Pin {
    const KIND: &'static str = "pin";
    const OWNER_SCOPED: bool = true;
    fn key(&self) -> String {
        self.id.map(|i| i.to_string()).unwrap_or_default()
    }
    fn fields() -> &'static FieldSet {
        static SET: LazyLock<FieldSet> = LazyLock::new(|| {
            FieldSet::builder("/spec/id")
                .keyword("id", "/spec/id", "Identifier.")
                .enumeration(
                    "target",
                    "/spec/target",
                    "Kind of target.",
                    crate::enum_values!(PinTargetKind),
                )
                .keyword("target_id", "/spec/target_id", "Target identifier.")
                .date("expires_at", "/spec/expires_at", "Expiry.")
                .sortable()
                .date("created_at", "/meta/created_at", "Creation time.")
                .sortable()
                .time()
                .free_text("/spec/note")
                .build()
        });
        &SET
    }
    fn prepare_new(&mut self, ctx: &Ctx) {
        if self.id.is_none() {
            self.id = Some(PinId::generate(ctx.env()));
        }
        if self.expires_at.is_none() {
            self.expires_at = ctx.now().checked_add(DEFAULT_PIN_LIFETIME);
        }
    }
    fn validate(&self, ctx: &Ctx) -> Result<(), ApiError> {
        // A pin asks to be notified: without a channel it would be a promise nobody keeps.
        ctx.port::<dyn PinNotifier>()?;
        let ok = match self.target {
            PinTargetKind::Session => self.target_id.parse::<SessionId>().is_ok(),
            PinTargetKind::Actor => self.target_id.parse::<ActorId>().is_ok(),
        };
        if !ok {
            return Err(ApiError::invalid_field(
                "target_id",
                "a session or actor identifier matching `target`",
            ));
        }
        if self
            .note
            .as_ref()
            .is_some_and(|n| n.chars().count() > 500 || n.chars().any(char::is_control))
        {
            return Err(ApiError::invalid_field(
                "note",
                "at most 500 characters, no control characters",
            ));
        }
        let now = ctx.now();
        let max = now
            .checked_add(MAX_PIN_LIFETIME)
            .ok_or_else(ApiError::internal)?;
        match self.expires_at {
            Some(e) if e > now && e <= max => Ok(()),
            Some(_) => Err(ApiError::invalid_field(
                "expires_at",
                "in the future, at most 90 days ahead",
            )),
            // `prepare_new` fills it on creation; a replacement states it (a pin always expires).
            None => Err(ApiError::invalid_field(
                "expires_at",
                "required when replacing a pin",
            )),
        }
    }
    fn visible_to(stored: &Stored<Self>, principal: &str) -> bool {
        stored.meta.created_by == principal
    }
    fn writable_by(stored: &Stored<Self>, principal: &str) -> bool {
        stored.meta.created_by == principal
    }
}

/// Creates a pin for the caller (also used by the session action `watch`).
pub async fn create_pin(ctx: &Ctx, mut pin: Pin) -> Result<View<Pin>, ApiError> {
    pin.prepare_new(ctx);
    pin.validate(ctx)?;
    let key = pin.key();
    let repo = repo_of::<Pin>(ctx)?;
    if repo.get(&key).await?.is_some() {
        return Err(ApiError::new(ErrorCode::AlreadyExists));
    }
    let stored = Stored {
        spec: pin,
        meta: RecordMeta::new(ctx.now(), &ctx.principal().id),
    };
    ctx.audit_write(
        AuditEvent::object(Pin::KIND, &key)
            .after(&stored)
            .action("pinForNotification"),
    )
    .await?;
    let v = repo.insert(&key, stored).await?;
    Ok(View::of(Pin::KIND, &key, &v))
}

/// One notification of a pinned target's activity.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct PinNotification {
    /// Pin.
    pub pin: PinId,
    /// Person to notify (the pin's owner).
    pub owner: String,
    /// Kind of target.
    pub target: PinTargetKind,
    /// Target identifier.
    pub target_id: String,
    /// What happened.
    pub event: LiveKind,
    /// When.
    pub at: Timestamp,
    /// Session concerned.
    pub session: SessionId,
    /// Its source address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_ip: Option<IpAddr>,
    /// Its decoy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decoy_id: Option<String>,
}

/// Delivers pin notifications (production: chat or e-mail through `rsh-publish`).
pub trait PinNotifier: Send + Sync + 'static {
    /// Sends one notification.
    fn notify(&self, n: PinNotification) -> BoxFuture<'_, Result<(), String>>;
}

/// In-memory [`PinNotifier`] keeping what it was asked to send (bounded).
#[derive(Default)]
pub struct MemoryPinNotifier {
    /// Notifications, in order.
    pub sent: Mutex<Vec<PinNotification>>,
}

impl PinNotifier for MemoryPinNotifier {
    fn notify(&self, n: PinNotification) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            let mut s = self.sent.lock();
            if s.len() >= 100_000 {
                return Err("notification log full".into());
            }
            s.push(n);
            Ok(())
        })
    }
}

/// Notifies the owners of the live pins `event` matches (its session, or its actor). Best
/// effort: failures are logged. Returns the notifications sent. The event pipeline calls this
/// next to [`super::LiveHub::publish`].
pub async fn notify_pins(state: &AppState, event: &LiveEvent) -> usize {
    let (Some(repo), Some(notifier)) = (
        state.port::<dyn Repository<Stored<Pin>>>(),
        state.port::<dyn PinNotifier>(),
    ) else {
        return 0;
    };
    let pins = match repo.scan(MAX_PINS_SCANNED).await {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!(error = %e, "pins unavailable; notification skipped");
            return 0;
        }
    };
    let now = state.now();
    let session = event.session.id.to_string();
    let actor = event.session.actor_id.map(|a| a.to_string());
    let mut sent = 0;
    for (_, v) in pins {
        let pin = &v.value.spec;
        let hit = match pin.target {
            PinTargetKind::Session => pin.target_id == session,
            PinTargetKind::Actor => actor.as_deref() == Some(pin.target_id.as_str()),
        };
        let Some(id) = pin.id else { continue };
        if !hit || !pin.active(now) {
            continue;
        }
        let n = PinNotification {
            pin: id,
            owner: v.value.meta.created_by.clone(),
            target: pin.target,
            target_id: pin.target_id.clone(),
            event: event.kind,
            at: event.at,
            session: event.session.id,
            source_ip: event.session.source_ip,
            decoy_id: event.session.decoy_id.clone(),
        };
        match notifier.notify(n).await {
            Ok(()) => sent += 1,
            Err(e) => tracing::warn!(error = %e, pin = %id, "pin notification not sent"),
        }
    }
    sent
}
