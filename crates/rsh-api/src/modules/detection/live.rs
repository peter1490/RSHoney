//! Whether the console's alert configuration reaches the engine that raises alerts.
//!
//! Alert rules, suppression and mute rules, notification routes and maintenance windows are
//! written here; the engine that raises alerts (`rsh-workers`' alert stage) also runs its own
//! files. [`LiveAlertConfig`] is the claim that what is written here reaches that engine, and
//! says what the engines run (`backend::alert_config`, from the workers' reports).
//! Without an adapter the server does not take what only the engine could act on (routes,
//! maintenance windows and suppressions answer `not_configured`), and says of every rule that
//! it is not enforced.

use std::collections::BTreeMap;

use parking_lot::Mutex;
use rsh_base::BoxFuture;
use rsh_core::Timestamp;
use schemars::JsonSchema;
use serde::Serialize;

use crate::app::Ctx;
use crate::error::ApiError;
use crate::etag::ViewMeta;

/// What the running alert engine has loaded from the console's configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadedAlertConfig {
    /// When the engine loaded it.
    pub loaded_at: Timestamp,
    /// Rule id → the revision of the stored rule that the engine runs (the revision in the
    /// rule's entity tag). A rule the engine refused, or has dropped, is not listed.
    pub rules: BTreeMap<String, u64>,
    /// Destination name → kind of sink (`webhook`, `intake`, `syslog`, `chat`, `paging`) of
    /// every destination the engine's alerts can be delivered to. With several instances,
    /// only those all of them have, of the same kind.
    pub channels: BTreeMap<String, String>,
    /// Why an instance refuses what the console holds now, naming the record. That instance
    /// keeps what it last took, so nothing written since is in force on it.
    pub refused: Option<String>,
    /// What an instance holds back from its feeds because it cannot read part of the
    /// known-scanner and allow lists, and why.
    pub lists_refused: Option<String>,
}

impl LoadedAlertConfig {
    /// Whether the engine runs `rule` as stored: the same revision, loaded no earlier than it
    /// was written (so that a rule deleted and created again is not taken for the old one).
    pub fn runs(&self, rule: &str, revision: u64, written_at: Timestamp) -> bool {
        self.rules.get(rule) == Some(&revision) && self.loaded_at >= written_at
    }
}

/// Why the running engines refuse the console's configuration, for the views that show it.
/// `None` when they take it, or when nothing can say.
pub async fn refusal(ctx: &Ctx) -> Option<String> {
    loaded(ctx).await?.refused
}

/// What the workers hold back from the feeds they deliver because they cannot read part of the
/// known-scanner and allow lists. `None` when they read them, or when nothing can say.
pub async fn lists_refusal(ctx: &Ctx) -> Option<String> {
    loaded(ctx).await?.lists_refused
}

async fn loaded(ctx: &Ctx) -> Option<LoadedAlertConfig> {
    let live = ctx.port::<dyn LiveAlertConfig>().ok()?;
    match live.loaded().await {
        Ok(loaded) => loaded,
        Err(e) => {
            tracing::warn!(error = ?e, "what the alert engine runs is not known");
            None
        }
    }
}

/// A record of the console that the running engines load, as served.
#[derive(Debug, Serialize, JsonSchema)]
#[schemars(rename = "{S}View")]
pub struct LoadedView<S> {
    /// Identifier.
    pub id: String,
    /// Specification.
    pub spec: S,
    /// Revision, entity tag, creation and change.
    pub meta: ViewMeta,
    /// Why the running engines refuse what the console holds, naming the record at fault
    /// (not necessarily this one). Until that record is fixed or deleted, nothing written
    /// since the last configuration they took is in force. Absent when they take it, or when
    /// nothing can say.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refused: Option<String>,
}

/// The component that applies the console's alert configuration to the engine that raises
/// alerts.
///
/// Registering an adapter turns the writes of suppression and mute rules, notification routes
/// and maintenance windows on, so it may only be done by something that does apply all four
/// kinds (rules included), and it has to be able to say what is in force: `loaded` answers for
/// the engine that raises alerts *now* (not for a file that was written, nor for a request that
/// was queued), with the stored revision of each rule it runs and when it loaded them. With
/// several engine instances, a rule is listed only when every one of them runs that revision.
pub trait LiveAlertConfig: Send + Sync + 'static {
    /// What the engine runs; `None` while it has reported nothing.
    fn loaded(&self) -> BoxFuture<'_, Result<Option<LoadedAlertConfig>, ApiError>>;
}

/// In-memory [`LiveAlertConfig`] for tests and development: it applies nothing, and reports
/// what [`MemoryLiveAlertConfig::report`] was last given.
#[derive(Default)]
pub struct MemoryLiveAlertConfig {
    loaded: Mutex<Option<LoadedAlertConfig>>,
}

impl MemoryLiveAlertConfig {
    /// Sets what the next [`LiveAlertConfig::loaded`] answers.
    pub fn report(&self, loaded: Option<LoadedAlertConfig>) {
        *self.loaded.lock() = loaded;
    }
}

impl LiveAlertConfig for MemoryLiveAlertConfig {
    fn loaded(&self) -> BoxFuture<'_, Result<Option<LoadedAlertConfig>, ApiError>> {
        Box::pin(async move { Ok(self.loaded.lock().clone()) })
    }
}
