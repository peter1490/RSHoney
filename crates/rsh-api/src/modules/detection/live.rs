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

use crate::error::ApiError;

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
}

impl LoadedAlertConfig {
    /// Whether the engine runs `rule` as stored: the same revision, loaded no earlier than it
    /// was written (so that a rule deleted and created again is not taken for the old one).
    pub fn runs(&self, rule: &str, revision: u64, written_at: Timestamp) -> bool {
        self.rules.get(rule) == Some(&revision) && self.loaded_at >= written_at
    }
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
