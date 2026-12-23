//! `rsh-alert` — decides which honeypot events deserve a human's attention, at what severity,
//! and where to send them.
//!
//! Events arrive as `serde_json::Value` documents in the shape of docs/06 §2 (ECS field
//! names plus an `rshoney` block). The [`Engine`] evaluates a [`RulePack`] written in the
//! YAML rule language (see `RULES.md`): single-event conditions, thresholds over sliding or
//! tumbling windows with distinct counts, ordered and unordered sequences, absence, and
//! first-seen values backed by a [`StateStore`]. Firings with the same deduplication key
//! update one open [`Alert`]; declared noise is suppressed but still counted; alerts are
//! routed to named destinations by severity floor and filter, re-notified on escalating
//! intervals and closed after quiet time. Delivery is another crate's job.
//!
//! ```
//! use std::sync::Arc;
//! use rsh_alert::{Engine, MemoryStateStore, RulePack};
//! use rsh_base::TestEnv;
//!
//! let pack = RulePack::default_pack().expect("default pack");
//! let env = Arc::new(TestEnv::new(1_797_210_000, 7)); // 2026-12-14
//! let mut engine = Engine::new(pack, Box::new(MemoryStateStore::default()), env);
//! let event = serde_json::json!({
//!     "@timestamp": "2026-12-14T00:20:00Z",
//!     "event": {"dataset": "rshoney.smb"},
//!     "source": {"ip": "10.20.30.40"},
//!     "rshoney": {"decoy": {"id": "dcy_fs1", "exposure": "internal"}}
//! });
//! let actions = engine.process(&event);
//! let opened = actions.iter().filter_map(|a| a.alert()).next().expect("an alert");
//! assert_eq!(opened.severity, rsh_alert::Severity::Critical);
//! ```
#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod absence;
pub mod alert;
pub mod backtest;
pub mod calendar;
pub mod condition;
pub mod config;
pub mod console;
pub mod engine;
pub mod error;
mod lru;
pub mod path;
pub mod route;
pub mod rule;
mod sequence;
pub mod state;
pub mod suppress;
pub mod template;
pub mod throttle;
pub mod time;
mod window;

pub use alert::{
    Alert, AlertAction, AlertStatus, CloseReason, Entities, EntityFields, EventRef, NotifyReason,
    RoutedAlert, Severity, SuppressedFiring, SuppressionRef,
};
pub use backtest::{
    BacktestOptions, BacktestReport, ReplayEnv, RuleBacktest, backtest, backtest_ndjson,
};
pub use calendar::{CalendarSpec, DayOfWeek};
pub use condition::{Condition, EvalCtx};
pub use config::{EngineConfig, Limits, Quiet};
pub use engine::{
    ConfigDocument, Engine, EngineSnapshot, EngineStats, MAX_DOCUMENT_BYTES, ReloadReport,
    RestoreReport, RuleStats,
};
pub use error::{ConfigError, LoadError, LoadIssue, SnapshotError, StateError};
pub use route::DestinationSpec;
pub use rule::{FireMode, Rule, RuleKind, RulePack};
pub use state::{
    CacheConfig, CacheStats, CachedStateStore, ImportMode, ImportReport, MemoryStateExport,
    MemoryStateStore, StateBackend, StateExport, StateStore, StateStoreStats, StateWrite,
    export_store, import_store,
};
pub use suppress::{
    ListKind, MaintenanceSpec, MuteScope, MuteSpec, ScopeFields, SuppressionListSpec,
    SuppressionReport,
};
pub use throttle::{
    DestinationStats, Digest, DigestItem, DigestReason, DigestSpec, MAX_SLIDING, Overflow,
    RateLimitSpec, RateWindow,
};
pub use time::{Millis, Timestamp};
