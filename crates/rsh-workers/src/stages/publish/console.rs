//! The allow-list at the publish stage.
//!
//! Each indicator destination gets a feed compiler whose allow-list holds the file's entries
//! and, when the console is on, the console's and its known scanners, so all are judged by
//! rsh-publish's own rules. The compilers are rebuilt when the console's records change and
//! when a scanner entry expires.
//!
//! An indicator is held against them when it is accepted, again while it waits, and before
//! every delivery attempt (see `GatedSink`), so a retry, a restored queue and the submission
//! after a checkpoint are all judged by the same lists. One that is allow-listed is
//! withdrawn; while the console's lists were never read none is sent, and one that a record
//! of the lists which cannot be read might allow is held back ([`Holds`]). A send that
//! already succeeded is not recalled.

use std::collections::BTreeMap;
use std::sync::Arc;

use parking_lot::{Mutex, MutexGuard};
use rsh_base::Env;
use rsh_publish::compiler::RejectionReason;
use rsh_publish::indicator::{IndicatorValue, SourceClass};
use rsh_publish::{FeedCompiler, IndicatorCandidate, Timestamp};

use crate::console::{ConsoleFeed, Holds};

/// The reason an indicator is refused while the console's lists cannot be applied.
pub(super) const UNAVAILABLE: &str = "console_lists_unavailable";

/// What the lists in force say of a pending indicator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Verdict {
    /// Nothing forbids it.
    Clear,
    /// The lists forbid it.
    Forbidden,
    /// The lists cannot say: it is not sent until they can.
    Unknown,
}

/// The lists every indicator is held against.
pub(super) struct Screen {
    /// The console's feed; `None` when the console is off (the files alone apply).
    feed: Option<ConsoleFeed>,
    /// The compiler of each indicator destination, with the file's lists only.
    bases: BTreeMap<String, Arc<FeedCompiler>>,
    env: Arc<dyn Env>,
    compiled: Mutex<Compiled>,
}

/// The compilers in force.
#[derive(Default)]
struct Compiled {
    /// Raised each time the compilers are rebuilt (0: never built).
    version: u64,
    /// The console snapshot they were built from.
    generation: u64,
    expires_at_ms: Option<i64>,
    compilers: BTreeMap<String, Arc<FeedCompiler>>,
    /// What is held back for what could not be read of the lists.
    holds: Holds,
}

impl Screen {
    pub(super) fn new(
        feed: Option<ConsoleFeed>,
        bases: BTreeMap<String, Arc<FeedCompiler>>,
        env: Arc<dyn Env>,
    ) -> Self {
        Self {
            feed: feed.filter(|f| f.settings().enabled),
            bases,
            env,
            compiled: Mutex::new(Compiled::default()),
        }
    }

    fn now(&self) -> Timestamp {
        Timestamp::now(self.env.as_ref())
    }

    /// The compilers, rebuilt first when the lists changed.
    fn current(&self) -> MutexGuard<'_, Compiled> {
        let mut c = self.compiled.lock();
        let now = self.now().unix_millis();
        let snapshot = self.feed.as_ref().map(|f| f.current().0);
        let generation = snapshot.as_ref().map_or(0, |s| s.generation);
        let expired = c.expires_at_ms.is_some_and(|e| e <= now);
        if c.version > 0 && generation == c.generation && !expired {
            return c;
        }
        // Never read: which addresses are allowed is not known, and nothing may be
        // published.
        let loaded = self.feed.is_none() || generation > 0;
        let entries = match &snapshot {
            Some(s) => s.lists.never_blocked(now),
            None => Vec::new(),
        };
        let mut compilers = BTreeMap::new();
        for (name, base) in self.bases.iter().filter(|_| loaded) {
            if entries.is_empty() {
                compilers.insert(name.clone(), base.clone());
                continue;
            }
            let mut policy = base.policy().clone();
            policy.allow_list.extend(entries.iter().cloned());
            // The list file was read once, by the base compiler.
            let suffixes = base.public_suffix_list().cloned();
            policy.public_suffix = None;
            match FeedCompiler::new(policy) {
                Ok(compiler) => {
                    let compiler = match suffixes {
                        Some(l) => compiler.with_public_suffix_list(l),
                        None => compiler,
                    };
                    compilers.insert(name.clone(), Arc::new(compiler));
                }
                // Each entry was checked when it was read: this cannot happen, and if it
                // did, nothing must be published without the lists.
                Err(e) => tracing::error!(
                    destination = %name,
                    error = %e,
                    "the console's lists cannot be applied: nothing is published there"
                ),
            }
        }
        c.compilers = compilers;
        c.holds = snapshot
            .as_ref()
            .map(|s| s.lists.holds.clone())
            .unwrap_or_default();
        c.generation = generation;
        c.expires_at_ms = snapshot.and_then(|s| s.lists.next_expiry(now));
        c.version = c.version.saturating_add(1);
        c
    }

    /// Whether something is not published because the console's lists cannot be applied.
    pub(super) fn unavailable(&self) -> bool {
        let now = self.now().unix_millis();
        self.feed.as_ref().is_some_and(|f| {
            let snapshot = f.current().0;
            snapshot.generation == 0 || snapshot.lists.holds.any(now)
        })
    }

    /// Whether `value` is held back for what could not be read of the lists.
    pub(super) fn holds_back(&self, value: &IndicatorValue) -> bool {
        let now = self.now().unix_millis();
        self.current().holds.covers(value, now)
    }

    /// Changes when the lists do: what waits to be sent must then be judged again.
    pub(super) fn version(&self) -> u64 {
        self.current().version
    }

    /// The compiler of destination `name` with the lists in force, `Err` while they cannot
    /// be applied at all. [`Screen::holds_back`] says what else waits.
    pub(super) fn compiler(&self, name: &str) -> Result<Arc<FeedCompiler>, &'static str> {
        self.current()
            .compilers
            .get(name)
            .cloned()
            .ok_or(UNAVAILABLE)
    }

    /// What the lists in force say of `value` on the destination `name`.
    pub(super) fn verdict(&self, name: &str, value: &IndicatorValue) -> Verdict {
        let Ok(compiler) = self.compiler(name) else {
            return Verdict::Unknown;
        };
        let now = self.now();
        let candidate = IndicatorCandidate {
            indicator: value.clone(),
            confidence: 100,
            first_seen: now,
            last_seen: now,
            expires: None,
            source_class: SourceClass::Unknown,
            tags: Default::default(),
            evidence: Vec::new(),
        };
        // The compiler judges the lists before everything else it may find wrong with a
        // bare value.
        let listed = compiler
            .compile_at(&[candidate], now)
            .rejected
            .iter()
            .any(|r| matches!(r.reason, RejectionReason::AllowListed { .. }));
        if listed {
            Verdict::Forbidden
        } else if self.holds_back(value) {
            Verdict::Unknown
        } else {
            Verdict::Clear
        }
    }
}
