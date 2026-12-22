//! The console's allow-list and known scanners at the publish stage.
//!
//! Each indicator destination gets a feed compiler whose allow-list holds the file's entries
//! and the console's, so both are judged by rsh-publish's own rules. It is rebuilt when the
//! console's records change and when a scanner entry expires. Publications accepted before and
//! not yet handed to their destination are judged again then: one that is now allow-listed is
//! withdrawn. One already handed over is not recalled.

use std::collections::BTreeMap;
use std::sync::Arc;

use rsh_publish::compiler::RejectionReason;
use rsh_publish::indicator::{IndicatorValue, SourceClass};
use rsh_publish::{FeedCompiler, IndicatorCandidate, Timestamp};

use crate::console::ConsoleFeed;

/// The reason an indicator is refused while the console's lists were never read.
pub(super) const UNAVAILABLE: &str = "console_lists_unavailable";

/// The compilers in force.
pub(super) struct Gates {
    feed: ConsoleFeed,
    generation: u64,
    expires_at_ms: Option<i64>,
    compilers: BTreeMap<String, Arc<FeedCompiler>>,
}

impl Gates {
    pub(super) fn new(feed: ConsoleFeed) -> Self {
        Self {
            feed,
            generation: 0,
            expires_at_ms: None,
            compilers: BTreeMap::new(),
        }
    }

    /// Rebuilds the compilers when the lists changed. `true` when they did: what waits to be
    /// sent must be judged again.
    pub(super) fn refresh<'a>(
        &mut self,
        dests: impl Iterator<Item = (&'a str, &'a FeedCompiler)>,
    ) -> bool {
        let (snapshot, _) = self.feed.current();
        let now = self.feed.now_ms();
        let expired = self.expires_at_ms.is_some_and(|e| e <= now);
        if snapshot.generation == self.generation && !expired {
            return false;
        }
        let entries = snapshot.lists.never_blocked(now);
        let mut compilers = BTreeMap::new();
        for (name, base) in dests {
            let mut policy = base.policy().clone();
            policy.allow_list.extend(entries.iter().cloned());
            // The list file was read once, by the base compiler.
            let suffixes = base.public_suffix_list().cloned();
            policy.public_suffix = None;
            match FeedCompiler::new(policy) {
                Ok(c) => {
                    let c = match suffixes {
                        Some(l) => c.with_public_suffix_list(l),
                        None => c,
                    };
                    compilers.insert(name.to_owned(), Arc::new(c));
                }
                // Each entry was checked when it was read: this cannot happen, and if it
                // did, nothing must be published without the lists.
                Err(e) => tracing::error!(
                    destination = name,
                    error = %e,
                    "the console's lists cannot be applied: nothing is published there"
                ),
            }
        }
        self.compilers = compilers;
        self.generation = snapshot.generation;
        self.expires_at_ms = snapshot.lists.next_expiry(now);
        true
    }

    /// The compiler of destination `name` with the console's lists; `None` when the console
    /// is off (the files alone apply), `Err` while its lists cannot be applied.
    pub(super) fn compiler(&self, name: &str) -> Result<Option<Arc<FeedCompiler>>, &'static str> {
        if !self.feed.settings().enabled {
            return Ok(None);
        }
        match self.compilers.get(name) {
            Some(c) if self.generation > 0 => Ok(Some(c.clone())),
            _ => Err(UNAVAILABLE),
        }
    }

    /// Whether the lists in force forbid `value` on the destination `name`.
    pub(super) fn forbids(&self, name: &str, value: &IndicatorValue) -> bool {
        let Ok(Some(compiler)) = self.compiler(name) else {
            return false;
        };
        let now = Timestamp::from_unix_millis(self.feed.now_ms());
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
        compiler
            .compile_at(&[candidate], now)
            .rejected
            .iter()
            .any(|r| matches!(r.reason, RejectionReason::AllowListed { .. }))
    }
}
