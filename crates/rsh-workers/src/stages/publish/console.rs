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

use parking_lot::Mutex;
use rsh_alert::console::values;
use rsh_base::Env;
use rsh_publish::compiler::RejectionReason;
use rsh_publish::indicator::{IndicatorValue, SourceClass};
use rsh_publish::{FeedCompiler, IndicatorCandidate, Timestamp};

use crate::console::{ConsoleFeed, Holds};

/// The reason an indicator is refused while the console's lists cannot be applied.
pub(super) const UNAVAILABLE: &str = "console_lists_unavailable";

/// What the lists in force say of a pending indicator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Nothing forbids it.
    Clear,
    /// The lists forbid it.
    Forbidden,
    /// The lists cannot say: it is not sent until they can.
    Unknown,
}

/// The lists every indicator is held against.
pub struct Screen {
    /// The console's feed; `None` when the console is off (the files alone apply).
    feed: Option<ConsoleFeed>,
    /// The compiler of each indicator destination, with the file's lists only.
    bases: BTreeMap<String, Arc<FeedCompiler>>,
    env: Arc<dyn Env>,
    current: Mutex<Arc<View>>,
}

/// The lists as one reading of the console left them. The compilers and what is held back come
/// from the same records, so whoever judges a value takes one view and asks it everything: it
/// does not change under them.
#[derive(Default)]
pub(super) struct View {
    /// Raised each time the compilers are rebuilt (0: never built).
    version: u64,
    /// The console snapshot they were built from.
    generation: u64,
    expires_at_ms: Option<i64>,
    compilers: BTreeMap<String, Arc<FeedCompiler>>,
    /// What is held back for what could not be read of the lists.
    holds: Holds,
}

impl View {
    /// The compiler of destination `name` with the lists of this view, `Err` while they cannot
    /// be applied at all. [`View::holds_back`] says what else waits.
    pub(super) fn compiler(&self, name: &str) -> Result<&Arc<FeedCompiler>, &'static str> {
        self.compilers.get(name).ok_or(UNAVAILABLE)
    }

    /// Whether `value` is held back at `now_ms` for what could not be read of the lists.
    pub(super) fn holds_back(&self, value: &IndicatorValue, now_ms: i64) -> bool {
        self.holds.covers(value, now_ms)
    }
}

impl Screen {
    /// Over the compilers `bases`, one for each indicator destination, with the lists of the
    /// files; `feed` adds the console's.
    pub fn new(
        feed: Option<ConsoleFeed>,
        bases: BTreeMap<String, Arc<FeedCompiler>>,
        env: Arc<dyn Env>,
    ) -> Self {
        Self {
            feed: feed.filter(|f| f.settings().enabled),
            bases,
            env,
            current: Mutex::new(Arc::default()),
        }
    }

    fn now(&self) -> Timestamp {
        Timestamp::now(self.env.as_ref())
    }

    /// The view in force, rebuilt first when the lists changed.
    pub(super) fn view(&self) -> Arc<View> {
        let mut current = self.current.lock();
        let now = self.now().unix_millis();
        let snapshot = self.feed.as_ref().map(|f| f.current().0);
        let generation = snapshot.as_ref().map_or(0, |s| s.generation);
        let expired = current.expires_at_ms.is_some_and(|e| e <= now);
        if current.version > 0 && generation == current.generation && !expired {
            return current.clone();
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
        *current = Arc::new(View {
            version: current.version.saturating_add(1),
            generation,
            holds: snapshot
                .as_ref()
                .map(|s| s.lists.holds.clone())
                .unwrap_or_default(),
            expires_at_ms: snapshot.and_then(|s| s.lists.next_expiry(now)),
            compilers,
        });
        current.clone()
    }

    /// Whether something is not published because the console's lists cannot be applied.
    pub(super) fn unavailable(&self) -> bool {
        let now = self.now().unix_millis();
        self.feed.as_ref().is_some_and(|f| {
            let snapshot = f.current().0;
            snapshot.generation == 0 || snapshot.lists.holds.any(now)
        })
    }

    /// Changes when the lists do: what waits to be sent must then be judged again.
    pub(super) fn version(&self) -> u64 {
        self.view().version
    }

    /// What the lists in force say of `value` on the destination `name`.
    pub fn verdict(&self, name: &str, value: &IndicatorValue) -> Verdict {
        let view = self.view();
        let Ok(compiler) = view.compiler(name) else {
            return Verdict::Unknown;
        };
        let now = self.now();
        // A fingerprint is compared in the form the lists keep it in.
        let value = match value {
            IndicatorValue::ClientFingerprint { method, value } => {
                IndicatorValue::ClientFingerprint {
                    method: method.clone(),
                    value: values::fingerprint(value),
                }
            }
            other => other.clone(),
        };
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
        } else if view.holds_back(&value, now.unix_millis()) {
            Verdict::Unknown
        } else {
            Verdict::Clear
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, SystemTime};

    use rsh_base::TestEnv;
    use rsh_store::actor_state::MemoryCasActorStateStore;
    use rsh_store::state::MemoryStateStore;
    use serde_json::json;

    use super::*;
    use crate::console::{ConsoleSettings, ConsoleSnapshot, Lists};

    /// A clock that runs something at one of its readings, to change the lists in the middle
    /// of what reads it.
    struct Clock {
        inner: TestEnv,
        at: usize,
        reads: AtomicUsize,
        then: Box<dyn Fn() + Send + Sync>,
    }

    impl Env for Clock {
        fn now(&self) -> SystemTime {
            if self.reads.fetch_add(1, Ordering::Relaxed) + 1 == self.at {
                (self.then)();
            }
            self.inner.now()
        }

        fn monotonic(&self) -> Duration {
            self.inner.monotonic()
        }

        fn fill_random(&self, buf: &mut [u8]) {
            self.inner.fill_random(buf);
        }
    }

    /// A snapshot whose allow-list is the one entry for `network`.
    fn allowing(generation: u64, network: &str) -> ConsoleSnapshot {
        let mut lists = Lists::default();
        let _ = lists.add_allow(&json!({"category": "partner", "kind": "network",
                                        "value": network}));
        ConsoleSnapshot {
            generation,
            lists: Arc::new(lists),
            ..ConsoleSnapshot::default()
        }
    }

    #[test]
    fn a_verdict_is_given_by_one_reading_of_the_lists() {
        let policy = serde_json::from_value(json!({
            "feed_id": "feed", "name": "feed", "purpose": "indicator_set",
            "kinds": ["address"], "max_ttl_secs": 3600
        }))
        .expect("policy");
        let compiler = Arc::new(FeedCompiler::new(policy).expect("compiler"));
        let value = IndicatorValue::Address {
            value: "198.18.7.1".parse().expect("address"),
        };
        // Whenever the record is corrected while the verdict is being given, the address is
        // either held back (the record as it was) or forbidden (as it is now), never clear.
        for at in 1..=12 {
            let clock = Arc::new(TestEnv::new(1_700_000_000, 1));
            let feed = ConsoleFeed::new(
                Arc::new(MemoryStateStore::new(clock.clone())),
                Arc::new(MemoryCasActorStateStore::new(clock.clone())),
                clock,
                ConsoleSettings::default(),
            );
            feed.put(allowing(1, "nope"));
            let corrected = feed.clone();
            let env = Arc::new(Clock {
                inner: TestEnv::new(1_700_000_000, 1),
                at,
                reads: AtomicUsize::new(0),
                then: Box::new(move || corrected.put(allowing(2, "198.18.7.0/24"))),
            });
            let screen = Screen::new(
                Some(feed),
                BTreeMap::from([("feed".to_owned(), compiler.clone())]),
                env,
            );
            let verdict = screen.verdict("feed", &value);
            assert_ne!(verdict, Verdict::Clear, "corrected at reading {at}");
        }
    }
}
