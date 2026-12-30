//! How many events twins' traffic may make: the first ones of a window of each twin in
//! full, then counts per destination, under a rate for the whole node.

use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

use super::limits::OutboundLimits;
use super::registry::Who;

/// The window key of traffic beyond [`OutboundLimits::max_windows`].
const OVERFLOW: &str = "overflow";

/// Traffic left out of the events, by destination.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Tally {
    pub(crate) events: u64,
    pub(crate) bytes_out: u64,
    pub(crate) bytes_in: u64,
}

impl Tally {
    fn add(&mut self, item: &Item<'_>) {
        self.events = self.events.saturating_add(1);
        self.bytes_out = self.bytes_out.saturating_add(item.bytes_out);
        self.bytes_in = self.bytes_in.saturating_add(item.bytes_in);
    }
}

/// One event asking to be written.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Item<'a> {
    pub(crate) credential: bool,
    /// Where the traffic went (`protocol address:port`).
    pub(crate) destination: &'a str,
    pub(crate) bytes_out: u64,
    pub(crate) bytes_in: u64,
}

/// What a window left out.
#[derive(Debug)]
pub(crate) struct Summary {
    pub(crate) who: Who,
    pub(crate) window_ms: u64,
    /// Events counted instead of written.
    pub(crate) suppressed: u64,
    /// Events lost because the queue was full.
    pub(crate) lost: u64,
    pub(crate) destinations: BTreeMap<String, Tally>,
    /// Destinations beyond the ones counted apart.
    pub(crate) other: Tally,
}

#[derive(Debug)]
struct Window {
    opened: Duration,
    written: u32,
    credentials: u32,
    summary: Summary,
}

impl Window {
    fn new(now: Duration, who: Who) -> Self {
        Self {
            opened: now,
            written: 0,
            credentials: 0,
            summary: Summary {
                who,
                window_ms: 0,
                suppressed: 0,
                lost: 0,
                destinations: BTreeMap::new(),
                other: Tally::default(),
            },
        }
    }

    fn close(self, now: Duration) -> Option<Summary> {
        let mut s = self.summary;
        s.window_ms =
            u64::try_from(now.saturating_sub(self.opened).as_millis()).unwrap_or(u64::MAX);
        (s.suppressed > 0 || s.lost > 0).then_some(s)
    }
}

/// The windows of the node.
#[derive(Debug, Default)]
pub(crate) struct Bounds {
    windows: HashMap<String, Window>,
    /// Events the node may still write now, in thousandths.
    tokens: u64,
    refilled: Option<Duration>,
}

impl Bounds {
    fn token(&mut self, limits: &OutboundLimits, now: Duration) -> bool {
        let burst = u64::from(limits.node_event_burst).saturating_mul(1_000);
        self.tokens = match self.refilled {
            None => burst,
            Some(then) => {
                let elapsed =
                    u64::try_from(now.saturating_sub(then).as_millis()).unwrap_or(u64::MAX);
                // `per second` events a second is `per second` thousandths a millisecond.
                self.tokens
                    .saturating_add(
                        elapsed.saturating_mul(u64::from(limits.node_events_per_second)),
                    )
                    .min(burst)
            }
        };
        self.refilled = Some(now);
        match self.tokens.checked_sub(1_000) {
            Some(left) => {
                self.tokens = left;
                true
            }
            None => false,
        }
    }

    /// The window of `scope` and `who`, opened if need be; a window that has run out is
    /// closed and its summary returned.
    fn window(
        &mut self,
        limits: &OutboundLimits,
        now: Duration,
        scope: &str,
        who: &Who,
    ) -> (&mut Window, Option<Summary>) {
        let mut key = format!("{scope}|{}", who.key());
        let mut who = who.clone();
        if !self.windows.contains_key(&key) && self.windows.len() >= limits.max_windows {
            key = OVERFLOW.to_owned();
            who = Who::unattributed();
        }
        let length = Duration::from_millis(limits.window_ms);
        let mut closed = None;
        if self
            .windows
            .get(&key)
            .is_some_and(|w| now.saturating_sub(w.opened) >= length)
        {
            closed = self.windows.remove(&key).and_then(|w| w.close(now));
        }
        let w = self
            .windows
            .entry(key)
            .or_insert_with(|| Window::new(now, who));
        (w, closed)
    }

    /// Whether `item` is to be written in full; if not it has been counted. Also the summary
    /// of the window that ran out, if one did.
    pub(crate) fn admit(
        &mut self,
        limits: &OutboundLimits,
        now: Duration,
        scope: &str,
        who: &Who,
        item: Item<'_>,
    ) -> (bool, Option<Summary>) {
        // A window that has run out is replaced below: it has room.
        let length = Duration::from_millis(limits.window_ms);
        let room = self
            .peek(limits, scope, who)
            .filter(|w| now.saturating_sub(w.opened) < length)
            .is_none_or(|w| {
                w.written < limits.events_per_window
                    || (item.credential && w.credentials < limits.credentials_per_window)
            });
        let allowed = room && self.token(limits, now);
        let (w, closed) = self.window(limits, now, scope, who);
        if allowed {
            if item.credential && w.credentials < limits.credentials_per_window {
                w.credentials = w.credentials.saturating_add(1);
            } else {
                w.written = w.written.saturating_add(1);
            }
        } else {
            let s = &mut w.summary;
            s.suppressed = s.suppressed.saturating_add(1);
            let known = s.destinations.contains_key(item.destination);
            if known || s.destinations.len() < limits.destinations_per_window {
                s.destinations
                    .entry(item.destination.to_owned())
                    .or_default()
                    .add(&item);
            } else {
                s.other.add(&item);
            }
        }
        (allowed, closed)
    }

    /// The window `admit` would use, if it is open already.
    fn peek(&self, limits: &OutboundLimits, scope: &str, who: &Who) -> Option<&Window> {
        let key = format!("{scope}|{}", who.key());
        match self.windows.get(&key) {
            None if self.windows.len() >= limits.max_windows => self.windows.get(OVERFLOW),
            w => w,
        }
    }

    /// An event of `scope` was lost because the queue was full.
    pub(crate) fn lost(
        &mut self,
        limits: &OutboundLimits,
        now: Duration,
        scope: &str,
        who: &Who,
    ) -> Option<Summary> {
        let (w, closed) = self.window(limits, now, scope, who);
        w.summary.lost = w.summary.lost.saturating_add(1);
        closed
    }

    /// Closes the windows that have run out (all of them with `all`).
    pub(crate) fn expire(
        &mut self,
        limits: &OutboundLimits,
        now: Duration,
        all: bool,
    ) -> Vec<Summary> {
        let length = Duration::from_millis(limits.window_ms);
        let over: Vec<String> = self
            .windows
            .iter()
            .filter(|(_, w)| all || now.saturating_sub(w.opened) >= length)
            .map(|(k, _)| k.clone())
            .collect();
        over.into_iter()
            .filter_map(|k| self.windows.remove(&k))
            .filter_map(|w| w.close(now))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits() -> OutboundLimits {
        OutboundLimits {
            window_ms: 1_000,
            events_per_window: 3,
            credentials_per_window: 2,
            destinations_per_window: 2,
            node_events_per_second: 1,
            node_event_burst: 1_000,
            max_windows: 2,
            ..OutboundLimits::default()
        }
    }

    fn item(destination: &str, credential: bool) -> Item<'_> {
        Item {
            credential,
            destination,
            bytes_out: 10,
            bytes_in: 1,
        }
    }

    fn at(ms: u64) -> Duration {
        Duration::from_millis(ms)
    }

    #[test]
    fn a_window_writes_its_first_events_and_counts_the_rest() {
        let (mut b, l, who) = (Bounds::default(), limits(), Who::unattributed());
        let written = (0..10)
            .filter(|_| b.admit(&l, at(0), "t", &who, item("a", false)).0)
            .count();
        assert_eq!(written, 3);
        for d in ["b", "c"] {
            assert!(!b.admit(&l, at(1), "t", &who, item(d, false)).0);
        }
        // Credentials have places of their own.
        let creds = (0..5)
            .filter(|_| b.admit(&l, at(2), "t", &who, item("a", true)).0)
            .count();
        assert_eq!(creds, 2);
        let (first, summary) = b.admit(&l, at(1_500), "t", &who, item("a", false));
        assert!(first, "a new window starts");
        let s = summary.unwrap_or_else(|| panic!("no summary"));
        assert_eq!(s.suppressed, 12);
        assert_eq!(s.window_ms, 1_500);
        assert_eq!(s.destinations.len(), 2);
        assert_eq!(s.destinations.get("a").map(|t| t.events), Some(10));
        assert_eq!(s.other.events, 1);
        assert_eq!(s.destinations.get("a").map(|t| t.bytes_out), Some(100));
    }

    #[test]
    fn the_node_has_a_rate_of_its_own() {
        let mut l = limits();
        l.node_event_burst = 2;
        let (mut b, who) = (Bounds::default(), Who::unattributed());
        assert!(b.admit(&l, at(0), "a", &who, item("x", false)).0);
        assert!(b.admit(&l, at(0), "b", &who, item("x", false)).0);
        assert!(!b.admit(&l, at(0), "a", &who, item("x", false)).0);
        // One token a second.
        assert!(b.admit(&l, at(1_000), "c", &who, item("x", false)).0);
    }

    #[test]
    fn windows_are_bounded_and_losses_are_said() {
        let (mut b, l, who) = (Bounds::default(), limits(), Who::unattributed());
        for scope in ["a", "b", "c", "d"] {
            b.admit(&l, at(0), scope, &who, item("x", false));
        }
        assert_eq!(b.windows.len(), 3, "two twins and the overflow");
        b.lost(&l, at(1), "a", &who);
        let out = b.expire(&l, at(2), true);
        assert_eq!(out.len(), 1);
        assert_eq!(out.first().map(|s| s.lost), Some(1));
        assert!(b.windows.is_empty());
    }
}
