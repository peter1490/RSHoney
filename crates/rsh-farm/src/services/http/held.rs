//! The bytes of requests one connection holds until their events are handed over, bounded
//! together: request views, raw heads and body bytes (`limits.max_session_held_bytes` of the
//! profile bundle). The replay history and the publication queue have byte bounds of their
//! own. What does not fit is cut or dropped, and counted. The requests kept until the session
//! ends take at most half of the budget: they are not given back before, and must not leave
//! the requests still being read without room.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use bytes::Bytes;
use rsh_profile::HttpRequestView;

/// Bytes counted for a header field or trailer on top of its name and value (what holding the
/// pair costs).
const FIELD_OVERHEAD: usize = 64;

/// The connection's budget.
#[derive(Debug)]
pub(crate) struct Budget {
    max: usize,
    used: AtomicUsize,
    cut: AtomicU64,
}

impl Budget {
    pub(crate) fn new(max: usize) -> Arc<Self> {
        Arc::new(Self {
            max,
            used: AtomicUsize::new(0),
            cut: AtomicU64::new(0),
        })
    }

    pub(crate) fn max(&self) -> usize {
        self.max
    }

    /// An empty reservation.
    pub(crate) fn reserve(self: &Arc<Self>) -> Held {
        self.reserve_at_most(usize::MAX)
    }

    /// An empty reservation that never holds more than `cap` bytes of the budget.
    pub(crate) fn reserve_at_most(self: &Arc<Self>, cap: usize) -> Held {
        Held {
            budget: self.clone(),
            bytes: 0,
            cap,
        }
    }

    /// Counts body bytes that were not held.
    pub(crate) fn count_cut(&self, bytes: usize) {
        let bytes = u64::try_from(bytes).unwrap_or(u64::MAX);
        let _ = self
            .cut
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                Some(n.saturating_add(bytes))
            });
    }

    /// The body bytes not held since the last call.
    pub(crate) fn take_cut(&self) -> u64 {
        self.cut.swap(0, Ordering::Relaxed)
    }
}

/// Bytes taken from a [`Budget`], given back when dropped.
#[derive(Debug)]
pub(crate) struct Held {
    budget: Arc<Budget>,
    bytes: usize,
    cap: usize,
}

impl Held {
    /// Takes up to `want` bytes; how many were there.
    pub(crate) fn take_up_to(&mut self, want: usize) -> usize {
        let max = self.budget.max;
        let want = want.min(self.cap.saturating_sub(self.bytes));
        let before = self
            .budget
            .used
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                Some(used.saturating_add(want.min(max.saturating_sub(used))))
            })
            .unwrap_or(max);
        let got = want.min(max.saturating_sub(before));
        self.bytes = self.bytes.saturating_add(got);
        got
    }

    /// Takes `n` bytes, or none.
    pub(crate) fn take_all(&mut self, n: usize) -> bool {
        if n > self.cap.saturating_sub(self.bytes) {
            return false;
        }
        let max = self.budget.max;
        let taken = self
            .budget
            .used
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                used.checked_add(n).filter(|total| *total <= max)
            })
            .is_ok();
        if taken {
            self.bytes = self.bytes.saturating_add(n);
        }
        taken
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.budget.used.fetch_sub(self.bytes, Ordering::AcqRel);
    }
}

fn pairs_bytes(pairs: &[(Bytes, Bytes)]) -> usize {
    pairs.iter().fold(0usize, |n, (name, value)| {
        n.saturating_add(name.len())
            .saturating_add(value.len())
            .saturating_add(FIELD_OVERHEAD)
    })
}

/// What a view's head costs: everything in it but the body.
pub(crate) fn head_bytes(view: &HttpRequestView) -> usize {
    view.method
        .len()
        .saturating_add(view.target.len())
        .saturating_add(view.version.len())
        .saturating_add(pairs_bytes(&view.headers))
        .saturating_add(view.anomalies.iter().fold(0usize, |n, a| {
            n.saturating_add(a.len()).saturating_add(FIELD_OVERHEAD)
        }))
}

/// Charges a request that is kept until the session ends: its view, its raw bytes, its raw
/// head and its trailers. When the body does not fit, it is cut in the view and in the raw
/// bytes alike (copied, so that the memory is given back). `false`: not even its head fits.
pub(crate) fn fit(
    held: &mut Held,
    view: &mut HttpRequestView,
    raw: &mut Bytes,
    head_raw: Option<&Bytes>,
    trailers: &[(Bytes, Bytes)],
    cut: &mut bool,
) -> bool {
    // The body as the raw bytes hold it.
    let raw_body = view.body.len().min(raw.len());
    let head = head_bytes(view)
        .saturating_add(raw.len().saturating_sub(raw_body))
        .saturating_add(head_raw.map_or(0, Bytes::len))
        .saturating_add(pairs_bytes(trailers));
    if !held.take_all(head) {
        return false;
    }
    let want = view.body.len().saturating_add(raw_body);
    let got = held.take_up_to(want);
    if got < want {
        let keep = (got / 2).min(view.body.len());
        let keep_raw = raw
            .len()
            .saturating_sub(raw_body)
            .saturating_add(keep.min(raw_body));
        held.budget.count_cut(view.body.len().saturating_sub(keep));
        view.body = Bytes::copy_from_slice(view.body.get(..keep).unwrap_or_default());
        *raw = Bytes::copy_from_slice(raw.get(..keep_raw).unwrap_or_default());
        *cut = true;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_budget_gives_no_more_than_it_has_and_takes_back_what_is_dropped() {
        let budget = Budget::new(100);
        let mut a = budget.reserve();
        assert!(a.take_all(60));
        let mut b = budget.reserve();
        assert!(!b.take_all(41));
        assert_eq!(b.take_up_to(usize::MAX), 40);
        assert_eq!(b.take_up_to(1), 0);
        drop(a);
        assert_eq!(b.take_up_to(70), 60);
        drop(b);
        assert!(budget.reserve().take_all(100));
    }

    #[test]
    fn a_capped_reservation_leaves_the_rest_of_the_budget_to_others() {
        let budget = Budget::new(100);
        let mut kept = budget.reserve_at_most(50);
        assert!(kept.take_all(30));
        assert!(!kept.take_all(21));
        assert_eq!(kept.take_up_to(usize::MAX), 20);
        assert_eq!(kept.take_up_to(1), 0);
        assert!(budget.reserve().take_all(50));
    }

    #[test]
    fn a_kept_request_is_cut_to_what_fits_and_counted() {
        let body = Bytes::from(vec![b'x'; 1000]);
        let mut view = HttpRequestView::new("POST", "/upload").with_body(body.clone());
        let mut raw = Bytes::from([&b"POST /upload HTTP/1.1\r\n\r\n"[..], &body[..]].concat());
        let head = raw.len() - body.len();
        let room = head_bytes(&view) + head + 200;
        let budget = Budget::new(room);
        let mut held = budget.reserve();
        let mut cut = false;
        assert!(fit(&mut held, &mut view, &mut raw, None, &[], &mut cut));
        assert!(cut);
        assert_eq!(view.body.len(), 100);
        assert_eq!(raw.len(), head + 100);
        assert_eq!(budget.take_cut(), 900);
        // Nothing is left for another one.
        let mut other = HttpRequestView::new("GET", "/");
        let mut raw = Bytes::from_static(b"GET / HTTP/1.1\r\n\r\n");
        assert!(!fit(&mut held, &mut other, &mut raw, None, &[], &mut cut));
    }
}
