//! How long a head or body that is being received may take: the phase's
//! [`crate::TimeoutRule::after_ms`], extended by the data rate of a [`MinRate`].
//!
//! The engine and [`read_verdict`] use the same arithmetic, so that whatever derives a policy
//! from captured timings judges them as the engine will.

use std::time::Duration;

use crate::anomaly::Phase;
use crate::policy::MinRate;

/// The clock of one phase.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Pace {
    after_ms: u64,
    rate: Option<MinRate>,
}

impl Pace {
    pub(crate) fn new(after_ms: u64, rate: Option<&MinRate>) -> Self {
        Self {
            after_ms,
            rate: rate.copied(),
        }
    }

    /// Time from the start of the phase at which it ends once `counted` bytes count.
    pub(crate) fn deadline(&self, counted: u64) -> Duration {
        Duration::from_millis(match &self.rate {
            Some(r) => r.extended_ms(self.after_ms, counted),
            None => self.after_ms,
        })
    }

    /// Time from the start of the phase up to which a read that begins `now` into it waits.
    pub(crate) fn wait_until(&self, counted: u64, now: Duration) -> Duration {
        let mut until = self.deadline(counted);
        if let Some(r) = &self.rate {
            if r.min_read_wait_ms > 0 {
                until = until.max(now.saturating_add(Duration::from_millis(r.min_read_wait_ms)));
            }
            if let Some(max) = r.max_read_wait_ms {
                until = until.min(now.saturating_add(Duration::from_millis(max)));
            }
        }
        until
    }

    /// Whether a read may run past the deadline, so that what it brings can be too late.
    pub(crate) fn reads_past_deadline(&self) -> bool {
        self.rate.is_some_and(|r| r.min_read_wait_ms > 0)
    }

    pub(crate) fn holds_back(&self) -> bool {
        self.rate.is_some_and(|r| r.hold_back_unterminated_line)
    }
}

/// The bytes of a head that count towards its rate, of `len` received: all of them, or (with
/// `hold_back`) all but those of the latest read that belong to a line it did not end.
/// `last_line_end` is the position after the last LF received, `before_latest` what had been
/// received before the latest read.
pub(crate) fn head_counted(
    len: usize,
    last_line_end: usize,
    before_latest: usize,
    hold_back: bool,
) -> u64 {
    let counted = if hold_back {
        last_line_end.max(before_latest).min(len)
    } else {
        len
    };
    u64::try_from(counted).unwrap_or(u64::MAX)
}

/// The position after the last LF of `buf`, looking only at what follows `from`.
pub(crate) fn line_end_after(buf: &[u8], from: usize, earlier: usize) -> usize {
    buf.get(from..)
        .and_then(|new| new.iter().rposition(|&b| b == b'\n'))
        .map_or(earlier, |i| from.saturating_add(i).saturating_add(1))
}

/// What a head or body comes to, and when (from the start of its phase).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadVerdict {
    /// The last byte it needs arrived in time.
    Complete(Duration),
    /// The timer fired first.
    TimedOut(Duration),
}

/// What the engine does with the head (`Phase::Head`) or body (`Phase::Body`) of a request
/// under a timeout of `after_ms` and `rate`, when its bytes arrive as `arrivals` (when, from
/// the start of the phase, and what, in order) and `complete_after` of them complete it
/// (`None`: it never completes). Each arrival is taken as one read.
pub fn read_verdict(
    after_ms: u64,
    rate: Option<&MinRate>,
    phase: Phase,
    arrivals: &[(Duration, &[u8])],
    complete_after: Option<usize>,
) -> ReadVerdict {
    let pace = Pace::new(after_ms, rate);
    let head = phase == Phase::Head;
    let mut len = 0usize;
    let mut last_line_end = 0usize;
    let mut before_latest = 0usize;
    let mut now = Duration::ZERO;
    let counted = |len: usize, lf: usize, before: usize| {
        if head {
            head_counted(len, lf, before, pace.holds_back())
        } else {
            u64::try_from(len).unwrap_or(u64::MAX)
        }
    };
    for &(at, bytes) in arrivals {
        if bytes.is_empty() {
            continue;
        }
        let until = pace.wait_until(counted(len, last_line_end, before_latest), now);
        if at > until {
            return ReadVerdict::TimedOut(until);
        }
        now = at.max(now);
        before_latest = len;
        len = len.saturating_add(bytes.len());
        if let Some(i) = bytes.iter().rposition(|&b| b == b'\n') {
            last_line_end = before_latest.saturating_add(i).saturating_add(1);
        }
        let deadline = pace.deadline(counted(len, last_line_end, before_latest));
        let late = pace.reads_past_deadline() && now > deadline;
        if complete_after.is_some_and(|n| len >= n) {
            // A body that is complete is taken however late; a head is not.
            return if head && late {
                ReadVerdict::TimedOut(now)
            } else {
                ReadVerdict::Complete(now)
            };
        }
        if late || (!pace.reads_past_deadline() && now >= deadline) {
            return ReadVerdict::TimedOut(now);
        }
    }
    ReadVerdict::TimedOut(pace.wait_until(counted(len, last_line_end, before_latest), now))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    #[test]
    fn a_rate_extends_up_to_its_cap_and_reads_wait_within_bounds() {
        let r = MinRate {
            min_read_wait_ms: 1_000,
            max_read_wait_ms: Some(60_000),
            ..MinRate::new(500, Some(40_000))
        };
        let p = Pace::new(20_000, Some(&r));
        assert_eq!(p.deadline(0), ms(20_000));
        assert_eq!(p.deadline(5_000), ms(30_000));
        assert_eq!(p.deadline(1_000_000), ms(40_000));
        assert_eq!(p.wait_until(0, ms(19_900)), ms(20_900));
        assert_eq!(p.wait_until(0, ms(25_000)), ms(26_000));
        assert_eq!(p.wait_until(0, ms(0)), ms(20_000));
        let body = Pace::new(20_000, Some(&MinRate { max_ms: None, ..r }));
        assert_eq!(body.wait_until(50_000, ms(1_000)), ms(61_000));
        // Without a rate nothing changes.
        let plain = Pace::new(5_000, None);
        assert_eq!(plain.wait_until(1_000_000, ms(4_999)), ms(5_000));
        assert!(!plain.reads_past_deadline());
    }

    #[test]
    fn an_unterminated_line_counts_once_more_arrives() {
        // "GET /" and 5000 bytes, no line end, one read: nothing counts.
        assert_eq!(head_counted(5_005, 0, 0, true), 0);
        // The request line counts; the unfinished header of the same read does not.
        assert_eq!(head_counted(5_016, 16, 0, true), 16);
        // Another read: what was there before counts.
        assert_eq!(head_counted(5_017, 16, 5_016, true), 5_016);
        assert_eq!(head_counted(5_017, 16, 5_016, false), 5_017);
    }

    #[test]
    fn line_end_is_searched_in_the_new_bytes_only() {
        let buf = b"a\nbc\nd";
        assert_eq!(line_end_after(buf, 0, 0), 5);
        assert_eq!(line_end_after(buf, 5, 5), 5);
        assert_eq!(line_end_after(buf, 6, 5), 5);
        assert_eq!(line_end_after(buf, 99, 2), 2);
    }

    #[test]
    fn verdicts_of_a_head_and_a_body() {
        let r = MinRate {
            min_read_wait_ms: 1_000,
            ..MinRate::new(500, None)
        };
        let head: &[u8] = b"GET / HTTP/1.1\r\n";
        // Nothing more: the initial time, plus what the sixteen bytes earn.
        assert_eq!(
            read_verdict(20_000, Some(&r), Phase::Head, &[(ms(0), head)], None),
            ReadVerdict::TimedOut(ms(20_032))
        );
        // Data after the deadline is within the last read's wait, and too late all the same.
        let arrivals = [(ms(0), head), (ms(19_900), b"a"), (ms(20_400), b"\r\n")];
        assert_eq!(
            read_verdict(20_000, Some(&r), Phase::Head, &arrivals, Some(19)),
            ReadVerdict::TimedOut(ms(20_400))
        );
        // A body that is complete by then is taken.
        let arrivals: [(Duration, &[u8]); 2] = [(ms(19_900), b"a"), (ms(20_400), b"b")];
        assert_eq!(
            read_verdict(20_000, Some(&r), Phase::Body, &arrivals, Some(2)),
            ReadVerdict::Complete(ms(20_400))
        );
        assert_eq!(
            read_verdict(20_000, Some(&r), Phase::Body, &arrivals, Some(3)),
            ReadVerdict::TimedOut(ms(20_400))
        );
        // Without the floor, the deadline ends the wait.
        assert_eq!(
            read_verdict(
                20_000,
                Some(&MinRate::new(500, None)),
                Phase::Body,
                &arrivals,
                Some(2)
            ),
            ReadVerdict::TimedOut(ms(20_002))
        );
    }
}
