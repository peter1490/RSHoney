//! Readings of the conversations at the edges: broken and authentication options, the
//! feedback of ECN, protocol numbers, IPv6 header rules, ICMP errors about a half-open
//! connection, IPv4 options, and a window closed on data in flight.

use std::collections::BTreeSet;

use super::{Build, Result};
use crate::observe::Dir;
use crate::observe::analyze::{self, Seen};
use crate::observe::decode::Tcp;
use crate::persona::{EcnSpec, Ipv6OptionSpec, OptionFilter};
use crate::wire::tcp::TcpFlags;

/// Received segments that carry data.
fn rx_data(v: &[Seen]) -> impl Iterator<Item = (&Seen, &Tcp)> {
    analyze::rx_tcp(v).filter(|(_, t)| t.payload > 0)
}

/// What arrives between two bare acknowledgments of the prober: the segments of new data,
/// whether the acknowledgment before them carried ECE, and whether one of them carries CWR.
/// The first entry is what came before any acknowledgment.
fn flights(v: &[Seen]) -> Vec<(u32, bool, bool)> {
    let mut flights: Vec<(u32, bool, bool)> = vec![(0, false, false)];
    let mut highest = None::<u32>;
    for s in v {
        let Some(t) = s.tcp() else { continue };
        if s.dir == Dir::Tx {
            if t.flags & (TcpFlags::SYN | TcpFlags::RST) == 0 && t.payload == 0 {
                flights.push((0, t.flags & TcpFlags::ECE != 0, false));
            }
            continue;
        }
        if t.payload == 0 {
            continue;
        }
        let end = t.seq.wrapping_add(t.payload);
        let new = highest.is_none_or(|h| end.wrapping_sub(h).cast_signed() > 0);
        if new && let Some(f) = flights.last_mut() {
            f.0 += 1;
            f.2 |= t.flags & TcpFlags::CWR != 0;
            highest = Some(end);
        }
    }
    flights
}

/// How many distinct sequence numbers of received data came more than once.
fn resent(v: &[Seen]) -> usize {
    let (mut once, mut again) = (BTreeSet::new(), BTreeSet::new());
    for (_, t) in rx_data(v) {
        if !once.insert(t.seq) {
            again.insert(t.seq);
        }
    }
    again.len()
}

impl Build<'_> {
    /// Which of the conversations were answered, all of which have to agree.
    fn all_silent(&self, ids: &[&str]) -> Result<bool> {
        let mut answered = 0;
        for id in ids {
            answered += usize::from(self.answered(id)?);
        }
        match answered {
            0 => Ok(true),
            n if n == ids.len() => Ok(false),
            _ => Err(format!("{ids:?}: answered in part")),
        }
    }

    pub(super) fn drop_source_routed(&mut self) -> Result<bool> {
        let drop = self.all_silent(&[
            "ipopt4/echo-lsrr",
            "ipopt4/echo-ssrr-done",
            "ipopt4/syn-lsrr",
            "ipopt4/udp-lsrr",
        ])?;
        self.note(
            "ip.drop_source_routed",
            "ipopt4/echo-lsrr, echo-ssrr-done, syn-lsrr, udp-lsrr",
        );
        Ok(drop)
    }

    pub(super) fn report_bad_options(&mut self) -> Result<bool> {
        let v = self.seen("ipopt4/echo-len1")?;
        let report = analyze::rx_icmp(&v).any(|(_, m)| m.kind == 12 && m.code == 0);
        self.note(
            "ip.report_bad_options",
            "ipopt4/echo-rr-short, len1, past-end, rr-pointer, ts-short, alert-short, \
             syn-bad, udp-bad: a parameter problem that points at the option",
        );
        Ok(report)
    }

    /// The SYNs an option keeps from being answered.
    pub(super) fn option_filter(&mut self) -> Result<Option<OptionFilter>> {
        // Bytes left, from the kind byte on, of an option whose length is below two.
        let (mut answered, mut silent) = (0u8, None::<u8>);
        for (id, left) in [
            ("opt4/badlen-2", 2u8),
            ("opt4/badlen-4", 4),
            ("opt4/badlen-5", 5),
        ] {
            if self.answered(id)? {
                answered = answered.max(left);
            } else {
                silent = Some(silent.map_or(left, |s| s.min(left)));
            }
        }
        let drop_bad_length = silent.is_some();
        if silent.is_some_and(|s| s != answered + 1) {
            return Err("opt4/badlen-*: no bound on the bytes left fits".into());
        }
        let mut drop_kinds = Vec::new();
        for (kind, whole, tail) in [
            (19u8, "opt4/md5", "opt4/md5-tail"),
            (29, "opt4/ao", "opt4/ao-tail"),
        ] {
            if !self.answered(whole)? {
                if !self.answered(tail)? {
                    return Err(format!("{tail}: silent with too few bytes to be looked at"));
                }
                drop_kinds.push(kind);
            }
        }
        let min_remaining = silent.unwrap_or(answered + 1);
        for (id, ignored) in [
            ("opt4/len1-8", drop_bad_length),
            ("opt4/overrun-8", drop_bad_length),
            ("opt4/closed-badlen", drop_bad_length),
            ("opt6/badlen-5", drop_bad_length),
            ("opt4/closed-md5", drop_kinds.contains(&19)),
            ("opt6/md5", drop_kinds.contains(&19)),
            ("opt4/closed-ao", drop_kinds.contains(&29)),
            ("opt6/ao", drop_kinds.contains(&29)),
        ] {
            if self.answered(id)? == ignored {
                return Err(format!("{id}: does not fit the option filter"));
            }
        }
        if !drop_bad_length && drop_kinds.is_empty() {
            return Ok(None);
        }
        self.note(
            "tcp.option_filter",
            "opt4/badlen-*, len1-8, overrun-8, md5*, ao*, closed-*; the same over IPv6",
        );
        Ok(Some(OptionFilter {
            min_remaining,
            drop_kinds,
            drop_bad_length,
        }))
    }

    /// The ECN behaviour after the handshake; `setup` holds what the handshake showed.
    pub(super) fn ecn_feedback(&mut self, setup: EcnSpec) -> Result<EcnSpec> {
        let marks = self.seen("ecn4/ce")?;
        let echo_congestion =
            analyze::rx_tcp(&marks).any(|(_, t)| !t.syn() && t.flags & TcpFlags::ECE != 0);
        self.note(
            "tcp.syn_ack.ecn.echo_congestion",
            "ecn4/ce: ECE from a marked segment with data until CWR",
        );
        let mark_data_ect = rx_data(&marks).any(|(s, _)| s.ip.tos & 3 != 0);
        self.note(
            "tcp.syn_ack.ecn.mark_data_ect",
            "ecn4/ce: the data segments",
        );

        let again = self.seen("ecn4/retransmit")?;
        let mut first = BTreeSet::new();
        let mut marks_of_resent = Vec::new();
        for (s, t) in rx_data(&again) {
            if !first.insert(t.seq) {
                marks_of_resent.push(s.ip.tos & 3);
            }
        }
        if marks_of_resent.is_empty() {
            return Err("ecn4/retransmit: nothing was sent again".into());
        }
        let retransmissions_not_ect = marks_of_resent.iter().all(|&m| m == 0);
        self.note(
            "tcp.syn_ack.ecn.retransmissions_not_ect",
            "ecn4/retransmit: the codepoint of the repeated data",
        );
        let window_on_echo_percent = self.echo_cut()?;
        let cwr_on_repeated_data = self.cwr_from_repeats()?;
        Ok(EcnSpec {
            echo_congestion,
            cwr_on_repeated_data,
            mark_data_ect,
            retransmissions_not_ect,
            window_on_echo_percent,
            ..setup
        })
    }

    /// Whether a CWR on data that arrives again ends the echo. The conversation sends such a
    /// segment twice: ending below what was last acknowledged, which the echo must survive,
    /// and ending there.
    fn cwr_from_repeats(&mut self) -> Result<bool> {
        let id = "dup4/cwr";
        let v = self.seen(id)?;
        let mut end: Option<u32> = None;
        let mut echoed = Vec::new();
        for (at, t) in v
            .iter()
            .enumerate()
            .filter_map(|(at, s)| Some((at, s.tcp().filter(|_| s.tx())?)))
        {
            if t.payload == 0 {
                continue;
            }
            let past = t.seq.wrapping_add(t.payload);
            if end.is_none_or(|e| (past.wrapping_sub(e) as i32) > 0) {
                end = Some(past);
                continue;
            }
            if t.flags & TcpFlags::CWR == 0 {
                return Err(format!("{id}: a repetition without CWR"));
            }
            // What the answer to the data after it says.
            let after = v
                .get(at..)
                .unwrap_or(&[])
                .iter()
                .enumerate()
                .filter(|(_, s)| s.tx())
                .find(|(_, s)| {
                    s.tcp()
                        .is_some_and(|n| n.payload > 0 && n.flags & TcpFlags::CWR == 0)
                })
                .ok_or_else(|| format!("{id}: nothing followed the repetition"))?
                .0;
            let answer = analyze::rx_tcp(v.get(at + after..).unwrap_or(&[]))
                .next()
                .ok_or_else(|| format!("{id}: the data was not acknowledged"))?
                .1;
            echoed.push(answer.flags & TcpFlags::ECE != 0);
        }
        let [below, at_edge] = echoed[..] else {
            return Err(format!(
                "{id}: expected two repetitions, saw {}",
                echoed.len()
            ));
        };
        if !below {
            return Err(format!(
                "{id}: the echo did not survive the older repetition"
            ));
        }
        self.note(
            "tcp.syn_ack.ecn.cwr_on_repeated_data",
            "dup4/cwr: ECE after CWR on data sent again ending at, not below, the last ACK",
        );
        Ok(!at_edge)
    }

    /// The share of the window an ECE leaves: new segments of the flight that follows it
    /// against those of the flight it acknowledged.
    fn echo_cut(&mut self) -> Result<Option<u8>> {
        let flights = flights(&self.seen("ecn4/echo")?);
        let after = flights
            .iter()
            .position(|f| f.1)
            .ok_or("ecn4/echo: no ECE was sent")?;
        let (before, reduced) = match (flights.get(after.wrapping_sub(1)), flights.get(after)) {
            (Some(b), Some(r)) if b.0 > 0 && r.0 > 0 => (b.0, *r),
            _ => return Err("ecn4/echo: no flight on both sides of the ECE".into()),
        };
        let percent = f64::from(reduced.0) * 100.0 / f64::from(before);
        let window = if !reduced.2 {
            None
        } else if (55.0..=85.0).contains(&percent) {
            Some(70)
        } else if (40.0..55.0).contains(&percent) {
            Some(50)
        } else {
            return Err(format!(
                "ecn4/echo: {} segments after {before}, neither CUBIC nor Reno",
                reduced.0
            ));
        };
        self.note(
            "tcp.syn_ack.ecn.window_on_echo_percent",
            format!(
                "ecn4/echo: {} new segments after a flight of {before}, the first with CWR; \
                 the value of the congestion control the system runs",
                reduced.0
            ),
        );
        Ok(window)
    }

    /// `[type, code]` of the errors after which data on the half-open connection is reset.
    pub(super) fn half_open_aborts(&mut self, family: u8) -> Result<Vec<[u8; 2]>> {
        let prefix = format!("unreach{family}/");
        let mut aborts = BTreeSet::new();
        let mut tried = 0;
        for c in &self.o.conversations {
            if !c.id.starts_with(&prefix) {
                continue;
            }
            let v = analyze::seen(c);
            let error = v
                .iter()
                .find(|s| s.dir == Dir::Tx && s.icmp().is_some())
                .and_then(Seen::icmp)
                .ok_or_else(|| format!("{}: no error was sent", c.id))?;
            tried += 1;
            if analyze::rx_tcp(&v).any(|(_, t)| t.rst()) {
                aborts.insert([error.kind, error.code]);
            }
        }
        if tried == 0 {
            return Err(format!("the observation has no {prefix}* conversation"));
        }
        let field = if family == 4 {
            "tcp.connection.half_open_icmp_aborts"
        } else {
            "tcp.connection.half_open_icmp6_aborts"
        };
        self.note(
            field,
            format!("{prefix}*: data after the error is answered by a reset"),
        );
        Ok(aborts.into_iter().collect())
    }

    pub(super) fn retransmit_into_zero_window(&mut self) -> Result<bool> {
        let v = self.seen("zerowin4/closed")?;
        let closed = v
            .iter()
            .position(|s| s.dir == Dir::Tx && s.tcp().is_some_and(|t| t.window == 0))
            .ok_or("zerowin4/closed: the window was never closed")?;
        // A probe carries at most one byte; a retransmission the segment that was sent.
        let again = rx_data(v.get(closed..).unwrap_or(&[])).any(|(_, t)| t.payload > 1);
        self.note(
            "tcp.connection.retransmit_into_zero_window",
            "zerowin4/closed: the first segment in flight comes again, in full",
        );
        Ok(again)
    }

    pub(super) fn undo_spurious_recovery(&mut self) -> Result<bool> {
        let faithful = resent(&self.seen("zerowin4/nosack-loss")?);
        let stale = resent(&self.seen("zerowin4/nosack-spurious")?);
        if faithful < 2 {
            return Err("zerowin4/nosack-loss: the second hole was not sent again".into());
        }
        self.note(
            "tcp.connection.undo_spurious_recovery",
            "zerowin4/nosack-spurious against nosack-loss: an echo older than the \
             retransmission ends the recovery",
        );
        Ok(stale < faithful)
    }

    pub(super) fn window_grows_by_acked(&mut self) -> Result<bool> {
        let flights = flights(&self.seen("ecn4/echo")?);
        // The second flight follows one acknowledgment of the whole first one.
        let (Some(first), Some(second)) = (flights.get(1), flights.get(2)) else {
            return Err("ecn4/echo: fewer than two flights".into());
        };
        if first.0 < 8 {
            return Err("ecn4/echo: the first flight is too short to tell".into());
        }
        self.note(
            "tcp.connection.window_grows_by_acked",
            format!(
                "ecn4/echo: a flight of {} segments after one acknowledgment of {} (congestion \
                 avoidance is taken to count the same way)",
                second.0, first.0
            ),
        );
        Ok(second.0 >= first.0 + first.0 / 2)
    }

    pub(super) fn accept_straddling_window(&mut self) -> Result<bool> {
        let v = self.seen("overwin4/straddle")?;
        let sent = v
            .iter()
            .find(|s| s.tx() && s.tcp().is_some_and(|t| t.payload > 0))
            .and_then(Seen::tcp)
            .ok_or("overwin4/straddle: nothing was sent")?;
        let block = analyze::rx_tcp(&v)
            .find_map(|(_, t)| t.parsed.sack_blocks.first().copied())
            .ok_or("overwin4/straddle: nothing was reported")?;
        if block.0 != sent.seq {
            return Err("overwin4/straddle: another range was reported".into());
        }
        self.note(
            "tcp.connection.accept_straddling_window",
            "overwin4/straddle: the whole segment is reported, past the window offered",
        );
        Ok(block.1.wrapping_sub(block.0) == sent.payload)
    }

    /// Protocol numbers that were probed and drew no error.
    pub(super) fn silent_protocols(&mut self, family: u8) -> Result<Vec<u8>> {
        let id = format!("proto{family}/numbers");
        let c = self
            .o
            .conversation(&id)
            .ok_or_else(|| format!("{id} missing"))?;
        let at = if family == 4 { 9 } else { 6 };
        let mut probed: Vec<(u8, bool)> = Vec::new();
        for p in &c.packets {
            if p.dir == Dir::Tx {
                let number = p.bytes.get(at).copied().ok_or("short probe")?;
                probed.push((number, false));
                continue;
            }
            let error = crate::observe::decode::packet(p);
            let answered = error.is_some_and(|d| {
                matches!(
                    d.body,
                    crate::observe::decode::Body::Icmp { kind, .. } if kind == 3 || kind == 4
                )
            });
            if answered && let Some(last) = probed.last_mut() {
                last.1 = true;
            }
        }
        if probed.iter().all(|p| !p.1) {
            return Err(format!("{id}: nothing was answered"));
        }
        Ok(probed.iter().filter(|p| !p.1).map(|p| p.0).collect())
    }

    /// The types of routing header that, with segments left, are dropped without a word.
    pub(super) fn silent_routing_types(&mut self) -> Result<Option<Vec<u8>>> {
        let (mut silent, mut reported) = (Vec::new(), 0);
        for kind in [0u8, 2, 3, 4, 253] {
            let v = self.seen(&format!("hdr6/rh{kind}-left"))?;
            if analyze::rx_icmp(&v).any(|(_, m)| m.kind == 4 && m.code == 0) {
                reported += 1;
            } else {
                silent.push(kind);
            }
        }
        self.note(
            "ipv6.silent_routing_types",
            "hdr6/rh0-left, rh2-left, rh3-left, rh4-left, rh253-left",
        );
        Ok((reported > 0).then_some(silent))
    }

    /// The limits on the options of one extension header; `spec` holds the known types.
    pub(super) fn option_limits(&mut self, spec: Ipv6OptionSpec) -> Result<Ipv6OptionSpec> {
        let max_padding = if self.answered("hdr6/padn-7")? && !self.answered("hdr6/padn-8")? {
            if !self.answered("hdr6/pad1-7")? || self.answered("hdr6/pad1-8")? {
                return Err("hdr6/pad1-*: Pad1 is counted differently".into());
            }
            Some(7)
        } else {
            None
        };
        let max_options =
            (self.answered("hdr6/opts-8")? && !self.answered("hdr6/opts-9")?).then_some(8);
        let zero_padding = !self.answered("hdr6/padn-data")?;
        let v = self.seen("hdr6/jumbo")?;
        let report_small_jumbo = analyze::rx_icmp(&v).any(|(_, m)| m.kind == 4 && m.code == 0);
        for (field, from) in [
            (
                "max_padding",
                "hdr6/padn-7, padn-8, padn-8-dst, pad1-7, pad1-8",
            ),
            ("max_options", "hdr6/opts-8, opts-9, opts-9-dst"),
            ("zero_padding", "hdr6/padn-data"),
            ("report_small_jumbo", "hdr6/jumbo"),
        ] {
            self.note(&format!("ipv6.options.{field}"), from);
        }
        Ok(Ipv6OptionSpec {
            max_padding,
            zero_padding,
            max_options,
            report_small_jumbo,
            ..spec
        })
    }
}
