//! Sans-IO tests of loss recovery, sender and receiver windows, overlap policies, SYN cookies,
//! SYN data and urgent data. They run without Docker; `linux_stack` checks the same
//! mechanisms against a real kernel.

mod common;

use std::time::Duration;

use rsh_netstack::persona::{
    DataAfterClose, FragmentSpec, HalfOpenSpec, OldAckLimit, OverlapPolicy, SynCookieSpec,
    SynDataPolicy, UrgentPointer, UrgentSpec,
};
use rsh_netstack::stack::{Actions, AppEvent};
use rsh_netstack::wire::tcp::TcpFlags;
use rsh_netstack::wire::{ipv4, tcp, udp};
use rsh_netstack::{ConnId, NetPersona, Stack, StackLimits};
use serde::de::DeserializeOwned;

use common::{DECOY, OPEN_TCP, OPEN_UDP, PROBER, tcp_packet};

const ACK: u8 = TcpFlags::ACK;
const PSH: u8 = TcpFlags::PSH;
const SYN: u8 = TcpFlags::SYN;
const URG: u8 = TcpFlags::URG;
const RST: u8 = TcpFlags::RST;

fn yaml<T: DeserializeOwned>(text: &str) -> T {
    serde_yaml_ng::with::singleton_map_recursive::deserialize(
        serde_yaml_ng::Deserializer::from_str(text),
    )
    .expect("yaml")
}

fn stack_of(p: NetPersona) -> Stack {
    p.validate().expect("valid");
    common::stack_with(p, DECOY, common::surface(), StackLimits::default(), 5)
}

/// Fixture alpha, sending SACK blocks and recovering by them.
fn sack_persona() -> NetPersona {
    let mut p = common::persona("illustrative-alpha");
    p.tcp.connection.segment_options = yaml(
        "padding: eol\nitems:\n  - when: { offered: sack_permitted }\n    emit: [nop, nop, sack_blocks]\n",
    );
    p.tcp.connection.sack_recovery = true;
    p.tcp.connection.initial_cwnd_segments = 10;
    p
}

fn at(ms: u64) -> Duration {
    Duration::from_millis(1_000 + ms)
}

/// One decoded segment the stack sent.
#[derive(Debug, Clone)]
struct Seg {
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    urgent: u16,
    options: tcp::ParsedOptions,
    data: Vec<u8>,
}

fn sent(a: &Actions) -> Vec<Seg> {
    a.transmit
        .iter()
        .filter_map(|pkt| {
            let ip = ipv4::parse(pkt).ok()?;
            let s = tcp::parse(ip.payload).ok()?;
            Some(Seg {
                seq: s.header.seq,
                ack: s.header.ack,
                flags: s.header.flags.0,
                window: s.header.window,
                urgent: s.header.urgent,
                options: tcp::parse_options(s.options),
                data: s.payload.to_vec(),
            })
        })
        .collect()
}

/// The client end of one connection, written by hand.
struct Client {
    port: u16,
    /// Next sequence number to send.
    seq: u32,
    /// Next sequence number expected from the stack.
    ack: u32,
    /// Window field sent.
    window: u16,
    /// Scale of the stack's window field.
    stack_scale: u8,
    /// Right edge the stack advertised, relative to its own numbering of our stream.
    stack_window: u16,
}

/// SYN options: MSS `mss`, SACK permitted, window scale `scale`.
fn syn_options(mss: u16, scale: u8) -> Vec<u8> {
    let m = mss.to_be_bytes();
    vec![2, 4, m[0], m[1], 4, 2, 3, 3, scale, 1, 1, 1]
}

impl Client {
    fn packet(&self, seq: u32, flags: u8, options: &[u8], data: &[u8]) -> Vec<u8> {
        tcp_packet(
            (PROBER, self.port),
            (DECOY, OPEN_TCP),
            seq,
            self.ack,
            flags,
            self.window,
            options,
            data,
            64,
        )
    }

    /// Handshake with `OPEN_TCP`; returns the client and the accepted connection.
    fn connect(s: &mut Stack, port: u16, window: u16, scale: u8) -> (Client, ConnId) {
        let mut c = Client {
            port,
            seq: 1_000,
            ack: 0,
            window,
            stack_scale: 0,
            stack_window: 0,
        };
        let syn = c.packet(c.seq, SYN, &syn_options(1460, scale), &[]);
        let reply = sent(&s.handle_packet(at(0), &syn));
        let sa = reply.first().expect("SYN-ACK");
        assert_eq!(sa.flags & (SYN | ACK), SYN | ACK);
        c.seq += 1;
        c.ack = sa.seq.wrapping_add(1);
        c.stack_scale = sa.options.window_scale.unwrap_or(0);
        c.stack_window = sa.window;
        let ack = c.packet(c.seq, ACK, &[], &[]);
        s.handle_packet(at(1), &ack);
        let accepted = s.accept(OPEN_TCP).expect("established");
        s.take();
        (c, accepted.conn)
    }

    /// An acknowledgment carrying SACK blocks.
    fn sack(&self, ack: u32, window: u16, blocks: &[(u32, u32)]) -> Vec<u8> {
        let mut options = Vec::new();
        if !blocks.is_empty() {
            options.extend_from_slice(&[1, 1, 5, 2 + 8 * blocks.len() as u8]);
            for (l, r) in blocks {
                options.extend_from_slice(&l.to_be_bytes());
                options.extend_from_slice(&r.to_be_bytes());
            }
        }
        tcp_packet(
            (PROBER, self.port),
            (DECOY, OPEN_TCP),
            self.seq,
            ack,
            ACK,
            window,
            &options,
            &[],
            64,
        )
    }

    /// Sends `data` at stream offset `off` (from the first byte after the SYN).
    fn data(&mut self, s: &mut Stack, now: u64, off: usize, data: &[u8]) -> Vec<Seg> {
        let pkt = self.packet(1_001 + off as u32, ACK | PSH, &[], data);
        let mut out = sent(&s.handle_packet(at(now), &pkt));
        // A delayed acknowledgment.
        out.extend(sent(&s.poll(at(now + 500))));
        if let Some(last) = out.last() {
            self.stack_window = last.window;
        }
        out
    }
}

fn read_all(s: &mut Stack, id: ConnId) -> Vec<u8> {
    let mut all = Vec::new();
    let mut buf = [0u8; 4096];
    while let Ok(n) = s.recv(id, &mut buf) {
        if n == 0 {
            break;
        }
        all.extend_from_slice(&buf[..n]);
    }
    all
}

fn pattern(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i * 7 % 251) as u8).collect()
}

// ---------------------------------------------------------------------------------------------
// Loss recovery and windows
// ---------------------------------------------------------------------------------------------

/// A receiver with missing segments keeps moving its window while it SACKs (Linux does). Those
/// acknowledgments are duplicates (RFC 6675), and the hole is resent once, without a timer.
#[test]
fn sack_acknowledgments_count_as_duplicates_whatever_their_window() {
    let mut s = stack_of(sack_persona());
    let (c, id) = Client::connect(&mut s, 40_000, 60_000, 0);
    assert_eq!(s.send(id, &pattern(30_000)), Ok(30_000));
    let flight = sent(&s.poll(at(5)));
    assert!(flight.len() >= 8, "{} segments", flight.len());
    let first = flight[0].seq;
    let mss = flight[0].data.len() as u32;

    let mut retransmissions = 0;
    for k in 1..=6u32 {
        // Segments 1..=k arrived, segment 0 did not; the window differs every time.
        let block = (first + mss, first + mss * (k + 1));
        let ack = c.sack(first, 60_000 + u16::try_from(k).unwrap(), &[block]);
        let out = sent(&s.handle_packet(at(10 + u64::from(k)), &ack));
        retransmissions += out
            .iter()
            .filter(|x| x.seq == first && !x.data.is_empty())
            .count();
    }
    assert_eq!(retransmissions, 1, "one fast retransmission of the hole");
}

/// Without SACK, an acknowledgment that moves the window is a window update, not a duplicate
/// (RFC 5681 §2).
#[test]
fn window_updates_are_not_duplicate_acknowledgments_without_sack() {
    let mut s = stack_of(common::persona("illustrative-alpha"));
    let (mut c, id) = Client::connect(&mut s, 40_001, 60_000, 0);
    assert_eq!(s.send(id, &pattern(30_000)), Ok(30_000));
    let first = sent(&s.poll(at(5)))[0].seq;
    for k in 0..6u16 {
        c.window = 60_001 + k;
        let ack = c.sack(first, c.window, &[]);
        let out = sent(&s.handle_packet(at(10), &ack));
        assert!(out.iter().all(|x| x.seq != first || x.data.is_empty()));
    }
    // Three with the same window are.
    let mut again = 0;
    for _ in 0..3 {
        let ack = c.sack(first, c.window, &[]);
        let out = sent(&s.handle_packet(at(20), &ack));
        again += out.iter().filter(|x| x.seq == first).count();
    }
    assert_eq!(again, 1);
}

/// RFC 6582: two of ten segments are lost and the peer has no SACK to say which.
#[test]
fn newreno_recovers_from_partial_acknowledgments() {
    for newreno in [true, false] {
        let mut p = common::persona("illustrative-alpha");
        p.tcp.connection.initial_cwnd_segments = 10;
        p.tcp.connection.newreno = newreno;
        let mut s = stack_of(p);
        let (c, id) = Client::connect(&mut s, 40_003, 60_000, 0);
        assert_eq!(s.send(id, &pattern(30_000)), Ok(30_000));
        let flight = sent(&s.poll(at(5)));
        assert_eq!(flight.len(), 10);
        let first = flight[0].seq;
        let mss = flight[0].data.len() as u32;
        let end = first + 10 * mss;
        let ack = |s: &mut Stack, t: u64, n: u32| {
            let out = sent(&s.handle_packet(at(t), &c.sack(n, c.window, &[])));
            out.iter()
                .filter(|x| !x.data.is_empty())
                .map(|x| x.seq)
                .collect::<Vec<u32>>()
        };

        // Segments 0 and 3 are lost: eight duplicates.
        let dups: Vec<Vec<u32>> = (0..8).map(|i| ack(&mut s, 10 + i, first)).collect();
        assert_eq!(dups[2], [first], "the third retransmits, newreno {newreno}");
        let new: Vec<u32> = dups.concat().into_iter().filter(|q| *q >= end).collect();
        if newreno {
            assert_eq!(new, [end, end + mss, end + 2 * mss]);
        } else {
            assert_eq!(new, []);
        }

        // The retransmission arrives, and with it everything up to the second loss.
        let partial = ack(&mut s, 30, first + 3 * mss);
        let hole = first + 3 * mss;
        assert_eq!(partial.contains(&hole), newreno, "{partial:?}");

        // Everything that was in flight when the loss was noticed: recovery is over, and
        // three more duplicates start the next one.
        let burst = ack(&mut s, 40, end);
        if newreno {
            assert_eq!(burst.len(), 1, "no burst at its end (RFC 6582 §3.2 step 3)");
        }
        let again: Vec<u32> = (0..3).flat_map(|i| ack(&mut s, 50 + i, end)).collect();
        assert!(again.contains(&end), "{again:?}");
    }
}

/// A retransmission after a partial acknowledgment holds nothing that was not sent before,
/// even when more data waits behind a short last segment.
#[test]
fn a_retransmission_ends_where_the_flight_ends() {
    let mut p = common::persona("illustrative-alpha");
    p.tcp.connection.initial_cwnd_segments = 10;
    p.tcp.connection.newreno = true;
    p.tcp.connection.nagle = false;
    let mut s = stack_of(p);
    // Room for four segments and 600 bytes.
    let window = 4 * 1_460 + 600;
    let (c, id) = Client::connect(&mut s, 40_004, window, 0);
    s.send(id, &pattern(4 * 1_460 + 500)).unwrap();
    let flight = sent(&s.poll(at(5)));
    assert_eq!(flight.len(), 5);
    let (first, last) = (flight[0].seq, flight[4].seq);
    assert_eq!(flight[4].data.len(), 500);
    s.send(id, &pattern(20_000)).unwrap();
    assert!(sent(&s.poll(at(6))).is_empty(), "the window is full");

    // The first and the short last one are lost.
    let ack =
        |s: &mut Stack, t: u64, n: u32| sent(&s.handle_packet(at(t), &c.sack(n, window, &[])));
    let again: Vec<Seg> = (0..3).flat_map(|i| ack(&mut s, 10 + i, first)).collect();
    assert_eq!(again.iter().map(|x| x.seq).collect::<Vec<_>>(), [first]);
    let out = ack(&mut s, 20, last);
    assert_eq!((out[0].seq, out[0].data.len()), (last, 500));
    // Acknowledged, it is an acknowledgment of data like any other.
    let out = ack(&mut s, 30, last + 500);
    assert!(!out.is_empty() && out.iter().all(|x| !x.data.is_empty()));
}

/// The same for a fast retransmission, with a window smaller than a segment.
#[test]
fn a_fast_retransmission_stays_within_the_window_it_was_sent_in() {
    let mut s = stack_of(common::persona("illustrative-alpha"));
    let (c, id) = Client::connect(&mut s, 40_005, 500, 0);
    s.send(id, &pattern(5_000)).unwrap();
    let flight = sent(&s.poll(at(5)));
    assert_eq!(flight.len(), 1);
    let duplicate = c.sack(flight[0].seq, 500, &[]);
    let again: Vec<usize> = (0..3)
        .flat_map(|i| sent(&s.handle_packet(at(10 + i), &duplicate)))
        .map(|x| x.data.len())
        .collect();
    assert_eq!(again, [500]);
}

/// RFC 9293 §3.8.6.2.1: queued data is not cut into short segments where a window ends.
#[test]
fn a_window_that_ends_inside_a_segment_does_not_split_it() {
    let mut s = stack_of(sack_persona());
    // Window 3000, MSS 1460: two full segments and 80 spare bytes.
    let (mut c, id) = Client::connect(&mut s, 40_002, 3_000, 0);
    s.send(id, &pattern(20_000)).unwrap();
    let out = sent(&s.poll(at(5)));
    let sizes: Vec<usize> = out.iter().map(|x| x.data.len()).collect();
    assert_eq!(sizes.len(), 2, "{sizes:?}");
    assert_eq!(sizes[0], sizes[1], "{sizes:?}");

    // A window smaller than a segment with nothing in flight is still used.
    c.ack = out[1].seq + sizes[1] as u32;
    c.window = 100;
    let ack = c.packet(c.seq, ACK, &[], &[]);
    let out = sent(&s.handle_packet(at(10), &ack));
    assert_eq!(out.iter().map(|x| x.data.len()).collect::<Vec<_>>(), [100]);
}

/// Everything inside the advertised window is kept, however much is already held out of order.
#[test]
fn the_whole_advertised_window_is_accepted_out_of_order() {
    let mut s = stack_of(common::persona("illustrative-alpha"));
    let (mut c, id) = Client::connect(&mut s, 40_003, 60_000, 0);
    let window = usize::from(c.stack_window) << c.stack_scale;
    let window = window.min(60_000);
    let data = pattern(window);
    let chunks: Vec<(usize, &[u8])> = data
        .chunks(1_000)
        .enumerate()
        .map(|(i, d)| (i * 1_000, d))
        .collect();
    assert!(chunks.len() > 4, "window {window}");
    for (off, d) in chunks.iter().skip(1) {
        c.data(&mut s, 10, *off, d);
    }
    let out = c.data(&mut s, 11, 0, chunks[0].1);
    assert_eq!(
        out.last().map(|x| x.ack.wrapping_sub(1_001) as usize),
        Some(window),
        "one segment filling the hole acknowledges the whole window"
    );
    assert_eq!(read_all(&mut s, id), data);
}

/// Under the discarding policies an in-order segment that runs into held bytes must not stall
/// the stream: its head is taken and the held bytes are kept.
#[test]
fn discarding_policies_cannot_stall_a_stream() {
    for policy in [OverlapPolicy::Discard, OverlapPolicy::DiscardPartial] {
        let mut p = common::persona("illustrative-alpha");
        p.tcp.connection.reassembly = policy;
        let mut s = stack_of(p);
        let (mut c, id) = Client::connect(&mut s, 40_004, 60_000, 0);
        c.data(&mut s, 10, 10, b"HELDHELD!!");
        let out = c.data(&mut s, 11, 0, b"0123456789xxxxx");
        assert_eq!(out.last().map(|x| x.ack - 1_001), Some(20), "{policy:?}");
        assert_eq!(read_all(&mut s, id), b"0123456789HELDHELD!!");
    }
}

// ---------------------------------------------------------------------------------------------
// IP fragments
// ---------------------------------------------------------------------------------------------

fn fragment(id: u16, offset: usize, more: bool, payload: &[u8]) -> Vec<u8> {
    let total = 20 + payload.len();
    let flags = u16::try_from(offset / 8).unwrap() | if more { 0x2000 } else { 0 };
    let mut h = vec![0x45, 0];
    h.extend_from_slice(&u16::try_from(total).unwrap().to_be_bytes());
    h.extend_from_slice(&id.to_be_bytes());
    h.extend_from_slice(&flags.to_be_bytes());
    h.extend_from_slice(&[64, ipv4::proto::UDP, 0, 0]);
    h.extend_from_slice(&PROBER.octets());
    h.extend_from_slice(&DECOY.octets());
    let mut sum: u32 = h
        .chunks(2)
        .map(|w| u32::from(u16::from_be_bytes([w[0], w[1]])))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    h[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    h.extend_from_slice(payload);
    h
}

/// What the stack delivers for a UDP datagram (8-byte header, 56 bytes of data) sent as
/// `pieces` of `(start, end, fill)`; `fill` replaces the piece's bytes.
fn reassemble(policy: OverlapPolicy, pieces: &[(usize, usize, Option<u8>)]) -> Option<Vec<u8>> {
    let mut p = common::persona("illustrative-alpha");
    p.ip.fragments = Some(FragmentSpec {
        timeout_ms: 2_000,
        overlap: policy,
        time_exceeded: true,
        min_fragment_payload: 0,
        trim_unaligned: false,
        empty_discards: false,
        combine_ecn: false,
    });
    let mut s = stack_of(p);
    let datagram = udp::build(7_000, OPEN_UDP, &[b'.'; 56], PROBER.into(), DECOY.into());
    let mut got = None;
    for (start, end, fill) in pieces {
        let mut d = datagram[*start..*end].to_vec();
        if let Some(f) = fill {
            d.fill(*f);
        }
        let actions = s.handle_packet(at(0), &fragment(9, *start, *end < 64, &d));
        for e in actions.app {
            if let AppEvent::Datagram(d) = e {
                got = Some(d.payload.to_vec());
            }
        }
    }
    got
}

#[test]
fn fragment_overlap_policies() {
    // Offsets are within the IP payload; data starts at 8. 'd' marks bytes 16..24 of the
    // datagram as the contested range. The UDP checksum is over the original bytes, so a
    // delivery containing substituted bytes is dropped by the checksum: `fill` of the original
    // value ('.') keeps it valid.
    let reordered: &[(usize, usize, Option<u8>)] = &[(32, 64, None), (0, 16, None), (16, 32, None)];
    let duplicate: &[(usize, usize, Option<u8>)] = &[
        (0, 16, None),
        (16, 32, None),
        (16, 32, None),
        (32, 64, None),
    ];
    let partial: &[(usize, usize, Option<u8>)] = &[(0, 24, None), (16, 40, None), (40, 64, None)];
    let spanning_reordered_runs: &[(usize, usize, Option<u8>)] =
        &[(16, 32, None), (0, 16, None), (8, 24, None), (32, 64, None)];
    use OverlapPolicy::{Discard, DiscardPartial, First, Last};
    for (name, pieces, delivered_by) in [
        (
            "reordered",
            reordered,
            vec![First, Last, Discard, DiscardPartial],
        ),
        ("duplicate", duplicate, vec![First, Last, DiscardPartial]),
        ("partial", partial, vec![First, Last]),
        (
            "spanning two runs",
            spanning_reordered_runs,
            vec![First, Last],
        ),
    ] {
        for policy in [First, Last, Discard, DiscardPartial] {
            assert_eq!(
                reassemble(policy, pieces).is_some(),
                delivered_by.contains(&policy),
                "{name} under {policy:?}"
            );
        }
    }
}

// ---------------------------------------------------------------------------------------------
// SYN cookies
// ---------------------------------------------------------------------------------------------

fn cookie_persona(when: &str) -> NetPersona {
    let mut p = common::persona("illustrative-alpha");
    let spec: SynCookieSpec = yaml(&format!(
        "when: {when}\nmss_table: [536, 1300, 1460]\ncounter_bits: 5\nmss_bits: 2\n\
         period_ms: 64000\nvalid_periods: 2"
    ));
    p.tcp.syn_cookies = Some(spec);
    p
}

/// SYN, then the peer's ACK after `delay`; returns the packets answering the ACK.
fn cookie_exchange(
    s: &mut Stack,
    port: u16,
    delay: Duration,
    forge: impl Fn(u32, u16) -> (u32, u16),
) -> Vec<Seg> {
    let syn = tcp_packet(
        (PROBER, port),
        (DECOY, OPEN_TCP),
        500,
        0,
        SYN,
        60_000,
        &syn_options(1400, 0),
        &[],
        64,
    );
    let sa = sent(&s.handle_packet(at(0), &syn)).remove(0);
    let (ack, from) = forge(sa.seq.wrapping_add(1), port);
    let pkt = tcp_packet(
        (PROBER, from),
        (DECOY, OPEN_TCP),
        501,
        ack,
        ACK,
        60_000,
        &[],
        &[],
        64,
    );
    sent(&s.handle_packet(at(0) + delay, &pkt))
}

#[test]
fn syn_cookies_keep_no_state_and_reject_forgeries() {
    let honest = |ack, port| (ack, port);
    let mut s = stack_of(cookie_persona("always"));
    let syn = common::syn(41_000, OPEN_TCP, 7);
    for _ in 0..3 {
        assert_eq!(sent(&s.handle_packet(at(0), &syn)).len(), 1);
    }
    assert_eq!((s.half_open_count(), s.connection_count()), (0, 0));

    let out = cookie_exchange(&mut s, 41_001, Duration::from_secs(1), honest);
    assert!(out.iter().all(|x| x.flags & RST == 0));
    let id = s.accept(OPEN_TCP).expect("established").conn;
    // The MSS offered (1400) is rounded down to the table entry.
    s.send(id, &pattern(4_000)).unwrap();
    let sizes: Vec<usize> = sent(&s.poll(at(5))).iter().map(|x| x.data.len()).collect();
    assert_eq!(sizes.iter().max(), Some(&1_300), "{sizes:?}");
    s.abort(id);
    s.poll(at(5));

    // A guessed number, another source port, and a cookie older than the accepted periods.
    type Forge = fn(u32, u16) -> (u32, u16);
    let forgeries: [(u16, Duration, Forge); 3] = [
        (41_002, Duration::from_secs(1), |a, p| {
            (a.wrapping_add(1), p)
        }),
        (41_003, Duration::from_secs(1), |a, p| (a, p + 1_000)),
        (41_004, Duration::from_secs(200), |a, p| (a, p)),
    ];
    for (port, delay, forge) in forgeries {
        let mut s = stack_of(cookie_persona("always"));
        let out = cookie_exchange(&mut s, port, delay, forge);
        assert!(out.iter().any(|x| x.flags & RST != 0), "port {port}");
        assert_eq!(s.connection_count(), 0, "port {port}");
        assert!(s.accept(OPEN_TCP).is_none());
    }
}

/// A flood of SYNs from many sources stays inside the half-open budget, and with cookies on
/// overflow a real client still gets in.
#[test]
fn syn_flood_stays_within_budgets() {
    let limits = StackLimits {
        max_half_open: 8,
        max_half_open_per_source: 4,
        ..StackLimits::default()
    };
    let p = cookie_persona("overflow");
    let mut s = common::stack_with(p, DECOY, common::surface(), limits, 3);
    for i in 0..2_000u32 {
        let src = std::net::Ipv4Addr::new(203, 0, (i / 250) as u8, (i % 250) as u8 + 1);
        let syn = common::syn_from(src, 2_000 + (i % 30_000) as u16, OPEN_TCP, i);
        let out = s.handle_packet(at(1), &syn);
        assert!(out.transmit.len() <= 1);
        assert!(s.half_open_count() <= 8);
        assert!(s.connection_count() <= 8);
    }
    let out = cookie_exchange(&mut s, 41_100, Duration::from_millis(5), |a, p| (a, p));
    assert!(out.iter().all(|x| x.flags & RST == 0));
    assert!(s.accept(OPEN_TCP).is_some(), "admitted through a cookie");
}

// ---------------------------------------------------------------------------------------------
// Data on SYN and urgent data
// ---------------------------------------------------------------------------------------------

#[test]
fn data_on_a_syn_follows_the_policy() {
    for (policy, acked, delivered) in [
        (SynDataPolicy::Discard, 0, &b""[..]),
        (SynDataPolicy::Queue, 0, b"early"),
        (SynDataPolicy::Accept, 5, b"early"),
    ] {
        let mut p = common::persona("illustrative-alpha");
        p.tcp.syn_data = policy;
        let mut s = stack_of(p);
        let syn = tcp_packet(
            (PROBER, 42_000),
            (DECOY, OPEN_TCP),
            100,
            0,
            SYN,
            60_000,
            &syn_options(1460, 0),
            b"early",
            64,
        );
        let sa = sent(&s.handle_packet(at(0), &syn)).remove(0);
        assert_eq!(sa.ack, 101 + acked, "{policy:?}");
        // Nothing reaches the application before the handshake completes.
        assert!(s.accept(OPEN_TCP).is_none());
        let ack = tcp_packet(
            (PROBER, 42_000),
            (DECOY, OPEN_TCP),
            101 + acked,
            sa.seq.wrapping_add(1),
            ACK,
            60_000,
            &[],
            &[],
            64,
        );
        s.handle_packet(at(1), &ack);
        let id = s.accept(OPEN_TCP).expect("established").conn;
        assert_eq!(read_all(&mut s, id), delivered, "{policy:?}");
    }
}

#[test]
fn urgent_data_in_both_directions() {
    for (pointer, offset) in [(UrgentPointer::AfterLast, 1), (UrgentPointer::AtLast, 0)] {
        for out_of_band in [false, true] {
            let mut p = common::persona("illustrative-alpha");
            p.tcp.connection.urgent = UrgentSpec {
                pointer,
                out_of_band,
                zero_is_first: false,
                read_stops_at_mark: false,
            };
            let mut s = stack_of(p);
            let (c, id) = Client::connect(&mut s, 43_000, 60_000, 0);

            // Received: the third byte is urgent.
            let pkt = tcp_packet(
                (PROBER, c.port),
                (DECOY, OPEN_TCP),
                c.seq,
                c.ack,
                ACK | PSH | URG,
                c.window,
                &[],
                b"ab!cd",
                64,
            );
            let mut pkt = pkt;
            set_urgent(&mut pkt, 2 + offset);
            s.handle_packet(at(5), &pkt);
            let (data, urgent) = (read_all(&mut s, id), s.recv_urgent(id).unwrap());
            if out_of_band {
                assert_eq!(
                    (&data[..], urgent),
                    (&b"abcd"[..], Some(b'!')),
                    "{pointer:?}"
                );
            } else {
                assert_eq!((&data[..], urgent), (&b"ab!cd"[..], None), "{pointer:?}");
            }

            // Sent: the pointer designates the last byte written.
            s.send_urgent(id, b"wxyz").unwrap();
            let seg = sent(&s.poll(at(5))).remove(0);
            assert_eq!(seg.flags & URG, URG);
            assert_eq!(seg.data, b"wxyz");
            assert_eq!(seg.urgent, 3 + offset, "{pointer:?}");
        }
    }
}

/// Writes the urgent pointer of an IPv4/TCP packet without options and fixes the checksum.
fn set_urgent(pkt: &mut [u8], urgent: u16) {
    pkt[38..40].copy_from_slice(&urgent.to_be_bytes());
    pkt[36..38].fill(0);
    let mut pseudo = Vec::new();
    pseudo.extend_from_slice(&pkt[12..20]);
    pseudo.extend_from_slice(&[0, 6]);
    pseudo.extend_from_slice(&u16::try_from(pkt.len() - 20).unwrap().to_be_bytes());
    pseudo.extend_from_slice(&pkt[20..]);
    if pseudo.len() % 2 != 0 {
        pseudo.push(0);
    }
    let mut sum: u32 = pseudo
        .chunks(2)
        .map(|w| u32::from(u16::from_be_bytes([w[0], w[1]])))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    pkt[36..38].copy_from_slice(&(!(sum as u16)).to_be_bytes());
}

// ---------------------------------------------------------------------------------------------
// IPv6: path MTU, router advertisements and redirects
// ---------------------------------------------------------------------------------------------

const DECOY6: std::net::Ipv6Addr = std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x20);
const SECOND6: std::net::Ipv6Addr = std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x21);
const PEER6: std::net::Ipv6Addr = std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 9);
const ROUTER6: std::net::Ipv6Addr = std::net::Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);

fn stack6(path_mtu_discovery: bool) -> Stack {
    stack6_with(|v6| v6.path_mtu_discovery = path_mtu_discovery)
}

fn stack6_with(change: impl FnOnce(&mut rsh_netstack::persona::Ipv6Behaviour)) -> Stack {
    let mut p = common::persona("illustrative-alpha");
    let mut v6: rsh_netstack::persona::Ipv6Behaviour =
        yaml(include_str!("fixtures/illustrative-ipv6.yaml"));
    change(&mut v6);
    p.ipv6 = Some(v6);
    p.tcp.connection.initial_cwnd_segments = 10;
    p.validate().expect("valid");
    let env: std::sync::Arc<dyn rsh_base::Env> = common::env(1);
    let persona = std::sync::Arc::new(p);
    Stack::new(
        rsh_netstack::StackConfig {
            hosts: [DECOY6, SECOND6]
                .map(|address| rsh_netstack::HostConfig {
                    address: address.into(),
                    persona: persona.clone(),
                    surface: common::surface(),
                    uptime_at_origin: Duration::from_secs(1000),
                })
                .into(),
            limits: StackLimits::default(),
        },
        env,
    )
    .expect("stack")
}

fn packet6(src: std::net::Ipv6Addr, next: u8, hop_limit: u8, body: &[u8]) -> Vec<u8> {
    rsh_netstack::wire::ipv6::build(
        &rsh_netstack::wire::ipv6::Ipv6Out {
            traffic_class: 0,
            flow_label: 0,
            next_header: next,
            hop_limit,
            src,
            dst: DECOY6,
        },
        body,
    )
}

fn segment6(seq: u32, ack: u32, flags: u8, options: &[u8]) -> Vec<u8> {
    let seg = tcp::build(
        &tcp::TcpOut {
            src_port: 40_000,
            dst_port: OPEN_TCP,
            seq,
            ack,
            x2: 0,
            flags: TcpFlags(flags),
            window: 60_000,
            urgent: 0,
            options,
            payload: &[],
        },
        PEER6.into(),
        DECOY6.into(),
    );
    packet6(PEER6, 6, 64, &seg)
}

/// `(sequence number, payload length)` of each TCP segment sent over IPv6.
fn segments6(a: &Actions) -> Vec<(u32, usize)> {
    a.transmit
        .iter()
        .filter_map(|pkt| {
            let p = rsh_netstack::wire::ipv6::parse(pkt).ok()?;
            let s = tcp::parse(p.payload).ok()?;
            Some((s.header.seq, s.payload.len()))
        })
        .collect()
}

fn icmp6(src: std::net::Ipv6Addr, kind: u8, rest: [u8; 4], data: &[u8]) -> Vec<u8> {
    icmp6_to(DECOY6, src, kind, rest, data)
}

fn icmp6_to(
    dst: std::net::Ipv6Addr,
    src: std::net::Ipv6Addr,
    kind: u8,
    rest: [u8; 4],
    data: &[u8],
) -> Vec<u8> {
    let body = rsh_netstack::wire::icmp6::build(src, dst, kind, 0, rest, data);
    let mut packet = packet6(src, 58, 255, &body);
    packet[24..40].copy_from_slice(&dst.octets());
    packet
}

#[test]
fn packet_too_big_lowers_the_segment_size_and_resends() {
    for (discovery, mtu, quoted_seq_off, to, code, lowered) in [
        (true, 1_280u32, 0u32, DECOY6, 0, true),
        // A receiver ignores the code (RFC 4443 §3.2).
        (true, 1_280, 0, DECOY6, 1, true),
        // Not switched on, below the IPv6 minimum, quoting data that is not in flight, or
        // addressed to another host of the stack than the one quoted as the sender.
        (false, 1_280, 0, DECOY6, 0, false),
        (true, 1_000, 0, DECOY6, 0, false),
        (true, 1_280, 1 << 24, DECOY6, 0, false),
        (true, 1_280, 0, SECOND6, 0, false),
    ] {
        let mut s = stack6(discovery);
        let a = s.handle_packet(at(0), &segment6(1_000, 0, SYN, &syn_options(1440, 0)));
        let pkt = a.transmit.first().expect("SYN-ACK");
        let p = rsh_netstack::wire::ipv6::parse(pkt).unwrap();
        let server = tcp::parse(p.payload).unwrap().header.seq.wrapping_add(1);
        s.handle_packet(at(1), &segment6(1_001, server, ACK, &[]));
        let id = s.accept(OPEN_TCP).expect("established").conn;
        s.send(id, &pattern(5_000)).unwrap();
        let a = s.poll(at(2));
        let first = segments6(&a)[0];
        assert_eq!(first.1, 1_440);

        // The router quotes as much of the packet as fits.
        let mut quoted = a.transmit[0].to_vec();
        quoted.truncate(1_232);
        quoted[44..48].copy_from_slice(&first.0.wrapping_add(quoted_seq_off).to_be_bytes());
        let body =
            rsh_netstack::wire::icmp6::build(ROUTER6, to, 2, code, mtu.to_be_bytes(), &quoted);
        let mut ptb = packet6(ROUTER6, 58, 255, &body);
        ptb[24..40].copy_from_slice(&to.octets());
        let again = segments6(&s.handle_packet(at(3), &ptb));
        if lowered {
            assert_eq!(again.first(), Some(&(first.0, 1_220)), "{again:?}");
            assert!(again.iter().all(|x| x.1 <= 1_220));
        } else {
            assert_eq!(again, [], "discovery {discovery}, mtu {mtu}");
        }
    }
}

/// Neither is answered, and a router advertisement changes nothing about later replies.
#[test]
fn router_advertisements_and_redirects_are_ignored() {
    let mut s = stack6(true);
    // Hop limit 7, an MTU option of 1280.
    let mut advert = vec![0u8; 8];
    advert.extend_from_slice(&[5, 1, 0, 0, 0, 0, 5, 0]);
    let ra = icmp6(ROUTER6, 134, [7, 0, 0x07, 0x08], &advert);
    let mut target = PEER6.octets().to_vec();
    target.extend_from_slice(&DECOY6.octets());
    let redirect = icmp6(ROUTER6, 137, [0; 4], &target);
    for pkt in [ra, redirect] {
        assert!(s.handle_packet(at(0), &pkt).transmit.is_empty());
    }
    let a = s.handle_packet(at(1), &segment6(1_000, 0, SYN, &syn_options(1440, 0)));
    let pkt = a.transmit.first().expect("SYN-ACK");
    let p = rsh_netstack::wire::ipv6::parse(pkt).unwrap();
    assert_eq!(p.hop_limit, 64);
    let options = tcp::parse_options(tcp::parse(p.payload).unwrap().options);
    assert_eq!(options.mss, Some(1_440));
}

// ---------------------------------------------------------------------------------------------
// Windows that close, and the acknowledgments that may move them
// ---------------------------------------------------------------------------------------------

#[test]
fn a_window_closed_from_the_handshake_on_is_probed() {
    let mut s = stack_of(sack_persona());
    let (_, id) = Client::connect(&mut s, 42_001, 0, 0);
    s.send(id, b"hello").unwrap();
    assert!(sent(&s.poll(at(5))).is_empty());
    let next = s.next_poll().expect("a probe is due");
    assert_eq!(
        sent(&s.poll(next)).len(),
        1,
        "a lost window update is recovered"
    );
}

#[test]
fn only_a_current_acknowledgment_moves_the_send_window() {
    let mut s = stack_of(sack_persona());
    let (mut c, id) = Client::connect(&mut s, 42_002, 3_000, 0);
    s.send(id, &pattern(20_000)).unwrap();
    let first = c.ack;
    let out = sent(&s.poll(at(5)));
    let end = out.last().map(|x| x.seq + x.data.len() as u32).unwrap();
    // A segment beyond a hole is newer than the acknowledgment that follows it.
    let ahead = c.packet(c.seq + 10, ACK, &[], b"x");
    s.handle_packet(at(6), &ahead);
    c.ack = end;
    c.window = 0;
    let ack = c.packet(c.seq, ACK, &[], &[]);
    let out = sent(&s.handle_packet(at(7), &ack));
    assert!(
        out.iter().all(|x| x.data.is_empty()),
        "the window is closed: {out:?}"
    );
    // An old acknowledgment, although on a newer segment, opens nothing.
    c.ack = first;
    c.window = 60_000;
    let old = c.packet(c.seq + 12, ACK, &[], b"y");
    let out = sent(&s.handle_packet(at(8), &old));
    assert!(out.iter().all(|x| x.data.is_empty()), "{out:?}");
}

#[test]
fn a_closed_connection_does_not_wait_for_ever_on_a_closed_window() {
    let mut s = stack_of(sack_persona());
    let (mut c, id) = Client::connect(&mut s, 42_003, 100, 0);
    s.send(id, &pattern(1_000)).unwrap();
    let out = sent(&s.poll(at(5)));
    c.ack = out.last().map(|x| x.seq + x.data.len() as u32).unwrap();
    c.window = 0;
    let closed = c.packet(c.seq, ACK, &[], &[]);
    s.handle_packet(at(6), &closed);
    s.close(id);
    s.poll(at(7));
    // The client answers every probe, and its window stays closed.
    for _ in 0..200 {
        let Some(next) = s.next_poll() else { break };
        s.poll(next);
        s.handle_packet(next, &closed);
    }
    assert_eq!(s.connection_count(), 0);
}

#[test]
fn a_cookie_reply_offers_only_what_the_cookie_can_remember() {
    let mut s = stack_of(cookie_persona("always"));
    let syn = tcp_packet(
        (PROBER, 42_004),
        (DECOY, OPEN_TCP),
        500,
        0,
        SYN,
        60_000,
        &syn_options(1400, 7),
        &[],
        64,
    );
    let sa = sent(&s.handle_packet(at(0), &syn)).remove(0);
    assert_eq!(
        (sa.options.window_scale, sa.options.sack_permitted),
        (None, false)
    );
}

// ---------------------------------------------------------------------------------------------
// Recovery state
// ---------------------------------------------------------------------------------------------

/// Sends 10 segments' worth and more, loses the first, and has it retransmitted by three
/// acknowledgments. Returns the first sequence number and the segment size.
fn enter_recovery(s: &mut Stack, c: &Client, id: ConnId) -> (u32, u32) {
    s.send(id, &pattern(60_000)).unwrap();
    let flight = sent(&s.poll(at(5)));
    assert_eq!(flight.len(), 10, "the initial congestion window");
    let (first, mss) = (flight[0].seq, flight[0].data.len() as u32);
    let mut again = 0;
    for k in 1..=3u32 {
        let block = (first + mss, first + mss * (k + 1));
        let ack = c.sack(first, 60_000, &[block]);
        again += sent(&s.handle_packet(at(6), &ack))
            .iter()
            .filter(|x| x.seq == first)
            .count();
    }
    assert_eq!(again, 1, "fast retransmission");
    (first, mss)
}

#[test]
fn the_congestion_window_does_not_grow_during_recovery() {
    let mut s = stack_of(sack_persona());
    let (c, id) = Client::connect(&mut s, 41_000, 60_000, 0);
    let (first, mss) = enter_recovery(&mut s, &c, id);
    // Partial acknowledgments, one segment at a time, short of the recovery point.
    let mut end = 0;
    for k in 2..=9u32 {
        let ack = c.sack(first + mss * k, 60_000, &[]);
        for x in sent(&s.handle_packet(at(7), &ack)) {
            end = end.max(x.seq + x.data.len() as u32);
        }
    }
    // Half of the ten in flight: five segments beyond the last acknowledgment, no more.
    assert_eq!((end - first) / mss, 14);
}

/// RFC 6582 §3.2: what was in flight when the timer fired starts no fast retransmission.
#[test]
fn duplicates_of_data_sent_before_a_timeout_start_no_recovery() {
    let mut s = stack_of(sack_persona());
    let (c, id) = Client::connect(&mut s, 41_001, 60_000, 0);
    s.send(id, &pattern(60_000)).unwrap();
    let flight = sent(&s.poll(at(5)));
    let (first, mss) = (flight[0].seq, flight[0].data.len() as u32);
    let timeout = s.next_poll().expect("retransmission timer");
    let out = sent(&s.poll(timeout));
    assert_eq!(out.iter().filter(|x| x.seq == first).count(), 1);
    for k in 1..=6u32 {
        let block = (first + mss, first + mss * (k + 1));
        let ack = c.sack(first, 60_000, &[block]);
        let out = sent(&s.handle_packet(timeout, &ack));
        assert!(out.iter().all(|x| x.seq != first), "{out:?}");
    }
}

// ---------------------------------------------------------------------------------------------
// Windows and segment sizes
// ---------------------------------------------------------------------------------------------

#[test]
fn segments_stay_within_half_of_a_small_window_when_the_persona_says_so() {
    for (above, window, sizes) in [
        (None, 1_000u16, vec![1_000]),
        (Some(536), 1_000, vec![500, 500]),
        (Some(536), 2_000, vec![1_000, 1_000]),
        // At most the threshold: the whole window.
        (Some(536), 500, vec![500]),
        // Half of a large window is above the MSS, which still bounds.
        (Some(536), 3_000, vec![1_460, 1_460]),
    ] {
        let mut p = sack_persona();
        p.tcp.connection.half_window_segments_above = above;
        let mut s = stack_of(p);
        let (_, id) = Client::connect(&mut s, 41_010, window, 0);
        s.send(id, &pattern(20_000)).unwrap();
        let out = sent(&s.poll(at(5)));
        let got: Vec<usize> = out.iter().map(|x| x.data.len()).collect();
        assert_eq!(got, sizes, "above {above:?}, window {window}");
    }
}

#[test]
fn a_window_rule_in_multiples_of_the_client_mss_uses_the_mss_offered() {
    let mut p = common::persona("illustrative-alpha");
    p.tcp.syn_ack.window =
        yaml("{ rule: mss_multiple, multiplier: 20, source: peer, fallback: 1111 }");
    let mut s = stack_of(p);
    for (port, options, window) in [
        (41_020, syn_options(1_337, 0), 26_740),
        (41_021, syn_options(536, 0), 10_720),
        (41_022, vec![1, 1, 1, 1], 1_111),
    ] {
        let syn = tcp_packet(
            (PROBER, port),
            (DECOY, OPEN_TCP),
            1,
            0,
            SYN,
            60_000,
            &options,
            &[],
            64,
        );
        assert_eq!(sent(&s.handle_packet(at(0), &syn))[0].window, window);
    }
}

// ---------------------------------------------------------------------------------------------
// Replies that differ between operating systems
// ---------------------------------------------------------------------------------------------

/// Alpha with challenge ACKs.
fn challenging() -> NetPersona {
    let mut p = common::persona("illustrative-alpha");
    p.tcp.connection.challenge_ack = true;
    p
}

/// The stack closes first; the client has acknowledged the FIN when `acked`.
fn closed_by_the_stack(s: &mut Stack, port: u16, acked: bool) -> (Client, ConnId) {
    let (mut c, id) = Client::connect(s, port, 60_000, 0);
    s.close(id);
    let fin = sent(&s.poll(at(5))).remove(0);
    assert_ne!(fin.flags & TcpFlags::FIN, 0);
    if acked {
        c.ack = fin.seq.wrapping_add(1);
        let ack = c.packet(c.seq, ACK, &[], &[]);
        s.handle_packet(at(6), &ack);
    }
    (c, id)
}

#[test]
fn data_after_close_is_acknowledged_or_reset() {
    for acked in [false, true] {
        for reset in [false, true] {
            let mut p = challenging();
            if reset {
                p.tcp.connection.data_after_close = DataAfterClose::Reset;
            }
            let mut s = stack_of(p);
            let (c, _) = closed_by_the_stack(&mut s, 41_030, acked);
            let data = c.packet(c.seq, ACK | PSH, &[], b"more");
            let mut out = sent(&s.handle_packet(at(10), &data));
            out.extend(sent(&s.poll(at(600))));
            if reset {
                assert_eq!(out.len(), 1, "{out:?}");
                assert_eq!((out[0].flags, out[0].seq), (RST, c.ack));
                assert_eq!(s.connection_count(), 0);
            } else {
                assert!(out.iter().any(|x| x.ack == c.seq + 4), "{out:?}");
                assert!(out.iter().all(|x| x.flags & RST == 0));
            }
        }
    }
}

#[test]
fn a_half_close_still_receives() {
    let mut p = challenging();
    p.tcp.connection.data_after_close = DataAfterClose::Reset;
    let mut s = stack_of(p);
    let (c, id) = Client::connect(&mut s, 41_031, 60_000, 0);
    s.shutdown(id).unwrap();
    s.poll(at(5));
    let data = c.packet(c.seq, ACK | PSH, &[], b"more");
    s.handle_packet(at(10), &data);
    assert_eq!(read_all(&mut s, id), b"more");
}

#[test]
fn old_acknowledgments_are_bounded_as_the_persona_says() {
    // Whether data whose acknowledgment is `behind` the oldest unacknowledged byte is taken,
    // after the peer has acknowledged `acked` bytes of a largest window of 1,000.
    let taken = |limit: OldAckLimit, acked: u32, behind: u32| {
        let mut p = challenging();
        p.tcp.connection.old_ack_limit = limit;
        let mut s = stack_of(p);
        let (mut c, id) = Client::connect(&mut s, 41_040, 1_000, 0);
        if acked > 0 {
            s.send(id, &pattern(acked as usize)).unwrap();
            s.poll(at(5));
            c.ack += acked;
            let ack = c.packet(c.seq, ACK, &[], &[]);
            s.handle_packet(at(6), &ack);
        }
        c.ack = c.ack.wrapping_sub(behind);
        let out = c.data(&mut s, 10, 0, b"abc");
        let got = read_all(&mut s, id) == b"abc";
        let acknowledged = out.last().map(|x| x.ack - 1_001);
        assert_eq!(acknowledged, Some(if got { 3 } else { 0 }), "{out:?}");
        got
    };
    assert!(taken(OldAckLimit::None, 0, 1_000_000));
    assert!(taken(OldAckLimit::MaxWindow, 0, 1_000));
    assert!(!taken(OldAckLimit::MaxWindow, 0, 1_001));
    assert!(taken(OldAckLimit::MaxWindowAcked, 0, 0));
    assert!(!taken(OldAckLimit::MaxWindowAcked, 0, 1));
    assert!(taken(OldAckLimit::MaxWindowAcked, 500, 500));
    assert!(!taken(OldAckLimit::MaxWindowAcked, 500, 501));
}

/// A connection that has sent its SYN-ACK and waits for the client.
fn half_open_with(rules: HalfOpenSpec, port: u16) -> (Stack, Client) {
    let mut p = challenging();
    p.tcp.connection.half_open = rules;
    let mut s = stack_of(p);
    let mut c = Client {
        port,
        seq: 1_000,
        ack: 0,
        window: 60_000,
        stack_scale: 0,
        stack_window: 0,
    };
    let syn = c.packet(c.seq, SYN, &syn_options(1460, 0), &[]);
    let sa = sent(&s.handle_packet(at(0), &syn)).remove(0);
    c.seq += 1;
    c.ack = sa.seq.wrapping_add(1);
    (s, c)
}

fn flags_of(out: &[Seg]) -> Vec<u8> {
    out.iter().map(|x| x.flags).collect()
}

#[test]
fn a_half_open_connection_answers_as_the_persona_says() {
    let all = HalfOpenSpec {
        ack_unacceptable: true,
        reset_on_syn: true,
        challenge_rst: true,
        reset_on_rst: false,
        ..HalfOpenSpec::default()
    };
    for (rules, linux) in [(HalfOpenSpec::default(), false), (all, true)] {
        // Outside the window with a good acknowledgment: the SYN replayed with an ACK, and
        // data far ahead.
        for (seq, flags, data) in [(1_000, SYN | ACK, &b""[..]), (900_000, ACK, b"x")] {
            let (mut s, c) = half_open_with(rules, 41_050);
            let probe = c.packet(seq, flags, &[], data);
            let out = sent(&s.handle_packet(at(1), &probe));
            assert_eq!(flags_of(&out), [if linux { ACK } else { RST }]);
            assert_eq!(s.connection_count(), 1);
            // A wrong acknowledgment number is reset either way.
            let wrong = Client {
                ack: c.ack.wrapping_add(77),
                ..c
            };
            let bad = wrong.packet(seq, ACK, &[], data);
            let out = sent(&s.handle_packet(at(2), &bad));
            assert_eq!(flags_of(&out), [RST]);
        }

        // An RST inside the window, not exact.
        let (mut s, c) = half_open_with(rules, 41_051);
        let rst = c.packet(1_010, RST, &[], &[]);
        let out = sent(&s.handle_packet(at(1), &rst));
        assert_eq!(flags_of(&out), if linux { vec![ACK] } else { vec![] });
        assert_eq!(s.connection_count(), 1);

        // A SYN inside the window with another sequence number.
        let (mut s, c) = half_open_with(rules, 41_052);
        let again = c.packet(1_050, SYN, &[], &[]);
        let out = sent(&s.handle_packet(at(1), &again));
        if linux {
            assert_eq!(flags_of(&out), [RST | ACK]);
            assert_eq!((out[0].seq, out[0].ack), (0, 1_051));
            assert_eq!(s.connection_count(), 0);
        } else {
            assert!(out.is_empty(), "{out:?}");
            assert_eq!(s.connection_count(), 1);
        }
    }
}

#[test]
fn time_wait_drops_an_inexact_reset_when_the_persona_says_so() {
    for silent in [false, true] {
        let mut p = challenging();
        p.tcp.connection.silent_rst_in_time_wait = silent;
        let mut s = stack_of(p);
        let (mut c, _) = closed_by_the_stack(&mut s, 41_060, true);
        let fin = c.packet(c.seq, TcpFlags::FIN | ACK, &[], &[]);
        s.handle_packet(at(10), &fin);
        c.seq += 1;
        let rst = c.packet(c.seq + 5, RST, &[], &[]);
        let out = sent(&s.handle_packet(at(11), &rst));
        assert_eq!(flags_of(&out), if silent { vec![] } else { vec![ACK] });
        assert_eq!(s.connection_count(), 1);
        let rst = c.packet(c.seq, RST, &[], &[]);
        s.handle_packet(at(12), &rst);
        assert_eq!(s.connection_count(), 0);
    }
}

#[test]
fn what_follows_the_peer_fin_is_ignored_when_the_persona_says_so() {
    for ignore in [false, true] {
        let mut p = challenging();
        p.tcp.connection.ignore_data_after_fin = ignore;
        let mut s = stack_of(p);
        let (mut c, _) = Client::connect(&mut s, 41_070, 60_000, 0);
        let fin = c.packet(c.seq, TcpFlags::FIN | ACK, &[], &[]);
        s.handle_packet(at(5), &fin);
        for flags in [ACK | PSH, TcpFlags::FIN | ACK] {
            let beyond = c.packet(c.seq + 1, flags, &[], b"zz");
            let mut out = sent(&s.handle_packet(at(6), &beyond));
            out.extend(sent(&s.poll(at(600))));
            assert_eq!(flags_of(&out), if ignore { vec![] } else { vec![ACK] });
        }
        // The FIN retransmitted is acknowledged either way.
        let out = sent(&s.handle_packet(at(700), &fin));
        c.seq += 1;
        assert_eq!(out.first().map(|x| x.ack), Some(c.seq), "{out:?}");
    }
}

// ---------------------------------------------------------------------------------------------
// IPv6 errors
// ---------------------------------------------------------------------------------------------

/// `(type, code, pointer)` of the ICMPv6 messages sent.
fn icmp6_sent(a: &Actions) -> Vec<(u8, u8, u32)> {
    a.transmit
        .iter()
        .filter_map(|pkt| {
            let p = rsh_netstack::wire::ipv6::parse(pkt).ok()?;
            let m = p.payload;
            Some((m[0], m[1], u32::from_be_bytes([m[4], m[5], m[6], m[7]])))
        })
        .collect()
}

#[test]
fn a_fragment_that_cannot_be_reassembled_is_reported_when_the_persona_says_so() {
    // A fragment header naming UDP: offset in 8-byte units, more-fragments, data.
    let fragment = |units: u16, more: bool, len: usize| {
        let mut body = vec![17, 0];
        body.extend_from_slice(&((units << 3) | u16::from(more)).to_be_bytes());
        body.extend_from_slice(&[0, 0, 0, 9]);
        body.resize(8 + len, 1);
        packet6(PEER6, 44, 64, &body)
    };
    for report in [false, true] {
        let mut s = stack6_with(|v6| v6.fragment_errors = report);
        for (units, more, len, pointer) in [
            (0, true, 13, 4),
            (8_191, false, 64, 42),
            (8_191, true, 13, 42),
        ] {
            let out = s.handle_packet(at(0), &fragment(units, more, len));
            let expected = if report {
                vec![(4, 0, pointer)]
            } else {
                vec![]
            };
            assert_eq!(icmp6_sent(&out), expected, "units {units}, {len} bytes");
        }
        // A last fragment of any length is fine.
        let out = s.handle_packet(at(0), &fragment(1, false, 13));
        assert!(out.transmit.is_empty());
    }
}

/// RFC 8200 §4.2: option types starting 11 are reported for unicast destinations only.
#[test]
fn an_option_error_about_a_multicast_packet_depends_on_the_option_type() {
    let mut s = stack6_with(|v6| {
        v6.options = Some(rsh_netstack::persona::Ipv6OptionSpec::default());
    });
    let group = rsh_netstack::wire::ipv6::solicited_node(DECOY6);
    for (kind, answered) in [(0xbe, true), (0xfe, false)] {
        let mut solicitation = vec![0, 0, 0, 0];
        solicitation.extend_from_slice(&DECOY6.octets());
        let ns = rsh_netstack::wire::icmp6::build(PEER6, group, 135, 0, [0; 4], &solicitation[4..]);
        // Destination Options with one option, then the solicitation.
        let mut body = vec![58, 0, kind, 4, 0, 0, 0, 0];
        body.extend_from_slice(&ns);
        let out = rsh_netstack::wire::ipv6::build(
            &rsh_netstack::wire::ipv6::Ipv6Out {
                traffic_class: 0,
                flow_label: 0,
                next_header: 60,
                hop_limit: 255,
                src: PEER6,
                dst: group,
            },
            &body,
        );
        let got = icmp6_sent(&s.handle_packet(at(0), &out));
        let expected = if answered { vec![(4, 2, 42)] } else { vec![] };
        assert_eq!(got, expected, "option {kind:#x}");
    }
}

// ---------------------------------------------------------------------------------------------
// IPv4 MTU and path MTU
// ---------------------------------------------------------------------------------------------

const ROUTER: std::net::Ipv4Addr = std::net::Ipv4Addr::new(198, 51, 100, 1);
const OTHER_PEER: std::net::Ipv4Addr = std::net::Ipv4Addr::new(198, 51, 100, 7);

/// Alpha over a link of `mtu`, learning path MTUs as Linux 7.2 was seen to.
fn mtu_persona(mtu: Option<u16>) -> NetPersona {
    let mut p = common::persona("illustrative-alpha");
    p.ip.mtu = mtu;
    p.ip.path_mtu = Some(yaml(
        "min_mtu: 552\nlifetime_ms: 600000\nclear_df_below_min: true\nudp_any_port: true",
    ));
    p
}

fn ipv4_from(src: std::net::Ipv4Addr, protocol: u8, body: &[u8]) -> Vec<u8> {
    ipv4::build(
        &ipv4::Ipv4Out {
            tos: 0,
            id: 9,
            df: false,
            ttl: 64,
            protocol,
            src,
            dst: DECOY,
        },
        body,
    )
}

fn ping(peer: std::net::Ipv4Addr, len: usize) -> Vec<u8> {
    let body = rsh_netstack::wire::icmp::build(8, 0, [0, 1, 0, 1], &pattern(len));
    ipv4_from(peer, 1, &body)
}

fn fragmentation_needed(mtu: u16, quoted: &[u8]) -> Vec<u8> {
    let m = mtu.to_be_bytes();
    let quoted = &quoted[..quoted.len().min(48)];
    let body = rsh_netstack::wire::icmp::build(3, 4, [0, 0, m[0], m[1]], quoted);
    ipv4_from(ROUTER, 1, &body)
}

/// `(length, don't-fragment, more fragments, offset)` of each packet.
fn shapes(a: &Actions) -> Vec<(usize, bool, bool, usize)> {
    a.transmit
        .iter()
        .map(|p| {
            let h = ipv4::parse(p).expect("IPv4").header;
            let offset = usize::from(h.frag_offset) * 8;
            (p.len(), h.df(), h.flags & 1 != 0, offset)
        })
        .collect()
}

fn lengths(a: &Actions) -> Vec<usize> {
    a.transmit.iter().map(|p| p.len()).collect()
}

#[test]
fn a_datagram_longer_than_the_link_leaves_as_fragments() {
    let mut s = stack_of(mtu_persona(Some(1_000)));
    let a = s.handle_packet(at(0), &ping(PROBER, 2_000));
    assert_eq!(
        shapes(&a),
        [
            (996, false, true, 0),
            (996, false, true, 976),
            (76, false, false, 1_952)
        ]
    );
    let ids: Vec<u16> = a
        .transmit
        .iter()
        .map(|p| ipv4::parse(p).unwrap().header.id)
        .collect();
    assert!(ids.iter().all(|i| *i == ids[0]), "{ids:?}");
    assert_eq!(
        lengths(&s.handle_packet(at(1), &ping(PROBER, 972))),
        [1_000]
    );

    // UDP too, although the class sets don't-fragment on what fits.
    s.send_udp(
        std::net::SocketAddr::new(DECOY.into(), OPEN_UDP),
        std::net::SocketAddr::new(PROBER.into(), 4000),
        &pattern(1_200),
    )
    .unwrap();
    let a = s.take();
    assert_eq!(
        shapes(&a),
        [(996, false, true, 0), (252, false, false, 976)]
    );

    // Without a link MTU nothing is split.
    let mut s = stack_of(mtu_persona(None));
    assert_eq!(
        lengths(&s.handle_packet(at(0), &ping(PROBER, 2_000))),
        [2_028]
    );
}

#[test]
fn fragmentation_needed_lowers_the_path_to_that_peer_only() {
    let mut s = stack_of(mtu_persona(Some(1_500)));
    let small = s.handle_packet(at(0), &ping(PROBER, 100));
    let reply = small.transmit[0].to_vec();
    let report = |s: &mut Stack, mtu: u16, quoted: &[u8]| {
        let a = s.handle_packet(at(1), &fragmentation_needed(mtu, quoted));
        assert!(a.transmit.is_empty(), "no answer to it");
        lengths(&s.handle_packet(at(2), &ping(PROBER, 1_200)))
    };

    // Quotes that are not of anything the host sent.
    let request = ipv4::build(
        &ipv4::Ipv4Out {
            tos: 0,
            id: 1,
            df: true,
            ttl: 64,
            protocol: 1,
            src: DECOY,
            dst: PROBER,
        },
        &rsh_netstack::wire::icmp::build(8, 0, [0, 1, 0, 1], &[0; 32]),
    );
    let mut foreign = reply.clone();
    foreign[12..16].copy_from_slice(&OTHER_PEER.octets());
    let mut later_fragment = reply.clone();
    later_fragment[7] = 8;
    let mut no_protocol = reply.clone();
    no_protocol[9] = 47;
    let no_connection = tcp_packet(
        (DECOY, OPEN_TCP),
        (PROBER, 5000),
        1,
        1,
        ACK,
        100,
        &[],
        &[],
        64,
    );
    for (what, quoted) in [
        ("an echo request", &request[..]),
        ("another source", &foreign),
        ("a later fragment", &later_fragment),
        ("another protocol", &no_protocol),
        ("no such connection", &no_connection),
        ("too short", &reply[..27]),
        ("nothing", &[]),
    ] {
        assert_eq!(report(&mut s, 1_000, quoted), [1_228], "{what}");
    }

    assert_eq!(report(&mut s, 1_000, &reply), [996, 252]);
    assert_eq!(report(&mut s, 1_400, &reply), [996, 252], "never raised");
    assert_eq!(report(&mut s, 0, &reply), [548, 548, 172], "the floor");
    assert_eq!(
        lengths(&s.handle_packet(at(3), &ping(OTHER_PEER, 1_200))),
        [1_228]
    );
    // Forgotten after its lifetime.
    assert_eq!(
        lengths(&s.handle_packet(at(700_000), &ping(PROBER, 1_200))),
        [1_228]
    );
}

#[test]
fn what_is_believed_of_a_udp_quote_and_when_df_is_cleared_follow_the_persona() {
    let udp_reply = |port: u16, peer: std::net::Ipv4Addr| {
        let body = udp::build(port, 4000, b"x", DECOY.into(), peer.into());
        let mut quote = ipv4_from(peer, 17, &body);
        quote[12..16].copy_from_slice(&DECOY.octets());
        quote[16..20].copy_from_slice(&peer.octets());
        quote
    };
    for (any_port, clear_df) in [(true, true), (false, false)] {
        let mut p = mtu_persona(Some(1_500));
        let spec = p.ip.path_mtu.as_mut().unwrap();
        spec.udp_any_port = any_port;
        spec.clear_df_below_min = clear_df;
        let mut s = stack_of(p);
        let udp_to = |s: &mut Stack, peer: std::net::Ipv4Addr, len: usize| {
            s.send_udp(
                std::net::SocketAddr::new(DECOY.into(), OPEN_UDP),
                std::net::SocketAddr::new(peer.into(), 4000),
                &pattern(len),
            )
            .unwrap();
            shapes(&s.take())
        };
        s.handle_packet(at(0), &fragmentation_needed(1_000, &udp_reply(999, PROBER)));
        let split = udp_to(&mut s, PROBER, 1_200).len() > 1;
        assert_eq!(split, any_port, "a closed port");

        let quote = udp_reply(OPEN_UDP, OTHER_PEER);
        s.handle_packet(at(1), &fragmentation_needed(100, &quote));
        assert_eq!(
            udp_to(&mut s, OTHER_PEER, 100),
            [(128, !clear_df, false, 0)]
        );
    }
}

#[test]
fn fragmentation_needed_shrinks_tcp_segments_and_resends_them() {
    let mut p = mtu_persona(None);
    p.tcp.connection.initial_cwnd_segments = 10;
    let mut s = stack_of(p);
    let (_c, id) = Client::connect(&mut s, 40_000, 64_000, 2);
    s.send(id, &pattern(4_000)).unwrap();
    let a = s.poll(at(2));
    let first = sent(&a);
    assert_eq!(first[0].data.len(), 1_460);
    let quote = a.transmit[0].to_vec();

    // About data that is not in flight: nothing happens.
    let mut stale = quote.clone();
    stale[24..28].copy_from_slice(&first[0].seq.wrapping_add(1 << 30).to_be_bytes());
    let none = s.handle_packet(at(3), &fragmentation_needed(1_000, &stale));
    assert!(none.transmit.is_empty());

    let a = s.handle_packet(at(4), &fragmentation_needed(1_000, &quote));
    let again = sent(&a);
    assert_eq!(again[0].seq, first[0].seq);
    let sizes: Vec<usize> = again.iter().map(|x| x.data.len()).collect();
    assert_eq!(sizes, [960, 960, 960, 960, 160]);
    assert!(shapes(&a).iter().all(|x| x.1 && !x.2), "DF, unfragmented");

    // The same report again changes nothing.
    let none = s.handle_packet(at(5), &fragmentation_needed(1_000, &quote));
    assert!(none.transmit.is_empty());

    // Below the floor: segments of the floor, without don't-fragment.
    let a = s.handle_packet(at(6), &fragmentation_needed(300, &quote));
    assert_eq!(sent(&a)[0].data.len(), 512);
    assert!(shapes(&a).iter().all(|x| !x.1 && !x.2 && x.0 <= 552));

    // A second connection to the same peer starts with the small segments.
    let (_c, id) = Client::connect(&mut s, 40_001, 64_000, 2);
    s.send(id, &pattern(2_000)).unwrap();
    let a = s.poll(at(7));
    assert!(sent(&a).iter().any(|x| x.data.len() == 512));
    assert!(sent(&a).iter().all(|x| x.data.len() <= 512));
}

/// Reports that go down byte by byte from the largest MTU resend nothing until segments get
/// smaller.
#[test]
fn a_report_the_segments_already_respect_resends_nothing() {
    let mut p = mtu_persona(None);
    p.tcp.connection.initial_cwnd_segments = 10;
    let mut s = stack_of(p);
    let (_c, id) = Client::connect(&mut s, 40_000, 64_000, 2);
    s.send(id, &pattern(14_600)).unwrap();
    let quote = s.poll(at(2)).transmit[0].to_vec();
    for mtu in [65_534, 65_533, 9_000, 1_501, 1_500] {
        let a = s.handle_packet(at(3), &fragmentation_needed(mtu, &quote));
        assert!(a.transmit.is_empty(), "{mtu}");
    }
    let a = s.handle_packet(at(4), &fragmentation_needed(1_499, &quote));
    assert_eq!(sent(&a)[0].data.len(), 1_459);
}

#[test]
fn fragments_take_their_own_identification_and_leave_all_or_not_at_all() {
    let limits = StackLimits {
        max_transmit_per_call: 3,
        ..StackLimits::default()
    };
    let mut p = mtu_persona(Some(1_000));
    p.ip.ip_id_generators
        .insert("own".into(), yaml("{ mode: constant, value: 9 }"));
    p.ip.fragment_ip_id = Some("own".into());
    p.validate().unwrap();
    let mut s = common::stack_with(p, DECOY, common::surface(), limits, 5);
    let ids = |a: &Actions| -> Vec<u16> {
        let id = |p: &bytes::Bytes| ipv4::parse(p).unwrap().header.id;
        a.transmit.iter().map(id).collect()
    };
    assert_eq!(ids(&s.handle_packet(at(0), &ping(PROBER, 2_800))), [9; 3]);
    assert_ne!(ids(&s.handle_packet(at(1), &ping(PROBER, 100))), [9]);
    // Four pieces do not fit in what one call may send.
    let a = s.handle_packet(at(2), &ping(PROBER, 3_000));
    assert!(a.transmit.is_empty());
}

/// The data of the echo reply carried by `packets`: one packet, or IPv6 fragments in order.
fn echo6_reply(packets: &[bytes::Bytes], limit: usize) -> Vec<u8> {
    let mut message = Vec::new();
    for (n, packet) in packets.iter().enumerate() {
        assert!(packet.len() <= limit, "{} above {limit}", packet.len());
        let p = rsh_netstack::wire::ipv6::parse(packet).unwrap();
        if packets.len() == 1 {
            assert_eq!(p.next_header, 58);
            message.extend_from_slice(p.payload);
        } else {
            assert_eq!(p.next_header, 44, "a fragment header");
            let offset = usize::from(u16::from_be_bytes([p.payload[2], p.payload[3]]) & 0xfff8);
            let more = p.payload[3] & 1 == 1;
            assert_eq!(offset, message.len(), "in order");
            assert_eq!(more, n + 1 < packets.len());
            assert!(!more || (p.payload.len() - 8).is_multiple_of(8));
            message.extend_from_slice(&p.payload[8..]);
        }
    }
    assert_eq!(message.first(), Some(&129), "an echo reply");
    message.split_off(8)
}

/// IPv6 output is fragmented at `ipv6.mtu`, and at the smaller path MTU a Packet Too Big
/// reported for that destination and no other (RFC 8201).
#[test]
fn ipv6_replies_fragment_at_the_link_and_path_mtu() {
    let mut s = stack6_with(|v6| {
        v6.mtu = Some(1500);
        v6.path_mtu_discovery = false;
        v6.path_mtu = Some(yaml(
            "min_mtu: 1280\nlifetime_ms: 600000\nclear_df_below_min: false\nudp_any_port: true",
        ));
    });
    let data = pattern(3_000);
    let ping = |src| icmp6(src, 128, [0, 1, 0, 1], &data);
    let reply = s.handle_packet(at(0), &ping(PEER6)).transmit;
    assert_eq!(reply.len(), 3);
    assert_eq!(echo6_reply(&reply, 1500), data);

    // The router quotes the start of a packet the host sent to the peer.
    let small = s
        .handle_packet(at(1), &icmp6(PEER6, 128, [0, 1, 0, 2], &pattern(64)))
        .transmit;
    let mut quoted = small[0].to_vec();
    quoted.truncate(1_232);
    let body =
        rsh_netstack::wire::icmp6::build(ROUTER6, DECOY6, 2, 0, 1_300u32.to_be_bytes(), &quoted);
    let ptb = packet6(ROUTER6, 58, 255, &body);
    assert!(s.handle_packet(at(2), &ptb).transmit.is_empty());

    let reply = s.handle_packet(at(3), &ping(PEER6)).transmit;
    assert_eq!(echo6_reply(&reply, 1300), data);
    // Another destination still gets the link's MTU.
    let other = s.handle_packet(at(4), &ping(ROUTER6)).transmit;
    assert_eq!(echo6_reply(&other, 1500), data);
    assert!(other.iter().any(|p| p.len() > 1300));
}
