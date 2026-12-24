//! Sans-IO tests of the behaviour at the edges of what a system takes, each switched by a
//! persona value: refused TCP options, UDP length fields, the feedback of ECN, protocol
//! numbers, IPv6 header rules, ICMP errors about a half-open connection, IPv4 options and a
//! window closed on data in flight. What Linux does in each case is replayed from captures by
//! `captured`; these show that each value does what it says.

mod common;

use std::time::Duration;

use proptest::prelude::*;
use rsh_netstack::persona::{Ipv6Behaviour, Ipv6OptionSpec, OptionFilter, WindowGrowth};
use rsh_netstack::stack::{Actions, AppEvent};
use rsh_netstack::wire::tcp::TcpFlags;
use rsh_netstack::wire::{icmp, icmp6, ipv4, ipv6, tcp, udp};
use rsh_netstack::{ConnId, NetPersona, Stack, StackLimits};

use common::{DECOY, OPEN_TCP, OPEN_UDP, PROBER};

/// A port nothing listens on.
const CLOSED_TCP: u16 = 81;

const ACK: u8 = TcpFlags::ACK;
const PSH: u8 = TcpFlags::PSH;
const SYN: u8 = TcpFlags::SYN;
const RST: u8 = TcpFlags::RST;
const ECE: u8 = TcpFlags::ECE;
const CWR: u8 = TcpFlags::CWR;

const PEER6: std::net::Ipv6Addr = std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 9);
const DECOY6: std::net::Ipv6Addr = std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 20);

fn at(ms: u64) -> Duration {
    Duration::from_millis(1_000 + ms)
}

fn stack_of(p: NetPersona) -> Stack {
    p.validate().expect("valid");
    common::stack_with(p, DECOY, common::surface(), StackLimits::default(), 7)
}

fn alpha() -> NetPersona {
    common::persona("illustrative-alpha")
}

/// Fixture alpha with a ten-segment initial window and timestamps on every segment.
fn sender() -> NetPersona {
    let mut p = alpha();
    p.tcp.connection.initial_cwnd_segments = 10;
    p.tcp.connection.newreno = true;
    p
}

/// One segment the stack sent.
#[derive(Debug, Clone)]
struct Seg {
    seq: u32,
    flags: u8,
    window: u16,
    tos: u8,
    options: tcp::ParsedOptions,
    data: usize,
}

fn sent(a: &Actions) -> Vec<Seg> {
    a.transmit
        .iter()
        .filter_map(|pkt| {
            let ip = ipv4::parse(pkt).ok()?;
            let s = tcp::parse(ip.payload).ok()?;
            Some(Seg {
                seq: s.header.seq,
                flags: s.header.flags.0,
                window: s.header.window,
                tos: ip.header.tos,
                options: tcp::parse_options(s.options),
                data: s.payload.len(),
            })
        })
        .collect()
}

/// A TCP segment in an IPv4 packet from the prober, with a type of service.
#[allow(clippy::too_many_arguments)]
fn segment(
    ports: (u16, u16),
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    options: &[u8],
    data: &[u8],
    tos: u8,
) -> Vec<u8> {
    let seg = tcp::build(
        &tcp::TcpOut {
            src_port: ports.0,
            dst_port: ports.1,
            seq,
            ack,
            x2: 0,
            flags: TcpFlags(flags),
            window,
            urgent: 0,
            options,
            payload: data,
        },
        PROBER.into(),
        DECOY.into(),
    );
    ip_packet(6, tos, &seg)
}

fn ip_packet(protocol: u8, tos: u8, payload: &[u8]) -> Vec<u8> {
    ipv4::build(
        &ipv4::Ipv4Out {
            tos,
            id: 7,
            df: true,
            ttl: 64,
            protocol,
            src: PROBER,
            dst: DECOY,
        },
        payload,
    )
}

/// The client end of one connection, with timestamps.
struct Client {
    port: u16,
    seq: u32,
    ack: u32,
    window: u16,
    /// TSval sent next.
    ts: u32,
    /// The stack's TSval to echo.
    echo: u32,
}

impl Client {
    fn options(&self) -> Vec<u8> {
        let mut o = vec![1, 1, 8, 10];
        o.extend_from_slice(&self.ts.to_be_bytes());
        o.extend_from_slice(&self.echo.to_be_bytes());
        o
    }

    /// A handshake; `ecn` asks for it.
    fn connect(s: &mut Stack, port: u16, window: u16, ecn: bool) -> (Client, ConnId) {
        let mut c = Client {
            port,
            seq: 1_000,
            ack: 0,
            window,
            ts: 500,
            echo: 0,
        };
        // MSS 1460, SACK permitted, timestamps.
        let mut o = vec![2, 4, 0x05, 0xb4, 4, 2, 8, 10];
        o.extend_from_slice(&c.ts.to_be_bytes());
        o.extend_from_slice(&[0, 0, 0, 0]);
        let asked = if ecn { ECE | CWR } else { 0 };
        let syn = segment(
            (port, OPEN_TCP),
            c.seq,
            0,
            SYN | asked,
            c.window,
            &o,
            &[],
            0,
        );
        let sa = sent(&s.handle_packet(at(0), &syn)).remove(0);
        assert_eq!(sa.flags & (SYN | ACK), SYN | ACK);
        assert_eq!(sa.flags & ECE != 0, ecn);
        c.seq += 1;
        c.ack = sa.seq.wrapping_add(1);
        c.echo = sa.options.timestamp.expect("timestamps").0;
        let ack = c.packet(ACK, &[], 0);
        s.handle_packet(at(1), &ack);
        let id = s.accept(OPEN_TCP).expect("established").conn;
        s.take();
        (c, id)
    }

    fn packet(&self, flags: u8, data: &[u8], tos: u8) -> Vec<u8> {
        segment(
            (self.port, OPEN_TCP),
            self.seq,
            self.ack,
            flags,
            self.window,
            &self.options(),
            data,
            tos,
        )
    }

    /// Acknowledges up to `ack`.
    fn acknowledge(&mut self, s: &mut Stack, now: u64, ack: u32, flags: u8) -> Vec<Seg> {
        self.ack = ack;
        let p = self.packet(flags, &[], 0);
        sent(&s.handle_packet(at(now), &p))
    }

    /// Sends data and returns what answers it, a delayed acknowledgment included.
    fn data(&mut self, s: &mut Stack, now: u64, flags: u8, tos: u8, len: usize) -> Vec<Seg> {
        let p = self.packet(flags | PSH | ACK, &vec![b'd'; len], tos);
        self.seq += len as u32;
        let mut out = sent(&s.handle_packet(at(now), &p));
        out.extend(sent(&s.poll(at(now + 500))));
        out
    }
}

fn flags_of(v: &[Seg]) -> Vec<u8> {
    v.iter().map(|x| x.flags).collect()
}

fn queue(s: &mut Stack, id: ConnId, n: usize) -> Vec<Seg> {
    assert_eq!(s.send(id, &vec![b'x'; n]), Ok(n));
    sent(&s.poll(at(5)))
}

// ---------------------------------------------------------------------------------------------
// TCP options
// ---------------------------------------------------------------------------------------------

/// Sends a SYN with these option bytes and says whether anything answers.
fn syn_answered(s: &mut Stack, port: u16, source: u16, options: &[u8]) -> bool {
    let mut o = options.to_vec();
    while !o.len().is_multiple_of(4) {
        o.push(0);
    }
    let syn = segment((source, port), 9, 0, SYN, 64_240, &o, &[], 0);
    !s.handle_packet(at(0), &syn).transmit.is_empty()
}

#[test]
fn options_the_system_refuses_get_no_answer() {
    let md5 = [19u8, 18].into_iter().chain([7; 16]).collect::<Vec<u8>>();
    let ao = [29u8, 8, 1, 1, 2, 3, 4, 5];
    // Each case and whether Linux answers it (captured: opt4/*).
    let cases: [(&[u8], bool); 7] = [
        // A length past the end of the header, two bytes left.
        (&[2, 4, 5, 180, 1, 1, 2, 19], true),
        // A length below two: four bytes left, then five.
        (&[2, 4, 5, 180, 2, 0, 0, 0], true),
        (&[2, 4, 5, 180, 1, 1, 1, 2, 0, 0, 0, 0], false),
        (&md5, false),
        (&ao, false),
        // An authentication option with too little room to be looked for.
        (&[2, 4, 5, 180, 19, 4, 0, 0], true),
        (&[2, 4, 5, 180], true),
    ];
    for filtering in [false, true] {
        let mut p = alpha();
        p.tcp.option_filter = filtering.then(|| OptionFilter {
            min_remaining: 5,
            drop_kinds: vec![19, 29],
            drop_bad_length: true,
        });
        let mut s = stack_of(p);
        let mut source = 30_000;
        for port in [OPEN_TCP, CLOSED_TCP] {
            for (options, linux) in cases {
                source += 1;
                assert_eq!(
                    syn_answered(&mut s, port, source, options),
                    linux || !filtering,
                    "{options:?} to {port}, filtering {filtering}"
                );
            }
        }
        // On a connection, data and a reset carrying the option are dropped.
        let (mut c, id) = Client::connect(&mut s, 42_000, 60_000, false);
        let mut with_md5 = c.options();
        with_md5.extend_from_slice(&md5);
        with_md5.extend_from_slice(&[1, 1]);
        for flags in [PSH | ACK, RST] {
            let p = segment(
                (c.port, OPEN_TCP),
                c.seq,
                c.ack,
                flags,
                60_000,
                &with_md5[..(with_md5.len().min(40))],
                if flags == RST { b"" } else { b"data" },
                0,
            );
            let out = s.handle_packet(at(2), &p);
            let after = sent(&s.poll(at(600)));
            assert_eq!(
                out.transmit.is_empty() && after.is_empty(),
                filtering || flags == RST,
                "flags {flags:#x}, filtering {filtering}"
            );
            if flags != RST && !filtering {
                c.seq += 4;
            }
        }
        // The connection outlives the reset only where the reset was not taken.
        let error = s.status(id).expect("attached").error;
        assert_eq!(error.is_none(), filtering, "{error:?}");
    }
}

proptest! {
    #[test]
    fn any_option_bytes_are_filtered_without_a_panic(
        options in proptest::collection::vec(any::<u8>(), 0..44),
        min_remaining in any::<u8>(),
        drop_kinds in proptest::collection::vec(any::<u8>(), 0..4),
        drop_bad_length in any::<bool>(),
    ) {
        let filter = OptionFilter { min_remaining, drop_kinds, drop_bad_length };
        let _ = filter.refuses(&options);
    }

    #[test]
    fn any_ipv4_option_bytes_are_checked_without_a_panic(
        options in proptest::collection::vec(any::<u8>(), 0..44),
    ) {
        if let Err(at) = ipv4::check_options(&options) {
            prop_assert!(at < options.len() + 2);
        }
    }
}

// ---------------------------------------------------------------------------------------------
// UDP lengths
// ---------------------------------------------------------------------------------------------

/// A datagram with 16 bytes of data whose length field says `length`, summed over what it
/// says (or over everything when it says more).
fn datagram(port: u16, length: u16) -> Vec<u8> {
    let mut d = udp::build(
        35_600,
        port,
        b"0123456789abcdef",
        PROBER.into(),
        DECOY.into(),
    );
    d[4..6].copy_from_slice(&length.to_be_bytes());
    d[6..8].copy_from_slice(&[0, 0]);
    let summed = usize::from(length).min(d.len());
    let sum = rsh_netstack::wire::checksum::transport_checksum(
        PROBER.into(),
        DECOY.into(),
        17,
        &d[..summed],
    );
    d[6..8].copy_from_slice(&sum.max(1).to_be_bytes());
    ip_packet(17, 0, &d)
}

#[test]
fn udp_payload_is_what_the_length_field_covers() {
    let mut s = stack_of(alpha());
    let delivered = |a: &Actions| {
        a.app
            .iter()
            .filter_map(|e| match e {
                AppEvent::Datagram(d) => Some(d.payload.len()),
                _ => None,
            })
            .collect::<Vec<usize>>()
    };
    for (length, want) in [
        (24u16, vec![16]),
        (12, vec![4]),
        (8, vec![0]),
        (7, vec![]),
        (0, vec![]),
        (25, vec![]),
        (60, vec![]),
    ] {
        let a = s.handle_packet(at(0), &datagram(OPEN_UDP, length));
        assert_eq!(delivered(&a), want, "length {length}");
        assert!(a.transmit.is_empty());
    }
    // On a closed port, the error quotes the datagram as far as its length says.
    let a = s.handle_packet(at(0), &datagram(999, 12));
    let error = ipv4::parse(&a.transmit[0]).unwrap();
    let message = icmp::parse(error.payload).unwrap();
    let quoted_udp = message.data.get(20..).unwrap();
    assert_eq!(quoted_udp.len(), 8, "header_plus quotes eight bytes");
    assert_eq!(&quoted_udp[4..6], 12u16.to_be_bytes());
}

#[test]
fn a_datagram_from_port_zero_is_never_answered() {
    let mut s = stack_of(alpha());
    let d = udp::build(0, OPEN_UDP, b"zero", PROBER.into(), DECOY.into());
    let a = s.handle_packet(at(0), &ip_packet(17, 0, &d));
    let Some(AppEvent::Datagram(d)) = a.app.first() else {
        panic!("delivered: {:?}", a.app)
    };
    assert!(s.send_udp(d.local, d.remote, b"reply").is_err());
}

// ---------------------------------------------------------------------------------------------
// ECN
// ---------------------------------------------------------------------------------------------

fn ecn_persona(on: bool) -> NetPersona {
    let mut p = sender();
    let ecn = &mut p.tcp.syn_ack.ecn;
    ecn.setup_reply = TcpFlags(ECE);
    ecn.mark_data_ect = true;
    ecn.echo_congestion = on;
    ecn.window_on_echo_percent = on.then_some(70);
    ecn.retransmissions_not_ect = on;
    p
}

#[test]
fn a_mark_is_echoed_until_the_peer_says_it_slowed_down() {
    for on in [false, true] {
        let mut s = stack_of(ecn_persona(on));
        let (mut c, _) = Client::connect(&mut s, 42_100, 60_000, true);
        let echoed = |v: &[Seg]| v.iter().any(|x| x.flags & ECE != 0);
        assert!(!echoed(&c.data(&mut s, 10, 0, 2, 4)));
        // Marked: acknowledged at once, with ECE.
        let p = c.packet(PSH | ACK, b"mark", 3);
        c.seq += 4;
        let now = sent(&s.handle_packet(at(600), &p));
        assert_eq!(now.len() == 1 && echoed(&now), on, "{now:?}");
        s.poll(at(900));
        assert_eq!(echoed(&c.data(&mut s, 1_000, 0, 2, 4)), on);
        // CWR on a bare acknowledgment ends it; a mark on a bare one says nothing.
        let p = c.packet(ACK | CWR, &[], 0);
        s.handle_packet(at(1_600), &p);
        assert!(!echoed(&c.data(&mut s, 1_700, 0, 2, 4)));
        let p = c.packet(ACK, &[], 3);
        s.handle_packet(at(2_300), &p);
        assert!(!echoed(&c.data(&mut s, 2_400, 0, 2, 4)));
        // A mark on the segment that carries CWR starts again.
        assert_eq!(echoed(&c.data(&mut s, 3_000, CWR, 3, 4)), on);
        assert_eq!(echoed(&c.data(&mut s, 3_600, 0, 2, 4)), on);
    }
}

#[test]
fn an_echo_cuts_the_window_once_and_is_answered_with_cwr() {
    for on in [false, true] {
        let mut s = stack_of(ecn_persona(on));
        let (mut c, id) = Client::connect(&mut s, 42_101, 60_000, true);
        let flight = queue(&mut s, id, 60_000);
        assert_eq!(flight.len(), 10);
        assert!(flight.iter().all(|x| x.tos & 3 == 2 && x.flags & CWR == 0));
        let end = flight[9].seq + flight[9].data as u32;
        let next = c.acknowledge(&mut s, 20, end, ACK | ECE);
        if on {
            // Seventy percent of ten, the first of them answering with CWR.
            assert_eq!(next.len(), 7, "{next:?}");
            let answered: Vec<bool> = next.iter().map(|x| x.flags & CWR != 0).collect();
            assert_eq!(answered, [true, false, false, false, false, false, false]);
            // A second echo within the same window of data changes nothing.
            let end = next[0].seq + next[0].data as u32;
            let more = c.acknowledge(&mut s, 30, end, ACK | ECE);
            assert!(more.iter().all(|x| x.flags & CWR == 0));
            assert!(more.len() <= 1, "{more:?}");
        } else {
            assert_eq!(next.len(), 11);
            assert!(next.iter().all(|x| x.flags & CWR == 0));
        }
    }
}

#[test]
fn the_cut_is_taken_from_the_window_before_the_echoing_acknowledgment_grows_it() {
    let mut p = ecn_persona(true);
    p.tcp.connection.window_grows_by_acked = true;
    let mut s = stack_of(p);
    let (mut c, id) = Client::connect(&mut s, 42_104, 60_000, true);
    let flight = queue(&mut s, id, 60_000);
    assert_eq!(flight.len(), 10);
    let end = |v: &[Seg]| v.last().map(|x| x.seq + x.data as u32).expect("a segment");
    // Seven tenths of ten, not of the twenty that the acknowledgment would have made of it.
    let cut = c.acknowledge(&mut s, 20, end(&flight), ACK | ECE);
    assert_eq!(cut.len(), 7, "{cut:?}");
    // One acknowledgment of the whole window adds one segment to it.
    let next = c.acknowledge(&mut s, 40, end(&cut), ACK);
    assert_eq!(next.len(), 8, "{next:?}");
}

#[test]
fn a_new_data_probe_leaves_the_round_trip_being_timed() {
    let mut p = sender();
    p.tcp.connection.tail_loss_probe = true;
    p.tcp.connection.probe_floor_ms = 8;
    p.tcp.connection.rto.sample_handshake = true;
    let mut s = stack_of(p);
    let (mut c, id) = Client::connect(&mut s, 42_105, 60_000, false);
    let flight = queue(&mut s, id, 60_000);
    // The probe for the first flight goes out, then the acknowledgment comes a long time
    // after the data: the round trip it shows is what the next probe waits for.
    let probe = sent(&s.poll(at(150)));
    let end = probe
        .last()
        .map(|x| x.seq + x.data as u32)
        .unwrap_or(flight[9].seq + flight[9].data as u32);
    let next = c.acknowledge(&mut s, 195, end, ACK);
    assert!(!next.is_empty());
    // Sent at 195: with a round trip of some 25 ms the probe leaves some 55 ms later, where
    // one that forgot the sample would leave after 10.
    assert_eq!(probe.len(), 1, "a probe with new data");
    assert!(sent(&s.poll(at(230))).is_empty());
    assert_eq!(sent(&s.poll(at(280))).len(), 1);
}

#[test]
fn retransmitted_data_is_not_marked_capable() {
    for on in [false, true] {
        let mut s = stack_of(ecn_persona(on));
        let (_, id) = Client::connect(&mut s, 42_102, 60_000, true);
        let first = queue(&mut s, id, 100);
        assert_eq!(first[0].tos & 3, 2);
        let again = sent(&s.poll(at(4_000)));
        assert_eq!(again[0].seq, first[0].seq);
        assert_eq!(again[0].tos & 3, if on { 0 } else { 2 });
    }
}

// ---------------------------------------------------------------------------------------------
// Loss and closed windows
// ---------------------------------------------------------------------------------------------

#[test]
fn data_in_flight_is_sent_again_into_a_closed_window() {
    for again in [false, true] {
        let mut p = sender();
        p.tcp.connection.retransmit_into_zero_window = again;
        let mut s = stack_of(p);
        let (mut c, id) = Client::connect(&mut s, 42_200, 60_000, false);
        let flight = queue(&mut s, id, 4_000);
        c.window = 0;
        let first = flight[0].seq;
        assert!(c.acknowledge(&mut s, 10, first, ACK).is_empty());
        let mut sizes = Vec::new();
        for t in [400, 1_000, 2_000, 4_000, 8_000, 16_000] {
            sizes.extend(
                sent(&s.poll(at(t)))
                    .iter()
                    .map(|x| (x.seq == first, x.data)),
            );
        }
        if again {
            assert!(sizes.len() >= 2, "{sizes:?}");
            assert!(
                sizes
                    .iter()
                    .all(|&(head, len)| head && len == flight[0].data)
            );
        } else {
            assert!(sizes.iter().skip(1).all(|&(_, len)| len <= 1), "{sizes:?}");
        }
    }
}

#[test]
fn the_tail_probe_is_not_sent_beyond_a_window_closed_since() {
    let mut p = sender();
    p.tcp.connection.tail_loss_probe = true;
    p.tcp.connection.probe_floor_ms = 8;
    p.tcp.connection.rto.sample_handshake = true;
    let mut s = stack_of(p);
    let (mut c, id) = Client::connect(&mut s, 42_201, 60_000, false);
    let flight = queue(&mut s, id, 4_000);
    assert_eq!(flight.len(), 3);
    // The first segment is taken and the window shuts on the other two.
    c.window = 0;
    let head = flight[1].seq;
    assert!(c.acknowledge(&mut s, 10, head, ACK).is_empty());
    for t in [30, 60, 120] {
        let out = sent(&s.poll(at(t)));
        assert!(out.iter().all(|x| x.seq == head || x.data <= 1), "{out:?}");
    }
}

#[test]
fn an_echo_from_before_the_retransmission_ends_the_recovery() {
    for (undo, stale, hole_sent) in [
        (false, true, true),
        (true, true, false),
        // The echo of the retransmission itself: the loss was real.
        (true, false, true),
    ] {
        let mut p = sender();
        p.tcp.connection.sack_recovery = false;
        p.tcp.connection.undo_spurious_recovery = undo;
        let mut s = stack_of(p);
        let (mut c, id) = Client::connect(&mut s, 42_201, 60_000, false);
        let flight = queue(&mut s, id, 30_000);
        let (first, mss) = (flight[0].seq, flight[0].data as u32);
        let mut again = None;
        // Time moves on between the flight and the retransmission, and with it the clock.
        for t in 0..3 {
            let out = c.acknowledge(&mut s, 200 + t, first, ACK);
            again = again.or_else(|| out.iter().find(|x| x.seq == first).cloned());
        }
        let again = again.expect("fast retransmission");
        if !stale {
            c.echo = again.options.timestamp.expect("timestamp").0;
        }
        let out = c.acknowledge(&mut s, 250, first + 3 * mss, ACK);
        assert_eq!(
            out.iter().any(|x| x.seq == first + 3 * mss),
            hole_sent,
            "undo {undo}, stale {stale}: {out:?}"
        );
    }
}

#[test]
fn the_window_grows_by_what_is_acknowledged_when_the_persona_says_so() {
    for by_acked in [false, true] {
        let mut p = sender();
        p.tcp.connection.window_grows_by_acked = by_acked;
        let mut s = stack_of(p);
        let (mut c, id) = Client::connect(&mut s, 42_202, 60_000, false);
        let flight = queue(&mut s, id, 60_000);
        assert_eq!(flight.len(), 10);
        let end = flight[9].seq + flight[9].data as u32;
        // One acknowledgment of ten segments.
        let next = c.acknowledge(&mut s, 20, end, ACK);
        assert_eq!(next.len(), if by_acked { 20 } else { 11 });
    }
}

#[test]
fn a_full_segment_kept_out_of_order_opens_the_window_as_one_in_order_does() {
    let mut p = alpha();
    p.tcp.connection.window_growth = Some(WindowGrowth {
        per_segment: 2,
        ceiling: 60_000,
        capacity: 65_535,
        min_segment: 1_000,
        quick_ack: true,
    });
    let mut s = stack_of(p);
    let (mut c, _) = Client::connect(&mut s, 42_204, 60_000, false);
    let window = |v: &[Seg]| v.last().expect("an acknowledgment").window;
    let before = window(&c.data(&mut s, 10, 0, 0, 100));
    // A segment after a hole.
    let next = c.seq;
    c.seq = next + 1_400;
    let after = window(&c.data(&mut s, 700, 0, 0, 1_400));
    assert_eq!(u32::from(after), u32::from(before) + 2_800);
}

#[test]
fn a_segment_that_straddles_the_window_is_taken_whole_when_the_persona_says_so() {
    for whole in [false, true] {
        let mut p = alpha();
        p.tcp.connection.accept_straddling_window = whole;
        let mut s = stack_of(p);
        let (mut c, id) = Client::connect(&mut s, 42_203, 60_000, false);
        let first = c.seq;
        // The window the stack offers, from where the stream stands.
        let window = c.data(&mut s, 10, 0, 0, 100).last().expect("ack").window;
        let next = c.seq;
        // A segment that ends 100 bytes past the window, then all that comes before it.
        c.seq = next + u32::from(window) - 100;
        let p = c.packet(ACK, &[1; 200], 0);
        s.handle_packet(at(600), &p);
        c.seq = next;
        let mut left = usize::from(window) - 100;
        while left > 0 {
            let n = left.min(1_000);
            c.data(&mut s, 700, 0, 0, n);
            left -= n;
        }
        let mut buf = vec![0; 100_000];
        let read = s.recv(id, &mut buf).expect("read");
        let want = c.seq - first + if whole { 200 } else { 100 };
        assert_eq!(read, want as usize, "window {window}, whole {whole}");
    }
}

// ---------------------------------------------------------------------------------------------
// Protocols and ICMP
// ---------------------------------------------------------------------------------------------

#[test]
fn protocols_the_system_takes_in_silence_draw_no_error() {
    let mut p = alpha();
    p.icmp.silent_protocols = vec![2, 136];
    let mut s = stack_of(p);
    for (protocol, answered) in [(2, false), (136, false), (253, true), (47, true)] {
        let a = s.handle_packet(at(0), &ip_packet(protocol, 0, &[0x45; 40]));
        assert_eq!(a.transmit.len(), usize::from(answered), "{protocol}");
    }
}

/// A connection waiting for its handshake: the SYN-ACK and the client.
fn half_open(s: &mut Stack) -> (Vec<u8>, Client) {
    let syn = segment(
        (43_000, OPEN_TCP),
        77,
        0,
        SYN,
        64_240,
        &[2, 4, 5, 180],
        &[],
        0,
    );
    let sa = s.handle_packet(at(0), &syn).transmit.remove(0);
    let seg = sent(&Actions {
        transmit: vec![sa.clone()],
        events: Vec::new(),
        app: Vec::new(),
        next_poll: None,
    })
    .remove(0);
    let c = Client {
        port: 43_000,
        seq: 78,
        ack: seg.seq.wrapping_add(1),
        window: 60_000,
        ts: 1,
        echo: 0,
    };
    (sa.to_vec(), c)
}

#[test]
fn an_error_about_the_syn_ack_removes_the_half_open_connection() {
    // (type, code, quoted sequence offset, gone)
    for (kind, code, offset, gone) in [
        (3u8, 1u8, 0u32, true),
        (11, 0, 0, true),
        (3, 3, 0, false),
        (3, 1, 9, false),
    ] {
        let mut p = alpha();
        p.tcp.connection.half_open_icmp_aborts = vec![[3, 1], [11, 0]];
        let mut s = stack_of(p);
        let (synack, c) = half_open(&mut s);
        let mut quoted = synack[..28].to_vec();
        let seq = u32::from_be_bytes(quoted[24..28].try_into().unwrap()).wrapping_add(offset);
        quoted[24..28].copy_from_slice(&seq.to_be_bytes());
        let error = icmp::build(kind, code, [0; 4], &quoted);
        s.handle_packet(at(1), &ip_packet(1, 0, &error));
        assert_eq!(s.connection_count(), usize::from(!gone), "{kind}/{code}");
        let out = sent(&s.handle_packet(at(2), &c.packet(PSH | ACK, b"late", 0)));
        assert_eq!(flags_of(&out).contains(&RST), gone, "{out:?}");
    }
}

#[test]
fn options_of_an_ipv4_header_are_processed() {
    let echo = |options: &[u8]| {
        let message = icmp::build(8, 0, [0, 1, 0, 1], b"options");
        let mut packet = ip_packet(1, 0, &message);
        packet.splice(20..20, options.iter().copied());
        packet[0] = 0x45 + (options.len() / 4) as u8;
        let total = packet.len() as u16;
        packet[2..4].copy_from_slice(&total.to_be_bytes());
        packet[10..12].copy_from_slice(&[0, 0]);
        let header = 20 + options.len();
        let sum = rsh_netstack::wire::checksum::checksum(&packet[..header]);
        packet[10..12].copy_from_slice(&sum.to_be_bytes());
        packet
    };
    // Type of the reply and the byte it points at.
    let reply = |s: &mut Stack, options: &[u8]| {
        let a = s.handle_packet(at(0), &echo(options));
        a.transmit.first().map(|p| {
            let message = ipv4::parse(p).unwrap().payload.to_vec();
            (message[0], message[4])
        })
    };
    let routed = [131, 7, 4, 10, 1, 2, 3, 0];
    let short = [7, 2, 4, 0, 0, 0, 0, 0];
    for on in [false, true] {
        let mut p = alpha();
        p.ip.drop_source_routed = on;
        p.ip.report_bad_options = on;
        let mut s = stack_of(p);
        assert_eq!(reply(&mut s, &routed), (!on).then_some((0, 0)));
        assert_eq!(
            reply(&mut s, &short),
            Some(if on { (12, 21) } else { (0, 0) })
        );
        assert_eq!(reply(&mut s, &[1, 1, 1, 1]), Some((0, 0)));
    }
}

// ---------------------------------------------------------------------------------------------
// IPv6 headers
// ---------------------------------------------------------------------------------------------

fn stack6(change: impl FnOnce(&mut Ipv6Behaviour)) -> Stack {
    let mut p = alpha();
    let mut v6: Ipv6Behaviour = serde_yaml_ng::with::singleton_map_recursive::deserialize(
        serde_yaml_ng::Deserializer::from_str(include_str!("fixtures/illustrative-ipv6.yaml")),
    )
    .expect("fixture");
    change(&mut v6);
    p.ipv6 = Some(v6);
    p.validate().expect("valid");
    let env: std::sync::Arc<dyn rsh_base::Env> = common::env(1);
    Stack::new(
        rsh_netstack::StackConfig {
            hosts: vec![rsh_netstack::HostConfig {
                address: DECOY6.into(),
                persona: std::sync::Arc::new(p),
                surface: common::surface(),
                uptime_at_origin: Duration::from_secs(1000),
            }],
            limits: StackLimits::default(),
        },
        env,
    )
    .expect("stack")
}

/// An echo request behind the extension header `header`, whose bytes after the first two
/// are `body`; the reply's type, code and pointer.
fn behind(s: &mut Stack, header: u8, body: &[u8]) -> Option<(u8, u8, u32)> {
    let echo = icmp6::build(PEER6, DECOY6, 128, 0, [0, 1, 0, 1], b"behind");
    let mut b = body.to_vec();
    while !(b.len() + 2).is_multiple_of(8) {
        b.push(0);
    }
    let mut payload = vec![58, ((b.len() + 2) / 8 - 1) as u8];
    payload.extend_from_slice(&b);
    payload.extend_from_slice(&echo);
    let packet = ipv6::build(
        &ipv6::Ipv6Out {
            traffic_class: 0,
            flow_label: 0,
            next_header: header,
            hop_limit: 64,
            src: PEER6,
            dst: DECOY6,
        },
        &payload,
    );
    let a = s.handle_packet(at(0), &packet);
    a.transmit.first().map(|p| {
        let m = ipv6::parse(p).unwrap().payload;
        (m[0], m[1], u32::from_be_bytes([m[4], m[5], m[6], m[7]]))
    })
}

fn answered(r: Option<(u8, u8, u32)>) -> bool {
    r.is_some_and(|r| r.0 == 129)
}

#[test]
fn routing_headers_and_unprocessed_headers_follow_the_persona() {
    let mut s = stack6(|v6| {
        v6.silent_routing_types = Some(vec![2, 3, 4]);
        v6.unprocessed_headers = vec![51];
        v6.silent_next_headers = vec![136];
    });
    let routing = |kind: u8| [kind, 1, 0, 0, 0, 0];
    // Reported types: the pointer names the type, byte 2 of the routing header.
    assert_eq!(behind(&mut s, 43, &routing(0)), Some((4, 0, 42)));
    assert_eq!(behind(&mut s, 43, &routing(253)), Some((4, 0, 42)));
    assert_eq!(behind(&mut s, 43, &routing(3)), None);
    // Without a segment left there is nothing to route.
    assert!(answered(behind(&mut s, 43, &[0, 0, 0, 0, 0, 0])));
    // A header the system does not know is an unknown next header, named at byte 6.
    assert_eq!(behind(&mut s, 51, &[0; 6]), Some((4, 1, 6)));
    assert_eq!(behind(&mut s, 136, &[0; 6]), None);

    let mut silent = stack6(|_| {});
    assert_eq!(behind(&mut silent, 43, &routing(0)), None);
    assert!(answered(behind(&mut silent, 51, &[0; 6])), "AH is walked");
}

#[test]
fn the_options_of_an_extension_header_are_limited_as_the_persona_says() {
    let limits = Ipv6OptionSpec {
        recognised: Vec::new(),
        max_padding: Some(7),
        zero_padding: true,
        max_options: Some(8),
        report_small_jumbo: true,
    };
    let unknown = |n: usize| [0x3e, 0].repeat(n);
    for limited in [false, true] {
        let spec = if limited {
            limits.clone()
        } else {
            Ipv6OptionSpec::default()
        };
        let mut s = stack6(|v6| v6.options = Some(spec));
        for (body, kept) in [
            // PadN of seven and of eight bytes, then a PadN with a set byte.
            (&[1u8, 5, 0, 0, 0, 0, 0, 0x3e, 0][..], true),
            (&[1, 6, 0, 0, 0, 0, 0, 0, 0x3e, 0], false),
            (&[1, 4, 1, 2, 3, 4], false),
            (&unknown(8), true),
            (&unknown(9), false),
        ] {
            for header in [0, 60] {
                assert_eq!(
                    answered(behind(&mut s, header, body)),
                    kept || !limited,
                    "{body:?} in {header}, limited {limited}"
                );
            }
        }
        // A Jumbo Payload option that says 40.
        let jumbo = behind(&mut s, 0, &[0xc2, 4, 0, 0, 0, 40]);
        let expected = if limited { (4, 0, 44) } else { (4, 2, 42) };
        assert_eq!(jumbo, Some(expected));
    }
}
