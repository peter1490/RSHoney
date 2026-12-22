//! JA4SSH, JA4L/JA4LS, JA4D and JA4N on hand-built traffic, with the expected values worked
//! out from the definitions of each method (only the JA4D Windows value and the JA4N form are
//! published examples).
#![cfg(feature = "ja4plus")]

use proptest::prelude::*;
use rsh_fingerprint::ja4plus::{
    DhcpMessage, Ja4Ssh, Ja4SshConfig, ja4d, ja4l, ja4n, ja4ssh, poll_seconds,
};
use rsh_fingerprint::tcp::{self, TcpPacket, flags};
use rsh_fingerprint::trace::TimedPacket;
use rsh_fingerprint::{FingerprintKind, Material, Registry};

const CLIENT: u16 = 40_000;

/// One IPv4 TCP packet between `CLIENT` and the server port, with chosen flags and TTL.
#[derive(Clone, Copy)]
struct Segment<'a> {
    from_client: bool,
    flags: u16,
    seq: u32,
    ack: u32,
    ttl: u8,
    payload: &'a [u8],
}

fn packet(port: u16, s: Segment<'_>) -> Vec<u8> {
    let mut p = tcp::build_ipv4_tcp(s.ttl, true, 0, s.flags, s.seq, s.ack, 1000, &[], s.payload);
    let (src, dst) = if s.from_client {
        (CLIENT, port)
    } else {
        (port, CLIENT)
    };
    p[20..22].copy_from_slice(&src.to_be_bytes());
    p[22..24].copy_from_slice(&dst.to_be_bytes());
    p
}

fn data(from_client: bool, payload: &[u8]) -> Segment<'_> {
    Segment {
        from_client,
        flags: flags::PSH | flags::ACK,
        seq: 1,
        ack: 1,
        ttl: 64,
        payload,
    }
}

fn pure_ack(from_client: bool) -> Segment<'static> {
    Segment {
        flags: flags::ACK,
        payload: &[],
        ..data(from_client, &[])
    }
}

fn handshake() -> [Segment<'static>; 3] {
    let syn = Segment {
        from_client: true,
        flags: flags::SYN,
        seq: 100,
        ack: 0,
        ttl: 128,
        payload: &[],
    };
    let syn_ack = Segment {
        from_client: false,
        flags: flags::SYN | flags::ACK,
        seq: 900,
        ack: 101,
        ttl: 64,
        ..syn
    };
    let ack = Segment {
        flags: flags::ACK,
        seq: 101,
        ack: 901,
        ..syn
    };
    [syn, syn_ack, ack]
}

fn parsed(port: u16, segments: &[Segment<'_>]) -> Vec<TcpPacket> {
    segments
        .iter()
        .map(|s| tcp::parse_packet(&packet(port, *s)).expect("packet"))
        .collect()
}

fn timed(port: u16, segments: &[(u64, Segment<'_>)]) -> Vec<TimedPacket> {
    segments
        .iter()
        .map(|(ms, s)| TimedPacket {
            time_ns: ms * 1_000_000,
            bytes: packet(port, *s),
        })
        .collect()
}

#[test]
fn ja4ssh_counts_each_window_and_what_is_left_at_the_end() {
    let banner = b"SSH-2.0-OpenSSH_9.6\r\n";
    let (short, long) = ([0u8; 36], [0u8; 52]);
    let mut s: Vec<Segment<'_>> = handshake().to_vec();
    s.push(data(true, banner));
    s.push(data(false, banner));
    // 99 more from each side: 100 and 100, a whole window of 200. Every other server
    // packet is acknowledged by the client, three client packets by the server.
    for i in 0..99 {
        s.push(data(true, &short));
        s.push(data(false, if i < 60 { &long } else { &short }));
        if i % 2 == 0 && i < 98 {
            s.push(pure_ack(true));
        }
        if i < 3 {
            s.push(pure_ack(false));
        }
    }
    // A second window that the FIN cuts short: client lengths 16 and 48 tie.
    let (a, b) = ([0u8; 48], [0u8; 16]);
    s.extend([data(true, &a), data(true, &b), data(false, &a)]);
    s.push(Segment {
        flags: flags::FIN | flags::ACK,
        ..pure_ack(true)
    });
    let out = ja4ssh(&parsed(22, &s), Ja4SshConfig::default());
    // Client ACKs: the handshake's and 49 of the loop.
    assert_eq!(out, ["c36s52_c100s100_c50s3", "c16s48_c2s1_c0s0"]);
}

#[test]
fn ja4ssh_takes_the_server_port_from_the_handshake() {
    let banner = b"SSH-2.0-x\r\n";
    let mut s: Vec<(u64, Segment<'_>)> = handshake().map(|x| (0, x)).to_vec();
    s.extend([(1, data(true, banner)), (2, data(false, banner))]);
    let trace = timed(2222, &s);
    let got = Registry::default().fingerprints(&Material::PacketTrace {
        packets: trace,
        server_port: None,
    });
    let f = got
        .iter()
        .find(|f| f.kind == FingerprintKind::Ja4ssh)
        .expect("ja4ssh");
    assert_eq!(f.value, "c11s11_c1s1_c1s0");
    assert_eq!(f.detail("server_port"), Some(&2222.into()));
    assert_eq!(f.detail("complete"), Some(&false.into()));
    // Not SSH: no JA4SSH.
    s[3].1.payload = b"GET / HTTP/1.1\r\n";
    let got = Registry::default().fingerprints(&Material::PacketTrace {
        packets: timed(22, &s),
        server_port: None,
    });
    assert!(got.iter().all(|f| f.kind != FingerprintKind::Ja4ssh));
    let mut state = Ja4Ssh::new(Ja4SshConfig::default());
    // Another connection's packet is not counted.
    for p in parsed(2222, &[data(true, b"x")]) {
        assert!(state.push(&p).is_none());
    }
    assert_eq!(state.packets(), 0);
}

#[test]
fn ja4l_halves_the_handshake_and_first_exchange_times() {
    let [syn, syn_ack, ack] = handshake();
    let mut s = vec![
        (0, syn),
        (10, syn_ack),
        (25, ack),
        (26, data(true, b"\x16\x03\x01")),
        (40, data(false, b"\x16\x03\x03")),
        (50, data(true, b"\x14\x03\x03")),
    ];
    let l = ja4l(&timed(443, &s)).expect("complete");
    assert_eq!(
        (l.ja4l.as_str(), l.ja4ls.as_str()),
        ("7500_128_5000", "5000_64_7000")
    );
    // (50-40)/(25-10) and (40-26)/(10-0).
    assert_eq!((l.ja4l_delta, l.ja4ls_delta), (Some(0.7), Some(1.4)));
    assert_eq!(l.transport, "tcp");
    // Nothing before the client's second flight...
    assert!(ja4l(&timed(443, &s[..5])).is_none());
    // ...unless the server answers in HTTP.
    s[4].1 = data(false, b"HTTP/1.1 200 OK\r\n");
    let l = ja4l(&timed(80, &s[..5])).expect("http");
    assert_eq!(
        (l.ja4l.as_str(), l.ja4ls.as_str()),
        ("7500_128_tcp", "5000_64_tcp")
    );
    // A retransmitted SYN keeps the first time and gives the last TTL.
    let again = Segment { ttl: 127, ..syn };
    s.insert(1, (3, again));
    let l = ja4l(&timed(80, &s)).expect("retransmission");
    assert_eq!(
        (l.ja4l.as_str(), l.ja4ls.as_str()),
        ("7500_127_tcp", "5000_64_tcp")
    );
}

/// An IPv4 UDP datagram carrying a QUIC long header of `kind` (0 Initial, 2 Handshake).
fn quic(ms: u64, from_client: bool, kind: u8, ttl: u8) -> TimedPacket {
    let payload = [0xc0 | (kind << 4), 0, 0, 0, 1, 0, 0];
    let total = 20 + 8 + payload.len();
    let mut p = vec![0x45, 0];
    p.extend_from_slice(&(total as u16).to_be_bytes());
    p.extend_from_slice(&[0, 0, 0x40, 0, ttl, 17, 0, 0]);
    p.extend_from_slice(&[192, 0, 2, 1, 198, 51, 100, 2]);
    let (src, dst) = if from_client {
        (CLIENT, 443u16)
    } else {
        (443, CLIENT)
    };
    p.extend_from_slice(&src.to_be_bytes());
    p.extend_from_slice(&dst.to_be_bytes());
    p.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    p.extend_from_slice(&[0, 0]);
    p.extend_from_slice(&payload);
    TimedPacket {
        time_ns: ms * 1_000_000,
        bytes: p,
    }
}

#[test]
fn ja4l_of_quic_uses_initial_and_handshake_packets() {
    let trace = [
        quic(0, true, 0, 57),
        quic(8, false, 0, 50),
        quic(9, false, 2, 50),
        quic(10, true, 0, 57),
        quic(15, true, 2, 57),
    ];
    let l = ja4l(&trace).expect("quic");
    assert_eq!(
        (l.ja4l.as_str(), l.ja4ls.as_str()),
        ("3000_57_quic", "4000_50_quic")
    );
    assert!(ja4l(&trace[..4]).is_none());
}

/// A DHCPv4 message with `options` in the options field.
fn dhcp(options: &[(u8, &[u8])]) -> Vec<u8> {
    let mut m = vec![0u8; 236];
    m[0] = 1;
    m.extend_from_slice(&[99, 130, 83, 99]);
    for (code, data) in options {
        m.push(*code);
        m.push(data.len() as u8);
        m.extend_from_slice(data);
    }
    m.push(255);
    m
}

fn ja4d_of(bytes: &[u8]) -> String {
    ja4d(&DhcpMessage::parse(bytes).expect("parses"))
}

#[test]
fn ja4d_of_a_discover_and_of_a_request() {
    // FoxIO's published Windows 11 value: a discover with options 53, 61, 50, 12, 60, 55.
    let windows = dhcp(&[
        (53, &[1]),
        (61, &[1, 2, 3, 4, 5, 6, 7]),
        (50, &[192, 0, 2, 10]),
        (12, b"host"),
        (60, b"MSFT 5.0"),
        (
            55,
            &[1, 3, 6, 15, 31, 33, 43, 44, 46, 47, 119, 121, 249, 252],
        ),
    ]);
    assert_eq!(
        ja4d_of(&windows),
        "disco0000in_61-12-60-55_1-3-6-15-31-33-43-44-46-47-119-121-249-252"
    );
    let request = dhcp(&[(53, &[3]), (57, &[5, 220]), (81, &[0, 0, 0, b'a'])]);
    assert_eq!(ja4d_of(&request), "reqst1500nd_57_00");
    assert_eq!(
        ja4d_of(&dhcp(&[(53, &[99]), (57, &[0xff, 0xff])])),
        "000999999nn_57_00"
    );
    assert_eq!(ja4d_of(&dhcp(&[])), "000000000nn_00_00");
    // Options that continue in `file` then `sname` (option overload).
    let mut over = dhcp(&[(53, &[1]), (52, &[3])]);
    over[108..111].copy_from_slice(&[12, 1, b'f']);
    over[44..47].copy_from_slice(&[60, 1, b's']);
    assert_eq!(ja4d_of(&over), "disco0000nn_52-12-60_00");
    // An option that runs past the end is reported; no cookie, no DHCP.
    let mut cut = dhcp(&[(53, &[1])]);
    cut.truncate(cut.len() - 1);
    cut.extend_from_slice(&[12, 9, b'x']);
    assert!(DhcpMessage::parse(&cut).expect("parses").truncated);
    assert!(DhcpMessage::parse(&windows[..239]).is_err());
    let mut no_cookie = windows.clone();
    no_cookie[236] = 0;
    assert!(DhcpMessage::parse(&no_cookie).is_err());
}

#[allow(clippy::too_many_arguments)]
fn ntp(
    first: u8,
    stratum: u8,
    poll: i8,
    precision: u8,
    root: (u32, u32),
    id: [u8; 4],
    times: [u64; 4],
) -> Vec<u8> {
    let mut p = vec![first, stratum, poll as u8, precision];
    p.extend_from_slice(&root.0.to_be_bytes());
    p.extend_from_slice(&root.1.to_be_bytes());
    p.extend_from_slice(&id);
    for t in times {
        p.extend_from_slice(&t.to_be_bytes());
    }
    p
}

#[test]
fn ja4n_of_a_server_answer_and_of_a_bare_request() {
    const NOW: i64 = 1_800_000_000;
    // NTP era 0 starts 2 208 988 800 s before the Unix epoch.
    let at = |unix: i64| ((unix + 2_208_988_800) as u64) << 32;
    // The documented form: version 4 client, stratum set, poll 10, everything recent.
    let answer = ntp(
        0x23,
        2,
        10,
        231,
        (0x500, 0x100),
        [192, 0, 2, 1],
        [at(NOW); 4],
    );
    assert_eq!(
        ja4n(&answer, NOW).expect("ntp"),
        "c4-0-1-10-25-22_1111_addr_1024"
    );
    // Server mode, leap 3, a reference clock name, a negative poll; one second of root
    // delay; one timestamp absent, one 31 days old, one 29 days old.
    let day = 86_400;
    let server = ntp(
        0xdc,
        1,
        -4,
        236,
        (0x1_0000, 0),
        *b"GPS\0",
        [0, at(NOW - 31 * day), at(NOW - 29 * day), at(NOW)],
    );
    assert_eq!(
        ja4n(&server, NOW).expect("ntp"),
        "s3-3-1--4-20-10_0211_GPS0_00625"
    );
    // A bare request: zero refid and timestamps.
    let bare = ntp(0x1b, 0, 0, 0, (0, 0), [0; 4], [0; 4]);
    assert_eq!(
        ja4n(&bare, NOW).expect("ntp"),
        "c3-0-0-0-256-00_0000_0000_1"
    );
    let odd = ntp(0x1b, 1, 0, 0, (0, 0), *b"a b\0", [0; 4]);
    assert!(ja4n(&odd, NOW).expect("ntp").ends_with("_data_1"));
    assert!(ja4n(&bare[..47], NOW).is_err());
    assert_eq!(poll_seconds(1), "2");
    assert_eq!(poll_seconds(-1), "05");
    assert_eq!(poll_seconds(127), "170141183460469231731687303715884105728");
    assert_eq!(poll_seconds(-128).len(), 129);
}

proptest! {
    /// Connections of arbitrary segments, DHCP and NTP bytes: no panic.
    #[test]
    fn arbitrary_connection_material_is_handled(
        segments in proptest::collection::vec(
            (any::<bool>(), 0u16..512, any::<u32>(), any::<u32>(), any::<u8>(), proptest::collection::vec(any::<u8>(), 0..24), any::<u64>()),
            0..40,
        ),
        message in proptest::collection::vec(any::<u8>(), 0..400),
        now in any::<i64>(),
    ) {
        let packets: Vec<TimedPacket> = segments
            .iter()
            .map(|(from_client, flags, seq, ack, ttl, payload, time_ns)| TimedPacket {
                time_ns: *time_ns,
                bytes: packet(22, Segment {
                    from_client: *from_client,
                    flags: *flags,
                    seq: *seq,
                    ack: *ack,
                    ttl: *ttl,
                    payload,
                }),
            })
            .collect();
        let registry = Registry::default();
        let _ = registry.compute_all(&Material::PacketTrace { packets, server_port: Some(22) });
        let mut bytes = dhcp(&[]);
        bytes.truncate(240);
        bytes.extend_from_slice(&message);
        let _ = registry.compute_all(&Material::Dhcp { bytes });
        let _ = ja4n(&message, now);
    }
}
