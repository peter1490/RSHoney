//! Property tests: arbitrary transcripts round-trip through synthesised PCAPNG and back;
//! arbitrary raw packets and secrets are written losslessly; hostile manifest input never
//! panics.

mod common;

use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use common::*;
use proptest::prelude::*;
use rsh_base::ConnInfo;
use rsh_recorder::pcapng::{
    InterfaceDesc, LINKTYPE_RAW, PacketDirection, PacketRecord, PcapngBuffer,
    SECRETS_TYPE_TLS_KEY_LOG,
};
use rsh_recorder::synth::{MergeByTime, TcpSeeds, TcpSynth};
use rsh_recorder::*;

fn stamp(ms: u64) -> Stamp {
    Stamp {
        mono: Duration::from_millis(ms),
        wall: WallTime::from_unix_nanos(1_767_225_600_000_000_000 + ms * 1_000_000),
    }
}

#[derive(Debug, Clone, Copy)]
enum Ending {
    None,
    BothFin,
    LocalFin,
    PeerReset,
    Timeout,
    OpenAtFinish,
    Dropped,
}

fn ending() -> impl Strategy<Value = Ending> {
    prop_oneof![
        Just(Ending::None),
        Just(Ending::BothFin),
        Just(Ending::LocalFin),
        Just(Ending::PeerReset),
        Just(Ending::Timeout),
        Just(Ending::OpenAtFinish),
        Just(Ending::Dropped),
    ]
}

fn addr(v6: bool, n: u8, port: u16) -> SocketAddr {
    if v6 {
        SocketAddr::new(format!("2001:db8::{n:x}").parse().unwrap(), port)
    } else {
        SocketAddr::new(std::net::Ipv4Addr::new(192, 0, 2, n).into(), port)
    }
}

fn synth_to_pcapng(ts: &[&Transcript], cfg: &SynthesisConfig, seeds: &[TcpSeeds]) -> Vec<u8> {
    let mut buf = PcapngBuffer::new();
    buf.section_header("props", None).unwrap();
    buf.interface(&InterfaceDesc {
        link_type: LINKTYPE_RAW,
        snaplen: 0,
        name: "s".into(),
        description: None,
    })
    .unwrap();
    let sources: Vec<TcpSynth<'_>> = ts
        .iter()
        .zip(seeds)
        .map(|(t, s)| TcpSynth::new(t, cfg, *s))
        .collect();
    for p in MergeByTime::new(sources) {
        buf.packet(&PacketRecord {
            interface: 0,
            ts_unix_nanos: p.mono.as_nanos() as u64,
            data: &p.data,
            original_len: p.data.len() as u32,
            direction: match p.dir {
                Direction::Inbound => PacketDirection::Inbound,
                Direction::Outbound => PacketDirection::Outbound,
            },
            comment: p.comment.as_deref(),
        })
        .unwrap();
    }
    buf.take()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(96))]

    /// Transcript → synthesised capture → independent parser → reassembly gives back exactly
    /// the recorded bytes, with continuous sequence numbers, valid checksums, MSS-bounded
    /// segments, and FIN/RST as the transcript says.
    #[test]
    fn transcript_round_trips_through_capture(
        chunks in prop::collection::vec(
            (any::<bool>(), prop::collection::vec(any::<u8>(), 0..3000), 0u64..50), 0..12),
        end in ending(),
        v6 in any::<bool>(),
        decoy_initiates in any::<bool>(),
        seed in any::<[u8; 12]>(),
        mss in 1u16..1500,
        ack_every in 1u32..4,
        second_stream in any::<bool>(),
    ) {
        let mut conn = ConnInfo::for_test();
        conn.peer = addr(v6, 57, 40000);
        conn.local = addr(v6, 20, 443);
        let mut spec = StreamSpec::wire(conn.clone());
        if decoy_initiates {
            spec.initiator = Initiator::Decoy;
        }
        let mut t = Transcript::new(StreamId(0), spec, stamp(0));
        let mut ms = 0;
        for (inbound, data, delay) in &chunks {
            ms += delay;
            let dir = if *inbound { Direction::Inbound } else { Direction::Outbound };
            t.push_data(dir, stamp(ms), Bytes::from(data.clone()));
        }
        ms += 1;
        match end {
            Ending::None => {}
            Ending::BothFin => {
                t.items.push(TranscriptItem::Fin { dir: Direction::Inbound, at: stamp(ms) });
                t.items.push(TranscriptItem::Fin { dir: Direction::Outbound, at: stamp(ms + 1) });
            }
            Ending::LocalFin => {
                t.items.push(TranscriptItem::Fin { dir: Direction::Outbound, at: stamp(ms) })
            }
            Ending::PeerReset => t.items.push(TranscriptItem::End {
                at: stamp(ms), kind: TerminationKind::PeerReset, detail: None }),
            Ending::Timeout => t.items.push(TranscriptItem::End {
                at: stamp(ms), kind: TerminationKind::Timeout, detail: Some("idle".into()) }),
            Ending::OpenAtFinish => t.items.push(TranscriptItem::End {
                at: stamp(ms), kind: TerminationKind::OpenAtFinish, detail: None }),
            Ending::Dropped => t.items.push(TranscriptItem::End {
                at: stamp(ms), kind: TerminationKind::Dropped, detail: None }),
        }
        // An unrelated, interleaved conversation must not disturb the first.
        let mut other_conn = conn.clone();
        other_conn.peer = addr(v6, 99, 41000);
        let mut t2 = Transcript::new(StreamId(1), StreamSpec::wire(other_conn.clone()), stamp(1));
        t2.push_data(Direction::Inbound, stamp(2), Bytes::from_static(b"other"));
        t2.items.push(TranscriptItem::Fin { dir: Direction::Inbound, at: stamp(3) });

        let cfg = SynthesisConfig {
            mss_ipv4: mss,
            mss_ipv6: mss,
            ack_every_segments: ack_every,
            ..SynthesisConfig::default()
        };
        let mut seeds = vec![TcpSeeds::from_bytes(seed)];
        let mut list: Vec<&Transcript> = vec![&t];
        if second_stream {
            seeds.push(TcpSeeds::from_bytes([seed[3]; 12]));
            list.push(&t2);
        }
        let bytes = synth_to_pcapng(&list, &cfg, &seeds);
        let cap = parse_pcapng(&bytes);
        let convs = tcp_conversations(&cap);
        prop_assert_eq!(convs.len(), list.len());
        let key = if decoy_initiates { (conn.local, conn.peer) } else { (conn.peer, conn.local) };
        let c = convs.get(&key).unwrap();
        let (c2s_dir, s2c_dir) = if decoy_initiates {
            (Direction::Outbound, Direction::Inbound)
        } else {
            (Direction::Inbound, Direction::Outbound)
        };
        prop_assert_eq!(&c.c2s, &t.recorded_bytes(c2s_dir));
        prop_assert_eq!(&c.s2c, &t.recorded_bytes(s2c_dir));
        prop_assert!(c.holes.is_empty(), "holes {:?}", c.holes);
        prop_assert!(c.max_segment <= usize::from(mss));
        // Ends.
        let (peer_fin, decoy_fin) = if decoy_initiates {
            (c.fin_from_server, c.fin_from_client)
        } else {
            (c.fin_from_client, c.fin_from_server)
        };
        let (peer_rst, decoy_rst) = if decoy_initiates {
            (c.rst_from_server, c.rst_from_client)
        } else {
            (c.rst_from_client, c.rst_from_server)
        };
        match end {
            Ending::None | Ending::OpenAtFinish => {
                prop_assert!(!peer_fin && !decoy_fin && !peer_rst && !decoy_rst)
            }
            Ending::BothFin => prop_assert!(peer_fin && decoy_fin && !peer_rst && !decoy_rst),
            Ending::LocalFin => prop_assert!(!peer_fin && decoy_fin),
            Ending::PeerReset => prop_assert!(peer_rst && !decoy_rst),
            Ending::Timeout | Ending::Dropped => prop_assert!(decoy_fin && !decoy_rst),
        }
        if second_stream {
            let o = convs.get(&(other_conn.peer, other_conn.local)).unwrap();
            prop_assert_eq!(&o.c2s, b"other");
        }
    }

    /// Gaps (unrecorded bytes) become sequence holes of exactly their size.
    #[test]
    fn gaps_become_holes_of_their_size(
        before in prop::collection::vec(any::<u8>(), 1..2000),
        gap in 1u64..5_000_000_000,
        seed in any::<[u8; 12]>(),
    ) {
        let mut t = Transcript::new(StreamId(0), StreamSpec::wire(ConnInfo::for_test()), stamp(0));
        t.push_data(Direction::Inbound, stamp(1), Bytes::from(before.clone()));
        t.items.push(TranscriptItem::Truncated { at: stamp(2), reason: "cap".into() });
        t.items.push(TranscriptItem::Gap { dir: Direction::Inbound, len: gap });
        t.items.push(TranscriptItem::Fin { dir: Direction::Inbound, at: stamp(3) });
        let cfg = SynthesisConfig::default();
        let cap = parse_pcapng(&synth_to_pcapng(&[&t], &cfg, &[TcpSeeds::from_bytes(seed)]));
        let c = tcp_conversations(&cap).into_values().next().unwrap();
        prop_assert_eq!(&c.c2s, &before);
        prop_assert_eq!(c.holes.len(), 1);
        let (from_client, exp, found) = c.holes[0];
        prop_assert!(from_client);
        prop_assert_eq!(found.wrapping_sub(exp), (gap & 0xFFFF_FFFF) as u32);
    }

    /// Raw packets, timestamps, comments and secrets are written losslessly.
    #[test]
    fn raw_packets_and_secrets_round_trip(
        packets in prop::collection::vec(
            (prop::collection::vec(any::<u8>(), 0..1600), any::<u64>(), proptest::option::of(".{0,40}")),
            0..20),
        secrets in prop::collection::vec(any::<u8>(), 0..300),
    ) {
        let mut buf = PcapngBuffer::new();
        buf.section_header("props", Some("c")).unwrap();
        buf.decryption_secrets(SECRETS_TYPE_TLS_KEY_LOG, &secrets).unwrap();
        buf.interface(&InterfaceDesc {
            link_type: 1, snaplen: 0, name: "eth".into(), description: Some("d".into()),
        }).unwrap();
        for (data, ts, comment) in &packets {
            buf.packet(&PacketRecord {
                interface: 0,
                ts_unix_nanos: *ts,
                data,
                original_len: data.len() as u32 + 3,
                direction: PacketDirection::Unknown,
                comment: comment.as_deref(),
            }).unwrap();
        }
        let mut rem: &[u8] = &buf.take();
        // Parse without the timestamp-order assertion (timestamps are arbitrary here).
        let mut got = Vec::new();
        let mut got_secrets = None;
        while !rem.is_empty() {
            let (next, block) = pcap_parser::pcapng::parse_block_le(rem).unwrap();
            match block {
                pcap_parser::pcapng::Block::EnhancedPacket(e) => {
                    let comment = e.options.iter().find(|o| o.code.0 == 1)
                        .map(|o| String::from_utf8(o.as_bytes().unwrap().to_vec()).unwrap());
                    got.push((e.data[..e.caplen as usize].to_vec(),
                              (u64::from(e.ts_high) << 32) | u64::from(e.ts_low),
                              comment, e.origlen));
                }
                pcap_parser::pcapng::Block::DecryptionSecrets(d) => {
                    got_secrets = Some(d.data[..d.secrets_len as usize].to_vec());
                }
                _ => {}
            }
            rem = next;
        }
        prop_assert_eq!(got_secrets, Some(secrets));
        prop_assert_eq!(got.len(), packets.len());
        for ((d, ts, c, orig), (pd, pts, pc)) in got.iter().zip(&packets) {
            prop_assert_eq!(d, pd);
            prop_assert_eq!(ts, pts);
            prop_assert_eq!(c, pc);
            prop_assert_eq!(*orig as usize, pd.len() + 3);
        }
    }

    /// Hostile manifest input never panics.
    #[test]
    fn verify_never_panics_on_arbitrary_bytes(bytes in prop::collection::vec(any::<u8>(), 0..2000)) {
        let key = ManifestSigner::from_seed([1u8; 32], "k").trusted_key();
        let _ = verify_manifest_json(&bytes, &[key]);
    }

    /// Hostile JSON with a plausible seal never panics and never verifies.
    #[test]
    fn verify_rejects_arbitrary_sealed_objects(
        sig in "[0-9a-f]{0,140}", pk in "[0-9a-fA-F]{0,70}", extra in ".{0,30}",
    ) {
        let key = ManifestSigner::from_seed([1u8; 32], "k").trusted_key();
        let doc = serde_json::json!({
            "format": "rshoney.recorder.session-manifest/1",
            "x": extra,
            "seal": {"algorithm": "ed25519", "key_id": "k", "public_key": pk, "signature": sig},
        });
        prop_assert!(verify_manifest_json(&serde_json::to_vec(&doc).unwrap(), &[key]).is_err());
    }
}

#[test]
fn canonical_form_is_idempotent() {
    let v = serde_json::json!({"b": [1, {"z": "é", "a": null}], "a": -5, "\u{1F600}": true});
    let once = rsh_recorder::manifest::canonical_json(&v).unwrap();
    let back: serde_json::Value = serde_json::from_slice(&once).unwrap();
    let twice = rsh_recorder::manifest::canonical_json(&back).unwrap();
    assert_eq!(once, twice);
}
