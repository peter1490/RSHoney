//! Property tests: the journal reader and the validators never panic, and recover exactly
//! the valid prefix of damaged input.

use std::sync::Arc;

use bytes::Bytes;
use proptest::prelude::*;
use rsh_base::TestEnv;
use rsh_bus::spool::codec::{self, SpoolRecord, StopReason};
use rsh_bus::spool::{Journal, SpoolConfig};
use rsh_bus::{Headers, OutboundMessage, subject};

fn arb_record() -> impl Strategy<Value = SpoolRecord> {
    (
        any::<u64>(),
        "[a-z]{1,8}(\\.[a-z0-9]{1,8}){0,3}",
        proptest::collection::vec(("[A-Za-z-]{1,12}", "[ -~]{0,20}"), 0..4),
        proptest::collection::vec(any::<u8>(), 0..300),
    )
        .prop_map(|(ms, subject, headers, payload)| {
            let mut m = OutboundMessage::new(subject, Bytes::from(payload));
            for (k, v) in headers {
                m.headers.append(k, v);
            }
            SpoolRecord {
                enqueued_unix_ms: ms,
                message: m,
            }
        })
}

fn segment(records: &[SpoolRecord]) -> (Vec<u8>, Vec<usize>) {
    let mut buf = codec::segment_header().to_vec();
    let mut ends = Vec::new();
    for r in records {
        buf.extend(codec::encode_record(r).expect("encode"));
        ends.push(buf.len());
    }
    (buf, ends)
}

const MAX: usize = 1 << 16;

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, .. ProptestConfig::default() })]

    #[test]
    fn arbitrary_bytes_never_panic(data in proptest::collection::vec(any::<u8>(), 0..2048)) {
        let p = codec::parse_segment(&data, MAX);
        prop_assert!(p.valid_len as usize <= data.len());
        let _ = codec::decode_body(&data);
        let _ = codec::read_record(&data, MAX);
        // With a valid header in front too.
        let mut with_header = codec::segment_header().to_vec();
        with_header.extend_from_slice(&data);
        let p = codec::parse_segment(&with_header, MAX);
        prop_assert!(p.valid_len as usize <= with_header.len());
        prop_assert!(p.valid_len >= 16);
    }

    #[test]
    fn valid_prefix_then_garbage(
        records in proptest::collection::vec(arb_record(), 0..8),
        garbage in proptest::collection::vec(any::<u8>(), 0..512),
    ) {
        let (mut buf, ends) = segment(&records);
        let clean_len = buf.len();
        buf.extend_from_slice(&garbage);
        let p = codec::parse_segment(&buf, MAX);
        prop_assert!(p.records.len() >= records.len());
        for (got, want) in p.records.iter().zip(&records) {
            prop_assert_eq!(&got.record, want);
        }
        if p.records.len() == records.len() {
            prop_assert_eq!(p.valid_len as usize, clean_len);
        }
        if garbage.is_empty() {
            prop_assert_eq!(p.stop, StopReason::Clean);
        }
        prop_assert_eq!(ends.len(), records.len());
    }

    #[test]
    fn truncation_keeps_whole_records(
        records in proptest::collection::vec(arb_record(), 1..8),
        cut_seed in any::<usize>(),
    ) {
        let (buf, ends) = segment(&records);
        let cut = cut_seed % (buf.len() + 1);
        let p = codec::parse_segment(&buf[..cut], MAX);
        let whole = ends.iter().filter(|&&e| e <= cut).count();
        prop_assert_eq!(p.records.len(), whole);
        for (got, want) in p.records.iter().zip(&records) {
            prop_assert_eq!(&got.record, want);
        }
    }

    #[test]
    fn bit_flip_recovers_prefix(
        records in proptest::collection::vec(arb_record(), 1..8),
        pos_seed in any::<usize>(),
        bit in 0u8..8,
    ) {
        let (mut buf, ends) = segment(&records);
        let body_start = 16;
        let pos = body_start + pos_seed % (buf.len() - body_start);
        buf[pos] ^= 1 << bit;
        let damaged = ends.iter().position(|&e| pos < e).unwrap_or(records.len());
        let p = codec::parse_segment(&buf, MAX);
        prop_assert_eq!(p.records.len(), damaged, "stops at the damaged record");
        for (got, want) in p.records.iter().zip(&records) {
            prop_assert_eq!(&got.record, want);
        }
        prop_assert_ne!(p.stop, StopReason::Clean);
    }

    #[test]
    fn validators_never_panic(s in "\\PC{0,64}", raw in proptest::collection::vec(any::<u8>(), 0..64)) {
        let lossy = String::from_utf8_lossy(&raw).into_owned();
        for text in [&s, &lossy] {
            let _ = subject::validate_subject(text);
            let _ = subject::validate_pattern(text);
            let _ = subject::validate_name(text);
            let _ = subject::validate_key(text);
            let _ = subject::validate_key_pattern(text);
            let _ = subject::subject_matches(text, "a.b.c");
            let _ = subject::patterns_overlap(text, "a.>");
            let mut h = Headers::new();
            h.insert(text.clone(), text.clone());
            let _ = h.validate();
            let _ = rsh_bus::message::sanitize_header_value(text, 32);
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 32, .. ProptestConfig::default() })]

    #[test]
    fn journal_opens_any_segment_file(
        records in proptest::collection::vec(arb_record(), 0..4),
        tail in proptest::collection::vec(any::<u8>(), 0..64),
        cursor in proptest::collection::vec(any::<u8>(), 0..40),
    ) {
        let dir = tempfile::tempdir().expect("tmp");
        let (mut buf, _) = segment(&records);
        buf.extend_from_slice(&tail);
        std::fs::write(dir.path().join("00000000000000000001.seg"), &buf).expect("write");
        std::fs::write(dir.path().join("cursor"), &cursor).expect("write");
        let mut cfg = SpoolConfig::new(dir.path());
        cfg.max_record_bytes = MAX as u32;
        let (mut j, report) = Journal::open(cfg, Arc::new(TestEnv::default())).expect("open");
        prop_assert!(report.pending_records >= records.len() as u64);
        let got = j.read_batch(100, 1 << 20).expect("read");
        for ((_, g), want) in got.iter().zip(&records) {
            prop_assert_eq!(g, want);
        }
    }
}
