//! BER codec: known-answer encodings (X.690 / RFC 3417), round trips, and every tolerated
//! and rejected malformation under the strict and lenient option sets.

mod common;

use bytes::Bytes;
use common::*;
use rsh_proto_snmp::ber::{
    self, AnomalyKind, BerError, Cursor, DecodeCtx, DecodeOptions, IntegerForm, LengthForm,
    MAX_ANOMALIES, Tolerance, UnsignedForm, tag,
};
use rsh_proto_snmp::message::{self, DecodeError, Message};
use rsh_proto_snmp::{Oid, Value};

fn h(s: &str) -> Vec<u8> {
    hex::decode(s.replace(' ', "")).unwrap()
}

/// Decodes one value element followed by end of input.
fn dec(bytes: &[u8], opts: &DecodeOptions) -> Result<(Value, Vec<(AnomalyKind, bool)>), BerError> {
    let mut ctx = DecodeCtx::new(opts);
    let mut cur = Cursor::new(bytes);
    let t = cur.read_tlv(&mut ctx)?;
    let v = Value::decode(&t, bytes, &mut ctx)?;
    cur.finish(&mut ctx, true)?;
    Ok((
        v,
        ctx.anomalies.iter().map(|a| (a.kind, a.accepted)).collect(),
    ))
}

/// Strict rejects with `kind`; lenient accepts, reports `kind` and yields `value`.
fn tolerated(bytes: &str, kind: AnomalyKind, value: Value) {
    let b = h(bytes);
    match dec(&b, &DecodeOptions::strict()) {
        Err(BerError::Rejected { kind: k, .. }) => assert_eq!(k, kind, "{bytes}"),
        other => panic!("{bytes}: strict should reject {kind:?}, got {other:?}"),
    }
    let (v, anomalies) =
        dec(&b, &DecodeOptions::lenient()).unwrap_or_else(|e| panic!("{bytes}: {e}"));
    assert_eq!(v, value, "{bytes}");
    assert!(anomalies.contains(&(kind, true)), "{bytes}: {anomalies:?}");
}

/// Both option sets reject.
fn rejected(bytes: &str) -> BerError {
    let b = h(bytes);
    let e1 = dec(&b, &DecodeOptions::strict()).expect_err(bytes);
    let e2 = dec(&b, &DecodeOptions::lenient()).expect_err(bytes);
    assert_eq!(
        std::mem::discriminant(&e1),
        std::mem::discriminant(&e2),
        "{bytes}"
    );
    e2
}

fn clean(bytes: &str) -> Value {
    let (v, a) =
        dec(&h(bytes), &DecodeOptions::strict()).unwrap_or_else(|e| panic!("{bytes}: {e}"));
    assert!(a.is_empty(), "{bytes}: {a:?}");
    v
}

// ---------------------------------------------------------------------------------------------
// Known answers
// ---------------------------------------------------------------------------------------------

#[test]
fn integer_known_answers() {
    let enc = minimal_values();
    let cases: &[(i64, &str)] = &[
        (0, "020100"),
        (127, "02017f"),
        (128, "02020080"),
        (256, "02020100"),
        (-1, "0201ff"),
        (-128, "020180"),
        (-129, "0202ff7f"),
        (i64::from(i32::MAX), "02047fffffff"),
        (i64::from(i32::MIN), "020480000000"),
    ];
    for &(v, want) in cases {
        assert_eq!(Value::Integer(v).encode(&enc), h(want), "{v}");
        assert_eq!(clean(want), Value::Integer(v));
    }
    // Persona-controlled padding: MinOctets(4).
    assert_eq!(
        ber::encode_signed(5, IntegerForm::MinOctets(4)),
        h("00000005")
    );
    assert_eq!(
        ber::encode_signed(-2, IntegerForm::MinOctets(4)),
        h("fffffffe")
    );
    assert_eq!(
        ber::encode_signed(0x0001_0203_0405, IntegerForm::MinOctets(4)),
        h("0102030405")
    );
}

#[test]
fn unsigned_known_answers() {
    let enc = minimal_values();
    assert_eq!(Value::Counter32(0).encode(&enc), h("410100"));
    assert_eq!(Value::Counter32(u32::MAX).encode(&enc), h("410500ffffffff"));
    assert_eq!(Value::Gauge32(128).encode(&enc), h("42020080"));
    assert_eq!(Value::TimeTicks(1).encode(&enc), h("430101"));
    assert_eq!(
        Value::Counter64(u64::MAX).encode(&enc),
        h("460900ffffffffffffffff")
    );
    // Agents that omit the sign octet (an observed product quirk class): leading_zero false.
    let quirk = UnsignedForm {
        leading_zero: false,
        min_octets: 0,
    };
    assert_eq!(
        ber::encode_unsigned(u64::from(u32::MAX), quirk),
        h("ffffffff")
    );
    let padded = UnsignedForm {
        leading_zero: true,
        min_octets: 4,
    };
    assert_eq!(ber::encode_unsigned(5, padded), h("00000005"));
    for want in [
        "410100",
        "410500ffffffff",
        "42020080",
        "460900ffffffffffffffff",
    ] {
        let v = clean(want);
        assert_eq!(v.encode(&enc), h(want));
    }
}

#[test]
fn oid_known_answers() {
    let enc = minimal_values();
    let cases: &[(&str, &str)] = &[
        ("1.3.6.1.2.1.1.1.0", "06082b06010201010100"),
        // X.690 §8.19.5 example: {2 999 3}.
        ("2.999.3", "0603883703"),
        ("0.0", "060100"),
        ("1.3.6.1.4.1.32473.1", "06092b0601040181fd5901"),
        ("1.3.128", "06032b8100"),
        ("1.3.4294967295", "06062b8fffffff7f"),
        ("2.39", "060177"),
        ("2.40", "060178"),
        ("1.39", "06014f"),
    ];
    for &(o, want) in cases {
        let v = Value::ObjectId(oid(o));
        assert_eq!(v.encode(&enc), h(want), "{o}");
        assert_eq!(clean(want), v, "{o}");
    }
}

#[test]
fn length_known_answers() {
    assert_eq!(
        ber::tlv(tag::OCTET_STRING, b"abc", LengthForm::Minimal),
        h("0403616263")
    );
    assert_eq!(
        ber::tlv(tag::OCTET_STRING, b"abc", LengthForm::AtLeast(2)),
        h("0403616263")
    );
    assert_eq!(
        ber::tlv(tag::OCTET_STRING, b"abc", LengthForm::Always(2)),
        h("048200 03616263")
    );
    let long = vec![0x41u8; 200];
    assert_eq!(
        &ber::tlv(tag::OCTET_STRING, &long, LengthForm::Minimal)[..3],
        &h("0481c8")[..]
    );
    assert_eq!(
        &ber::tlv(tag::OCTET_STRING, &long, LengthForm::AtLeast(2))[..4],
        &h("048200c8")[..]
    );
    let long = vec![0x41u8; 256];
    assert_eq!(
        &ber::tlv(tag::OCTET_STRING, &long, LengthForm::Minimal)[..4],
        &h("04820100")[..]
    );
    for form in [
        LengthForm::Minimal,
        LengthForm::AtLeast(3),
        LengthForm::Always(4),
    ] {
        for n in [0usize, 1, 127, 128, 255, 256, 65_535, 65_536] {
            assert_eq!(
                ber::framed_len(n, form),
                ber::tlv(4, &vec![0; n], form).len()
            );
        }
    }
}

#[test]
fn exceptions_null_ip_opaque_round_trip() {
    let enc = minimal_values();
    let cases = [
        (Value::Null, "0500"),
        (Value::NoSuchObject, "8000"),
        (Value::NoSuchInstance, "8100"),
        (Value::EndOfMibView, "8200"),
        (
            Value::IpAddress(Bytes::from_static(&[192, 0, 2, 1])),
            "4004c0000201",
        ),
        (
            Value::Opaque(Bytes::from_static(&[0x9f, 0x78, 0x04, 0x3f, 0x80, 0, 0])),
            "44079f78043f800000",
        ),
        (Value::OctetString(Bytes::new()), "0400"),
    ];
    for (v, want) in cases {
        assert_eq!(v.encode(&enc), h(want), "{v:?}");
        assert_eq!(clean(want), v);
    }
}

#[test]
fn integer_round_trip_every_length() {
    let enc = minimal_values();
    let mut v: i64 = 1;
    for _ in 0..31 {
        for x in [v, -v, v - 1, -v - 1] {
            let x = x.clamp(i64::from(i32::MIN), i64::from(i32::MAX));
            let b = Value::Integer(x).encode(&enc);
            assert_eq!(clean(&hex::encode(&b)), Value::Integer(x));
        }
        v <<= 1;
    }
    let mut u: u64 = 1;
    for _ in 0..64 {
        for x in [u, u - 1, u.wrapping_mul(3) / 2] {
            let b = Value::Counter64(x).encode(&enc);
            assert_eq!(clean(&hex::encode(&b)), Value::Counter64(x));
        }
        u = u.wrapping_shl(1);
    }
}

// ---------------------------------------------------------------------------------------------
// Tolerated malformations (strict rejects, lenient accepts and reports)
// ---------------------------------------------------------------------------------------------

#[test]
fn non_minimal_lengths() {
    let abc = Value::OctetString(Bytes::from_static(b"abc"));
    tolerated("048103616263", AnomalyKind::NonMinimalLength, abc.clone());
    tolerated("04820003616263", AnomalyKind::NonMinimalLength, abc.clone());
    // Five length octets exceed strict's max_length_octets (4) but not lenient's (8).
    let b = h("04850000000003616263");
    assert!(matches!(
        dec(&b, &DecodeOptions::strict()),
        Err(BerError::BadLength(1))
    ));
    assert_eq!(dec(&b, &DecodeOptions::lenient()).unwrap().0, abc);
}

#[test]
fn non_minimal_integers() {
    tolerated(
        "02020005",
        AnomalyKind::NonMinimalInteger,
        Value::Integer(5),
    );
    tolerated(
        "0202ffff",
        AnomalyKind::NonMinimalInteger,
        Value::Integer(-1),
    );
    tolerated(
        "020500000000ff",
        AnomalyKind::NonMinimalInteger,
        Value::Integer(255),
    );
    tolerated(
        "4103000001",
        AnomalyKind::NonMinimalInteger,
        Value::Counter32(1),
    );
}

#[test]
fn zero_length_integer() {
    tolerated("0200", AnomalyKind::ZeroLengthInteger, Value::Integer(0));
    tolerated("4100", AnomalyKind::ZeroLengthInteger, Value::Counter32(0));
}

#[test]
fn integer_overflow_wraps_when_tolerated() {
    tolerated(
        "02050100000000",
        AnomalyKind::IntegerOverflow,
        Value::Integer(0),
    );
    tolerated(
        "02050100000005",
        AnomalyKind::IntegerOverflow,
        Value::Integer(5),
    );
    tolerated(
        "41050100000007",
        AnomalyKind::IntegerOverflow,
        Value::Counter32(7),
    );
    tolerated(
        "4609010000000000000002",
        AnomalyKind::IntegerOverflow,
        Value::Counter64(2),
    );
}

#[test]
fn negative_unsigned() {
    // Some agents emit Counter32 0xFFFFFFFF without the sign octet: reads as -1.
    tolerated(
        "4104ffffffff",
        AnomalyKind::NegativeUnsigned,
        Value::Counter32(u32::MAX),
    );
    tolerated(
        "4101ff",
        AnomalyKind::NegativeUnsigned,
        Value::Counter32(255),
    );
    tolerated(
        "4301ff",
        AnomalyKind::NegativeUnsigned,
        Value::TimeTicks(255),
    );
}

#[test]
fn oid_malformations() {
    tolerated(
        "0600",
        AnomalyKind::ZeroLengthOid,
        Value::ObjectId(Oid::empty()),
    );
    tolerated(
        "06032b8001",
        AnomalyKind::NonMinimalSubidentifier,
        Value::ObjectId(oid("1.3.1")),
    );
    // 2^32: wider than the 32-bit SNMP limit; tolerated values wrap (raw bytes are kept by
    // the message layer).
    tolerated(
        "06062b9080808000",
        AnomalyKind::SubidentifierOverflow,
        Value::ObjectId(oid("1.3.0")),
    );
    // First sub-identifier 2^32 + 128: the second arc (2^32 + 48) overflows.
    let b = h("06059080808100");
    assert!(matches!(
        dec(&b, &DecodeOptions::strict()),
        Err(BerError::Rejected {
            kind: AnomalyKind::SubidentifierOverflow,
            ..
        })
    ));
}

#[test]
fn null_with_content() {
    tolerated("050100", AnomalyKind::NullWithContent, Value::Null);
    tolerated("800100", AnomalyKind::NullWithContent, Value::NoSuchObject);
    tolerated("8201ff", AnomalyKind::NullWithContent, Value::EndOfMibView);
}

#[test]
fn trailing_bytes() {
    tolerated("0500ff", AnomalyKind::TrailingBytes, Value::Null);
}

#[test]
fn always_accepted_but_reported() {
    // IpAddress with a wrong length and an unknown application tag are kept and reported.
    let (v, a) = dec(&h("4003010203"), &DecodeOptions::strict()).unwrap();
    assert_eq!(v, Value::IpAddress(Bytes::from_static(&[1, 2, 3])));
    assert_eq!(a, vec![(AnomalyKind::IpAddressLength, true)]);
    let (v, a) = dec(&h("470100"), &DecodeOptions::strict()).unwrap();
    assert_eq!(
        v,
        Value::Other {
            tag: 0x47,
            content: Bytes::from_static(&[0])
        }
    );
    assert_eq!(a, vec![(AnomalyKind::UnexpectedValueType, true)]);
    // Other values re-encode byte for byte.
    assert_eq!(v.encode(&minimal_values()), h("470100"));
}

// ---------------------------------------------------------------------------------------------
// Always rejected
// ---------------------------------------------------------------------------------------------

#[test]
fn structural_rejections() {
    assert!(matches!(
        rejected("308005000000"),
        BerError::IndefiniteLength(1)
    ));
    assert!(matches!(rejected("04ff"), BerError::BadLength(1)));
    assert!(matches!(rejected("1f0100"), BerError::HighTagNumber(0)));
    assert!(matches!(rejected("0405616263"), BerError::Truncated(0)));
    assert!(matches!(rejected("04"), BerError::Truncated(1)));
    assert!(matches!(rejected(""), BerError::Truncated(0)));
    assert!(matches!(rejected("0482ffff"), BerError::Truncated(0)));
    // 17 significant octets cannot be represented at all.
    let big = format!("0211 01{}", "00".repeat(16));
    assert!(matches!(rejected(&big), BerError::TooLarge(2)));
    // Unterminated sub-identifier.
    assert!(matches!(rejected("06022b81"), BerError::Invalid { .. }));
    // Constructed value.
    assert!(matches!(
        rejected("3000"),
        BerError::UnexpectedTag { found: 0x30, .. }
    ));
    // Sub-identifier longer than 64 bits.
    let long = format!("060b 2b{}01", "ff".repeat(9));
    assert!(matches!(rejected(&long), BerError::TooLarge(_)));
}

#[test]
fn oid_arc_limit() {
    let arcs: Vec<u32> = (0..=128u32).map(|i| if i == 0 { 1 } else { 3 }).collect();
    let content = ber::encode_oid_content(&arcs, minimal_values().oid);
    let b = ber::tlv(tag::OID, &content, LengthForm::Minimal);
    assert!(matches!(
        rejected(&hex::encode(&b)),
        BerError::Invalid { .. }
    ));
    let ok: Vec<u32> = arcs[..128].to_vec();
    let content = ber::encode_oid_content(&ok, minimal_values().oid);
    let b = ber::tlv(tag::OID, &content, LengthForm::Minimal);
    assert_eq!(clean(&hex::encode(&b)), Value::ObjectId(Oid::from_arcs(ok)));
}

#[test]
fn anomaly_list_is_bounded() {
    let opts = DecodeOptions::lenient();
    let mut ctx = DecodeCtx::new(&opts);
    for i in 0..(MAX_ANOMALIES + 10) {
        ctx.note(AnomalyKind::TrailingBytes, i, Tolerance::Accept)
            .unwrap();
    }
    assert_eq!(ctx.anomalies.len(), MAX_ANOMALIES);
    assert_eq!(ctx.dropped_anomalies, 10);
}

// ---------------------------------------------------------------------------------------------
// Message layer
// ---------------------------------------------------------------------------------------------

#[test]
fn message_round_trip_and_raw_preservation() {
    let req = get(
        1,
        "public",
        0x1234_5678,
        &["1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.5.0"],
    );
    let data = Bytes::from(req.clone());
    let d = message::decode_message(&data, &DecodeOptions::strict(), 100);
    assert!(d.anomalies.is_empty());
    let Message::Community(m) = d.result.unwrap() else {
        panic!("community")
    };
    assert_eq!(m.community.as_ref(), b"public");
    let p = match m.pdu {
        message::AnyPdu::Standard(p) => p,
        message::AnyPdu::TrapV1(_) => panic!(),
    };
    assert_eq!(p.request_id, 0x1234_5678);
    assert_eq!(p.request_id_raw.as_ref(), h("020412345678").as_slice());
    assert_eq!(
        p.varbinds[1].name_raw.as_ref(),
        h("06082b06010201010500").as_slice()
    );
    assert_eq!(p.varbinds[1].value_raw.as_ref(), h("0500").as_slice());
}

#[test]
fn message_inner_trailing_bytes_and_versions() {
    // A varbind with an extra element after its value.
    let name = ber::tlv(
        tag::OID,
        &ber::encode_oid_content(oid("1.3.6.1").arcs(), minimal_values().oid),
        LengthForm::Minimal,
    );
    let vb = message::varbind_tlv(&name, &h("0500 0500"), LengthForm::Minimal);
    let int = |v| message::int_tlv(v, IntegerForm::Minimal, LengthForm::Minimal);
    let p = message::pdu_tlv(0xA0, &int(1), &int(0), &int(0), &[vb], &minimal_rules());
    let msg = Bytes::from(community_msg(1, b"public", &p));
    let strict = message::decode_message(&msg, &DecodeOptions::strict(), 100);
    assert!(matches!(
        strict.result,
        Err(DecodeError::Malformed {
            error: BerError::Rejected {
                kind: AnomalyKind::InnerTrailingBytes,
                ..
            },
            ..
        })
    ));
    // The partial header is still available for an error response decision.
    if let Err(DecodeError::Malformed { partial, .. }) = strict.result {
        assert_eq!(partial.community.as_deref(), Some(&b"public"[..]));
        assert_eq!(partial.request_id, Some(1));
    }
    let lenient = message::decode_message(&msg, &DecodeOptions::lenient(), 100);
    assert!(lenient.result.is_ok());
    assert!(
        lenient
            .anomalies
            .iter()
            .any(|a| a.kind == AnomalyKind::InnerTrailingBytes)
    );

    // Unsupported version numbers are distinguished from garbage.
    let v5 = Bytes::from(community_msg(5, b"public", &p));
    assert!(matches!(
        message::decode_message(&v5, &DecodeOptions::lenient(), 100).result,
        Err(DecodeError::UnsupportedVersion(5))
    ));
    // Varbind count limit.
    let many = get(1, "public", 1, &["1.3.6.1"; 11]);
    assert!(
        message::decode_message(&Bytes::from(many), &DecodeOptions::lenient(), 10)
            .result
            .is_err()
    );
}
