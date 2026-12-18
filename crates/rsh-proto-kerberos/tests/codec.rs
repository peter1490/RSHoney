//! DER codec: known answers, round trips, tolerated and rejected malformations, limits.

mod common;

use common::*;
use rsh_proto_kerberos::der::{
    self, DecodeError, DecodeLimits, Decoder, Deviation, Tolerance, Tolerances,
};
use rsh_proto_kerberos::msg::kpasswd;
use rsh_proto_kerberos::msg::padata::{EtypeInfo2Entry, decode_etype_info2, encode_etype_info2};
use rsh_proto_kerberos::msg::{KString, KdcReq, Message, PrincipalName, decode_message};
use rsh_proto_kerberos::time::{KerberosTime, TimePrecision};

fn decode(bytes: &[u8], tol: &Tolerances) -> Result<(Message, Vec<Deviation>), DecodeError> {
    let limits = DecodeLimits::generous();
    let mut dec = Decoder::new(&limits, tol);
    let m = decode_message(&mut dec, bytes)?;
    let (anoms, _) = dec.take_anomalies();
    Ok((m, anoms.into_iter().map(|a| a.deviation).collect()))
}

fn as_req_of(m: Message) -> KdcReq {
    match m {
        Message::AsReq(r) | Message::TgsReq(r) => r,
        other => panic!("{other:?}"),
    }
}

#[test]
fn principal_name_known_answer() {
    // SEQUENCE { [0] INTEGER 1, [1] SEQUENCE { GeneralString "alice" } }
    let want = hex::decode("3010a003020101a10930071b05616c696365").unwrap_or_default();
    let n = PrincipalName::new(1, &["alice"]);
    assert_eq!(n.encode(), want);
    let limits = DecodeLimits::generous();
    let tol = Tolerances::strict();
    let mut dec = Decoder::new(&limits, &tol);
    let tlv = dec.single(&want, 0, "t").unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        PrincipalName::decode(&mut dec, &tlv, 0).unwrap_or_else(|e| panic!("{e}")),
        n
    );
}

#[test]
fn kerberos_time_known_answer() {
    // 2026-01-01T00:00:00Z
    let t = KerberosTime::format(1_767_225_600, 0, TimePrecision::Seconds);
    assert_eq!(t.encode(), [&[0x18, 0x0f][..], b"20260101000000Z"].concat());
    let t = KerberosTime::format(1_767_225_600, 123_456, TimePrecision::Milliseconds);
    assert_eq!(t.text, b"20260101000000.123Z");
}

#[test]
fn as_req_round_trip_and_raw_body() {
    let mut r = Req::as_req("alice", &[18, 17, 23], 1_767_225_600);
    r.padata.push(rsh_proto_kerberos::msg::PaData::new(
        128,
        hex::decode("3005a0030101ff").unwrap_or_default(),
    ));
    let bytes = r.encode();
    let (m, devs) = decode(&bytes, &Tolerances::strict()).unwrap_or_else(|e| panic!("{e}"));
    assert!(devs.is_empty());
    let req = as_req_of(m);
    assert_eq!(req.encode(), bytes);
    assert_eq!(req.body.raw, req.body.encode());
    assert_eq!(req.body.etypes, vec![18, 17, 23]);
    assert_eq!(req.padata_types(), vec![128]);
}

/// Re-encodes every TLV with a non-minimal long-form length.
fn with_long_form_lengths(bytes: &[u8]) -> Vec<u8> {
    fn walk(input: &[u8]) -> Vec<u8> {
        let limits = DecodeLimits::generous();
        let tol = Tolerances::lenient();
        let mut dec = Decoder::new(&limits, &tol);
        let mut out = Vec::new();
        let mut rest = input;
        while !rest.is_empty() {
            let (tlv, after) = match dec.read_tlv(rest, 0, "w") {
                Ok(x) => x,
                Err(_) => return input.to_vec(),
            };
            let content = if tlv.tag.constructed {
                walk(tlv.value)
            } else {
                tlv.value.to_vec()
            };
            tlv.tag.encode(&mut out);
            if content.len() < 256 {
                out.push(0x81);
                out.push(content.len() as u8);
            } else {
                out.push(0x82);
                out.extend_from_slice(&(content.len() as u16).to_be_bytes());
            }
            out.extend_from_slice(&content);
            rest = after;
        }
        out
    }
    walk(bytes)
}

#[test]
fn non_minimal_lengths_follow_the_persona() {
    let bytes = Req::as_req("alice", &[18], 1_767_225_600).encode();
    let ber = with_long_form_lengths(&bytes);
    assert_ne!(ber, bytes);
    // Tolerated: same message, deviation recorded.
    let mut tol = Tolerances::strict();
    tol.non_minimal_length = Tolerance::Accept;
    let (m, devs) = decode(&ber, &tol).unwrap_or_else(|e| panic!("{e}"));
    assert!(devs.contains(&Deviation::NonMinimalLength));
    let req = as_req_of(m);
    assert_eq!(req.encode(), bytes, "canonical re-encoding");
    assert_ne!(
        req.body.raw,
        req.body.encode(),
        "raw body kept as received (checksum input)"
    );
    // Rejected under strict DER.
    assert!(matches!(
        decode(&ber, &Tolerances::strict()),
        Err(DecodeError::Rejected(Deviation::NonMinimalLength, _))
    ));
}

#[test]
fn unknown_fields_are_preserved_and_re_encoded() {
    let r = Req::as_req("alice", &[18], 1_767_225_600);
    let mut body = r.body();
    body.extra.push(der::RawField {
        tag: der::Tag::context(20),
        raw: der::tlv(der::Tag::context(20), &der::integer(7)),
    });
    let req = KdcReq {
        app_tag: 10,
        pvno: 5,
        msg_type: 10,
        padata: None,
        body,
        extra: Vec::new(),
    };
    let bytes = req.encode();
    let (m, devs) = decode(&bytes, &Tolerances::lenient()).unwrap_or_else(|e| panic!("{e}"));
    assert!(devs.contains(&Deviation::UnknownField));
    let back = as_req_of(m);
    assert_eq!(back.body.extra.len(), 1);
    assert_eq!(back.encode(), bytes);
    assert!(matches!(
        decode(&bytes, &Tolerances::strict()),
        Err(DecodeError::Rejected(Deviation::UnknownField, _))
    ));
}

#[test]
fn string_tag_and_time_deviations() {
    let mut r = Req::as_req("alice", &[18], 1_767_225_600);
    r.cname = Some(PrincipalName::with_tag(1, &["alice"], 0x0c)); // UTF8String
    let bytes = r.encode();
    let (m, devs) = decode(&bytes, &Tolerances::lenient()).unwrap_or_else(|e| panic!("{e}"));
    assert!(devs.contains(&Deviation::StringTag));
    let req = as_req_of(m);
    assert_eq!(
        req.body.cname.as_ref().map(|c| c.components[0].tag),
        Some(0x0c)
    );
    assert!(decode(&bytes, &Tolerances::strict()).is_err());

    // Fractional seconds in till.
    let mut body = Req::as_req("alice", &[18], 1_767_225_600).body();
    body.till = KerberosTime::format(1_767_225_600, 500_000, TimePrecision::Milliseconds);
    let req = KdcReq {
        app_tag: 10,
        pvno: 5,
        msg_type: 10,
        padata: None,
        body,
        extra: Vec::new(),
    };
    let bytes = req.encode();
    let (m, devs) = decode(&bytes, &Tolerances::lenient()).unwrap_or_else(|e| panic!("{e}"));
    assert!(devs.contains(&Deviation::TimeFormat));
    assert_eq!(as_req_of(m).body.till.text, b"20260101000000.500Z");
}

#[test]
fn trailing_bytes_truncation_and_limits() {
    let bytes = Req::as_req("alice", &[18], 1_767_225_600).encode();
    let mut trailing = bytes.clone();
    trailing.extend_from_slice(&[0, 0]);
    assert!(decode(&trailing, &Tolerances::strict()).is_err());
    let (_, devs) = decode(&trailing, &Tolerances::lenient()).unwrap_or_else(|e| panic!("{e}"));
    assert!(devs.contains(&Deviation::TrailingBytes));
    for cut in 0..bytes.len() {
        assert!(
            decode(bytes.get(..cut).unwrap_or_default(), &Tolerances::lenient()).is_err(),
            "cut {cut}"
        );
    }
    // Length beyond the input.
    assert!(
        decode(
            &[0x6a, 0x84, 0x7f, 0xff, 0xff, 0xff, 0x30],
            &Tolerances::lenient()
        )
        .is_err()
    );
    // Deep nesting is bounded.
    let mut deep = Vec::new();
    for _ in 0..200 {
        deep.insert(0, 0x30);
        deep.insert(1, 0x80);
    }
    deep.extend(std::iter::repeat_n(0u8, 400));
    let limits = DecodeLimits::generous();
    let tol = Tolerances::lenient();
    let mut dec = Decoder::new(&limits, &tol);
    assert!(dec.single(&deep, 0, "deep").is_err());
    // Element count limit.
    let many = der::sequence_of((0..300).map(|_| der::integer(1)));
    let limits = DecodeLimits {
        max_elements: 64,
        ..DecodeLimits::generous()
    };
    let mut dec = Decoder::new(&limits, &tol);
    let tlv = dec
        .single(&many, 0, "many")
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(dec.sequence_of(&tlv, 0, "many").is_err());
    // String limit.
    let long = der::string(0x1b, &[b'a'; 2000]);
    let limits = DecodeLimits {
        max_string_octets: 100,
        ..DecodeLimits::generous()
    };
    let mut dec = Decoder::new(&limits, &tol);
    let tlv = dec.single(&long, 0, "s").unwrap_or_else(|e| panic!("{e}"));
    assert!(KString::decode(&mut dec, &tlv, "s").is_err());
}

#[test]
fn pvno_and_msg_type_deviations() {
    let mut r = Req::as_req("alice", &[18], 1_767_225_600);
    r.pvno = 4;
    let bytes = r.encode();
    assert!(matches!(
        decode(&bytes, &Tolerances::strict()),
        Err(DecodeError::Rejected(Deviation::BadPvno, _))
    ));
    let (m, devs) = decode(&bytes, &Tolerances::lenient()).unwrap_or_else(|e| panic!("{e}"));
    assert!(devs.contains(&Deviation::BadPvno));
    assert_eq!(as_req_of(m).pvno, 4);
}

#[test]
fn indefinite_length_is_decoded_when_tolerated() {
    // PrincipalName in BER indefinite form.
    let ber = hex::decode("3080a003020101a10930071b05616c6963650000").unwrap_or_default();
    let limits = DecodeLimits::generous();
    let tol = Tolerances::lenient();
    let mut dec = Decoder::new(&limits, &tol);
    let tlv = dec.single(&ber, 0, "t").unwrap_or_else(|e| panic!("{e}"));
    let n = PrincipalName::decode(&mut dec, &tlv, 0).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(n, PrincipalName::new(1, &["alice"]));
    let tol = Tolerances::strict();
    let mut dec = Decoder::new(&limits, &tol);
    assert!(dec.single(&ber, 0, "t").is_err());
}

#[test]
fn etype_info2_round_trip() {
    let e = vec![
        EtypeInfo2Entry {
            etype: 18,
            salt: Some(KString::general("CORP.EXAMPLE.ORGalice")),
            s2kparams: Some(vec![0, 0, 0x10, 0]),
        },
        EtypeInfo2Entry {
            etype: 23,
            salt: None,
            s2kparams: None,
        },
    ];
    let bytes = encode_etype_info2(&e);
    let limits = DecodeLimits::generous();
    let tol = Tolerances::strict();
    let mut dec = Decoder::new(&limits, &tol);
    assert_eq!(
        decode_etype_info2(&mut dec, &bytes).unwrap_or_else(|e| panic!("{e}")),
        e
    );
}

#[test]
fn kpasswd_framing() {
    let ap = vec![0x6e, 0x00];
    let body = vec![0x75, 0x00];
    let framed = kpasswd::frame_request(1, &ap, &body).unwrap_or_default();
    let f = kpasswd::parse(&framed).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        (f.version, f.ap_req, f.body, f.length_mismatch),
        (1, ap, body, false)
    );
    let mut bad = framed.clone();
    bad[1] = 0x40;
    assert!(
        kpasswd::parse(&bad)
            .unwrap_or_else(|e| panic!("{e}"))
            .length_mismatch
    );
    assert!(kpasswd::parse(&[0, 6, 0, 1, 0xff, 0xff]).is_err());
    assert!(kpasswd::parse(&[0, 6]).is_err());
    assert!(kpasswd::frame_reply(1, &vec![0; 70_000], &[]).is_none());
}
