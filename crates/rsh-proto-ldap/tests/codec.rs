//! Codec: known-answer vectors, round trips of every operation, length forms, and every
//! tolerated or rejected BER deviation.

mod common;

use common::{cat, int, tlv};
use rsh_proto_ldap::ber::{
    self, BerError, DecodeCtx, DecodeLimits, Deviation, LengthForm, Tolerance,
};
use rsh_proto_ldap::filter::{Ava, Extensible, Filter, SubstringPart, Substrings};
use rsh_proto_ldap::msg::{
    AddRequest, BindAuth, BindRequest, Change, CompareRequest, Control, EncodingStyle, LdapResult,
    ModifyDnRequest, ModifyRequest, PartialAttribute, SearchRequest, SearchResultEntry, Surplus,
    SurplusSite, decode_message, encode_message, encode_minimal,
};
use rsh_proto_ldap::{LdapMessage, Octets, ProtocolOp};

fn strict() -> Tolerance {
    Tolerance::default()
}

fn dec(b: &[u8]) -> LdapMessage {
    decode_message(b, DecodeLimits::default(), strict())
        .unwrap_or_else(|e| panic!("{e:?}"))
        .message
}

fn msg(id: i64, op: ProtocolOp) -> LdapMessage {
    LdapMessage::new(id, op)
}

#[test]
fn known_answer_vectors() {
    // Anonymous simple bind, version 3, message 1.
    let bind = [
        0x30, 0x0c, 0x02, 0x01, 0x01, 0x60, 0x07, 0x02, 0x01, 0x03, 0x04, 0x00, 0x80, 0x00,
    ];
    let m = dec(&bind);
    assert_eq!(
        m.op,
        ProtocolOp::BindRequest(BindRequest {
            version: 3,
            name: Octets::default(),
            auth: BindAuth::Simple(Octets::default()),
        })
    );
    assert_eq!(encode_minimal(&m), bind);
    // Unbind and abandon.
    let unbind = [0x30, 0x05, 0x02, 0x01, 0x03, 0x42, 0x00];
    assert_eq!(dec(&unbind).op, ProtocolOp::UnbindRequest);
    assert_eq!(encode_minimal(&dec(&unbind)), unbind);
    let abandon = [0x30, 0x06, 0x02, 0x01, 0x04, 0x50, 0x01, 0x02];
    assert_eq!(dec(&abandon).op, ProtocolOp::AbandonRequest(2));
    // Delete request (primitive [APPLICATION 10]).
    let del = cat(&[&tlv(0x02, &[9]), &tlv(0x4a, b"cn=x,dc=example")]);
    let del = tlv(0x30, &del);
    assert_eq!(
        dec(&del).op,
        ProtocolOp::DelRequest(Octets::from("cn=x,dc=example"))
    );
    assert_eq!(encode_minimal(&dec(&del)), del);
    // A search with every filter form, encoded by hand.
    let filter = tlv(
        0xa0,
        &cat(&[
            &tlv(0x87, b"objectClass"),
            &tlv(0xa3, &cat(&[&tlv(0x04, b"cn"), &tlv(0x04, b"a*b")])),
            &tlv(
                0xa4,
                &cat(&[
                    &tlv(0x04, b"sn"),
                    &tlv(
                        0x30,
                        &cat(&[&tlv(0x80, b"ab"), &tlv(0x81, b"cd"), &tlv(0x82, b"ef")]),
                    ),
                ]),
            ),
            &tlv(0xa5, &cat(&[&tlv(0x04, b"n"), &tlv(0x04, b"5")])),
            &tlv(0xa6, &cat(&[&tlv(0x04, b"n"), &tlv(0x04, b"9")])),
            &tlv(0xa8, &cat(&[&tlv(0x04, b"cn"), &tlv(0x04, b"jon")])),
            &tlv(
                0xa1,
                &cat(&[
                    &tlv(0xa2, &tlv(0x87, b"mail")),
                    &tlv(
                        0xa9,
                        &cat(&[
                            &tlv(0x81, b"1.2.3"),
                            &tlv(0x82, b"flags"),
                            &tlv(0x83, b"2"),
                            &tlv(0x84, &[0xff]),
                        ]),
                    ),
                ]),
            ),
        ]),
    );
    let body = cat(&[
        &tlv(0x04, b"dc=example"),
        &tlv(0x0a, &[2]),
        &tlv(0x0a, &[0]),
        &tlv(0x02, &[0]),
        &tlv(0x02, &[0]),
        &tlv(0x01, &[0]),
        &filter,
        &tlv(0x30, &cat(&[&tlv(0x04, b"cn"), &tlv(0x04, b"1.1")])),
    ]);
    let wire = tlv(0x30, &cat(&[&tlv(0x02, &[7]), &tlv(0x63, &body)]));
    let d = decode_message(&wire, DecodeLimits::default(), strict()).unwrap();
    assert_eq!(d.filter_raw.as_deref(), Some(&filter[..]));
    let ProtocolOp::SearchRequest(s) = &d.message.op else {
        panic!()
    };
    assert_eq!(
        s.filter.to_string(),
        "(&(objectClass=*)(cn=a\\2ab)(sn=ab*cd*ef)(n>=5)(n<=9)(cn~=jon)(|(!(mail=*))(flags:dn:1.2.3:=2)))"
    );
    assert_eq!(s.filter, Filter::parse_str(&s.filter.to_string()).unwrap());
    assert_eq!(encode_minimal(&d.message), wire);
}

fn every_operation() -> Vec<LdapMessage> {
    let result = LdapResult {
        code: 10,
        matched_dn: Octets::from("dc=example"),
        message: Octets::from("see"),
        referral: Some(vec![Octets::from("ldap://a/"), Octets::from("ldap://b/")]),
    };
    let ops = vec![
        ProtocolOp::BindRequest(BindRequest {
            version: 3,
            name: Octets::from("cn=a"),
            auth: BindAuth::Sasl {
                mechanism: Octets::from("X"),
                credentials: Some(Octets(vec![0, 1, 2])),
            },
        }),
        ProtocolOp::BindRequest(BindRequest {
            version: 3,
            name: Octets::from("u"),
            auth: BindAuth::Other {
                tag: 10,
                constructed: false,
                content: Octets(b"NTLMSSP".to_vec()),
                raw: Octets::default(),
            },
        }),
        ProtocolOp::BindResponse {
            result: result.clone(),
            server_sasl_creds: Some(Octets(vec![9])),
        },
        ProtocolOp::UnbindRequest,
        ProtocolOp::SearchRequest(SearchRequest {
            base: Octets::from("dc=x"),
            scope: 1,
            deref: 3,
            size_limit: 1000,
            time_limit: 30,
            types_only: true,
            filter: Filter::Not(Box::new(Filter::Extensible(Extensible {
                rule: None,
                attribute: Some(Octets::from("a")),
                value: Octets::from("v"),
                dn_attributes: None,
            }))),
            attributes: vec![Octets::from("*"), Octets::from("+")],
        }),
        ProtocolOp::SearchResultEntry(SearchResultEntry {
            dn: Octets::from("cn=a"),
            attributes: vec![PartialAttribute {
                name: Octets::from("cn"),
                values: vec![Octets::from("a"), Octets(vec![0xff, 0x00])],
            }],
        }),
        ProtocolOp::SearchResultDone(result.clone()),
        ProtocolOp::SearchResultReference(vec![Octets::from("ldap://c/")]),
        ProtocolOp::ModifyRequest(ModifyRequest {
            dn: Octets::from("cn=a"),
            changes: vec![Change {
                operation: 3,
                modification: PartialAttribute {
                    name: Octets::from("n"),
                    values: vec![Octets::from("1")],
                },
            }],
        }),
        ProtocolOp::ModifyResponse(LdapResult::default()),
        ProtocolOp::AddRequest(AddRequest {
            dn: Octets::from("cn=b"),
            attributes: vec![PartialAttribute {
                name: Octets::from("cn"),
                values: vec![Octets::from("b")],
            }],
        }),
        ProtocolOp::AddResponse(LdapResult::default()),
        ProtocolOp::DelRequest(Octets::from("cn=c")),
        ProtocolOp::DelResponse(LdapResult::default()),
        ProtocolOp::ModifyDnRequest(ModifyDnRequest {
            dn: Octets::from("cn=d"),
            new_rdn: Octets::from("cn=e"),
            delete_old_rdn: true,
            new_superior: Some(Octets::from("dc=y")),
        }),
        ProtocolOp::ModifyDnResponse(LdapResult::default()),
        ProtocolOp::CompareRequest(CompareRequest {
            dn: Octets::from("cn=f"),
            ava: Ava {
                attribute: Octets::from("cn"),
                value: Octets::from("f"),
            },
        }),
        ProtocolOp::CompareResponse(LdapResult {
            code: 6,
            ..LdapResult::default()
        }),
        ProtocolOp::AbandonRequest(i64::from(i32::MAX)),
        ProtocolOp::ExtendedRequest {
            name: Octets::from("1.3.6.1.4.1.4203.1.11.3"),
            value: None,
        },
        ProtocolOp::ExtendedResponse {
            result,
            name: Some(Octets::from("1.2")),
            value: Some(Octets(vec![1, 2])),
        },
        ProtocolOp::IntermediateResponse {
            name: Some(Octets::from("1.3")),
            value: None,
        },
    ];
    let mut out: Vec<LdapMessage> = ops
        .into_iter()
        .enumerate()
        .map(|(i, op)| msg(i as i64 + 1, op))
        .collect();
    let mut with_controls = msg(99, ProtocolOp::SearchResultDone(LdapResult::default()));
    with_controls.controls = Some(vec![
        Control {
            oid: Octets::from("1.2.840.113556.1.4.319"),
            criticality: Some(false),
            value: Some(Octets(vec![0x30, 0x00])),
        },
        Control {
            oid: Octets::from("9.9.9"),
            criticality: None,
            value: None,
        },
    ]);
    out.push(with_controls);
    out
}

/// `m` without the wire bytes the decoder keeps for the elements it does not interpret
/// (`raw` of a vendor authentication choice), which values built in code leave empty.
fn without_raw(mut m: LdapMessage) -> LdapMessage {
    if let ProtocolOp::BindRequest(BindRequest {
        auth: BindAuth::Other { raw, .. },
        ..
    }) = &mut m.op
    {
        *raw = Octets::default();
    }
    m
}

#[test]
fn every_operation_round_trips_in_every_length_form() {
    let forms = [
        LengthForm::Minimal,
        LengthForm::Long1,
        LengthForm::Long2,
        LengthForm::Long4,
    ];
    for m in every_operation() {
        let minimal = encode_minimal(&m);
        let d = dec(&minimal);
        assert_eq!(encode_minimal(&d), minimal, "{m:?}");
        assert_eq!(without_raw(d), m, "{m:?}");
        for f in forms {
            let style = EncodingStyle {
                message: f,
                protocol_op: f,
                constructed: f,
                primitive: f,
            };
            let bytes = encode_message(&m, &style);
            let lenient = Tolerance {
                non_minimal_length: true,
                ..Tolerance::default()
            };
            let d = decode_message(&bytes, DecodeLimits::default(), lenient)
                .unwrap_or_else(|e| panic!("{f:?} {m:?}: {e:?}"));
            assert_eq!(encode_message(&d.message, &style), bytes, "{f:?} {m:?}");
            assert_eq!(without_raw(d.message), m);
            if f != LengthForm::Minimal {
                assert!(d.deviations.contains(&Deviation::NonMinimalLength));
            }
        }
    }
}

#[test]
fn unknown_operations_and_trailing_elements_are_preserved() {
    let op = tlv(0x7e, &tlv(0x04, b"opaque"));
    let wire = tlv(0x30, &cat(&[&tlv(0x02, &[3]), &op]));
    let m = dec(&wire);
    match &m.op {
        ProtocolOp::Unknown { tag, raw } => {
            assert_eq!(tag.number, 30);
            assert_eq!(&raw[..], &op[..]);
        }
        o => panic!("{o:?}"),
    }
    assert_eq!(encode_minimal(&m), wire);
    // An element after the controls: rejected strictly, kept raw when tolerated.
    let extra = tlv(0x04, b"junk");
    let wire = tlv(0x30, &cat(&[&tlv(0x02, &[4]), &[0x42, 0x00], &extra]));
    let e = decode_message(&wire, DecodeLimits::default(), strict()).unwrap_err();
    assert!(matches!(
        e.error,
        BerError::Rejected {
            deviation: Deviation::TrailingData
        }
    ));
    assert_eq!(e.message_id, Some(4));
    let ok = decode_message(
        &wire,
        DecodeLimits::default(),
        Tolerance {
            trailing_data: true,
            ..strict()
        },
    )
    .unwrap();
    assert_eq!(ok.message.trailing, vec![Octets(extra.clone())]);
    assert_eq!(encode_minimal(&ok.message), wire);
}

/// Every known element keeps what it carries beyond its grammar, at the place it was.
#[test]
fn surplus_elements_are_kept_where_they_were() {
    let null = vec![0x05, 0x00];
    let extra = |sites: &[SurplusSite]| -> Vec<Surplus> {
        sites
            .iter()
            .map(|&site| Surplus {
                site,
                elements: vec![Octets(null.clone())],
            })
            .collect()
    };
    let ava = |a: &[u8], v: &[u8]| cat(&[&tlv(0x04, a), &tlv(0x04, v)]);
    let message = |parts: &[&[u8]]| tlv(0x30, &cat(&[&tlv(0x02, &[1]), &cat(parts)]));

    // and(equality, not(present), substrings, extensible): nodes 0..=5 in pre-order.
    let equality = tlv(0xa3, &cat(&[&ava(b"cn", b"a"), &null]));
    let not = tlv(0xa2, &cat(&[&tlv(0x87, b"sn"), &null]));
    let substrings = tlv(
        0xa4,
        &cat(&[&tlv(0x04, b"cn"), &tlv(0x30, &tlv(0x80, b"a")), &null]),
    );
    let extensible = tlv(
        0xa9,
        &cat(&[&tlv(0x82, b"cn"), &tlv(0x83, b"x"), &tlv(0x84, &[0]), &null]),
    );
    let filter = tlv(0xa0, &cat(&[&equality, &not, &substrings, &extensible]));
    let search = tlv(
        0x63,
        &cat(&[
            &tlv(0x04, b""),
            &tlv(0x0a, &[2]),
            &tlv(0x0a, &[0]),
            &tlv(0x02, &[0]),
            &tlv(0x02, &[0]),
            &tlv(0x01, &[0]),
            &filter,
            &tlv(0x30, b""),
            &null,
        ]),
    );
    let control = tlv(0x30, &cat(&[&tlv(0x04, b"1.2.3"), &null]));
    let plain_control = tlv(0x30, &tlv(0x04, b"1.2.4"));
    let search = message(&[&search, &tlv(0xa0, &cat(&[&plain_control, &control]))]);

    // Change 1 carries something after its attribute, and its attribute after the values.
    let attribute = |more: &[u8]| {
        tlv(
            0x30,
            &cat(&[&tlv(0x04, b"sn"), &tlv(0x31, &tlv(0x04, b"v")), more]),
        )
    };
    let first = tlv(0x30, &cat(&[&tlv(0x0a, &[0]), &attribute(&[])]));
    let second = tlv(0x30, &cat(&[&tlv(0x0a, &[2]), &attribute(&null), &null]));
    let modify = tlv(
        0x66,
        &cat(&[&tlv(0x04, b"cn=a"), &tlv(0x30, &cat(&[&first, &second]))]),
    );
    let modify = message(&[&modify]);

    let compare = tlv(
        0x6e,
        &cat(&[
            &tlv(0x04, b"cn=a"),
            &tlv(0x30, &cat(&[&ava(b"sn", b"v"), &null])),
        ]),
    );
    let compare = message(&[&compare]);

    let sasl = tlv(0xa3, &cat(&[&tlv(0x04, b"PLAIN"), &tlv(0x04, b"c"), &null]));
    let bind = tlv(0x60, &cat(&[&tlv(0x02, &[3]), &tlv(0x04, b""), &sasl]));
    let bind = message(&[&bind]);

    let add = tlv(
        0x68,
        &cat(&[&tlv(0x04, b"cn=a"), &tlv(0x30, &attribute(&null))]),
    );
    let add = message(&[&add]);

    let unbind = message(&[&tlv(0x42, &[1, 2, 3])]);

    use SurplusSite::{Assertion, Attribute, Change as ChangeSite, Operation, Sasl};
    let node = SurplusSite::Filter;
    for (wire, sites) in [
        (
            search,
            extra(&[
                node(1),
                node(2),
                node(4),
                node(5),
                Operation,
                SurplusSite::Control(1),
            ]),
        ),
        (modify, extra(&[Attribute(1), ChangeSite(1)])),
        (compare, extra(&[Assertion])),
        (bind, extra(&[Sasl])),
        (add, extra(&[Attribute(0)])),
        (
            unbind,
            vec![Surplus {
                site: Operation,
                elements: vec![Octets(vec![1, 2, 3])],
            }],
        ),
    ] {
        let refused = decode_message(&wire, DecodeLimits::default(), strict()).unwrap_err();
        assert!(
            matches!(
                refused.error,
                BerError::Rejected {
                    deviation: Deviation::TrailingData
                }
            ),
            "{refused:?}"
        );
        let m = dec_lenient(&wire);
        assert_eq!(m.surplus, sites, "{wire:02x?}");
        assert_eq!(encode_minimal(&m), wire, "{wire:02x?}");
        assert_eq!(dec_lenient(&encode_minimal(&m)), m);
    }
}

/// `dnAttributes FALSE` sent explicitly is legal, and stays distinct from its absence.
#[test]
fn explicit_dn_attributes_false_is_kept() {
    let body = |dn: &[u8]| {
        let filter = tlv(0xa9, &cat(&[&tlv(0x82, b"cn"), &tlv(0x83, b"x"), dn]));
        let search = tlv(
            0x63,
            &cat(&[
                &tlv(0x04, b""),
                &tlv(0x0a, &[0]),
                &tlv(0x0a, &[0]),
                &tlv(0x02, &[0]),
                &tlv(0x02, &[0]),
                &tlv(0x01, &[0]),
                &filter,
                &tlv(0x30, b""),
            ]),
        );
        tlv(0x30, &cat(&[&tlv(0x02, &[1]), &search]))
    };
    for (element, want) in [
        (Vec::new(), None),
        (tlv(0x84, &[0]), Some(false)),
        (tlv(0x84, &[0xff]), Some(true)),
    ] {
        let wire = body(&element);
        let m = dec(&wire);
        let ProtocolOp::SearchRequest(s) = &m.op else {
            panic!("{m:?}");
        };
        let Filter::Extensible(e) = &s.filter else {
            panic!("{s:?}");
        };
        assert_eq!(e.dn_attributes, want);
        assert_eq!(s.filter.to_string().contains(":dn"), want == Some(true));
        assert_eq!(encode_minimal(&m), wire);
    }
}

/// (bytes, deviation it exhibits).
fn deviant_messages() -> Vec<(Vec<u8>, Deviation)> {
    let unbind_body = cat(&[&tlv(0x02, &[3]), &[0x42, 0x00]]);
    let search_types_only = |b: u8| {
        let body = cat(&[
            &tlv(0x04, b""),
            &tlv(0x0a, &[0]),
            &tlv(0x0a, &[0]),
            &tlv(0x02, &[0]),
            &tlv(0x02, &[0]),
            &tlv(0x01, &[b]),
            &tlv(0x87, b"objectClass"),
            &tlv(0x30, b""),
        ]);
        tlv(0x30, &cat(&[&tlv(0x02, &[1]), &tlv(0x63, &body)]))
    };
    let mut non_minimal_len = vec![0x30, 0x81, unbind_body.len() as u8];
    non_minimal_len.extend_from_slice(&unbind_body);
    let mut indefinite = vec![0x30, 0x80];
    indefinite.extend_from_slice(&unbind_body);
    indefinite.extend_from_slice(&[0, 0]);
    // [APPLICATION 2] in high-tag form: 0x5f 0x02.
    let high = tlv(0x30, &cat(&[&tlv(0x02, &[3]), &[0x5f, 0x02, 0x00]]));
    let non_min_int = tlv(0x30, &cat(&[&tlv(0x02, &[0x00, 0x03]), &[0x42, 0x00]]));
    // RFC 4511 §4.1.1 allows message IDs 0 to 2³¹−1 only; OpenLDAP 2.6.10 answers -127
    // (captured scenario `mal-msgid-negative`), so a persona may tolerate it.
    let negative_id = tlv(0x30, &cat(&[&tlv(0x02, &int(-1)), &[0x42, 0x00]]));
    // A bind whose name is a segmented (constructed) OCTET STRING. Keep it last.
    let seg_name = tlv(0x24, &cat(&[&tlv(0x04, b"cn="), &tlv(0x04, b"a")]));
    let bind = tlv(
        0x30,
        &cat(&[
            &tlv(0x02, &[1]),
            &tlv(
                0x60,
                &cat(&[&tlv(0x02, &[3]), &seg_name, &tlv(0x80, b"pw")]),
            ),
        ]),
    );
    vec![
        (non_minimal_len, Deviation::NonMinimalLength),
        (indefinite, Deviation::IndefiniteLength),
        (high, Deviation::HighTagForm),
        (non_min_int, Deviation::NonMinimalInteger),
        (search_types_only(0x01), Deviation::NonCanonicalBoolean),
        (negative_id, Deviation::NegativeMessageId),
        (bind, Deviation::ConstructedString),
    ]
}

#[test]
fn deviations_rejected_or_tolerated_and_reported() {
    for (bytes, dev) in deviant_messages() {
        let e = decode_message(&bytes, DecodeLimits::default(), strict());
        assert!(
            matches!(&e, Err(f) if f.error == BerError::Rejected { deviation: dev }),
            "{dev:?}: {e:?}"
        );
        let ok = decode_message(&bytes, DecodeLimits::default(), Tolerance::lenient())
            .unwrap_or_else(|f| panic!("{dev:?}: {f:?}"));
        assert!(ok.deviations.contains(&dev), "{dev:?}: {:?}", ok.deviations);
    }
    // The segmented name is reassembled.
    let (bind, _) = deviant_messages().pop().unwrap();
    let ok = decode_message(&bind, DecodeLimits::default(), Tolerance::lenient()).unwrap();
    assert!(matches!(&ok.message.op, ProtocolOp::BindRequest(b) if &b.name[..] == b"cn=a"));
    // A tolerated negative message ID is kept as sent, so the answer can echo it.
    let negative = tlv(0x30, &cat(&[&tlv(0x02, &int(-127)), &[0x42, 0x00]]));
    let ok = decode_message(&negative, DecodeLimits::default(), Tolerance::lenient()).unwrap();
    assert_eq!(ok.message.message_id, -127);
    assert_eq!(ok.deviations, vec![Deviation::NegativeMessageId]);
    // Tolerating only that deviation is enough; every other one stays refused.
    let only_negative = Tolerance {
        negative_message_id: true,
        ..strict()
    };
    decode_message(&negative, DecodeLimits::default(), only_negative).unwrap();
    for (bytes, dev) in deviant_messages() {
        if dev != Deviation::NegativeMessageId {
            assert!(
                decode_message(&bytes, DecodeLimits::default(), only_negative).is_err(),
                "{dev:?}"
            );
        }
    }
}

#[test]
fn malformed_messages_are_refused() {
    let lim = DecodeLimits::default();
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("not a sequence", tlv(0x04, b"x")),
        // A negative ID is a deviation a persona may tolerate (see
        // `deviations_rejected_or_tolerated_and_reported`); one outside 32 bits never is.
        (
            "id too small",
            tlv(
                0x30,
                &cat(&[&tlv(0x02, &int(-(1 << 31) - 1)), &[0x42, 0x00]]),
            ),
        ),
        (
            "id too large",
            tlv(0x30, &cat(&[&tlv(0x02, &int(1 << 31)), &[0x42, 0x00]])),
        ),
        (
            "id far too large",
            tlv(0x30, &cat(&[&tlv(0x02, &int(i64::MAX)), &[0x42, 0x00]])),
        ),
        (
            "id not an integer",
            tlv(0x30, &cat(&[&tlv(0x04, &[1]), &[0x42, 0x00]])),
        ),
        ("missing op", tlv(0x30, &tlv(0x02, &[1]))),
        ("truncated", vec![0x30, 0x05, 0x02, 0x01]),
        ("bad scope type", {
            let body = cat(&[&tlv(0x04, b""), &tlv(0x04, b"x")]);
            tlv(0x30, &cat(&[&tlv(0x02, &[1]), &tlv(0x63, &body)]))
        }),
        ("equality without a value", {
            let body = cat(&[
                &tlv(0x04, b""),
                &tlv(0x0a, &[0]),
                &tlv(0x0a, &[0]),
                &tlv(0x02, &[0]),
                &tlv(0x02, &[0]),
                &tlv(0x01, &[0]),
                &tlv(0xa3, &tlv(0x04, b"cn")),
                &tlv(0x30, b""),
            ]);
            tlv(0x30, &cat(&[&tlv(0x02, &[1]), &tlv(0x63, &body)]))
        }),
    ];
    for (what, bytes) in cases {
        assert!(
            decode_message(&bytes, lim, Tolerance::lenient()).is_err(),
            "{what}"
        );
    }
    // An unknown filter choice is kept (Filter is extensible) and evaluates as Undefined.
    let body = cat(&[
        &tlv(0x04, b""),
        &tlv(0x0a, &[0]),
        &tlv(0x0a, &[0]),
        &tlv(0x02, &[0]),
        &tlv(0x02, &[0]),
        &tlv(0x01, &[0]),
        &tlv(0x8f, b"x"),
        &tlv(0x30, b""),
    ]);
    let wire = tlv(0x30, &cat(&[&tlv(0x02, &[1]), &tlv(0x63, &body)]));
    let m = dec(&wire);
    assert!(
        matches!(&m.op, ProtocolOp::SearchRequest(s) if matches!(s.filter, Filter::Unknown { .. }))
    );
    assert_eq!(encode_minimal(&m), wire);
}

/// A search request (message 1) carrying `filter` as its filter element.
fn search_with_filter(filter: &[u8]) -> Vec<u8> {
    let body = cat(&[
        &tlv(0x04, b""),
        &tlv(0x0a, &[0]),
        &tlv(0x0a, &[0]),
        &tlv(0x02, &[0]),
        &tlv(0x02, &[0]),
        &tlv(0x01, &[0]),
        filter,
        &tlv(0x30, b""),
    ]);
    tlv(0x30, &cat(&[&tlv(0x02, &[1]), &tlv(0x63, &body)]))
}

/// (filter element, class, tag number, constructed, contents, deviations).
type UnknownCase = (Vec<u8>, ber::Class, u32, bool, Vec<u8>, Vec<Deviation>);

#[test]
fn unknown_filter_elements_keep_class_and_wire_form() {
    let and_body = tlv(0x87, b"cn");
    let mut indefinite = vec![0xbe, 0x80];
    indefinite.extend_from_slice(&and_body);
    indefinite.extend_from_slice(&[0, 0]);
    let cases: Vec<UnknownCase> = vec![
        // `and`'s number in every other class (the x86_64 CI case was APPLICATION 0).
        (
            tlv(0x60, &and_body),
            ber::Class::Application,
            0,
            true,
            and_body.clone(),
            vec![Deviation::NonContextFilter],
        ),
        (
            tlv(0xe0, &and_body),
            ber::Class::Private,
            0,
            true,
            and_body.clone(),
            vec![Deviation::NonContextFilter],
        ),
        (
            tlv(0x30, &and_body),
            ber::Class::Universal,
            16,
            true,
            and_body.clone(),
            vec![Deviation::NonContextFilter],
        ),
        // `present`'s number, primitive, in APPLICATION class.
        (
            tlv(0x47, b"cn"),
            ber::Class::Application,
            7,
            false,
            b"cn".to_vec(),
            vec![Deviation::NonContextFilter],
        ),
        // An unknown context choice with a non-minimal length.
        (
            vec![0x8f, 0x81, 0x01, b'x'],
            ber::Class::Context,
            15,
            false,
            b"x".to_vec(),
            vec![Deviation::NonMinimalLength],
        ),
        // An unknown context choice in high-tag-number form.
        (
            vec![0x9f, 0x0f, 0x01, b'x'],
            ber::Class::Context,
            15,
            false,
            b"x".to_vec(),
            vec![Deviation::HighTagForm],
        ),
        // An unknown constructed context choice with an indefinite length.
        (
            indefinite,
            ber::Class::Context,
            30,
            true,
            and_body.clone(),
            vec![Deviation::IndefiniteLength],
        ),
    ];
    for (element, class, number, cons, content, devs) in cases {
        let wire = search_with_filter(&element);
        let d = decode_message(&wire, DecodeLimits::default(), Tolerance::lenient())
            .unwrap_or_else(|e| panic!("{element:02x?}: {e:?}"));
        assert_eq!(d.deviations, devs, "{element:02x?}");
        let ProtocolOp::SearchRequest(s) = &d.message.op else {
            panic!("{:?}", d.message.op)
        };
        assert_eq!(
            s.filter,
            Filter::Unknown {
                tag: number,
                constructed: cons,
                content: Octets(content),
                class,
                raw: Octets(element.clone()),
            }
        );
        // Re-encoded exactly as received, and decodes to the same model.
        assert_eq!(encode_minimal(&d.message), wire, "{element:02x?}");
        assert_eq!(dec_lenient(&encode_minimal(&d.message)), d.message);
        // Each stays refused when its deviation is not tolerated.
        assert!(decode_message(&wire, DecodeLimits::default(), strict()).is_err());
    }
    // A non-context element inside `and` is kept with its class too.
    let inner = tlv(0x47, b"cn");
    let wire = search_with_filter(&tlv(0xa0, &cat(&[&tlv(0x87, b"sn"), &inner])));
    let m = dec_lenient(&wire);
    let ProtocolOp::SearchRequest(s) = &m.op else {
        panic!("{:?}", m.op)
    };
    assert!(matches!(&s.filter, Filter::And(v) if matches!(
        v.get(1),
        Some(Filter::Unknown { class: ber::Class::Application, tag: 7, .. })
    )));
    assert_eq!(s.filter.to_string(), "(&(sn=*)(?app-7:636e))");
    assert_eq!(encode_minimal(&m), wire);
    // A value built in code (no raw bytes) encodes from its fields, class included.
    let built = Filter::Unknown {
        tag: 0,
        constructed: true,
        content: Octets(and_body.clone()),
        class: ber::Class::Private,
        raw: Octets::default(),
    };
    let mut out = Vec::new();
    rsh_proto_ldap::filter::encode_filter(&mut out, &built, LengthForm::Minimal);
    assert_eq!(out, tlv(0xe0, &and_body));
    // Raw bytes that no longer agree with the fields are not used.
    let stale = Filter::Unknown {
        tag: 0,
        constructed: true,
        content: Octets(and_body.clone()),
        class: ber::Class::Private,
        raw: Octets(tlv(0x60, &and_body)),
    };
    let mut out2 = Vec::new();
    rsh_proto_ldap::filter::encode_filter(&mut out2, &stale, LengthForm::Minimal);
    assert_eq!(out2, out);
    // Records written before `class` and `raw` existed read as context-specific.
    let old: Filter =
        serde_json::from_str(r#"{"unknown":{"tag":15,"constructed":false,"content":"x"}}"#)
            .unwrap();
    assert_eq!(
        old,
        Filter::Unknown {
            tag: 15,
            constructed: false,
            content: Octets::from("x"),
            class: ber::Class::Context,
            raw: Octets::default(),
        }
    );
    let back: Filter = serde_json::from_str(&serde_json::to_string(&s.filter).unwrap()).unwrap();
    assert_eq!(back, s.filter);
}

#[test]
fn vendor_authentication_choices_keep_their_wire_form() {
    // [10] in high-tag form with a non-minimal length, then [9] constructed and indefinite.
    let neg = vec![0x9f, 0x0a, 0x81, 0x03, b'N', b'E', b'G'];
    let mut disc = vec![0xa9, 0x80];
    disc.extend_from_slice(&tlv(0x04, b"x"));
    disc.extend_from_slice(&[0, 0]);
    for (auth, tag, cons, content) in [
        (neg, 10u32, false, b"NEG".to_vec()),
        (disc, 9, true, tlv(0x04, b"x")),
    ] {
        let wire = tlv(
            0x30,
            &cat(&[
                &tlv(0x02, &[1]),
                &tlv(0x60, &cat(&[&tlv(0x02, &[3]), &tlv(0x04, b"u"), &auth])),
            ]),
        );
        assert!(decode_message(&wire, DecodeLimits::default(), strict()).is_err());
        let m = dec_lenient(&wire);
        assert_eq!(
            m.op,
            ProtocolOp::BindRequest(BindRequest {
                version: 3,
                name: Octets::from("u"),
                auth: BindAuth::Other {
                    tag,
                    constructed: cons,
                    content: Octets(content),
                    raw: Octets(auth.clone()),
                },
            })
        );
        assert_eq!(encode_minimal(&m), wire, "{auth:02x?}");
    }
}

fn dec_lenient(b: &[u8]) -> LdapMessage {
    decode_message(b, DecodeLimits::default(), Tolerance::lenient())
        .unwrap_or_else(|e| panic!("{e:?}"))
        .message
}

#[test]
fn limits_are_enforced() {
    // Filter depth.
    let mut f = tlv(0x87, b"a");
    for _ in 0..40 {
        f = tlv(0xa2, &f);
    }
    let body = cat(&[
        &tlv(0x04, b""),
        &tlv(0x0a, &[2]),
        &tlv(0x0a, &[0]),
        &tlv(0x02, &[0]),
        &tlv(0x02, &[0]),
        &tlv(0x01, &[0]),
        &f,
        &tlv(0x30, b""),
    ]);
    let wire = tlv(0x30, &cat(&[&tlv(0x02, &[1]), &tlv(0x63, &body)]));
    let lim = DecodeLimits {
        max_filter_depth: 16,
        ..DecodeLimits::default()
    };
    let e = decode_message(&wire, lim, strict()).unwrap_err();
    assert_eq!(
        e.message_id,
        Some(1),
        "the ID is known, so the reply can be addressed"
    );
    assert!(matches!(
        e.error,
        BerError::Limit { .. } | BerError::TooDeep
    ));
    // Number of controls.
    let ctl = tlv(0x30, &tlv(0x04, b"1.2"));
    let many: Vec<u8> = (0..5).flat_map(|_| ctl.clone()).collect();
    let wire = tlv(
        0x30,
        &cat(&[&tlv(0x02, &[1]), &[0x42, 0x00], &tlv(0xa0, &many)]),
    );
    let lim = DecodeLimits {
        max_controls: 4,
        ..DecodeLimits::default()
    };
    assert!(decode_message(&wire, lim, strict()).is_err());
    // Requested attributes.
    let attrs: Vec<u8> = (0..20).flat_map(|_| tlv(0x04, b"cn")).collect();
    let body = cat(&[
        &tlv(0x04, b""),
        &tlv(0x0a, &[0]),
        &tlv(0x0a, &[0]),
        &tlv(0x02, &[0]),
        &tlv(0x02, &[0]),
        &tlv(0x01, &[0]),
        &tlv(0x87, b"a"),
        &tlv(0x30, &attrs),
    ]);
    let wire = tlv(0x30, &cat(&[&tlv(0x02, &[1]), &tlv(0x63, &body)]));
    let lim = DecodeLimits {
        max_attributes: 10,
        ..DecodeLimits::default()
    };
    assert!(decode_message(&wire, lim, strict()).is_err());
    // Declared size above the frame limit.
    let ctx = DecodeCtx::new(
        DecodeLimits {
            max_message_bytes: 100,
            ..DecodeLimits::default()
        },
        strict(),
    );
    assert!(matches!(
        ber::frame_len(&[0x30, 0x82, 0x01, 0x00], &ctx),
        Err(BerError::TooLarge { .. })
    ));
    assert_eq!(ber::frame_len(&[0x30, 0x05, 0x02], &ctx), Ok(None));
    assert_eq!(ber::frame_len(&[0x30, 0x01, 0x00, 0xff], &ctx), Ok(Some(3)));
}

#[test]
fn substrings_need_ordered_parts() {
    // A final part before an any part is malformed.
    let s = Filter::Substrings(Substrings {
        attribute: Octets::from("cn"),
        parts: vec![
            SubstringPart::Final(Octets::from("z")),
            SubstringPart::Any(Octets::from("a")),
        ],
    });
    let m = msg(
        1,
        ProtocolOp::SearchRequest(SearchRequest {
            base: Octets::default(),
            scope: 0,
            deref: 0,
            size_limit: 0,
            time_limit: 0,
            types_only: false,
            filter: s,
            attributes: Vec::new(),
        }),
    );
    let bytes = encode_minimal(&m);
    // Decoding is lossless (the order is checked at evaluation, which yields Undefined).
    assert_eq!(dec(&bytes), m);
}
