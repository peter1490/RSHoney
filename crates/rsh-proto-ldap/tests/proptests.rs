//! Property tests on hostile input: arbitrary and mutated bytes through the codec, the DN,
//! filter and LDIF parsers, filter evaluation, the CLDAP responder and whole connections.
//! Nothing may panic, every buffer stays bounded and every connection ends.

mod common;

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use common::*;
use proptest::prelude::*;
use rsh_proto_ldap::ber::{self, DecodeCtx, DecodeLimits, Tolerance};
use rsh_proto_ldap::dn::Dn;
use rsh_proto_ldap::eval::{EntryView, Evaluator};
use rsh_proto_ldap::filter::{Ava, Extensible, SubstringPart, Substrings};
use rsh_proto_ldap::msg::{LdapMessage, decode_message, encode_minimal};
use rsh_proto_ldap::schema::{SchemaDescriptor, Syntax};
use rsh_proto_ldap::{CldapAction, CldapResponder, DirectoryStore, Filter, MemDirectory, Octets};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn valid_messages() -> Vec<Vec<u8>> {
    let mut paged_search = LdapMessage::new(
        4,
        search(
            BASE,
            2,
            "(&(objectClass=person)(|(cn=a*b)(uid>=c)))",
            &["cn", "+"],
        ),
    );
    paged_search.controls = Some(vec![paged(5, b"")]);
    vec![
        encode_minimal(&LdapMessage::new(1, simple_bind(ALICE, "Alice-Pass-1"))),
        encode_minimal(&LdapMessage::new(
            2,
            sasl_bind("GSS-SPNEGO", Some(b"NEGOTIATE")),
        )),
        encode_minimal(&LdapMessage::new(3, search("", 0, "(objectClass=*)", &[]))),
        encode_minimal(&paged_search),
        encode_minimal(&LdapMessage::new(
            5,
            search(
                BASE,
                2,
                "(accountFlags:1.3.6.1.4.1.55555.1.1:=2)",
                &["member;range=0-*"],
            ),
        )),
        encode_minimal(&LdapMessage::new(
            6,
            rsh_proto_ldap::ProtocolOp::ExtendedRequest {
                name: Octets::from(STARTTLS_OID),
                value: None,
            },
        )),
        encode_minimal(&LdapMessage::new(
            7,
            rsh_proto_ldap::ProtocolOp::AbandonRequest(4),
        )),
    ]
}

fn mutate(mut v: Vec<u8>, edits: &[(usize, u8, u8)]) -> Vec<u8> {
    for &(pos, byte, kind) in edits {
        if v.is_empty() {
            v.push(byte);
            continue;
        }
        let i = pos % v.len();
        match kind % 4 {
            0 => v[i] = byte,
            1 => v.insert(i, byte),
            2 => {
                v.remove(i);
            }
            _ => v.truncate(i),
        }
    }
    v
}

fn attr() -> impl Strategy<Value = Octets> {
    prop_oneof![
        Just("cn"),
        Just("uid"),
        Just("objectClass"),
        Just("memberOf"),
        Just("member"),
        Just("employeeNumber"),
        Just("accountFlags"),
        Just("entryDN"),
        Just("hasChildren"),
        Just("allGroups"),
        Just("secretNote"),
        Just("unknownType"),
        Just(""),
    ]
    .prop_map(Octets::from)
}

fn value() -> impl Strategy<Value = Octets> {
    prop_oneof![
        Just(b"alice".to_vec()),
        Just(b"cn=admins,ou=groups,dc=corp,dc=example".to_vec()),
        Just(b"2".to_vec()),
        Just(b"-99999999999999999999999".to_vec()),
        Just(b"TRUE".to_vec()),
        Just(Vec::new()),
        proptest::collection::vec(any::<u8>(), 0..12),
    ]
    .prop_map(Octets)
}

fn rule() -> impl Strategy<Value = Option<Octets>> {
    prop_oneof![
        Just(None),
        Just(Some(Octets::from("1.3.6.1.4.1.55555.1.1"))),
        Just(Some(Octets::from("bitOr"))),
        Just(Some(Octets::from("1.3.6.1.4.1.55555.1.3"))),
        Just(Some(Octets::from("2.5.13.5"))),
        Just(Some(Octets::from("integerOrderingMatch"))),
        Just(Some(Octets::from("9.9.9"))),
    ]
}

fn filter() -> impl Strategy<Value = Filter> {
    let leaf = prop_oneof![
        (attr(), value()).prop_map(|(attribute, value)| Filter::Equality(Ava { attribute, value })),
        (attr(), value())
            .prop_map(|(attribute, value)| Filter::GreaterOrEqual(Ava { attribute, value })),
        (attr(), value())
            .prop_map(|(attribute, value)| Filter::LessOrEqual(Ava { attribute, value })),
        (attr(), value()).prop_map(|(attribute, value)| Filter::Approx(Ava { attribute, value })),
        attr().prop_map(Filter::Present),
        (attr(), proptest::collection::vec((0u8..3, value()), 1..4)).prop_map(
            |(attribute, parts)| {
                Filter::Substrings(Substrings {
                    attribute,
                    parts: parts
                        .into_iter()
                        .map(|(k, v)| match k {
                            0 => SubstringPart::Initial(v),
                            1 => SubstringPart::Any(v),
                            _ => SubstringPart::Final(v),
                        })
                        .collect(),
                })
            }
        ),
        (rule(), proptest::option::of(attr()), value(), any::<bool>()).prop_map(
            |(rule, attribute, value, dn_attributes)| {
                // RFC 4511: without a matching rule the type must be present.
                let attribute = if rule.is_none() && attribute.is_none() {
                    Some(Octets::from("cn"))
                } else {
                    attribute
                };
                Filter::Extensible(Extensible {
                    rule,
                    attribute,
                    value,
                    dn_attributes,
                })
            }
        ),
    ];
    leaf.prop_recursive(5, 64, 6, |inner| {
        prop_oneof![
            proptest::collection::vec(inner.clone(), 0..6).prop_map(Filter::And),
            proptest::collection::vec(inner.clone(), 0..6).prop_map(Filter::Or),
            inner.prop_map(|f| Filter::Not(Box::new(f))),
        ]
    })
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, failure_persistence: None, ..ProptestConfig::default() })]

    #[test]
    fn arbitrary_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..600)) {
        let lim = DecodeLimits::default();
        for tol in [Tolerance::default(), Tolerance::lenient()] {
            let _ = decode_message(&bytes, lim, tol);
            let ctx = DecodeCtx::new(lim, tol);
            if let Ok(Some(n)) = ber::frame_len(&bytes, &ctx) {
                prop_assert!(n <= bytes.len());
            }
        }
        let _ = Dn::parse(&bytes);
        let _ = rsh_proto_ldap::dn::normalize(&bytes);
    }

    #[test]
    fn mutated_messages_never_panic_and_redecode(
        which in 0usize..7,
        edits in proptest::collection::vec((any::<usize>(), any::<u8>(), any::<u8>()), 1..6),
    ) {
        let base = valid_messages().swap_remove(which);
        let m = mutate(base, &edits);
        let lim = DecodeLimits::default();
        if let Ok(d) = decode_message(&m, lim, Tolerance::lenient()) {
            // Whatever decoded re-encodes to something that decodes to the same message.
            let again = encode_minimal(&d.message);
            let d2 = decode_message(&again, lim, Tolerance::lenient());
            prop_assert!(d2.is_ok());
            prop_assert_eq!(d2.map(|x| x.message).ok(), Some(d.message));
        }
    }

    #[test]
    fn filter_strings_never_panic(s in "[()&|!=*~<>:a-zA-Z0-9.,\\\\ ]{0,80}") {
        if let Ok(f) = Filter::parse_str(&s) {
            let again = Filter::parse_str(&f.to_string());
            prop_assert_eq!(again.ok(), Some(f));
        }
    }

    #[test]
    fn ldif_never_panics(text in "[a-zA-Z0-9:=,;# \\-\n]{0,300}") {
        let sd = SchemaDescriptor {
            default_syntax: Syntax::CaseIgnore,
            attributes: Vec::new(),
            matching_rules: Vec::new(),
        };
        let _ = MemDirectory::from_ldif(&sd, &[BASE.to_owned()], &[], &[], &format!("dn: {BASE}\nobjectClass: top\n\n{text}"));
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, failure_persistence: None, ..ProptestConfig::default() })]

    #[test]
    fn arbitrary_filters_evaluate_within_budget(f in filter()) {
        let dir = directory();
        let p = persona("alpha");
        let none = |_: &str| false;
        let ev = Evaluator::new(dir.as_ref(), &p.matching, &none, SystemTime::now(), 50_000);
        for id in 0..dir.len() as u32 {
            if let Some(e) = dir.entry(id)
                && ev.eval(&f, EntryView { entry: e, id: Some(id) }).is_err()
            {
                break;
            }
        }
        prop_assert!(ev.steps() <= 50_000 + 10_000);
        // The wire form round-trips.
        let m = LdapMessage::new(1, rsh_proto_ldap::ProtocolOp::SearchRequest(rsh_proto_ldap::msg::SearchRequest {
            base: Octets::default(),
            scope: 2,
            deref: 0,
            size_limit: 0,
            time_limit: 0,
            types_only: false,
            filter: f.clone(),
            attributes: Vec::new(),
        }));
        let d = decode_message(&encode_minimal(&m), DecodeLimits::default(), Tolerance::default());
        prop_assert_eq!(d.map(|x| x.message).ok(), Some(m));
    }

    #[test]
    fn cldap_replies_stay_bounded(
        bytes in proptest::collection::vec(any::<u8>(), 0..300),
        which in 0usize..8,
        edits in proptest::collection::vec((any::<usize>(), any::<u8>(), any::<u8>()), 0..4),
    ) {
        let mut r = CldapResponder::new(persona("alpha"), directory()).expect("responder");
        let now = UNIX_EPOCH + Duration::from_secs(START);
        let peer = "192.0.2.1:389".parse().expect("addr");
        let input = if which < 7 { mutate(valid_messages().swap_remove(which), &edits) } else { bytes };
        for a in r.handle_datagram(now, peer, &input) {
            if let CldapAction::Reply { payload, .. } = a {
                prop_assert!(payload.len() <= 1400);
                prop_assert!(payload.len() <= input.len() * 4);
            }
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 48, failure_persistence: None, ..ProptestConfig::default() })]

    #[test]
    fn connections_always_end(
        persona_beta in any::<bool>(),
        chunks in proptest::collection::vec(
            prop_oneof![
                proptest::collection::vec(any::<u8>(), 0..200),
                (0usize..7, proptest::collection::vec((any::<usize>(), any::<u8>(), any::<u8>()), 0..3))
                    .prop_map(|(i, e)| mutate(valid_messages().swap_remove(i), &e)),
                (0usize..7).prop_map(|i| valid_messages().swap_remove(i)),
            ],
            0..8,
        ),
    ) {
        let which = if persona_beta { "beta" } else { "alpha" };
        let res: Result<(), TestCaseError> = rt().block_on(async move {
            let s = Setup::new(which);
            let (c, task) = s.start();
            let Client { io, .. } = c;
            let (mut rd, mut wr) = tokio::io::split(io);
            let reader = tokio::spawn(async move {
                let mut total = 0usize;
                let mut buf = [0u8; 4096];
                while let Ok(n) = rd.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    total += n;
                }
                total
            });
            for ch in chunks {
                if wr.write_all(&ch).await.is_err() {
                    break;
                }
            }
            let _ = wr.shutdown().await;
            let ended = tokio::time::timeout(Duration::from_secs(10), task).await;
            prop_assert!(ended.is_ok(), "connection did not end");
            let summary = ended.ok().and_then(|r| r.ok());
            if let Some(sm) = summary {
                prop_assert!(sm.largest_write < 1 << 20);
            }
            drop(wr);
            let _ = tokio::time::timeout(Duration::from_secs(5), reader).await;
            Ok(())
        });
        res?;
    }
}
