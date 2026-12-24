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
use rsh_proto_ldap::msg::{
    Control, LdapMessage, SearchRequest, Surplus, SurplusSite, decode_message, encode_minimal,
};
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

/// One message of every other operation and of every optional part, as seeds for mutation:
/// the vendor authentication choice, every filter choice, writes, responses with referrals,
/// extended and intermediate messages, controls with and without criticality and value.
fn other_messages() -> Vec<Vec<u8>> {
    use rsh_proto_ldap::ProtocolOp as Op;
    use rsh_proto_ldap::msg::{
        AddRequest, BindAuth, BindRequest, Change, CompareRequest, Control, LdapResult,
        ModifyDnRequest, ModifyRequest, PartialAttribute, SearchResultEntry,
    };
    let result = LdapResult {
        code: 10,
        matched_dn: Octets::from("dc=example"),
        message: Octets::from("see"),
        referral: Some(vec![Octets::from("ldap://a/")]),
    };
    let attr = PartialAttribute {
        name: Octets::from("cn"),
        values: vec![Octets::from("a"), Octets(vec![0xff, 0x00])],
    };
    let ops = vec![
        Op::BindRequest(BindRequest {
            version: 3,
            name: Octets::from("CORP\\alice"),
            auth: BindAuth::Other {
                tag: 10,
                constructed: false,
                content: Octets::from("NTLMSSP"),
                raw: Octets::default(),
            },
        }),
        search(
            BASE,
            1,
            "(&(!(cn~=x))(sn<=b)(cn=*a*b*)(cn:dn:2.5.13.5:=Fred)(|(a=*)(:1.2.3:=x)))",
            &["*"],
        ),
        Op::ModifyRequest(ModifyRequest {
            dn: Octets::from("cn=a"),
            changes: vec![Change {
                operation: 2,
                modification: attr.clone(),
            }],
        }),
        Op::AddRequest(AddRequest {
            dn: Octets::from("cn=b"),
            attributes: vec![attr.clone()],
        }),
        Op::DelRequest(Octets::from("cn=c")),
        Op::ModifyDnRequest(ModifyDnRequest {
            dn: Octets::from("cn=d"),
            new_rdn: Octets::from("cn=e"),
            delete_old_rdn: true,
            new_superior: Some(Octets::from("dc=y")),
        }),
        Op::CompareRequest(CompareRequest {
            dn: Octets::from("cn=f"),
            ava: Ava {
                attribute: Octets::from("cn"),
                value: Octets::from("f"),
            },
        }),
        Op::ExtendedRequest {
            name: Octets::from("1.3.6.1.4.1.4203.1.11.1"),
            value: Some(Octets(vec![0x30, 0x03, 0x80, 0x01, 0x61])),
        },
        Op::BindResponse {
            result: result.clone(),
            server_sasl_creds: Some(Octets(vec![9])),
        },
        Op::SearchResultEntry(SearchResultEntry {
            dn: Octets::from("cn=a"),
            attributes: vec![attr],
        }),
        Op::SearchResultReference(vec![Octets::from("ldap://c/")]),
        Op::ExtendedResponse {
            result,
            name: Some(Octets::from("1.2")),
            value: Some(Octets(vec![1, 2])),
        },
        Op::IntermediateResponse {
            name: Some(Octets::from("1.3")),
            value: Some(Octets(vec![3])),
        },
        Op::UnbindRequest,
    ];
    let mut out: Vec<Vec<u8>> = ops
        .into_iter()
        .zip(10..)
        .map(|(op, id)| encode_minimal(&LdapMessage::new(id, op)))
        .collect();
    let mut with_controls = LdapMessage::new(99, simple_bind("", ""));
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
    out.push(encode_minimal(&with_controls));
    out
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

/// The re-decode property of `mutated_messages_never_panic_and_redecode` for one input.
fn redecodes_to_itself(m: &[u8]) {
    let lim = DecodeLimits::default();
    if let Ok(d) = decode_message(m, lim, Tolerance::lenient()) {
        let again = encode_minimal(&d.message);
        let d2 = decode_message(&again, lim, Tolerance::lenient());
        assert_eq!(d2.map(|x| x.message).ok(), Some(d.message));
    }
}

/// CI (x86_64) minimal failing input of `mutated_messages_never_panic_and_redecode`:
/// `which = 3, edits = [(1985085009092179752, 96, 72)]`. It overwrites octet 43 of the paged
/// search, the filter's identifier `0xA0` (`and`, context-specific 0, constructed), with
/// `0x60` (APPLICATION 0, constructed). The decoder kept the element as an unknown filter
/// but not its class, so it re-encoded as `0xA0` and came back as `and`.
#[test]
fn regression_non_context_filter_keeps_its_class() {
    const MUTATED: &str = "30818c020104635f041264633d636f72702c64633d6578616d706c650a01020a01\
        000201000201000101006031a315040b6f626a656374436c6173730406706572736f6ea118a40c0402636e\
        3006800161820162a508040375696404016330070402636e04012ba02630240416312e322e3834302e3131\
        333535362e312e342e3331390101ff040730050201050400";
    let base = valid_messages().swap_remove(3);
    assert_eq!(base.get(43), Some(&0xa0));
    let m = mutate(base, &[(1985085009092179752, 96, 72)]);
    assert_eq!(hex::encode(&m), MUTATED);
    let d = decode_message(&m, DecodeLimits::default(), Tolerance::lenient()).expect("decodes");
    assert_eq!(d.deviations, vec![ber::Deviation::NonContextFilter]);
    let rsh_proto_ldap::ProtocolOp::SearchRequest(s) = &d.message.op else {
        panic!("{:?}", d.message.op)
    };
    assert!(matches!(
        s.filter,
        Filter::Unknown {
            class: ber::Class::Application,
            tag: 0,
            constructed: true,
            ..
        }
    ));
    // Re-encoded exactly as received.
    assert_eq!(encode_minimal(&d.message), m);
    redecodes_to_itself(&m);
    // Refused outright when the persona does not tolerate non-context filters.
    assert!(decode_message(&m, DecodeLimits::default(), Tolerance::default()).is_err());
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
        (
            rule(),
            proptest::option::of(attr()),
            value(),
            proptest::option::of(any::<bool>())
        )
            .prop_map(|(rule, attribute, value, dn_attributes)| {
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
            }),
    ];
    leaf.prop_recursive(5, 64, 6, |inner| {
        prop_oneof![
            proptest::collection::vec(inner.clone(), 0..6).prop_map(Filter::And),
            proptest::collection::vec(inner.clone(), 0..6).prop_map(Filter::Or),
            inner.prop_map(|f| Filter::Not(Box::new(f))),
        ]
    })
}

/// The nodes of `f` in pre-order: whether each one can carry surplus elements.
fn nodes(f: &Filter, out: &mut Vec<bool>) {
    match f {
        Filter::And(items) | Filter::Or(items) => {
            out.push(false);
            for i in items {
                nodes(i, out);
            }
        }
        Filter::Not(inner) => {
            out.push(true);
            nodes(inner, out);
        }
        Filter::Present(_) | Filter::Unknown { .. } => out.push(false),
        _ => out.push(true),
    }
}

/// Elements no grammar of the protocol has a place for (private class), so the decoder
/// cannot take them for an optional field.
fn surplus_elements() -> impl Strategy<Value = Vec<Octets>> {
    proptest::collection::vec(
        (0u8..31, proptest::collection::vec(any::<u8>(), 0..12)).prop_map(|(n, v)| {
            let mut e = vec![0xc0 | n, v.len() as u8];
            e.extend_from_slice(&v);
            Octets(e)
        }),
        1..4,
    )
}

/// `default` cases, or the count in `PROPTEST_CASES` (which proptest itself only applies to
/// configurations that leave `cases` at its default), for longer local runs.
fn cases(default: u32) -> u32 {
    std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
}

proptest! {
    #![proptest_config(ProptestConfig { cases: cases(512), failure_persistence: None, ..ProptestConfig::default() })]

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
    fn mutated_operations_of_every_kind_redecode(
        which in any::<prop::sample::Index>(),
        edits in proptest::collection::vec((any::<usize>(), any::<u8>(), any::<u8>()), 1..6),
    ) {
        let seeds = other_messages();
        let m = mutate(seeds[which.index(seeds.len())].clone(), &edits);
        let lim = DecodeLimits::default();
        if let Ok(d) = decode_message(&m, lim, Tolerance::lenient()) {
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
        let sd = SchemaDescriptor::new(Syntax::CaseIgnore);
        let _ = MemDirectory::from_ldif(&sd, &[BASE.to_owned()], &[], &[], &format!("dn: {BASE}\nobjectClass: top\n\n{text}"));
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: cases(256), failure_persistence: None, ..ProptestConfig::default() })]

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
    fn surplus_elements_round_trip(
        f in filter(),
        picks in proptest::collection::vec((any::<prop::sample::Index>(), surplus_elements()), 1..6),
    ) {
        let mut can = Vec::new();
        nodes(&f, &mut can);
        let mut sites: Vec<SurplusSite> = can
            .iter()
            .enumerate()
            .filter(|(_, c)| **c)
            .map(|(i, _)| SurplusSite::Filter(i as u32))
            .collect();
        sites.extend([SurplusSite::Operation, SurplusSite::Control(0)]);
        let mut m = LdapMessage::new(1, rsh_proto_ldap::ProtocolOp::SearchRequest(SearchRequest {
            base: Octets::default(),
            scope: 2,
            deref: 0,
            size_limit: 0,
            time_limit: 0,
            types_only: false,
            filter: f,
            attributes: Vec::new(),
        }));
        m.controls = Some(vec![Control { oid: Octets::from("1.2.3"), criticality: None, value: None }]);
        let mut chosen = std::collections::BTreeMap::new();
        for (at, elements) in picks {
            chosen.insert(at.index(sites.len()), elements);
        }
        // In the order the decoder reports them: filter nodes as they end (children before
        // their parent), then the operation, then the controls.
        for (at, elements) in chosen {
            m.surplus.push(Surplus { site: sites[at], elements });
        }
        let wire = encode_minimal(&m);
        let d = decode_message(&wire, DecodeLimits::default(), Tolerance::lenient());
        prop_assert!(d.is_ok(), "{d:?}");
        let mut got = d.map(|x| x.message).expect("checked");
        prop_assert_eq!(encode_minimal(&got), wire);
        got.surplus.sort_by_key(|s| sites.iter().position(|x| *x == s.site));
        prop_assert_eq!(got, m);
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
    #![proptest_config(ProptestConfig { cases: cases(48), failure_persistence: None, ..ProptestConfig::default() })]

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

/// The reading of a persona with `positional_search`.
fn positional() -> Tolerance {
    Tolerance {
        positional_search: true,
        ..Tolerance::lenient()
    }
}

/// Whether a positional reading takes the whole of `f` as the grammar does: no substrings
/// filter it would give up on, and no extensible match the grammar refuses.
fn read_whole(f: &Filter) -> bool {
    match f {
        Filter::And(items) | Filter::Or(items) => items.iter().all(read_whole),
        Filter::Not(inner) => read_whole(inner),
        Filter::Substrings(s) => {
            let n = s.parts.len();
            n > 0
                && s.parts.iter().enumerate().all(|(i, p)| match p {
                    SubstringPart::Initial(v) => i == 0 && !v.0.is_empty(),
                    SubstringPart::Any(v) => !v.0.is_empty(),
                    SubstringPart::Final(v) => i + 1 == n && !v.0.is_empty(),
                })
                // An `any` after the final, or a second final, is where the reading stops.
                && s.parts
                    .iter()
                    .rev()
                    .skip(1)
                    .all(|p| !matches!(p, SubstringPart::Final(_)))
        }
        _ => true,
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: cases(1024), failure_persistence: None, ..ProptestConfig::default() })]

    /// Read positionally, what is well formed reads as the grammar reads it.
    #[test]
    fn a_positional_reading_agrees_on_well_formed_requests(f in filter()) {
        prop_assume!(read_whole(&f));
        let request = LdapMessage::new(7, rsh_proto_ldap::ProtocolOp::SearchRequest(SearchRequest {
            base: Octets::from(BASE),
            scope: 2,
            deref: 0,
            size_limit: 0,
            time_limit: 0,
            types_only: false,
            filter: f,
            attributes: vec![Octets::from("cn"), Octets::from("+")],
        }));
        let wire = encode_minimal(&request);
        let lim = DecodeLimits { max_filter_items: 4096, ..DecodeLimits::default() };
        let tree = decode_message(&wire, lim, Tolerance::lenient()).expect("tree");
        let read = decode_message(&wire, lim, positional()).expect("positional");
        prop_assert_eq!(read.fault, None);
        prop_assert_eq!(read.message, tree.message);
        prop_assert_eq!(read.filter_raw, tree.filter_raw);
    }

    /// Whatever follows the fixed fields of a search, a positional reading ends, stays inside
    /// the message and never panics.
    #[test]
    fn a_positional_reading_survives_any_bytes(
        tail in proptest::collection::vec(prop_oneof![
            Just(0x04u8), Just(0x30), Just(0xa0), Just(0xa3), Just(0xa4), Just(0xa9),
            Just(0x87), Just(0x81), Just(0x00), Just(0x80), Just(0x7f), any::<u8>(),
        ], 0..400),
        op in prop_oneof![Just(0x63u8), Just(0x6e)],
    ) {
        let mut body = Vec::new();
        if op == 0x63 {
            body.extend_from_slice(&[4, 0, 0x0a, 1, 2, 0x0a, 1, 0, 2, 1, 0, 2, 1, 0, 1, 1, 0]);
        } else {
            body.extend_from_slice(&[4, 0]);
        }
        body.extend_from_slice(&tail);
        let mut inner = vec![2, 1, 9];
        inner.extend_from_slice(&ber::tlv(
            ber::Tag::app(u32::from(op & 0x1f), true),
            &body,
            ber::LengthForm::Minimal,
        ));
        let wire = ber::tlv(ber::Tag::SEQUENCE, &inner, ber::LengthForm::Minimal);
        let lim = DecodeLimits {
            max_filter_depth: 8,
            max_filter_items: 64,
            ..DecodeLimits::default()
        };
        if let Ok(d) = decode_message(&wire, lim, positional()) {
            prop_assert!(d.filter_raw.is_none_or(|raw| raw.len() <= wire.len()));
        }
    }
}
