//! The conversations recorded against OpenLDAP 2.6.10 (lab `openldap-2.6.10`), replayed
//! against the engine with the captured persona: the client must see the same bytes.
//!
//! The recording is `tests/fixtures/captured-openldap-2.6.10/reference.json`; take it again
//! with `cargo run --example lab_scenarios -- run` against the lab reference.

#![allow(dead_code)]

#[path = "parity/engine.rs"]
mod engine;
#[path = "parity/scenario.rs"]
mod scenario;
#[path = "parity/tlsclient.rs"]
mod tlsclient;

use std::sync::Arc;
use std::time::Duration;

use proptest::prelude::*;
use rsh_proto_ldap::msg::{
    BindAuth, BindRequest, Change, CompareRequest, Control, LdapMessage, ModifyRequest,
    PartialAttribute, ProtocolOp, SearchRequest, encode_minimal,
};
use rsh_proto_ldap::{Filter, Octets};
use scenario::Transcripts;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// The one scenario the engine does not reproduce: the reference itself does not answer
/// it the same way twice.
const VARIES: &[&str] = &[
    // An abandon sent behind its search: how much of the search gets out first is a race.
    "search-then-abandon-pipelined",
];

#[tokio::test(flavor = "multi_thread")]
async fn the_engine_answers_the_recorded_conversations_as_slapd_did() {
    let dir = engine::fixture_dir();
    let fx = engine::load(&dir);
    let read = |name: &str| std::fs::read_to_string(dir.join(name)).expect(name);
    let scenarios = scenario::parse_scenarios(&read("scenarios.yaml")).expect("scenarios");
    let reference: Transcripts = serde_json::from_str(&read("reference.json")).expect("recording");
    let tls = Arc::new(engine::RustlsUpgrader::self_signed());
    // One handler, in file order: writes stay in their principal's view, as they stayed on
    // the reference.
    let handler = engine::handler(&fx, tls.clone());
    let env: Arc<dyn rsh_base::Env> = Arc::new(rsh_base::SystemEnv::new());
    // Every recorded scenario is replayed and compared, none set aside.
    assert_eq!(scenarios.len(), 667);
    assert_eq!(reference.len(), 667);
    let mut differences = Vec::new();
    let mut compared = 0;
    for sc in &scenarios {
        assert!(!sc.slow, "{} is not replayed", sc.id);
        let got = engine::run_in_memory(sc, &fx, handler.clone(), tls.clone(), env.clone()).await;
        let want = reference
            .get(&sc.id)
            .unwrap_or_else(|| panic!("{} is not recorded", sc.id));
        differences.extend(scenario::compare(&sc.id, want, &got));
        compared += 1;
    }
    assert_eq!(compared, 667);
    let shown: Vec<String> = differences
        .iter()
        .take(20)
        .map(|d| format!("{}: {}", d.scenario, d.detail))
        .collect();
    // 666 answered byte for byte; the one that is not, by name.
    let differing: std::collections::BTreeSet<&str> =
        differences.iter().map(|d| d.scenario.as_str()).collect();
    assert_eq!(
        differing.into_iter().collect::<Vec<_>>(),
        VARIES,
        "{}",
        shown.join("\n")
    );
}

/// Bytes that look like the BER a control value holds, and bytes that do not.
fn control_value() -> impl Strategy<Value = Option<Vec<u8>>> {
    let tlv = |tag: u8, body: Vec<u8>| {
        let mut out = vec![tag, 0x82];
        out.extend_from_slice(&u16::try_from(body.len()).unwrap_or(u16::MAX).to_be_bytes());
        out.extend(body);
        out
    };
    let leaf = prop_oneof![
        proptest::collection::vec(any::<u8>(), 0..24),
        Just(b"dn:uid=jsmith,ou=people,dc=northwind-trading,dc=example".to_vec()),
        Just(b"dn:".to_vec()),
        Just(b"u:x".to_vec()),
    ];
    let element = (any::<u8>(), leaf.clone()).prop_map(move |(t, b)| tlv(t, b));
    let nested = (proptest::collection::vec(element, 0..5), any::<u8>()).prop_map(move |(e, t)| {
        let inner = e.concat();
        let wrapped = tlv(t, inner.clone());
        tlv(0x30, [wrapped, inner].concat())
    });
    prop_oneof![Just(None), leaf.prop_map(Some), nested.prop_map(Some),]
}

fn request(op: u8) -> ProtocolOp {
    let jsmith = "uid=jsmith,ou=people,dc=northwind-trading,dc=example";
    match op {
        0 => ProtocolOp::SearchRequest(SearchRequest {
            base: Octets::from("dc=northwind-trading,dc=example"),
            scope: 2,
            deref: 3,
            size_limit: 0,
            time_limit: 0,
            types_only: false,
            filter: Filter::Present(Octets::from("objectClass")),
            attributes: vec![Octets::from("*"), Octets::from("+")],
        }),
        1 => ProtocolOp::CompareRequest(CompareRequest {
            dn: Octets::from(jsmith),
            ava: rsh_proto_ldap::filter::Ava {
                attribute: Octets::from("uid"),
                value: Octets::from("jsmith"),
            },
        }),
        2 => ProtocolOp::ModifyRequest(ModifyRequest {
            dn: Octets::from(jsmith),
            changes: vec![Change {
                operation: 0,
                modification: PartialAttribute {
                    name: Octets::from("description"),
                    values: vec![Octets::from("x")],
                },
            }],
        }),
        _ => ProtocolOp::ExtendedRequest {
            name: Octets::from("1.3.6.1.4.1.4203.1.11.3"),
            value: None,
        },
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 128, failure_persistence: None, ..ProptestConfig::default() })]

    /// Any value of any control the captured persona knows, on any operation, ends in an
    /// answer or a close.
    #[test]
    fn control_values_never_panic(
        who in 0usize..3,
        op in 0u8..4,
        controls in proptest::collection::vec(
            (any::<proptest::sample::Index>(), proptest::option::of(any::<bool>()), control_value()),
            1..4,
        ),
    ) {
        let fx = engine::load(&engine::fixture_dir());
        let oids: Vec<String> = fx.persona.controls.iter().map(|c| c.oid.clone()).collect();
        let (name, password) = [
            ("", ""),
            ("uid=jsmith,ou=people,dc=northwind-trading,dc=example", "Northwind2026!"),
            ("cn=admin,dc=northwind-trading,dc=example", "LabAdmin-2026"),
        ][who];
        let bind = LdapMessage::new(1, ProtocolOp::BindRequest(BindRequest {
            version: 3,
            name: Octets::from(name),
            auth: BindAuth::Simple(Octets::from(password)),
        }));
        let mut asked = LdapMessage::new(2, request(op));
        asked.controls = Some(
            controls
                .into_iter()
                .map(|(i, criticality, value)| Control {
                    oid: Octets::from(i.get(&oids).as_str()),
                    criticality,
                    value: value.map(Octets),
                })
                .collect(),
        );
        let mut wire = encode_minimal(&bind);
        wire.extend(encode_minimal(&asked));
        run(fx, wire)?;
    }

    /// Any attribute description, options included, written by the administrator and then
    /// asked for in a filter, a selection and a compare.
    #[test]
    fn attribute_descriptions_never_panic(
        written in description(),
        asked in description(),
        operation in 0i64..3,
    ) {
        let fx = engine::load(&engine::fixture_dir());
        let jsmith = "uid=jsmith,ou=people,dc=northwind-trading,dc=example";
        let messages = [
            ProtocolOp::BindRequest(BindRequest {
                version: 3,
                name: Octets::from("cn=admin,dc=northwind-trading,dc=example"),
                auth: BindAuth::Simple(Octets::from("LabAdmin-2026")),
            }),
            ProtocolOp::ModifyRequest(ModifyRequest {
                dn: Octets::from(jsmith),
                changes: vec![Change {
                    operation,
                    modification: PartialAttribute {
                        name: Octets::from(written.as_str()),
                        values: vec![Octets::from("x")],
                    },
                }],
            }),
            ProtocolOp::SearchRequest(SearchRequest {
                base: Octets::from(jsmith),
                scope: 0,
                deref: 0,
                size_limit: 0,
                time_limit: 0,
                types_only: false,
                filter: Filter::Or(vec![
                    Filter::Present(Octets::from(asked.as_str())),
                    Filter::Present(Octets::from("objectClass")),
                ]),
                attributes: vec![Octets::from(asked.as_str()), Octets::from("name")],
            }),
            ProtocolOp::CompareRequest(CompareRequest {
                dn: Octets::from(jsmith),
                ava: rsh_proto_ldap::filter::Ava {
                    attribute: Octets::from(asked.as_str()),
                    value: Octets::from("x"),
                },
            }),
        ];
        let wire: Vec<u8> = messages
            .into_iter()
            .zip(1..)
            .flat_map(|(op, id)| encode_minimal(&LdapMessage::new(id, op)))
            .collect();
        run(fx, wire)?;
    }
}

/// Attribute descriptions: known types with tagging options, and arbitrary text.
fn description() -> impl Strategy<Value = String> {
    let option = prop_oneof![
        Just(";lang-fr".to_owned()),
        Just(";LANG-DE".to_owned()),
        Just(";binary".to_owned()),
        Just(";range=0-*".to_owned()),
        ";[a-z=-]{0,6}",
    ];
    let kind = prop_oneof![
        Just("cn".to_owned()),
        Just("name".to_owned()),
        Just("objectClass".to_owned()),
        Just("userPassword".to_owned()),
        "[a-zA-Z0-9.]{0,12}",
    ];
    prop_oneof![
        (kind, proptest::collection::vec(option, 0..6))
            .prop_map(|(kind, options)| kind + &options.concat()),
        ".{0,40}",
    ]
}

/// Sends `wire` on one connection: the engine answers and closes without panicking.
fn run(fx: engine::Fixture, wire: Vec<u8>) -> Result<(), TestCaseError> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async move {
        let tls = Arc::new(engine::RustlsUpgrader::self_signed());
        let handler = engine::handler(&fx, tls.clone());
        let env: Arc<dyn rsh_base::Env> = Arc::new(rsh_base::SystemEnv::new());
        let (mut client, server) = tokio::io::duplex(1 << 20);
        let task = tokio::spawn(async move {
            engine::serve(Box::new(server), false, &fx, handler, tls, env).await;
        });
        client.write_all(&wire).await.expect("write");
        client.shutdown().await.expect("shutdown");
        let mut answer = Vec::new();
        let read =
            tokio::time::timeout(Duration::from_secs(10), client.read_to_end(&mut answer)).await;
        prop_assert!(read.is_ok(), "no close");
        prop_assert!(task.await.is_ok(), "the connection task panicked");
        prop_assert!(!answer.is_empty());
        Ok(())
    })
}

/// What one load of a directory or one write draws anew, taken out: entry identifiers,
/// change sequence numbers, password hashes, times of the writes and generated passwords.
fn comparable(frame: &str) -> String {
    let bytes = hex::decode(frame).expect("hex");
    let limits = rsh_proto_ldap::ber::DecodeLimits {
        max_message_bytes: 64 * 1024 * 1024,
        ..Default::default()
    };
    let lenient = rsh_proto_ldap::ber::Tolerance::lenient();
    let mut message = rsh_proto_ldap::decode_message(&bytes, limits, lenient)
        .expect("a frame decodes")
        .message;
    match &mut message.op {
        ProtocolOp::SearchResultEntry(entry) => {
            for a in &mut entry.attributes {
                let name = String::from_utf8_lossy(&a.name.0).to_ascii_lowercase();
                for v in &mut a.values {
                    let time = v.0.len() >= 15
                        && v.0.ends_with(b"Z")
                        && v.0[..14].iter().all(u8::is_ascii_digit);
                    if matches!(name.as_str(), "entryuuid" | "entrycsn") || time {
                        v.0 = b"#".to_vec();
                    } else if v.0.starts_with(b"{SSHA}") {
                        v.0 = b"{SSHA}#".to_vec();
                    }
                }
            }
        }
        // SEQUENCE { genPasswd [0] eight characters }.
        ProtocolOp::ExtendedResponse { value: Some(v), .. }
            if v.0.len() == 12 && v.0.starts_with(&[0x30, 0x0a, 0x80, 0x08]) =>
        {
            v.0 = b"#".to_vec();
        }
        _ => {}
    }
    format!("{message:?}")
}

/// Whether a scenario may change the directory, so that it is replayed on its own.
fn writes(sc: &scenario::Scenario) -> bool {
    use scenario::{ReqOp, Step};
    let changes = |hexed: &str| {
        let (frames, _) = scenario::split_frames(&scenario::unhex(hexed));
        frames.iter().any(|f| {
            let lenient = rsh_proto_ldap::ber::Tolerance::lenient();
            rsh_proto_ldap::decode_message(f, Default::default(), lenient).is_ok_and(|d| {
                matches!(
                    d.message.op,
                    ProtocolOp::AddRequest(_)
                        | ProtocolOp::ModifyRequest(_)
                        | ProtocolOp::DelRequest(_)
                        | ProtocolOp::ModifyDnRequest(_)
                        | ProtocolOp::ExtendedRequest { .. }
                )
            })
        })
    };
    sc.steps.iter().any(|step| match step {
        Step::Send(r) => matches!(
            r.op,
            ReqOp::Add { .. }
                | ReqOp::Modify { .. }
                | ReqOp::Delete { .. }
                | ReqOp::ModDn { .. }
                | ReqOp::Passmod { .. }
                | ReqOp::Extended { .. }
        ),
        Step::SendHex(h) => changes(h),
        _ => false,
    })
}

/// Assertion values that are not of their attribute's syntax, compare and matched-values
/// judgments, DN and filter forms, bytes after an operation and password modify: each set
/// was recorded in file order on a freshly loaded server.
#[tokio::test(flavor = "multi_thread")]
async fn the_engine_judges_values_names_and_password_changes_as_slapd_did() {
    let dir = engine::fixture_dir();
    let fx = Arc::new(engine::load(&dir));
    let read = |name: &str| std::fs::read_to_string(dir.join(name)).expect(name);
    for (set, count) in [("compare", 643), ("rules", 274)] {
        let scenarios =
            scenario::parse_scenarios(&read(&format!("{set}-scenarios.yaml"))).expect("scenarios");
        let reference: Transcripts =
            serde_json::from_str(&read(&format!("{set}-reference.json"))).expect("recording");
        assert_eq!(scenarios.len(), count, "{set}");
        assert_eq!(reference.len(), count, "{set}");
        let tls = Arc::new(engine::RustlsUpgrader::self_signed());
        let handler = engine::handler(&fx, tls.clone());
        let env: Arc<dyn rsh_base::Env> = Arc::new(rsh_base::SystemEnv::new());
        let permits = Arc::new(tokio::sync::Semaphore::new(16));
        let mut running = tokio::task::JoinSet::new();
        for sc in scenarios {
            let alone = if writes(&sc) { 16 } else { 1 };
            let permit = permits
                .clone()
                .acquire_many_owned(alone)
                .await
                .expect("open");
            let (fx, handler, tls, env) = (fx.clone(), handler.clone(), tls.clone(), env.clone());
            running.spawn(async move {
                let got = engine::run_in_memory(&sc, &fx, handler, tls, env).await;
                drop(permit);
                (sc.id, got)
            });
        }
        let told = |t: &scenario::Transcript| -> Vec<(String, Vec<String>)> {
            t.observed
                .iter()
                .map(|o| {
                    let frames = o.frames.iter().map(|f| comparable(f));
                    (o.end.clone(), frames.collect())
                })
                .collect()
        };
        let mut failures = Vec::new();
        let mut compared = 0;
        while let Some(done) = running.join_next().await {
            let (id, got) = done.expect("a scenario panicked");
            let want = reference
                .get(&id)
                .unwrap_or_else(|| panic!("{id} is not recorded"));
            compared += 1;
            let (want, got) = (told(want), told(&got));
            if want != got {
                let first = want.iter().zip(&got).find(|(a, b)| a != b);
                failures.push(format!("{id}: reference and engine {first:.600?}"));
            }
        }
        assert_eq!(compared, count, "{set}");
        failures.sort();
        assert!(
            failures.is_empty(),
            "{set}: {} differences\n{}",
            failures.len(),
            failures.join("\n")
        );
    }
}
