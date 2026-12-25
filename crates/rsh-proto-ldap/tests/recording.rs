//! What is recorded about a request whatever happens to it: refused before it is looked
//! at, unreadable, or dropped. Its passwords are in credential fields and nowhere else.

mod common;

use std::sync::Arc;

use common::*;
use rsh_base::{CapturedCredential, CapturedSecret};
use rsh_proto_ldap::filter::Ava;
use rsh_proto_ldap::msg::{
    Change, CompareRequest, LdapMessage, ModifyRequest, PartialAttribute, encode_minimal,
};
use rsh_proto_ldap::{LdapEvent, LdapPersona, MemDirectory, Octets, Outcome, ProtocolOp};

const PW: &str = "Northwind2026!";
const OLD: &str = "Winter-2025-old";
const NEW: &str = "Spring-2027-new";
const USER: &str = "uid=jsmith,ou=people,dc=northwind-trading,dc=example";
const ASSERTION: &str = "1.3.6.1.1.12";
const PASSWD: &str = "1.3.6.1.4.1.4203.1.11.1";

fn captured() -> Setup {
    let mut s = Setup::new("alpha");
    s.persona = Arc::new(
        LdapPersona::from_yaml(&fixture("captured-openldap-2.6.10/persona.yaml")).unwrap(),
    );
    s.directory = Arc::new(
        MemDirectory::from_yaml(&fixture("captured-openldap-2.6.10/directory.yaml")).unwrap(),
    );
    s
}

/// `op` as a message carrying the controls whose elements are `controls`, as they are.
fn message(id: i64, op: ProtocolOp, controls: &[u8]) -> Vec<u8> {
    let plain = encode_minimal(&LdapMessage::new(id, op));
    let header = match plain[1] {
        n if n < 0x80 => 2,
        n => 2 + usize::from(n & 0x7f),
    };
    let mut content = plain[header..].to_vec();
    if !controls.is_empty() {
        content.extend(tlv(0xa0, controls));
    }
    tlv(0x30, &content)
}

/// A control, with `after` behind its value.
fn control(oid: &str, critical: bool, value: &[u8], after: &[u8]) -> Vec<u8> {
    let parts = [
        &tlv(0x04, oid.as_bytes())[..],
        &tlv(0x01, &[if critical { 0xff } else { 0 }]),
        &tlv(0x04, value),
        after,
    ];
    tlv(0x30, &cat(&parts))
}

/// The two control faults answered before the request is looked at.
fn faults() -> [(&'static str, Vec<u8>); 2] {
    [
        ("assertion", control(ASSERTION, true, &[0xff, 0xff], &[])),
        (
            "bytes after a value",
            control("1.2.3.4", false, b"", &tlv(0x04, b"x")),
        ),
    ]
}

async fn run(setup: &Setup, bytes: &[u8]) -> Vec<LdapEvent> {
    let (mut c, task) = setup.start();
    c.send_raw(bytes).await;
    // Nothing more: the server answers or closes, then sees the end.
    let _ = tokio::io::AsyncWriteExt::shutdown(&mut c.io).await;
    while c.recv_raw().await.is_some() {}
    task.await.unwrap();
    setup.recorder.events()
}

fn credentials(events: &[LdapEvent]) -> Vec<CapturedCredential> {
    events
        .iter()
        .filter_map(|e| match e {
            LdapEvent::Bind(b) => b.credential.clone(),
            LdapEvent::PasswordModify { credential, .. }
            | LdapEvent::PasswordWrite { credential, .. } => Some(credential.clone()),
            _ => None,
        })
        .collect()
}

fn holds(c: &CapturedCredential, secret: &str) -> bool {
    let contains = |b: &[u8]| b.windows(secret.len()).any(|w| w == secret.as_bytes());
    match &c.secret {
        CapturedSecret::Plaintext { password } => password == secret,
        CapturedSecret::PlaintextBytes { password } => contains(password),
        CapturedSecret::ChallengeResponse { response, .. } => contains(response),
        _ => false,
    }
}

/// `secret` is in a credential, and in no anomaly.
fn assert_captured(events: &[LdapEvent], secret: &str, what: &str) {
    assert!(
        credentials(events).iter().any(|c| holds(c, secret)),
        "{what}: {secret} not captured in {events:?}"
    );
    for e in events {
        if let LdapEvent::Anomaly { raw, detail, .. } = e {
            let found = raw.0.windows(secret.len()).any(|w| w == secret.as_bytes());
            assert!(
                !found && !detail.contains(secret),
                "{what}: {secret} in an anomaly {e:?}"
            );
        }
    }
}

fn password_modify(user: Option<&str>) -> ProtocolOp {
    let mut parts = Vec::new();
    if let Some(u) = user {
        parts.extend(tlv(0x80, u.as_bytes()));
    }
    parts.extend(tlv(0x81, OLD.as_bytes()));
    parts.extend(tlv(0x82, NEW.as_bytes()));
    ProtocolOp::ExtendedRequest {
        name: Octets::from(PASSWD),
        value: Some(Octets(tlv(0x30, &parts))),
    }
}

fn modify_password() -> ProtocolOp {
    ProtocolOp::ModifyRequest(ModifyRequest {
        dn: Octets::from(USER),
        changes: vec![Change {
            operation: 2,
            modification: PartialAttribute {
                name: Octets::from("userPassword"),
                values: vec![Octets::from(NEW)],
            },
        }],
    })
}

#[tokio::test]
async fn a_control_fault_records_the_request_and_its_credentials() {
    let notices = [Outcome::NoticeBadFilter, Outcome::NoticeBadControls];
    for ((what, fault), expected) in faults().into_iter().zip(notices) {
        let events = run(&captured(), &message(1, simple_bind(USER, PW), &fault)).await;
        assert_captured(&events, PW, what);
        let bind = events.iter().find_map(|e| match e {
            LdapEvent::Bind(b) => Some(b),
            _ => None,
        });
        let bind = bind.expect(what);
        // The fault answered, not the request.
        assert_eq!(bind.outcome, expected, "{what}");
        assert_eq!(bind.credential.as_ref().unwrap().mechanism, "simple-bind");

        let events = run(&captured(), &message(1, modify_password(), &fault)).await;
        assert_captured(&events, NEW, what);
        assert!(
            events.iter().any(|e| matches!(e, LdapEvent::Write(w)
                if w.op == "modify" && !w.accepted)),
            "{what}: {events:?}"
        );

        let events = run(
            &captured(),
            &message(1, password_modify(Some(USER)), &fault),
        )
        .await;
        assert_captured(&events, OLD, what);
        assert_captured(&events, NEW, what);
        assert!(
            events.iter().any(
                |e| matches!(e, LdapEvent::PasswordModify { new_password, .. }
                if new_password.as_ref().is_some_and(|n| n.0 == vec![b'*'; NEW.len()]))
            ),
            "{what}: {events:?}"
        );
    }
}

#[tokio::test]
async fn a_control_fault_records_every_other_operation() {
    let ops: [(&str, ProtocolOp); 4] = [
        ("search", search(USER, 0, "(uid=jsmith)", &[])),
        (
            "compare",
            ProtocolOp::CompareRequest(CompareRequest {
                dn: Octets::from(USER),
                ava: Ava {
                    attribute: Octets::from("sn"),
                    value: Octets::from("Smith"),
                },
            }),
        ),
        ("delete", ProtocolOp::DelRequest(Octets::from(USER))),
        (
            "extended",
            ProtocolOp::ExtendedRequest {
                name: Octets::from("1.3.6.1.4.1.4203.1.11.3"),
                value: None,
            },
        ),
    ];
    // Bytes behind a control value are answered before any operation.
    let (_, fault) = faults()[1].clone();
    for (what, op) in ops {
        let events = run(&captured(), &message(1, op, &fault)).await;
        let found = events.iter().any(|e| match e {
            LdapEvent::Search(s) => what == "search" && s.entries == 0,
            LdapEvent::Compare { .. } => what == "compare",
            LdapEvent::Write(w) => what == "delete" && !w.accepted,
            LdapEvent::Extended { .. } => what == "extended",
            _ => false,
        });
        assert!(found, "{what}: {events:?}");
    }
}

#[tokio::test]
async fn an_operation_over_the_limit_is_recorded() {
    let mut setup = captured();
    let mut p = (*setup.persona).clone();
    p.connection.max_operations = 1;
    setup.persona = Arc::new(p);
    let bytes = cat(&[
        &message(1, search(USER, 0, "(uid=jsmith)", &[]), &[]),
        &message(2, simple_bind(USER, PW), &[]),
    ]);
    let events = run(&setup, &bytes).await;
    assert_captured(&events, PW, "over the limit");
}

#[tokio::test]
async fn a_refused_bind_keeps_its_credential() {
    let unknown = tlv(0x30, &cat(&[&tlv(0x04, b"1.2.3.4"), &tlv(0x01, &[0xff])]));
    let paged = tlv(
        0x30,
        &cat(&[
            &tlv(0x04, b"1.2.840.113556.1.4.319"),
            &tlv(0x04, &tlv(0x30, &cat(&[&tlv(0x02, &[1]), &tlv(0x04, b"")]))),
        ]),
    );
    let with_version = |version: i64, op: ProtocolOp| match op {
        ProtocolOp::BindRequest(mut b) => {
            b.version = version;
            ProtocolOp::BindRequest(b)
        }
        other => other,
    };
    let plain = cat(&[b"\0jsmith\0", PW.as_bytes()]);
    let cases = [
        ("version 2 with a control", 2, paged.clone(), false),
        ("unknown critical control", 3, unknown.clone(), false),
        ("unsupported version", 4, Vec::new(), false),
        ("sasl, unsupported version", 4, Vec::new(), true),
        ("sasl, version 2 with a control", 2, paged, true),
        ("sasl, unknown critical control", 3, unknown, true),
    ];
    for (what, version, controls, sasl) in cases {
        let op = if sasl {
            sasl_bind("PLAIN", Some(&plain))
        } else {
            simple_bind(USER, PW)
        };
        let events = run(
            &captured(),
            &message(1, with_version(version, op), &controls),
        )
        .await;
        assert_captured(&events, PW, what);
        if sasl {
            // PLAIN is read, refused or not.
            let c = credentials(&events).pop().unwrap();
            assert_eq!(
                (c.mechanism.as_str(), c.username.as_deref()),
                ("sasl-plain", Some("jsmith"))
            );
        }
    }
}

#[tokio::test]
async fn a_password_modify_refused_early_keeps_both_passwords() {
    let unknown = tlv(0x30, &cat(&[&tlv(0x04, b"1.2.3.4"), &tlv(0x01, &[0xff])]));
    // Anonymous; bound, with an unknown critical control.
    let cases = [
        ("anonymous", message(1, password_modify(Some(USER)), &[])),
        (
            "critical control",
            cat(&[
                &message(1, simple_bind(USER, PW), &[]),
                &message(2, password_modify(None), &unknown),
            ]),
        ),
    ];
    for (what, bytes) in cases {
        let events = run(&captured(), &bytes).await;
        assert_captured(&events, OLD, what);
        assert_captured(&events, NEW, what);
        assert!(
            events.iter().any(|e| matches!(e,
                LdapEvent::PasswordModify { new_password, outcome, .. }
                    if new_password.as_ref().is_some_and(|n| n.0 == vec![b'*'; NEW.len()])
                        && *outcome != Outcome::PasswordModifyAccepted)),
            "{what}: {events:?}"
        );
        // The value stays out of the extended operation's own event.
        assert!(
            events
                .iter()
                .any(|e| matches!(e, LdapEvent::Extended { value: None, .. })),
            "{what}: {events:?}"
        );
    }
}

#[tokio::test]
async fn an_unreadable_password_modify_keeps_its_bytes_in_a_credential() {
    let op = ProtocolOp::ExtendedRequest {
        name: Octets::from(PASSWD),
        value: Some(Octets(cat(&[b"\x30\x7f", OLD.as_bytes()]))),
    };
    let bytes = cat(&[
        &message(1, simple_bind(USER, PW), &[]),
        &message(2, op, &[]),
    ]);
    let events = run(&captured(), &bytes).await;
    assert_captured(&events, OLD, "value that is no sequence");
    assert!(
        events
            .iter()
            .any(|e| matches!(e, LdapEvent::Anomaly { detail, raw, .. }
                if detail.contains("password modify value") && raw.0.is_empty()))
    );
}

#[tokio::test]
async fn anomalies_name_a_secret_request_by_its_length() {
    // A tolerated deviation: the bind is written with long-form lengths.
    let bind = tlv4(
        0x30,
        &cat(&[
            &tlv(0x02, &[1]),
            &tlv4(
                0x60,
                &cat(&[
                    &tlv(0x02, &[3]),
                    &tlv(0x04, USER.as_bytes()),
                    &tlv(0x80, PW.as_bytes()),
                ]),
            ),
        ]),
    );
    let setup = captured();
    let events = run(&setup, &bind).await;
    assert!(
        events
            .iter()
            .any(|e| matches!(e, LdapEvent::Anomaly { detail, raw, .. }
                if detail.contains("withheld") && raw.0.is_empty())),
        "{events:?}"
    );
    assert_captured(&events, PW, "deviation");

    // A search that names no password keeps its bytes.
    let search = tlv4(
        0x30,
        &cat(&[
            &tlv(0x02, &[1]),
            &tlv(
                0x63,
                &cat(&[
                    &tlv(0x04, b""),
                    &tlv(0x0a, &[0]),
                    &tlv(0x0a, &[0]),
                    &tlv(0x02, &[0]),
                    &tlv(0x02, &[0]),
                    &tlv(0x01, &[0]),
                    &tlv(0x87, b"objectClass"),
                    &tlv(0x30, b""),
                ]),
            ),
        ]),
    );
    let events = run(&captured(), &search).await;
    assert!(
        events
            .iter()
            .any(|e| matches!(e, LdapEvent::Anomaly { raw, .. } if raw.0 == search)),
        "{events:?}"
    );
}

#[tokio::test]
async fn bytes_that_cannot_be_read_go_into_a_credential() {
    let bind = message(1, simple_bind(USER, PW), &[]);
    let modify = message(1, modify_password(), &[]);
    // Cut short by the close; an element inside that runs past the end.
    let mut bad_bind = bind.clone();
    let at = bad_bind.len() - PW.len() - 1;
    bad_bind[at] = 0x7f;
    let mut bad_modify = modify.clone();
    let at = bad_modify.len() - NEW.len() - 1;
    bad_modify[at] = 0x7f;
    let cases: [(&str, &[u8], &str); 4] = [
        ("cut bind", &bind[..bind.len() - 2], &PW[..PW.len() - 2]),
        (
            "cut modify",
            &modify[..modify.len() - 2],
            &NEW[..NEW.len() - 2],
        ),
        ("undecodable bind", &bad_bind, PW),
        ("undecodable modify", &bad_modify, NEW),
    ];
    for (what, bytes, secret) in cases {
        let events = run(&captured(), bytes).await;
        assert_captured(&events, secret, what);
        assert!(
            events
                .iter()
                .any(|e| matches!(e, LdapEvent::Anomaly { detail, raw, .. }
                    if detail.contains("bytes withheld") && raw.0.is_empty())),
            "{what}: {events:?}"
        );
    }
}

#[tokio::test]
async fn failed_sasl_tokens_and_plain_values_are_credentials() {
    // Not of PLAIN's shape.
    let events = run(
        &Setup::new("alpha"),
        &cat(&[
            &message(1, simple_bind("", ""), &[]),
            &message(2, sasl_bind("PLAIN", Some(PW.as_bytes())), &[]),
        ]),
    )
    .await;
    assert_captured(&events, PW, "malformed PLAIN");
    // A token the exchange rejects, on the second leg.
    let events = run(
        &Setup::new("alpha"),
        &cat(&[
            &message(1, sasl_bind("GSS-SPNEGO", Some(b"first")), &[]),
            &message(2, sasl_bind("GSS-SPNEGO", Some(PW.as_bytes())), &[]),
        ]),
    )
    .await;
    assert_captured(&events, PW, "rejected token");
}

#[tokio::test]
async fn requests_behind_start_tls_are_recorded_without_their_bytes() {
    let start_tls = ProtocolOp::ExtendedRequest {
        name: Octets::from("1.3.6.1.4.1.1466.20037"),
        value: None,
    };
    let bytes = cat(&[
        &message(1, start_tls, &[]),
        &message(2, simple_bind(USER, PW), &[]),
    ]);
    let events = run(&captured(), &bytes).await;
    assert_captured(&events, PW, "behind StartTLS");
}

#[tokio::test]
async fn a_bind_with_a_name_that_is_no_dn_keeps_its_credential() {
    let events = run(&captured(), &message(1, simple_bind("jsmith", PW), &[])).await;
    let bind = events.iter().find_map(|e| match e {
        LdapEvent::Bind(b) => Some(b),
        _ => None,
    });
    let bind = bind.expect("bind recorded");
    assert_eq!(bind.outcome, Outcome::BindInvalidDn);
    assert_captured(&events, PW, "invalid DN");
    assert_eq!(
        bind.credential.as_ref().unwrap().username.as_deref(),
        Some("jsmith")
    );
}

/// Wherever a wrong declared length puts the cut, the password is recorded, whole and once.
#[tokio::test]
async fn a_password_is_recorded_wherever_a_wrong_length_cuts() {
    const SECRET: &str = "Cut-Anywhere-Secret-42";
    let change = ProtocolOp::ModifyRequest(ModifyRequest {
        dn: Octets::from(USER),
        changes: vec![Change {
            operation: 2,
            modification: PartialAttribute {
                name: Octets::from("userPassword"),
                values: vec![Octets::from(SECRET)],
            },
        }],
    });
    let requests = [
        encode_minimal(&LdapMessage::new(2, simple_bind(USER, SECRET))),
        encode_minimal(&LdapMessage::new(2, change)),
    ];
    let ahead = encode_minimal(&LdapMessage::new(1, search("", 0, "(objectClass=*)", &[])));
    let behind = encode_minimal(&LdapMessage::new(3, ProtocolOp::UnbindRequest));
    let once = |events: &[LdapEvent]| {
        credentials(events)
            .iter()
            .filter(|c| holds(c, SECRET))
            .count()
    };
    for request in &requests {
        assert!(request[1] < 0x80, "one byte of length");
        // A request ahead declares more than it has, and takes in the start of this one.
        for extra in 1..=request.len() + 3 {
            let mut bytes = ahead.clone();
            bytes[1] += u8::try_from(extra).expect("a short message");
            bytes.extend_from_slice(request);
            // Enough behind, that the frame is complete whatever it declares.
            bytes.extend_from_slice(&behind);
            let events = run(&captured(), &bytes).await;
            assert_eq!(once(&events), 1, "{extra} more declared: {events:?}");
        }
        // The request itself declares less than it has.
        for short in 1..=usize::from(request[1]) - 8 {
            let mut bytes = request.clone();
            bytes[1] -= u8::try_from(short).expect("a short message");
            let events = run(&captured(), &bytes).await;
            assert_eq!(once(&events), 1, "{short} less declared: {events:?}");
        }
    }
}

/// A request over the size limit that the persona reads to its end before judging it: what
/// came of one is recorded when the client leaves first, and nothing behind a whole one is
/// served.
#[tokio::test]
async fn an_oversize_request_read_to_its_end_is_recorded() {
    let mut setup = Setup::new("alpha");
    let mut persona = (*setup.persona).clone();
    persona.limits.decode.max_message_bytes = 1024;
    persona.limits.max_message_bytes_authenticated = None;
    persona.malformed.oversized_read_up_to = Some(1 << 20);
    setup.persona = Arc::new(persona);
    // Declares 4,096 bytes of content and sends a few hundred.
    let mut cut = vec![0x30, 0x82, 0x10, 0x00, 0x02, 0x01, 0x01];
    cut.resize(600, 0x41);
    let events = run(&setup, &cut).await;
    let recorded: Vec<&LdapEvent> = events
        .iter()
        .filter(|e| matches!(e, LdapEvent::Anomaly { raw, .. } if raw.0 == cut))
        .collect();
    assert_eq!(recorded.len(), 1, "{events:?}");
}
