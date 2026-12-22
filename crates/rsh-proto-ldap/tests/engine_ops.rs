//! Compare, writes (refusal and per-principal overlay), extended operations, StartTLS
//! (including pipelined bytes), malformed input reactions and connection limits.

mod common;

use std::sync::Arc;

use common::*;
use rsh_base::CapturedSecret;
use rsh_proto_ldap::filter::Ava;
use rsh_proto_ldap::msg::{
    AddRequest, Change, CompareRequest, LdapMessage, ModifyDnRequest, ModifyRequest,
    PartialAttribute, encode_minimal,
};
use rsh_proto_ldap::{AnomalyKind, EndReason, LdapEvent, LdapPersona, Octets, ProtocolOp};
use tokio::io::AsyncWriteExt;

fn result_of(m: &LdapMessage) -> (i64, String) {
    let r = match &m.op {
        ProtocolOp::CompareResponse(r)
        | ProtocolOp::AddResponse(r)
        | ProtocolOp::ModifyResponse(r)
        | ProtocolOp::DelResponse(r)
        | ProtocolOp::ModifyDnResponse(r)
        | ProtocolOp::SearchResultDone(r) => r,
        ProtocolOp::ExtendedResponse { result, .. } | ProtocolOp::BindResponse { result, .. } => {
            result
        }
        o => panic!("no result in {o:?}"),
    };
    (r.code, String::from_utf8_lossy(&r.message).into_owned())
}

fn compare(dn: &str, attr: &str, value: &str) -> ProtocolOp {
    ProtocolOp::CompareRequest(CompareRequest {
        dn: Octets::from(dn),
        ava: Ava {
            attribute: Octets::from(attr),
            value: Octets::from(value),
        },
    })
}

fn pa(name: &str, values: &[&str]) -> PartialAttribute {
    PartialAttribute {
        name: Octets::from(name),
        values: values.iter().map(|v| Octets::from(*v)).collect(),
    }
}

fn add(dn: &str, attrs: Vec<PartialAttribute>) -> ProtocolOp {
    ProtocolOp::AddRequest(AddRequest {
        dn: Octets::from(dn),
        attributes: attrs,
    })
}

fn modify(dn: &str, changes: Vec<(i64, PartialAttribute)>) -> ProtocolOp {
    ProtocolOp::ModifyRequest(ModifyRequest {
        dn: Octets::from(dn),
        changes: changes
            .into_iter()
            .map(|(operation, modification)| Change {
                operation,
                modification,
            })
            .collect(),
    })
}

fn extended(oid: &str, value: Option<&[u8]>) -> ProtocolOp {
    ProtocolOp::ExtendedRequest {
        name: Octets::from(oid),
        value: value.map(|v| Octets(v.to_vec())),
    }
}

#[tokio::test]
async fn compare_outcomes() {
    let s = Setup::new("alpha");
    let (mut c, task) = s.start();
    // Anonymous may not compare in alpha.
    let r = c.request(compare(ALICE, "uid", "alice"), None).await;
    assert_eq!(result_of(&r[0]).0, 1);
    c.bind("uid=judy,ou=people,dc=corp,dc=example", "Judy-Pass-1")
        .await;
    let cases = [
        (ALICE, "uid", "ALICE", 6),
        (ALICE, "uid", "bob", 5),
        (
            ALICE,
            "memberOf",
            "CN=Staff,OU=Groups,DC=corp,DC=example",
            6,
        ),
        (ALICE, "employeeNumber", "1001", 6),
        (ALICE, "manager", "x", 16),
        (ALICE, "noSuchType", "x", 17),
        (
            "uid=heidi,ou=people,dc=corp,dc=example",
            "secretNote",
            "x",
            50,
        ),
        ("uid=ghost,ou=people,dc=corp,dc=example", "uid", "ghost", 32),
        ("bad dn", "uid", "x", 34),
    ];
    for (dn, a, v, code) in cases {
        let r = c.request(compare(dn, a, v), None).await;
        assert_eq!(result_of(&r[0]).0, code, "{dn} {a}={v}");
    }
    // A honeytoken value confirmed by compare.
    c.bind(ALICE, "Alice-Pass-1").await;
    let r = c
        .request(
            compare(
                "cn=svc-backup,ou=services,dc=corp,dc=example",
                "description",
                "temporary password spring-2026!",
            ),
            None,
        )
        .await;
    assert_eq!(result_of(&r[0]).0, 6);
    drop(c);
    task.await.unwrap();
    assert!(s.recorder.events().iter().any(|e| matches!(e,
        LdapEvent::HoneytokenRead { token, via, .. } if token == "tok-desc-backup" && via == "compare")));
    let compares = s
        .recorder
        .events()
        .iter()
        .filter(|e| matches!(e, LdapEvent::Compare { .. }))
        .count();
    assert_eq!(compares, 11);
}

#[tokio::test]
async fn writes_go_to_a_private_bounded_overlay() {
    let s = Setup::new("alpha");
    let overlay = s.overlay.clone().unwrap();
    let (mut c, task) = s.start();
    // Anonymous writes are refused.
    let r = c
        .request(
            add(
                "uid=mallory,ou=people,dc=corp,dc=example",
                vec![pa("uid", &["mallory"])],
            ),
            None,
        )
        .await;
    assert_eq!(result_of(&r[0]).0, 1);
    c.bind("uid=judy,ou=people,dc=corp,dc=example", "Judy-Pass-1")
        .await;
    // Add, then read back: visible to judy.
    let new = "uid=mallory,ou=people,dc=corp,dc=example";
    let r = c
        .request(
            add(
                new,
                vec![
                    pa("objectClass", &["top", "person"]),
                    pa("uid", &["mallory"]),
                    pa("userPassword", &["Mallory-1"]),
                ],
            ),
            None,
        )
        .await;
    assert_eq!(result_of(&r[0]), (0, String::new()));
    let seen = c
        .search(search(BASE, 2, "(uid=mallory)", &["uid"]), None)
        .await;
    assert_eq!(seen.dns(), [new]);
    let one = c
        .search(
            search("ou=people,dc=corp,dc=example", 1, "(uid=mallory)", &["1.1"]),
            None,
        )
        .await;
    assert_eq!(one.entries.len(), 1);
    // Duplicate add, add under a missing parent.
    let r = c
        .request(add(new, vec![pa("uid", &["mallory"])]), None)
        .await;
    assert_eq!(result_of(&r[0]), (68, format!("alpha: {new} exists")));
    let r = c
        .request(
            add(
                "uid=x,ou=nowhere,dc=corp,dc=example",
                vec![pa("uid", &["x"])],
            ),
            None,
        )
        .await;
    assert_eq!(result_of(&r[0]).0, 32);
    // Modify an existing entry: add, replace, delete, increment.
    let r = c
        .request(
            modify(
                ALICE,
                vec![
                    (0, pa("description", &["note one"])),
                    (2, pa("mail", &["alice@elsewhere.example"])),
                    (1, pa("sn", &[])),
                    (3, pa("employeeNumber", &["5"])),
                ],
            ),
            None,
        )
        .await;
    assert_eq!(result_of(&r[0]).0, 0);
    let r = c
        .search(
            search(
                ALICE,
                0,
                "(objectClass=*)",
                &["description", "mail", "sn", "employeeNumber"],
            ),
            None,
        )
        .await;
    assert_eq!(r.values(0, "description"), ["note one"]);
    assert_eq!(r.values(0, "mail"), ["alice@elsewhere.example"]);
    assert!(r.values(0, "sn").is_empty());
    assert_eq!(r.values(0, "employeeNumber"), ["1006"]);
    // Deleting a value that is not there.
    let r = c
        .request(modify(ALICE, vec![(1, pa("cn", &["Nobody"]))]), None)
        .await;
    assert_eq!(result_of(&r[0]).0, 16);
    // Delete: a non-leaf is refused, a leaf disappears for judy.
    let r = c
        .request(
            ProtocolOp::DelRequest(Octets::from("ou=people,dc=corp,dc=example")),
            None,
        )
        .await;
    assert_eq!(result_of(&r[0]).0, 66);
    let r = c
        .request(
            ProtocolOp::DelRequest(Octets::from("uid=dave,ou=people,dc=corp,dc=example")),
            None,
        )
        .await;
    assert_eq!(result_of(&r[0]).0, 0);
    let gone = c
        .search(search(BASE, 2, "(uid=dave)", &["1.1"]), None)
        .await;
    assert_eq!(gone.entries.len(), 0);
    // Rename.
    let r = c
        .request(
            ProtocolOp::ModifyDnRequest(ModifyDnRequest {
                dn: Octets::from("uid=erin,ou=people,dc=corp,dc=example"),
                new_rdn: Octets::from("uid=erin2"),
                delete_old_rdn: true,
                new_superior: Some(Octets::from("ou=services,dc=corp,dc=example")),
            }),
            None,
        )
        .await;
    assert_eq!(result_of(&r[0]).0, 0);
    let moved = c
        .search(
            search(
                "uid=erin2,ou=services,dc=corp,dc=example",
                0,
                "(objectClass=*)",
                &["uid"],
            ),
            None,
        )
        .await;
    assert_eq!(moved.values(0, "uid"), ["erin2"]);
    // The overlay is bounded (8 entries per principal in alpha).
    let mut full = false;
    for i in 0..20 {
        let r = c
            .request(
                add(
                    &format!("uid=bulk{i},ou=people,dc=corp,dc=example"),
                    vec![pa("uid", &["b"])],
                ),
                None,
            )
            .await;
        if result_of(&r[0]) == (51, "alpha: busy".into()) {
            full = true;
            break;
        }
    }
    assert!(full, "overlay bound reached");
    drop(c);
    task.await.unwrap();

    // Another principal (and anonymous) still sees the shared directory.
    let s2 = Setup {
        overlay: Some(Arc::clone(&overlay)),
        ..Setup::new("alpha")
    };
    let (mut c, task) = s2.start();
    c.bind(ALICE, "Alice-Pass-1").await;
    let r = c
        .search(
            search(BASE, 2, "(|(uid=mallory)(uid=erin2))", &["1.1"]),
            None,
        )
        .await;
    assert_eq!(r.entries.len(), 0);
    let r = c
        .search(search(BASE, 2, "(uid=dave)", &["1.1"]), None)
        .await;
    assert_eq!(r.entries.len(), 1);
    drop(c);
    task.await.unwrap();
    // Judy's later connection still sees her changes.
    let s3 = Setup {
        overlay: Some(Arc::clone(&overlay)),
        ..Setup::new("alpha")
    };
    let (mut c, task) = s3.start();
    c.bind("uid=judy,ou=people,dc=corp,dc=example", "Judy-Pass-1")
        .await;
    let r = c
        .search(search(BASE, 2, "(uid=mallory)", &["1.1"]), None)
        .await;
    assert_eq!(r.entries.len(), 1);
    drop(c);
    task.await.unwrap();
    assert_eq!(overlay.principals(), 1);
    // The password written through the add was captured.
    assert!(s.recorder.events().iter().any(|e| matches!(e,
        LdapEvent::PasswordWrite { credential, attribute, .. }
            if attribute == "userPassword"
            && credential.secret == CapturedSecret::Plaintext { password: "Mallory-1".into() })));
    let writes = s
        .recorder
        .events()
        .iter()
        .filter(|e| matches!(e, LdapEvent::Write(_)))
        .count();
    assert!(writes >= 10);
}

#[tokio::test]
async fn beta_refuses_writes_but_captures_passwords() {
    let mut s = Setup::new("beta");
    s.conn.tls = Some(rsh_base::TlsSummary {
        version: "TLSv1_3".into(),
        cipher_suite: "x".into(),
        sni: None,
        alpn: None,
    });
    let (mut c, task) = s.start();
    c.bind(ALICE, "Alice-Pass-1").await;
    // A UTF-16LE quoted password value.
    let quoted: Vec<u8> = "\"Winter-2026\""
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let r = c
        .request(
            ProtocolOp::ModifyRequest(ModifyRequest {
                dn: Octets::from("uid=bob,ou=people,dc=corp,dc=example"),
                changes: vec![Change {
                    operation: 2,
                    modification: PartialAttribute {
                        name: Octets::from("quotedPassword"),
                        values: vec![Octets(quoted)],
                    },
                }],
            }),
            None,
        )
        .await;
    assert_eq!(
        result_of(&r[0]),
        (53, "BETA[0053] read-only replica".into())
    );
    drop(c);
    task.await.unwrap();
    assert!(s.recorder.events().iter().any(|e| matches!(e,
        LdapEvent::PasswordWrite { credential, .. }
            if credential.secret == CapturedSecret::Plaintext { password: "Winter-2026".into() })));
}

#[tokio::test]
async fn extended_operations() {
    let s = Setup::new("alpha");
    let (mut c, task) = s.start();
    // Who am I, anonymous.
    let r = c.request(extended(WHOAMI_OID, None), None).await;
    assert!(
        matches!(&r[0].op, ProtocolOp::ExtendedResponse { result, value, name }
        if result.code == 0 && value.as_deref() == Some(&b""[..]) && name.is_none())
    );
    // Password modify needs a bound principal.
    let pm = |user: &str, old: &str, new: &str| {
        let mut v = Vec::new();
        v.extend(tlv(0x80, user.as_bytes()));
        v.extend(tlv(0x81, old.as_bytes()));
        v.extend(tlv(0x82, new.as_bytes()));
        tlv(0x30, &v)
    };
    let r = c
        .request(extended(PASSWD_OID, Some(&pm(ALICE, "old", "new"))), None)
        .await;
    assert_eq!(result_of(&r[0]).0, 1);
    c.bind(ALICE, "Alice-Pass-1").await;
    let r = c
        .request(
            extended(PASSWD_OID, Some(&pm(ALICE, "Alice-Pass-1", "Alice-Pass-2"))),
            None,
        )
        .await;
    assert_eq!(result_of(&r[0]).0, 0);
    // Malformed value.
    let r = c
        .request(extended(PASSWD_OID, Some(b"\x04\x01x")), None)
        .await;
    assert_eq!(result_of(&r[0]).0, 2);
    // Unknown operation: alpha does not echo the name.
    let r = c.request(extended("1.2.3.99", Some(b"zz")), None).await;
    assert!(
        matches!(&r[0].op, ProtocolOp::ExtendedResponse { result, name: None, .. }
        if result.code == 2 && &result.message[..] == b"alpha: unknown extended operation 1.2.3.99")
    );
    drop(c);
    task.await.unwrap();
    assert!(s.recorder.events().iter().any(|e| matches!(e,
        LdapEvent::PasswordModify { credential, new_password: Some(n), .. }
            if credential.secret == CapturedSecret::Plaintext { password: "Alice-Pass-1".into() }
            && &n[..] == b"************")));
    // The new password is in a credential event of its own.
    assert!(
        s.recorder.events().iter().any(|e| matches!(e,
        LdapEvent::PasswordWrite { credential, .. }
            if credential.secret == CapturedSecret::Plaintext { password: "Alice-Pass-2".into() }))
    );

    // beta echoes the unknown name and refuses who-am-I.
    let s = Setup::new("beta");
    let (mut c, task) = s.start();
    let r = c.request(extended("1.2.3.99", None), None).await;
    assert!(
        matches!(&r[0].op, ProtocolOp::ExtendedResponse { name: Some(n), .. } if &n[..] == b"1.2.3.99")
    );
    let r = c.request(extended(WHOAMI_OID, None), None).await;
    assert_eq!(
        result_of(&r[0]),
        (2, format!("BETA[0002] extended {WHOAMI_OID}"))
    );
    drop(c);
    task.await.unwrap();
}

#[tokio::test]
async fn start_tls_then_bind_and_search_over_tls() {
    let s = Setup::new("beta");
    let (mut c, task) = s.start();
    // beta refuses simple binds in clear.
    assert_eq!(c.bind(ALICE, "Alice-Pass-1").await.code, 13);
    let r = c.request(extended(STARTTLS_OID, None), None).await;
    assert!(
        matches!(&r[0].op, ProtocolOp::ExtendedResponse { result, name: None, .. } if result.code == 0)
    );
    let Client { io, buf, next_id } = c;
    assert!(buf.is_empty());
    let tls = tls_connect(io).await;
    let mut c = Client {
        io: tls,
        buf: Vec::new(),
        next_id,
    };
    assert_eq!(c.bind(ALICE, "Alice-Pass-1").await.code, 0);
    let r = c
        .search(search(BASE, 2, "(uid=alice)", &["uid"]), None)
        .await;
    assert_eq!(r.dns(), [ALICE]);
    // A second StartTLS: already active.
    let r = c.request(extended(STARTTLS_OID, None), None).await;
    assert_eq!(result_of(&r[0]).0, 1);
    c.io.shutdown().await.ok();
    drop(c);
    let summary = task.await.unwrap();
    assert!(summary.tls);
    assert!(s.recorder.events().iter().any(|e| matches!(
        e,
        LdapEvent::TlsStarted {
            pipelined_bytes: 0,
            ..
        }
    )));
    let binds = s.recorder.binds();
    assert!(!binds[0].tls && binds[1].tls);
}

#[tokio::test]
async fn start_tls_pipelined_bytes() {
    // alpha discards bytes sent before the handshake, then the handshake proceeds.
    let s = Setup::new("alpha");
    let (mut c, task) = s.start();
    let mut bytes = encode_minimal(&LdapMessage::new(1, extended(STARTTLS_OID, None)));
    let injected = encode_minimal(&LdapMessage::new(2, simple_bind(ALICE, "Alice-Pass-1")));
    bytes.extend_from_slice(&injected);
    c.send_raw(&bytes).await;
    let resp = c.recv().await.unwrap();
    assert!(
        matches!(&resp.op, ProtocolOp::ExtendedResponse { result, name: Some(n), .. }
        if result.code == 0 && &n[..] == STARTTLS_OID.as_bytes())
    );
    let tls = tls_connect(c.io).await;
    let mut c = Client::new(tls);
    c.next_id = 3;
    let out = c
        .search(search("", 0, "(objectClass=*)", &["vendorName"]), None)
        .await;
    assert_eq!(
        out.values(0, "vendorName"),
        ["Illustrative Directory Works"]
    );
    drop(c);
    let summary = task.await.unwrap();
    assert_eq!(summary.successful_binds, 0, "injected bind discarded");
    assert!(s.recorder.events().iter().any(|e| matches!(e,
        LdapEvent::TlsStarted { pipelined_bytes, .. } if *pipelined_bytes == injected.len())));
    assert!(s.recorder.events().iter().any(|e| matches!(
        e,
        LdapEvent::Anomaly {
            kind: AnomalyKind::StartTlsPipelined,
            ..
        }
    )));

    // beta closes on pipelined bytes.
    let s = Setup::new("beta");
    let (mut c, task) = s.start();
    c.send_raw(&bytes).await;
    let resp = c.recv().await.unwrap();
    assert!(matches!(&resp.op, ProtocolOp::ExtendedResponse { result, .. } if result.code == 0));
    assert!(c.drain().await.is_empty());
    assert_eq!(task.await.unwrap().end, EndReason::StartTlsPipelined);
}

#[tokio::test]
async fn start_tls_unavailable_without_upgrader() {
    let mut s = Setup::new("alpha");
    s.tls = false;
    let (mut c, task) = s.start();
    let r = c.request(extended(STARTTLS_OID, None), None).await;
    assert_eq!(result_of(&r[0]), (52, "alpha: TLS unavailable".into()));
    drop(c);
    task.await.unwrap();
}

#[tokio::test]
async fn malformed_input_reactions_differ_by_persona() {
    // A message whose operation body does not decode (search with a bad filter tag).
    let bad_op = tlv(
        0x30,
        &cat(&[&tlv(0x02, &[5]), &tlv(0x63, &[0x04, 0x00, 0xff])]),
    );
    // alpha answers protocolError and continues.
    let s = Setup::new("alpha");
    let (mut c, task) = s.start();
    c.send_raw(&bad_op).await;
    let m = c.recv().await.unwrap();
    assert_eq!(m.message_id, 5);
    assert!(matches!(&m.op, ProtocolOp::SearchResultDone(r) if r.code == 2));
    // Unknown operation tag [APPLICATION 30]: protocolError in an extended response.
    let unknown = tlv(0x30, &cat(&[&tlv(0x02, &[6]), &tlv(0x7e, b"")]));
    c.send_raw(&unknown).await;
    let m = c.recv().await.unwrap();
    assert!(matches!(&m.op, ProtocolOp::ExtendedResponse { result, .. } if result.code == 2));
    // A reserved length octet cannot be framed: notice of disconnection, then close.
    c.send_raw(&[0x30, 0xff, 0x41]).await;
    c.io.shutdown().await.ok();
    let rest = c.drain().await;
    assert_eq!(rest.len(), 1);
    assert_eq!(rest[0].message_id, 0);
    assert!(
        matches!(&rest[0].op, ProtocolOp::ExtendedResponse { result, name: Some(n), .. }
        if result.code == 2 && &n[..] == b"1.3.6.1.4.1.1466.20036")
    );
    assert_eq!(task.await.unwrap().end, EndReason::Malformed);
    let kinds: Vec<AnomalyKind> = s
        .recorder
        .events()
        .into_iter()
        .filter_map(|e| match e {
            LdapEvent::Anomaly { kind, .. } => Some(kind),
            _ => None,
        })
        .collect();
    assert!(kinds.contains(&AnomalyKind::BadOperation));
    assert!(kinds.contains(&AnomalyKind::UnknownOperation));

    // beta closes silently on the bad operation, and ignores unknown operations.
    let s = Setup::new("beta");
    let (mut c, task) = s.start();
    c.send_raw(&unknown).await;
    c.send_raw(&bad_op).await;
    assert!(c.drain().await.is_empty());
    assert_eq!(task.await.unwrap().end, EndReason::Malformed);
}

#[tokio::test]
async fn ber_deviations_follow_the_tolerance() {
    // Root search with a non-minimal length on the envelope (0x81 0x25 instead of 0x25).
    let m = encode_minimal(&LdapMessage::new(
        1,
        search("", 0, "(objectClass=*)", &["1.1"]),
    ));
    assert!(m[1] < 0x80);
    let mut odd = vec![0x30, 0x81];
    odd.extend_from_slice(&m[1..]);
    // alpha tolerates it and reports the deviation.
    let s = Setup::new("alpha");
    let (mut c, task) = s.start();
    c.send_raw(&odd).await;
    c.next_id = 2;
    let msgs = c
        .request(search("", 0, "(objectClass=*)", &["1.1"]), None)
        .await;
    assert!(!msgs.is_empty());
    let first = c.buf.clone();
    assert!(first.is_empty());
    drop(c);
    task.await.unwrap();
    assert!(s.recorder.events().iter().any(|e| matches!(
        e,
        LdapEvent::Anomaly {
            kind: AnomalyKind::BerDeviation,
            ..
        }
    )));
    assert_eq!(s.recorder.searches().len(), 2);
    // beta rejects it: framing is refused, the connection closes.
    let s = Setup::new("beta");
    let (mut c, task) = s.start();
    c.send_raw(&odd).await;
    assert!(c.drain().await.is_empty());
    assert_eq!(task.await.unwrap().end, EndReason::Malformed);
}

#[tokio::test]
async fn oversized_messages_and_operation_limits() {
    let mut p: LdapPersona = (*persona("alpha")).clone();
    p.limits.decode.max_message_bytes = 512;
    p.connection.max_operations = 3;
    let mut s = Setup::new("alpha");
    s.persona = Arc::new(p);
    let (mut c, task) = s.start();
    // Declares 1 MiB.
    c.send_raw(&[0x30, 0x83, 0x10, 0x00, 0x00]).await;
    let m = c.drain().await;
    assert_eq!(m.len(), 1);
    assert_eq!(m[0].message_id, 0, "notice of disconnection");
    assert_eq!(task.await.unwrap().end, EndReason::Malformed);
    // Operation limit: the fourth message gets a busy notice and the connection closes.
    let (mut c, task) = s.start();
    for _ in 0..3 {
        c.request(search("", 0, "(objectClass=*)", &["1.1"]), None)
            .await;
    }
    c.send(search("", 0, "(objectClass=*)", &["1.1"]), None)
        .await;
    let m = c.drain().await;
    assert!(
        matches!(&m[0].op, ProtocolOp::ExtendedResponse { result, .. }
        if result.code == 51 && &result.message[..] == b"alpha: too many operations")
    );
    assert_eq!(task.await.unwrap().end, EndReason::MaxOperations);
}

#[tokio::test]
async fn unbind_and_response_from_client() {
    let s = Setup::new("alpha");
    let (mut c, task) = s.start();
    c.send(ProtocolOp::UnbindRequest, None).await;
    assert!(c.drain().await.is_empty());
    assert_eq!(task.await.unwrap().end, EndReason::Unbind);
    let (mut c, task) = s.start();
    c.send(ProtocolOp::DelResponse(Default::default()), None)
        .await;
    assert!(c.drain().await.is_empty());
    assert_eq!(task.await.unwrap().end, EndReason::Malformed);
}

/// The overlay is bounded in octets as well as in entries: many small writes and one large
/// one both stop at `max_bytes_per_principal`, and a refused write leaves nothing behind.
#[tokio::test]
async fn a_principals_writes_are_bounded_in_octets() {
    let mut s = Setup::new("alpha");
    let persona = Arc::make_mut(&mut s.persona);
    persona.writes.max_entries_per_principal = 1000;
    persona.writes.max_bytes_per_principal = 4096;
    let (mut c, task) = s.start();
    c.bind("uid=judy,ou=people,dc=corp,dc=example", "Judy-Pass-1")
        .await;
    let entry = |i: usize, size: usize| {
        add(
            &format!("uid=big{i},ou=people,dc=corp,dc=example"),
            vec![pa("uid", &["b"]), pa("description", &[&"x".repeat(size)])],
        )
    };
    let mut accepted = 0;
    for i in 0..50 {
        let r = c.request(entry(i, 600), None).await;
        match result_of(&r[0]).0 {
            0 => accepted += 1,
            code => {
                assert_eq!(code, 51, "alpha: busy");
                break;
            }
        }
    }
    assert!(
        (2..=6).contains(&accepted),
        "{accepted} entries of 600 octets"
    );
    // One entry larger than the whole allowance, on an empty view.
    let (mut other, other_task) = s.start();
    other.bind(ALICE, "Alice-Pass-1").await;
    let r = other.request(entry(90, 8192), None).await;
    assert_eq!(result_of(&r[0]).0, 51);
    let r = other
        .search(search(BASE, 2, "(uid=b)", &["1.1"]), None)
        .await;
    assert_eq!(r.entries.len(), 0, "nothing of a refused write is kept");
    // Judy's view holds what was accepted, and no more.
    let r = c.search(search(BASE, 2, "(uid=b)", &["1.1"]), None).await;
    assert_eq!(r.entries.len(), accepted);
    drop((c, other));
    task.await.unwrap();
    other_task.await.unwrap();
}
