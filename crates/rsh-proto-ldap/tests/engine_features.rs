//! What the reference comparison cannot reach (no such feature in slapd, or behaviour that
//! the persona alone decides): persistent search, synchronisation resumed from a cookie,
//! declared controls, static and cancel operations, constructed values after writes,
//! bounded modify work and CLDAP directory answers.

mod common;

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use common::*;
use rsh_proto_ldap::ber::{DecodeLimits, Tolerance};
use rsh_proto_ldap::msg::{
    AddRequest, Change, Control, LdapMessage, ModifyDnRequest, ModifyRequest, PartialAttribute,
    decode_message, encode_minimal,
};
use rsh_proto_ldap::persona::{
    BerTemplate, CldapDirectory, ControlKind, ControlSpec, DeclaredResponse, ExtendedKind,
    ExtendedSpec, IntermediateSpec, Visibility,
};
use rsh_proto_ldap::{
    CldapAction, CldapResponder, LdapEvent, LdapPersona, Octets, Outcome, ProtocolOp,
};
use tokio::io::DuplexStream;

const PSEARCH: &str = "2.16.840.1.113730.3.4.3";
const ECN: &str = "2.16.840.1.113730.3.4.7";
const SYNC: &str = "1.3.6.1.4.1.4203.1.9.1.1";
const SYNC_STATE: &str = "1.3.6.1.4.1.4203.1.9.1.2";
const SYNC_DONE: &str = "1.3.6.1.4.1.4203.1.9.1.3";
const DECLARED: &str = "1.3.6.1.4.1.99999.1";
const DECLARED_RESPONSE: &str = "1.3.6.1.4.1.99999.2";
const STATIC: &str = "1.3.6.1.4.1.99999.3";
const CANCEL: &str = "1.3.6.1.1.8";

const PEOPLE: &str = "ou=people,dc=corp,dc=example";
const BOB: &str = "uid=bob,ou=people,dc=corp,dc=example";
const ADMINS: &str = "cn=admins,ou=groups,dc=corp,dc=example";
const JUDY: &str = "uid=judy,ou=people,dc=corp,dc=example";

fn with(extend: impl FnOnce(&mut LdapPersona)) -> Setup {
    let mut s = Setup::new("alpha");
    let mut p = (*s.persona).clone();
    extend(&mut p);
    p.validate().expect("persona");
    s.persona = Arc::new(p);
    s
}

fn control_spec(p: &mut LdapPersona, oid: &str, kind: ControlKind) {
    p.controls.retain(|c| c.oid != oid);
    p.controls.push(ControlSpec::new(oid, kind));
}

fn control(oid: &str, critical: bool, value: Option<Vec<u8>>) -> Control {
    Control {
        oid: Octets::from(oid),
        criticality: Some(critical),
        value: value.map(Octets),
    }
}

/// The (tag, content) elements of `b`.
fn elements(mut b: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut out = Vec::new();
    while let [tag, len, rest @ ..] = b {
        let (n, rest) = if *len < 0x80 {
            (usize::from(*len), rest)
        } else {
            let k = usize::from(*len & 0x7f);
            let n = rest[..k]
                .iter()
                .fold(0usize, |a, x| (a << 8) | usize::from(*x));
            (n, &rest[k..])
        };
        out.push((*tag, rest[..n].to_vec()));
        b = &rest[n..];
    }
    out
}

fn sequence(v: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let e = elements(v);
    assert_eq!(e[0].0, 0x30, "a SEQUENCE");
    elements(&e[0].1)
}

fn value_of(m: &LdapMessage, oid: &str) -> Option<Vec<u8>> {
    m.controls
        .as_ref()?
        .iter()
        .find(|c| c.oid.0 == oid.as_bytes())?
        .value
        .as_ref()
        .map(|v| v.0.clone())
}

fn text(o: &[u8]) -> String {
    String::from_utf8_lossy(o).into_owned()
}

fn values(m: &LdapMessage, attr: &str) -> Vec<String> {
    match &m.op {
        ProtocolOp::SearchResultEntry(e) => e
            .attributes
            .iter()
            .filter(|a| text(&a.name).eq_ignore_ascii_case(attr))
            .flat_map(|a| a.values.iter().map(|v| text(v)))
            .collect(),
        o => panic!("an entry expected, got {o:?}"),
    }
}

fn dn(m: &LdapMessage) -> String {
    match &m.op {
        ProtocolOp::SearchResultEntry(e) => text(&e.dn),
        o => panic!("an entry expected, got {o:?}"),
    }
}

fn pa(name: &str, values: &[&str]) -> PartialAttribute {
    PartialAttribute {
        name: Octets::from(name),
        values: values.iter().map(|v| Octets::from(*v)).collect(),
    }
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

fn add_person(uid: &str) -> ProtocolOp {
    ProtocolOp::AddRequest(AddRequest {
        dn: Octets::from(format!("uid={uid},{PEOPLE}")),
        attributes: vec![
            pa("objectClass", &["person"]),
            pa("cn", &[uid]),
            pa("sn", &[uid]),
        ],
    })
}

fn code(m: &LdapMessage) -> i64 {
    match &m.op {
        ProtocolOp::SearchResultDone(r)
        | ProtocolOp::ModifyResponse(r)
        | ProtocolOp::AddResponse(r)
        | ProtocolOp::DelResponse(r)
        | ProtocolOp::ModifyDnResponse(r) => r.code,
        ProtocolOp::ExtendedResponse { result, .. } => result.code,
        o => panic!("no result in {o:?}"),
    }
}

async fn ok(c: &mut Client<DuplexStream>, op: ProtocolOp) {
    let r = c.request(op, None).await;
    assert_eq!(code(r.last().expect("response")), 0, "{r:?}");
}

/// Messages until none arrives for a while.
async fn quiet(c: &mut Client<DuplexStream>) -> Vec<LdapMessage> {
    let mut out = Vec::new();
    while let Ok(Some(m)) = tokio::time::timeout(Duration::from_millis(300), c.recv()).await {
        out.push(m);
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Persistent search
// ---------------------------------------------------------------------------------------------

fn psearch_persona(p: &mut LdapPersona) {
    control_spec(
        p,
        PSEARCH,
        ControlKind::PersistentSearch {
            ecn_oid: Some(ECN.into()),
            max_per_connection: 2,
        },
    );
}

fn psearch(types: i64, changes_only: bool, return_ecs: bool) -> Control {
    let flag = |b: bool| tlv(0x01, &[if b { 0xff } else { 0 }]);
    let v = [tlv(0x02, &int(types)), flag(changes_only), flag(return_ecs)].concat();
    control(PSEARCH, true, Some(tlv(0x30, &v)))
}

/// `(changeType, previousDN)` of an entry change notification.
fn notification(m: &LdapMessage) -> (i64, Option<String>) {
    let v = value_of(m, ECN).expect("entry change notification");
    let s = sequence(&v);
    let previous = s.iter().find(|x| x.0 == 0x04).map(|x| text(&x.1));
    (i64::from(s[0].1[0]), previous)
}

/// Draft-ietf-ldapext-psearch: changes made after the search, by the same principal, are
/// sent as entries with their change type; a change mask selects them; abandon ends it.
#[tokio::test]
async fn persistent_search_reports_the_principals_changes() {
    let s = with(psearch_persona);
    let (mut a, _ta) = s.start();
    let (mut b, _tb) = s.start();
    let (mut other, _to) = s.start();
    a.bind(JUDY, "Judy-Pass-1").await;
    b.bind(JUDY, "Judy-Pass-1").await;
    other.bind(ALICE, "Alice-Pass-1").await;

    let all = a
        .send(
            search(PEOPLE, 1, "(objectClass=person)", &["cn"]),
            Some(vec![psearch(15, true, true)]),
        )
        .await;
    let deletes = a
        .send(
            search(PEOPLE, 1, "(objectClass=person)", &["cn"]),
            Some(vec![psearch(2, true, false)]),
        )
        .await;
    // changesOnly: nothing until something changes.
    assert!(quiet(&mut a).await.is_empty());

    // A third one is over the persona's limit.
    let third = a
        .request(
            search(PEOPLE, 1, "(objectClass=*)", &["cn"]),
            Some(vec![psearch(15, true, false)]),
        )
        .await;
    assert_eq!(third.len(), 1);
    assert_eq!(code(&third[0]), 51, "no room for it: {third:?}");

    // Another principal's change is invisible to judy.
    ok(
        &mut other,
        modify(BOB, vec![(2, pa("description", &["alice was here"]))]),
    )
    .await;
    assert!(quiet(&mut a).await.is_empty());

    ok(&mut b, add_person("zed")).await;
    let seen = quiet(&mut a).await;
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(
        (seen[0].message_id, dn(&seen[0])),
        (all, format!("uid=zed,{PEOPLE}"))
    );
    assert_eq!(notification(&seen[0]), (1, None));

    ok(&mut b, modify(BOB, vec![(2, pa("cn", &["Robert"]))])).await;
    let seen = quiet(&mut a).await;
    assert_eq!(seen.len(), 1);
    assert_eq!(values(&seen[0], "cn"), ["Robert"]);
    assert_eq!(notification(&seen[0]), (4, None));

    ok(
        &mut b,
        ProtocolOp::ModifyDnRequest(ModifyDnRequest {
            dn: Octets::from(BOB),
            new_rdn: Octets::from("uid=robert"),
            delete_old_rdn: true,
            new_superior: None,
        }),
    )
    .await;
    let seen = quiet(&mut a).await;
    assert_eq!(seen.len(), 1);
    assert_eq!(dn(&seen[0]), format!("uid=robert,{PEOPLE}"));
    assert_eq!(notification(&seen[0]), (8, Some(BOB.to_owned())));

    ok(
        &mut b,
        ProtocolOp::DelRequest(Octets::from(format!("uid=zed,{PEOPLE}"))),
    )
    .await;
    let seen = quiet(&mut a).await;
    // Both searches want deletions; the one without returnECs has no notification.
    let mut got: Vec<(i64, bool)> = seen
        .iter()
        .map(|m| (m.message_id, value_of(m, ECN).is_some()))
        .collect();
    got.sort_unstable();
    assert_eq!(got, [(all, true), (deletes, false)]);

    a.send(ProtocolOp::AbandonRequest(all), None).await;
    ok(&mut b, add_person("yan")).await;
    assert!(
        quiet(&mut a).await.is_empty(),
        "abandoned, and no add for the other"
    );
}

#[tokio::test]
async fn persistent_search_sends_the_current_entries_first_unless_told_not_to() {
    let s = with(psearch_persona);
    let (mut a, _t) = s.start();
    a.bind(JUDY, "Judy-Pass-1").await;
    a.send(
        search(PEOPLE, 1, "(uid=bob)", &["cn"]),
        Some(vec![psearch(15, false, false)]),
    )
    .await;
    let first = quiet(&mut a).await;
    assert_eq!(
        first.len(),
        1,
        "one entry and no SearchResultDone: {first:?}"
    );
    assert_eq!(dn(&first[0]), BOB);
}

/// `writes.visibility` says which sessions meet a write: the principal's own, its author's,
/// or everybody's. Persistent searches follow the same changes.
#[tokio::test]
async fn writes_reach_the_sessions_of_their_scope() {
    let zed = format!("uid=zed,{PEOPLE}");
    // What these see of judy's write: a session of judy's address that is not bound, one
    // bound as somebody else, and one from another address bound as somebody else.
    for (visibility, expected) in [
        (Visibility::Principal, [false, false, false]),
        (Visibility::Actor, [true, true, false]),
        (Visibility::Shared, [true, true, true]),
    ] {
        let mut s = with(|p| {
            psearch_persona(p);
            p.writes.visibility = visibility;
            p.access.anonymous.search = true;
        });
        let (mut watcher, _tw) = s.start();
        watcher.bind(ALICE, "Alice-Pass-1").await;
        watcher
            .send(
                search(PEOPLE, 1, "(uid=zed)", &["cn"]),
                Some(vec![psearch(15, true, true)]),
            )
            .await;
        assert!(quiet(&mut watcher).await.is_empty());

        let (mut writer, _t) = s.start();
        writer.bind(JUDY, "Judy-Pass-1").await;
        ok(&mut writer, add_person("zed")).await;

        let pushed = quiet(&mut watcher).await;
        assert_eq!(
            pushed.len(),
            usize::from(expected[1]),
            "{visibility:?}: {pushed:?}"
        );

        let here = s.conn.peer;
        let there = "192.0.2.77:40000".parse().expect("address");
        for (peer, bind, seen) in [
            (here, None, expected[0]),
            (here, Some((ALICE, "Alice-Pass-1")), expected[1]),
            (there, Some((ALICE, "Alice-Pass-1")), expected[2]),
            // The writer itself, on another connection, whatever the scope.
            (here, Some((JUDY, "Judy-Pass-1")), true),
        ] {
            s.conn.peer = peer;
            let (mut c, _t) = s.start();
            if let Some((name, password)) = bind {
                c.bind(name, password).await;
            }
            let r = c
                .request(search(&zed, 0, "(objectClass=*)", &["cn"]), None)
                .await;
            let code = code(r.last().expect("done"));
            assert_eq!(
                (r.len(), code),
                if seen { (2, 0) } else { (1, 32) },
                "{visibility:?}: {peer} {bind:?}: {r:?}"
            );
        }
    }
}

/// A view that is full of authors makes room for a new one by dropping the oldest.
#[tokio::test]
async fn an_actor_scope_drops_the_oldest_author() {
    let mut s = with(|p| {
        p.writes.visibility = Visibility::Actor;
        p.writes.max_principals = 2;
    });
    let zed = format!("uid=zed,{PEOPLE}");
    for (author, ip) in ["192.0.2.1:1", "192.0.2.2:1", "192.0.2.3:1"]
        .iter()
        .enumerate()
    {
        s.conn.peer = ip.parse().expect("address");
        let (mut c, _t) = s.start();
        c.bind(JUDY, "Judy-Pass-1").await;
        ok(&mut c, add_person("zed")).await;
        assert_eq!(
            s.overlay.as_ref().expect("overlay").principals(),
            (author + 1).min(2)
        );
    }
    for (ip, found) in [
        ("192.0.2.1:1", false),
        ("192.0.2.2:1", true),
        ("192.0.2.3:1", true),
    ] {
        s.conn.peer = ip.parse().expect("address");
        let (mut c, _t) = s.start();
        c.bind(JUDY, "Judy-Pass-1").await;
        let r = c
            .request(search(&zed, 0, "(objectClass=*)", &["cn"]), None)
            .await;
        assert_eq!(r.len(), if found { 2 } else { 1 }, "{ip}");
    }
}

// ---------------------------------------------------------------------------------------------
// Content synchronisation resumed from a cookie
// ---------------------------------------------------------------------------------------------

fn sync_persona(p: &mut LdapPersona) {
    control_spec(
        p,
        SYNC,
        ControlKind::ContentSync {
            state_oid: SYNC_STATE.into(),
            done_oid: SYNC_DONE.into(),
            info_name: None,
            uuid_attribute: None,
            cookie_template: "c={seq}".into(),
            max_per_connection: 2,
            refresh_deletes: false,
        },
    );
}

fn sync(mode: i64, cookie: Option<&[u8]>, reload_hint: bool) -> Control {
    let mut v = tlv(0x0a, &int(mode));
    if let Some(c) = cookie {
        v.extend(tlv(0x04, c));
    }
    if reload_hint {
        v.extend(tlv(0x01, &[0xff]));
    }
    control(SYNC, true, Some(tlv(0x30, &v)))
}

/// Entries of a finished refresh as `dn → (state, uuid)`, the done result code, the new
/// cookie and whether it was a delete phase.
async fn refresh(
    c: &mut Client<DuplexStream>,
    cookie: Option<&[u8]>,
    reload_hint: bool,
) -> (BTreeMap<String, (u8, Vec<u8>)>, i64, Vec<u8>, bool) {
    let msgs = c
        .request(
            search(PEOPLE, 1, "(objectClass=person)", &["cn"]),
            Some(vec![sync(1, cookie, reload_hint)]),
        )
        .await;
    let (done, entries) = msgs.split_last().expect("responses");
    let states = entries
        .iter()
        .map(|m| {
            let s = sequence(&value_of(m, SYNC_STATE).expect("sync state"));
            (dn(m), (s[0].1[0], s[1].1.clone()))
        })
        .collect();
    let (cookie, deletes) = match value_of(done, SYNC_DONE) {
        Some(v) => {
            let s = sequence(&v);
            (
                s.iter()
                    .find(|x| x.0 == 0x04)
                    .map(|x| x.1.clone())
                    .unwrap_or_default(),
                s.iter().any(|x| x.0 == 0x01 && x.1 != [0]),
            )
        }
        None => (Vec::new(), false),
    };
    (states, code(done), cookie, deletes)
}

/// RFC 4533: a refresh from a cookie sends only what changed since, each entry once with
/// its latest state and the UUID it had before, as a delete phase.
#[tokio::test]
async fn sync_resumes_from_its_cookie() {
    let s = with(sync_persona);
    let (mut c, _t) = s.start();
    c.bind(JUDY, "Judy-Pass-1").await;

    let (full, rc, cookie, deletes) = refresh(&mut c, None, false).await;
    assert_eq!((rc, deletes), (0, false));
    assert!(full.len() >= 8 && full.values().all(|(state, _)| *state == 1));
    assert!(full.values().all(|(_, uuid)| uuid.len() == 16));

    let carol = format!("uid=carol,{PEOPLE}");
    let dave = format!("uid=dave,{PEOPLE}");
    let zed = format!("uid=zed,{PEOPLE}");
    ok(&mut c, modify(&carol, vec![(2, pa("cn", &["one"]))])).await;
    ok(&mut c, modify(&carol, vec![(2, pa("cn", &["two"]))])).await;
    ok(&mut c, ProtocolOp::DelRequest(Octets::from(dave.clone()))).await;
    ok(&mut c, add_person("zed")).await;

    let (changes, rc, next, deletes) = refresh(&mut c, Some(&cookie), false).await;
    assert_eq!((rc, deletes), (0, true));
    assert_ne!(next, cookie);
    let states: Vec<(&str, u8)> = changes.iter().map(|(d, (s, _))| (d.as_str(), *s)).collect();
    assert_eq!(
        states,
        [(carol.as_str(), 2), (dave.as_str(), 3), (zed.as_str(), 1)]
    );
    assert_eq!(
        changes[&carol].1, full[&carol].1,
        "the same UUID after a change"
    );
    assert_eq!(changes[&dave].1, full[&dave].1, "the same UUID at deletion");

    let (none, rc, again, _) = refresh(&mut c, Some(&next), false).await;
    assert_eq!((rc, none.len()), (0, 0));
    assert_eq!(again, next);

    // refreshAndPersist from a cookie ends its refresh stage as a delete phase.
    let id = c
        .send(
            search(PEOPLE, 1, "(objectClass=person)", &["cn"]),
            Some(vec![sync(3, Some(&cookie), false)]),
        )
        .await;
    let msgs = quiet(&mut c).await;
    assert_eq!(msgs.len(), 4, "{msgs:?}");
    match &msgs[3].op {
        ProtocolOp::IntermediateResponse { value: Some(v), .. } => {
            assert_eq!(elements(v)[0].0, 0xa1, "refreshDelete");
        }
        o => panic!("{o:?}"),
    }
    assert!(msgs.iter().all(|m| m.message_id == id));
}

/// Content synchronisation follows the same scope: a session sees what others of it changed,
/// while it stays connected and from a cookie taken before.
#[tokio::test]
async fn sync_follows_the_changes_of_the_other_sessions_of_the_scope() {
    let s = with(|p| {
        sync_persona(p);
        p.writes.visibility = Visibility::Actor;
    });
    let (mut reader, _tr) = s.start();
    reader.bind(ALICE, "Alice-Pass-1").await;
    let (full, rc, cookie, _) = refresh(&mut reader, None, false).await;
    assert_eq!(rc, 0);
    let listening = reader
        .send(
            search(PEOPLE, 1, "(objectClass=person)", &["cn"]),
            Some(vec![sync(3, Some(&cookie), false)]),
        )
        .await;
    let before = quiet(&mut reader).await;
    assert_eq!(
        before.len(),
        1,
        "only the end of the refresh stage: {before:?}"
    );

    let (mut writer, _tw) = s.start();
    writer.bind(JUDY, "Judy-Pass-1").await;
    ok(&mut writer, add_person("zed")).await;

    let zed = format!("uid=zed,{PEOPLE}");
    let pushed = quiet(&mut reader).await;
    assert_eq!(pushed.len(), 1, "{pushed:?}");
    assert_eq!(
        (pushed[0].message_id, dn(&pushed[0])),
        (listening, zed.clone())
    );

    reader
        .send(ProtocolOp::AbandonRequest(listening), None)
        .await;
    let (changes, rc, _, deletes) = refresh(&mut reader, Some(&cookie), false).await;
    assert_eq!((rc, deletes), (0, true));
    assert_eq!(changes.keys().collect::<Vec<_>>(), [&zed]);
    assert!(!full.contains_key(&zed));
}

/// A cookie older than the change log, or from elsewhere: e-syncRefreshRequired (the
/// persona's outcome), or the full content when the client set reloadHint.
#[tokio::test]
async fn sync_cookie_that_cannot_be_used() {
    let s = with(sync_persona);
    let (mut c, _t) = s.start();
    c.bind(JUDY, "Judy-Pass-1").await;
    let (_, _, cookie, _) = refresh(&mut c, None, false).await;
    // More changes than the log keeps.
    for i in 0..=rsh_proto_ldap::overlay::MAX_CHANGES_PER_PRINCIPAL {
        let value = format!("{i}");
        ok(&mut c, modify(BOB, vec![(2, pa("cn", &[&value]))])).await;
    }
    let refused = s
        .persona
        .result(Outcome::SyncRefreshRequired)
        .expect("result")
        .code;
    for stale in [cookie.as_slice(), b"c=999999", b"junk"] {
        let (entries, rc, _, _) = refresh(&mut c, Some(stale), false).await;
        assert_eq!((rc, entries.len()), (refused, 0), "{}", text(stale));
    }
    let (entries, rc, fresh, deletes) = refresh(&mut c, Some(&cookie), true).await;
    assert_eq!((rc, deletes), (0, false));
    assert!(entries.len() >= 8 && entries.values().all(|(state, _)| *state == 1));
    let (_, rc, _, _) = refresh(&mut c, Some(&fresh), false).await;
    assert_eq!(rc, 0);
}

// ---------------------------------------------------------------------------------------------
// Declared controls, static and cancel operations
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn declared_control_is_answered_from_its_template_and_can_be_privileged() {
    let s = with(|p| {
        control_spec(
            p,
            DECLARED,
            ControlKind::Declared {
                privileged_only: true,
                response: Some(DeclaredResponse {
                    oid: DECLARED_RESPONSE.into(),
                    criticality: None,
                    value: Some(BerTemplate::Sequence(vec![
                        BerTemplate::Integer(3),
                        BerTemplate::CounterOctets { length: 4 },
                        BerTemplate::RandomOctets { length: 8 },
                        BerTemplate::RequestValue,
                        BerTemplate::Text("end".into()),
                    ])),
                }),
            },
        );
    });
    let request = || search(BOB, 0, "(objectClass=*)", &["cn"]);
    let asked = |critical| control(DECLARED, critical, Some(b"echo me".to_vec()));

    let (mut c, _t) = s.start();
    c.bind(JUDY, "Judy-Pass-1").await;
    let denied = c.search(request(), Some(vec![asked(true)])).await;
    assert_eq!((denied.code(), denied.entries.len()), (50, 0));
    let ignored = c.search(request(), Some(vec![asked(false)])).await;
    assert_eq!((ignored.code(), ignored.entries.len()), (0, 1));
    assert!(ignored.controls.is_empty());

    // alice is in cn=admins, the persona's privileged filter.
    c.bind(ALICE, "Alice-Pass-1").await;
    let mut seen = Vec::new();
    for _ in 0..2 {
        let out = c.search(request(), Some(vec![asked(true)])).await;
        assert_eq!(out.code(), 0);
        let ctl = out
            .controls
            .iter()
            .find(|x| x.oid.0 == DECLARED_RESPONSE.as_bytes())
            .expect("response control");
        assert_eq!(ctl.criticality, None);
        seen.push(sequence(&ctl.value.clone().expect("value").0));
    }
    let shape = |v: &[(u8, Vec<u8>)]| v.iter().map(|x| (x.0, x.1.len())).collect::<Vec<_>>();
    assert_eq!(shape(&seen[0]), [(2, 1), (4, 4), (4, 8), (4, 7), (4, 3)]);
    assert_eq!(seen[0][0].1, [3]);
    assert_eq!(seen[0][3].1, b"echo me");
    let counter = |v: &[(u8, Vec<u8>)]| u32::from_be_bytes(v[1].1.clone().try_into().unwrap());
    assert_eq!(counter(&seen[1]), counter(&seen[0]) + 1);
    assert_ne!(seen[0][2].1, seen[1][2].1, "fresh random octets");
}

fn extended(oid: &str, value: Option<&[u8]>) -> ProtocolOp {
    ProtocolOp::ExtendedRequest {
        name: Octets::from(oid),
        value: value.map(|v| Octets(v.to_vec())),
    }
}

fn spec(oid: &str, kind: ExtendedKind) -> ExtendedSpec {
    ExtendedSpec {
        oid: oid.into(),
        kind,
        anonymous: false,
        response_name: true,
        reject_value: false,
        require_value: true,
    }
}

#[tokio::test]
async fn static_operation_sends_its_intermediates_then_its_result() {
    let s = with(|p| {
        p.extended.push(spec(
            STATIC,
            ExtendedKind::Static {
                outcome: Outcome::ExtendedSuccess,
                value: Some(BerTemplate::RequestValue),
                intermediates: vec![
                    IntermediateSpec {
                        name: Some("1.3.6.1.4.1.99999.4".into()),
                        value: Some(BerTemplate::Text("first".into())),
                    },
                    IntermediateSpec {
                        name: None,
                        value: None,
                    },
                ],
            },
        ));
    });
    let (mut c, _t) = s.start();
    let anonymous = c.request(extended(STATIC, Some(b"v")), None).await;
    assert_eq!(anonymous.len(), 1);
    assert_ne!(code(&anonymous[0]), 0);
    c.bind(JUDY, "Judy-Pass-1").await;
    let without = c.request(extended(STATIC, None), None).await;
    assert_eq!((without.len(), code(&without[0])), (1, 2));

    let msgs = c.request(extended(STATIC, Some(b"payload")), None).await;
    let shapes: Vec<(Option<String>, Option<String>)> = msgs
        .iter()
        .map(|m| match &m.op {
            ProtocolOp::IntermediateResponse { name, value }
            | ProtocolOp::ExtendedResponse { name, value, .. } => (
                name.as_ref().map(|x| text(x)),
                // A template renders BER: here one OCTET STRING.
                value.as_ref().map(|x| {
                    let e = elements(x);
                    assert_eq!((e.len(), e[0].0), (1, 0x04));
                    text(&e[0].1)
                }),
            ),
            o => panic!("{o:?}"),
        })
        .collect();
    let own = |a: &str, b: &str| (Some(a.to_owned()), Some(b.to_owned()));
    assert_eq!(
        shapes,
        [
            own("1.3.6.1.4.1.99999.4", "first"),
            (None, None),
            own(STATIC, "payload"),
        ]
    );
    assert_eq!(code(&msgs[2]), 0);
}

/// RFC 3909: cancelling an open search ends it with `canceled` and answers the cancel with
/// success; anything else is not an operation that can be cancelled.
#[tokio::test]
async fn cancel_ends_an_open_search() {
    let s = with(|p| {
        psearch_persona(p);
        p.extended.push(ExtendedSpec {
            anonymous: true,
            response_name: false,
            require_value: false,
            ..spec(CANCEL, ExtendedKind::Cancel)
        });
        for (o, c) in [
            (Outcome::Canceled, 118),
            (Outcome::CancelSuccess, 0),
            (Outcome::CancelNoSuchOperation, 119),
        ] {
            let mut r = p.result(Outcome::Success).expect("success").clone();
            r.code = c;
            p.results.insert(o, r);
        }
    });
    let cancel = |id: i64| extended(CANCEL, Some(&tlv(0x30, &tlv(0x02, &int(id)))));
    let (mut c, _t) = s.start();
    c.bind(JUDY, "Judy-Pass-1").await;
    let open = c
        .send(
            search(PEOPLE, 1, "(uid=*)", &["cn"]),
            Some(vec![psearch(15, true, false)]),
        )
        .await;
    let id = c.send(cancel(open), None).await;
    let msgs = quiet(&mut c).await;
    let got: Vec<(i64, i64)> = msgs.iter().map(|m| (m.message_id, code(m))).collect();
    assert_eq!(got, [(open, 118), (id, 0)]);
    let again = c.request(cancel(open), None).await;
    assert_eq!(code(&again[0]), 119);
    // A value that is not `SEQUENCE { cancelID }`.
    let bad = c.request(extended(CANCEL, Some(b"junk")), None).await;
    assert_eq!(code(&bad[0]), 2);
}

// ---------------------------------------------------------------------------------------------
// Writes: constructed values and bounded work
// ---------------------------------------------------------------------------------------------

/// Group membership written into the overlay shows in the constructed attributes and in
/// filters on them, for the writer only.
#[tokio::test]
async fn work_on_written_values_is_paid_from_the_search_budget() {
    let s = with(|p| {
        p.writes.max_bytes_per_principal = 1 << 20;
        p.limits.max_filter_steps = 3000;
    });
    let (mut c, _t) = s.start();
    c.bind(JUDY, "Judy-Pass-1").await;
    let group = |name: &str| format!("cn={name},ou=groups,dc=corp,dc=example");
    let add_group = |name: &str, members: usize| {
        let mut values: Vec<Octets> = (0..members)
            .map(|i| Octets::from(format!("uid={name}{i},{PEOPLE}")))
            .collect();
        values.push(Octets::from(ALICE));
        ProtocolOp::AddRequest(AddRequest {
            dn: Octets::from(group(name)),
            attributes: vec![
                pa("objectClass", &["group"]),
                pa("cn", &[name]),
                PartialAttribute {
                    name: Octets::from("member"),
                    values,
                },
            ],
        })
    };
    let member_of = |name: &str| search(BASE, 2, &format!("(memberOf={})", group(name)), &["1.1"]);
    // 2,000 written values are within the budget however many entries are examined: they
    // are gone through once for the search, not once for each entry.
    ok(&mut c, add_group("one", 2000)).await;
    let out = c.search(member_of("one"), None).await;
    assert_eq!(out.code(), 0);
    assert_eq!(out.dns(), [ALICE.to_owned()]);
    // 4,000 are not.
    ok(&mut c, add_group("two", 2000)).await;
    let out = c.search(member_of("one"), None).await;
    assert_eq!(out.code(), 11, "{:?}", out.done);
    assert!(out.entries.is_empty());
    // A search that needs none of them still works.
    let out = c
        .search(search(BASE, 2, "(uid=alice)", &["uid"]), None)
        .await;
    assert_eq!(out.code(), 0);
}

#[tokio::test]
async fn chains_are_followed_through_the_principals_writes() {
    let s = Setup::new("alpha");
    let (mut c, _t) = s.start();
    c.bind(JUDY, "Judy-Pass-1").await;
    let group = |name: &str| format!("cn={name},ou=groups,dc=corp,dc=example");
    let add_group = |name: &str, member: &str| {
        ProtocolOp::AddRequest(AddRequest {
            dn: Octets::from(group(name)),
            attributes: vec![
                pa("objectClass", &["group"]),
                pa("cn", &[name]),
                pa("member", &[member]),
            ],
        })
    };
    // bob is in "inner" (added), and "inner" is in "outer" (added).
    ok(&mut c, add_group("inner", BOB)).await;
    ok(&mut c, add_group("outer", &group("inner"))).await;
    let in_chain = |name: &str| {
        search(
            PEOPLE,
            1,
            &format!("(memberOf:1.3.6.1.4.1.55555.1.3:={})", group(name)),
            &["1.1"],
        )
    };
    assert_eq!(c.search(in_chain("outer"), None).await.dns(), [BOB]);
    // Deleting the middle link breaks the chain.
    ok(&mut c, ProtocolOp::DelRequest(Octets::from(group("inner")))).await;
    assert!(c.search(in_chain("outer"), None).await.dns().is_empty());
    // So does taking the member out of a stored group.
    let admins = in_chain("admins");
    assert_eq!(c.search(admins.clone(), None).await.dns(), [ALICE]);
    ok(&mut c, modify(ADMINS, vec![(1, pa("member", &[ALICE]))])).await;
    assert!(c.search(admins, None).await.dns().is_empty());
}

#[tokio::test]
async fn constructed_values_follow_the_principals_writes() {
    let s = Setup::new("alpha");
    let (mut c, _t) = s.start();
    c.bind(JUDY, "Judy-Pass-1").await;
    let member_of = || {
        search(
            PEOPLE,
            1,
            &format!("(memberOf={ADMINS})"),
            &["uid", "memberOf", "allGroups", "entryDN", "hasChildren"],
        )
    };
    let before = c.search(member_of(), None).await;
    assert_eq!(before.dns(), [ALICE.to_owned()]);

    ok(&mut c, modify(ADMINS, vec![(0, pa("member", &[BOB]))])).await;
    ok(&mut c, add_person("zed")).await;
    let zed = format!("uid=zed,{PEOPLE}");
    ok(&mut c, modify(ADMINS, vec![(0, pa("member", &[&zed]))])).await;
    ok(&mut c, modify(ADMINS, vec![(1, pa("member", &[ALICE]))])).await;

    let after = c.search(member_of(), None).await;
    assert_eq!(after.dns(), [BOB.to_owned(), zed.clone()]);
    // bob keeps the group he was already in.
    let staff = "cn=staff,ou=groups,dc=corp,dc=example";
    assert_eq!(after.values(0, "memberOf"), [staff, ADMINS]);
    assert_eq!(after.values(1, "memberOf"), [ADMINS]);
    for i in 0..2 {
        assert!(after.values(i, "allGroups").contains(&ADMINS.to_owned()));
        assert_eq!(after.values(i, "entryDN"), [after.dns()[i].clone()]);
        assert_eq!(after.values(i, "hasChildren"), ["FALSE"]);
    }

    let (mut other, _o) = s.start();
    other
        .bind("uid=ivan,ou=people,dc=corp,dc=example", "Ivan-Pass-1")
        .await;
    assert_eq!(
        other.search(member_of(), None).await.dns(),
        [ALICE.to_owned()]
    );
}

/// A modify that would grow an entry far past the overlay's size is refused after the
/// first changes, however many values the request carries.
#[tokio::test]
async fn oversized_modify_is_refused_early() {
    let s = Setup::new("alpha");
    let (mut c, _t) = s.start();
    c.bind(JUDY, "Judy-Pass-1").await;
    let changes: Vec<(i64, PartialAttribute)> = (0..200)
        .map(|i| {
            let values: Vec<String> = (0..250).map(|j| format!("{i}-{j}")).collect();
            let values: Vec<&str> = values.iter().map(String::as_str).collect();
            (0, pa("description", &values))
        })
        .collect();
    let r = c.request(modify(BOB, changes), None).await;
    let overlay_full = s.persona.result(Outcome::OverlayFull).expect("result").code;
    assert_eq!(code(&r[0]), overlay_full);
    // Nothing of it was kept, and the connection goes on.
    let out = c
        .search(search(BOB, 0, "(objectClass=*)", &["description"]), None)
        .await;
    assert_eq!((out.code(), out.values(0, "description").len()), (0, 0));
}

/// Delete of values removes exactly one per value named, and fails whole when one is absent.
#[tokio::test]
async fn delete_of_values_is_atomic() {
    let s = Setup::new("alpha");
    let (mut c, _t) = s.start();
    c.bind(JUDY, "Judy-Pass-1").await;
    ok(
        &mut c,
        modify(BOB, vec![(2, pa("description", &["a", "b", "c"]))]),
    )
    .await;
    let no_attribute = s
        .persona
        .result(Outcome::NoSuchAttribute)
        .expect("result")
        .code;
    for gone in [&["a", "x"][..], &["A", "a"]] {
        let r = c
            .request(modify(BOB, vec![(1, pa("description", gone))]), None)
            .await;
        assert_eq!(code(&r[0]), no_attribute, "{gone:?}");
    }
    let read = || search(BOB, 0, "(objectClass=*)", &["description"]);
    assert_eq!(
        c.search(read(), None).await.values(0, "description"),
        ["a", "b", "c"]
    );
    ok(
        &mut c,
        modify(BOB, vec![(1, pa("description", &["C", "a"]))]),
    )
    .await;
    assert_eq!(c.search(read(), None).await.values(0, "description"), ["b"]);
}

// ---------------------------------------------------------------------------------------------
// CLDAP directory answers
// ---------------------------------------------------------------------------------------------

fn peer() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9)), 40000)
}

fn responder(anonymous_search: bool) -> CldapResponder {
    let mut p = (*persona("alpha")).clone();
    p.access.anonymous.search = anonymous_search;
    p.access.anonymous.hidden_attributes = vec!["mail".into()];
    let cldap = p.cldap.as_mut().expect("cldap section");
    cldap.directory = Some(CldapDirectory {
        max_entries: 3,
        max_scope: 1,
    });
    cldap.max_amplification = 20;
    cldap.max_response_bytes = 4096;
    cldap.rate.burst = 100;
    CldapResponder::new(Arc::new(p), directory()).expect("responder")
}

/// The response messages of one datagram answer, and the outcome reported.
fn ask(r: &mut CldapResponder, op: ProtocolOp) -> (String, Vec<LdapMessage>) {
    let request = encode_minimal(&LdapMessage::new(5, op));
    let actions = r.handle_datagram(UNIX_EPOCH + Duration::from_secs(START), peer(), &request);
    let mut outcome = String::new();
    let mut out = Vec::new();
    for a in actions {
        match a {
            CldapAction::Event(e) => {
                if let LdapEvent::Cldap { outcome: o, .. } = *e {
                    outcome = o;
                }
            }
            CldapAction::Reply { to, payload } => {
                assert_eq!(to, peer());
                let ctx = lenient();
                let mut rest = payload.as_slice();
                while !rest.is_empty() {
                    let n = rsh_proto_ldap::ber::frame_len(rest, &ctx)
                        .expect("framed")
                        .expect("whole");
                    let (one, more) = rest.split_at(n);
                    out.push(
                        decode_message(one, DecodeLimits::default(), Tolerance::default())
                            .expect("message")
                            .message,
                    );
                    rest = more;
                }
            }
        }
    }
    (outcome, out)
}

#[test]
fn cldap_answers_directory_searches_within_its_bounds() {
    let mut r = responder(true);
    let (outcome, msgs) = ask(&mut r, search(BOB, 0, "(objectClass=*)", &["*"]));
    assert_eq!(outcome, "answered");
    assert_eq!(msgs.len(), 2);
    assert_eq!(dn(&msgs[0]), BOB);
    assert_eq!(values(&msgs[0], "uid"), ["bob"]);
    assert!(values(&msgs[0], "mail").is_empty(), "hidden from anonymous");
    assert_eq!(code(&msgs[1]), 0);

    // At most max_entries entries, then sizeLimitExceeded.
    let (_, msgs) = ask(&mut r, search(PEOPLE, 1, "(objectClass=person)", &["uid"]));
    assert_eq!(msgs.len(), 4);
    assert_eq!(code(&msgs[3]), 4);

    // A filter on a hidden attribute finds nothing.
    let (_, msgs) = ask(
        &mut r,
        search(PEOPLE, 1, "(mail=bob@corp.example)", &["uid"]),
    );
    assert_eq!((msgs.len(), code(&msgs[0])), (1, 0));

    let (_, msgs) = ask(
        &mut r,
        search("uid=ghost,dc=corp,dc=example", 0, "(objectClass=*)", &[]),
    );
    assert_eq!((msgs.len(), code(&msgs[0])), (1, 32));

    // Deeper than max_scope, and anonymous search switched off.
    let (outcome, msgs) = ask(&mut r, search(BASE, 2, "(objectClass=*)", &[]));
    assert_eq!((outcome.as_str(), msgs.len()), ("refused", 0));
    let (outcome, msgs) = ask(
        &mut responder(false),
        search(BOB, 0, "(objectClass=*)", &[]),
    );
    assert_eq!((outcome.as_str(), msgs.len()), ("refused", 0));
}
