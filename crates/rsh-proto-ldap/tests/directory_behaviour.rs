//! Behaviour a directory server may have, each one off until the persona declares it:
//! who may write, the attributes the server sets itself, the read controls, finer result
//! texts, stricter control checks, attribute options, class selectors and subtypes, the
//! identity after StartTLS, and searches given up by what follows them.

mod common;

use std::collections::BTreeMap;
use std::sync::Arc;

use common::*;
use rsh_proto_ldap::filter::{Ava, Filter};
use rsh_proto_ldap::msg::{
    AddRequest, Change, CompareRequest, Control, LdapMessage, ModifyDnRequest, ModifyRequest,
    PartialAttribute, encode_minimal,
};
use rsh_proto_ldap::persona::{
    ControlKind, ControlSpec, CookieFormat, Diagnostic, ExtendedKind, OperationalWrites,
    ResultSpec, Situation, Visibility, WriteAccess,
};
use rsh_proto_ldap::{LdapEvent, LdapPersona, MemDirectory, Octets, Outcome, ProtocolOp};
use tokio::io::DuplexStream;

const BOB: &str = "uid=bob,ou=people,dc=corp,dc=example";
const PEOPLE: &str = "ou=people,dc=corp,dc=example";
const JUDY: &str = "uid=judy,ou=people,dc=corp,dc=example";
const NEW: &str = "uid=new,ou=people,dc=corp,dc=example";
const ASSERTION: &str = "1.3.6.1.1.12";
const PRE_READ: &str = "1.3.6.1.1.13.1";
const POST_READ: &str = "1.3.6.1.1.13.2";
const MANAGE: &str = "2.16.840.1.113730.3.4.2";

/// Invented texts; `{…}` are the variables of each situation.
const DIAGNOSTICS: &str = r#"
value_exists: { message: "change: {attribute}: value {index} is there" }
value_repeated: { message: "{attribute}: value {index} twice" }
attribute_missing: { message: "modify/{change}: {attribute}: none" }
attribute_repeated: { code: 20, message: "{attribute} twice" }
value_invalid: { code: 21, message: "{attribute}: value {index} has the wrong syntax" }
no_user_modification: { code: 19, message: "{attribute}: the server sets it" }
add_denied: { message: "no adding here" }
modify_denied: { message: "no changing that" }
delete_denied: { message: "no deleting here" }
rename_denied: { message: "no renaming here" }
password_new_empty: { message: "empty password" }
password_user_missing: { message: "nobody" }
password_user_invalid: { code: 21, message: "not a name" }
paged_repeated: { message: "two page controls" }
paged_size_invalid: { message: "size" }
paged_value_absent: { message: "no value" }
manage_dsa_it_repeated: { message: "two manage controls" }
manage_dsa_it_value: { message: "manage takes no value" }
sort_attribute_unknown: { code: 16, message: "unknown sort key" }
control_not_applicable: { message: "not for this operation" }
pre_read_invalid: { code: 2, message: "preread value" }
filter_attribute_invalid: { message: "odd description" }
filter_attribute_empty: { message: "no description" }
compare_value_invalid: { code: 21, message: "not a value of that" }
"#;

const ACCESS: &str = r#"
denied: insufficient_access
rules:
  - { attributes: [userPassword], who: [administrators, self] }
  - { who: [administrators] }
"#;

const OPERATIONAL: &str = r#"
on_add:
  - { name: structuralObjectClass, source: structural_class }
  - { name: entryUUID, source: uuid }
  - { name: creatorsName, source: writer }
  - { name: createTimestamp, source: value, value: { rule: time, format: "%Y%m%d%H%M%SZ" } }
  - { name: modifiersName, source: writer }
on_modify:
  - { name: modifiersName, source: writer }
  - { name: modifyTimestamp, source: value, value: { rule: time, format: "%Y%m%d%H%M%S.%6Z" } }
"#;

/// A directory with object classes and subtypes, all invented.
const TYPED: &str = r#"
schema:
  default_syntax: case_ignore
  attributes:
    - { name: objectClass, oid: 2.5.4.0 }
    - { name: name }
    - { name: cn, sup: name }
    - { name: sn, sup: name }
    - { name: uid }
    - { name: dc }
    - { name: ou }
    - { name: description }
    - { name: userPassword, syntax: octet, sensitive: true, password: plain }
    - { name: entryUUID, operational: true, no_user_modification: true }
    - { name: creatorsName, syntax: dn, operational: true, no_user_modification: true }
    - { name: createTimestamp, syntax: generalized_time, operational: true }
    - { name: modifiersName, syntax: dn, operational: true }
    - { name: modifyTimestamp, syntax: generalized_time, operational: true }
    - { name: structuralObjectClass, operational: true }
  object_classes:
    - { name: top, kind: abstract, must: [objectClass] }
    - { name: domain, sup: [top], must: [dc] }
    - { name: organizationalUnit, sup: [top], must: [ou] }
    - { name: person, sup: [top], must: [cn, sn], may: [userPassword, description] }
    - { name: account, kind: auxiliary, sup: [top], may: [uid] }
naming_contexts: ["dc=corp,dc=example"]
indexes: [objectClass, uid, cn, name]
entries:
  - dn: dc=corp,dc=example
    attributes: { objectClass: [top, domain], dc: corp }
  - dn: ou=people,dc=corp,dc=example
    attributes: { objectClass: [top, organizationalUnit], ou: people }
  - dn: uid=bob,ou=people,dc=corp,dc=example
    attributes:
      objectClass: [top, person, account]
      uid: bob
      cn: Bob Example
      sn: Example
      userPassword: Bob-Pass-1
"#;

fn with(extend: impl FnOnce(&mut LdapPersona)) -> Setup {
    let mut s = Setup::new("alpha");
    let mut p = (*s.persona).clone();
    extend(&mut p);
    p.validate().expect("persona");
    s.persona = Arc::new(p);
    s
}

fn diagnostics(p: &mut LdapPersona) {
    p.diagnostics = serde_yaml_ng::from_str::<BTreeMap<Situation, Diagnostic>>(DIAGNOSTICS)
        .expect("diagnostics");
}

/// The result codes of the finer write outcomes (RFC 4511 appendix A); without them a
/// persona answers every such fault `unwillingToPerform`.
fn finer_codes(p: &mut LdapPersona) {
    for (outcome, code) in [
        (Outcome::ObjectClassViolation, 65),
        (Outcome::UndefinedAttributeType, 17),
        (Outcome::ConstraintViolation, 19),
        (Outcome::AttributeOrValueExists, 20),
        (Outcome::InvalidAttributeSyntax, 21),
    ] {
        p.results.insert(
            outcome,
            ResultSpec {
                code,
                message: String::new(),
                matched_dn: Default::default(),
                referral: None,
            },
        );
    }
}

fn typed(extend: impl FnOnce(&mut LdapPersona)) -> Setup {
    let mut s = with(extend);
    s.directory = Arc::new(MemDirectory::from_yaml(TYPED).expect("directory"));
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

/// The value of a read control asking for `attrs`.
fn selection(attrs: &[&str]) -> Vec<u8> {
    let list: Vec<u8> = attrs.iter().flat_map(|a| tlv(0x04, a.as_bytes())).collect();
    tlv(0x30, &list)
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

fn person(dn: &str) -> ProtocolOp {
    add(
        dn,
        vec![
            pa("objectClass", &["person", "account"]),
            pa("cn", &["New"]),
            pa("sn", &["New"]),
            pa("uid", &["new"]),
        ],
    )
}

fn modify(dn: &str, operation: i64, attr: &str, values: &[&str]) -> ProtocolOp {
    ProtocolOp::ModifyRequest(ModifyRequest {
        dn: Octets::from(dn),
        changes: vec![Change {
            operation,
            modification: pa(attr, values),
        }],
    })
}

fn delete(dn: &str) -> ProtocolOp {
    ProtocolOp::DelRequest(Octets::from(dn))
}

fn rename(dn: &str, rdn: &str) -> ProtocolOp {
    ProtocolOp::ModifyDnRequest(ModifyDnRequest {
        dn: Octets::from(dn),
        new_rdn: Octets::from(rdn),
        delete_old_rdn: true,
        new_superior: None,
    })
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

fn password(user: Option<&str>, new: Option<&str>) -> ProtocolOp {
    let mut fields = Vec::new();
    if let Some(u) = user {
        fields.extend(tlv(0x80, u.as_bytes()));
    }
    if let Some(n) = new {
        fields.extend(tlv(0x82, n.as_bytes()));
    }
    ProtocolOp::ExtendedRequest {
        name: Octets::from(PASSWD_OID),
        value: Some(Octets(tlv(0x30, &fields))),
    }
}

fn result(m: &LdapMessage) -> (i64, String) {
    let r = match &m.op {
        ProtocolOp::SearchResultDone(r)
        | ProtocolOp::ModifyResponse(r)
        | ProtocolOp::AddResponse(r)
        | ProtocolOp::DelResponse(r)
        | ProtocolOp::ModifyDnResponse(r)
        | ProtocolOp::CompareResponse(r) => r,
        ProtocolOp::ExtendedResponse { result, .. } => result,
        ProtocolOp::BindResponse { result, .. } => result,
        o => panic!("no result in {o:?}"),
    };
    (r.code, String::from_utf8_lossy(&r.message).into_owned())
}

async fn answer(
    c: &mut Client<DuplexStream>,
    op: ProtocolOp,
    controls: Option<Vec<Control>>,
) -> (i64, String) {
    let r = c.request(op, controls).await;
    result(r.last().expect("response"))
}

fn said(code: i64, message: &str) -> (i64, String) {
    (code, message.to_owned())
}

/// The attribute names and first values of the entry a read control returned.
fn read_back(m: &LdapMessage, oid: &str) -> (String, Vec<(String, Vec<String>)>) {
    let value = m
        .controls
        .iter()
        .flatten()
        .find(|c| &*c.oid == oid.as_bytes())
        .and_then(|c| c.value.clone())
        .expect("read control");
    // The value is a SearchResultEntry: wrap it in a message to decode it.
    let mut message = tlv(0x02, &[1]);
    message.extend_from_slice(&value);
    let d = rsh_proto_ldap::msg::decode_message(
        &tlv(0x30, &message),
        rsh_proto_ldap::ber::DecodeLimits::default(),
        rsh_proto_ldap::ber::Tolerance::lenient(),
    )
    .expect("entry");
    let ProtocolOp::SearchResultEntry(e) = d.message.op else {
        panic!("not an entry: {:?}", d.message.op);
    };
    (
        String::from_utf8_lossy(&e.dn).into_owned(),
        e.attributes
            .iter()
            .map(|a| {
                (
                    String::from_utf8_lossy(&a.name).into_owned(),
                    a.values
                        .iter()
                        .map(|v| String::from_utf8_lossy(v).into_owned())
                        .collect(),
                )
            })
            .collect(),
    )
}

#[tokio::test]
async fn write_access_decides_who_writes_what() {
    let s = typed(|p| {
        diagnostics(p);
        p.writes.access = Some(serde_yaml_ng::from_str::<WriteAccess>(ACCESS).expect("access"));
    });
    // Bob is an ordinary user of the typed directory.
    let (mut c, _t) = s.start();
    assert_eq!(c.bind(BOB, "Bob-Pass-1").await.code, 0);
    assert_eq!(
        answer(&mut c, person(NEW), None).await,
        said(50, "no adding here")
    );
    for dn in [BOB, PEOPLE] {
        assert_eq!(
            answer(&mut c, modify(dn, 2, "description", &["x"]), None).await,
            said(50, "no changing that"),
            "{dn}"
        );
    }
    // Without a change it still is a write.
    let nothing = ProtocolOp::ModifyRequest(ModifyRequest {
        dn: Octets::from(PEOPLE),
        changes: Vec::new(),
    });
    assert_eq!(
        answer(&mut c, nothing, None).await,
        said(50, "no changing that")
    );
    assert_eq!(
        answer(&mut c, delete(BOB), None).await,
        said(50, "no deleting here")
    );
    assert_eq!(
        answer(&mut c, rename(BOB, "uid=b2"), None).await,
        said(50, "no renaming here")
    );
    // The one attribute a user may change on their own entry, and only there.
    assert_eq!(
        answer(&mut c, modify(BOB, 2, "userPassword", &["n"]), None).await,
        said(0, "")
    );
    assert_eq!(answer(&mut c, password(None, Some("n2")), None).await.0, 0);
    assert_eq!(
        answer(&mut c, password(Some(PEOPLE), Some("n")), None)
            .await
            .0,
        50
    );
    assert_eq!(
        answer(
            &mut c,
            password(Some("uid=zz,dc=corp,dc=example"), Some("n")),
            None
        )
        .await,
        said(32, "nobody")
    );
    assert_eq!(
        answer(&mut c, password(Some("zz"), Some("n")), None).await,
        said(21, "not a name")
    );
    assert_eq!(
        answer(&mut c, password(None, Some("")), None).await,
        said(53, "empty password")
    );
    // Every attempt was recorded, refused or not.
    let events = s.recorder.events();
    let writes = events
        .iter()
        .filter(|e| matches!(e, LdapEvent::Write(_)))
        .count();
    let passwords = events
        .iter()
        .filter(|e| matches!(e, LdapEvent::PasswordModify { .. }))
        .count();
    assert_eq!((writes, passwords), (7, 5));
}

#[tokio::test]
async fn server_set_attributes_and_read_controls() {
    let s = typed(|p| {
        finer_codes(p);
        diagnostics(p);
        p.writes.schema_checks = true;
        p.writes.operational =
            Some(serde_yaml_ng::from_str::<OperationalWrites>(OPERATIONAL).expect("operational"));
        control_spec(p, PRE_READ, ControlKind::PreRead);
        control_spec(p, POST_READ, ControlKind::PostRead);
    });
    let (mut c, _t) = s.start();
    assert_eq!(c.bind(BOB, "Bob-Pass-1").await.code, 0);
    let asked = |attrs: &[&str]| vec![control(POST_READ, true, Some(selection(attrs)))];
    let r = c.request(person(NEW), Some(asked(&["cn", "+"]))).await;
    assert_eq!(result(&r[0]).0, 0, "{r:?}");
    let (dn, attrs) = read_back(&r[0], POST_READ);
    assert_eq!(dn, NEW);
    let names: Vec<&str> = attrs.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(
        names,
        [
            "cn",
            "structuralObjectClass",
            "entryUUID",
            "creatorsName",
            "createTimestamp",
            "modifiersName"
        ]
    );
    let value = |attrs: &[(String, Vec<String>)], name: &str| {
        attrs
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.join("|"))
            .unwrap_or_default()
    };
    assert_eq!(value(&attrs, "structuralObjectClass"), "person");
    assert_eq!(value(&attrs, "creatorsName"), BOB);
    assert_eq!(value(&attrs, "entryUUID").len(), 36);
    assert_eq!(value(&attrs, "createTimestamp").len(), 15);

    // The client may not set them.
    assert_eq!(
        answer(&mut c, modify(NEW, 2, "entryUUID", &["x"]), None).await,
        said(19, "entryUUID: the server sets it")
    );
    // Pre-read shows the entry as it was, post-read as it is, with what the server set.
    let r = c
        .request(
            modify(NEW, 2, "description", &["after"]),
            Some(vec![
                control(PRE_READ, true, Some(selection(&["description", "cn"]))),
                control(
                    POST_READ,
                    false,
                    Some(selection(&["description", "modifyTimestamp"])),
                ),
            ]),
        )
        .await;
    assert_eq!(result(&r[0]).0, 0, "{r:?}");
    assert_eq!(
        read_back(&r[0], PRE_READ).1,
        [("cn".into(), vec!["New".into()])]
    );
    let (_, after) = read_back(&r[0], POST_READ);
    assert_eq!(value(&after, "description"), "after");
    assert_eq!(value(&after, "modifyTimestamp").len(), 22);
    let r = c
        .request(
            delete(NEW),
            Some(vec![control(PRE_READ, true, Some(selection(&["uid"])))]),
        )
        .await;
    assert_eq!(
        read_back(&r[0], PRE_READ).1,
        [("uid".into(), vec!["new".into()])]
    );

    // Where the control does not belong.
    let critical = vec![control(PRE_READ, true, Some(selection(&["uid"])))];
    assert_eq!(
        answer(&mut c, person(NEW), Some(critical.clone())).await,
        said(12, "not for this operation")
    );
    let found = c
        .search(search(PEOPLE, 1, "(uid=*)", &["1.1"]), Some(critical))
        .await;
    assert_eq!((found.code(), found.entries.len()), (12, 0));
    // A value that is not a list of attributes.
    assert_eq!(
        answer(
            &mut c,
            modify(BOB, 2, "description", &["y"]),
            Some(vec![control(PRE_READ, true, Some(b"zz".to_vec()))])
        )
        .await,
        said(2, "preread value")
    );
}

#[tokio::test]
async fn faults_are_named_as_the_persona_says() {
    let s = typed(|p| {
        finer_codes(p);
        diagnostics(p);
        p.writes.schema_checks = true;
    });
    let (mut c, _t) = s.start();
    assert_eq!(c.bind(BOB, "Bob-Pass-1").await.code, 0);
    assert_eq!(
        answer(&mut c, modify(BOB, 0, "cn", &["x", "bob example"]), None).await,
        said(20, "change: cn: value 1 is there")
    );
    assert_eq!(
        answer(&mut c, modify(BOB, 0, "description", &["a", "A"]), None).await,
        said(20, "description: value 0 twice")
    );
    assert_eq!(
        answer(&mut c, modify(BOB, 1, "description", &[]), None).await,
        said(16, "modify/delete: description: none")
    );
    assert_eq!(
        answer(
            &mut c,
            add(NEW, vec![pa("cn", &["a"]), pa("commonname", &["b"])]),
            None
        )
        .await
        .0,
        // Not in this schema: two names, not one type twice.
        17
    );
    assert_eq!(
        answer(
            &mut c,
            add(NEW, vec![pa("cn", &["a"]), pa("CN", &["b"])]),
            None
        )
        .await,
        said(20, "cn twice")
    );
    assert_eq!(
        answer(&mut c, modify(BOB, 2, "description", &[""]), None).await,
        said(21, "description: value 0 has the wrong syntax")
    );
    assert_eq!(
        answer(&mut c, compare(BOB, "cn", ""), None).await,
        said(21, "not a value of that")
    );
    // Descriptions the text form cannot express.
    let equals = |attribute: &str| {
        Filter::Equality(Ava {
            attribute: Octets::from(attribute),
            value: Octets::from("x"),
        })
    };
    for (filter, message) in [
        (equals("c n"), "odd description"),
        (Filter::Or(vec![equals("sn"), equals("")]), "no description"),
    ] {
        let mut request = search_req(PEOPLE, 1, "(uid=bob)", &["1.1"]);
        request.filter = filter;
        let found = c.search(ProtocolOp::SearchRequest(request), None).await;
        assert_eq!((found.code(), found.message()), (0, message.to_owned()));
    }
}

#[tokio::test]
async fn controls_and_cookies_are_checked_as_declared() {
    let s = with(|p| {
        diagnostics(p);
        let paging = p.paging.as_mut().expect("paging");
        paging.cookie = CookieFormat::EntryId {
            length: 8,
            little_endian: true,
        };
        paging.signed_entry_cookie = true;
    });
    let (mut c, _t) = s.start();
    assert_eq!(c.bind(JUDY, "Judy-Pass-1").await.code, 0);
    let people = || search(PEOPLE, 1, "(objectClass=*)", &["1.1"]);
    for (controls, expected) in [
        (
            vec![paged(2, b""), paged(3, b"")],
            said(2, "two page controls"),
        ),
        (vec![paged(-1, b"")], said(2, "size")),
        (vec![control(PAGED_OID, true, None)], said(2, "no value")),
        (
            vec![control(MANAGE, true, None), control(MANAGE, true, None)],
            said(2, "two manage controls"),
        ),
        (
            vec![control(MANAGE, true, Some(b"x".to_vec()))],
            said(2, "manage takes no value"),
        ),
    ] {
        let found = c.search(people(), Some(controls.clone())).await;
        assert_eq!((found.code(), found.message()), expected, "{controls:?}");
    }
    // The same checks on a write.
    assert_eq!(
        answer(
            &mut c,
            delete(BOB),
            Some(vec![control(MANAGE, true, Some(b"x".to_vec()))])
        )
        .await,
        said(2, "manage takes no value")
    );
    // A cookie of zeros starts over; one with the top bit set is none.
    let found = c.search(people(), Some(vec![paged(2, &[0; 8])])).await;
    assert_eq!((found.code(), found.entries.len()), (0, 2));
    let invalid = s
        .persona
        .result(Outcome::PagingInvalidCookie)
        .expect("result")
        .code;
    let found = c.search(people(), Some(vec![paged(2, &[0xff; 8])])).await;
    assert_eq!((found.code(), found.entries.len()), (invalid, 0));
    // A sort key nobody has heard of.
    let sort = tlv(0x30, &tlv(0x30, &tlv(0x04, b"nothing")));
    let found = c
        .search(people(), Some(vec![control(SORT_OID, true, Some(sort))]))
        .await;
    assert_eq!(
        (found.code(), found.message()),
        said(16, "unknown sort key")
    );
}

#[tokio::test]
async fn options_class_selectors_and_subtypes() {
    let plain = typed(|_| {});
    let declared = typed(|p| {
        p.matching.attribute_options = rsh_proto_ldap::eval::AttributeOptions::Distinct;
        p.matching.unknown_object_class = rsh_proto_ldap::eval::UnknownEval::Undefined;
        p.search.selectors.object_class_prefix = Some("@".into());
    });
    for (s, with_options) in [(plain, true), (declared, false)] {
        let (mut c, _t) = s.start();
        assert_eq!(c.bind(BOB, "Bob-Pass-1").await.code, 0);
        let one = |filter: &str, attrs: &[&str]| search(PEOPLE, 1, filter, attrs);
        // A tagged description: the plain attribute, unless options are told apart.
        let found = c.search(one("(uid=bob)", &["cn;lang-xx"]), None).await;
        assert_eq!(found.attr_names(0).len(), usize::from(with_options));
        let found = c
            .search(one("(cn;lang-xx=Bob Example)", &["1.1"]), None)
            .await;
        assert_eq!(found.entries.len(), usize::from(with_options));
        assert_eq!(
            answer(&mut c, compare(BOB, "cn;lang-xx", "Bob Example"), None)
                .await
                .0,
            if with_options { 6 } else { 16 }
        );
        // A class that does not exist stays unmatched under NOT only when declared so.
        let found = c.search(one("(!(objectClass=zork))", &["1.1"]), None).await;
        assert_eq!(found.entries.len(), usize::from(with_options));
        // The attributes of a class, where the persona names a prefix for it.
        let found = c.search(one("(uid=bob)", &["@person"]), None).await;
        let mut names = found.attr_names(0);
        names.sort();
        if with_options {
            assert!(names.is_empty(), "{names:?}");
        } else {
            assert_eq!(names, ["cn", "objectClass", "sn"]);
        }
        // Subtypes are part of the schema, not a setting.
        let found = c.search(one("(name=example)", &["name"]), None).await;
        assert_eq!(found.dns(), [BOB]);
        let mut names = found.attr_names(0);
        names.sort();
        assert_eq!(names, ["cn", "sn"]);
        assert_eq!(
            answer(&mut c, compare(BOB, "name", "Example"), None)
                .await
                .0,
            6
        );
    }
}

#[tokio::test]
async fn a_tagged_description_is_not_the_same_attribute_twice() {
    for distinct in [false, true] {
        let s = typed(|p| {
            finer_codes(p);
            diagnostics(p);
            if distinct {
                p.matching.attribute_options = rsh_proto_ldap::eval::AttributeOptions::Distinct;
            }
        });
        let (mut c, _t) = s.start();
        assert_eq!(c.bind(BOB, "Bob-Pass-1").await.code, 0);
        let twice =
            |second: &str, third: &str| add(NEW, vec![pa(second, &["a"]), pa(third, &["b"])]);
        // Where variants are apart, the whole description is named (slapd: opt-add-forms).
        let named = if distinct {
            "cn;lang-xx twice"
        } else {
            "cn twice"
        };
        assert_eq!(
            answer(&mut c, twice("cn;lang-xx", "CN;Lang-XX"), None).await,
            said(20, named)
        );
        assert_eq!(
            answer(&mut c, twice("cn", "cn;lang-xx"), None).await.0,
            if distinct { 0 } else { 20 }
        );
    }
}

/// Bytes of `n` searches, message ids from `first`.
fn searches(first: i64, n: i64) -> Vec<u8> {
    (first..first + n)
        .flat_map(|id| {
            encode_minimal(&LdapMessage::new(
                id,
                search(PEOPLE, 1, "(objectClass=*)", &["cn"]),
            ))
        })
        .collect()
}

#[tokio::test]
async fn waiting_searches_are_given_up() {
    let s = with(|p| {
        p.connection.cancels_waiting = true;
        p.connection.max_read_ahead = 64;
    });
    // An unbind behind them: the first is being served, the ones waiting behind it are
    // not answered, and all are recorded.
    let (mut c, task) = s.start();
    assert_eq!(c.bind(JUDY, "Judy-Pass-1").await.code, 0);
    let mut bytes = searches(10, 40);
    bytes.extend(encode_minimal(&LdapMessage::new(
        90,
        ProtocolOp::UnbindRequest,
    )));
    c.send_raw(&bytes).await;
    let answered = c.drain().await;
    assert!(answered.iter().all(|m| m.message_id == 10), "{answered:?}");
    assert!(!answered.is_empty());
    task.await.expect("connection");
    let recorded = s.recorder.searches();
    assert_eq!(recorded.len(), 40);
    assert!(
        recorded
            .iter()
            .skip(1)
            .all(|e| e.abandoned && e.entries == 0)
    );

    // A search by itself, unbind right behind it: answered.
    let (mut c, _task) = s.start();
    assert_eq!(c.bind(JUDY, "Judy-Pass-1").await.code, 0);
    let mut bytes = searches(10, 1);
    bytes.extend(encode_minimal(&LdapMessage::new(
        90,
        ProtocolOp::UnbindRequest,
    )));
    c.send_raw(&bytes).await;
    let answered = c.drain().await;
    assert!(
        matches!(
            answered.last().map(|m| &m.op),
            Some(ProtocolOp::SearchResultDone(r)) if r.code == 0
        ),
        "{answered:?}"
    );

    // A bind behind them: only the bind and what follows are answered.
    let (mut c, _task) = s.start();
    assert_eq!(c.bind(JUDY, "Judy-Pass-1").await.code, 0);
    let mut bytes = searches(10, 40);
    bytes.extend(encode_minimal(&LdapMessage::new(
        90,
        simple_bind(JUDY, "Judy-Pass-1"),
    )));
    bytes.extend(searches(100, 2));
    c.send_raw(&bytes).await;
    let mut ids = Vec::new();
    loop {
        let m = c.recv().await.expect("response");
        ids.push(m.message_id);
        if m.message_id == 101 && matches!(m.op, ProtocolOp::SearchResultDone(_)) {
            break;
        }
    }
    ids.dedup();
    assert_eq!(ids, [10, 90, 100, 101]);
}

#[tokio::test]
async fn start_tls_may_drop_the_identity() {
    for (resets, identity) in [
        (false, "dn:uid=judy,ou=people,dc=corp,dc=example"),
        (true, ""),
    ] {
        let s = with(|p| p.start_tls.resets_identity = resets);
        let (mut c, _t) = s.start();
        assert_eq!(c.bind(JUDY, "Judy-Pass-1").await.code, 0);
        let r = c.request(starttls(), None).await;
        assert_eq!(result(&r[0]).0, 0);
        let Client { io, next_id, .. } = c;
        let mut c = Client {
            io: tls_connect(io).await,
            buf: Vec::new(),
            next_id,
        };
        let r = c
            .request(
                ProtocolOp::ExtendedRequest {
                    name: Octets::from(WHOAMI_OID),
                    value: None,
                },
                None,
            )
            .await;
        let ProtocolOp::ExtendedResponse { value, .. } = &r[0].op else {
            panic!("{r:?}");
        };
        let said = value
            .as_ref()
            .map(|v| String::from_utf8_lossy(v).into_owned());
        assert_eq!(said.unwrap_or_default(), identity, "resets {resets}");
    }
}

fn starttls() -> ProtocolOp {
    ProtocolOp::ExtendedRequest {
        name: Octets::from(STARTTLS_OID),
        value: None,
    }
}

/// The largest filter limits a persona may set, on a test thread's 2 MiB stack.
#[tokio::test]
async fn the_deepest_and_widest_filters_allowed_are_answered() {
    let s = with(|p| {
        p.limits.decode.max_depth = 512;
        p.limits.decode.max_filter_depth = 256;
        p.limits.decode.max_filter_items = 8192;
        p.limits.decode.max_elements = 100_000;
        p.limits.max_filter_steps = 50_000_000;
    });
    let (mut c, _t) = s.start();
    assert_eq!(c.bind(JUDY, "Judy-Pass-1").await.code, 0);
    let bob = || Filter::parse_str("(uid=bob)").expect("filter");
    // Built by hand: the text parser has a smaller limit of its own.
    let nested = |n: usize| (0..n).fold(bob(), |f, _| Filter::Not(Box::new(f)));
    let wide = Filter::Or(
        (0..3000)
            .map(|i| Filter::parse_str(&format!("(uid=u{i})")).expect("filter"))
            .collect(),
    );
    let filtered = |filter: Filter| {
        let mut request = search_req(PEOPLE, 1, "(uid=bob)", &["1.1"]);
        request.filter = filter;
        ProtocolOp::SearchRequest(request)
    };
    for (filter, expected) in [(nested(250), 1), (nested(251), 1), (wide, 0)] {
        let found = c.search(filtered(filter), None).await;
        assert_eq!(found.code(), 0, "{}", found.message());
        assert_eq!(found.entries.len().min(1), expected);
    }
    // One past the limit is refused, and the connection goes on.
    let found = c.request(filtered(nested(300)), None).await;
    assert_ne!(result(&found[0]).0, 0);
    let found = c
        .search(search(PEOPLE, 1, "(uid=bob)", &["1.1"]), None)
        .await;
    assert_eq!(found.dns(), [BOB]);
}

/// The persona's answer to an old password (slapd without a password store: 53) comes before
/// the refusal of a user who may not write it.
#[tokio::test]
async fn an_old_password_is_answered_before_access() {
    let s = typed(|p| {
        diagnostics(p);
        p.writes.access = Some(serde_yaml_ng::from_str::<WriteAccess>(ACCESS).expect("access"));
        for e in &mut p.extended {
            if let ExtendedKind::PasswordModify {
                with_old_password, ..
            } = &mut e.kind
            {
                *with_old_password = Some(Outcome::UnwillingToPerform);
            }
        }
    });
    let (mut c, _t) = s.start();
    assert_eq!(c.bind(BOB, "Bob-Pass-1").await.code, 0);
    let request = |old: Option<&str>| {
        let mut fields = tlv(0x80, PEOPLE.as_bytes());
        if let Some(o) = old {
            fields.extend(tlv(0x81, o.as_bytes()));
        }
        fields.extend(tlv(0x82, b"n"));
        ProtocolOp::ExtendedRequest {
            name: Octets::from(PASSWD_OID),
            value: Some(Octets(tlv(0x30, &fields))),
        }
    };
    assert_eq!(answer(&mut c, request(None), None).await.0, 50);
    assert_eq!(answer(&mut c, request(Some("o")), None).await.0, 53);
}

/// A read control on a write discloses like a search does, and is recorded like one.
#[tokio::test]
async fn what_a_read_control_discloses_is_recorded() {
    let s = with(|p| control_spec(p, PRE_READ, ControlKind::PreRead));
    let (mut c, _t) = s.start();
    assert_eq!(c.bind("judy", "Judy-Pass-1").await.code, 0);
    let read = control(PRE_READ, true, Some(selection(&["servicePrincipal", "cn"])));
    let svc = "cn=svc-backup,ou=services,dc=corp,dc=example";
    let op = modify(svc, 2, "description", &["x"]);
    assert_eq!(answer(&mut c, op, Some(vec![read.clone()])).await.0, 0);
    let events = s.recorder.events();
    let write = events.iter().find_map(|e| match e {
        LdapEvent::Write(w) => Some(w),
        _ => None,
    });
    let write = write.expect("write event");
    assert_eq!(write.controls, [read]);
    assert_eq!(
        write.sensitive_attributes.iter().collect::<Vec<_>>(),
        ["servicePrincipal"]
    );
}

/// An assertion on somebody else's entry does not see their self-only attributes.
#[tokio::test]
async fn an_assertion_sees_what_the_identity_may_see() {
    let s = with(|p| {
        control_spec(p, ASSERTION, ControlKind::Assertion);
        p.access.authenticated.self_only_attributes = vec!["employeeNumber".into()];
    });
    let (mut c, _t) = s.start();
    assert_eq!(c.bind("judy", "Judy-Pass-1").await.code, 0);
    let present = control(ASSERTION, true, Some(tlv(0x87, b"employeeNumber")));
    for (dn, cn, code) in [(JUDY, "Judy Example", 6), (BOB, "Bob Example", 53)] {
        let op = compare(dn, "cn", cn);
        assert_eq!(
            answer(&mut c, op, Some(vec![present.clone()])).await.0,
            code
        );
    }
}

/// A persona that lets clients write says who may.
#[test]
fn the_overlay_mode_names_its_writers() {
    let s = Setup::new("alpha");
    let mut p = (*s.persona).clone();
    use rsh_proto_ldap::persona::WriteMode;
    assert_eq!(p.writes.mode, WriteMode::Overlay);
    p.writes.access = None;
    let refused = p.validate().expect_err("no rules").to_string();
    assert!(refused.contains("writes.access"), "{refused}");
    p.writes.mode = WriteMode::Refuse;
    p.validate().expect("nothing to rule on");
}

/// A tagged variant of a password is the password attribute to the access rules: its
/// owner writes it, and it is no more readable than the attribute itself.
#[tokio::test]
async fn a_tagged_password_keeps_the_rules_of_the_password() {
    let s = typed(|p| {
        p.matching.attribute_options = rsh_proto_ldap::eval::AttributeOptions::Distinct;
        p.writes.access = Some(serde_yaml_ng::from_str::<WriteAccess>(ACCESS).expect("access"));
        p.access.authenticated.hidden_attributes = vec!["userPassword".into()];
    });
    let (mut c, _t) = s.start();
    assert_eq!(c.bind(BOB, "Bob-Pass-1").await.code, 0);
    for attr in ["userPassword;lang-x", "USERPASSWORD;LANG-Y;lang-x"] {
        assert_eq!(
            answer(&mut c, modify(BOB, 2, attr, &["Tagged-Pass-1"]), None)
                .await
                .0,
            0,
            "{attr}"
        );
    }
    let one = |filter: &str, attrs: &[&str]| search(PEOPLE, 1, filter, attrs);
    for attrs in [&["*"][..], &["userPassword"], &["userPassword;lang-x"], &[]] {
        let found = c.search(one("(uid=bob)", attrs), None).await;
        let names = found.attr_names(0);
        assert!(
            !names
                .iter()
                .any(|n| n.to_ascii_lowercase().starts_with("userpassword")),
            "{attrs:?}: {names:?}"
        );
    }
    for filter in [
        "(userPassword;lang-x=*)",
        "(userPassword;lang-x=Tagged-Pass-1)",
        "(userPassword=Tagged-Pass-1)",
        "(userPassword;lang-x=Tagged*)",
    ] {
        let found = c.search(one(filter, &["1.1"]), None).await;
        assert!(found.entries.is_empty(), "{filter}");
    }
    assert_ne!(
        answer(
            &mut c,
            compare(BOB, "userPassword;lang-x", "Tagged-Pass-1"),
            None
        )
        .await
        .0,
        6
    );
}

/// Each value of a matched-values search is compared with each item of the control: the
/// work counts against the search's budget.
#[tokio::test]
async fn matched_values_work_is_charged() {
    let items: Vec<u8> = (0..500)
        .flat_map(|i| {
            let item = [
                tlv(0x04, b"memberUid"),
                tlv(0x04, format!("none{i}").as_bytes()),
            ]
            .concat();
            tlv(0xa3, &item)
        })
        .collect();
    let matched = control("1.2.826.0.1.3344810.2.3", true, Some(tlv(0x30, &items)));
    for (steps, code) in [(1_000_000, 0), (1_000, 11)] {
        let mut s = Setup::new("alpha");
        let mut p = LdapPersona::from_yaml(&fixture("captured-openldap-2.6.10/persona.yaml"))
            .expect("persona");
        p.limits.max_filter_steps = steps;
        s.persona = Arc::new(p);
        s.directory = Arc::new(
            MemDirectory::from_yaml(&fixture("captured-openldap-2.6.10/directory.yaml"))
                .expect("directory"),
        );
        let (mut c, _t) = s.start();
        let group = "cn=staff,ou=groups,dc=northwind-trading,dc=example";
        let op = search(group, 0, "(objectClass=*)", &["memberUid"]);
        let found = c.search(op, Some(vec![matched.clone()])).await;
        assert_eq!(found.code(), code, "{steps} steps");
    }
}

/// Relax rules let a privileged identity, and nobody else, send what users cannot modify.
#[tokio::test]
async fn relax_rules_do_nothing_for_an_ordinary_user() {
    const RELAX: &str = "1.3.6.1.4.1.4203.666.5.12";
    let s = typed(|p| {
        diagnostics(p);
        control_spec(p, RELAX, ControlKind::RelaxRules);
        p.writes.access = Some(
            serde_yaml_ng::from_str::<WriteAccess>(
                "{ denied: insufficient_access, rules: [ { who: [anyone] } ] }",
            )
            .expect("access"),
        );
        p.access.privileged_principals = vec!["admin".into()];
    });
    let relax = control(RELAX, true, None);
    let op = || {
        modify(
            BOB,
            2,
            "entryUUID",
            &["00000000-0000-0000-0000-000000000001"],
        )
    };
    for (name, password, code) in [(BOB, "Bob-Pass-1", 19), ("admin", "Admin-Pass-1", 0)] {
        let (mut c, _t) = s.start();
        assert_eq!(c.bind(name, password).await.code, 0, "{name}");
        assert_eq!(
            answer(&mut c, op(), Some(vec![relax.clone()])).await.0,
            code,
            "{name}"
        );
    }
}

/// What an author wrote to an account's password is what they sign in with afterwards;
/// everybody else keeps the account as it was.
#[tokio::test]
async fn a_written_password_is_the_authors_at_the_next_bind() {
    const OLD: &str = "Bob-Pass-1";
    let access = |p: &mut LdapPersona| {
        p.writes.access = Some(serde_yaml_ng::from_str::<WriteAccess>(ACCESS).expect("access"));
        p.access.privileged_principals = vec!["admin".into()];
    };
    // The ways of changing it, and whether the old password outlives each.
    let by_extended = || password(None, Some("New-Pass-9"));
    let by_replace = || modify(BOB, 2, "userPassword", &["New-Pass-9"]);
    let by_addition = || modify(BOB, 0, "userPassword", &["New-Pass-9"]);
    let by_reset = || password(Some(BOB), Some("New-Pass-9"));
    let cases: [(&str, ProtocolOp, (&str, &str), bool); 4] = [
        ("password modify", by_extended(), (BOB, OLD), false),
        ("replace", by_replace(), (BOB, OLD), false),
        ("add a value", by_addition(), (BOB, OLD), true),
        (
            "reset by another",
            by_reset(),
            ("admin", "Admin-Pass-1"),
            false,
        ),
    ];
    for (what, change, (writer, writer_password), old_still_works) in cases {
        let mut s = typed(access);
        let author = s.conn.peer;
        let (mut c, _t) = s.start();
        assert_eq!(c.bind(writer, writer_password).await.code, 0, "{what}");
        assert_eq!(answer(&mut c, change, None).await.0, 0, "{what}");

        // The author, on a later connection from the same address.
        let code = |ok: bool| if ok { 0 } else { 49 };
        for (password, ok) in [("New-Pass-9", true), (OLD, old_still_works), ("No", false)] {
            let (mut c, _t) = s.start();
            assert_eq!(
                c.bind(BOB, password).await.code,
                code(ok),
                "{what}: {password}"
            );
        }
        let last = s.recorder.binds();
        let credential = last.iter().rev().nth(2).and_then(|b| b.credential.clone());
        assert_eq!(
            credential.map(|c| c.secret),
            Some(rsh_base::CapturedSecret::Plaintext {
                password: "New-Pass-9".into()
            }),
            "{what}"
        );

        // Somebody else.
        s.conn.peer = "192.0.2.77:40000".parse().expect("address");
        assert_ne!(s.conn.peer.ip(), author.ip());
        for (password, ok) in [("New-Pass-9", false), (OLD, true)] {
            let (mut c, _t) = s.start();
            assert_eq!(
                c.bind(BOB, password).await.code,
                code(ok),
                "{what}: {password}, another author"
            );
        }
    }
}

/// An account the author added signs in with the password it was given.
#[tokio::test]
async fn an_added_account_signs_in_for_its_author() {
    let s = typed(|p| {
        p.writes.access = Some(serde_yaml_ng::from_str::<WriteAccess>(ACCESS).expect("access"));
        p.access.privileged_principals = vec!["admin".into()];
    });
    let (mut c, _t) = s.start();
    assert_eq!(c.bind("admin", "Admin-Pass-1").await.code, 0);
    let account = add(
        NEW,
        vec![
            pa("objectClass", &["person", "account"]),
            pa("cn", &["New"]),
            pa("sn", &["New"]),
            pa("uid", &["new"]),
            pa("userPassword", &["Added-Pass-3"]),
        ],
    );
    assert_eq!(answer(&mut c, account, None).await.0, 0);
    let (mut c, _t) = s.start();
    assert_eq!(c.bind(NEW, "Added-Pass-3").await.code, 0);
    let (mut c, _t) = s.start();
    assert_eq!(c.bind(NEW, "Added-Pass-4").await.code, 49);

    // Under its new name once renamed, and not at all once deleted.
    const RENAMED: &str = "uid=other,ou=people,dc=corp,dc=example";
    let (mut c, _t) = s.start();
    assert_eq!(c.bind("admin", "Admin-Pass-1").await.code, 0);
    assert_eq!(answer(&mut c, rename(NEW, "uid=other"), None).await.0, 0);
    for (name, code) in [(RENAMED, 0), (NEW, 49)] {
        let (mut c, _t) = s.start();
        assert_eq!(c.bind(name, "Added-Pass-3").await.code, code, "{name}");
    }
    let (mut c, _t) = s.start();
    assert_eq!(c.bind("admin", "Admin-Pass-1").await.code, 0);
    assert_eq!(answer(&mut c, delete(RENAMED), None).await.0, 0);
    let (mut c, _t) = s.start();
    assert_eq!(c.bind(RENAMED, "Added-Pass-3").await.code, 49);
}

/// In a shared scope a written password is everybody's, and the accounts below a renamed
/// subtree take their passwords with them.
#[tokio::test]
async fn a_shared_scope_gives_everybody_the_written_password() {
    let mut s = typed(|p| {
        p.writes.access = Some(serde_yaml_ng::from_str::<WriteAccess>(ACCESS).expect("access"));
        p.access.privileged_principals = vec!["admin".into()];
        p.writes.visibility = Visibility::Shared;
        p.writes.rename_subtrees = true;
    });
    let (mut c, _t) = s.start();
    assert_eq!(c.bind(BOB, "Bob-Pass-1").await.code, 0);
    assert_eq!(
        answer(&mut c, password(None, Some("New-Pass-9")), None)
            .await
            .0,
        0
    );
    let author = s.conn.peer;
    s.conn.peer = "192.0.2.77:40000".parse().expect("address");
    assert_ne!(s.conn.peer.ip(), author.ip());
    for (password, code) in [("New-Pass-9", 0), ("Bob-Pass-1", 49)] {
        let (mut c, _t) = s.start();
        assert_eq!(c.bind(BOB, password).await.code, code, "{password}");
    }

    // An account under a new unit, which is then renamed.
    const UNIT: &str = "ou=temp,ou=people,dc=corp,dc=example";
    const INSIDE: &str = "uid=new,ou=temp,ou=people,dc=corp,dc=example";
    const MOVED: &str = "uid=new,ou=kept,ou=people,dc=corp,dc=example";
    let (mut c, _t) = s.start();
    assert_eq!(c.bind("admin", "Admin-Pass-1").await.code, 0);
    let unit = add(
        UNIT,
        vec![
            pa("objectClass", &["organizationalUnit"]),
            pa("ou", &["temp"]),
        ],
    );
    assert_eq!(answer(&mut c, unit, None).await.0, 0);
    let account = add(
        INSIDE,
        vec![
            pa("objectClass", &["person", "account"]),
            pa("cn", &["New"]),
            pa("sn", &["New"]),
            pa("uid", &["new"]),
            pa("userPassword", &["Added-Pass-3"]),
        ],
    );
    assert_eq!(answer(&mut c, account, None).await.0, 0);
    assert_eq!(answer(&mut c, rename(UNIT, "ou=kept"), None).await.0, 0);
    for (name, code) in [(MOVED, 0), (INSIDE, 49)] {
        let (mut c, _t) = s.start();
        assert_eq!(c.bind(name, "Added-Pass-3").await.code, code, "{name}");
    }
}

/// A long password is written whole: it is the one that signs in, and the old one is not.
#[tokio::test]
async fn a_long_written_password_signs_in() {
    let s = typed(|p| {
        p.writes.access = Some(serde_yaml_ng::from_str::<WriteAccess>(ACCESS).expect("access"));
    });
    let long = "L".repeat(600);
    let (mut c, _t) = s.start();
    assert_eq!(c.bind(BOB, "Bob-Pass-1").await.code, 0);
    let change = modify(BOB, 2, "userPassword", &[&long]);
    assert_eq!(answer(&mut c, change, None).await.0, 0);
    for (password, code) in [(long.as_str(), 0), ("Bob-Pass-1", 49), (&long[1..], 49)] {
        let (mut c, _t) = s.start();
        assert_eq!(c.bind(BOB, password).await.code, code, "{}", password.len());
    }
}

#[tokio::test]
async fn a_renamed_entry_still_passes_the_schema_checks() {
    let s = typed(|p| {
        finer_codes(p);
        diagnostics(p);
        p.writes.schema_checks = true;
    });
    let (mut c, _t) = s.start();
    assert_eq!(c.bind(BOB, "Bob-Pass-1").await.code, 0);
    let moved = "uid=bobby,ou=people,dc=corp,dc=example";
    assert_eq!(answer(&mut c, rename(BOB, "uid=bobby"), None).await.0, 0);
    // What the engine notes on a moved entry is not an attribute the schema is asked about.
    assert_eq!(
        answer(&mut c, modify(moved, 2, "description", &["after"]), None).await,
        said(0, "")
    );
    assert_eq!(
        answer(&mut c, rename(moved, "uid=Bobby"), None).await,
        said(0, "")
    );
}
