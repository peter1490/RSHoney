//! Search: root entry, access per identity, selectors, range retrieval, paging, sorting,
//! limits, abandon, honeytokens, shapes, referrals, and byte-exact root entries of two
//! personas.

mod common;

use std::sync::Arc;

use common::*;
use rsh_base::{Env, TestEnv};
use rsh_proto_ldap::msg::{Control, LdapMessage, SearchRequest, encode_minimal};
use rsh_proto_ldap::{
    AnomalyKind, IdentityClass, LdapEvent, LdapPersona, Octets, Outcome, ProtocolOp,
    serve_connection,
};

fn root(attrs: &[&str]) -> ProtocolOp {
    search("", 0, "(objectClass=*)", attrs)
}

#[tokio::test]
async fn root_entry_byte_exact_for_two_personas() {
    // alpha: stored order and stored names; minimal lengths.
    let s = Setup::new("alpha");
    let (mut c, _t) = s.start();
    c.send(root(&["supportedldapversion", "NAMINGCONTEXTS"]), None)
        .await;
    let entry = c.recv_raw().await.unwrap();
    let done = c.recv_raw().await.unwrap();
    let attrs = cat(&[
        &tlv(
            0x30,
            &cat(&[
                &tlv(0x04, b"namingContexts"),
                &tlv(0x31, &tlv(0x04, b"dc=corp,dc=example")),
            ]),
        ),
        &tlv(
            0x30,
            &cat(&[
                &tlv(0x04, b"supportedLDAPVersion"),
                &tlv(0x31, &tlv(0x04, b"3")),
            ]),
        ),
    ]);
    let want = tlv(
        0x30,
        &cat(&[
            &tlv(0x02, &[1]),
            &tlv(0x64, &cat(&[&tlv(0x04, b""), &tlv(0x30, &attrs)])),
        ]),
    );
    assert_eq!(entry, want);
    let ok = cat(&[&tlv(0x0a, &[0]), &tlv(0x04, b""), &tlv(0x04, b"")]);
    assert_eq!(done, tlv(0x30, &cat(&[&tlv(0x02, &[1]), &tlv(0x65, &ok)])));

    // beta: request order and requested names; four-octet envelope and protocolOp lengths.
    let s = Setup::new("beta");
    let (mut c, _t) = s.start();
    c.send(root(&["supportedldapversion", "NAMINGCONTEXTS"]), None)
        .await;
    let entry = c.recv_raw().await.unwrap();
    let done = c.recv_raw().await.unwrap();
    let attrs = cat(&[
        &tlv(
            0x30,
            &cat(&[
                &tlv(0x04, b"supportedldapversion"),
                &tlv(0x31, &cat(&[&tlv(0x04, b"2"), &tlv(0x04, b"3")])),
            ]),
        ),
        &tlv(
            0x30,
            &cat(&[
                &tlv(0x04, b"NAMINGCONTEXTS"),
                &tlv(0x31, &tlv(0x04, b"dc=corp,dc=example")),
            ]),
        ),
    ]);
    let want = tlv4(
        0x30,
        &cat(&[
            &tlv(0x02, &[1]),
            &tlv4(0x64, &cat(&[&tlv(0x04, b""), &tlv(0x30, &attrs)])),
        ]),
    );
    assert_eq!(entry, want);
    assert_eq!(
        done,
        tlv4(0x30, &cat(&[&tlv(0x02, &[1]), &tlv4(0x65, &ok)]))
    );
}

#[tokio::test]
async fn root_entry_dynamic_values_selectors_and_honeytoken() {
    let s = Setup::new("alpha");
    let (mut c, task) = s.start();
    let all = c.search(root(&[]), None).await;
    assert_eq!(all.entries.len(), 1);
    assert_eq!(
        all.attr_names(0),
        [
            "currentTime",
            "subschemaSubentry",
            "namingContexts",
            "supportedControl",
            "supportedExtension",
            "supportedLDAPVersion",
            "supportedSASLMechanisms",
            "vendorName",
            "changeSequence"
        ]
    );
    // 2026-03-01T00:00:00Z, and 4000 + (now − 2026-01-01) × 360 / 3600.
    assert_eq!(all.values(0, "currentTime"), ["20260301000000.0Z"]);
    assert_eq!(all.values(0, "changeSequence"), ["513760"]);
    s.env.advance(std::time::Duration::from_secs(3600));
    let later = c
        .search(root(&["changeSequence", "currentTime"]), None)
        .await;
    assert_eq!(later.values(0, "changeSequence"), ["514120"]);
    assert_eq!(later.values(0, "currentTime"), ["20260301010000.0Z"]);
    // On-request attributes need their name or the operational selector.
    let op = c.search(root(&["+"]), None).await;
    assert_eq!(op.attr_names(0), ["serverMarker"]);
    let none = c.search(root(&["1.1"]), None).await;
    assert!(none.attr_names(0).is_empty());
    // A filter that does not match the root entry returns nothing.
    let miss = c
        .search(search("", 0, "(vendorName=Other)", &[]), None)
        .await;
    assert_eq!((miss.entries.len(), miss.code()), (0, 0));
    // A non-base scope on the empty base.
    let bad = c.search(search("", 2, "(objectClass=*)", &[]), None).await;
    assert_eq!(bad.code(), 32);
    drop(c);
    let summary = task.await.unwrap();
    assert!(summary.honeytokens.contains("tok-root-alpha"));
    let ev = s.recorder.searches();
    assert!(ev[0].root_dse);
    assert!(ev[0].shapes.iter().any(|x| x == "root_entry_probe"));
    assert!(s.recorder.events().iter().any(|e| matches!(e,
        LdapEvent::HoneytokenRead { token, attribute, .. }
            if token == "tok-root-alpha" && attribute.as_deref() == Some("serverMarker"))));
}

#[tokio::test]
async fn access_rules_per_identity() {
    let s = Setup::new("alpha");
    let (mut c, task) = s.start();
    // Anonymous: the directory is closed (root entry aside).
    let r = c
        .search(search(BASE, 2, "(objectClass=*)", &[]), None)
        .await;
    assert_eq!(
        (r.code(), r.message().as_str()),
        (1, "alpha: bind required")
    );
    // An ordinary account: secretNote hidden, passwords never returned.
    assert_eq!(
        c.bind("uid=judy,ou=people,dc=corp,dc=example", "Judy-Pass-1")
            .await
            .code,
        0
    );
    let r = c
        .search(
            search(
                "uid=heidi,ou=people,dc=corp,dc=example",
                0,
                "(objectClass=*)",
                &[],
            ),
            None,
        )
        .await;
    assert!(!r.attr_names(0).iter().any(|a| a == "secretNote"));
    let r = c
        .search(search(BASE, 2, "(secretNote=*)", &["secretNote"]), None)
        .await;
    assert_eq!(
        r.entries.len(),
        0,
        "hidden attributes evaluate to Undefined"
    );
    let r = c
        .search(
            search(ALICE, 0, "(objectClass=*)", &["userPassword", "*"]),
            None,
        )
        .await;
    assert!(!r.attr_names(0).iter().any(|a| a == "userPassword"));
    // A privileged account (member of cn=admins) sees the note.
    assert_eq!(c.bind(ALICE, "Alice-Pass-1").await.code, 0);
    let r = c
        .search(
            search(
                "uid=heidi,ou=people,dc=corp,dc=example",
                0,
                "(objectClass=*)",
                &[],
            ),
            None,
        )
        .await;
    assert_eq!(r.values(0, "secretNote"), ["vault code 7731"]);
    let r = c
        .search(search(ALICE, 0, "(objectClass=*)", &["userPassword"]), None)
        .await;
    assert!(
        r.attr_names(0).is_empty(),
        "never returned, even to privileged"
    );
    drop(c);
    task.await.unwrap();
    let ev = s.recorder.searches();
    assert_eq!(ev[0].identity, IdentityClass::Anonymous);
    assert_eq!(ev[1].identity, IdentityClass::Authenticated);
    let last = ev.last().unwrap();
    assert_eq!(last.identity, IdentityClass::Privileged);
    let heidi = &ev[ev.len() - 2];
    assert!(heidi.sensitive_attributes.contains("secretNote"));
    assert!(heidi.honeytokens.contains("tok-note-heidi"));
    assert!(heidi.honeytokens.contains("tok-entry-heidi"));
}

#[tokio::test]
async fn beta_anonymous_limits_hidden_entries_and_attributes() {
    let s = Setup::new("beta");
    let (mut c, task) = s.start();
    let r = c
        .search(
            search(BASE, 2, "(objectClass=person)", &["uid", "mail"]),
            None,
        )
        .await;
    assert_eq!(r.code(), 4, "size limit 5 for anonymous");
    assert_eq!(r.entries.len(), 5);
    assert_eq!(r.message(), "BETA[0004] size limit");
    for i in 0..5 {
        assert_eq!(r.attr_names(i), ["uid"], "mail hidden from anonymous");
    }
    let r = c
        .search(search(BASE, 2, "(objectClass=serviceAccount)", &[]), None)
        .await;
    assert_eq!((r.entries.len(), r.code()), (0, 0), "hidden entries");
    let r = c
        .search(
            search(
                "cn=svc-backup,ou=services,dc=corp,dc=example",
                0,
                "(objectClass=*)",
                &[],
            ),
            None,
        )
        .await;
    assert_eq!(r.code(), 32);
    drop(c);
    task.await.unwrap();
}

#[tokio::test]
async fn selectors_constructed_attributes_types_only_and_range() {
    let s = Setup::new("alpha");
    let (mut c, task) = s.start();
    c.bind(ALICE, "Alice-Pass-1").await;
    let r = c
        .search(search(ALICE, 0, "(objectClass=*)", &["*", "+"]), None)
        .await;
    let names = r.attr_names(0);
    for a in [
        "uid",
        "cn",
        "memberOf",
        "entryDN",
        "hasChildren",
        "allGroups",
        "whenSeen",
    ] {
        assert!(names.iter().any(|n| n == a), "{a} in {names:?}");
    }
    assert_eq!(r.values(0, "entryDN"), [ALICE]);
    assert_eq!(r.values(0, "hasChildren"), ["FALSE"]);
    assert_eq!(r.values(0, "whenSeen"), ["20260301000000Z"]);
    let mut groups = r.values(0, "memberOf");
    groups.sort();
    assert_eq!(
        groups,
        [
            "cn=admins,ou=groups,dc=corp,dc=example",
            "cn=staff,ou=groups,dc=corp,dc=example"
        ]
    );
    let mut all = r.values(0, "allGroups");
    all.sort();
    assert_eq!(
        all,
        [
            "cn=admins,ou=groups,dc=corp,dc=example",
            "cn=operators,ou=groups,dc=corp,dc=example",
            "cn=staff,ou=groups,dc=corp,dc=example"
        ]
    );
    // Operational attributes are not part of "*".
    let r = c
        .search(search(ALICE, 0, "(objectClass=*)", &[]), None)
        .await;
    assert!(!r.attr_names(0).iter().any(|n| n == "entryDN"));
    // Types only.
    let mut req = search_req(ALICE, 0, "(objectClass=*)", &["cn", "mail"]);
    req.types_only = true;
    let r = c.search(ProtocolOp::SearchRequest(req), None).await;
    assert_eq!(r.attr_names(0), ["cn", "mail"]);
    assert!(r.entries[0].attributes.iter().all(|a| a.values.is_empty()));
    // Range retrieval: 9 members, at most 4 per answer.
    let staff = "cn=staff,ou=groups,dc=corp,dc=example";
    let mut got = Vec::new();
    let mut lo = 0;
    loop {
        let want = format!("member;range={lo}-*");
        let r = c
            .search(search(staff, 0, "(objectClass=*)", &[&want]), None)
            .await;
        let a = &r.entries[0].attributes[0];
        let name = String::from_utf8_lossy(&a.name).into_owned();
        got.extend(
            a.values
                .iter()
                .map(|v| String::from_utf8_lossy(v).into_owned()),
        );
        if name.ends_with("-*") {
            assert_eq!(name, format!("member;range={lo}-*"));
            break;
        }
        assert_eq!(name, format!("member;range={lo}-{}", lo + 3));
        lo += 4;
    }
    assert_eq!(got.len(), 9);
    assert_eq!(got[0], ALICE);
    // A range starting past the end returns no attribute.
    let r = c
        .search(
            search(staff, 0, "(objectClass=*)", &["member;range=20-*"]),
            None,
        )
        .await;
    assert!(r.attr_names(0).is_empty());
    drop(c);
    task.await.unwrap();
}

#[tokio::test]
async fn one_level_subtree_and_missing_bases() {
    let s = Setup::new("alpha");
    let (mut c, task) = s.start();
    c.bind(ALICE, "Alice-Pass-1").await;
    let r = c
        .search(search(BASE, 1, "(objectClass=*)", &["1.1"]), None)
        .await;
    assert_eq!(
        r.dns(),
        [
            "ou=people,dc=corp,dc=example",
            "ou=groups,dc=corp,dc=example",
            "ou=services,dc=corp,dc=example"
        ]
    );
    let r = c
        .search(search(BASE, 2, "(objectClass=person)", &["1.1"]), None)
        .await;
    assert_eq!(r.entries.len(), 11);
    // Store order: people in load order, then the service account, then LDIF entries.
    assert_eq!(r.dns()[0], ALICE);
    let r = c
        .search(
            search(
                "ou=nowhere,ou=people,dc=corp,dc=example",
                0,
                "(objectClass=*)",
                &[],
            ),
            None,
        )
        .await;
    let done = r.done.unwrap();
    assert_eq!(done.code, 32);
    assert_eq!(&done.matched_dn[..], b"ou=people,dc=corp,dc=example");
    let r = c
        .search(search("dc=other,dc=test", 2, "(objectClass=*)", &[]), None)
        .await;
    assert_eq!(
        (r.code(), r.message().as_str()),
        (32, "alpha: outside served contexts")
    );
    let r = c
        .search(search("not a dn", 0, "(objectClass=*)", &[]), None)
        .await;
    assert_eq!(r.code(), 34);
    let mut bad = search_req(BASE, 0, "(objectClass=*)", &[]);
    bad.scope = 7;
    let r = c.search(ProtocolOp::SearchRequest(bad), None).await;
    assert_eq!(r.code(), 2);
    drop(c);
    task.await.unwrap();
    let ev = s.recorder.searches();
    let persons = &ev[1];
    assert_eq!(persons.object_classes.get("person"), Some(&11));
    assert!(persons.shapes.iter().any(|x| x == "user_accounts"));
}

#[tokio::test]
async fn beta_referrals_and_continuations() {
    let mut s = Setup::new("beta");
    s.conn.tls = Some(rsh_base::TlsSummary {
        version: "TLSv1_3".into(),
        cipher_suite: "x".into(),
        sni: None,
        alpn: None,
    });
    let (mut c, task) = s.start();
    let r = c
        .search(search("dc=other,dc=test", 2, "(objectClass=*)", &[]), None)
        .await;
    let done = r.done.unwrap();
    assert_eq!(done.code, 10);
    assert_eq!(
        done.referral.unwrap(),
        vec![Octets::from("ldap://elsewhere.example/dc=other,dc=test")]
    );
    let r = c
        .search(search(BASE, 1, "(objectClass=*)", &["1.1"]), None)
        .await;
    assert_eq!(r.references.len(), 1);
    assert_eq!(
        r.references[0],
        vec![Octets::from(
            "ldap://branch.corp.example/dc=branch,dc=corp,dc=example"
        )]
    );
    // ManageDsaIT suppresses continuations.
    let manage = Control {
        oid: Octets::from("2.16.840.1.113730.3.4.2"),
        criticality: Some(true),
        value: None,
    };
    let r = c
        .search(
            search(BASE, 1, "(objectClass=*)", &["1.1"]),
            Some(vec![manage]),
        )
        .await;
    assert_eq!((r.references.len(), r.code()), (0, 0));
    drop(c);
    task.await.unwrap();
}

async fn all_pages(
    c: &mut Client<tokio::io::DuplexStream>,
    req: &SearchRequest,
    size: i64,
) -> (Vec<String>, Vec<Vec<u8>>, Vec<i64>) {
    let mut dns = Vec::new();
    let mut cookies = Vec::new();
    let mut totals = Vec::new();
    let mut cookie = Vec::new();
    loop {
        let r = c
            .search(
                ProtocolOp::SearchRequest(req.clone()),
                Some(vec![paged(size, &cookie)]),
            )
            .await;
        assert_eq!(r.code(), 0, "{}", r.message());
        assert!(r.entries.len() as i64 <= size);
        dns.extend(r.dns());
        let (total, next) = paged_response(&r.controls).expect("paged response control");
        totals.push(total);
        if next.is_empty() {
            break;
        }
        cookies.push(next.clone());
        cookie = next;
    }
    (dns, cookies, totals)
}

#[tokio::test]
async fn paging_is_stable_and_cookies_follow_the_persona() {
    let s = Setup::new("alpha");
    let (mut c, task) = s.start();
    c.bind(ALICE, "Alice-Pass-1").await;
    let req = search_req(BASE, 2, "(objectClass=*)", &["1.1"]);
    let whole = c.search(ProtocolOp::SearchRequest(req.clone()), None).await;
    let (paged_dns, cookies, totals) = all_pages(&mut c, &req, 3).await;
    assert_eq!(paged_dns, whole.dns(), "same entries, same order");
    assert!(cookies.len() >= 5);
    assert!(
        cookies.iter().all(|k| k.len() == 8),
        "random 8-byte cookies"
    );
    assert!(
        totals.iter().all(|t| *t == 0),
        "alpha does not report totals"
    );
    // A spent cookie is refused, and so is a cookie with another filter (strict).
    let r = c
        .search(
            ProtocolOp::SearchRequest(req.clone()),
            Some(vec![paged(3, &cookies[0])]),
        )
        .await;
    assert_eq!(
        (r.code(), r.message().as_str()),
        (53, "alpha: stale paging cookie")
    );
    let first = c
        .search(
            ProtocolOp::SearchRequest(req.clone()),
            Some(vec![paged(2, b"")]),
        )
        .await;
    let (_, k) = paged_response(&first.controls).unwrap();
    let other = search_req(BASE, 2, "(uid=*)", &["1.1"]);
    let r = c
        .search(ProtocolOp::SearchRequest(other), Some(vec![paged(2, &k)]))
        .await;
    assert_eq!(r.code(), 53);
    // Size 0 with a cookie abandons the paged search.
    let first = c
        .search(
            ProtocolOp::SearchRequest(req.clone()),
            Some(vec![paged(2, b"")]),
        )
        .await;
    let (_, k) = paged_response(&first.controls).unwrap();
    let r = c
        .search(
            ProtocolOp::SearchRequest(req.clone()),
            Some(vec![paged(0, &k)]),
        )
        .await;
    assert_eq!((r.entries.len(), r.code()), (0, 0));
    let r = c
        .search(
            ProtocolOp::SearchRequest(req.clone()),
            Some(vec![paged(2, &k)]),
        )
        .await;
    assert_eq!(r.code(), 53);
    drop(c);
    task.await.unwrap();
    let ev = s.recorder.searches();
    assert!(ev.iter().any(|e| e.page_size == Some(3) && e.more_pages));
}

#[tokio::test]
async fn beta_counter_cookies_and_totals() {
    let s = Setup::new("beta");
    let (mut c, task) = s.start();
    let req = search_req(
        "ou=people,dc=corp,dc=example",
        1,
        "(objectClass=person)",
        &["uid"],
    );
    // Anonymous size limit 5 applies even when paging (beta does not lift it).
    let (dns, cookies, totals) = {
        let mut dns = Vec::new();
        let mut cookies = Vec::new();
        let mut totals = Vec::new();
        let mut cookie = Vec::new();
        for _ in 0..3 {
            let r = c
                .search(
                    ProtocolOp::SearchRequest(req.clone()),
                    Some(vec![paged(2, &cookie)]),
                )
                .await;
            dns.extend(r.dns());
            let (total, next) = paged_response(&r.controls).unwrap();
            totals.push(total);
            cookies.push(next.clone());
            cookie = next;
        }
        (dns, cookies, totals)
    };
    assert_eq!(dns.len(), 6);
    assert_eq!(cookies[0], [0, 0, 1, 0]);
    assert_eq!(cookies[1], [0, 0, 1, 1]);
    assert_eq!(totals[0], 10, "beta reports the total count");
    drop(c);
    task.await.unwrap();
}

fn sort_control(attr: &str, rule: Option<&str>, reverse: bool, critical: bool) -> Control {
    let mut key = tlv(0x04, attr.as_bytes());
    if let Some(r) = rule {
        key.extend(tlv(0x80, r.as_bytes()));
    }
    if reverse {
        key.extend(tlv(0x81, &[0xff]));
    }
    Control {
        oid: Octets::from(SORT_OID),
        criticality: Some(critical),
        value: Some(Octets(tlv(0x30, &tlv(0x30, &key)))),
    }
}

#[tokio::test]
async fn server_side_sort() {
    let s = Setup::new("alpha");
    let (mut c, task) = s.start();
    c.bind(ALICE, "Alice-Pass-1").await;
    let req = search(
        "ou=people,dc=corp,dc=example",
        1,
        "(objectClass=person)",
        &["employeeNumber"],
    );
    let r = c
        .search(
            req.clone(),
            Some(vec![sort_control("employeeNumber", None, true, true)]),
        )
        .await;
    let nums: Vec<String> = (0..r.entries.len())
        .flat_map(|i| r.values(i, "employeeNumber"))
        .collect();
    assert_eq!(nums.first().map(String::as_str), Some("1010"));
    assert_eq!(nums.last().map(String::as_str), Some("1001"));
    let resp = r
        .controls
        .iter()
        .find(|c| &c.oid[..] == b"1.2.840.113556.1.4.474")
        .expect("sort response");
    assert_eq!(
        resp.value.as_deref(),
        Some(&tlv(0x30, &tlv(0x0a, &[0]))[..])
    );
    // An unknown ordering rule on a critical sort.
    let r = c
        .search(
            req,
            Some(vec![sort_control("cn", Some("1.9.9"), false, true)]),
        )
        .await;
    assert_eq!(r.code(), 12);
    let resp = r
        .controls
        .iter()
        .find(|c| &c.oid[..] == b"1.2.840.113556.1.4.474")
        .unwrap();
    assert_eq!(
        resp.value.as_deref(),
        Some(&tlv(0x30, &cat(&[&tlv(0x0a, &[18]), &tlv(0x80, b"cn")]))[..])
    );
    // Unknown critical control.
    let odd = Control {
        oid: Octets::from("1.2.3.4.5"),
        criticality: Some(true),
        value: None,
    };
    let r = c
        .search(search(BASE, 0, "(objectClass=*)", &[]), Some(vec![odd]))
        .await;
    assert_eq!(
        (r.code(), r.message().as_str()),
        (12, "alpha: critical extension 1.2.3.4.5 unavailable")
    );
    drop(c);
    task.await.unwrap();
}

fn with_directory(which: &str, dir: Arc<dyn rsh_proto_ldap::DirectoryStore>) -> Setup {
    let mut s = Setup::new(which);
    s.directory = dir;
    s
}

#[tokio::test]
async fn size_time_and_work_limits() {
    let dir = Arc::new(generated(300, 10));
    // Client size limit.
    let s = with_directory("alpha", dir.clone());
    let (mut c, task) = s.start();
    let mut req = search_req(BASE, 2, "(objectClass=person)", &["1.1"]);
    req.size_limit = 7;
    // The password double knows no generated account: the bind fails, the client stays
    // anonymous.
    c.bind("uid=user000001,ou=people,dc=corp,dc=example", "x")
        .await;
    let r = c.search(ProtocolOp::SearchRequest(req.clone()), None).await;
    assert_eq!(r.code(), 1, "anonymous cannot search alpha");
    drop(c);
    task.await.unwrap();

    // Privileged by name, via a persona copy, with an accept-all policy.
    let mut p: LdapPersona = (*persona("alpha")).clone();
    p.access.privileged_principals = vec!["uid=user000001,ou=people,dc=corp,dc=example".into()];
    p.access.privileged.size_limit = 50;
    p.limits.max_examined_entries = 1000;
    let handler = {
        let h = rsh_proto_ldap::BasicHandler::new(dir.clone(), Arc::new(AcceptAll))
            .with_sink(s.recorder.sink());
        Arc::new(h)
    };
    let run = |p: LdapPersona, env: Arc<dyn Env>| {
        let handler = handler.clone();
        let (a, b) = tokio::io::duplex(1 << 16);
        let task = tokio::spawn(async move {
            serve_connection(b, rsh_base::ConnInfo::for_test(), Arc::new(p), handler, env)
                .await
                .unwrap()
        });
        (Client::new(a), task)
    };
    let (mut c, task) = run(p.clone(), Arc::new(TestEnv::new(START, 1)));
    assert_eq!(
        c.bind("uid=user000001,ou=people,dc=corp,dc=example", "x")
            .await
            .code,
        0
    );
    let r = c.search(ProtocolOp::SearchRequest(req.clone()), None).await;
    assert_eq!((r.entries.len(), r.code()), (7, 4), "client size limit");
    req.size_limit = 0;
    let r = c.search(ProtocolOp::SearchRequest(req.clone()), None).await;
    assert_eq!((r.entries.len(), r.code()), (50, 4), "class size limit");
    // Paging lifts the class limit in alpha.
    let r = c
        .search(
            ProtocolOp::SearchRequest(req.clone()),
            Some(vec![paged(100, b"")]),
        )
        .await;
    assert_eq!((r.entries.len(), r.code()), (100, 0));
    // Work budget: 1000 entries examined at most.
    let mut p2 = p.clone();
    p2.limits.max_examined_entries = 120;
    p2.access.privileged.size_limit = 0;
    drop(c);
    task.await.unwrap();
    let (mut c, task) = run(p2, Arc::new(TestEnv::new(START, 1)));
    c.bind("uid=user000001,ou=people,dc=corp,dc=example", "x")
        .await;
    let r = c
        .search(search(BASE, 2, "(employeeNumber>=290)", &["1.1"]), None)
        .await;
    assert_eq!(
        (r.code(), r.message().as_str()),
        (11, "alpha: administrative limit")
    );
    drop(c);
    task.await.unwrap();
    // Time limit: a clock that jumps one second per reading.
    let (mut c, task) = run(p.clone(), Arc::new(FastClock(TestEnv::new(START, 1))));
    c.bind("uid=user000001,ou=people,dc=corp,dc=example", "x")
        .await;
    let mut t = search_req(BASE, 2, "(employeeNumber>=0)", &["1.1"]);
    t.time_limit = 1;
    let r = c
        .search(ProtocolOp::SearchRequest(t), Some(vec![paged(500, b"")]))
        .await;
    assert_eq!(r.code(), 3);
    assert!(r.entries.len() < 300);
    drop(c);
    task.await.unwrap();
    assert!(s.recorder.events().iter().any(|e| matches!(
        e,
        LdapEvent::Anomaly {
            kind: AnomalyKind::WorkExhausted,
            ..
        }
    )));
}

/// Accepts every password; the principal is the name.
struct AcceptAll;

impl rsh_base::AuthPolicy for AcceptAll {
    fn check<'a>(
        &'a self,
        _c: &'a rsh_base::ConnInfo,
        _s: &'a str,
        cred: &'a rsh_base::CapturedCredential,
    ) -> rsh_base::BoxFuture<'a, rsh_base::AuthDecision> {
        Box::pin(async move {
            rsh_base::AuthDecision::Accept {
                principal: cred.username.clone().unwrap_or_default(),
            }
        })
    }

    fn known_password(&self, _: &str, _: &str, _: Option<&str>) -> Option<String> {
        None
    }
}

#[tokio::test]
async fn abandon_stops_a_streaming_search() {
    // beta lets anonymous clients search but caps them at 5 entries; lift the cap.
    let mut p: LdapPersona = (*persona("beta")).clone();
    p.access.anonymous.size_limit = 0;
    let mut s = with_directory("beta", Arc::new(generated(400, 0)));
    s.persona = Arc::new(p);
    let (mut c, task) = s.start();
    let search_msg = LdapMessage::new(1, search(BASE, 2, "(objectClass=person)", &["cn"]));
    let abandon = LdapMessage::new(2, ProtocolOp::AbandonRequest(1));
    let mut bytes = encode_minimal(&search_msg);
    bytes.extend(encode_minimal(&abandon));
    c.send_raw(&bytes).await;
    c.next_id = 3;
    // Then a root query, answered after whatever the abandoned search had sent.
    let id = c.send(root(&["1.1"]), None).await;
    let mut entries_for_1 = 0;
    let mut done_for_1 = false;
    loop {
        let m = c.recv().await.unwrap();
        match (&m.op, m.message_id) {
            (ProtocolOp::SearchResultEntry(_), 1) => entries_for_1 += 1,
            (ProtocolOp::SearchResultDone(_), 1) => done_for_1 = true,
            (ProtocolOp::SearchResultDone(_), i) if i == id => break,
            _ => {}
        }
    }
    assert!(!done_for_1, "no response to an abandoned operation");
    assert!(
        entries_for_1 < 400,
        "streaming stopped early ({entries_for_1})"
    );
    drop(c);
    task.await.unwrap();
    let ev = s.recorder.searches();
    assert!(ev[0].abandoned);
    assert!(s.recorder.events().iter().any(|e| matches!(
        e,
        LdapEvent::Abandon {
            target: 1,
            effective: true,
            ..
        }
    )));
}

#[tokio::test]
async fn honeytoken_reads_raise_events() {
    let s = Setup::new("alpha");
    let (mut c, task) = s.start();
    c.bind(ALICE, "Alice-Pass-1").await;
    // Types only: the entry token fires, value tokens do not.
    let mut req = search_req(
        "ou=services,dc=corp,dc=example",
        1,
        "(objectClass=*)",
        &["description"],
    );
    req.types_only = true;
    c.search(ProtocolOp::SearchRequest(req), None).await;
    let r = c
        .search(
            search("ou=services,dc=corp,dc=example", 1, "(objectClass=*)", &[]),
            None,
        )
        .await;
    assert_eq!(
        r.values(0, "description"),
        ["temporary password Spring-2026!"]
    );
    // An LDIF-marked entry.
    c.search(search(BASE, 2, "(uid=ivan)", &["1.1"]), None)
        .await;
    drop(c);
    let summary = task.await.unwrap();
    let reads: Vec<(String, Option<String>)> = s
        .recorder
        .events()
        .into_iter()
        .filter_map(|e| match e {
            LdapEvent::HoneytokenRead {
                token, attribute, ..
            } => Some((token, attribute)),
            _ => None,
        })
        .collect();
    assert_eq!(
        reads,
        vec![
            ("tok-desc-backup".to_owned(), Some("description".to_owned())),
            ("tok-entry-ivan".to_owned(), None),
        ]
    );
    assert!(summary.honeytokens.contains("tok-desc-backup"));
    let ev = s.recorder.searches();
    assert!(ev[0].honeytokens.is_empty(), "types only reveals no value");
    assert_eq!(ev[0].outcome, Outcome::Success);
}

/// What the principal wrote is found with and without an index: an entry it changed is a
/// candidate whatever the index of the stored directory says.
#[tokio::test]
async fn written_values_are_found_whatever_is_indexed() {
    let text = fixture("illustrative-directory.yaml");
    let line = "indexes: [objectClass, uid, cn, mail, userPrincipal, member]";
    assert!(text.contains(line));
    for indexes in [line, "indexes: []"] {
        let mut s = Setup::new("alpha");
        s.directory = Arc::new(
            rsh_proto_ldap::MemDirectory::from_yaml(&text.replace(line, indexes)).unwrap(),
        );
        let (mut c, _t) = s.start();
        assert_eq!(c.bind("alice", "Alice-Pass-1").await.code, 0);
        let change = ProtocolOp::ModifyRequest(rsh_proto_ldap::msg::ModifyRequest {
            dn: Octets::from("uid=bob,ou=people,dc=corp,dc=example"),
            changes: vec![rsh_proto_ldap::msg::Change {
                operation: 2,
                modification: rsh_proto_ldap::msg::PartialAttribute {
                    name: Octets::from("cn"),
                    values: vec![Octets::from("Renamed")],
                },
            }],
        });
        let r = c.request(change, None).await;
        assert!(matches!(&r[0].op, ProtocolOp::ModifyResponse(r) if r.code == 0));
        for (filter, count) in [
            ("(cn=renamed)", 1),
            ("(cn=ren*)", 1),
            ("(cn=Bob Example)", 0),
            ("(&(objectClass=person)(cn=renamed))", 1),
        ] {
            let out = c.search(search(BASE, 2, filter, &["1.1"]), None).await;
            assert_eq!(out.entries.len(), count, "{indexes} {filter}");
        }
    }
}

/// A search that finds nothing for a long time lets other connections run meanwhile.
#[tokio::test]
async fn a_long_scan_gives_way() {
    let mut s = Setup::new("alpha");
    s.directory = Arc::new(generated(5_000, 0));
    let (mut c, _t) = s.start();
    assert_eq!(c.bind("alice", "Alice-Pass-1").await.code, 0);
    let turns = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = Arc::clone(&turns);
    let other = tokio::spawn(async move {
        loop {
            counted.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            tokio::task::yield_now().await;
        }
    });
    let mut taken = Vec::new();
    for filter in ["(uid=nobody)", "(employeeNumber=-1)"] {
        let before = turns.load(std::sync::atomic::Ordering::Relaxed);
        let out = c.search(search(BASE, 2, filter, &["1.1"]), None).await;
        assert_eq!((out.code(), out.entries.len()), (0, 0));
        taken.push(turns.load(std::sync::atomic::Ordering::Relaxed) - before);
    }
    other.abort();
    // The first is answered from the index, the second looks at every entry.
    assert!(taken[1] >= taken[0] + 5_000 / 256 - 1, "{taken:?}");
}
