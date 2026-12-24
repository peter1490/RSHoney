//! What a large directory exercises, on a small one and without timing anything: indexed
//! lookups examine only their candidates, the persona caps the page size, a group past the
//! range limit comes in ranges, and results are written entry by entry.

mod common;

use std::collections::BTreeSet;
use std::sync::Arc;

use common::*;
use rsh_proto_ldap::persona::RangePolicy;
use rsh_proto_ldap::{LdapPersona, ProtocolOp};

const GROUP: &str = "cn=big,dc=corp,dc=example";

fn setup() -> Setup {
    let mut p: LdapPersona = (*persona("alpha")).clone();
    p.access.anonymous.search = true;
    p.access.anonymous.size_limit = 0;
    p.access.anonymous.time_limit_secs = 0;
    p.paging.as_mut().expect("alpha pages").max_page_size = 40;
    p.search.range = Some(RangePolicy {
        max_values: 15,
        automatic: true,
        beyond_empty: false,
        scanf: false,
    });
    let mut s = Setup::new("alpha");
    // 120 people and a group of 50 of them.
    s.directory = Arc::new(generated(120, 50));
    s.persona = Arc::new(p);
    s
}

#[tokio::test]
async fn indexed_lookups_examine_only_their_candidates() {
    let s = setup();
    let (mut c, task) = s.start();
    let r = c
        .search(search(BASE, 2, "(uid=user000054)", &["cn"]), None)
        .await;
    assert_eq!(r.values(0, "cn"), ["User 54"]);
    let r = c
        .search(search(BASE, 2, "(uid=user00001*)", &["1.1"]), None)
        .await;
    assert_eq!(r.entries.len(), 10);
    // Ordering on an unindexed attribute looks at everything.
    let r = c
        .search(search(BASE, 2, "(employeeNumber>=110)", &["uid"]), None)
        .await;
    assert_eq!((r.entries.len(), r.code()), (10, 0));
    drop(c);
    task.await.unwrap();
    let examined: Vec<u64> = s.recorder.searches().iter().map(|e| e.examined).collect();
    assert!(examined[0] <= 2, "equality: {examined:?}");
    assert!(examined[1] <= 10, "prefix: {examined:?}");
    assert!(examined[2] >= 120, "scan: {examined:?}");
}

#[tokio::test]
async fn pages_are_capped_and_large_groups_come_in_ranges() {
    let s = setup();
    let (mut c, task) = s.start();

    // Asking for 1000 per page gets the persona's 40.
    let req = search_req(BASE, 2, "(objectClass=person)", &["uid"]);
    let mut cookie = Vec::new();
    let mut seen = Vec::new();
    let mut pages = Vec::new();
    loop {
        let r = c
            .search(
                ProtocolOp::SearchRequest(req.clone()),
                Some(vec![paged(1000, &cookie)]),
            )
            .await;
        assert_eq!(r.code(), 0, "{}", r.message());
        pages.push(r.entries.len());
        seen.extend(r.dns());
        cookie = paged_response(&r.controls).expect("paged response").1;
        if cookie.is_empty() {
            break;
        }
        assert!(pages.len() < 10, "paging does not end");
    }
    assert_eq!(pages, [40, 40, 40]);
    assert_eq!(seen.iter().collect::<BTreeSet<_>>().len(), 120);
    assert_eq!(seen[0], "uid=user000000,ou=people,dc=corp,dc=example");
    assert_eq!(seen[119], "uid=user000119,ou=people,dc=corp,dc=example");

    // The plain attribute name gets the first range; the client asks for the rest.
    let mut members = Vec::new();
    let mut ask = "member".to_owned();
    let mut names = Vec::new();
    loop {
        let r = c
            .search(search(GROUP, 0, "(objectClass=*)", &[&ask]), None)
            .await;
        let a = &r.entries[0].attributes[0];
        names.push(String::from_utf8_lossy(&a.name).into_owned());
        members.extend(a.values.iter().map(|v| v.to_vec()));
        if names.last().is_some_and(|n| n.ends_with("-*")) {
            break;
        }
        assert!(names.len() < 10, "ranges do not end: {names:?}");
        ask = format!("member;range={}-*", members.len());
    }
    assert_eq!(
        names,
        [
            "member;range=0-14",
            "member;range=15-29",
            "member;range=30-44",
            "member;range=45-*"
        ]
    );
    assert_eq!(members.len(), 50);
    assert_eq!(members.iter().collect::<BTreeSet<_>>().len(), 50);

    drop(c);
    let summary = task.await.unwrap();
    // One write per message: none holds a whole result set (120 entries are over 6 KiB).
    assert!(
        summary.largest_write < 2048,
        "largest write {}",
        summary.largest_write
    );
}
