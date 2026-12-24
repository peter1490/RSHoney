//! 100 000 generated entries: build cost, memory footprint, indexed lookups without a full
//! scan, a bounded full scan, streaming (no buffering of the result set), paging and range
//! retrieval on a large group.

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use common::*;
use rsh_proto_ldap::{DirectoryStore, LdapPersona, ProtocolOp};

const N: usize = 100_000;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hundred_thousand_entries() {
    let t = Instant::now();
    let dir = Arc::new(generated(N, 5_000));
    let build = t.elapsed();
    assert_eq!(dir.len(), N + 3);
    let bytes = dir.approx_bytes();
    eprintln!("build {build:?}, approx {} MiB", bytes >> 20);
    assert!(build < Duration::from_secs(60), "build took {build:?}");
    assert!(bytes < 256 << 20, "{bytes} bytes");

    let mut p: LdapPersona = (*persona("alpha")).clone();
    p.access.anonymous.search = true;
    p.access.anonymous.size_limit = 0;
    p.access.anonymous.time_limit_secs = 0;
    p.search.range = Some(rsh_proto_ldap::persona::RangePolicy {
        max_values: 1500,
        automatic: true,
        beyond_empty: false,
        scanf: false,
    });
    let mut s = Setup::new("alpha");
    s.directory = dir.clone();
    s.persona = Arc::new(p);
    let (mut c, task) = s.start();

    // Indexed equality: answered without scanning.
    let t = Instant::now();
    let r = c
        .search(search(BASE, 2, "(uid=user054321)", &["cn"]), None)
        .await;
    let eq_time = t.elapsed();
    assert_eq!(r.values(0, "cn"), ["User 54321"]);
    // Indexed prefix.
    let t = Instant::now();
    let r = c
        .search(search(BASE, 2, "(uid=user0999*)", &["1.1"]), None)
        .await;
    let prefix_time = t.elapsed();
    assert_eq!(r.entries.len(), 100);
    // Unindexed ordering: a full scan, bounded by the work budget.
    let t = Instant::now();
    let r = c
        .search(search(BASE, 2, "(employeeNumber>=99990)", &["uid"]), None)
        .await;
    let scan_time = t.elapsed();
    assert_eq!((r.entries.len(), r.code()), (10, 0));
    // Paging over the whole tree: stable, three pages (alpha caps pages at 500).
    let req = search_req(BASE, 2, "(objectClass=person)", &["uid"]);
    let mut cookie = Vec::new();
    let mut seen = Vec::new();
    for _ in 0..3 {
        let r = c
            .search(
                ProtocolOp::SearchRequest(req.clone()),
                Some(vec![paged(1000, &cookie)]),
            )
            .await;
        seen.extend(r.dns());
        cookie = paged_response(&r.controls).unwrap().1;
    }
    assert_eq!(seen.len(), 1500);
    assert_eq!(seen[0], "uid=user000000,ou=people,dc=corp,dc=example");
    assert_eq!(seen[1499], "uid=user001499,ou=people,dc=corp,dc=example");
    // Automatic range retrieval on a 5 000-member group.
    let r = c
        .search(
            search(
                "cn=big,dc=corp,dc=example",
                0,
                "(objectClass=*)",
                &["member"],
            ),
            None,
        )
        .await;
    let a = &r.entries[0].attributes[0];
    assert_eq!(&a.name[..], b"member;range=0-1499");
    assert_eq!(a.values.len(), 1500);
    drop(c);
    let summary = task.await.unwrap();
    eprintln!(
        "equality {eq_time:?}, prefix {prefix_time:?}, full scan {scan_time:?}, largest write {} bytes",
        summary.largest_write
    );
    assert!(eq_time < Duration::from_secs(2), "{eq_time:?}");
    assert!(prefix_time < Duration::from_secs(2), "{prefix_time:?}");
    assert!(scan_time < Duration::from_secs(60), "{scan_time:?}");
    // Results stream entry by entry: no write holds more than one message (the range-limited
    // group is the largest).
    assert!(
        summary.largest_write < 128 * 1024,
        "{}",
        summary.largest_write
    );
    let ev = s.recorder.searches();
    assert!(
        ev[0].examined <= 2,
        "indexed equality examined {}",
        ev[0].examined
    );
    assert!(ev[1].examined <= 100);
    assert!(ev[2].examined >= N as u64);
}
