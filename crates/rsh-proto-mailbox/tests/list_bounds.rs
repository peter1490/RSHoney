//! One LIST or LSUB with the longest patterns the engine takes, against the most mailboxes a
//! store holds with the longest names it allows, is answered in bounded time.

mod common;

#[path = "common/lab.rs"]
mod lab;

use std::sync::Arc;
use std::time::{Duration, Instant};

use common::{Client, RustlsTls};
use rsh_base::{BoxedIo, ConnInfo, TlsUpgrader};
use rsh_proto_mailbox::{MailStore, MailboxServices, MemoryStore, StoreLimits};
use tokio::io::DuplexStream;

/// Generous for a debug build on a loaded machine; a matcher whose cost grows with the square
/// of the name length takes minutes here.
const LIMIT: Duration = Duration::from_secs(20);

/// A store with every mailbox the limits allow, each name as long as allowed and ending in
/// its number, and every other one a child of a parent which does not exist.
async fn full_store() -> Arc<MemoryStore> {
    let limits = StoreLimits::default();
    let (count, length) = (limits.folders_per_principal, limits.folder_name_max);
    let store = Arc::new(MemoryStore::new(&lab::seed(), limits).expect("store builds"));
    let now = lab::LabEnv::shared().now();
    for i in 0..count {
        let tail = format!("{i:04}");
        let mut name = if i % 2 == 0 {
            "p.q.".to_owned()
        } else {
            String::new()
        };
        name.push_str(&"a".repeat(length - name.len() - tail.len()));
        name.push_str(&tail);
        if store.create("jsmith", &name, now).await.is_err() {
            assert!(i > count / 2, "only {i} mailboxes were made");
            break;
        }
        store
            .subscribe("jsmith", &name, true)
            .await
            .expect("subscribed");
    }
    store
}

/// As many patterns as the persona takes in one command, long ones: wildcards which
/// collapse, wildcards which cannot, and one which matches every name only at the last byte.
fn patterns(count: usize) -> String {
    let collapsible = format!("{}~{{n}}", "%".repeat(400));
    let alternating = format!("{}~{{n}}", "%a".repeat(120));
    let stars = format!("{}~{{n}}", "*a".repeat(120));
    let mixed = format!("{}{{n}}", "%".repeat(400));
    let mut all = Vec::new();
    for n in 0..count / 4 {
        for p in [&collapsible, &alternating, &stars, &mixed] {
            all.push(p.replace("{n}", &n.to_string()));
        }
    }
    all.join(" ")
}

async fn timed(c: &mut Client<DuplexStream>, tag: &str, command: &str) -> (Duration, String) {
    let start = Instant::now();
    c.wait = LIMIT;
    c.send(format!("{tag} {command}\r\n")).await;
    let reply = c.until_tag(tag).await;
    (start.elapsed(), reply)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn list_patterns_are_matched_in_bounded_time() {
    let store = full_store().await;
    let tls: Arc<dyn TlsUpgrader> = Arc::new(RustlsTls::new());
    let services = Arc::new(
        MailboxServices::new(store)
            .with_auth_policy(Arc::new(lab::LabAccounts))
            .with_tls(Arc::clone(&tls)),
    );
    let persona = lab::imap_persona();
    let most = persona.limits.list_patterns_max;
    assert!(most >= 16, "the persona takes {most} patterns");
    let (client, server) = tokio::io::duplex(1 << 20);
    let env = lab::LabEnv::shared();
    let task = tokio::spawn(async move {
        let mut conn = ConnInfo::for_test();
        conn.tls = Some(common::tls_summary());
        rsh_proto_mailbox::imap::serve_connection(
            Box::new(server) as BoxedIo,
            conn,
            persona,
            services,
            env,
        )
        .await
    });
    let mut c = Client::new(client);
    c.line().await;
    let (_, login) = timed(&mut c, "a", "LOGIN jsmith Northwind2026!").await;
    assert!(login.contains("a OK"), "{login}");

    let list = format!("LIST \"\" ({})", patterns(most));
    let (took, reply) = timed(&mut c, "b", &list).await;
    assert!(reply.contains("b OK"), "{reply:.200}");
    println!("LIST with {most} patterns: {took:?}, {} bytes", reply.len());

    // `%a%a...` against names of nothing but `a`: every position stays alive.
    let worst = format!("{}%", "%a".repeat(120));
    for (tag, command) in [("c", "LSUB"), ("d", "LIST")] {
        let (took, reply) = timed(&mut c, tag, &format!("{command} \"\" {worst}")).await;
        assert!(reply.contains(&format!("{tag} OK")), "{reply:.200}");
        assert!(reply.contains("aaaa"), "nothing matched: {reply:.200}");
        println!("{command} with one pattern: {took:?}");
    }

    // The patterns still mean what they meant.
    let (_, reply) = timed(&mut c, "e", "LIST \"\" %0007").await;
    assert_eq!(reply.matches("* LIST").count(), 1, "{reply:.400}");
    let (_, reply) = timed(&mut c, "f", "LIST \"\" p.%.%0008").await;
    assert_eq!(reply.matches("* LIST").count(), 1, "{reply:.400}");
    let (_, reply) = timed(&mut c, "g", "LIST \"\" p.%").await;
    assert_eq!(reply.matches("* LIST").count(), 1, "{reply:.400}");
    assert!(reply.contains("p.q"), "{reply:.400}");
    task.abort();
}
