//! Interoperability with a real client library (`ldap3`, pure Rust) over TCP.

mod common;

use common::*;
use ldap3::adapters::{Adapter, EntriesOnly, PagedResults};
use ldap3::exop::WhoAmI;
use ldap3::{LdapConnAsync, LdapConnSettings, Scope, SearchEntry};

async fn connect(url: &str, settings: LdapConnSettings) -> ldap3::Ldap {
    let (conn, ldap) = LdapConnAsync::with_settings(settings, url)
        .await
        .expect("connect");
    ldap3::drive!(conn);
    ldap
}

#[tokio::test]
async fn root_query_binds_paged_search_and_who_am_i() {
    let s = Setup::new("alpha");
    let (addr, server) = serve_tcp(&s).await;
    let url = format!("ldap://{addr}");
    let mut ldap = connect(&url, LdapConnSettings::new()).await;
    // Anonymous root query.
    let (rs, _) = ldap
        .search(
            "",
            Scope::Base,
            "(objectClass=*)",
            vec!["namingContexts", "vendorName"],
        )
        .await
        .unwrap()
        .success()
        .unwrap();
    let root = SearchEntry::construct(rs.into_iter().next().unwrap());
    assert_eq!(root.attrs["namingContexts"], ["dc=corp,dc=example"]);
    assert_eq!(root.attrs["vendorName"], ["Illustrative Directory Works"]);
    // Rejected, then accepted simple binds.
    let r = ldap.simple_bind(ALICE, "wrong").await.unwrap();
    assert_eq!(r.rc, 49);
    assert!(r.text.starts_with("alpha-err 0x32"));
    ldap.simple_bind(ALICE, "Alice-Pass-1")
        .await
        .unwrap()
        .success()
        .unwrap();
    // Paged subtree search, three entries per page.
    let adapters: Vec<Box<dyn Adapter<_, _>>> =
        vec![Box::new(EntriesOnly::new()), Box::new(PagedResults::new(3))];
    let mut stream = ldap
        .streaming_search_with(
            adapters,
            BASE,
            Scope::Subtree,
            "(objectClass=person)",
            vec!["uid"],
        )
        .await
        .unwrap();
    let mut uids = Vec::new();
    while let Some(e) = stream.next().await.unwrap() {
        let e = SearchEntry::construct(e);
        uids.extend(e.attrs.get("uid").cloned().unwrap_or_default());
    }
    let res = stream.finish().await;
    assert_eq!(res.rc, 0);
    assert_eq!(uids.len(), 11);
    assert_eq!(uids[0], "alice");
    // Who am I.
    let (exop, _) = ldap.extended(WhoAmI).await.unwrap().success().unwrap();
    let who: ldap3::exop::WhoAmIResp = exop.parse();
    assert_eq!(who.authzid, format!("dn:{ALICE}"));
    ldap.unbind().await.unwrap();
    server.abort();
    assert!(
        s.recorder
            .searches()
            .iter()
            .filter(|e| e.page_size == Some(3))
            .count()
            >= 4
    );
}

#[tokio::test]
async fn start_tls_with_beta() {
    let s = Setup::new("beta");
    let (addr, server) = serve_tcp(&s).await;
    let url = format!("ldap://{addr}");
    // In clear, beta refuses simple binds.
    let mut clear = connect(&url, LdapConnSettings::new()).await;
    let r = clear.simple_bind(ALICE, "Alice-Pass-1").await.unwrap();
    assert_eq!((r.rc, r.text.as_str()), (13, "BETA[0013] use TLS"));
    clear.unbind().await.ok();
    // StartTLS, then the bind succeeds.
    let settings = LdapConnSettings::new()
        .set_starttls(true)
        .set_config(client_config());
    let mut ldap = connect(&url, settings).await;
    ldap.simple_bind(ALICE, "Alice-Pass-1")
        .await
        .unwrap()
        .success()
        .unwrap();
    let (rs, _) = ldap
        .search(BASE, Scope::Subtree, "(uid=bob)", vec!["mail"])
        .await
        .unwrap()
        .success()
        .unwrap();
    assert_eq!(rs.len(), 1);
    ldap.unbind().await.ok();
    server.abort();
    assert!(
        s.recorder
            .events()
            .iter()
            .any(|e| matches!(e, rsh_proto_ldap::LdapEvent::TlsStarted { .. }))
    );
}
