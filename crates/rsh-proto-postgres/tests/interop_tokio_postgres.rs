//! Interoperability with a maintained pure-Rust client (`tokio-postgres`) over TCP on port 0:
//! every password method, SCRAM-SHA-256-PLUS over TLS, simple and prepared queries with binary
//! results, recorded errors, COPY FROM STDIN.

mod common;

use std::sync::Arc;

use bytes::Bytes;
use common::*;
use futures::SinkExt;
use rsh_base::{ConnInfo, Env, TestEnv, TlsUpgrader};
use rsh_proto_postgres::{
    EventLog, MemoryUploadSink, PgPersona, PgServices, PgSummary, serve_connection,
};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_postgres::config::{ChannelBinding, SslMode};
use tokio_postgres::{Config, NoTls, SimpleQueryMessage};

struct Server {
    port: u16,
    log: EventLog,
    sink: MemoryUploadSink,
    task: JoinHandle<Vec<PgSummary>>,
}

/// Serves `connections` connections, one after the other.
async fn server(
    persona: PgPersona,
    tls: Option<Arc<dyn TlsUpgrader>>,
    connections: usize,
) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let log = EventLog::new(10_000);
    let sink = MemoryUploadSink::new(1 << 20);
    let persona = Arc::new(persona);
    let (log2, sink2) = (log.clone(), sink.clone());
    let task = tokio::spawn(async move {
        let mut out = Vec::new();
        for _ in 0..connections {
            let (sock, peer) = listener.accept().await.unwrap();
            let mut conn = ConnInfo::for_test();
            conn.peer = peer;
            conn.local = sock.local_addr().unwrap();
            let mut services = PgServices::new(Arc::new(responder()))
                .with_observer(Arc::new(log2.clone()))
                .with_upload_sink(Arc::new(sink2.clone()))
                .with_auth_policy(Arc::new(default_honey()));
            if let Some(t) = &tls {
                services = services.with_tls(t.clone());
            }
            let env: Arc<dyn Env> = Arc::new(TestEnv::new(1_767_225_600, 11));
            let s = serve_connection(sock, conn, persona.clone(), Arc::new(services), env)
                .await
                .unwrap();
            out.push(s);
        }
        out
    });
    Server {
        port,
        log,
        sink,
        task,
    }
}

fn config(port: u16, user: &str, pw: &str, db: &str) -> Config {
    let mut c = Config::new();
    c.host("127.0.0.1")
        .port(port)
        .user(user)
        .password(pw)
        .dbname(db)
        .application_name("interop-test")
        .ssl_mode(SslMode::Disable);
    c
}

async fn exercise(client: &tokio_postgres::Client) {
    // Simple query path.
    let msgs = client.simple_query("SELECT version()").await.unwrap();
    let row = msgs
        .iter()
        .find_map(|m| match m {
            SimpleQueryMessage::Row(r) => Some(r.get(0).unwrap().to_owned()),
            _ => None,
        })
        .unwrap();
    assert_eq!(row, "ExampleSQL 99.1 on example-os");
    // Prepared path, binary results, a text parameter.
    let rows = client
        .query("select id from accounts where name = $1", &[&"alice"])
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    let id: i32 = rows[0].get(0);
    assert_eq!(id, 41);
    let rows = client
        .query("select datname from pg_database", &[])
        .await
        .unwrap();
    let names: Vec<Option<String>> = rows.iter().map(|r| r.get(0)).collect();
    assert_eq!(names, [Some("postgres".into()), Some("appdb".into()), None]);
    let rows = client.query("select blob from files", &[]).await.unwrap();
    let blob: Vec<u8> = rows[0].get(0);
    assert_eq!(blob, [1, 2]);
    // Recorded error and miss surface as database errors, and the session continues.
    let e = client
        .simple_query("SELECT * FROM vault")
        .await
        .unwrap_err();
    let db = e.as_db_error().unwrap();
    assert_eq!(db.code().code(), "42P01");
    assert_eq!(db.message(), "example: no relation \"vault\"");
    let e = client
        .query("select nothing_recorded()", &[])
        .await
        .unwrap_err();
    assert_eq!(e.as_db_error().unwrap().code().code(), "42601");
    // Transactions.
    client.batch_execute("BEGIN").await.unwrap();
    client
        .batch_execute("insert into t values (1)")
        .await
        .unwrap();
    client.batch_execute("COMMIT").await.unwrap();
}

#[tokio::test]
async fn scram_md5_and_cleartext_logins() {
    let srv = server(alpha(), None, 3).await;
    for (user, pw) in [
        ("admin", "s3cret"),
        ("legacy", "oldpass"),
        ("clearuser", "clearpw"),
    ] {
        let (client, conn) = config(srv.port, user, pw, "appdb")
            .connect(NoTls)
            .await
            .unwrap_or_else(|e| panic!("{user}: {e}"));
        let h = tokio::spawn(conn);
        exercise(&client).await;
        drop(client);
        h.await.unwrap().unwrap();
    }
    let summaries = srv.task.await.unwrap();
    let who: Vec<_> = summaries
        .iter()
        .map(|s| s.authenticated_as.clone().unwrap())
        .collect();
    assert_eq!(who, ["admin", "legacy", "clearuser"]);
    assert!(
        summaries
            .iter()
            .all(|s| s.application_name.as_deref() == Some("interop-test"))
    );
    assert_eq!(
        srv.log
            .events()
            .iter()
            .filter(|e| matches!(e.kind, rsh_proto_postgres::PgEventKind::Credential { .. }))
            .count(),
        3
    );
}

#[tokio::test]
async fn wrong_password_is_a_clean_error() {
    let srv = server(alpha(), None, 1).await;
    let e = config(srv.port, "admin", "wrong", "appdb")
        .connect(NoTls)
        .await
        .err()
        .unwrap();
    assert_eq!(e.as_db_error().unwrap().code().code(), "28P01");
    srv.task.await.unwrap();
}

#[tokio::test]
async fn scram_plus_over_tls() {
    let up = rustls_upgrader();
    let mut p = alpha();
    p.auth.scram.tls_server_end_point = Some(end_point_hash(&up.cert_der));
    let srv = server(p, Some(up), 1).await;
    let tls = tokio_postgres_rustls::MakeRustlsConnect::new((*client_tls_config()).clone());
    let mut cfg = config(srv.port, "admin", "s3cret", "appdb");
    cfg.ssl_mode(SslMode::Require)
        .channel_binding(ChannelBinding::Require);
    let (client, conn) = cfg.connect(tls).await.unwrap();
    let h = tokio::spawn(conn);
    exercise(&client).await;
    drop(client);
    h.await.unwrap().unwrap();
    let s = srv.task.await.unwrap();
    assert!(s[0].tls.is_some());
    assert!(srv.log.events().iter().any(|e| matches!(
        &e.kind,
        rsh_proto_postgres::PgEventKind::SaslNegotiation { chosen, .. } if chosen == "SCRAM-SHA-256-PLUS"
    )));
}

#[tokio::test]
async fn copy_in_through_the_client() {
    let srv = server(alpha(), None, 1).await;
    let (client, conn) = config(srv.port, "clearuser", "clearpw", "appdb")
        .connect(NoTls)
        .await
        .unwrap();
    let h = tokio::spawn(conn);
    let sink = client
        .copy_in::<_, Bytes>("COPY loot FROM STDIN")
        .await
        .unwrap();
    futures::pin_mut!(sink);
    sink.send(Bytes::from_static(b"1\talice\n2\tbob\n"))
        .await
        .unwrap();
    sink.send(Bytes::from_static(b"3\tcarol\n")).await.unwrap();
    let n = sink.finish().await.unwrap();
    assert_eq!(n, 3);
    drop(client);
    h.await.unwrap().unwrap();
    srv.task.await.unwrap();
    assert_eq!(srv.sink.uploads()[0].data, b"1\talice\n2\tbob\n3\tcarol\n");
}
