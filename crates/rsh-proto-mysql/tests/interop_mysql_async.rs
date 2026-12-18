//! Interoperability with a maintained pure-Rust client (`mysql_async`) over TCP on port 0:
//! each password plugin, the RSA public-key path, TLS, compression, text and prepared
//! (binary) queries, multiple result sets and recorded errors.

mod common;

use std::sync::Arc;

use common::*;
use mysql_async::prelude::*;
use mysql_async::{Conn, OptsBuilder, Row, SslOpts, Value};
use rsh_base::{CapturedSecret, ConnInfo, Env, TestEnv, TlsUpgrader};
use rsh_proto_mysql::{
    EventLog, MyEventKind, MyPersona, MyServices, MySummary, PasswordPath, QueryPath,
    serve_connection,
};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

struct Server {
    port: u16,
    log: EventLog,
    task: JoinHandle<Vec<MySummary>>,
}

/// Serves `connections` connections, one after the other.
async fn server(
    persona: MyPersona,
    tls: Option<Arc<dyn TlsUpgrader>>,
    connections: usize,
) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let log = EventLog::new(10_000);
    let persona = Arc::new(persona);
    let log2 = log.clone();
    let task = tokio::spawn(async move {
        let mut out = Vec::new();
        for _ in 0..connections {
            let (sock, peer) = listener.accept().await.unwrap();
            let mut conn = ConnInfo::for_test();
            conn.peer = peer;
            conn.local = sock.local_addr().unwrap();
            let mut services = MyServices::new(Arc::new(responder()))
                .with_observer(Arc::new(log2.clone()))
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
    Server { port, log, task }
}

fn opts(port: u16, user: &str, pw: &str, db: Option<&str>) -> OptsBuilder {
    // `mysql_async` builds its TLS client from rustls's process-level provider. Rustls picks
    // one from its crate features only when exactly one of `ring` and `aws_lc_rs` is enabled;
    // a workspace-wide build unifies both (another member enables `aws_lc_rs`), so name the
    // provider the server side of these tests already uses. Fails only if one is installed.
    let _ = rustls::crypto::CryptoProvider::install_default(Arc::unwrap_or_clone(provider()));
    OptsBuilder::default()
        .ip_or_hostname("127.0.0.1")
        .tcp_port(port)
        .user(Some(user))
        .pass(Some(pw))
        .db_name(db)
        .prefer_socket(false)
}

async fn summaries(s: Server) -> (Vec<MySummary>, Vec<rsh_proto_mysql::MyEvent>) {
    let out = tokio::time::timeout(std::time::Duration::from_secs(20), s.task)
        .await
        .expect("server ends")
        .expect("no panic");
    (out, s.log.events())
}

#[tokio::test]
async fn caching_sha2_fast_auth_text_and_prepared_queries() {
    let s = server(alpha(), None, 1).await;
    // mysql_async sends connection attributes only when asked to.
    let o = opts(s.port, "admin", "s3cret", Some("app"))
        .connect_attribute("_client_name", "interop-client")
        .connect_attribute("_client_version", "0.1")
        .connect_attribute("program_name", "rsh-interop");
    let mut c = Conn::new(o).await.expect("login");
    let v: Option<String> = c.query_first("SELECT VERSION()").await.unwrap();
    assert_eq!(v.as_deref(), Some("7.3.0-illustrative-alpha"));
    let one: Option<i64> = c.query_first("SELECT 1").await.unwrap();
    assert_eq!(one, Some(1));
    // Prepared statement with a bound parameter: binary rows with LONG and DATETIME.
    let rows: Vec<Row> = c
        .exec(
            "SELECT name, balance, created FROM app.users WHERE id = ?",
            (2,),
        )
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    let name: String = rows[0].get(0).unwrap();
    let balance: i32 = rows[0].get(1).unwrap();
    assert_eq!((name.as_str(), balance), ("bob", -7));
    assert_eq!(
        rows[0].as_ref(2),
        Some(&Value::Date(2025, 2, 3, 4, 5, 6, 0))
    );
    let rows: Vec<Row> = c
        .exec(
            "SELECT name, balance, created FROM app.users WHERE id = ?",
            (9,),
        )
        .await
        .unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[1].as_ref(1), Some(&Value::NULL));
    // OK packets and errors.
    c.query_drop("INSERT INTO app.audit (msg) VALUES ('x')")
        .await
        .unwrap();
    assert_eq!(c.last_insert_id(), Some(42));
    assert_eq!(c.affected_rows(), 1);
    let e = c.query_drop("DROP TABLE app.users").await.unwrap_err();
    assert!(e.to_string().contains("DROP refused for admin"), "{e}");
    // Multiple result sets.
    let mut r = c.query_iter("CALL app.report()").await.unwrap();
    let first: Vec<i64> = r.collect().await.unwrap();
    let second: Vec<String> = r.collect().await.unwrap();
    assert_eq!(first, vec![3]);
    assert_eq!(second, vec!["a".to_owned(), "b".to_owned()]);
    drop(r);
    // Session state.
    c.query_drop("USE shop").await.unwrap();
    let t: Vec<String> = c.query("SHOW TABLES").await.unwrap();
    assert_eq!(t, vec!["orders".to_owned()]);
    let miss = c.query_drop("SELECT * FROM nowhere").await.unwrap_err();
    assert!(
        miss.to_string().contains("Illustrative syntax complaint"),
        "{miss}"
    );
    c.disconnect().await.unwrap();
    let (sums, ev) = summaries(s).await;
    assert_eq!(sums[0].authenticated_as.as_deref(), Some("admin"));
    assert_eq!(sums[0].misses, 1);
    assert_eq!(sums[0].client.as_deref(), Some("interop-client 0.1"));
    assert!(ev.iter().any(|e| matches!(
        &e.kind,
        MyEventKind::Statement {
            path: QueryPath::Execute,
            ..
        }
    )));
}

#[tokio::test]
async fn caching_sha2_full_auth_over_rsa_key_retrieval() {
    let s = server(beta(), None, 1).await;
    let mut c = Conn::new(opts(s.port, "modern", "m0dern", Some("inventory")))
        .await
        .expect("login");
    let one: Option<i64> = c.query_first("SELECT 1").await.unwrap();
    assert_eq!(one, Some(1));
    c.disconnect().await.unwrap();
    let (_, ev) = summaries(s).await;
    assert!(ev.iter().any(|e| matches!(
        &e.kind,
        MyEventKind::Credential {
            credential,
            path: Some(PasswordPath::Rsa { .. }),
            ..
        } if credential.secret == CapturedSecret::Plaintext { password: "m0dern".into() }
    )));
}

#[tokio::test]
async fn native_password_with_eof_packets() {
    let s = server(beta(), None, 1).await;
    let mut c = Conn::new(opts(s.port, "legacy", "oldpass", None))
        .await
        .expect("login");
    let v: Option<String> = c.query_first("select version()").await.unwrap();
    assert_eq!(v.as_deref(), Some("5.9.77-fictional-beta"));
    let rows: Vec<Row> = c
        .exec(
            "SELECT name, balance, created FROM app.users WHERE id = ?",
            (9,),
        )
        .await
        .unwrap();
    assert_eq!(rows.len(), 2);
    c.disconnect().await.unwrap();
    summaries(s).await;
}

#[tokio::test]
async fn wrong_password_is_refused() {
    let s = server(alpha(), None, 1).await;
    let e = Conn::new(opts(s.port, "legacy", "bad", None))
        .await
        .unwrap_err();
    assert!(
        e.to_string()
            .contains("Illustrative refusal for 'legacy'@'127.0.0.1' (password supplied: YES)"),
        "{e}"
    );
    let (sums, _) = summaries(s).await;
    assert_eq!(sums[0].end_reason, rsh_proto_mysql::EndReason::AuthFailed);
}

#[tokio::test]
async fn tls_with_clear_password_plugin() {
    let up: Arc<dyn TlsUpgrader> = rustls_upgrader();
    let s = server(alpha(), Some(up), 1).await;
    let o = opts(s.port, "clearuser", "clearpw", None)
        .ssl_opts(SslOpts::default().with_danger_accept_invalid_certs(true))
        .enable_cleartext_plugin(true);
    let mut c = Conn::new(o).await.expect("login over TLS");
    let one: Option<i64> = c.query_first("SELECT 1").await.unwrap();
    assert_eq!(one, Some(1));
    c.disconnect().await.unwrap();
    let (sums, ev) = summaries(s).await;
    assert!(sums[0].tls.is_some());
    assert!(ev.iter().any(|e| matches!(
        &e.kind,
        MyEventKind::Credential {
            path: Some(PasswordPath::Tls),
            ..
        }
    )));
}

#[tokio::test]
async fn compressed_protocol() {
    let s = server(alpha(), None, 1).await;
    let o = opts(s.port, "admin", "s3cret", Some("app"))
        .compression(mysql_async::Compression::default());
    let mut c = Conn::new(o).await.expect("login");
    let dbs: Vec<String> = c.query("SHOW DATABASES").await.unwrap();
    assert_eq!(dbs.len(), 3);
    let rows: Vec<Row> = c
        .exec(
            "SELECT name, balance, created FROM app.users WHERE id = ?",
            (9,),
        )
        .await
        .unwrap();
    assert_eq!(rows.len(), 2);
    c.disconnect().await.unwrap();
    let (sums, _) = summaries(s).await;
    assert!(sums[0].compression);
}
