//! Behaviour the captured scenarios do not reach: cancellation of a waiting statement,
//! replication and GSSAPI refusals (with an operator's own rules on the captured persona),
//! and binary results, with `tokio-postgres` as the client where it can drive them.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{Honey, cstr, msg, password, query, startup};
use rsh_base::{ConnInfo, Env, TestEnv};
use rsh_proto_postgres::responder::{
    Answer, Completion, QueryRequest, QueryResponder, StatementResult,
};
use rsh_proto_postgres::{
    CancelRegistry, PgPersona, PgServices, RecordedResponder, serve_connection,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::net::TcpListener;
use tokio_postgres::types::{FromSql, Type};
use tokio_postgres::{Config, NoTls, SimpleQueryMessage};

const DIR: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/captured-postgres-18.7"
);

fn read(name: &str) -> String {
    std::fs::read_to_string(format!("{DIR}/{name}")).expect("fixture readable")
}

fn persona() -> PgPersona {
    let p: PgPersona = serde_yaml_ng::from_str(&read("persona.yaml")).expect("persona parses");
    p.validate().expect("persona validates");
    p
}

fn lab_accounts() -> Honey {
    Honey::with(&[("postgres", "LabPg-2026"), ("reporting", "reporting-2026")])
}

/// The captured exchanges, with statements that sleep held until the session is cancelled.
struct Slow(RecordedResponder);

impl QueryResponder for Slow {
    fn respond<'a>(&'a self, req: &'a QueryRequest<'a>) -> rsh_base::BoxFuture<'a, Answer> {
        Box::pin(async move {
            if req.statement.raw.contains("pg_sleep") {
                tokio::time::sleep(Duration::from_secs(600)).await;
            }
            self.0.respond(req).await
        })
    }
}

/// Serves any number of connections on an ephemeral port.
async fn serve(persona: PgPersona, responder: Arc<dyn QueryResponder>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let services = Arc::new(
        PgServices::new(responder)
            .with_auth_policy(Arc::new(lab_accounts()))
            .with_cancel_registry(Arc::new(CancelRegistry::new(16))),
    );
    let persona = Arc::new(persona);
    tokio::spawn(async move {
        let mut n = 0u64;
        while let Ok((sock, peer)) = listener.accept().await {
            n += 1;
            let mut conn = ConnInfo::for_test();
            conn.peer = peer;
            conn.session_id = format!("s{n}");
            let (persona, services) = (persona.clone(), services.clone());
            tokio::spawn(async move {
                let env: Arc<dyn Env> = Arc::new(TestEnv::new(1_767_225_600, n));
                let _ = serve_connection(sock, conn, persona, services, env).await;
            });
        }
    });
    port
}

fn captured_responder() -> RecordedResponder {
    RecordedResponder::from_yaml(&read("exchanges.yaml")).expect("exchanges load")
}

async fn connect(port: u16, user: &str, pw: &str) -> tokio_postgres::Client {
    let mut c = Config::new();
    c.host("127.0.0.1")
        .port(port)
        .user(user)
        .password(pw)
        .dbname("northwind");
    let (client, conn) = c.connect(NoTls).await.expect("login");
    tokio::spawn(conn);
    client
}

/// The first column of every row of a simple query.
async fn column(client: &tokio_postgres::Client, sql: &str) -> Vec<String> {
    client
        .simple_query(sql)
        .await
        .unwrap_or_else(|e| panic!("{sql}: {e:?}"))
        .iter()
        .filter_map(|m| match m {
            SimpleQueryMessage::Row(r) => Some(r.get(0).unwrap_or("NULL").to_owned()),
            _ => None,
        })
        .collect()
}

/// The reference prepares a stored password with SASLprep: one set with a soft hyphen and a
/// no-break space accepts the plain ASCII spelling.
#[tokio::test]
async fn scram_keys_come_from_the_prepared_password() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let honey = Honey::with(&[("postgres", "pa\u{ad}ss\u{a0}w")]);
    let services =
        Arc::new(PgServices::new(Arc::new(captured_responder())).with_auth_policy(Arc::new(honey)));
    let persona = Arc::new(persona());
    tokio::spawn(async move {
        let (sock, peer) = listener.accept().await.unwrap();
        let mut conn = ConnInfo::for_test();
        conn.peer = peer;
        let env: Arc<dyn Env> = Arc::new(TestEnv::new(1_767_225_600, 1));
        let _ = serve_connection(sock, conn, persona, services, env).await;
    });
    let client = connect(port, "postgres", "pass w").await;
    assert_eq!(column(&client, "SELECT 1").await, ["1"]);
}

/// (SQLSTATE, message, routine) of the error a simple query gets.
async fn refused(client: &tokio_postgres::Client, sql: &str) -> (String, String, String) {
    let e = client.simple_query(sql).await.expect_err(sql);
    let db = e.as_db_error().unwrap_or_else(|| panic!("{sql}: {e:?}"));
    (
        db.code().code().to_owned(),
        db.message().to_owned(),
        db.routine().unwrap_or_default().to_owned(),
    )
}

#[tokio::test]
async fn cancel_request_ends_a_waiting_statement_and_fails_the_transaction() {
    let port = serve(persona(), Arc::new(Slow(captured_responder()))).await;
    let client = Arc::new(connect(port, "postgres", "LabPg-2026").await);
    let token = client.cancel_token();
    // A cancel while nothing runs is dropped, as on the reference.
    token.cancel_query(NoTls).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(column(&client, "SELECT 1").await, ["1"]);

    client.batch_execute("BEGIN").await.unwrap();
    client.batch_execute("SET ROLE reporting").await.unwrap();
    let running = client.clone();
    let sleep = tokio::spawn(async move { refused(&running, "SELECT pg_sleep(600)").await });
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!sleep.is_finished());
    token.cancel_query(NoTls).await.unwrap();
    let got = tokio::time::timeout(Duration::from_secs(20), sleep)
        .await
        .expect("the cancel reaches the statement")
        .unwrap();
    assert_eq!(
        got,
        (
            "57014".into(),
            "canceling statement due to user request".into(),
            "ProcessInterrupts".into()
        )
    );
    // The block is aborted; its ROLLBACK undoes the role switch made inside it.
    assert_eq!(refused(&client, "SELECT 1").await.0, "25P02");
    client.batch_execute("ROLLBACK").await.unwrap();
    assert_eq!(column(&client, "SELECT current_user").await, ["postgres"]);
}

#[tokio::test]
async fn cursors_and_roles_over_both_query_protocols() {
    let port = serve(persona(), Arc::new(captured_responder())).await;
    let client = connect(port, "postgres", "LabPg-2026").await;
    client.batch_execute("BEGIN").await.unwrap();
    client
        .batch_execute("DECLARE c CURSOR FOR SELECT datname FROM pg_database")
        .await
        .unwrap();
    assert_eq!(
        column(&client, "FETCH 2 FROM c").await,
        ["postgres", "northwind"]
    );
    // FETCH through the extended protocol moves the same cursor.
    let rows = client.query("FETCH 1 FROM c", &[]).await.unwrap();
    assert_eq!(rows[0].get::<_, &str>(0), "template1");
    assert_eq!(column(&client, "FETCH ALL FROM c").await, ["template0"]);
    // FETCH ALL runs past the end, even though it returned the last row last.
    assert!(column(&client, "FETCH 0 FROM c").await.is_empty());
    assert_eq!(column(&client, "FETCH PRIOR FROM c").await, ["template0"]);
    client.batch_execute("CLOSE c").await.unwrap();
    assert_eq!(refused(&client, "FETCH 1 FROM c").await.0, "34000");
    client.batch_execute("ROLLBACK").await.unwrap();

    client.batch_execute("SET ROLE reporting").await.unwrap();
    let current = client.query("SELECT current_user", &[]).await.unwrap();
    assert_eq!(current[0].get::<_, &str>(0), "reporting");
    let both = client
        .query("SELECT user, session_user", &[])
        .await
        .unwrap();
    assert_eq!(both[0].get::<_, &str>(0), "reporting");
    assert_eq!(both[0].get::<_, &str>(1), "postgres");
    client
        .batch_execute("BEGIN; SET ROLE postgres; ROLLBACK")
        .await
        .unwrap();
    assert_eq!(column(&client, "SELECT current_user").await, ["reporting"]);
    client.batch_execute("RESET ROLE").await.unwrap();
    assert_eq!(column(&client, "SELECT current_user").await, ["postgres"]);

    // An ordinary role is refused what a superuser may do.
    let other = connect(port, "reporting", "reporting-2026").await;
    assert_eq!(
        refused(&other, "SET ROLE postgres").await,
        (
            "42501".into(),
            "permission denied to set role \"postgres\"".into(),
            "call_string_check_hook".into()
        )
    );
    assert_eq!(column(&other, "SELECT current_user").await, ["reporting"]);
}

/// Keeps the bytes of a value of any type.
struct Raw(Vec<u8>);

impl<'a> FromSql<'a> for Raw {
    fn from_sql(_: &Type, raw: &'a [u8]) -> Result<Self, Box<dyn std::error::Error + Sync + Send>> {
        Ok(Self(raw.to_vec()))
    }

    fn accepts(_: &Type) -> bool {
        true
    }
}

/// Savepoints and two-phase commit are not modelled: their statements are a miss (another
/// component may answer), never the end of the block, its settings and its role.
#[tokio::test]
async fn rollback_to_a_savepoint_does_not_end_the_block() {
    let answers = Arc::new(Savepoints(captured_responder()));
    let port = serve(persona(), answers).await;
    let c = connect(port, "postgres", "LabPg-2026").await;
    for sql in [
        "ROLLBACK TO a",
        "ROLLBACK WORK TO SAVEPOINT a",
        "rollback transaction to a",
        "ROLLBACK PREPARED 'x'",
        "COMMIT PREPARED 'x'",
    ] {
        c.simple_query("BEGIN; SET LOCAL ROLE reporting")
            .await
            .unwrap();
        c.simple_query(sql).await.unwrap();
        assert_eq!(
            column(&c, "SELECT current_user").await,
            ["reporting"],
            "{sql}"
        );
        c.simple_query("ROLLBACK WORK").await.unwrap();
        assert_eq!(
            column(&c, "SELECT current_user").await,
            ["postgres"],
            "{sql}"
        );
    }
}

/// Stands for the component that takes the misses: answers savepoint statements.
struct Savepoints(RecordedResponder);

impl QueryResponder for Savepoints {
    fn respond<'a>(&'a self, req: &'a QueryRequest<'a>) -> rsh_base::BoxFuture<'a, Answer> {
        Box::pin(async move {
            let raw = req.statement.raw.to_ascii_uppercase();
            let asked = raw.starts_with("ROLLBACK") || raw.starts_with("COMMIT");
            match self.0.respond(req).await {
                Answer::Miss if asked => Answer::Results(vec![StatementResult {
                    source: "twin".into(),
                    notices: vec![],
                    columns: None,
                    rows: vec![],
                    completion: Completion::Tag("TWIN".into()),
                    error: None,
                    effects: vec![],
                    param_types: Some(vec![]),
                    copy: None,
                }]),
                known => known,
            }
        })
    }
}

#[tokio::test]
async fn binary_results_are_the_bytes_the_reference_sent() {
    let fixture: serde_json::Value = serde_json::from_str(&read("binary-types.json")).unwrap();
    let values = fixture["values"].as_array().unwrap();
    let exchanges: Vec<serde_json::Value> = values
        .iter()
        .enumerate()
        .map(|(i, v)| {
            serde_json::json!({
                "id": format!("v{i}"),
                "match": { "normalized": format!("SELECT v{i}") },
                "results": [{
                    "columns": [{ "name": "v", "type_oid": v["oid"], "type_size": -1 }],
                    "rows": [[v["text"]]],
                    "tag": "SELECT 1",
                }],
            })
        })
        .collect();
    // The captured session rules around these exchanges.
    let mut descriptor: serde_yaml_ng::Value =
        serde_yaml_ng::from_str(&read("exchanges.yaml")).unwrap();
    descriptor["exchanges"] = serde_yaml_ng::to_value(&exchanges).unwrap();
    let descriptor = serde_yaml_ng::to_string(&descriptor).unwrap();
    let responder = RecordedResponder::from_yaml(&descriptor).expect("descriptor loads");
    let port = serve(persona(), Arc::new(responder)).await;
    let client = connect(port, "postgres", "LabPg-2026").await;
    let mut known = 0;
    for (i, v) in values.iter().enumerate() {
        let oid = u32::try_from(v["oid"].as_u64().unwrap()).unwrap();
        // tokio-postgres asks the server about types it does not know.
        if Type::from_oid(oid).is_none() {
            continue;
        }
        let rows = client
            .query(&format!("SELECT v{i}"), &[])
            .await
            .unwrap_or_else(|e| panic!("{}: {e:?}", v["type"]));
        let got: Raw = rows[0].get(0);
        assert_eq!(
            hex::encode(got.0),
            v["binary"].as_str().unwrap(),
            "{} {}",
            v["type"],
            v["text"]
        );
        known += 1;
    }
    assert!(known > 80, "only {known} values reached the client");
}

// ---------------------------------------------------------------------------------------------
// Operator rules on the captured persona, raw protocol
// ---------------------------------------------------------------------------------------------

fn with_rules(rules: &str) -> PgPersona {
    let mut p = persona();
    let mut all: Vec<rsh_proto_postgres::AuthRule> = serde_yaml_ng::from_str(rules).unwrap();
    all.append(&mut p.auth.rules);
    p.auth.rules = all;
    p
}

fn persona_with_rules(rules: &str) -> PgPersona {
    let p = with_rules(rules);
    p.validate().expect("persona validates");
    p
}

fn open(persona: PgPersona) -> DuplexStream {
    let (client, server) = tokio::io::duplex(1 << 20);
    let services = Arc::new(
        PgServices::new(Arc::new(captured_responder())).with_auth_policy(Arc::new(lab_accounts())),
    );
    let env: Arc<dyn Env> = Arc::new(TestEnv::new(1_767_225_600, 7));
    tokio::spawn(serve_connection(
        server,
        ConnInfo::for_test(),
        Arc::new(persona),
        services,
        env,
    ));
    client
}

/// The next message: its tag and body; `None` at the end of the stream.
async fn next(c: &mut DuplexStream) -> Option<(u8, Vec<u8>)> {
    let tag = c.read_u8().await.ok()?;
    let len = c.read_u32().await.ok()?;
    let mut body = vec![0; (len as usize).checked_sub(4)?];
    c.read_exact(&mut body).await.ok()?;
    Some((tag, body))
}

/// Messages up to `ReadyForQuery` or the end of the stream, as (tag, error fields).
async fn turn(c: &mut DuplexStream) -> Vec<(char, String)> {
    let mut out = Vec::new();
    while let Some((tag, body)) = next(c).await {
        let fields = if tag == b'E' || tag == b'N' {
            body.split(|b| *b == 0)
                .filter(|f| f.first().is_some_and(|k| b"CMDR".contains(k)))
                .map(|f| String::from_utf8_lossy(&f[1..]).into_owned())
                .collect::<Vec<_>>()
                .join(" | ")
        } else {
            String::new()
        };
        out.push((tag as char, fields));
        if tag == b'Z' {
            break;
        }
    }
    out
}

fn errors(turn: &[(char, String)]) -> Vec<&str> {
    turn.iter()
        .filter(|(t, _)| *t == 'E')
        .map(|(_, f)| f.as_str())
        .collect()
}

/// Messages that do not follow the protocol are refused with the texts of PostgreSQL 18.7
/// (`postgres@sha256:160c9d77…`, read on 2026-12-22), and the connection goes on.
#[tokio::test]
async fn malformed_messages_do_not_end_the_connection() {
    let mut c = open(persona_with_rules(
        "[{ connection: any, method: password }]",
    ));
    c.write_all(&startup(&[("user", "postgres"), ("database", "northwind")]))
        .await
        .unwrap();
    assert_eq!(next(&mut c).await.unwrap().0, b'R');
    c.write_all(&password("LabPg-2026")).await.unwrap();
    assert_eq!(turn(&mut c).await.last().unwrap().0, 'Z');
    let portal = [
        msg(b'P', b"\0SELECT 1\0\0\0"),
        msg(b'B', b"p\0\0\0\0\0\0\0\0"),
        msg(b'B', b"p\0\0\0\0\0\0\0\0"),
        msg(b'S', b""),
    ]
    .concat();
    for (sent, code, text) in [
        (msg(b'Q', b"SELECT 1"), "08P01", "invalid string in message"),
        (
            msg(b'Q', b"SELECT 1\0junk\0"),
            "08P01",
            "invalid message format",
        ),
        (
            [msg(b'E', b"\0"), msg(b'S', b"")].concat(),
            "08P01",
            "insufficient data left in message",
        ),
        (portal, "42P03", "cursor \"p\" already exists"),
    ] {
        c.write_all(&sent).await.unwrap();
        let answers = turn(&mut c).await;
        let refused = errors(&answers);
        assert_eq!(refused.len(), 1, "{answers:?}");
        assert!(
            refused[0].contains(code) && refused[0].contains(text),
            "{refused:?}"
        );
        assert_eq!(answers.last().map(|a| a.0), Some('Z'), "{answers:?}");
    }
}

const REPLICATION_RULE: &str = "[{ connection: any, replication: true, method: password }]";

async fn replication(user: &str, pw: &str, value: &str) -> (DuplexStream, Vec<(char, String)>) {
    let mut c = open(persona_with_rules(REPLICATION_RULE));
    c.write_all(&startup(&[("user", user), ("replication", value)]))
        .await
        .unwrap();
    assert_eq!(next(&mut c).await.unwrap().0, b'R');
    c.write_all(&password(pw)).await.unwrap();
    let ms = turn(&mut c).await;
    (c, ms)
}

#[tokio::test]
async fn physical_replication_connection_takes_show_and_nothing_else() {
    let (mut c, ms) = replication("postgres", "LabPg-2026", "true").await;
    assert_eq!(ms.last().unwrap().0, 'Z');
    c.write_all(&query("SHOW application_name")).await.unwrap();
    assert_eq!(
        turn(&mut c).await.iter().map(|m| m.0).collect::<String>(),
        "TDCZ"
    );
    for sql in ["SELECT 1", "SET application_name = 'x'", "BEGIN"] {
        c.write_all(&query(sql)).await.unwrap();
        let ms = turn(&mut c).await;
        assert_eq!(
            errors(&ms),
            [
                "0A000 | cannot execute SQL commands in WAL sender for physical replication | \
              exec_replication_command"
            ],
            "{sql}"
        );
        assert_eq!(ms.last().unwrap().0, 'Z');
    }
    let mut parse = cstr("");
    parse.extend(cstr("SELECT 1"));
    parse.extend([0, 0]);
    let mut batch = msg(b'P', &parse);
    batch.extend(msg(b'S', &[]));
    c.write_all(&batch).await.unwrap();
    assert_eq!(
        errors(&turn(&mut c).await),
        [
            "08P01 | extended query protocol not supported in a replication connection | \
          forbidden_in_wal_sender"
        ]
    );
}

#[tokio::test]
async fn function_calls_are_refused_on_a_replication_connection() {
    let (mut c, _) = replication("postgres", "LabPg-2026", "true").await;
    // Function 89 (`version`), no argument formats, no arguments, text result.
    let mut call = 89u32.to_be_bytes().to_vec();
    call.extend([0; 6]);
    c.write_all(&msg(b'F', &call)).await.unwrap();
    let ms = turn(&mut c).await;
    assert_eq!(
        errors(&ms),
        [
            "08P01 | fastpath function calls not supported in a replication connection | \
          forbidden_in_wal_sender"
        ]
    );
    assert_eq!(ms.last().unwrap().0, 'Z');
}

#[tokio::test]
async fn only_replication_roles_start_a_wal_sender() {
    for value in ["true", "database"] {
        let mut c = open(persona_with_rules(
            "[{ connection: any, replication: true, method: password }, \
              { connection: any, method: password }]",
        ));
        c.write_all(&startup(&[
            ("user", "reporting"),
            ("database", "northwind"),
            ("replication", value),
        ]))
        .await
        .unwrap();
        assert_eq!(next(&mut c).await.unwrap().0, b'R');
        c.write_all(&password("reporting-2026")).await.unwrap();
        let ms = turn(&mut c).await;
        assert_eq!(
            errors(&ms),
            ["42501 | permission denied to start WAL sender | \
              Only roles with the REPLICATION attribute may start a WAL sender process. | \
              InitPostgres"],
            "replication={value}"
        );
        assert!(next(&mut c).await.is_none(), "fatal");
    }
}

#[tokio::test]
async fn gss_failures_use_the_reference_texts() {
    let rules = "[{ connection: any, method: gss, users: [gssuser] }]";
    let failed = "28000 | GSSAPI authentication failed for user \"gssuser\" | auth_failed";
    let oversized = vec![b'x'; 70_000];
    for (message, expected) in [
        (msg(b'p', b"not a token"), failed),
        (msg(b'p', b""), failed),
        (msg(b'p', &oversized), failed),
        (
            query("SELECT 1"),
            "08P01 | expected GSS response, got message type 81 | pg_GSS_recvauth",
        ),
    ] {
        let mut c = open(persona_with_rules(rules));
        c.write_all(&startup(&[("user", "gssuser")])).await.unwrap();
        let (tag, body) = next(&mut c).await.unwrap();
        assert_eq!((tag, body.as_slice()), (b'R', &[0u8, 0, 0, 7][..]));
        c.write_all(&message).await.unwrap();
        assert_eq!(errors(&turn(&mut c).await), [expected]);
    }
}

// ---------------------------------------------------------------------------------------------
// OAUTHBEARER
// ---------------------------------------------------------------------------------------------

/// UNVERIFIED — not captured from a reference system (the image has no token validator).
const ERROR_RESULT: &str = r#"{ "status": "invalid_token", "openid-configuration": "https://issuer.example.invalid/.well-known/openid-configuration", "scope": "openid" }"#;

fn oauth_persona() -> PgPersona {
    let mut p = with_rules("[{ connection: any, method: oauth, users: [reporting] }]");
    assert!(p.validate().is_err(), "the rule needs `auth.oauth`");
    p.auth.oauth = Some(rsh_proto_postgres::OauthConfig {
        error_result: rsh_proto_postgres::template::Template::new(
            ERROR_RESULT.replace('{', "{{").replace('}', "}}"),
        ),
        max_token_bytes: Some(8192),
    });
    p.validate().expect("persona validates");
    p
}

/// An OAUTHBEARER session up to the answer to the initial response.
async fn bearer(auth: &str) -> (DuplexStream, (u8, Vec<u8>)) {
    let mut c = open(oauth_persona());
    c.write_all(&startup(&[
        ("user", "reporting"),
        ("database", "northwind"),
    ]))
    .await
    .unwrap();
    let (tag, body) = next(&mut c).await.unwrap();
    assert_eq!(tag, b'R');
    assert_eq!(body, b"\0\0\0\x0aOAUTHBEARER\0\0");
    let response = format!("n,,\u{1}auth={auth}\u{1}\u{1}");
    let mut initial = cstr("OAUTHBEARER");
    initial.extend(u32::try_from(response.len()).unwrap().to_be_bytes());
    initial.extend(response.as_bytes());
    c.write_all(&msg(b'p', &initial)).await.unwrap();
    let answer = next(&mut c).await.unwrap();
    (c, answer)
}

/// The error result, then the failure once the client has acknowledged it.
async fn refused_with_result(mut c: DuplexStream, answer: (u8, Vec<u8>)) {
    let mut continuation = 11u32.to_be_bytes().to_vec();
    continuation.extend(ERROR_RESULT.as_bytes());
    assert_eq!(answer, (b'R', continuation));
    c.write_all(&msg(b'p', &[1])).await.unwrap();
    assert_eq!(
        errors(&turn(&mut c).await),
        ["28P01 | password authentication failed for user \"reporting\" | auth_failed"]
    );
}

#[tokio::test]
async fn oauthbearer_discovery_and_refused_token() {
    let (c, answer) = bearer("").await;
    refused_with_result(c, answer).await;
    let (c, answer) = bearer("Bearer eyJhbGciOiJub25lIn0.e30.").await;
    refused_with_result(c, answer).await;
}

#[tokio::test]
async fn oauthbearer_token_accepted_by_the_policy() {
    // The honey policy takes the token as this account's secret.
    let (mut c, (tag, body)) = bearer("bearer reporting-2026").await;
    assert_eq!((tag, body.as_slice()), (b'R', &[0u8, 0, 0, 0][..]));
    assert_eq!(turn(&mut c).await.last().unwrap().0, 'Z');
}
