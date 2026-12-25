//! What one request may cost. Each statement here makes the server's work, memory or reply
//! grow with the product of two numbers the client chooses (rows by columns, rows by literal
//! length, subqueries by rows, misses by session state): the engine answers none of them in
//! full. And what the captured descriptor says of definitions is what is applied.

mod common;

use std::sync::Arc;

use common::{Harness, Raw, Reply, cap};
use rsh_proto_mysql::{MyEventKind, MyPersona, MyServices, RecordedResponder};
use tokio::io::DuplexStream;

const DIR: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/captured-mysql-8.4.13"
);
const CAPS: u32 = cap::BASE;

fn read(name: &str) -> String {
    std::fs::read_to_string(format!("{DIR}/{name}")).expect("fixture readable")
}

/// A session of root against the captured persona, with this exchange descriptor.
fn server(exchanges: &str) -> Harness {
    let persona: MyPersona = serde_yaml_ng::from_str(&read("persona.yaml")).expect("persona");
    let responder = RecordedResponder::from_yaml(exchanges).expect("exchanges load");
    let mut opts = common::Opts::new(persona);
    opts.services = Some(MyServices::new(Arc::new(responder)));
    opts.honey = common::Honey::with(&[("root", "LabRoot-2026")]);
    common::start(opts)
}

async fn logged_in(client: &mut DuplexStream) -> Raw<&mut DuplexStream> {
    let mut c = Raw::new(client);
    let (_, last) = common::login(&mut c, CAPS, "root", "LabRoot-2026", None).await;
    assert_eq!(last.first(), Some(&0), "logged in: {last:02x?}");
    ok(&mut c, "use northwind_erp").await;
    c
}

async fn ok(c: &mut Raw<&mut DuplexStream>, sql: &str) {
    match c.query1(CAPS, sql).await {
        Reply::Ok { .. } => {}
        other => panic!("{:.80}: {other:?}", sql),
    }
}

async fn rows(c: &mut Raw<&mut DuplexStream>, sql: &str) -> Vec<Vec<Option<Vec<u8>>>> {
    match c.query1(CAPS, sql).await {
        Reply::Rows { rows, .. } => rows,
        other => panic!("{:.80}: {other:?}", sql),
    }
}

/// The statement has no answer: the persona's syntax error.
async fn missed(c: &mut Raw<&mut DuplexStream>, sql: &str) {
    match c.query1(CAPS, sql).await {
        Reply::Err { code: 1064, .. } => {}
        other => panic!("{:.80}: {:.200}", sql, format!("{other:?}")),
    }
}

/// A table of `n` rows, and `@big` of 60001 bytes.
async fn filled(c: &mut Raw<&mut DuplexStream>, n: usize) {
    ok(
        c,
        "create table t (id int primary key auto_increment, v longtext)",
    )
    .await;
    ok(
        c,
        &format!("set @big = concat('{}', 'b')", "a".repeat(60_000)),
    )
    .await;
    for _ in 0..n {
        ok(c, "insert into t (v) values (@big)").await;
    }
}

#[tokio::test]
async fn values_times_rows_of_a_result_are_bounded() {
    let mut h = server(&read("exchanges.yaml"));
    let mut c = logged_in(&mut h.client).await;
    filled(&mut c, 6).await;
    // A literal of the statement in every row of a large listing.
    let literal = "x".repeat(20_000);
    for sql in [
        format!("select '{literal}' from information_schema.columns"),
        format!("SELECT '{literal}' FROM INFORMATION_SCHEMA.COLUMNS"),
        format!("select concat('{literal}', column_name) from information_schema.columns"),
        format!(
            "select/**/concat(column_name,'{literal}','{literal}') from information_schema . columns"
        ),
    ] {
        missed(&mut c, &sql).await;
    }
    // One variable in many columns.
    missed(&mut c, &format!("select {}", vec!["@big"; 1000].join(","))).await;
    missed(
        &mut c,
        &format!("SELECT {}", vec!["@BIG"; 1000].join(" , ")),
    )
    .await;
    // What a few of them ask is answered.
    let few = rows(&mut c, "select @big, @big").await;
    assert_eq!(few[0][1].as_ref().map(Vec::len), Some(60_001));
    assert_eq!(rows(&mut c, "select v, v, v from t").await.len(), 6);
    let listed = rows(
        &mut c,
        "select 'x', column_name from information_schema.columns",
    )
    .await;
    assert!(listed.len() > 3000, "{}", listed.len());
}

#[tokio::test]
async fn conditions_patterns_and_subqueries_are_bounded() {
    let mut h = server(&read("exchanges.yaml"));
    let mut c = logged_in(&mut h.client).await;
    filled(&mut c, 6).await;
    // Conditions times rows times length.
    let likes: Vec<String> = (0..30)
        .map(|i| format!("v like '%{}{i}%'", "a".repeat(200)))
        .collect();
    missed(
        &mut c,
        &format!("select id from t where {}", likes.join(" or ")),
    )
    .await;
    // A pattern times the names it is matched against.
    let pattern = "%a".repeat(100_000);
    missed(&mut c, &format!("show variables like '{pattern}'")).await;
    missed(&mut c, &format!("SHOW GLOBAL VARIABLES LIKE '{pattern}'")).await;
    // Subqueries times the rows each one lists.
    let sub = "((select column_name from information_schema.columns where table_schema='mysql' \
               and table_name='user' and column_name='Host'))";
    missed(
        &mut c,
        &format!("insert into t (v) values {}", vec![sub; 200].join(",")),
    )
    .await;
    // Assignments times the rows they change.
    let sets = vec!["v=concat(v,'')"; 600].join(",");
    missed(&mut c, &format!("update t set {sets}")).await;
    // Assignments of a large variable times rows.
    let columns: Vec<String> = (0..50).map(|i| format!("c{i} longtext")).collect();
    ok(&mut c, &format!("create table w ({})", columns.join(","))).await;
    ok(
        &mut c,
        &format!("insert into w (c0) values {}", vec!["(1)"; 100].join(",")),
    )
    .await;
    let sets: Vec<String> = (0..50).map(|i| format!("c{i}=@big")).collect();
    missed(&mut c, &format!("update w set {}", sets.join(","))).await;
    // What fits is answered.
    ok(&mut c, "update t set v=concat(v,'')").await;
    assert_eq!(
        rows(&mut c, "select id from t where v like '%ab' and id>-1")
            .await
            .len(),
        6
    );
    assert!(
        !rows(&mut c, "show variables like '%version%'")
            .await
            .is_empty()
    );
}

#[tokio::test]
async fn a_miss_event_does_not_copy_what_the_session_holds() {
    let mut h = server(&read("exchanges.yaml"));
    let mut c = logged_in(&mut h.client).await;
    filled(&mut c, 6).await;
    ok(
        &mut c,
        "select v from t where id=1 into outfile '/var/lib/mysql-files/dump.txt'",
    )
    .await;
    ok(&mut c, "set @small = 'kept'").await;
    for _ in 0..3 {
        missed(&mut c, "frobnicate").await;
        // A query ends at a miss; the next is a query of its own.
    }
    let (_, events) = common::finish(h).await;
    let sessions: Vec<_> = events
        .iter()
        .filter_map(|e| match &e.kind {
            MyEventKind::Miss { session, .. } => Some(session),
            _ => None,
        })
        .collect();
    assert_eq!(sessions.len(), 3);
    for session in sessions {
        let size = serde_json::to_vec(session).expect("serialises").len();
        assert!(size < 200_000, "{size} bytes");
        // The table and the file are named, without their contents.
        assert_eq!(session.catalog.tables.len(), 1);
        assert_eq!(session.catalog.files.len(), 1);
        assert!(session.catalog.files[0].content.is_empty());
        assert_eq!(
            session.user_variables.get("small").map(String::as_str),
            Some("kept")
        );
    }
}

#[tokio::test]
async fn definition_limits_are_the_descriptors() {
    let captured = read("exchanges.yaml");
    let changed = captured
        .replacen("\"name_characters\": 64", "\"name_characters\": 8", 1)
        .replacen("\"user_name\": 32", "\"user_name\": 4", 1);
    assert_ne!(changed, captured);
    for (exchanges, refused) in [(captured, false), (changed, true)] {
        let mut h = server(&exchanges);
        let mut c = logged_in(&mut h.client).await;
        for (sql, code) in [
            ("create table abcdefghij (a int)", 1059),
            ("create user 'somebody'@'%' identified by 'Xy-12345!'", 1470),
        ] {
            match c.query1(CAPS, sql).await {
                Reply::Ok { .. } => assert!(!refused, "{sql}"),
                Reply::Err { code: got, .. } => {
                    assert!(refused, "{sql}: {got}");
                    assert_eq!(got, code, "{sql}");
                }
                other => panic!("{sql}: {other:?}"),
            }
        }
    }
}
