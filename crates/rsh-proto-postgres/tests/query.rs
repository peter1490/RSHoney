//! Recorded responder over the wire: matching rules, substitutions, multiple results, misses,
//! session state (transactions, SET/SHOW/RESET), extended query with error recovery, portal
//! suspension, COPY both directions, fast-path calls, classification and uploads.

mod common;

use common::*;
use rsh_proto_postgres::{
    AnomalyKind, EndReason, PgEventKind, QueryPath, StatementClass, StatementOutcome, TxStatus,
    UploadOrigin,
};
use sha2::{Digest, Sha256};

async fn session() -> Harness {
    let mut h = start(Opts::new(alpha()));
    login_clear(&mut h, "appdb").await;
    h
}

async fn q(h: &mut Harness, text: &str) -> Vec<Msg> {
    send(&mut h.client, &query(text)).await;
    until_ready(&mut h.client).await
}

fn status(ms: &[Msg]) -> u8 {
    let z = ms.last().unwrap();
    assert_eq!(z.tag, b'Z');
    z.body[0]
}

fn column_names(t: &Msg) -> Vec<String> {
    assert_eq!(t.tag, b'T');
    let n = u16::from_be_bytes([t.body[0], t.body[1]]) as usize;
    let mut i = 2;
    let mut out = Vec::new();
    for _ in 0..n {
        let end = i + t.body[i..].iter().position(|&b| b == 0).unwrap();
        out.push(String::from_utf8_lossy(&t.body[i..end]).into_owned());
        i = end + 1 + 18;
    }
    out
}

#[tokio::test]
async fn normalized_match_with_fact_template() {
    let mut h = session().await;
    let ms = q(&mut h, "SELECT   VERSION ( ) ;").await;
    assert_eq!(tags(&ms), "TDCZ");
    assert_eq!(column_names(&ms[0]), ["version"]);
    assert_eq!(
        ms[1].text_row(),
        [Some("ExampleSQL 99.1 on example-os".to_owned())]
    );
    assert_eq!(ms[2].tag_text(), "SELECT 1");
    assert_eq!(status(&ms), b'I');
    let (s, ev) = finish(h).await;
    assert_eq!(s.statements, 1);
    let st = ev
        .iter()
        .find_map(|e| match &e.kind {
            PgEventKind::Statement {
                normalized,
                classification,
                outcome,
                ..
            } => Some((normalized.clone(), classification.clone(), outcome.clone())),
            _ => None,
        })
        .unwrap();
    assert_eq!(st.0, "select version()");
    assert!(st.1.classes.contains(&StatementClass::VersionRead));
    assert_eq!(
        st.2,
        StatementOutcome::Answered {
            source: "version".into(),
            error: false
        }
    );
}

#[tokio::test]
async fn row_description_bytes_are_exact() {
    let mut h = session().await;
    let ms = q(&mut h, "select datname from pg_database where datallowconn").await;
    assert_eq!(tags(&ms), "TDDDCZ");
    let mut want = 1u16.to_be_bytes().to_vec();
    want.extend(cstr("datname"));
    want.extend_from_slice(&1262u32.to_be_bytes());
    want.extend_from_slice(&2i16.to_be_bytes());
    want.extend_from_slice(&19u32.to_be_bytes());
    want.extend_from_slice(&64i16.to_be_bytes());
    want.extend_from_slice(&(-1i32).to_be_bytes());
    want.extend_from_slice(&0i16.to_be_bytes());
    assert_eq!(ms[0].body, want);
    assert_eq!(ms[3].row(), [None]);
    assert_eq!(ms[3].body, [0, 1, 0xff, 0xff, 0xff, 0xff]);
    assert_eq!(ms[4].tag_text(), "SELECT 3");
    finish(h).await;
}

#[tokio::test]
async fn exact_literal_and_pattern_rules() {
    let mut h = session().await;
    // Exact: only the recorded spelling.
    assert_eq!(tags(&q(&mut h, "SELECT 1").await), "TDCZ");
    let ms = q(&mut h, "select 1").await;
    assert_eq!(tags(&ms), "EZ");
    assert_eq!(ms[0].field(b'C').as_deref(), Some("42601"));
    // Literal placeholders.
    let ms = q(&mut h, "select CURRENT_USER, 12345").await;
    assert_eq!(
        ms[1].text_row(),
        [Some("clearuser".to_owned()), Some("7".to_owned())]
    );
    // Pattern with capture in an inline error.
    let ms = q(&mut h, "SELECT * FROM vault").await;
    assert_eq!(tags(&ms), "EZ");
    assert_eq!(
        ms[0].field(b'M').as_deref(),
        Some("example: no relation \"vault\"")
    );
    assert_eq!(ms[0].field(b'P').as_deref(), Some("15"));
    // Connection and clock substitutions.
    let ms = q(&mut h, "select pg_backend_pid(), now()").await;
    let row = ms[1].text_row();
    assert_eq!(row[0].as_deref(), Some("4242"));
    assert!(
        row[1].as_deref().unwrap().starts_with("2026-01-01 00:00:"),
        "{row:?}"
    );
    finish(h).await;
}

#[tokio::test]
async fn miss_reports_forms_and_session() {
    let mut h = session().await;
    let ms = q(&mut h, "SELECT secret FROM vault2 WHERE id = 7 -- probe").await;
    assert_eq!(tags(&ms), "EZ");
    assert_eq!(
        ms[0].field(b'M').as_deref(),
        Some("example: cannot run that")
    );
    let (s, ev) = finish(h).await;
    assert_eq!(s.misses, 1);
    let miss = ev
        .iter()
        .find_map(|e| match &e.kind {
            PgEventKind::Miss {
                path,
                raw,
                normalized,
                normalized_literals,
                session,
                ..
            } => Some((
                *path,
                raw.clone(),
                normalized.clone(),
                normalized_literals.clone(),
                session.clone(),
            )),
            _ => None,
        })
        .unwrap();
    assert_eq!(miss.0, QueryPath::Simple);
    assert_eq!(miss.1, b"SELECT secret FROM vault2 WHERE id = 7 -- probe");
    assert_eq!(miss.2, "select secret from vault2 where id = 7");
    assert_eq!(miss.3, "select secret from vault2 where id = ?");
    assert_eq!(miss.4.user, "clearuser");
    assert_eq!(miss.4.database, "appdb");
    assert_eq!(miss.4.transaction, TxStatus::Idle);
}

#[tokio::test]
async fn multi_statement_queries() {
    let mut h = session().await;
    // Recorded as a whole.
    let ms = q(&mut h, "select 1; select 2").await;
    assert_eq!(tags(&ms), "TDCTDCZ");
    assert_eq!(column_names(&ms[3]), ["b"]);
    // Split and answered one by one.
    let ms = q(&mut h, "SELECT 1; select version();").await;
    assert_eq!(tags(&ms), "TDCTDCZ");
    // Stops at the first error.
    let ms = q(&mut h, "SELECT 1; nonsense here; SELECT 1").await;
    assert_eq!(tags(&ms), "TDCEZ");
    // Empty query.
    assert_eq!(tags(&q(&mut h, "").await), "IZ");
    assert_eq!(tags(&q(&mut h, "  -- just a comment\n").await), "IZ");
    // Notices before completion.
    let ms = q(&mut h, "vacuum").await;
    assert_eq!(tags(&ms), "NCZ");
    assert_eq!(ms[0].field(b'M').as_deref(), Some("example: nothing to do"));
    finish(h).await;
}

#[tokio::test]
async fn transaction_states() {
    let mut h = session().await;
    let ms = q(&mut h, "BEGIN").await;
    assert_eq!((ms[0].tag_text().as_str(), status(&ms)), ("BEGIN", b'T'));
    let ms = q(&mut h, "begin").await;
    assert_eq!(tags(&ms), "NCZ");
    assert_eq!(ms[0].field(b'C').as_deref(), Some("25001"));
    let ms = q(&mut h, "INSERT INTO t VALUES (1)").await;
    assert_eq!(
        (ms[0].tag_text().as_str(), status(&ms)),
        ("INSERT 0 1", b'T')
    );
    // A miss fails the block.
    let ms = q(&mut h, "select nothing").await;
    assert_eq!(status(&ms), b'E');
    let ms = q(&mut h, "SELECT 1").await;
    assert_eq!(ms[0].field(b'C').as_deref(), Some("25P02"));
    assert_eq!(status(&ms), b'E');
    // Recorded for the failed state.
    let ms = q(&mut h, "select 'still here'").await;
    assert_eq!(tags(&ms), "TDCZ");
    // COMMIT in a failed block rolls back.
    let ms = q(&mut h, "commit").await;
    assert_eq!((ms[0].tag_text().as_str(), status(&ms)), ("ROLLBACK", b'I'));
    let ms = q(&mut h, "COMMIT").await;
    assert_eq!(tags(&ms), "NCZ");
    assert_eq!(ms[0].field(b'C').as_deref(), Some("25P01"));
    let ms = q(&mut h, "start transaction").await;
    assert_eq!(
        (ms[0].tag_text().as_str(), status(&ms)),
        ("START TRANSACTION", b'T')
    );
    let ms = q(&mut h, "abort").await;
    assert_eq!((ms[0].tag_text().as_str(), status(&ms)), ("ROLLBACK", b'I'));
    finish(h).await;
}

#[tokio::test]
async fn set_show_reset() {
    let mut h = session().await;
    let ms = q(&mut h, "SET application_name = 'recon'").await;
    assert_eq!(tags(&ms), "CSZ");
    assert_eq!(ms[0].tag_text(), "SET");
    assert_eq!(
        ms[1].body,
        [cstr("application_name"), cstr("recon")].concat()
    );
    let ms = q(&mut h, "show application_name").await;
    assert_eq!(column_names(&ms[0]), ["application_name"]);
    assert_eq!(ms[1].text_row(), [Some("recon".to_owned())]);
    assert_eq!(ms[2].tag_text(), "SHOW");
    // Canonical column name.
    let ms = q(&mut h, "SHOW datestyle").await;
    assert_eq!(column_names(&ms[0]), ["DateStyle"]);
    assert_eq!(ms[1].text_row(), [Some("ISO, MDY".to_owned())]);
    // Unreported setting: no ParameterStatus.
    let ms = q(&mut h, "set search_path to public, pg_temp").await;
    assert_eq!(tags(&ms), "CZ");
    let ms = q(&mut h, "show search_path").await;
    assert_eq!(ms[1].text_row(), [Some("public, pg_temp".to_owned())]);
    // Time zone form.
    let ms = q(&mut h, "SET TIME ZONE 'Example/Zone'").await;
    assert_eq!(tags(&ms), "CSZ");
    assert_eq!(
        ms[1].body,
        [cstr("TimeZone"), cstr("Example/Zone")].concat()
    );
    // Read-only and unknown.
    let ms = q(&mut h, "set server_version = '1'").await;
    assert_eq!(
        ms[0].field(b'M').as_deref(),
        Some("example: setting \"server_version\" is fixed")
    );
    let ms = q(&mut h, "set no_such_thing = 1").await;
    assert_eq!(
        ms[0].field(b'M').as_deref(),
        Some("example: no setting \"no_such_thing\"")
    );
    let ms = q(&mut h, "show no_such_thing").await;
    assert_eq!(tags(&ms), "EZ");
    // RESET goes back to the startup value.
    let ms = q(&mut h, "RESET application_name").await;
    assert_eq!(tags(&ms), "CSZ");
    assert_eq!(ms[1].body, [cstr("application_name"), cstr("")].concat());
    let ms = q(&mut h, "reset all").await;
    assert_eq!(ms[0].tag_text(), "RESET");
    assert!(
        ms.iter()
            .any(|m| m.tag == b'S' && m.body == [cstr("TimeZone"), cstr("Etc/UTC")].concat())
    );
    let (_, ev) = finish(h).await;
    assert!(ev.iter().any(|e| matches!(
        &e.kind,
        PgEventKind::SettingChanged { name, value } if name == "application_name" && value == "recon"
    )));
}

#[tokio::test]
async fn fatal_recorded_error_closes() {
    let mut h = session().await;
    send(
        &mut h.client,
        &query("select pg_terminate_backend(pg_backend_pid())"),
    )
    .await;
    let m = read_msg(&mut h.client).await.unwrap();
    assert_eq!(m.field(b'S').as_deref(), Some("FATAL"));
    assert!(until_close(&mut h.client).await.is_empty());
    let (s, ev) = finish(h).await;
    assert!(matches!(s.end_reason, EndReason::FatalError { .. }));
    // The statement that ended the session is reported like any other.
    assert!(ev.iter().any(|e| matches!(
        &e.kind,
        PgEventKind::Statement { raw, .. } if raw.starts_with(b"select pg_terminate_backend")
    )));
}

#[tokio::test]
async fn extended_query_with_parameters() {
    let mut h = session().await;
    let sql = "select id from accounts where name = $1";
    let mut b = parse("s1", sql, &[]);
    b.extend(describe(b'S', "s1"));
    b.extend(bind("", "s1", &[Some(b"alice")], &[]));
    b.extend(describe(b'P', ""));
    b.extend(execute("", 0));
    b.extend(sync());
    send(&mut h.client, &b).await;
    let ms = until_ready(&mut h.client).await;
    assert_eq!(tags(&ms), "1tT2TDCZ");
    // ParameterDescription: one parameter of the recorded type.
    assert_eq!(ms[1].body, [0, 1, 0, 0, 0, 25]);
    assert_eq!(ms[5].text_row(), [Some("41".to_owned())]);
    // Another value: miss at execute, then everything is skipped until Sync.
    let mut b = bind("", "s1", &[Some(b"bob")], &[]);
    b.extend(execute("", 0));
    b.extend(bind("", "nope", &[], &[]));
    b.extend(execute("", 0));
    b.extend(sync());
    send(&mut h.client, &b).await;
    let ms = until_ready(&mut h.client).await;
    assert_eq!(tags(&ms), "2EZ");
    // After Sync the session works again.
    let mut b = bind("", "s1", &[Some(b"alice")], &[1]);
    b.extend(execute("", 0));
    b.extend(sync());
    send(&mut h.client, &b).await;
    let ms = until_ready(&mut h.client).await;
    assert_eq!(tags(&ms), "2DCZ");
    assert_eq!(ms[1].row(), [Some(41i32.to_be_bytes().to_vec())]);
    let (s, ev) = finish(h).await;
    assert_eq!(s.misses, 1);
    let miss = ev
        .iter()
        .find_map(|e| match &e.kind {
            PgEventKind::Miss { path, params, .. } => Some((*path, params.clone())),
            _ => None,
        })
        .unwrap();
    assert_eq!(miss.0, QueryPath::Execute);
    assert_eq!(miss.1[0].display.as_deref(), Some("bob"));
    assert!(
        ev.iter()
            .any(|e| matches!(&e.kind, PgEventKind::Bound { statement, .. } if statement == "s1"))
    );
}

#[tokio::test]
async fn extended_query_errors() {
    let mut h = session().await;
    // Duplicate statement name.
    let mut b = parse("dup", "SELECT 1", &[]);
    b.extend(parse("dup", "SELECT 1", &[]));
    b.extend(sync());
    send(&mut h.client, &b).await;
    let ms = until_ready(&mut h.client).await;
    assert_eq!(tags(&ms), "1EZ");
    assert_eq!(
        ms[1].field(b'M').as_deref(),
        Some("example: statement \"dup\" exists")
    );
    // Missing statement, missing portal.
    let mut b = bind("", "ghost", &[], &[]);
    b.extend(sync());
    b.extend(execute("ghostportal", 0));
    b.extend(sync());
    send(&mut h.client, &b).await;
    let ms = until_ready(&mut h.client).await;
    assert_eq!(
        ms[0].field(b'M').as_deref(),
        Some("example: statement \"ghost\" missing")
    );
    let ms = until_ready(&mut h.client).await;
    assert_eq!(
        ms[0].field(b'M').as_deref(),
        Some("example: portal \"ghostportal\" missing")
    );
    // Wrong parameter count.
    let mut b = bind("", "dup", &[Some(b"x")], &[]);
    b.extend(sync());
    send(&mut h.client, &b).await;
    let ms = until_ready(&mut h.client).await;
    assert_eq!(
        ms[0].field(b'M').as_deref(),
        Some("example: 1 values for \"dup\" which takes 0")
    );
    // Error recorded for the statement shows up at Parse.
    let mut b = parse("", "select * from secrets", &[]);
    b.extend(sync());
    send(&mut h.client, &b).await;
    let ms = until_ready(&mut h.client).await;
    assert_eq!(tags(&ms), "EZ");
    assert_eq!(
        ms[0].field(b'M').as_deref(),
        Some("example: no relation \"secrets\"")
    );
    // Close and reuse.
    let mut b = msg(b'C', &[b"S".as_slice(), &cstr("dup")].concat());
    b.extend(parse("dup", "SELECT 1", &[]));
    b.extend(sync());
    send(&mut h.client, &b).await;
    assert_eq!(tags(&until_ready(&mut h.client).await), "31Z");
    // Malformed Bind body: recoverable error, skip until Sync.
    let mut b = msg(b'B', b"\0dup\0\x00");
    b.extend(execute("", 0));
    b.extend(sync());
    send(&mut h.client, &b).await;
    let ms = until_ready(&mut h.client).await;
    assert_eq!(tags(&ms), "EZ");
    assert_eq!(
        ms[0].field(b'M').as_deref(),
        Some("example: malformed message")
    );
    // Multiple statements in one Parse.
    let mut b = parse("", "SELECT 1; SELECT 1", &[]);
    b.extend(sync());
    send(&mut h.client, &b).await;
    assert_eq!(tags(&until_ready(&mut h.client).await), "EZ");
    finish(h).await;
}

#[tokio::test]
async fn binary_results_and_unconvertible_types() {
    let mut h = session().await;
    let mut b = parse("", "select blob from files", &[]);
    b.extend(bind("", "", &[], &[1]));
    b.extend(execute("", 0));
    b.extend(sync());
    send(&mut h.client, &b).await;
    let ms = until_ready(&mut h.client).await;
    assert_eq!(tags(&ms), "12DCZ");
    assert_eq!(ms[2].row(), [Some(vec![1, 2])]);
    // Text format for the same row.
    let ms = q(&mut h, "select blob from files").await;
    assert_eq!(ms[1].text_row(), [Some("\\x0102".to_owned())]);
    // numeric is converted from its text form as numeric_send lays it out: ndigits 2,
    // weight 0, sign +, dscale 2, base-10000 digits 12 and 5000.
    let mut b = parse("", "select amount from ledger", &[]);
    b.extend(bind("", "", &[], &[1]));
    b.extend(execute("", 0));
    b.extend(sync());
    send(&mut h.client, &b).await;
    let ms = until_ready(&mut h.client).await;
    assert_eq!(tags(&ms), "12DCZ");
    assert_eq!(
        ms[2].row(),
        [Some(vec![0, 2, 0, 0, 0, 0, 0, 2, 0, 12, 0x13, 0x88])]
    );
    // aclitem has no binary form (PostgreSQL has no output function for it either):
    // anomaly + miss error.
    let mut b = parse("", "select addr from peers", &[]);
    b.extend(bind("", "", &[], &[1]));
    b.extend(execute("", 0));
    b.extend(sync());
    send(&mut h.client, &b).await;
    let ms = until_ready(&mut h.client).await;
    assert_eq!(tags(&ms), "12EZ");
    let (_, ev) = finish(h).await;
    let unavailable: Vec<u32> = ev
        .iter()
        .filter_map(|e| match e.kind {
            PgEventKind::Anomaly {
                kind: AnomalyKind::BinaryFormatUnavailable { type_oid },
            } => Some(type_oid),
            _ => None,
        })
        .collect();
    assert_eq!(unavailable, [1033]);
}

#[tokio::test]
async fn portal_suspension() {
    let mut h = session().await;
    let mut b = parse("", "select n from series", &[]);
    b.extend(bind("c", "", &[], &[]));
    b.extend(execute("c", 2));
    b.extend(execute("c", 2));
    b.extend(execute("c", 2));
    b.extend(sync());
    send(&mut h.client, &b).await;
    let ms = until_ready(&mut h.client).await;
    assert_eq!(tags(&ms), "12DDsDDsDCZ");
    assert_eq!(ms[8].text_row(), [Some("5".to_owned())]);
    assert_eq!(ms[9].tag_text(), "SELECT 5");
    finish(h).await;
}

#[tokio::test]
async fn copy_in_is_captured_and_capped() {
    let mut h = session().await;
    send(&mut h.client, &query("COPY loot FROM STDIN")).await;
    let g = read_msg(&mut h.client).await.unwrap();
    assert_eq!(g.tag, b'G');
    assert_eq!(g.body, [0, 0, 2, 0, 0, 0, 0]);
    let mut b = msg(b'd', b"1\talice\n");
    b.extend(msg(b'd', b"2\tbob\n"));
    b.extend(msg(b'c', &[]));
    send(&mut h.client, &b).await;
    let ms = until_ready(&mut h.client).await;
    assert_eq!(ms[0].tag_text(), "COPY 2");
    // Above the persona cap (4096 bytes): hashed in full, stored up to the cap.
    send(
        &mut h.client,
        &query("copy loot from stdin with (format text)"),
    )
    .await;
    let _ = read_msg(&mut h.client).await.unwrap();
    let big = vec![b'x'; 5000];
    let mut b = msg(b'd', &big);
    b.extend(msg(b'c', &[]));
    send(&mut h.client, &b).await;
    let ms = until_ready(&mut h.client).await;
    // The row count covers all the data, not just the stored part: like PostgreSQL's
    // CopyReadLine, a last line without a line break is still a row.
    assert_eq!(ms[0].tag_text(), "COPY 1");
    // Client abort.
    send(&mut h.client, &query("COPY loot FROM STDIN")).await;
    let _ = read_msg(&mut h.client).await.unwrap();
    send(&mut h.client, &msg(b'f', &cstr("changed my mind"))).await;
    let ms = until_ready(&mut h.client).await;
    assert_eq!(tags(&ms), "EZ");
    assert_eq!(
        ms[0].field(b'M').as_deref(),
        Some("example: copy aborted: changed my mind")
    );
    let sink = h.sink.clone();
    let (s, ev) = finish(h).await;
    assert_eq!(s.uploads, 3);
    let ups: Vec<_> = ev
        .iter()
        .filter_map(|e| match &e.kind {
            PgEventKind::Upload { meta, outcome, .. } => Some((meta.clone(), outcome.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(ups[0].0.origin, UploadOrigin::CopyIn);
    assert_eq!(ups[0].1.size, 14);
    assert_eq!(
        ups[0].1.sha256,
        hex::encode(Sha256::digest(b"1\talice\n2\tbob\n"))
    );
    assert!(ups[0].1.complete);
    assert_eq!(ups[1].1.size, 5000);
    assert_eq!(ups[1].1.stored, 4096);
    assert!(ups[1].1.truncated);
    assert_eq!(ups[1].1.sha256, hex::encode(Sha256::digest(&big)));
    assert!(!ups[2].1.complete);
    let stored = sink.uploads();
    assert_eq!(stored[0].data, b"1\talice\n2\tbob\n");
    assert_eq!(stored[1].data.len(), 4096);
}

#[tokio::test]
async fn copy_out() {
    let mut h = session().await;
    let ms = q(&mut h, "COPY accounts TO STDOUT").await;
    assert_eq!(tags(&ms), "HddcCZ");
    assert_eq!(ms[0].body, [0, 0, 2, 0, 0, 0, 0]);
    assert_eq!(ms[1].body, b"1\talice\n");
    assert_eq!(ms[4].tag_text(), "COPY 2");
    finish(h).await;
}

#[tokio::test]
async fn function_calls() {
    let mut h = session().await;
    let call = |oid: u32, args: &[&[u8]]| {
        let mut b = oid.to_be_bytes().to_vec();
        b.extend_from_slice(&0u16.to_be_bytes());
        b.extend_from_slice(&u16::try_from(args.len()).unwrap().to_be_bytes());
        for a in args {
            b.extend_from_slice(&u32::try_from(a.len()).unwrap().to_be_bytes());
            b.extend_from_slice(a);
        }
        b.extend_from_slice(&0u16.to_be_bytes());
        msg(b'F', &b)
    };
    send(&mut h.client, &call(1299, &[])).await;
    let ms = until_ready(&mut h.client).await;
    assert_eq!(tags(&ms), "VZ");
    assert_eq!(ms[0].body, [&4i32.to_be_bytes()[..], b"2026"].concat());
    send(&mut h.client, &call(952, &[b"x"])).await;
    let ms = until_ready(&mut h.client).await;
    assert_eq!(
        ms[0].body,
        [&4i32.to_be_bytes()[..], &[0, 0, 0, 1]].concat()
    );
    // Unknown function with a large argument: miss, and the argument is captured.
    let payload = vec![0x7fu8; 200];
    send(&mut h.client, &call(764, &[&payload])).await;
    let ms = until_ready(&mut h.client).await;
    assert_eq!(tags(&ms), "EZ");
    let (s, ev) = finish(h).await;
    assert_eq!(s.uploads, 1);
    assert!(ev.iter().any(|e| matches!(
        &e.kind,
        PgEventKind::Upload { meta, .. } if meta.origin == UploadOrigin::FunctionCall
    )));
    assert!(ev.iter().any(|e| matches!(
        &e.kind,
        PgEventKind::FunctionCall {
            oid: 764,
            answered: false,
            ..
        }
    )));
}

#[tokio::test]
async fn classification_and_embedded_binary() {
    let mut h = session().await;
    let blob: Vec<u8> = (0u8..=99).collect();
    let stmt = format!(
        "SELECT lo_from_bytea(0, decode('{}', 'hex'))",
        hex::encode(&blob)
    );
    q(&mut h, &stmt).await;
    q(&mut h, "select pg_read_file('/etc/passwd')").await;
    q(&mut h, "COPY t FROM PROGRAM 'id'").await;
    q(&mut h, "select usename, passwd from pg_shadow").await;
    q(&mut h, "DROP TABLE accounts").await;
    q(&mut h, "CREATE TABLE readme_to_recover (msg text)").await;
    q(
        &mut h,
        "INSERT INTO readme_to_recover VALUES ('All your data is backed up. Pay 0.1 BTC to recover')",
    )
    .await;
    let sink = h.sink.clone();
    let (_, ev) = finish(h).await;
    let classes: Vec<Vec<StatementClass>> = ev
        .iter()
        .filter_map(|e| match &e.kind {
            PgEventKind::Statement { classification, .. } => Some(classification.classes.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(classes.len(), 7);
    assert!(
        classes[0].contains(&StatementClass::BinaryFunctionCreation),
        "{:?}",
        classes[0]
    );
    assert!(
        classes[1].contains(&StatementClass::FileRead),
        "{:?}",
        classes[1]
    );
    assert!(
        classes[2].contains(&StatementClass::CommandExecution),
        "{:?}",
        classes[2]
    );
    assert!(
        classes[3].contains(&StatementClass::UserEnumeration),
        "{:?}",
        classes[3]
    );
    assert!(
        classes[4].contains(&StatementClass::Destructive),
        "{:?}",
        classes[4]
    );
    assert!(
        classes[5].contains(&StatementClass::RansomNote),
        "{:?}",
        classes[5]
    );
    assert!(
        classes[6].contains(&StatementClass::RansomNote),
        "{:?}",
        classes[6]
    );
    let up = ev
        .iter()
        .find_map(|e| match &e.kind {
            PgEventKind::Upload { meta, outcome, .. } => Some((meta.clone(), outcome.clone())),
            _ => None,
        })
        .unwrap();
    assert_eq!(up.0.origin, UploadOrigin::StatementLiteral);
    assert_eq!(up.1.sha256, hex::encode(Sha256::digest(&blob)));
    assert_eq!(sink.uploads()[0].data, blob);
}

#[tokio::test]
async fn copy_data_outside_copy_and_unknown_message() {
    let mut h = session().await;
    send(&mut h.client, &msg(b'd', b"stray")).await;
    let ms = q(&mut h, "SELECT 1").await;
    assert_eq!(tags(&ms), "TDCZ");
    send(&mut h.client, &msg(b'!', b"??")).await;
    let m = read_msg(&mut h.client).await.unwrap();
    assert_eq!(m.field(b'C').as_deref(), Some("08P01"));
    assert!(until_close(&mut h.client).await.is_empty());
    let (s, ev) = finish(h).await;
    assert!(matches!(s.end_reason, EndReason::FatalError { .. }));
    assert!(ev.iter().any(|e| matches!(
        e.kind,
        PgEventKind::Anomaly {
            kind: AnomalyKind::CopyMessageOutsideCopy
        }
    )));
}
