//! After login: recorded answers (exact, normalised, pattern, RPC, raw substitutions), misses,
//! builtin state statements, classification facts, attention, reset and transaction manager.

mod common;

use common::*;
use rsh_proto_tds::codec::packet::{ptype, status};
use rsh_proto_tds::codec::prelogin::encrypt;
use rsh_proto_tds::codec::request::{
    AllHeaders, ProcRef, RpcParam, encode_rpc_call, encode_sql_batch, tm,
};
use rsh_proto_tds::codec::token::Token;
use rsh_proto_tds::codec::types::{RawValue, TypeInfo, code, render_value};
use rsh_proto_tds::codec::ucs2;
use rsh_proto_tds::{AnomalyKind, Category, MissRequest, ResponseSource, TdsEventKind};

const V74: u32 = 0x7400_0004;
const COLL: [u8; 5] = [0x09, 0x04, 0xD0, 0x00, 0x34];

fn nvarchar(name: &str, text: &str) -> RpcParam {
    RpcParam {
        name: name.into(),
        status: 0,
        type_info: TypeInfo::ShortLen {
            ty: code::NVARCHAR,
            len: 8000,
            collation: Some(COLL),
        },
        value: RawValue::new(ucs2::encode(text)),
    }
}

fn int4(name: &str, v: i32) -> RpcParam {
    RpcParam {
        name: name.into(),
        status: 0,
        type_info: TypeInfo::ByteLen {
            ty: code::INTN,
            len: 4,
        },
        value: RawValue::new(v.to_le_bytes().to_vec()),
    }
}

fn rpc(proc: ProcRef, params: &[RpcParam]) -> Vec<u8> {
    let mut p = AllHeaders::encode(&[]);
    p.extend(encode_rpc_call(&proc, 0, params).expect("encode"));
    p
}

fn row_texts(t: &[Token]) -> Vec<Vec<String>> {
    let mut cols = Vec::new();
    let mut rows = Vec::new();
    for tok in t {
        match tok {
            Token::ColMetadata { columns: Some(c) } => cols = c.clone(),
            Token::Row { values, .. } => rows.push(
                values
                    .iter()
                    .zip(&cols)
                    .map(|(v, c)| render_value(&c.type_info, v).unwrap_or_else(|| "NULL".into()))
                    .collect(),
            ),
            _ => {}
        }
    }
    rows
}

#[tokio::test]
async fn recorded_batches_match_exact_normalised_and_pattern() {
    let (s, log) = services();
    let (mut c, h) = spawn(alpha(), s);
    let _ = logged_in(&mut c, "sa", "alpha-pass").await;

    // normalised: case, whitespace and comments do not matter.
    let t = c
        .batch("  SELECT  @@VERSION -- what is this\n")
        .await
        .tokens(V74);
    assert_eq!(
        row_texts(&t),
        vec![vec!["Illustrative Server 9.9 on ALPHA-HOST".to_owned()]]
    );
    assert!(matches!(
        t.last(),
        Some(Token::Done {
            status: 16,
            rowcount: 1,
            ..
        })
    ));

    // exact: substitutions from the session.
    let t = c
        .batch("SELECT SUSER_NAME(), DB_NAME(), @@SPID")
        .await
        .tokens(V74);
    assert_eq!(
        row_texts(&t),
        vec![vec!["sa".to_owned(), "alphadb".into(), "51".into()]]
    );

    // pattern.
    let t = c
        .batch("select name from sys.databases order by 1")
        .await
        .tokens(V74);
    assert_eq!(
        row_texts(&t),
        vec![
            vec!["alphadb".to_owned(), "5".into()],
            vec!["appdb".into(), "6".into()]
        ]
    );

    c.close().await;
    let summary = h.await.unwrap().unwrap();
    assert_eq!(summary.batches, 3);
    assert_eq!(summary.misses, 0);
    let answers: Vec<_> = kinds(&log)
        .into_iter()
        .filter_map(|k| match k {
            TdsEventKind::Batch { answer, .. } => Some((answer.source, answer.rule)),
            _ => None,
        })
        .collect();
    assert_eq!(
        answers,
        vec![
            (ResponseSource::Exact, Some("version".into())),
            (ResponseSource::Exact, Some("whoami".into())),
            (ResponseSource::Exact, Some("databases".into())),
        ]
    );
}

#[tokio::test]
async fn raw_replay_is_byte_exact_with_substitution() {
    let (s, _) = services();
    let (mut c, _h) = spawn(alpha(), s);
    let _ = logged_in(&mut c, "sa", "alpha-pass").await;
    let r = c.batch("select @@spid as spid").await;
    let expected = rsh_proto_tds::codec::parse_hex(
        "81 0100 00000000 0000 38 04 7300700069006400 d1 33000000 fd 1000 c100 0100000000000000",
    )
    .unwrap();
    assert_eq!(hex::encode(&r.payload), hex::encode(expected));
}

#[tokio::test]
async fn misses_get_the_persona_answer_and_an_event() {
    let (s, log) = services();
    let (mut c, h) = spawn(alpha(), s);
    let _ = logged_in(&mut c, "sa", "alpha-pass").await;
    let t = c
        .batch("SELECT secret FROM  dbo.Vault  WHERE id=1")
        .await
        .tokens(V74);
    assert!(matches!(&t[0], Token::Error(m) if m.number == 60200 && m.class == 16));
    assert!(matches!(t[1], Token::Done { status: 2, .. }));
    c.close().await;
    assert_eq!(h.await.unwrap().unwrap().misses, 1);
    let miss = kinds(&log)
        .into_iter()
        .find_map(|k| match k {
            TdsEventKind::Miss(m) => Some(m),
            _ => None,
        })
        .unwrap();
    match miss {
        MissRequest::Batch {
            text,
            normalized,
            raw,
        } => {
            assert_eq!(text, "SELECT secret FROM  dbo.Vault  WHERE id=1");
            assert_eq!(normalized, "SELECT SECRET FROM DBO.VAULT WHERE ID = 1");
            assert_eq!(raw, ucs2::encode(&text));
        }
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn rpc_executesql_matches_on_the_statement() {
    let (s, log) = services();
    let (mut c, h) = spawn(alpha(), s);
    let _ = logged_in(&mut c, "sa", "alpha-pass").await;
    let payload = rpc(
        ProcRef::Id { id: 10 },
        &[
            nvarchar("", "select name from sys.databases where database_id = @P1"),
            nvarchar("", "@P1 int"),
            int4("@P1", 6),
        ],
    );
    c.send(ptype::RPC, &payload).await;
    let t = c.expect().await.tokens(V74);
    assert_eq!(row_texts(&t), vec![vec!["appdb".to_owned()]]);
    assert!(matches!(t.last(), Some(Token::Done { token: 0xFE, .. })));
    assert!(
        t.iter()
            .any(|t| matches!(t, Token::ReturnStatus { value: 0 }))
    );

    // Unmatched procedure → miss with the proc name.
    let payload = rpc(
        ProcRef::Name {
            name: "dbo.usp_secret".into(),
        },
        &[int4("@id", 1)],
    );
    c.send(ptype::RPC, &payload).await;
    let t = c.expect().await.tokens(V74);
    assert!(matches!(&t[0], Token::Error(m) if m.number == 60200));
    c.close().await;
    let summary = h.await.unwrap().unwrap();
    assert_eq!((summary.rpcs, summary.misses), (2, 1));
    let ev = kinds(&log);
    let calls = ev
        .iter()
        .find_map(|k| match k {
            TdsEventKind::Rpc { calls, .. } => Some(calls.clone()),
            _ => None,
        })
        .unwrap();
    assert_eq!(calls[0].proc, "sp_executesql");
    assert_eq!(calls[0].params[2].value.as_deref(), Some("6"));
    assert!(ev.iter().any(|k| matches!(k, TdsEventKind::Miss(MissRequest::Rpc { proc, .. }) if proc == "dbo.usp_secret")));
}

#[tokio::test]
async fn builtins_track_database_language_options_and_transactions() {
    let (s, log) = services();
    let (mut c, h) = spawn(alpha(), s);
    let _ = logged_in(&mut c, "sa", "alpha-pass").await;

    let t = c.batch("USE [AppDb]").await.tokens(V74);
    match &t[0] {
        Token::EnvChange { ty: 1, new, old } => {
            assert_eq!(ucs2::decode_lossy(new), "appdb");
            assert_eq!(ucs2::decode_lossy(old), "alphadb");
        }
        other => panic!("{other:?}"),
    }
    // The session database is visible to recorded answers.
    let t = c
        .batch("SELECT SUSER_NAME(), DB_NAME(), @@SPID")
        .await
        .tokens(V74);
    assert_eq!(row_texts(&t)[0][1], "appdb");

    let t = c.batch("use nosuch").await.tokens(V74);
    assert!(
        matches!(&t[0], Token::Error(m) if m.message == "Alpha: database 'nosuch' does not exist.")
    );

    let t = c
        .batch("SET ANSI_NULLS ON; SET TEXTSIZE 2147483647")
        .await
        .tokens(V74);
    assert!(matches!(t[..], [Token::Done { status: 0, .. }]));

    let t = c.batch("BEGIN TRANSACTION").await.tokens(V74);
    let desc = match &t[0] {
        Token::EnvChange { ty: 8, new, .. } => new.clone(),
        other => panic!("{other:?}"),
    };
    assert_eq!(desc.len(), 8);
    assert_ne!(desc, vec![0; 8]);
    // A batch carrying the right descriptor raises no anomaly; a wrong one does.
    let d = u64::from_le_bytes(desc.clone().try_into().unwrap());
    let ok = encode_sql_batch(
        Some(&[AllHeaders::transaction_header(d, 1)]),
        "SET NOCOUNT ON",
    );
    c.send(ptype::SQL_BATCH, &ok).await;
    let _ = c.expect().await;
    let bad = encode_sql_batch(
        Some(&[AllHeaders::transaction_header(d ^ 1, 1)]),
        "SET NOCOUNT ON",
    );
    c.send(ptype::SQL_BATCH, &bad).await;
    let _ = c.expect().await;
    let t = c.batch("COMMIT").await.tokens(V74);
    match &t[0] {
        Token::EnvChange { ty: 9, old, .. } => assert_eq!(old, &desc),
        other => panic!("{other:?}"),
    }
    c.close().await;
    h.await.unwrap().unwrap();
    let mismatches = kinds(&log)
        .into_iter()
        .filter(|k| {
            matches!(
                k,
                TdsEventKind::Anomaly {
                    kind: AnomalyKind::TransactionDescriptorMismatch,
                    ..
                }
            )
        })
        .count();
    assert_eq!(mismatches, 1);
}

#[tokio::test]
async fn classification_facts_and_command_lines() {
    let (s, log) = services();
    let (mut c, h) = spawn(alpha(), s);
    let _ = logged_in(&mut c, "sa", "alpha-pass").await;
    let _ = c
        .batch("EXEC sp_configure 'show advanced options', 1; RECONFIGURE; EXEC sp_configure 'xp_cmdshell', 1; RECONFIGURE;")
        .await;
    let _ = c
        .batch("EXEC master..xp_cmdshell 'powershell -enc SQBFAFgA'")
        .await;
    let _ = c.batch("SELECT * FROM OPENROWSET('SQLNCLI', 'Server=10.9.8.7;Trusted_Connection=yes;', 'select 1')").await;
    // The same call through RPC.
    let payload = rpc(
        ProcRef::Name {
            name: "master..xp_cmdshell".into(),
        },
        &[nvarchar("", "whoami /all")],
    );
    c.send(ptype::RPC, &payload).await;
    let _ = c.expect().await;
    c.close().await;
    h.await.unwrap().unwrap();

    let mut facts = Vec::new();
    for k in kinds(&log) {
        match k {
            TdsEventKind::Batch { facts: f, .. } | TdsEventKind::Rpc { facts: f, .. } => {
                facts.push(f)
            }
            _ => {}
        }
    }
    assert!(
        facts[0]
            .iter()
            .any(|f| f.category == Category::CommandExecutionEnable)
    );
    let exec = facts[1]
        .iter()
        .find(|f| f.category == Category::CommandExecution)
        .expect("xp_cmdshell fact");
    assert_eq!(
        exec.command_lines,
        vec!["powershell -enc SQBFAFgA".to_owned()]
    );
    let outbound = facts[2]
        .iter()
        .find(|f| f.category == Category::OutboundConnection)
        .expect("openrowset");
    assert!(outbound.indicators.iter().any(|i| i.contains("10.9.8.7")));
    let rpc_exec = facts[3]
        .iter()
        .find(|f| f.category == Category::CommandExecution)
        .expect("rpc fact");
    assert_eq!(rpc_exec.command_lines, vec!["whoami /all".to_owned()]);
}

#[tokio::test]
async fn attention_reset_ignore_and_transaction_manager() {
    let (s, log) = services();
    let (mut c, h) = spawn(alpha(), s);
    let _ = logged_in(&mut c, "sa", "alpha-pass").await;

    c.send(ptype::ATTENTION, &[]).await;
    let t = c.expect().await.tokens(V74);
    assert!(matches!(t[..], [Token::Done { status: 32, .. }]));

    // Reset: the acknowledgement precedes the answer and the database returns to the login one.
    let _ = c.batch("USE appdb").await;
    c.send_status(
        ptype::SQL_BATCH,
        status::RESET_CONNECTION,
        &encode_sql_batch(Some(&[]), "SELECT SUSER_NAME(), DB_NAME(), @@SPID"),
    )
    .await;
    let t = c.expect().await.tokens(V74);
    assert!(matches!(&t[0], Token::EnvChange { ty: 18, .. }));
    assert_eq!(row_texts(&t)[0][1], "alphadb");

    // A message with the ignore bit gets no answer: the next reply belongs to the next request.
    c.send_status(
        ptype::SQL_BATCH,
        status::IGNORE,
        &encode_sql_batch(Some(&[]), "select @@version"),
    )
    .await;
    let t = c.batch("SET NOCOUNT ON").await.tokens(V74);
    assert!(matches!(t[..], [Token::Done { status: 0, .. }]));

    // Transaction manager begin / commit.
    let mut p = AllHeaders::encode(&[]);
    p.extend(tm::BEGIN_XACT.to_le_bytes());
    p.push(0); // isolation level
    p.push(0); // name length
    c.send(ptype::TRANSACTION_MANAGER, &p).await;
    let t = c.expect().await.tokens(V74);
    assert!(matches!(&t[0], Token::EnvChange { ty: 8, new, .. } if new.len() == 8));
    let mut p = AllHeaders::encode(&[]);
    p.extend(tm::COMMIT_XACT.to_le_bytes());
    p.push(0);
    c.send(ptype::TRANSACTION_MANAGER, &p).await;
    let t = c.expect().await.tokens(V74);
    assert!(matches!(&t[0], Token::EnvChange { ty: 9, .. }));

    // Bulk load data is a miss.
    c.send(ptype::BULK_LOAD, &[1, 2, 3]).await;
    let t = c.expect().await.tokens(V74);
    assert!(matches!(&t[0], Token::Error(m) if m.number == 60200));

    c.close().await;
    h.await.unwrap().unwrap();
    let ev = kinds(&log);
    assert!(ev.iter().any(|k| matches!(k, TdsEventKind::Attention)));
    assert!(ev.iter().any(|k| matches!(
        k,
        TdsEventKind::Anomaly {
            kind: AnomalyKind::IgnoredMessage,
            ..
        }
    )));
    assert!(ev.iter().any(|k| matches!(
        k,
        TdsEventKind::Batch {
            reset_connection: true,
            ..
        }
    )));
    assert!(
        ev.iter()
            .any(|k| matches!(k, TdsEventKind::Miss(MissRequest::BulkLoad { len: 3 })))
    );
}

#[tokio::test(start_paused = true)]
async fn beta_miss_text_differs_and_is_paced() {
    let (s, _) = services();
    let (mut c, _h) = spawn(beta(), s);
    let _ = c.prelogin(encrypt::NOT_SUP).await;
    let _ = c
        .login(&login_as("beta_user", "beta-pass", "Reports"))
        .await;
    let started = tokio::time::Instant::now();
    let t = c.batch("SELECT 1/0 FROM nowhere").await.tokens(V74);
    assert!(started.elapsed() >= std::time::Duration::from_millis(20));
    match &t[0] {
        Token::Error(m) => {
            assert_eq!(m.number, 70400);
            assert!(m.message.starts_with("Beta: syntax not recognised near '"));
            assert_eq!(
                m.message.len(),
                "Beta: syntax not recognised near ''.".len() + 4
            );
            assert_eq!(m.server, "BETA-SRV\\BETA");
        }
        other => panic!("{other:?}"),
    }
    // Beta's database names are case-sensitive.
    let t = c.batch("USE reports").await.tokens(V74);
    assert!(matches!(&t[0], Token::Error(m) if m.number == 70300));
    let t = c.batch("USE Reports").await.tokens(V74);
    assert!(matches!(&t[0], Token::EnvChange { ty: 1, .. }));
}

#[tokio::test]
async fn unexpected_packet_types_after_login_follow_the_persona() {
    // Beta answers and stays open.
    let (s, log) = services();
    let (mut c, _h) = spawn(beta(), s);
    let _ = logged_in(&mut c, "beta_user", "beta-pass").await;
    c.send(0x0F, &[1, 2, 3]).await;
    let t = c.expect().await.tokens(V74);
    assert!(matches!(&t[0], Token::Error(m) if m.number == 70401));
    let t = c.batch("SET NOCOUNT ON").await.tokens(V74);
    assert!(matches!(t[..], [Token::Done { .. }]));
    assert!(kinds(&log).iter().any(|k| matches!(
        k,
        TdsEventKind::Anomaly {
            kind: AnomalyKind::UnexpectedPacket,
            ..
        }
    )));

    // Alpha closes.
    let (s, _) = services();
    let (mut c, h) = spawn(alpha(), s);
    let _ = logged_in(&mut c, "sa", "alpha-pass").await;
    c.send(0x0F, &[1, 2, 3]).await;
    assert!(c.expect_closed().await);
    assert_eq!(
        h.await.unwrap().unwrap().end_reason,
        rsh_proto_tds::EndReason::PolicyClose
    );
}

#[tokio::test]
async fn malformed_batch_follows_the_persona() {
    let (s, log) = services();
    let (mut c, h) = spawn(alpha(), s);
    let _ = logged_in(&mut c, "sa", "alpha-pass").await;
    // ALL_HEADERS claiming more bytes than present.
    c.send(ptype::SQL_BATCH, &[0xFF, 0, 0, 0, 1, 2]).await;
    let t = c.expect().await.tokens(V74);
    assert!(matches!(&t[0], Token::Error(m) if m.number == 60201));
    assert!(c.expect_closed().await);
    h.await.unwrap().unwrap();
    assert!(kinds(&log).iter().any(|k| matches!(
        k,
        TdsEventKind::Anomaly {
            kind: AnomalyKind::MalformedRequest,
            ..
        }
    )));
}

#[tokio::test]
async fn an_rpc_answer_past_its_limit_is_cut_short() {
    let (s, log) = services();
    let persona = persona_replacing(
        "alpha",
        "max_event_text: 4096",
        "max_event_text: 4096\n  max_answer_bytes: 1",
    );
    let (mut c, h) = spawn(std::sync::Arc::new(persona), s);
    let _ = logged_in(&mut c, "sa", "alpha-pass").await;
    let call = [int4("@id", 1)];
    let mut payload = rpc(
        ProcRef::Name {
            name: "dbo.a".into(),
        },
        &call,
    );
    for name in ["dbo.b", "dbo.c"] {
        payload.push(0xFF);
        payload.extend(encode_rpc_call(&ProcRef::Name { name: name.into() }, 0, &call).unwrap());
    }
    c.send(ptype::RPC, &payload).await;
    let t = c.expect().await.tokens(V74);
    // One miss answer, for the first call.
    let errors = t.iter().filter(|t| matches!(t, Token::Error(_))).count();
    assert_eq!(errors, 1);
    c.close().await;
    h.await.unwrap().unwrap();
    let ev = kinds(&log);
    let calls = ev.iter().find_map(|k| match k {
        TdsEventKind::Rpc { calls, .. } => Some(calls.len()),
        _ => None,
    });
    assert_eq!(calls, Some(3), "every call is recorded");
    assert!(ev.iter().any(|k| matches!(
        k,
        TdsEventKind::Anomaly {
            kind: AnomalyKind::LimitReached,
            ..
        }
    )));
}
