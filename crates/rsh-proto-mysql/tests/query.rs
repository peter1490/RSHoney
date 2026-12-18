//! Command phase: recorded answers, session state, multi-statements, prepared statements,
//! uploads, refusals and the miscellaneous commands.

mod common;

use std::sync::Arc;

use common::*;
use rsh_proto_mysql::{
    AnomalyKind, EventLog, FileRequestKind, MemoryUploadSink, MyError, MyEvent, MyEventKind,
    MyPersona, MyServices, MySummary, QueryPath, RecordedResponder, StatementClass,
    StatementOutcome, UploadOrigin,
};
use tokio::io::DuplexStream;
use tokio::task::JoinHandle;

const ALPHA: u32 = cap::BASE
    | cap::DEPRECATE_EOF
    | cap::SESSION_TRACK
    | cap::MULTI_STATEMENTS
    | cap::QUERY_ATTRIBUTES;

struct S {
    raw: Raw<DuplexStream>,
    task: JoinHandle<Result<MySummary, MyError>>,
    log: EventLog,
    sink: MemoryUploadSink,
    caps: u32,
    conn_id: u32,
}

impl S {
    async fn finish(self) -> (MySummary, Vec<MyEvent>) {
        finish_parts(self.raw.s, self.task, self.log).await
    }

    async fn q(&mut self, sql: &str) -> Reply {
        self.raw.query1(self.caps, sql).await
    }
}

async fn session_with(o: Opts, caps: u32, user: &str, pw: &str, db: Option<&str>) -> S {
    let h = start(o);
    let Harness {
        client,
        task,
        log,
        sink,
        ..
    } = h;
    let mut raw = Raw::new(client);
    let (g, last) = login(&mut raw, caps, user, pw, db).await;
    assert_eq!(last[0], 0, "login failed: {:?}", parse_err(&last));
    S {
        raw,
        task,
        log,
        sink,
        caps,
        conn_id: g.conn_id,
    }
}

async fn alpha_session() -> S {
    session_with(Opts::new(alpha()), ALPHA, "admin", "s3cret", Some("app")).await
}

async fn beta_session() -> S {
    session_with(
        Opts::new(beta()),
        cap::BASE | cap::MULTI_STATEMENTS,
        "legacy",
        "oldpass",
        Some("inventory"),
    )
    .await
}

fn statements(ev: &[MyEvent]) -> Vec<(QueryPath, String, StatementOutcome, Vec<StatementClass>)> {
    ev.iter()
        .filter_map(|e| match &e.kind {
            MyEventKind::Statement {
                path,
                raw,
                outcome,
                classification,
                ..
            } => Some((
                *path,
                String::from_utf8_lossy(raw).into_owned(),
                outcome.clone(),
                classification.classes.clone(),
            )),
            _ => None,
        })
        .collect()
}

fn s(v: &str) -> Option<String> {
    Some(v.to_owned())
}

#[tokio::test]
async fn recorded_rules_and_substitutions() {
    let mut c = alpha_session().await;
    let r = c.q("SELECT 1").await;
    match &r {
        Reply::Rows {
            columns, status, ..
        } => {
            assert_eq!(columns[0].name, "1");
            assert_eq!(columns[0].type_code, 8);
            assert_eq!(columns[0].flags, 129);
            assert_eq!(*status, 0x0002, "autocommit");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(r.text_rows(), vec![vec![s("1")]]);
    // normalized: case and whitespace.
    let r = c.q("select   version( )").await;
    assert_eq!(r.text_rows(), vec![vec![s("7.3.0-illustrative-alpha")]]);
    let r = c
        .q("SELECT CURRENT_USER(), DATABASE(), CONNECTION_ID()")
        .await;
    assert_eq!(
        r.text_rows(),
        vec![vec![s("admin@%"), s("app"), Some(c.conn_id.to_string())]]
    );
    // prefix
    let r = c.q("SHOW DATABASES LIKE 'a%'").await;
    assert_eq!(r.text_rows().len(), 3);
    // pattern with capture in a column name
    match c.q("SELECT SLEEP(5)").await {
        Reply::Rows { columns, .. } => assert_eq!(columns[0].name, "SLEEP(5)"),
        other => panic!("{other:?}"),
    }
    // literals normalised
    let r = c
        .q("SELECT name, balance, created FROM app.users WHERE id = 7")
        .await;
    assert_eq!(
        r.text_rows(),
        vec![
            vec![s("alice"), s("1200"), s("2024-01-02 03:04:05")],
            vec![s("carol"), None, s("2024-06-30 23:59:59")]
        ]
    );
    match c.q("insert into app.audit (msg) values ('hello')").await {
        Reply::Ok {
            affected, last_id, ..
        } => assert_eq!((affected, last_id), (1, 42)),
        other => panic!("{other:?}"),
    }
    assert_eq!(
        c.q("DROP TABLE app.users").await,
        Reply::Err {
            code: 7142,
            state: "42000".into(),
            message: "Illustrative: DROP refused for admin".into()
        }
    );
    assert_eq!(
        c.q("SELECT * FROM app.locked").await.err_message(),
        "Illustrative: no variable named 'locked-app'"
    );
    match c.q("SELECT 1/0").await {
        Reply::Rows { warnings, rows, .. } => {
            assert_eq!(warnings, 1);
            assert_eq!(rows, vec![vec![None]]);
        }
        other => panic!("{other:?}"),
    }
    match c.q("SELECT secret FROM app.keys").await {
        Reply::Rows { rows, .. } => assert_eq!(rows, vec![vec![Some(vec![0, 0xff, 0x10])]]),
        other => panic!("{other:?}"),
    }
    let (sum, ev) = c.finish().await;
    assert_eq!(sum.misses, 0);
    let st = statements(&ev);
    assert!(st.iter().any(|(_, raw, out, _)| raw == "SELECT SLEEP(5)"
        && *out
            == StatementOutcome::Answered {
                source: "sleep".into(),
                error: false
            }));
    assert!(
        st.iter()
            .any(|(_, raw, _, classes)| raw == "SELECT SLEEP(5)"
                && classes.contains(&StatementClass::TimingProbe))
    );
}

#[tokio::test]
async fn multiple_result_sets_are_chained() {
    let mut c = alpha_session().await;
    let rs = c.raw.query(c.caps, "CALL app.report()").await;
    assert_eq!(rs.len(), 3);
    assert_ne!(rs[0].status() & 0x0008, 0);
    assert_ne!(rs[1].status() & 0x0008, 0);
    assert_eq!(rs[2].status() & 0x0008, 0);
    assert_eq!(rs[1].text_rows(), vec![vec![s("a")], vec![s("b")]]);
    c.finish().await;
}

#[tokio::test]
async fn miss_is_reported_with_session_state() {
    let mut c = alpha_session().await;
    let r = c.q("SELECT * FROM app.secrets WHERE id = 3").await;
    assert_eq!(
        r,
        Reply::Err {
            code: 7007,
            state: "42000".into(),
            message: "Illustrative syntax complaint near 'SELECT * FROM app.secrets WHERE id = 3'"
                .into()
        }
    );
    let (sum, ev) = c.finish().await;
    assert_eq!(sum.misses, 1);
    let miss = ev
        .iter()
        .find_map(|e| match &e.kind {
            MyEventKind::Miss {
                path,
                normalized,
                normalized_literals,
                session,
                ..
            } => Some((
                *path,
                normalized.clone(),
                normalized_literals.clone(),
                session.clone(),
            )),
            _ => None,
        })
        .unwrap();
    assert_eq!(miss.0, QueryPath::Query);
    assert_eq!(miss.1, "select * from app.secrets where id = 3");
    assert_eq!(miss.2, "select * from app.secrets where id = ?");
    assert_eq!(miss.3.user, "admin");
    assert_eq!(miss.3.database.as_deref(), Some("app"));
    assert!(miss.3.autocommit);
}

#[tokio::test]
async fn use_and_set_with_session_tracking() {
    let mut c = alpha_session().await;
    match c.q("USE shop").await {
        Reply::Ok { status, state, .. } => {
            assert_ne!(status & 0x4000, 0);
            // schema entry, then state change.
            assert_eq!(
                state.unwrap(),
                vec![
                    0x01, 0x05, 0x04, b's', b'h', b'o', b'p', 0x02, 0x02, 0x01, b'1'
                ]
            );
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(
        c.q("SHOW TABLES").await.text_rows(),
        vec![vec![s("orders")]]
    );
    match c.q("SET SESSION sql_mode = 'ANSI'").await {
        Reply::Ok { state, .. } => {
            let mut want = vec![0x00, 0x0e, 0x08];
            want.extend_from_slice(b"sql_mode");
            want.push(0x04);
            want.extend_from_slice(b"ANSI");
            want.extend_from_slice(&[0x02, 0x02, 0x01, b'1']);
            assert_eq!(state.unwrap(), want);
        }
        other => panic!("{other:?}"),
    }
    match c.q("SELECT @@sql_mode, @@SESSION.time_zone LIMIT 1").await {
        r @ Reply::Rows { .. } => {
            assert_eq!(r.text_rows(), vec![vec![s("ANSI"), s("SYSTEM")]]);
            if let Reply::Rows { columns, .. } = r {
                assert_eq!(columns[0].name, "@@sql_mode");
                assert_eq!(columns[1].name, "@@SESSION.time_zone");
            }
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(
        c.q("SET @@nonexistent = 1").await.err_message(),
        "Illustrative: no variable named 'nonexistent'"
    );
    assert_eq!(
        c.q("SET version = 'x'").await.err_message(),
        "Illustrative: variable 'version' is read only"
    );
    assert_eq!(
        c.q("USE nowhere").await.err_message(),
        "Illustrative: no schema named 'nowhere'"
    );
    let r = c.q("SHOW VARIABLES LIKE 'character\\_set%'").await;
    assert_eq!(r.text_rows().len(), 3);
    assert!(matches!(
        c.q("SET @x := 'abc', @@max_allowed_packet=-1").await,
        Reply::Ok { .. }
    ));
    assert_eq!(
        c.q("SELECT @@max_allowed_packet").await.text_rows(),
        vec![vec![s("-1")]]
    );
    // SET NAMES only touches the variables the persona defines.
    assert!(matches!(c.q("SET NAMES latin1").await, Reply::Ok { .. }));
    assert_eq!(
        c.q("SELECT @@character_set_client").await.text_rows(),
        vec![vec![s("latin1")]]
    );
    let r = c
        .q("SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED")
        .await;
    assert!(matches!(r, Reply::Ok { .. }));
    assert_eq!(
        c.q("SELECT @@transaction_isolation").await.text_rows(),
        vec![vec![s("READ-COMMITTED")]]
    );
    let (sum, ev) = c.finish().await;
    assert_eq!(sum.database.as_deref(), Some("shop"));
    assert!(ev.iter().any(|e| matches!(
        &e.kind,
        MyEventKind::VariableChanged { name, value } if name == "sql_mode" && value == "ANSI"
    )));
}

#[tokio::test]
async fn transactions_and_autocommit_status() {
    let mut c = alpha_session().await;
    assert_eq!(c.q("BEGIN").await.status(), 0x0003);
    assert_eq!(c.q("COMMIT").await.status(), 0x0002);
    assert_eq!(c.q("START TRANSACTION").await.status(), 0x0003);
    assert_eq!(c.q("ROLLBACK WORK").await.status(), 0x0002);
    // Session-state tracking is on: SET also reports SESSION_STATE_CHANGED.
    assert_eq!(c.q("SET autocommit = 0").await.status(), 0x4000);
    assert_eq!(
        c.q("SELECT 1").await.status(),
        0x0001,
        "implicit transaction"
    );
    assert_eq!(c.q("SET autocommit = 1").await.status(), 0x4002);
    c.finish().await;
    // Beta starts with autocommit off and EOF packets (no deprecate_eof).
    let mut b = beta_session().await;
    let r = b.q("SELECT 1").await;
    assert_eq!(r.text_rows(), vec![vec![s("1")]]);
    assert_eq!(r.status(), 0x0001);
    b.finish().await;
}

#[tokio::test]
async fn multi_statements() {
    let mut c = alpha_session().await;
    let rs = c.raw.query(c.caps, "SELECT 1; select version()").await;
    assert_eq!(rs.len(), 2);
    assert_eq!(rs[1].text_rows(), vec![vec![s("7.3.0-illustrative-alpha")]]);
    // An exact rule for the whole text wins.
    let rs = c.raw.query(c.caps, "SELECT 1; SELECT 2").await;
    assert_eq!(rs[1].text_rows(), vec![vec![s("2")]]);
    // A failing statement stops the rest.
    let rs = c.raw.query(c.caps, "SELECT 1; SELECT nope; SELECT 1").await;
    assert_eq!(rs.len(), 2);
    assert!(matches!(rs[1], Reply::Err { .. }));
    c.finish().await;

    // Without the capability the text is one statement (a miss here).
    let caps = ALPHA & !cap::MULTI_STATEMENTS;
    let mut c = session_with(Opts::new(alpha()), caps, "admin", "s3cret", None).await;
    let r = c.q("SELECT 1; SELECT VERSION()").await;
    assert!(matches!(r, Reply::Err { code: 7007, .. }));
    // COM_SET_OPTION enables them (alpha answers with an EOF).
    c.raw.command(&[0x1b, 0, 0]).await;
    let eof = c.raw.read_payload().await;
    assert_eq!(eof, vec![0xfe, 0, 0, 0x02, 0]);
    let rs = c.raw.query(caps, "SELECT 1; SELECT 1").await;
    assert_eq!(rs.len(), 2);
    c.finish().await;
}

#[tokio::test]
async fn local_infile_is_refused_and_recorded() {
    let mut c = alpha_session().await;
    let r = c
        .q("LOAD DATA LOCAL INFILE '/etc/passwd' INTO TABLE app.users")
        .await;
    assert_eq!(
        r.err_message(),
        "Illustrative: local file transfer to '/etc/passwd' is disabled"
    );
    let r = c
        .q("load xml concurrent local infile '/home/u/.ssh/id_rsa' into table t")
        .await;
    assert!(matches!(r, Reply::Err { code: 7009, .. }));
    let (_, ev) = c.finish().await;
    let files: Vec<(FileRequestKind, String)> = ev
        .iter()
        .filter_map(|e| match &e.kind {
            MyEventKind::FileRequest { kind, path } => Some((*kind, path.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(
        files,
        vec![
            (FileRequestKind::LocalInfile, "/etc/passwd".into()),
            (FileRequestKind::LocalInfile, "/home/u/.ssh/id_rsa".into())
        ]
    );
    let st = statements(&ev);
    assert!(st.iter().any(
        |(_, _, out, classes)| matches!(out, StatementOutcome::Refused { .. })
            && classes.contains(&StatementClass::FileRead)
    ));
}

#[tokio::test]
async fn classification_targets_and_embedded_binaries() {
    let mut c = alpha_session().await;
    c.q("SELECT LOAD_FILE('/etc/shadow')").await;
    let blob = "ab".repeat(80);
    c.q(&format!(
        "SELECT 0x{blob} INTO DUMPFILE '/usr/lib/plugin/x.so'"
    ))
    .await;
    let (_, ev) = c.finish().await;
    let cls = ev
        .iter()
        .find_map(|e| match &e.kind {
            MyEventKind::Statement {
                classification,
                raw,
                ..
            } if raw.starts_with(b"SELECT LOAD_FILE") => Some(classification.clone()),
            _ => None,
        })
        .unwrap();
    assert!(cls.classes.contains(&StatementClass::FileRead));
    assert_eq!(cls.targets, vec!["/etc/shadow".to_owned()]);
    let up = ev
        .iter()
        .find_map(|e| match &e.kind {
            MyEventKind::Upload { meta, outcome, .. } => Some((meta.clone(), outcome.clone())),
            _ => None,
        })
        .unwrap();
    assert_eq!(up.0.origin, UploadOrigin::StatementLiteral);
    assert_eq!(up.1.size, 80);
}

#[tokio::test]
async fn query_attributes_are_recorded() {
    let mut c = alpha_session().await;
    // One attribute: null bitmap 0, bound, VAR_STRING named "trace", value "t-1".
    let mut p = vec![0x03, 1, 1, 0, 1, 253, 0];
    lenenc_str(&mut p, b"trace");
    lenenc_str(&mut p, b"t-1");
    p.extend_from_slice(b"SELECT 1");
    c.raw.command(&p).await;
    let r = c.raw.reply(c.caps, false).await;
    assert_eq!(r.text_rows(), vec![vec![s("1")]]);
    let (_, ev) = c.finish().await;
    let params = ev
        .iter()
        .find_map(|e| match &e.kind {
            MyEventKind::Statement { params, .. } if !params.is_empty() => Some(params.clone()),
            _ => None,
        })
        .unwrap();
    assert_eq!(params[0].name.as_deref(), Some("trace"));
    assert_eq!(params[0].display.as_deref(), Some("t-1"));
}

#[tokio::test]
async fn simple_commands() {
    let mut c = alpha_session().await;
    let caps = c.caps;
    c.raw.command(&[0x0e]).await;
    assert!(matches!(c.raw.reply(caps, false).await, Reply::Ok { .. }));
    // COM_STATISTICS is 0x09 (0x08 is COM_SHUTDOWN: captured-mysql-8.4.13, opcode-sweep-erp).
    c.raw.command(&[0x09]).await;
    let stats = c.raw.read_payload().await;
    assert_eq!(
        String::from_utf8(stats).unwrap(),
        format!(
            "Illustrative uptime: 4242  Threads: 3  Questions: {}",
            c.conn_id
        )
    );
    let mut p = vec![0x02];
    p.extend_from_slice(b"shop");
    c.raw.command(&p).await;
    assert!(matches!(c.raw.reply(caps, false).await, Reply::Ok { .. }));
    let mut p = vec![0x02];
    p.extend_from_slice(b"nope");
    c.raw.command(&p).await;
    assert!(matches!(
        c.raw.reply(caps, false).await,
        Reply::Err { code: 7002, .. }
    ));
    // Field list: column definitions with their default values, then the end packet.
    let mut p = vec![0x04];
    p.extend_from_slice(b"users\0");
    c.raw.command(&p).await;
    let col1 = c.raw.read_payload().await;
    assert_eq!(parse_column(&col1).name, "id");
    assert_eq!(*col1.last().unwrap(), 0xfb);
    let col2 = c.raw.read_payload().await;
    assert!(col2.ends_with(b"\x09anonymous"));
    assert_eq!(c.raw.read_payload().await[0], 0xfe);
    c.raw.command(&[0x0d]).await;
    assert_eq!(
        c.raw.reply(caps, false).await.err_message(),
        "Illustrative: debug needs more privileges"
    );
    c.raw.command(&[0x99, 1, 2]).await;
    assert_eq!(
        c.raw.reply(caps, false).await.err_message(),
        "Illustrative: command 153 not understood"
    );
    // COM_STMT_FETCH of a statement never prepared: the statement id is checked first
    // (captured-mysql-8.4.13, prepared-fetch-erp: 1243 "… given to mysql_stmt_fetch").
    c.raw.command(&[0x1c, 1, 0, 0, 0, 1, 0, 0, 0]).await;
    assert_eq!(
        c.raw.reply(caps, false).await.err_message(),
        "Illustrative: unknown statement handler (1) given to mysql_stmt_fetch"
    );
    // Empty query.
    assert!(matches!(c.q("  ").await, Reply::Err { code: 7016, .. }));
    let (_, ev) = c.finish().await;
    assert!(ev.iter().any(|e| matches!(
        &e.kind,
        MyEventKind::Anomaly {
            kind: AnomalyKind::UnknownCommand { code: 0x99 }
        }
    )));
}

#[tokio::test]
async fn reset_connection_and_change_user() {
    let mut c = alpha_session().await;
    let caps = c.caps;
    c.q("SET sql_mode = 'X'").await;
    c.raw.command(&[0x1f]).await;
    assert!(matches!(c.raw.reply(caps, false).await, Reply::Ok { .. }));
    assert_eq!(
        c.q("SELECT @@sql_mode").await.text_rows(),
        vec![vec![s("ILLUSTRATIVE_STRICT")]]
    );
    // COM_CHANGE_USER to `legacy` (native, no switch needed for a native response).
    let scramble = c
        .log
        .events()
        .iter()
        .find_map(|e| match &e.kind {
            MyEventKind::Greeting { scramble, .. } => Some(scramble.clone()),
            _ => None,
        })
        .unwrap();
    let auth = native("oldpass", &scramble);
    let mut p = vec![0x11];
    p.extend_from_slice(b"legacy\0");
    p.push(auth.len() as u8);
    p.extend_from_slice(&auth);
    p.extend_from_slice(b"shop\0");
    p.extend_from_slice(&45u16.to_le_bytes());
    p.extend_from_slice(b"mysql_native_password\0");
    lenenc_str(&mut p, &[]);
    c.raw.command(&p).await;
    assert!(matches!(c.raw.reply(caps, false).await, Reply::Ok { .. }));
    assert_eq!(
        c.q("SELECT CURRENT_USER(), DATABASE(), CONNECTION_ID()")
            .await
            .text_rows()[0][..2],
        [s("legacy@%"), s("shop")]
    );
    let (sum, ev) = c.finish().await;
    assert_eq!(sum.authenticated_as.as_deref(), Some("legacy"));
    assert!(
        ev.iter()
            .any(|e| matches!(&e.kind, MyEventKind::ChangeUser { user, .. } if user == "legacy"))
    );
}

/// `COM_STMT_EXECUTE`; `named` adds the (empty) parameter names that the query-attributes
/// capability requires after each type.
fn execute_payload(id: u32, params: &[(u8, Option<Vec<u8>>)], bind: bool, named: bool) -> Vec<u8> {
    let mut p = vec![0x17];
    p.extend_from_slice(&id.to_le_bytes());
    p.push(0);
    p.extend_from_slice(&1u32.to_le_bytes());
    if named && !params.is_empty() {
        // With query attributes the parameter count is sent whenever the statement has
        // placeholders (captured-mysql-8.4.13, prepared-erp: flags 0, count 1, value read).
        p.push(u8::try_from(params.len()).expect("few params"));
    }
    if !params.is_empty() {
        let mut bitmap = vec![0u8; params.len().div_ceil(8)];
        for (i, (_, v)) in params.iter().enumerate() {
            if v.is_none() {
                bitmap[i / 8] |= 1 << (i % 8);
            }
        }
        p.extend_from_slice(&bitmap);
        p.push(u8::from(bind));
        if bind {
            for (t, _) in params {
                p.extend_from_slice(&[*t, 0]);
                if named {
                    p.push(0);
                }
            }
        }
        for (_, v) in params {
            if let Some(v) = v {
                p.extend_from_slice(v);
            }
        }
    }
    p
}

#[tokio::test]
async fn prepared_statements_with_binary_rows() {
    let mut c = alpha_session().await;
    let caps = c.caps;
    let mut p = vec![0x16];
    p.extend_from_slice(b"SELECT name, balance, created FROM app.users WHERE id = ?");
    c.raw.command(&p).await;
    let ok = c.raw.read_payload().await;
    assert_eq!(ok, vec![0, 1, 0, 0, 0, 3, 0, 1, 0, 0, 0, 0]);
    // Parameter definition from the persona.
    let pdef = c.raw.read_payload().await;
    let mut want = Vec::new();
    for s in ["def", "", "", "", "?", ""] {
        lenenc_str(&mut want, s.as_bytes());
    }
    want.push(0x0c);
    want.extend_from_slice(&63u16.to_le_bytes());
    want.extend_from_slice(&0u32.to_le_bytes());
    want.push(253);
    want.extend_from_slice(&128u16.to_le_bytes());
    want.extend_from_slice(&[0, 0, 0]);
    assert_eq!(pdef, want);
    for name in ["name", "balance", "created"] {
        assert_eq!(parse_column(&c.raw.read_payload().await).name, name);
    }
    // id = 2 (LONGLONG) → the specific exchange.
    c.raw
        .command(&execute_payload(
            1,
            &[(8, Some(2i64.to_le_bytes().to_vec()))],
            true,
            true,
        ))
        .await;
    let r = c.raw.reply(caps, true).await;
    assert_eq!(
        r.text_rows(),
        vec![vec![s("bob"), s("-7"), s("2025-02-03 04:05:06")]]
    );
    // Re-execution without new types; another id → the general exchange with a NULL.
    c.raw
        .command(&execute_payload(
            1,
            &[(8, Some(9i64.to_le_bytes().to_vec()))],
            false,
            true,
        ))
        .await;
    let r = c.raw.reply(caps, true).await;
    assert_eq!(
        r.text_rows()[1],
        vec![s("carol"), None, s("2024-06-30 23:59:59")]
    );
    // Reset, close, then the statement is gone.
    c.raw.command(&[0x1a, 1, 0, 0, 0]).await;
    assert!(matches!(c.raw.reply(caps, false).await, Reply::Ok { .. }));
    c.raw.command(&[0x19, 1, 0, 0, 0]).await;
    c.raw
        .command(&execute_payload(
            1,
            &[(8, Some(9i64.to_le_bytes().to_vec()))],
            true,
            true,
        ))
        .await;
    assert_eq!(
        c.raw.reply(caps, false).await.err_message(),
        "Illustrative: unknown statement handler (1) given to mysql_stmt_execute"
    );
    // A cursor request on a statement with rows.
    let mut p = vec![0x16];
    p.extend_from_slice(b"SELECT 1");
    c.raw.command(&p).await;
    let ok = c.raw.read_payload().await;
    let id = u32::from_le_bytes(ok[1..5].try_into().unwrap());
    c.raw.read_payload().await;
    let mut ex = execute_payload(id, &[], true, true);
    ex[5] = 1;
    c.raw.command(&ex).await;
    assert!(matches!(
        c.raw.reply(caps, false).await,
        Reply::Err { code: 7014, .. }
    ));
    let (_, ev) = c.finish().await;
    let execs: Vec<_> = ev
        .iter()
        .filter_map(|e| match &e.kind {
            MyEventKind::Statement {
                path: QueryPath::Execute,
                params,
                ..
            } => Some(params.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(execs[0][0].display.as_deref(), Some("2"));
    assert!(ev.iter().any(|e| matches!(
        &e.kind,
        MyEventKind::Prepared {
            statement_id: 1,
            params: 1,
            columns: 3
        }
    )));
}

#[tokio::test]
async fn long_data_streams_to_the_sink_with_a_cap() {
    let mut c = beta_session().await;
    let caps = c.caps;
    let mut p = vec![0x16];
    p.extend_from_slice(b"INSERT INTO app.audit (msg) VALUES (?)");
    c.raw.command(&p).await;
    let ok = c.raw.read_payload().await;
    assert_eq!(&ok[5..9], &[0, 0, 1, 0], "no columns, one parameter");
    c.raw.read_payload().await; // parameter definition
    c.raw.read_payload().await; // EOF (beta keeps EOF packets)
    for chunk in [vec![b'a'; 700], vec![b'b'; 700]] {
        let mut p = vec![0x18, 1, 0, 0, 0, 0, 0];
        p.extend_from_slice(&chunk);
        c.raw.command(&p).await;
    }
    // The value is absent from the execute body for a long-data parameter.
    c.raw
        .command(&execute_payload(1, &[(252, Some(Vec::new()))], true, false))
        .await;
    match c.raw.reply(caps, false).await {
        Reply::Ok { affected, .. } => assert_eq!(affected, 1),
        other => panic!("{other:?}"),
    }
    let sink = c.sink.clone();
    let (sum, ev) = c.finish().await;
    assert_eq!(sum.uploads, 1);
    let up = ev
        .iter()
        .find_map(|e| match &e.kind {
            MyEventKind::Upload { meta, outcome, .. } => Some((meta.clone(), outcome.clone())),
            _ => None,
        })
        .unwrap();
    assert_eq!(up.0.origin, UploadOrigin::LongData);
    assert_eq!(up.1.size, 1400);
    assert_eq!(up.1.stored, 1024, "beta caps uploads at 1024 bytes");
    assert!(up.1.truncated);
    assert!(up.1.complete);
    let mut all = vec![b'a'; 700];
    all.extend(vec![b'b'; 700]);
    use sha2::Digest;
    assert_eq!(up.1.sha256, hex::encode(sha2::Sha256::digest(&all)));
    assert_eq!(sink.uploads()[0].data, all[..1024].to_vec());
}

#[tokio::test]
async fn prepare_miss_behaviour_per_persona() {
    let mut c = alpha_session().await;
    let mut p = vec![0x16];
    p.extend_from_slice(b"SELECT * FROM app.unknown WHERE a = ?");
    c.raw.command(&p).await;
    assert!(matches!(
        c.raw.reply(c.caps, false).await,
        Reply::Err { code: 7007, .. }
    ));
    c.finish().await;

    let mut b = beta_session().await;
    let caps = b.caps;
    b.raw.command(&p).await;
    let ok = b.raw.read_payload().await;
    assert_eq!(ok[0], 0);
    b.raw.read_payload().await; // parameter definition
    b.raw.read_payload().await; // EOF
    let mut v = Vec::new();
    lenenc_str(&mut v, b"x'y");
    b.raw
        .command(&execute_payload(1, &[(253, Some(v))], true, false))
        .await;
    assert!(matches!(
        b.raw.reply(caps, false).await,
        Reply::Err { code: 9064, .. }
    ));
    let (_, ev) = b.finish().await;
    let miss = ev
        .iter()
        .find_map(|e| match &e.kind {
            MyEventKind::Miss { path, params, .. } => Some((*path, params.clone())),
            _ => None,
        })
        .unwrap();
    assert_eq!(miss.0, QueryPath::Execute);
    assert_eq!(miss.1[0].display.as_deref(), Some("x'y"));
}

#[tokio::test]
async fn prepared_statement_limit() {
    let mut c = alpha_session().await;
    for i in 0..9 {
        let mut p = vec![0x16];
        p.extend_from_slice(b"SELECT 1");
        c.raw.command(&p).await;
        let first = c.raw.read_payload().await;
        if i < 8 {
            assert_eq!(first[0], 0);
            c.raw.read_payload().await;
        } else {
            assert_eq!(
                parse_err(&first).err_message(),
                "Illustrative: more than 8 prepared statements"
            );
        }
    }
    c.finish().await;
}

#[tokio::test]
async fn unconvertible_value_for_binary_rows_is_an_anomaly() {
    let descriptor = format!(
        "{}\n{}",
        fixture("mysql-exchanges"),
        r#"
  - id: bad-int
    match:
      exact: "SELECT bad"
    results:
      - columns:
          - { name: bad, charset: 63, length: 11, type: long }
        rows: [["not a number"]]
"#
    );
    let responder = RecordedResponder::from_yaml(&descriptor).unwrap();
    let mut o = Opts::new(alpha());
    o.services = Some(MyServices::new(Arc::new(responder)));
    let mut c = session_with(o, ALPHA, "admin", "s3cret", None).await;
    let caps = c.caps;
    // Text protocol: fine.
    assert_eq!(
        c.q("SELECT bad").await.text_rows(),
        vec![vec![s("not a number")]]
    );
    // Binary protocol: no binary form.
    let mut p = vec![0x16];
    p.extend_from_slice(b"SELECT bad");
    c.raw.command(&p).await;
    c.raw.read_payload().await;
    c.raw.read_payload().await;
    c.raw.command(&execute_payload(1, &[], true, true)).await;
    assert!(matches!(
        c.raw.reply(caps, false).await,
        Reply::Err { code: 7007, .. }
    ));
    let (_, ev) = c.finish().await;
    assert!(ev.iter().any(|e| matches!(
        &e.kind,
        MyEventKind::Anomaly {
            kind: AnomalyKind::BinaryConversion { type_code: 3 }
        }
    )));
}

#[tokio::test]
async fn quit_ends_the_session() {
    let mut c = alpha_session().await;
    c.raw.command(&[0x01]).await;
    let rest = c.raw.until_close(std::time::Duration::from_secs(5)).await;
    assert!(rest.is_empty());
    let (sum, _) = c.finish().await;
    assert_eq!(sum.end_reason, rsh_proto_mysql::EndReason::Quit);
}

#[allow(dead_code)]
fn _persona_type_check(_: MyPersona) {}
