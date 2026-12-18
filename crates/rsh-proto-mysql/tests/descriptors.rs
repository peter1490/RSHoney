//! Persona and descriptor validation, serialisation of events, and the responder used
//! directly (without the wire).

mod common;

use std::collections::BTreeMap;

use common::*;
use rsh_base::ConnInfo;
use rsh_proto_mysql::codec::BinParam;
use rsh_proto_mysql::{
    Answer, Cell, Effect, Heuristics, MyEvent, MyEventKind, MyPersona, QueryPath, QueryRequest,
    QueryResponder, RecordedResponder, SessionState, Statement, sqltok,
};

fn persona_yaml_with(edit: impl Fn(&mut serde_yaml_ng::Value)) -> Result<MyPersona, String> {
    let mut v: serde_yaml_ng::Value = serde_yaml_ng::from_str(&fixture("mysql-alpha")).unwrap();
    edit(&mut v);
    let p: MyPersona = serde_yaml_ng::from_value(v).map_err(|e| e.to_string())?;
    p.validate().map_err(|e| e.to_string())?;
    Ok(p)
}

fn set(v: &mut serde_yaml_ng::Value, path: &[&str], new: serde_yaml_ng::Value) {
    let mut cur = v;
    for (i, k) in path.iter().enumerate() {
        if i + 1 == path.len() {
            cur[*k] = new;
            return;
        }
        cur = &mut cur[*k];
    }
}

fn remove(v: &mut serde_yaml_ng::Value, path: &[&str], key: &str) {
    let mut cur = v;
    for k in path {
        cur = &mut cur[*k];
    }
    if let Some(m) = cur.as_mapping_mut() {
        m.remove(key);
    }
}

fn y(s: &str) -> serde_yaml_ng::Value {
    serde_yaml_ng::from_str(s).unwrap()
}

#[test]
fn both_personas_validate_and_round_trip() {
    for p in [alpha(), beta()] {
        let json = serde_json::to_string(&p).unwrap();
        let back: MyPersona = serde_json::from_str(&json).unwrap();
        assert_eq!(back, p);
        back.validate().unwrap();
    }
}

#[test]
fn persona_validation_rejects_bad_values() {
    type Edit = Box<dyn Fn(&mut serde_yaml_ng::Value)>;
    let cases: Vec<(Edit, &str)> = vec![
        (Box::new(|v| remove(v, &["errors"], "miss")), "errors.miss"),
        (
            Box::new(|v| set(v, &["errors", "miss", "state"], y("\"42\""))),
            "state 5 ASCII",
        ),
        (
            Box::new(|v| set(v, &["errors", "miss", "raw_hex"], y("\"00ff\""))),
            "0xFF",
        ),
        (
            Box::new(|v| set(v, &["errors", "miss", "message"], y("\"{nope}\""))),
            "nope",
        ),
        (
            Box::new(|v| {
                set(
                    v,
                    &["greeting", "capabilities"],
                    y("[protocol_41, warp_drive]"),
                )
            }),
            "warp_drive",
        ),
        (
            Box::new(|v| set(v, &["greeting", "capabilities"], y("[long_password]"))),
            "protocol_41",
        ),
        (
            Box::new(|v| set(v, &["compression", "zlib"], y("false"))),
            "compression.zlib",
        ),
        (
            Box::new(|v| set(v, &["compression", "level"], y("12"))),
            "level",
        ),
        (
            Box::new(|v| set(v, &["greeting", "scramble", "len"], y("4"))),
            "len in 8..=64",
        ),
        (
            Box::new(|v| set(v, &["greeting", "connection_id"], y("{ min: 9, max: 1 }"))),
            "min > max",
        ),
        (
            Box::new(|v| set(v, &["auth", "rules"], y("[]"))),
            "at least one rule",
        ),
        (
            Box::new(|v| set(v, &["auth", "default_plugin"], y("reject"))),
            "real plugin",
        ),
        (
            Box::new(|v| {
                set(
                    v,
                    &["auth", "key_pair", "private_key_pem"],
                    y("\"not a key\""),
                )
            }),
            "auth.key_pair",
        ),
        (
            Box::new(|v| set(v, &["session", "param_column", "type"], y("quaternion"))),
            "unknown type name",
        ),
        (
            Box::new(|v| set(v, &["limits", "max_payload"], y("10"))),
            "max_payload",
        ),
        (
            Box::new(|v| {
                set(
                    v,
                    &["limits", "oversized"],
                    y("{ action: error, error: missing_key }"),
                )
            }),
            "missing_key",
        ),
        (
            Box::new(|v| set(v, &["limits", "max_statements"], y("0"))),
            "must be positive",
        ),
        (
            Box::new(|v| set(v, &["timeouts", "session_ms"], y("0"))),
            "session_ms",
        ),
        (
            Box::new(|v| set(v, &["pacing", "query_ms"], y("[5, 1]"))),
            "query_ms",
        ),
        (Box::new(|v| set(v, &["surprise"], y("1"))), "unknown field"),
    ];
    for (edit, needle) in cases {
        let e = persona_yaml_with(edit).unwrap_err();
        assert!(e.contains(needle), "expected `{needle}` in `{e}`");
    }
}

fn descriptor_with(exchanges: &str) -> Result<RecordedResponder, String> {
    let text = format!("format: rsh-mysql-exchanges/1\nmax_rows: 3\nexchanges:\n{exchanges}");
    RecordedResponder::from_yaml(&text).map_err(|e| format!("{e:?}"))
}

const COL: &str = "{ name: c, charset: 63, length: 11, type: long }";

#[test]
fn descriptor_validation() {
    assert!(descriptor_with("  - { id: a, match: { exact: x }, results: [{ ok: {} }] }").is_ok());
    let bad = [
        (
            "  - { id: a, match: { exact: x }, results: [{ ok: {} }] }\n  - { id: a, match: { exact: y }, results: [{ ok: {} }] }"
                .to_owned(),
            "duplicate",
        ),
        (
            "  - { id: a, match: { exact: x }, results: [] }".to_owned(),
            "at least one result",
        ),
        (
            "  - { id: a, match: { exact: x }, results: [{ }] }".to_owned(),
            "exactly one",
        ),
        (
            format!("  - {{ id: a, match: {{ exact: x }}, results: [{{ columns: [{COL}], ok: {{}} }}] }}"),
            "exactly one",
        ),
        (
            format!(
                "  - {{ id: a, match: {{ exact: x }}, results: [{{ columns: [{COL}], rows: [[\"1\", \"2\"]] }}] }}"
            ),
            "cell count",
        ),
        (
            format!(
                "  - {{ id: a, match: {{ exact: x }}, results: [{{ columns: [{COL}], rows: [[\"1\"], [\"2\"], [\"3\"], [\"4\"]] }}] }}"
            ),
            "max_rows",
        ),
        (
            "  - { id: a, match: { exact: x }, results: [{ columns: [{ name: c, charset: 63, length: 1, type: hologram }] }] }"
                .to_owned(),
            "hologram",
        ),
        (
            format!(
                "  - {{ id: a, match: {{ exact: x }}, results: [{{ columns: [{COL}], rows: [[{{ hex: zz }}]] }}] }}"
            ),
            "not hex",
        ),
        (
            "  - { id: a, match: { exact: x }, results: [{ ok: { info: \"{nope.var}\" } }] }"
                .to_owned(),
            "nope.var",
        ),
        (
            "  - { id: a, match: { exact: x }, results: [{ error: { code: 1, state: \"42\", message: m } }] }"
                .to_owned(),
            "5 characters",
        ),
        (
            "  - { id: a, match: { pattern: \"(\" }, results: [{ ok: {} }] }".to_owned(),
            "exchanges[0]",
        ),
        (
            "  - { id: a, match: { exact: x }, results: [{ ok: {}, extra: 1 }] }".to_owned(),
            "extra",
        ),
        (
            "  - { id: a, match: { exact: x }, miss: true, results: [{ ok: {} }] }".to_owned(),
            "has no results",
        ),
        (
            "  - { id: a, match: { exact: x } }".to_owned(),
            "at least one result",
        ),
    ];
    for (ex, needle) in bad {
        let e = descriptor_with(&ex)
            .err()
            .unwrap_or_else(|| panic!("accepted: {ex}"));
        assert!(e.contains(needle), "expected `{needle}` in `{e}`");
    }
    let wrong = RecordedResponder::from_yaml("format: rsh-pg-exchanges/1\nexchanges: []\n")
        .map_err(|e| e.to_string())
        .unwrap_err();
    assert!(wrong.contains("rsh-mysql-exchanges/1"), "{wrong}");
}

fn ask_with(
    r: &RecordedResponder,
    sql: &str,
    path: QueryPath,
    params: Option<&[BinParam]>,
    session: &SessionState,
) -> Answer {
    let d = &sqltok::Dialect::MYSQL;
    let toks = sqltok::tokenize(sql.as_bytes(), d, 1000);
    let st = Statement {
        raw: sql.to_owned(),
        normalized: sqltok::normalize(&toks.tokens, d, false),
        normalized_literals: sqltok::normalize(&toks.tokens, d, true),
        tokens: toks.tokens,
    };
    let conn = ConnInfo::for_test();
    let facts = BTreeMap::from([("version".to_owned(), "1".to_owned())]);
    let req = QueryRequest {
        conn: &conn,
        path,
        statement: &st,
        whole_query: false,
        params,
        session,
        facts: &facts,
        now: std::time::UNIX_EPOCH,
        utc_offset_minutes: 0,
        conn_id: 77,
    };
    futures::executor::block_on(r.respond(&req))
}

fn ask(r: &RecordedResponder, sql: &str, session: &SessionState) -> Answer {
    ask_with(r, sql, QueryPath::Query, None, session)
}

fn src(a: &Answer) -> String {
    match a {
        Answer::Results(rs) => rs[0].source.clone(),
        Answer::Miss => "miss".into(),
    }
}

#[test]
fn matching_precedence_and_conditions() {
    let r = descriptor_with(
        "  - { id: prefix, match: { prefix: \"select a\" }, results: [{ ok: {} }] }
  - { id: literals, match: { normalized_literals: \"select a from t where x = ?\" }, results: [{ ok: {} }] }
  - { id: norm, match: { normalized: \"select a from t where x = 1\" }, results: [{ ok: {} }] }
  - { id: exact, match: { exact: \"SELECT a FROM t WHERE x = 1\" }, results: [{ ok: {} }] }
  - { id: only-db, match: { exact: \"q\" }, when: { database: [other] }, results: [{ ok: {} }] }
  - { id: in-tx, match: { exact: \"w\" }, when: { in_transaction: true }, results: [{ ok: {} }] }
  - { id: by-var, match: { exact: \"v\" }, when: { variables: { sql_mode: ANSI } }, results: [{ ok: {} }] }
  - { id: pattern, match: { pattern: \"^select (\\\\w+) from u$\" }, results: [{ ok: { info: \"X {match.1}\" } }] }",
    )
    .unwrap();
    let s = SessionState {
        database: Some("app".into()),
        ..SessionState::default()
    };
    assert_eq!(src(&ask(&r, "SELECT a FROM t WHERE x = 1", &s)), "exact");
    assert_eq!(src(&ask(&r, "select  a from t where X = 1", &s)), "norm");
    assert_eq!(src(&ask(&r, "select a from t where x = 2", &s)), "literals");
    assert_eq!(src(&ask(&r, "select a, b from t", &s)), "prefix");
    let p = ask(&r, "select zz from u", &s);
    assert_eq!(src(&p), "pattern");
    let Answer::Results(rs) = p else { panic!() };
    assert_eq!(rs[0].ok.info, "X zz");
    assert_eq!(src(&ask(&r, "q", &s)), "miss");
    assert_eq!(src(&ask(&r, "w", &s)), "miss");
    assert_eq!(src(&ask(&r, "v", &s)), "miss");
    let other = SessionState {
        database: Some("other".into()),
        in_transaction: true,
        variables: BTreeMap::from([(
            "sql_mode".to_owned(),
            ("sql_mode".to_owned(), "ANSI".to_owned()),
        )]),
        ..SessionState::default()
    };
    assert_eq!(src(&ask(&r, "q", &other)), "only-db");
    assert_eq!(src(&ask(&r, "w", &other)), "in-tx");
    assert_eq!(src(&ask(&r, "v", &other)), "by-var");
}

#[test]
fn miss_exchange_hands_over_before_a_broader_rule() {
    let r = descriptor_with(
        "  - { id: known, match: { pattern: \"\\\\bfrom (?:customers|orders)\\\\b\" }, miss: true }
  - { id: unknown, match: { pattern: \"^select .* from (\\\\w+)$\" }, results: [{ ok: {} }] }",
    )
    .unwrap();
    let s = SessionState::default();
    assert_eq!(src(&ask(&r, "SELECT COUNT(*) FROM customers", &s)), "miss");
    assert_eq!(src(&ask(&r, "SELECT * FROM nosuch", &s)), "unknown");
}

#[test]
fn recorded_fixture_substitutions_and_params() {
    let r = responder();
    let s = SessionState {
        user: "admin".into(),
        database: Some("app".into()),
        ..SessionState::default()
    };
    // Template cells: substituted at answer time.
    let Answer::Results(rs) = ask(&r, "select current_user(), database(), connection_id()", &s)
    else {
        panic!("whoami recorded")
    };
    assert_eq!(rs[0].source, "whoami");
    assert_eq!(
        rs[0].rows[0],
        vec![
            Cell::Value(b"admin@%".to_vec()),
            Cell::Value(b"app".to_vec()),
            Cell::Value(b"77".to_vec())
        ]
    );

    // Parameter conditions: decided at execute time only; prepare sees the description.
    let sql = "SELECT name, balance, created FROM app.users WHERE id = ?";
    let param = |v: &str| BinParam {
        name: None,
        type_code: 8,
        unsigned: false,
        value: Some(v.as_bytes().to_vec()),
        display: Some(v.to_owned()),
    };
    let two = [param("2")];
    let nine = [param("9")];
    assert_eq!(
        src(&ask_with(&r, sql, QueryPath::Execute, Some(&two), &s)),
        "user-two"
    );
    assert_eq!(
        src(&ask_with(&r, sql, QueryPath::Execute, Some(&nine), &s)),
        "user-by-id"
    );
    assert_eq!(
        src(&ask_with(&r, sql, QueryPath::Prepare, None, &s)),
        "user-two"
    );

    // Session rules answer SET / USE / transactions as effects.
    let Answer::Results(rs) = ask(&r, "SET SESSION sql_mode = 'ANSI'", &s) else {
        panic!("SET handled")
    };
    assert!(rs[0].effects.iter().any(|e| matches!(
        e,
        Effect::SetVariable { name, value: Some(v), global: false } if name == "sql_mode" && v == "ANSI"
    )));
    let Answer::Results(rs) = ask(&r, "use `shop`", &s) else {
        panic!("USE handled")
    };
    assert_eq!(rs[0].effects, vec![Effect::Use("shop".into())]);
    let Answer::Results(rs) = ask(&r, "START TRANSACTION", &s) else {
        panic!("tx handled")
    };
    assert_eq!(rs[0].effects, vec![Effect::Begin]);
}

#[test]
fn shipped_heuristics_and_events_serialise() {
    let h: Heuristics = serde_yaml_ng::from_str(include_str!("../heuristics/mysql.yaml")).unwrap();
    h.compile().unwrap();
    let json = serde_json::to_string(&h).unwrap();
    let back: Heuristics = serde_json::from_str(&json).unwrap();
    back.compile().unwrap();

    // Events from a real session serialise to JSON and back.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let ev = rt.block_on(async {
        let Harness {
            client, task, log, ..
        } = start(Opts::new(alpha()));
        let mut raw = Raw::new(client);
        let caps = cap::BASE | cap::DEPRECATE_EOF;
        let (_, last) = login(&mut raw, caps, "admin", "s3cret", Some("app")).await;
        assert_eq!(last[0], 0);
        raw.query1(caps, "SELECT LOAD_FILE('/etc/passwd')").await;
        raw.command(&[0x01]).await;
        finish_parts(raw.s, task, log).await.1
    });
    for e in &ev {
        let j = serde_json::to_string(e).unwrap();
        let back: MyEvent = serde_json::from_str(&j).unwrap();
        assert_eq!(&back, e);
    }
    assert!(
        ev.iter()
            .any(|e| matches!(e.kind, MyEventKind::Miss { .. }))
    );
}
