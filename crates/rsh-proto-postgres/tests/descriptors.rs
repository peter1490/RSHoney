//! Persona and descriptor validation, serialisation of events, and the responder used
//! directly (without the wire).

mod common;

use std::collections::BTreeMap;

use common::*;
use rsh_base::ConnInfo;
use rsh_proto_postgres::{
    Answer, Heuristics, PgEvent, PgEventKind, PgPersona, QueryPath, QueryRequest, QueryResponder,
    RecordedResponder, SessionState, Statement, sqltok,
};

fn persona_yaml_with(edit: impl Fn(&mut serde_yaml_ng::Value)) -> Result<PgPersona, String> {
    let mut v: serde_yaml_ng::Value = serde_yaml_ng::from_str(&fixture("pg-alpha")).unwrap();
    edit(&mut v);
    let p: PgPersona = serde_yaml_ng::from_value(v).map_err(|e| e.to_string())?;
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

fn y(s: &str) -> serde_yaml_ng::Value {
    serde_yaml_ng::from_str(s).unwrap()
}

#[test]
fn both_personas_validate_and_round_trip() {
    for p in [alpha(), beta()] {
        let json = serde_json::to_string(&p).unwrap();
        let back: PgPersona = serde_json::from_str(&json).unwrap();
        assert_eq!(back, p);
        back.validate().unwrap();
    }
}

#[test]
fn persona_validation_rejects_bad_references() {
    type Edit = Box<dyn Fn(&mut serde_yaml_ng::Value)>;
    let cases: Vec<(Edit, &str)> = vec![
        (Box::new(|v| set(v, &["errors", "miss"], y("null"))), "miss"),
        (
            Box::new(|v| {
                set(
                    v,
                    &["limits", "oversized"],
                    y("{ action: error, error: nope }"),
                )
            }),
            "nope",
        ),
        (
            Box::new(|v| {
                set(
                    v,
                    &["errors", "miss", "fields"],
                    y("[[M, \"{unknown_thing}\"]]"),
                )
            }),
            "unknown",
        ),
        (
            Box::new(|v| set(v, &["auth", "scram", "salt_seed"], y("\"00\""))),
            "16 bytes",
        ),
        (
            Box::new(|v| set(v, &["auth", "scram", "iterations"], y("1000000"))),
            "iterations",
        ),
        (
            Box::new(|v| {
                set(
                    v,
                    &["auth", "scram", "mechanisms_plain"],
                    y("[SCRAM-SHA-256-PLUS]"),
                )
            }),
            "PLUS",
        ),
        (
            Box::new(|v| {
                set(
                    v,
                    &["auth", "rules"],
                    y("[{ connection: any, method: reject, error: missing_key }]"),
                )
            }),
            "missing_key",
        ),
        (Box::new(|v| set(v, &["surprise"], y("1"))), "unknown field"),
        (
            Box::new(|v| {
                set(
                    v,
                    &["startup", "backend_key"],
                    y("{ pid_min: 5, pid_max: 1, secret_len: 4 }"),
                )
            }),
            "pid range",
        ),
    ];
    for (edit, needle) in cases {
        let e = persona_yaml_with(edit).unwrap_err();
        assert!(e.contains(needle), "expected `{needle}` in `{e}`");
    }
}

fn descriptor_with(exchanges: &str) -> Result<RecordedResponder, String> {
    let text = format!(
        "format: rsh-pg-exchanges/1\ndefault_param_type: 25\nsession: {{ set_tag: SET, reset_tag: RESET, show: {{ type_oid: 25, type_size: -1, tag: SHOW }}, transactions: [], commit_in_failed_tag: ROLLBACK }}\nexchanges:\n{exchanges}"
    );
    RecordedResponder::from_yaml(&text).map_err(|e| format!("{e:?}"))
}

#[test]
fn descriptor_validation() {
    assert!(descriptor_with("  - { id: a, match: { exact: x }, results: [{ tag: T }] }").is_ok());
    let bad = [
        (
            "  - { id: a, match: { exact: x }, results: [{ tag: T }] }\n  - { id: a, match: { exact: y }, results: [{ tag: T }] }",
            "duplicate",
        ),
        (
            "  - { id: a, match: { exact: x }, results: [{ rows: [[\"1\"]], tag: T }] }",
            "columns",
        ),
        (
            "  - { id: a, match: { exact: x }, results: [{ columns: [{ name: c, type_oid: 23, type_size: 4 }], rows: [[\"1\", \"2\"]], tag: T }] }",
            "cell count",
        ),
        (
            "  - { id: a, match: { pattern: \"(\" }, results: [{ tag: T }] }",
            "exchanges[0]",
        ),
        (
            "  - { id: a, match: { exact: x }, results: [{ tag: \"{nope.var}\" }] }",
            "nope.var",
        ),
        (
            "  - { id: a, match: { exact: x }, results: [{ }] }",
            "needs a tag",
        ),
        (
            "  - { id: a, match: { exact: x }, results: [{ tag: T, extra: 1 }] }",
            "extra",
        ),
    ];
    for (ex, needle) in bad {
        let e = descriptor_with(ex)
            .err()
            .unwrap_or_else(|| panic!("accepted: {ex}"));
        assert!(e.contains(needle), "expected `{needle}` in `{e}`");
    }
}

fn ask(r: &RecordedResponder, sql: &str, session: &SessionState) -> Answer {
    let d = &sqltok::Dialect::POSTGRES;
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
        path: QueryPath::Simple,
        statement: &st,
        whole_query: false,
        params: None,
        session,
        facts: &facts,
        now: std::time::UNIX_EPOCH,
        utc_offset_minutes: 0,
        pid: 1,
    };
    futures::executor::block_on(r.respond(&req))
}

#[test]
fn matching_precedence_and_conditions() {
    let r = descriptor_with(
        "  - { id: prefix, match: { prefix: \"select a\" }, results: [{ tag: P }] }
  - { id: literals, match: { normalized_literals: \"select a from t where x = ?\" }, results: [{ tag: L }] }
  - { id: norm, match: { normalized: \"select a from t where x = 1\" }, results: [{ tag: N }] }
  - { id: exact, match: { exact: \"SELECT a FROM t WHERE x = 1\" }, results: [{ tag: E }] }
  - { id: only-db, match: { exact: \"q\" }, when: { database: [other] }, results: [{ tag: D }] }
  - { id: pattern, match: { pattern: \"^select (\\\\w+) from u$\" }, results: [{ tag: \"X {match.1}\" }] }",
    )
    .unwrap();
    let s = SessionState {
        database: "appdb".into(),
        ..SessionState::default()
    };
    let src = |a: Answer| match a {
        Answer::Results(rs) => rs[0].source.clone(),
        Answer::Miss => "miss".into(),
    };
    assert_eq!(src(ask(&r, "SELECT a FROM t WHERE x = 1", &s)), "exact");
    assert_eq!(src(ask(&r, "select  a from t where X = 1", &s)), "norm");
    assert_eq!(src(ask(&r, "select a from t where x = 2", &s)), "literals");
    assert_eq!(src(ask(&r, "select a, b from t", &s)), "prefix");
    assert_eq!(src(ask(&r, "select zz from u", &s)), "pattern");
    assert_eq!(src(ask(&r, "q", &s)), "miss");
    let other = SessionState {
        database: "other".into(),
        ..SessionState::default()
    };
    assert_eq!(src(ask(&r, "q", &other)), "only-db");
}

#[test]
fn shipped_heuristics_and_events_serialise() {
    let h: Heuristics =
        serde_yaml_ng::from_str(include_str!("../heuristics/postgres.yaml")).unwrap();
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
        let mut h = start(Opts::new(alpha()));
        login_clear(&mut h, "appdb").await;
        send(&mut h.client, &query("select pg_read_file('/etc/passwd')")).await;
        until_ready(&mut h.client).await;
        finish(h).await.1
    });
    for e in &ev {
        let j = serde_json::to_string(e).unwrap();
        let back: PgEvent = serde_json::from_str(&j).unwrap();
        assert_eq!(&back, e);
    }
    assert!(
        ev.iter()
            .any(|e| matches!(e.kind, PgEventKind::Miss { .. }))
    );
}
