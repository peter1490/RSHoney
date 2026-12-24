//! The persona and descriptor options a real server's behaviour needed, one by one, on the
//! captured Babelfish persona.

mod common;

use std::sync::Arc;

use common::*;
use rsh_base::AuthDecision;
use rsh_proto_tds::codec::packet::{frame, ptype};
use rsh_proto_tds::codec::prelogin::encrypt;
use rsh_proto_tds::codec::request::{ProcRef, RpcParam, encode_rpc_call};
use rsh_proto_tds::codec::token::Token;
use rsh_proto_tds::codec::types::{RawValue, TypeInfo, code};
use rsh_proto_tds::codec::ucs2;
use rsh_proto_tds::{ExchangeDescriptor, RecordedResponder, TdsEventKind, TdsPersona, TdsServices};

const V74: u32 = 0x7400_0004;
const COLL: [u8; 5] = [0x09, 0x04, 0xd0, 0x00, 0x34];

fn text(name: &str) -> String {
    std::fs::read_to_string(format!(
        "{}/tests/fixtures/captured-babelfish-5.4.0/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .expect("fixture readable")
}

fn babelfish() -> TdsPersona {
    TdsPersona::from_yaml(&text("persona.yaml")).expect("persona loads")
}

fn captured_services() -> (TdsServices, Arc<rsh_proto_tds::EventLog>) {
    let (s, log) = services();
    let responder = RecordedResponder::from_yaml(&text("exchanges.yaml")).expect("exchanges load");
    (s.with_responder(Arc::new(responder)), log)
}

fn nvarchar(value: &str) -> RpcParam {
    RpcParam {
        name: String::new(),
        status: 0,
        type_info: TypeInfo::ShortLen {
            ty: code::NVARCHAR,
            len: 8000,
            collation: Some(COLL),
        },
        value: RawValue::new(ucs2::encode(value)),
    }
}

fn int4(value: i32) -> RpcParam {
    RpcParam {
        name: String::new(),
        status: 0,
        type_info: TypeInfo::ByteLen {
            ty: code::INTN,
            len: 4,
        },
        value: RawValue::new(value.to_le_bytes().to_vec()),
    }
}

/// One call in a request with an empty `ALL_HEADERS`.
fn call(id: u16, params: &[RpcParam]) -> Vec<u8> {
    let mut out = rsh_proto_tds::codec::request::encode_sql_batch(Some(&[]), "");
    out.extend(encode_rpc_call(&ProcRef::Id { id }, 0, params).expect("encodes"));
    out
}

fn error_number(tokens: &[Token]) -> Option<i64> {
    tokens.iter().find_map(|t| match t {
        Token::Error(m) => Some(i64::from(m.number)),
        _ => None,
    })
}

fn error_message(tokens: &[Token]) -> String {
    tokens
        .iter()
        .find_map(|t| match t {
            Token::Error(m) => Some(m.message.clone()),
            _ => None,
        })
        .unwrap_or_default()
}

#[tokio::test(start_paused = true)]
async fn a_swallowed_connection_says_nothing_more_and_still_records_the_login() {
    let (s, log) = captured_services();
    let (mut c, h) = spawn(Arc::new(babelfish()), s);
    // A batch before the pre-login: the reference never says anything again.
    c.send(ptype::SQL_BATCH, b"x").await;
    c.send(ptype::PRELOGIN, &prelogin_payload(encrypt::NOT_SUP, false))
        .await;
    c.send(ptype::LOGIN7, &login_as("sa", "alpha-pass", "").encode())
        .await;
    c.close().await;
    assert!(c.read().await.is_none(), "nothing is sent");
    let summary = h.await.unwrap().unwrap();
    assert!(!summary.authenticated);
    let recorded = kinds(&log).into_iter().any(|k| {
        matches!(k, TdsEventKind::Credential { decision: AuthDecision::Reject, credential }
            if credential.username.as_deref() == Some("sa"))
    });
    assert!(recorded, "the credential is kept, undecided as a rejection");
}

#[tokio::test(start_paused = true)]
async fn close_on_next_waits_for_one_more_message() {
    let (s, _) = captured_services();
    let (mut c, h) = spawn(Arc::new(babelfish()), s);
    c.prelogin(encrypt::NOT_SUP).await;
    c.send(0x55, b"hello").await;
    // Still open after the odd packet …
    let waited = tokio::time::timeout(std::time::Duration::from_secs(5), c.read()).await;
    assert!(waited.is_err(), "nothing yet");
    // … and gone at the next message.
    c.send(ptype::LOGIN7, &login_as("sa", "alpha-pass", "").encode())
        .await;
    assert!(c.expect_closed().await);
    assert!(!h.await.unwrap().unwrap().authenticated);
}

#[tokio::test]
async fn prepared_statements_have_handles_and_a_bound() {
    let mut p = babelfish();
    p.session
        .prepared
        .as_mut()
        .expect("configured")
        .max_statements = 2;
    let (s, _) = captured_services();
    let (mut c, _h) = spawn(Arc::new(p), s);
    logged_in(&mut c, "sa", "alpha-pass").await;
    for n in 1..=3 {
        let prepare = call(
            11,
            &[
                int4(0),
                nvarchar("@p1 int"),
                // A statement the descriptor can answer, so that preparing it succeeds.
                nvarchar(&format!("SELECT 5{n}")),
                int4(1),
            ],
        );
        c.send(ptype::RPC, &prepare).await;
        c.expect().await;
    }
    // A statement that fails to prepare gets no handle and takes none.
    let failing = call(
        11,
        &[
            int4(0),
            nvarchar("@p1 int"),
            nvarchar("SELECT * FROM nope_options"),
            int4(1),
        ],
    );
    c.send(ptype::RPC, &failing).await;
    let t = c.expect().await.tokens(V74);
    assert!(error_number(&t).is_some(), "{t:?}");
    c.send(ptype::RPC, &call(12, &[int4(4), int4(5)])).await;
    let t = c.expect().await.tokens(V74);
    assert_eq!(error_message(&t), "Prepared statement not found: 4");
    // The first handle was forgotten to keep two; the third is known.
    c.send(ptype::RPC, &call(12, &[int4(1), int4(5)])).await;
    let t = c.expect().await.tokens(V74);
    assert_eq!(error_number(&t), Some(8179));
    assert_eq!(error_message(&t), "Prepared statement not found: 1");
    c.send(ptype::RPC, &call(12, &[int4(3), int4(5)])).await;
    let t = c.expect().await.tokens(V74);
    assert_ne!(error_number(&t), Some(8179));
    // After `sp_unprepare` the handle is gone.
    c.send(ptype::RPC, &call(15, &[int4(3)])).await;
    c.expect().await;
    c.send(ptype::RPC, &call(12, &[int4(3), int4(5)])).await;
    let t = c.expect().await.tokens(V74);
    assert_eq!(error_message(&t), "Prepared statement not found: 3");
}

#[tokio::test]
async fn a_parameter_of_no_known_type_is_named() {
    let (s, _) = captured_services();
    let (mut c, _h) = spawn(Arc::new(babelfish()), s);
    logged_in(&mut c, "sa", "alpha-pass").await;
    let mut payload = call(10, &[nvarchar("SELECT 1")]);
    // A second parameter `@z` of data type 0x83.
    payload.extend([2, b'@', 0, b'z', 0, 0, 0x83, 1, 2, 3]);
    c.send(ptype::RPC, &payload).await;
    let t = c.expect().await.tokens(V74);
    assert_eq!(error_number(&t), Some(8009));
    let message = error_message(&t);
    assert!(
        message.ends_with("Parameter 2 (\"@z\"): Data type 0x83 is unknown."),
        "{message}"
    );
}

const BOUND: &str = r#"
note: "UNVERIFIED — a descriptor for this test"
exchanges:
  - name: anywhere
    match: { batch: { normalized: "select where" } }
    response: [ { error: { number: 1, state: 1, class: 16, message: "anywhere", server: "s", procedure: "", line: 1 } } ]
  - name: in-appdb
    database: appdb
    match: { batch: { normalized: "select where" } }
    response: [ { error: { number: 2, state: 1, class: 16, message: "appdb", server: "s", procedure: "", line: 1 } } ]
  - name: modern
    min_tds_version: 0x75000000
    match: { batch: { normalized: "select new" } }
    response: [ { error: { number: 3, state: 1, class: 16, message: "new", server: "s", procedure: "", line: 1 } } ]
  - name: who
    match: { batch: { pattern: "^SELECT \\* FROM ([A-Z]+)$" } }
    response: [ { error: { number: 4, state: 1, class: 16, message: "{match1}/{match1_lower}", server: "s", procedure: "", line: 1 } } ]
"#;

#[tokio::test]
async fn exchanges_can_depend_on_database_and_version_and_name_what_was_asked() {
    let desc: ExchangeDescriptor = rsh_proto_tds_yaml(BOUND);
    let (s, _) = services();
    let s = s.with_responder(Arc::new(RecordedResponder::new(desc).expect("loads")));
    let mut p = persona("alpha");
    p.login.databases = vec!["alphadb".into(), "appdb".into()];
    let (mut c, _h) = spawn(Arc::new(p), s);
    logged_in(&mut c, "sa", "alpha-pass").await;
    let ask = async |c: &mut Client<_>, sql: &str| {
        let t = c.batch(sql).await.tokens(V74);
        (error_number(&t).unwrap_or_default(), error_message(&t))
    };
    assert_eq!(ask(&mut c, "select where").await.0, 1);
    c.batch("use appdb").await;
    assert_eq!(ask(&mut c, "select where").await.0, 2);
    // A 7.4 client is older than the bound: the statement is unknown to it.
    assert_ne!(ask(&mut c, "select new").await.0, 3);
    assert_eq!(
        ask(&mut c, "select * from Widgets").await,
        (4, "WIDGETS/widgets".to_owned())
    );
}

fn rsh_proto_tds_yaml(text: &str) -> ExchangeDescriptor {
    serde_yaml_ng::with::singleton_map_recursive::deserialize(
        serde_yaml_ng::Deserializer::from_str(text),
    )
    .expect("descriptor parses")
}

#[test]
fn contradictory_options_do_not_load() {
    let good = text("persona.yaml");
    for (from, to, path) in [
        (
            "otherwise: { answer: 2, mode: none }",
            "otherwise: { answer: 2, mode: none, reply: false }",
            "encryption.otherwise",
        ),
        (
            "on_repeat: { close: true }",
            "on_repeat: { close: true, then: swallow }",
            "prelogin.on_repeat",
        ),
        (
            "multiple_of: 4 }",
            "multiple_of: 0 }",
            "login.packet_size.multiple_of",
        ),
        (
            "transaction_ids: { first: 10, step: 2 }",
            "transaction_ids: { first: 0, step: 2 }",
            "session.transaction_ids",
        ),
        (
            "max_statements: 64",
            "max_statements: 0",
            "session.prepared.max_statements",
        ),
        (
            "          - env_change: { type: 4, new: \"{packet_size}\", old: \"4096\" }",
            "          - when: { if: language_requested, tokens: [] }",
            "login.success",
        ),
    ] {
        assert!(good.contains(from), "the persona holds {from:?}");
        let error = TdsPersona::from_yaml(&good.replace(from, to)).expect_err("does not load");
        assert!(error.path.starts_with(path), "{path}: {error}");
    }
}

#[test]
fn the_captured_variants_differ_from_the_plain_persona_only_in_encryption() {
    let plain = babelfish();
    for name in ["persona-tls.yaml", "persona-tls-required.yaml"] {
        let mut variant = TdsPersona::from_yaml(&text(name)).expect("variant loads");
        assert_ne!(variant.encryption, plain.encryption, "{name}");
        variant.encryption = plain.encryption.clone();
        assert_eq!(variant, plain, "{name}");
    }
}

/// A packet with a length above the negotiated size ends the connection at once.
#[tokio::test]
async fn the_packet_size_limits_what_is_read() {
    let (s, _) = captured_services();
    let (mut c, h) = spawn(Arc::new(babelfish()), s);
    logged_in(&mut c, "sa", "alpha-pass").await;
    let (mut header, _) = frame(ptype::SQL_BATCH, 0, &[0; 8], 4096, 0, 1);
    header[2..4].copy_from_slice(&4097u16.to_be_bytes());
    c.send_raw(&header).await;
    assert!(c.expect_closed().await);
    h.await.unwrap().unwrap();
}
