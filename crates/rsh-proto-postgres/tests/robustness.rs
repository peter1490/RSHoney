//! Property tests: arbitrary bytes before authentication, arbitrary message sequences after
//! it, and the codec, tokenizer, classifier and SCRAM parsers on arbitrary input. The
//! properties: no panic, bounded buffering, and every connection ends.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use proptest::prelude::*;
use rsh_base::{ConnInfo, Env, TestEnv};
use rsh_proto_postgres::{
    EventLog, PgPersona, PgServices, PgSummary, codec, scram, serve_connection, sqltok,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Runs one connection on a paused-time runtime: writes `input` (after an optional login
/// prefix), closes the client side and returns the summary.
fn run(persona: PgPersona, login: bool, input: Vec<u8>) -> PgSummary {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    rt.block_on(async move {
        let (client, server) = tokio::io::duplex(1 << 16);
        let services = PgServices::new(Arc::new(responder()))
            .with_observer(Arc::new(EventLog::new(64)))
            .with_auth_policy(Arc::new(default_honey()));
        let env: Arc<dyn Env> = Arc::new(TestEnv::new(1_767_225_600, 5));
        let task = tokio::spawn(serve_connection(
            server,
            ConnInfo::for_test(),
            Arc::new(persona),
            Arc::new(services),
            env,
        ));
        let mut bytes = Vec::new();
        if login {
            bytes.extend(startup(&[("user", "clearuser"), ("database", "appdb")]));
            bytes.extend(password("clearpw"));
        }
        bytes.extend(input);
        // Read concurrently so the server never blocks on a full pipe.
        let (mut rd, mut wr) = tokio::io::split(client);
        let reader = tokio::spawn(async move {
            let mut sink = Vec::new();
            let _ = rd.read_to_end(&mut sink).await;
        });
        let _ = wr.write_all(&bytes).await;
        let _ = wr.shutdown().await;
        drop(wr);
        let s = tokio::time::timeout(Duration::from_secs(4 * 3600), task)
            .await
            .expect("connection ends")
            .expect("no panic")
            .expect("valid persona");
        let _ = reader.await;
        s
    })
}

fn frontend_message() -> impl Strategy<Value = Vec<u8>> {
    let statements = prop::sample::select(vec![
        "SELECT 1",
        "select version()",
        "BEGIN",
        "COMMIT",
        "rollback",
        "select 'still here'",
        "SET application_name = 'x'",
        "show DateStyle",
        "reset all",
        "COPY loot FROM STDIN",
        "COPY accounts TO STDOUT",
        "select n from series",
        "select id from accounts where name = $1",
        "select blob from files",
        "select amount from ledger",
        "select addr from peers",
        "select 1; select 2",
        "SELECT * FROM vault",
        "drop table x; create table readme (m text)",
        "",
        ";",
        "select 'unterminated",
        "/* open comment",
        "select $$a",
    ]);
    let text = prop_oneof![
        statements.prop_map(str::to_owned),
        "[ -~]{0,64}".prop_map(|s: String| s),
    ];
    let name = prop::sample::select(vec!["", "a", "b"]);
    prop_oneof![
        text.clone().prop_map(|t| query(&t)),
        (name.clone(), text.clone()).prop_map(|(n, t)| parse(n, &t, &[])),
        (
            name.clone(),
            name.clone(),
            prop::collection::vec(
                prop::option::of(prop::collection::vec(any::<u8>(), 0..8)),
                0..3
            ),
            prop::collection::vec(0i16..2, 0..2)
        )
            .prop_map(|(p, s, vals, rf)| {
                let refs: Vec<Option<&[u8]>> = vals.iter().map(|v| v.as_deref()).collect();
                bind(p, s, &refs, &rf)
            }),
        (prop::sample::select(vec![b'S', b'P', b'X']), name.clone())
            .prop_map(|(k, n)| describe(k, n)),
        (name.clone(), -1i32..4).prop_map(|(n, m)| execute(n, m)),
        (prop::sample::select(vec![b'S', b'P']), name)
            .prop_map(|(k, n)| msg(b'C', &[&[k][..], &cstr(n)].concat())),
        Just(sync()),
        Just(msg(b'H', &[])),
        prop::collection::vec(any::<u8>(), 0..32).prop_map(|d| msg(b'd', &d)),
        Just(msg(b'c', &[])),
        Just(msg(b'f', &cstr("stop"))),
        (any::<u32>(), prop::collection::vec(any::<u8>(), 0..16)).prop_map(|(oid, a)| {
            let mut b = oid.to_be_bytes().to_vec();
            b.extend_from_slice(&[0, 0, 0, 1]);
            b.extend_from_slice(&u32::try_from(a.len()).unwrap().to_be_bytes());
            b.extend_from_slice(&a);
            b.extend_from_slice(&[0, 0]);
            msg(b'F', &b)
        }),
        // Arbitrary type byte and body (well framed).
        (any::<u8>(), prop::collection::vec(any::<u8>(), 0..24)).prop_map(|(t, b)| msg(t, &b)),
        // Arbitrary raw bytes (framing may be broken).
        prop::collection::vec(any::<u8>(), 0..16),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, ..ProptestConfig::default() })]

    #[test]
    fn arbitrary_bytes_before_auth(input in prop::collection::vec(any::<u8>(), 0..2048), beta_persona in any::<bool>()) {
        let persona = if beta_persona { beta() } else { alpha() };
        let s = run(persona, false, input);
        prop_assert!(s.peak_buffered <= 2 * 65536 + 16384, "peak {}", s.peak_buffered);
    }

    #[test]
    fn startup_like_prefixes(len in 0u32..20000, code in prop::sample::select(vec![196608u32, 80877103, 80877102, 80877104, 131072, 0]), tail in prop::collection::vec(any::<u8>(), 0..512)) {
        let mut input = len.to_be_bytes().to_vec();
        input.extend_from_slice(&code.to_be_bytes());
        input.extend(tail);
        run(alpha(), false, input);
    }

    #[test]
    fn arbitrary_message_sequences_after_auth(msgs in prop::collection::vec(frontend_message(), 0..40), beta_persona in any::<bool>()) {
        let persona = if beta_persona {
            // Beta needs MD5; use alpha's clear-text login with beta's limits instead.
            let mut p = alpha();
            let oversized = p.limits.oversized.clone();
            p.limits = beta().limits;
            p.limits.oversized = oversized;
            p
        } else {
            alpha()
        };
        let input: Vec<u8> = msgs.concat();
        let s = run(persona, true, input);
        prop_assert!(s.peak_buffered <= 2 * 1048576 + 65536, "peak {}", s.peak_buffered);
    }

    #[test]
    fn oauth_initial_response_parsing(token in "[^\u{1}]{0,64}", junk in prop::collection::vec(any::<u8>(), 0..128)) {
        let _ = codec::parse_oauth_initial(&junk);
        let message = format!("n,,\u{1}auth=Bearer {token}\u{1}host=db\u{1}\u{1}");
        let auth = format!("Bearer {token}");
        prop_assert_eq!(codec::parse_oauth_initial(message.as_bytes()), Some(auth.as_bytes()));
        // Cut anywhere, it is never read as a longer value.
        for end in 0..message.len() {
            let got = codec::parse_oauth_initial(&message.as_bytes()[..end]);
            prop_assert!(got.is_none_or(|v| v.len() <= auth.len()));
        }
    }

    #[test]
    fn codec_never_panics(tag in any::<u8>(), body in prop::collection::vec(any::<u8>(), 0..256)) {
        let _ = codec::parse_frontend(tag, &body, 16);
        let _ = codec::parse_startup(&body, 16);
        let _ = codec::parse_oauth_initial(&body);
        let _ = codec::parse_sasl_initial(&body);
    }

    #[test]
    fn scram_parsers_never_panic(body in prop::collection::vec(any::<u8>(), 0..256), text in "[ -~]{0,80}") {
        let _ = scram::parse_client_first(&body);
        let _ = scram::parse_client_first(text.as_bytes());
        let _ = scram::parse_client_final(&body);
        let _ = scram::parse_client_final(text.as_bytes());
        let _ = scram::md5_crackable("u", &[1, 2, 3, 4], &body);
    }

    #[test]
    fn tokenizer_and_classifier_never_panic(body in prop::collection::vec(any::<u8>(), 0..512), text in "[ -~\n]{0,200}") {
        let classifier = rsh_proto_postgres::default_classifier();
        for input in [&body[..], text.as_bytes()] {
            for d in [&sqltok::Dialect::POSTGRES, &sqltok::Dialect::MYSQL] {
                let t = sqltok::tokenize(input, d, 500);
                let spans = sqltok::split_statements(input, &t, d);
                for s in &spans {
                    prop_assert!(s.text.end <= input.len());
                    let toks = t.tokens.get(s.tokens.clone()).unwrap_or_default();
                    let n = sqltok::normalize(toks, d, false);
                    let _ = sqltok::normalize(toks, d, true);
                    let _ = classifier.classify(toks, &n, &Default::default());
                    let _ = classifier.embedded_binaries(toks);
                }
            }
        }
    }

    #[test]
    fn templates_never_panic(text in "[ -~]{0,64}") {
        let t = rsh_proto_postgres::template::Template(text);
        let _ = t.parts();
        let _ = t.render(&|n, _| Some(n.to_owned()));
    }

    #[test]
    fn type_conversions_never_panic(oid in prop::sample::select(vec![16u32, 17, 18, 19, 20, 21, 23, 25, 26, 114, 700, 701, 1042, 1043, 1082, 1114, 1184, 1700, 2950, 3802]), text in "[ -~]{0,40}", bin in prop::collection::vec(any::<u8>(), 0..24)) {
        let _ = rsh_proto_postgres::types::text_to_binary(oid, text.as_bytes());
        let _ = rsh_proto_postgres::types::param_display(&bin, true, oid);
        let _ = rsh_proto_postgres::types::param_display(&bin, false, oid);
    }
}

// -------------------------------------------------------------------------------------------
// The captured persona, which has the features on: parameter checks, transaction rules,
// cursors and server files.
// -------------------------------------------------------------------------------------------

/// The captured persona, letting every client in without a password.
fn captured_persona() -> PgPersona {
    let mut p: PgPersona = serde_yaml_ng::from_str(&captured("persona.yaml")).expect("persona");
    let trust = serde_yaml_ng::from_str("{ connection: any, method: trust }").expect("rule");
    p.auth.rules.insert(0, trust);
    p.validate().expect("persona validates");
    p
}

fn captured(name: &str) -> String {
    let dir = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/captured-postgres-18.7"
    );
    std::fs::read_to_string(format!("{dir}/{name}")).expect("fixture readable")
}

/// Runs statements on the captured persona: each as a `Query`, or parsed and executed.
fn run_captured(statements: Vec<(String, bool)>) -> PgSummary {
    static SHARED: std::sync::OnceLock<(PgPersona, Arc<rsh_proto_postgres::RecordedResponder>)> =
        std::sync::OnceLock::new();
    let (persona, answers) = SHARED.get_or_init(|| {
        let answers = rsh_proto_postgres::RecordedResponder::from_yaml(&captured("exchanges.yaml"))
            .expect("exchanges load");
        (captured_persona(), Arc::new(answers))
    });
    let mut input = startup(&[("user", "postgres"), ("database", "northwind")]);
    for (text, extended) in statements {
        if extended {
            input.extend(parse("", &text, &[]));
            input.extend(describe(b'S', ""));
            input.extend(bind("", "", &[], &[]));
            input.extend(execute("", 0));
            input.extend(sync());
        } else {
            input.extend(query(&text));
        }
    }
    input.extend(terminate());
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    let persona = persona.clone();
    let services = PgServices::new(answers.clone())
        .with_observer(Arc::new(EventLog::new(64)))
        .with_auth_policy(Arc::new(default_honey()));
    rt.block_on(async move {
        let (client, server) = tokio::io::duplex(1 << 16);
        let env: Arc<dyn Env> = Arc::new(TestEnv::new(1_767_225_600, 5));
        let task = tokio::spawn(serve_connection(
            server,
            ConnInfo::for_test(),
            Arc::new(persona),
            Arc::new(services),
            env,
        ));
        let (mut rd, mut wr) = tokio::io::split(client);
        let reader = tokio::spawn(async move {
            let mut sink = Vec::new();
            let _ = rd.read_to_end(&mut sink).await;
        });
        let _ = wr.write_all(&input).await;
        let _ = wr.shutdown().await;
        drop(wr);
        let s = tokio::time::timeout(Duration::from_secs(4 * 3600), task)
            .await
            .expect("connection ends")
            .expect("no panic")
            .expect("valid persona");
        let _ = reader.await;
        s
    })
}

/// Words and punctuation the parameter, transaction, cursor, lexical and file grammars read.
const PIECES: &[&str] = &[
    "SET",
    "SHOW",
    "RESET",
    "LOCAL",
    "SESSION",
    "TIME",
    "ZONE",
    "NAMES",
    "SCHEMA",
    "TO",
    "=",
    "DEFAULT",
    ",",
    ";",
    "(",
    ")",
    ".",
    "-",
    "+",
    "=-",
    "*",
    "$1",
    "'",
    "\"",
    "$$",
    "/*",
    "*/",
    "--",
    "\n",
    "E'",
    "U&'",
    "B'",
    "X'",
    "\\",
    "0x",
    "1e",
    "1.5",
    "0",
    "-1",
    "99999999999999999999",
    "'1MB'",
    "'168'",
    "'5:30'",
    "'a,b'",
    "'\"x\"'",
    "''",
    "work_mem",
    "timezone",
    "search_path",
    "DateStyle",
    "application_name",
    "tcp_keepalives_idle",
    "max_stack_depth",
    "temp_tablespaces",
    "wal_consistency_checking",
    "seed",
    "client_encoding",
    "timezone_abbreviations",
    "xx.y",
    "BEGIN",
    "START",
    "TRANSACTION",
    "ISOLATION",
    "LEVEL",
    "SERIALIZABLE",
    "READ",
    "ONLY",
    "WRITE",
    "NOT",
    "DEFERRABLE",
    "COMMIT",
    "ROLLBACK",
    "AND",
    "CHAIN",
    "NO",
    "PREPARED",
    "SAVEPOINT",
    "DECLARE",
    "CURSOR",
    "FOR",
    "SCROLL",
    "BINARY",
    "WITH",
    "HOLD",
    "FETCH",
    "MOVE",
    "CLOSE",
    "ALL",
    "NEXT",
    "PRIOR",
    "FIRST",
    "LAST",
    "ABSOLUTE",
    "RELATIVE",
    "FORWARD",
    "BACKWARD",
    "c",
    "SELECT",
    "FROM",
    "WHERE",
    "CURRENT",
    "OF",
    "ORDER",
    "BY",
    "UPDATE",
    "DELETE",
    "INSERT",
    "INTO",
    "VALUES",
    "COPY",
    "STDOUT",
    "STDIN",
    "CREATE",
    "DROP",
    "ALTER",
    "TABLE",
    "pg_cursors",
    "shipments",
    "nextval",
    "pg_read_file",
    "pg_read_binary_file",
    "pg_ls_dir",
    "lo_import",
    "'/etc/passwd'",
    "'../..'",
    "true",
    "AS",
    "::",
    "text",
];

fn piece() -> impl Strategy<Value = String> {
    prop_oneof![
        8 => prop::sample::select(PIECES).prop_map(str::to_owned),
        1 => "[ -~]{0,8}",
        1 => "\\PC{0,4}",
    ]
}

/// A statement that starts like one of the features, then any pieces.
fn feature_statement() -> impl Strategy<Value = (String, bool)> {
    let start = prop::sample::select(vec![
        "SET ",
        "SET work_mem = ",
        "SET timezone = ",
        "SET TIME ZONE ",
        "BEGIN ",
        "BEGIN READ ONLY; ",
        "START TRANSACTION ",
        "COMMIT ",
        "DECLARE c CURSOR FOR ",
        "DECLARE c SCROLL CURSOR WITH HOLD FOR SELECT * FROM shipments ",
        "FETCH ",
        "MOVE ",
        "UPDATE shipments SET carrier = 'x' WHERE CURRENT OF ",
        "SELECT * FROM pg_cursors ",
        "SELECT pg_read_file(",
        "SELECT pg_ls_dir(",
        "COPY ",
        "SHOW ",
        "RESET ",
        "SET search_path TO ",
        "SET seq_page_cost = ",
        "SELECT E'",
        "SELECT * FROM pg_cursors WHERE name = ",
        "DECLARE c CURSOR FOR SELECT * FROM ",
        "",
    ]);
    (
        start,
        prop::collection::vec(piece(), 0..10),
        any::<bool>(),
        any::<bool>(),
    )
        .prop_map(|(start, pieces, spaced, extended)| {
            let rest = pieces.join(if spaced { " " } else { "" });
            (format!("{start}{rest}").replace('\0', ""), extended)
        })
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 192, ..ProptestConfig::default() })]

    #[test]
    fn feature_statements_never_panic(statements in prop::collection::vec(feature_statement(), 1..12)) {
        let s = run_captured(statements);
        prop_assert!(s.peak_buffered <= 2 * 1_048_576 + 65536, "peak {}", s.peak_buffered);
    }
}
