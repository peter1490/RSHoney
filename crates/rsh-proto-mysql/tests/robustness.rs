//! Property tests: arbitrary bytes before authentication, arbitrary command sequences after
//! it (plain and compressed), and the codec, password parsers, tokenizer, classifier and
//! templates on arbitrary input. The properties: no panic, bounded buffering, and every
//! connection ends.

mod common;

use std::io::Write as _;
use std::sync::Arc;
use std::time::Duration;

use common::*;
use proptest::prelude::*;
use rsh_base::{ConnInfo, Env, TestEnv};
use rsh_proto_mysql::{
    EventLog, MyPersona, MyServices, MySummary, auth, codec, serve_connection, sqltok,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// How the commands after the login are framed.
#[derive(Clone, Copy, Debug)]
enum Framing {
    Plain,
    /// Compressed protocol; `true` deflates the frames, `false` sends them stored.
    Compressed(bool),
}

/// The handshake response of the honey account with an empty password, for each persona's
/// plugin, so the login needs no answer to the scramble.
fn login_prefix(beta_persona: bool, framing: Framing, query_attrs: bool) -> Vec<u8> {
    let mut caps = cap::BASE | cap::MULTI_STATEMENTS | cap::DEPRECATE_EOF;
    if query_attrs {
        caps |= cap::QUERY_ATTRIBUTES;
    }
    if matches!(framing, Framing::Compressed(_)) {
        caps |= cap::COMPRESS;
    }
    let hello = handshake_response(&Hello {
        caps,
        user: "nopw",
        auth: Vec::new(),
        db: None,
        plugin: Some(if beta_persona {
            "mysql_native_password"
        } else {
            "caching_sha2_password"
        }),
        attrs: vec![("_client_name", "proptest")],
    });
    let mut out = Vec::new();
    let mut seq = 1;
    codec::frame(&mut out, &mut seq, &hello);
    out
}

/// One command packet (sequence 0), framed for the session.
fn command_bytes(payload: &[u8], framing: Framing) -> Vec<u8> {
    let mut packet = Vec::new();
    let mut seq = 0;
    codec::frame(&mut packet, &mut seq, payload);
    match framing {
        Framing::Plain => packet,
        Framing::Compressed(deflate) => {
            let (body, ulen) = if deflate {
                let mut e =
                    flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
                e.write_all(&packet).unwrap();
                (e.finish().unwrap(), packet.len())
            } else {
                (packet, 0)
            };
            let mut out = Vec::new();
            out.extend_from_slice(&u32::try_from(body.len()).unwrap().to_le_bytes()[..3]);
            out.push(0);
            out.extend_from_slice(&u32::try_from(ulen).unwrap().to_le_bytes()[..3]);
            out.extend_from_slice(&body);
            out
        }
    }
}

fn captured() -> MyPersona {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/captured-mysql-8.4.13/persona.yaml"
    );
    let p: MyPersona =
        serde_yaml_ng::from_str(&std::fs::read_to_string(path).expect("persona readable"))
            .expect("persona parses");
    p.validate().expect("persona valid");
    p
}

/// Runs one connection on a paused-time runtime: writes `input`, closes the client side
/// and returns the summary.
fn run(persona: MyPersona, input: Vec<u8>) -> MySummary {
    run_logged(persona, input).0
}

fn run_logged(persona: MyPersona, input: Vec<u8>) -> (MySummary, Vec<rsh_proto_mysql::MyEvent>) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    rt.block_on(async move {
        let (client, server) = tokio::io::duplex(1 << 16);
        let log = EventLog::new(256);
        let services = MyServices::new(Arc::new(responder()))
            .with_observer(Arc::new(log.clone()))
            .with_auth_policy(Arc::new(default_honey()));
        let env: Arc<dyn Env> = Arc::new(TestEnv::new(1_767_225_600, 5));
        let task = tokio::spawn(serve_connection(
            server,
            ConnInfo::for_test(),
            Arc::new(persona),
            Arc::new(services),
            env,
        ));
        // Read concurrently so the server never blocks on a full pipe.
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
        (s, log.events())
    })
}

fn command() -> impl Strategy<Value = Vec<u8>> {
    let statements = prop::sample::select(vec![
        "SELECT 1",
        "select version()",
        "BEGIN",
        "COMMIT",
        "rollback",
        "SET autocommit = 0",
        "SET @a := 1, SESSION sql_mode = DEFAULT",
        "SET NAMES utf8mb4",
        "USE shop",
        "USE nowhere",
        "SELECT @@version, @@wait_timeout",
        "SELECT @@nonexistent",
        "SHOW VARIABLES LIKE 'ver%'",
        "SHOW DATABASES",
        "LOAD DATA LOCAL INFILE '/etc/passwd' INTO TABLE t",
        "SELECT LOAD_FILE('/etc/passwd')",
        "SELECT name, balance, created FROM app.users WHERE id = ?",
        "SELECT name, balance, created FROM app.users WHERE id = 9",
        "CALL app.report()",
        "SELECT SLEEP(5)",
        "select 1; select 2",
        "DROP TABLE app.users",
        "",
        ";",
        "select 'unterminated",
        "/* open comment",
        "select `quoted",
        "SELECT ?, ?, ?",
    ]);
    let text = prop_oneof![
        statements.prop_map(str::to_owned),
        "[ -~]{0,64}".prop_map(|s: String| s),
    ];
    let id = 0u32..4;
    let with = |code: u8, body: &[u8]| [&[code][..], body].concat();
    prop_oneof![
        text.clone().prop_map(move |t| with(0x03, t.as_bytes())),
        text.clone().prop_map(move |t| with(0x16, t.as_bytes())),
        prop::sample::select(vec!["app", "shop", "nowhere", ""])
            .prop_map(move |d| with(0x02, d.as_bytes())),
        prop::sample::select(vec!["users\0", "users\0%", "x", ""])
            .prop_map(move |t| with(0x04, t.as_bytes())),
        prop::sample::select(vec![0x09u8, 0x0e, 0x0a, 0x0d, 0x1f, 0x00, 0x08])
            .prop_map(|c| vec![c]),
        any::<u32>().prop_map(move |k| with(0x0c, &k.to_le_bytes())),
        any::<u16>().prop_map(move |o| with(0x1b, &o.to_le_bytes())),
        (
            id.clone(),
            any::<u8>(),
            prop::collection::vec(any::<u8>(), 0..40)
        )
            .prop_map(move |(i, flags, tail)| {
                let mut b = i.to_le_bytes().to_vec();
                b.push(flags);
                b.extend_from_slice(&1u32.to_le_bytes());
                b.extend(tail);
                with(0x17, &b)
            }),
        (
            id.clone(),
            0u16..3,
            prop::collection::vec(any::<u8>(), 0..200)
        )
            .prop_map(move |(i, p, d)| {
                let mut b = i.to_le_bytes().to_vec();
                b.extend_from_slice(&p.to_le_bytes());
                b.extend(d);
                with(0x18, &b)
            }),
        (prop::sample::select(vec![0x19u8, 0x1a]), id.clone())
            .prop_map(move |(c, i)| with(c, &i.to_le_bytes())),
        (id, any::<u32>()).prop_map(move |(i, n)| {
            let mut b = i.to_le_bytes().to_vec();
            b.extend_from_slice(&n.to_le_bytes());
            with(0x1c, &b)
        }),
        prop::collection::vec(any::<u8>(), 0..48).prop_map(move |b| with(0x11, &b)),
        // Arbitrary command byte and body (well framed).
        (any::<u8>(), prop::collection::vec(any::<u8>(), 0..24))
            .prop_map(move |(c, b)| with(c, &b)),
    ]
}

/// A command, or (rarely) raw bytes that break the framing.
fn item() -> impl Strategy<Value = (bool, Vec<u8>)> {
    prop_oneof![
        12 => command().prop_map(|c| (true, c)),
        1 => prop::collection::vec(any::<u8>(), 0..16).prop_map(|b| (false, b)),
    ]
}

fn framing() -> impl Strategy<Value = Framing> {
    prop_oneof![
        3 => Just(Framing::Plain),
        1 => any::<bool>().prop_map(Framing::Compressed),
    ]
}

fn session_input(
    beta_persona: bool,
    framing: Framing,
    query_attrs: bool,
    items: &[(bool, Vec<u8>)],
) -> Vec<u8> {
    let mut input = login_prefix(beta_persona, framing, query_attrs);
    for (framed, bytes) in items {
        if *framed {
            // With query attributes, COM_QUERY carries a parameter count (0) and a
            // parameter-set count (1) before the text.
            let bytes = match bytes.split_first() {
                Some((0x03, text)) if query_attrs => [&[0x03, 0, 1][..], text].concat(),
                _ => bytes.clone(),
            };
            input.extend(command_bytes(&bytes, framing));
        } else {
            input.extend_from_slice(bytes);
        }
    }
    input
}

#[test]
fn blind_login_reaches_the_command_phase() {
    for (beta_persona, framing, query_attrs) in [
        (false, Framing::Plain, false),
        (false, Framing::Plain, true),
        (true, Framing::Plain, false),
        (false, Framing::Compressed(false), true),
        (false, Framing::Compressed(true), false),
    ] {
        let persona = if beta_persona { beta() } else { alpha() };
        let items = vec![
            (true, b"\x03SELECT 1".to_vec()),
            (true, b"\x03SELECT 1".to_vec()),
            (true, vec![0x01]),
        ];
        let (s, ev) = run_logged(
            persona,
            session_input(beta_persona, framing, query_attrs, &items),
        );
        let kinds: Vec<_> = ev.iter().map(|e| format!("{:?}", e.kind)).collect();
        assert_eq!(s.statements, 2, "{framing:?} {kinds:#?}");
        assert_eq!(s.authenticated_as.as_deref(), Some("nopw"), "{framing:?}");
        assert_eq!(s.statements, 2, "{framing:?}");
        assert_eq!(
            s.end_reason,
            rsh_proto_mysql::EndReason::Quit,
            "{framing:?}"
        );
    }
}

#[test]
fn blind_login_reaches_the_command_phase_with_the_captured_persona() {
    for framing in [Framing::Plain, Framing::Compressed(true)] {
        let items = vec![
            (true, b"\x03SELECT 1".to_vec()),
            (true, vec![0x0e]),
            (true, vec![0x01]),
        ];
        let s = run(captured(), session_input(false, framing, true, &items));
        assert_eq!(s.authenticated_as.as_deref(), Some("nopw"), "{framing:?}");
        assert_eq!(s.statements, 1, "{framing:?}");
        assert_eq!(
            s.end_reason,
            rsh_proto_mysql::EndReason::Quit,
            "{framing:?}"
        );
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, ..ProptestConfig::default() })]

    #[test]
    fn arbitrary_bytes_before_auth(input in prop::collection::vec(any::<u8>(), 0..2048), beta_persona in any::<bool>()) {
        let persona = if beta_persona { beta() } else { alpha() };
        let s = run(persona, input);
        prop_assert!(s.peak_buffered <= 2 * 1_048_576 + 65_536, "peak {}", s.peak_buffered);
        prop_assert!(s.authenticated_as.is_none());
    }

    #[test]
    fn packet_like_prefixes(len in 0u32..0x0100_0000, seq in any::<u8>(), tail in prop::collection::vec(any::<u8>(), 0..512)) {
        let mut input = len.to_le_bytes()[..3].to_vec();
        input.push(seq);
        input.extend(tail);
        run(alpha(), input);
    }

    #[test]
    fn hello_like_responses(caps in any::<u32>(), max in any::<u32>(), charset in any::<u8>(), tail in prop::collection::vec(any::<u8>(), 0..300), beta_persona in any::<bool>()) {
        let mut hello = caps.to_le_bytes().to_vec();
        hello.extend_from_slice(&max.to_le_bytes());
        hello.push(charset);
        hello.extend_from_slice(&[0; 23]);
        hello.extend(tail);
        let mut input = Vec::new();
        let mut seq = 1;
        codec::frame(&mut input, &mut seq, &hello);
        let persona = if beta_persona { beta() } else { alpha() };
        run(persona, input);
    }

    #[test]
    fn arbitrary_command_sequences_after_auth(items in prop::collection::vec(item(), 0..40), beta_persona in any::<bool>(), framing in framing(), query_attrs in any::<bool>()) {
        // Beta does not offer compression.
        let framing = if beta_persona { Framing::Plain } else { framing };
        let persona = if beta_persona { beta() } else { alpha() };
        let s = run(persona, session_input(beta_persona, framing, query_attrs, &items));
        prop_assert!(s.peak_buffered <= 2 * 1_048_576 + 65_536, "peak {}", s.peak_buffered);
    }

    /// The persona captured from MySQL 8.4.13 (empty-packet and empty-body errors, NUL-cut
    /// `COM_INIT_DB`, command errors, carried diagnostics, fatal statement errors).
    #[test]
    fn captured_persona_command_sequences(items in prop::collection::vec(item(), 0..40), framing in framing(), query_attrs in any::<bool>()) {
        let s = run(captured(), session_input(false, framing, query_attrs, &items));
        prop_assert!(s.peak_buffered <= 2 * 1_048_576 + 65_536, "peak {}", s.peak_buffered);
    }

    #[test]
    fn captured_persona_bytes_before_auth(input in prop::collection::vec(any::<u8>(), 0..2048)) {
        let s = run(captured(), input);
        prop_assert!(s.authenticated_as.is_none());
    }

    #[test]
    fn codec_never_panics(body in prop::collection::vec(any::<u8>(), 0..256), caps in any::<u32>(), n in 0usize..20, long in prop::collection::vec(0usize..20, 0..3), prev in prop::option::of(prop::collection::vec((any::<u8>(), any::<bool>()), 0..20))) {
        let _ = codec::parse_client_hello(&body, 16);
        let _ = codec::parse_client_hello_with(&body, 16, Some(caps));
        let _ = codec::parse_command(&body, caps, 16);
        let _ = codec::parse_execute(&body, n, prev.as_deref(), caps, 16, &long);
    }

    #[test]
    fn binary_values_never_panic(t in any::<u8>(), unsigned in any::<bool>(), bin in prop::collection::vec(any::<u8>(), 0..24), text in "[ -~]{0,40}") {
        let _ = codec::binary_display(t, unsigned, &bin);
        let _ = codec::text_to_binary(t, unsigned, text.as_bytes());
        let _ = codec::text_to_binary(t, unsigned, &bin);
        let mut r = codec::Reader::new(&bin);
        let _ = codec::read_binary_value(&mut r, t);
    }

    #[test]
    fn password_parsers_never_panic(scramble in prop::collection::vec(any::<u8>(), 0..32), data in prop::collection::vec(any::<u8>(), 0..300)) {
        let _ = auth::native_crackable(&scramble, &data);
        let _ = auth::unxor(&data, &scramble);
        let _ = auth::ct_eq(&data, &scramble);
    }

    #[test]
    fn tokenizer_and_classifier_never_panic(body in prop::collection::vec(any::<u8>(), 0..512), text in "[ -~\n]{0,200}") {
        let classifier = rsh_proto_mysql::default_classifier();
        for input in [&body[..], text.as_bytes()] {
            let d = &sqltok::Dialect::MYSQL;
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

    #[test]
    fn templates_never_panic(text in "[ -~]{0,64}") {
        let t = rsh_proto_mysql::template::Template(text);
        let _ = t.parts();
        let _ = t.render(&|n, _| Some(n.to_owned()));
    }
}

#[test]
fn rsa_decryption_of_arbitrary_ciphertexts() {
    let persona = alpha();
    let (key, _) = auth::load_key_pair(persona.auth.key_pair.as_ref().unwrap()).unwrap();
    let env = TestEnv::new(1_767_225_600, 3);
    let mut runner = proptest::test_runner::TestRunner::new(ProptestConfig {
        cases: 64,
        ..ProptestConfig::default()
    });
    runner
        .run(
            &(
                prop::collection::vec(any::<u8>(), 0..300),
                prop::collection::vec(any::<u8>(), 0..32),
            ),
            |(ct, scramble)| {
                // Arbitrary input is never mistaken for a password.
                prop_assert!(auth::rsa_password(&key, &env, &scramble, &ct).is_none());
                Ok(())
            },
        )
        .unwrap();
}

/// Pieces the statements of `recorded_answers_survive_any_statement` are made of: the words
/// of the recorded tables, `SHOW` statements and select lists, and whatever else.
fn fragment() -> impl Strategy<Value = String> {
    let words = prop::sample::select(vec![
        "select",
        "show",
        "describe",
        "explain",
        "from",
        "where",
        "order",
        "by",
        "limit",
        "and",
        "or",
        "not",
        "in",
        "like",
        "is",
        "null",
        "as",
        "distinct",
        "union",
        "insert",
        "into",
        "update",
        "set",
        "delete",
        "create",
        "drop",
        "database",
        "schema",
        "table",
        "if",
        "exists",
        "use",
        "grant",
        "user",
        "full",
        "columns",
        "tables",
        "status",
        "variables",
        "processlist",
        "warnings",
        "global",
        "session",
        "count",
        "group_concat",
        "concat",
        "separator",
        "sleep",
        "version",
        "load_file",
        "outfile",
        "customers",
        "orders",
        "mysql",
        "information_schema",
        "performance_schema",
        "northwind_erp",
        "schemata",
        "columns",
        "table_name",
        "table_schema",
        "column_name",
        "name",
        "id",
        "host",
        "(",
        ")",
        ",",
        ".",
        "*",
        "=",
        "<",
        ">",
        "!=",
        "<=",
        ">=",
        "+",
        "-",
        "`",
        "'",
        "\"",
        "\\",
        ";",
        "%",
        "_",
        "@@",
        "@",
        "?",
        "0x41",
        "1",
        "-1",
        "1.5",
        "99999999999999999999",
        "{conn.id}",
        "'{fact.version}'",
        "database()",
        "user()",
    ])
    .prop_map(str::to_owned);
    prop_oneof![
        12 => words,
        2 => "[a-z_]{1,12}",
        1 => any::<String>(),
        1 => "'[ -~]{0,40}'",
    ]
}

/// The captured exchanges, loaded once.
fn recorded() -> &'static rsh_proto_mysql::RecordedResponder {
    static ONCE: std::sync::OnceLock<rsh_proto_mysql::RecordedResponder> =
        std::sync::OnceLock::new();
    ONCE.get_or_init(|| {
        let text = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/captured-mysql-8.4.13/exchanges.yaml"
        ))
        .unwrap();
        rsh_proto_mysql::RecordedResponder::from_yaml(&text).unwrap()
    })
}

async fn respond_to(sql: &[u8], user: &str, database: Option<&str>) -> rsh_proto_mysql::Answer {
    respond_with(sql, user, database, &Default::default()).await
}

async fn respond_with(
    sql: &[u8],
    user: &str,
    database: Option<&str>,
    catalog: &rsh_proto_mysql::catalog::Catalog,
) -> rsh_proto_mysql::Answer {
    use rsh_proto_mysql::{QueryPath, QueryRequest, QueryResponder, SessionState, Statement};
    let toks = sqltok::tokenize(sql, &sqltok::Dialect::MYSQL, 4096);
    let statement = Statement {
        raw: String::from_utf8_lossy(sql).trim().to_owned(),
        normalized: sqltok::normalize(&toks.tokens, &sqltok::Dialect::MYSQL, false),
        normalized_literals: sqltok::normalize(&toks.tokens, &sqltok::Dialect::MYSQL, true),
        tokens: toks.tokens,
    };
    let mut session = SessionState {
        user: user.to_owned(),
        database: database.map(str::to_owned),
        principal: Some(user.to_owned()),
        autocommit: true,
        catalog: catalog.clone(),
        ..SessionState::default()
    };
    for (name, value) in [("version", "8.4.13"), ("version_comment", "x")] {
        session
            .variables
            .insert(name.to_owned(), (name.to_owned(), value.to_owned()));
    }
    let conn = ConnInfo::for_test();
    let facts = [("version", "8.4.13"), ("boot_unix", "1797403200")]
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .into();
    recorded()
        .respond(&QueryRequest {
            conn: &conn,
            path: QueryPath::Query,
            statement: &statement,
            whole_query: false,
            params: None,
            session: &session,
            facts: &facts,
            now: std::time::UNIX_EPOCH + Duration::from_secs(1_797_404_190),
            utc_offset_minutes: 0,
            conn_id: 7,
        })
        .await
}

/// A recorded result is consistent: one cell per column, no more rows than the limit.
fn check_answer(answer: &rsh_proto_mysql::Answer) {
    let rsh_proto_mysql::Answer::Results(results) = answer else {
        return;
    };
    for r in results {
        let Some(columns) = &r.columns else {
            continue;
        };
        assert!(
            r.rows.len() <= recorded().descriptor().max_rows,
            "{}",
            r.source
        );
        for row in &r.rows {
            assert_eq!(row.len(), columns.len(), "{}", r.source);
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn recorded_answers_survive_any_statement(
        head in prop::sample::select(vec![
            "", "select", "show", "show full", "describe", "select * from",
            "select count(*) from", "create", "drop database", "insert into", "update",
            "change master", "show slave status", "show create event",
        ]),
        parts in prop::collection::vec(fragment(), 0..24),
        bytes in prop::collection::vec(any::<u8>(), 0..64),
        erp in any::<bool>(),
        database in prop::option::of(prop::sample::select(vec![
            "northwind_erp", "mysql", "information_schema", "nosuch",
        ])),
    ) {
        let user = if erp { "erp_app" } else { "root" };
        let text = format!("{head} {}", parts.join(" "));
        let tight = text.replace(' ', "");
        let runtime = tokio::runtime::Builder::new_current_thread().build().unwrap();
        runtime.block_on(async {
            for sql in [text.as_bytes(), tight.as_bytes(), &bytes] {
                check_answer(&respond_to(sql, user, database).await);
            }
        });
    }
}

/// Writes and administration of the `catalog` section, built from fragments and applied one
/// after another, so that later statements read what earlier ones left.
fn write_statement() -> impl Strategy<Value = String> {
    let template = prop::sample::select(vec![
        "create table t1 (id int auto_increment primary key, v varchar(8) {x})",
        "create table t2 like {x}",
        "create database d1",
        "drop database {x}",
        "drop table {x}",
        "alter table t1 {x}",
        "rename table t1 to {x}",
        "truncate {x}",
        "insert into t1 (v) values ({x}), ('a')",
        "insert ignore into t1 set id = {x}",
        "replace into t1 select {x}",
        "insert into customers (name) values ({x}) on duplicate key update name = {x}",
        "update t1 set v = {x} where id = {x}",
        "delete from customers where {x}",
        "select * from t1 where {x} order by id limit 2",
        "select {x} into outfile '/var/lib/mysql-files/f'",
        "select load_file('/var/lib/mysql-files/f')",
        "create user {x}",
        "grant {x} on *.* to u1",
        "revoke {x} on northwind_erp.* from u1",
        "rename user u1 to {x}",
        "drop user {x}",
        "show grants for {x}",
        "show create table {x}",
        "show full columns from {x}",
        "show tables from {x}",
        "set password for {x} = 'p'",
        "analyze table {x}",
        "use {x}",
    ]);
    (template, prop::collection::vec(fragment(), 0..4))
        .prop_map(|(t, x)| t.replace("{x}", &x.join(" ")))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn catalog_survives_any_sequence_of_writes(
        statements in prop::collection::vec(write_statement(), 1..12),
        erp in any::<bool>(),
    ) {
        let user = if erp { "erp_app" } else { "root" };
        let runtime = tokio::runtime::Builder::new_current_thread().build().unwrap();
        runtime.block_on(async {
            let mut catalog = rsh_proto_mysql::catalog::Catalog::default();
            for sql in &statements {
                let answer =
                    respond_with(sql.as_bytes(), user, Some("northwind_erp"), &catalog).await;
                check_answer(&answer);
                if let rsh_proto_mysql::Answer::Results(results) = answer {
                    for effect in results.into_iter().flat_map(|r| r.effects) {
                        if let rsh_proto_mysql::Effect::Catalog(next) = effect {
                            catalog = *next;
                        }
                    }
                }
            }
        });
    }
}

/// Statements built to reach the limits of the select-list and condition parsers.
#[tokio::test]
async fn deep_and_wide_statements_are_bounded() {
    let nested = format!(
        "select * from customers where {}id=1{}",
        "(".repeat(5_000),
        ")".repeat(5_000)
    );
    let wide = format!("select {} from customers", ["id"; 5_000].join(","));
    let many = format!(
        "select * from customers where {}",
        ["id=1"; 5_000].join(" or ")
    );
    let concat = format!(
        "select {}name{} from customers",
        "concat(".repeat(5_000),
        ")".repeat(5_000)
    );
    let in_list = format!(
        "select * from customers where id in ({})",
        ["1"; 5_000].join(",")
    );
    let like = format!(
        "select * from customers where name like '{}'",
        "%a".repeat(5_000)
    );
    let show = format!("show tables like '{}'", "%".repeat(100_000));
    let long = format!("select '{}'", "a".repeat(100_000));
    // The error quotes at most 80 bytes of it, cut between characters.
    let quoted = format!("change master to host='{}'", "\u{e9}".repeat(100));
    for sql in [
        nested, wide, many, concat, in_list, like, show, long, quoted,
    ] {
        check_answer(&respond_to(sql.as_bytes(), "root", Some("northwind_erp")).await);
    }
}
