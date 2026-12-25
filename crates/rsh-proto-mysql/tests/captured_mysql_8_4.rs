//! Offline regression against MySQL 8.4.13 LTS (official image).
//!
//! The scenarios of `tests/fixtures/captured-mysql-8.4.13/scenarios.yaml` (real client actions:
//! logins over TLS and RSA, scanner statements, attacker statements, every command byte…) were
//! replayed against the Golden Lab reference `mysql-8.4.13`; `expected.yaml` holds what the
//! reference sent, normalised where it varies between repetitions (scramble, connection id,
//! RSA key, server counters). Here the same scenarios are replayed against the engine serving
//! the captured persona and recorded exchanges, and compared byte for byte after the same
//! normalisation. Neither Docker nor the lab binary is needed.
//!
//! A scenario with `known_difference` documents a behaviour the engine does not reproduce on
//! purpose or yet; it is reported, not failed, and the test fails if it unexpectedly matches
//! (so the note is removed when the difference is closed).
//!
//! The optional live re-capture is `captured_mysql_8_4_live_reference` below: it skips unless
//! `RSH_MYSQL_LAB_TARGET` names a running reference (`lab/up.sh mysql-8.4.13`).

mod common;
#[path = "scenario/mod.rs"]
mod scenario;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use rsh_base::{ConnInfo, Env, TestEnv};
use rsh_proto_mysql::{MyPersona, MyServices, RecordedResponder, serve_connection};
use scenario::{BoxStream, Connector, Observed, Recording, ScenarioFile};
use serde::Deserialize;

const DIR: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/captured-mysql-8.4.13"
);
/// How the reference saw the client (the lab gateway's address on the lab network).
const PEER: Ipv4Addr = Ipv4Addr::new(10, 231, 10, 2);

#[derive(Deserialize)]
struct Expected {
    format: String,
    recordings: Vec<Recording>,
}

fn read(name: &str) -> String {
    std::fs::read_to_string(format!("{DIR}/{name}")).expect("fixture readable")
}

pub fn persona() -> MyPersona {
    let p: MyPersona = serde_yaml_ng::from_str(&read("persona.yaml")).expect("persona parses");
    p.validate().expect("persona validates");
    p
}

fn scenarios() -> ScenarioFile {
    serde_yaml_ng::from_str(&read("scenarios.yaml")).expect("scenarios parse")
}

/// The engine behind an in-memory stream, one task per connection; the services (connection
/// counter, authentication cache) are shared like a server's.
struct Engine {
    persona: Arc<MyPersona>,
    services: Arc<MyServices>,
    env: Arc<dyn Env>,
    port: std::sync::atomic::AtomicU16,
}

impl Engine {
    fn new() -> Self {
        let responder =
            RecordedResponder::from_yaml(&read("exchanges.yaml")).expect("exchanges load");
        let services = MyServices::new(Arc::new(responder))
            .with_auth_policy(Arc::new(common::Honey::with(&[
                ("root", "LabRoot-2026"),
                ("erp_app", "erp-app-2026"),
            ])))
            .with_tls(common::rustls_upgrader())
            .with_sequential_ids(9)
            .with_auth_cache(1024);
        Self {
            persona: Arc::new(persona()),
            services: Arc::new(services),
            env: Arc::new(TestEnv::new(1_798_133_510, 7)),
            port: std::sync::atomic::AtomicU16::new(40_000),
        }
    }
}

impl Connector for Engine {
    fn connect(&self) -> futures::future::BoxFuture<'_, std::io::Result<BoxStream>> {
        Box::pin(async move {
            let (client, server) = tokio::io::duplex(1 << 20);
            let mut conn = ConnInfo::for_test();
            let port = self.port.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            conn.peer = SocketAddr::new(IpAddr::V4(PEER), port);
            tokio::spawn(serve_connection(
                server,
                conn,
                self.persona.clone(),
                self.services.clone(),
                self.env.clone(),
            ));
            Ok(Box::new(client) as BoxStream)
        })
    }
    fn tls(&self, s: BoxStream) -> futures::future::BoxFuture<'_, std::io::Result<BoxStream>> {
        Box::pin(scenario::tls_connect(s, "db01.northwind-trading.example"))
    }
}

struct Outcome {
    compared: usize,
    identical: Vec<String>,
    different: Vec<(String, Vec<String>)>,
    known: Vec<(String, String, bool)>,
    observed: Observed,
}

async fn replay(connector: &dyn Connector, expected: &Expected) -> Outcome {
    let file = scenarios();
    let mut out = Outcome {
        compared: 0,
        identical: Vec::new(),
        different: Vec::new(),
        known: Vec::new(),
        observed: Observed::default(),
    };
    for sc in &file.scenarios {
        let Some(want) = expected.recordings.iter().find(|r| r.id == sc.id) else {
            panic!("scenario {} has no expected recording", sc.id);
        };
        let rec = scenario::run(connector, sc, Duration::from_secs(5)).await;
        let (masks, replace) = scenario::compile_masks(&file, sc);
        let got = scenario::normalize(&rec, &masks, &replace, &mut out.observed);
        if sc.setup {
            continue;
        }
        let diffs = scenario::compare(want, &got);
        out.compared += 1;
        match (&sc.known_difference, diffs.is_empty()) {
            (Some(why), same) => out.known.push((sc.id.clone(), why.clone(), same)),
            (None, true) => out.identical.push(sc.id.clone()),
            (None, false) => out.different.push((sc.id.clone(), diffs)),
        }
    }
    out
}

fn report(o: &Outcome) -> String {
    let mut s = format!(
        "{} scenarios compared, {} identical, {} different, {} with a known difference\n",
        o.compared,
        o.identical.len(),
        o.different.len(),
        o.known.len()
    );
    for (id, diffs) in &o.different {
        s.push_str(&format!("DIFF {id}:\n"));
        for d in diffs.iter().take(6) {
            s.push_str(&format!("  {d}\n"));
        }
    }
    for (id, why, same) in &o.known {
        let state = if *same { "now IDENTICAL" } else { "differs" };
        s.push_str(&format!("KNOWN {id} ({state}): {why}\n"));
    }
    s
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn captured_mysql_8_4_replay_matches_reference() {
    let expected: Expected =
        serde_yaml_ng::from_str(&read("expected.yaml")).expect("expected parses");
    assert_eq!(expected.format, "rsh-mysql-scenario-expected/1");
    let engine = Engine::new();
    let o = replay(&engine, &expected).await;
    let text = report(&o);
    println!("{text}");
    assert!(o.different.is_empty(), "{text}");
    assert!(
        o.known.iter().all(|(_, _, same)| !same),
        "a known difference is closed; remove its note:\n{text}"
    );
    // The scramble class of the reference: 20 bytes in 1..=127 without `$`.
    let p = persona();
    let r = &p.greeting.scramble;
    assert!(o.observed.scramble_lens.iter().all(|l| *l == 20));
    assert!(
        o.observed
            .scramble_bytes
            .iter()
            .all(|b| (r.min..=r.max).contains(b) && !r.exclude.contains(b))
    );
    // Connection ids advance by one per connection, failed ones included.
    assert!(o.observed.conn_ids.windows(2).all(|w| w[1] == w[0] + 1));
}

/// `select 1` in any spelling, and library names with a path, as attackers send them to load a
/// UDF from a writable directory.
/// The answers are those of MySQL 8.4.13 (`mysql@sha256:32e5836c…`), read on 2026-12-22.
#[tokio::test]
async fn attacker_statements_the_scenarios_do_not_hold() {
    use common::{Raw, Reply, cap};
    let responder = RecordedResponder::from_yaml(&read("exchanges.yaml")).expect("exchanges load");
    let mut opts = common::Opts::new(persona());
    opts.services = Some(MyServices::new(Arc::new(responder)));
    opts.honey = common::Honey::with(&[("root", "LabRoot-2026")]);
    let mut h = common::start(opts);
    let mut c = Raw::new(&mut h.client);
    let caps = cap::BASE;
    let (_, last) = common::login(&mut c, caps, "root", "LabRoot-2026", None).await;
    assert_eq!(last.first(), Some(&0), "logged in: {last:02x?}");
    // The liveness query of clients and scanners, however it is written.
    for sql in ["SELECT 1", "select 1", "Select  1", "/* ping */ select 1"] {
        match c.query1(caps, sql).await {
            Reply::Rows { rows, .. } => assert_eq!(rows, [[Some(b"1".to_vec())]], "{sql}"),
            other => panic!("{sql}: {other:?}"),
        }
    }
    let refused = "No paths allowed for shared library";
    for (sql, code, text) in [
        (
            "CREATE FUNCTION sys_exec RETURNS INTEGER SONAME '/tmp/udf.so'",
            1124,
            refused,
        ),
        (
            "CREATE FUNCTION sys_eval RETURNS STRING SONAME '../udf.so'",
            1124,
            refused,
        ),
        ("INSTALL PLUGIN x SONAME '/tmp/x.so'", 1124, refused),
        (
            "CREATE FUNCTION sys_eval RETURNS STRING SONAME 'udf.so'",
            1126,
            "Can't open shared library 'udf.so'",
        ),
    ] {
        match c.query1(caps, sql).await {
            Reply::Err {
                code: got, message, ..
            } => {
                assert_eq!(got, code, "{sql}");
                assert!(message.starts_with(text), "{sql}: {message}");
            }
            other => panic!("{sql}: {other:?}"),
        }
    }
}

/// What `mysqldump --all-databases` reads of the system schema, the statements 8.4 removed
/// and the status variable that names the server's public key.
/// The answers are those of MySQL 8.4.13 (`mysql@sha256:32e5836c…`), read on 2026-12-24.
#[tokio::test]
async fn statements_of_dumps_and_of_older_versions() {
    use common::{Raw, Reply, cap};
    let persona = persona();
    let pem = persona
        .auth
        .key_pair
        .as_ref()
        .expect("key pair")
        .public_key_pem
        .clone();
    let responder = RecordedResponder::from_yaml(&read("exchanges.yaml")).expect("exchanges load");
    let mut opts = common::Opts::new(persona);
    opts.services = Some(MyServices::new(Arc::new(responder)));
    opts.honey = common::Honey::with(&[("root", "LabRoot-2026")]);
    let mut h = common::start(opts);
    let mut c = Raw::new(&mut h.client);
    let caps = cap::BASE;
    let (_, last) = common::login(&mut c, caps, "root", "LabRoot-2026", None).await;
    assert_eq!(last.first(), Some(&0), "logged in: {last:02x?}");

    for (sql, near) in [
        ("show master status", "master status"),
        ("SHOW  MASTER   STATUS", "MASTER   STATUS"),
        ("show slave status", "slave status"),
        ("flush hosts", "hosts"),
        (
            "change master to master_host='x'",
            "master to master_host='x'",
        ),
    ] {
        match c.query1(caps, sql).await {
            Reply::Err { code, message, .. } => {
                assert_eq!(code, 1064, "{sql}");
                assert!(
                    message.ends_with(&format!("near '{near}' at line 1")),
                    "{sql}: {message}"
                );
            }
            other => panic!("{sql}: {other:?}"),
        }
    }
    match c.query1(caps, "set global sql_log_bin=0").await {
        Reply::Err { code, .. } => assert_eq!(code, 1228),
        other => panic!("{other:?}"),
    }
    let text = |row: &[Option<Vec<u8>>], i: usize| {
        String::from_utf8_lossy(row.get(i).and_then(Option::as_deref).unwrap_or_default())
            .into_owned()
    };
    for (name, value) in [
        ("Caching_sha2_password_rsa_public_key", &pem),
        ("Rsa_public_key", &pem),
    ] {
        let sql = format!("show global status like '{name}'");
        match c.query1(caps, &sql).await {
            Reply::Rows { rows, .. } => {
                assert_eq!(rows.len(), 1, "{sql}");
                assert_eq!(&text(&rows[0], 1), value, "{sql}");
            }
            other => panic!("{sql}: {other:?}"),
        }
    }

    match c.query1(caps, "use mysql").await {
        Reply::Ok { .. } => {}
        other => panic!("{other:?}"),
    }
    match c
        .query1(caps, "show table status like 'columns\\_priv'")
        .await
    {
        Reply::Rows { rows, .. } => {
            assert_eq!(rows.len(), 1);
            assert_eq!(text(&rows[0], 0), "columns_priv");
        }
        other => panic!("{other:?}"),
    }
    // More than a thousand rows: a dump gets all of them.
    let sql = "SELECT /*!40001 SQL_NO_CACHE */ * FROM `time_zone_name`";
    match c.query1(caps, sql).await {
        Reply::Rows { rows, .. } => assert_eq!(rows.len(), 1795),
        other => panic!("{other:?}"),
    }
    // A table that exists and has no recorded view is no unknown table, and a keyword or a
    // literal is no unknown column: what is not covered gets the persona's miss answer (1064).
    for (sql, code) in [
        ("show create table sys.host_summary", 1064),
        ("describe information_schema.VIEWS", 1064),
        ("show create table sys.nosuch", 1146),
        ("desc information_schema.nosuch", 1109),
        (
            "select null as a, case when 1 then 2 end from information_schema.tables",
            1064,
        ),
        ("select current_user, host from mysql.user", 1064),
        ("select nosuch from mysql.user", 1054),
    ] {
        match c.query1(caps, sql).await {
            Reply::Err { code: got, .. } => assert_eq!(got, code, "{sql}"),
            other => panic!("{sql}: {other:?}"),
        }
    }
}

/// The bounds of cursors, and what ends them and the prepared statements.
#[tokio::test]
async fn cursors_are_bounded_and_end_with_their_statement() {
    use common::{Raw, Reply, cap};
    use rsh_proto_mysql::{AnomalyKind, MyEventKind};
    let caps = cap::BASE | cap::DEPRECATE_EOF;
    let execute = |id: u32, cursor: bool| {
        let mut p = vec![0x17];
        p.extend_from_slice(&id.to_le_bytes());
        p.push(u8::from(cursor));
        p.extend_from_slice(&1u32.to_le_bytes());
        p
    };
    let fetch = |id: u32| [&[0x1c][..], &id.to_le_bytes(), &5u32.to_le_bytes()].concat();
    for (max_open, max_bytes) in [(2, 1 << 20), (10, 40)] {
        let mut p = persona();
        let cursors = p.session.cursors.as_mut().expect("cursors");
        (cursors.max_open, cursors.max_bytes) = (max_open, max_bytes);
        let responder =
            RecordedResponder::from_yaml(&read("exchanges.yaml")).expect("exchanges load");
        let mut opts = common::Opts::new(p);
        opts.services = Some(MyServices::new(Arc::new(responder)));
        opts.honey = common::Honey::with(&[("root", "LabRoot-2026")]);
        let mut h = common::start(opts);
        let mut c = Raw::new(&mut h.client);
        common::login(&mut c, caps, "root", "LabRoot-2026", None).await;
        let mut ids = Vec::new();
        for _ in 0..4 {
            c.command(b"\x16SELECT @@version_comment").await;
            let ok = c.read_payload().await;
            ids.push(u32::from_le_bytes(ok[1..5].try_into().expect("id")));
            // The column definition.
            c.read_payload().await;
        }
        let mut open = 0;
        for id in &ids {
            c.command(&execute(*id, true)).await;
            match c.reply(caps, true).await {
                Reply::Rows { rows, .. } if rows.len() == 1 => {}
                Reply::Rows { rows, status, .. } => {
                    assert!(rows.is_empty() && status & 0x40 != 0, "cursor exists");
                    open += 1;
                }
                other => panic!("{other:?}"),
            }
        }
        assert!(
            (1..=2).contains(&open),
            "{open} cursors with {max_open}, {max_bytes}"
        );
        // A new execution without a cursor ends the statement's cursor.
        c.command(&execute(ids[0], false)).await;
        assert!(matches!(c.reply(caps, true).await, Reply::Rows { rows, .. } if rows.len() == 1));
        c.command(&fetch(ids[0])).await;
        assert!(matches!(
            c.reply(caps, true).await,
            Reply::Err { code: 1421, .. }
        ));
        // MySQL has no "last prepared statement"; a reset forgets the statements.
        c.command(&execute(u32::MAX, false)).await;
        assert!(matches!(
            c.reply(caps, true).await,
            Reply::Err { code: 1243, .. }
        ));
        c.command(&[0x1f]).await;
        assert!(matches!(c.reply(caps, false).await, Reply::Ok { .. }));
        c.command(&execute(ids[1], false)).await;
        assert!(matches!(
            c.reply(caps, true).await,
            Reply::Err { code: 1243, .. }
        ));
        assert!(h.log.events().iter().any(|e| matches!(
            &e.kind,
            MyEventKind::Anomaly {
                kind: AnomalyKind::CursorLimit { .. }
            }
        )));
    }
}

/// Re-captures from a running reference and checks the fixture is still what it sends.
/// Skips unless `RSH_MYSQL_LAB_TARGET` is set (for example `127.0.0.1:18150` after
/// `lab/up.sh mysql-8.4.13`); the reference must be fresh (its authentication cache is
/// emptied by the first scenario, but its connection counter and RSA key are its own).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn captured_mysql_8_4_live_reference() {
    let Ok(target) = std::env::var("RSH_MYSQL_LAB_TARGET") else {
        eprintln!("skipped: RSH_MYSQL_LAB_TARGET is not set (no lab reference)");
        return;
    };
    struct Tcp(String);
    impl Connector for Tcp {
        fn connect(&self) -> futures::future::BoxFuture<'_, std::io::Result<BoxStream>> {
            Box::pin(async move {
                let s = tokio::net::TcpStream::connect(&self.0).await?;
                s.set_nodelay(true)?;
                Ok(Box::new(s) as BoxStream)
            })
        }
        fn tls(&self, s: BoxStream) -> futures::future::BoxFuture<'_, std::io::Result<BoxStream>> {
            Box::pin(scenario::tls_connect(s, "db01.northwind-trading.example"))
        }
    }
    if tokio::net::TcpStream::connect(&target).await.is_err() {
        eprintln!("skipped: no server at {target}");
        return;
    }
    let expected: Expected =
        serde_yaml_ng::from_str(&read("expected.yaml")).expect("expected parses");
    let o = replay(&Tcp(target), &expected).await;
    let text = report(&o);
    println!("{text}");
    let unexpected: Vec<_> = o.different.iter().map(|(id, _)| id.clone()).collect();
    assert!(unexpected.is_empty(), "{text}");
}

/// `SHOW GLOBAL VARIABLES` lists the names the reference lists (`global-variable-names.txt`,
/// written by `variable_checks.py`; values differ with the machine, so they are not compared
/// here), and the session's listing also holds those without a `GLOBAL` value.
#[tokio::test]
async fn global_variables_are_the_reference_ones() {
    use common::{Raw, Reply, cap};
    let responder = RecordedResponder::from_yaml(&read("exchanges.yaml")).expect("exchanges load");
    let mut opts = common::Opts::new(persona());
    opts.services = Some(MyServices::new(Arc::new(responder)));
    opts.honey = common::Honey::with(&[("root", "LabRoot-2026")]);
    let mut h = common::start(opts);
    let mut c = Raw::new(&mut h.client);
    let caps = cap::BASE;
    let (_, last) = common::login(&mut c, caps, "root", "LabRoot-2026", None).await;
    assert_eq!(last.first(), Some(&0), "logged in: {last:02x?}");
    let mut names = async |sql: &str| -> Vec<String> {
        match c.query1(caps, sql).await {
            Reply::Rows { rows, .. } => {
                let mut names: Vec<String> = rows
                    .iter()
                    .filter_map(|r| r.first().cloned().flatten())
                    .map(|n| String::from_utf8_lossy(&n).into_owned())
                    .collect();
                names.sort();
                names
            }
            other => panic!("{sql}: {other:?}"),
        }
    };
    let mut reference: Vec<String> = read("global-variable-names.txt")
        .lines()
        .map(str::to_owned)
        .collect();
    reference.sort();
    assert_eq!(names("SHOW GLOBAL VARIABLES").await, reference);
    let session = names("SHOW VARIABLES").await;
    assert!(reference.iter().all(|n| session.contains(n)));
    assert_eq!(session.len(), reference.len() + 24);
}
