//! MARS with two independent open clients, python-tds (pytds) and FreeTDS through unixODBC, over
//! TCP and in-protocol TLS, with a bulk load from pytds.
//!
//! Skips cleanly when Docker or the image is missing. Build the image once (with network):
//! `docker build -t rsh-proto-tds-clients:1 crates/rsh-proto-tds/tests/docker`

mod common;

use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use common::*;
use rsh_base::{BoxFuture, ConnInfo};
use rsh_proto_tds::{
    BatchRelay, RelayAnswer, RelayMode, RelayRequest, TdsEventKind, TdsPersona, TdsSummary,
    serve_connection,
};
use tokio::net::TcpListener;

const IMAGE: &str = "rsh-proto-tds-clients:1";
/// Containers run one at a time.
static DOCKER: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn image_present() -> bool {
    let ok = std::process::Command::new("docker")
        .args(["image", "inspect", IMAGE])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !ok {
        eprintln!("skipping: Docker or image {IMAGE} not available");
    }
    ok
}

/// Notes the SMP session of every request and declines, so that the recorded answers apply.
#[derive(Default)]
struct Sessions(Mutex<Vec<Option<u16>>>);

impl BatchRelay for Sessions {
    fn relay<'a>(&'a self, req: &'a RelayRequest<'a>) -> BoxFuture<'a, RelayAnswer> {
        self.0.lock().expect("lock").push(req.mars_session);
        Box::pin(async { RelayAnswer::Decline })
    }
}

struct Run {
    client: String,
    summary: TdsSummary,
    sessions: Vec<Option<u16>>,
    observer: Arc<BulkObserver>,
}

/// Runs `script` with python in the client image against the engine; `tls13` offers TLS 1.3
/// besides 1.2.
async fn run(script: &str, args: &[&str], tls13: bool) -> Run {
    run_as(mars_bulk_persona("alpha"), script, args, tls13).await
}

async fn run_as(mut persona: TdsPersona, script: &str, args: &[&str], tls13: bool) -> Run {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("address").port();
    let tls = Arc::new(RustlsUpgrader::with_versions(&[], !tls13));
    let (s, observer) = bulk_services();
    let relay = Arc::new(Sessions::default());
    let services = s.with_tls(tls.clone()).with_relay(relay.clone());
    persona.relay = RelayMode::First;
    persona.tls.accept_raw_records = tls13;
    let server = tokio::spawn(async move {
        let (stream, peer) = listener.accept().await.expect("accept");
        let mut conn = ConnInfo::for_test();
        conn.peer = peer;
        serve_connection(stream, conn, Arc::new(persona), Arc::new(services), env())
            .await
            .expect("persona valid")
    });

    let pem = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        base64::engine::general_purpose::STANDARD
            .encode(&tls.cert_der)
            .as_bytes()
            .chunks(64)
            .map(|c| String::from_utf8_lossy(c).into_owned())
            .collect::<Vec<_>>()
            .join("\n")
    );
    let name = format!("rsh-proto-tds-clients-{}-{port}", std::process::id());
    let mut cmd = tokio::process::Command::new("docker");
    cmd.args([
        "run", "--rm", "--name", &name, "--memory", "256m", "--ulimit", "core=1:1",
    ]);
    let host = if cfg!(target_os = "linux") {
        cmd.args(["--network", "host"]);
        "localhost"
    } else {
        "host.docker.internal"
    };
    cmd.args(["-e", &format!("CA_PEM={pem}"), IMAGE, "python3", "-c"])
        .arg(script)
        .args([host, &port.to_string()])
        .args(args)
        .stdin(Stdio::null())
        .kill_on_drop(true);
    let out = tokio::time::timeout(Duration::from_secs(90), cmd.output()).await;
    let _ = std::process::Command::new("docker")
        .args(["rm", "-f", &name])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let out = out.expect("client timed out").expect("docker run");
    let client = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let summary = tokio::time::timeout(Duration::from_secs(30), server)
        .await
        .expect("engine did not finish")
        .expect("engine task");
    let sessions = relay.0.lock().expect("lock").clone();
    Run {
        client,
        summary,
        sessions,
        observer,
    }
}

/// Two cursors with results interleaved (only MARS allows it), a bulk load on a third SMP
/// session, many sessions one after another, and an answer longer than the SMP window.
const PYTDS: &str = r#"
import io, os, sys, pytds
host, port, mode = sys.argv[1], int(sys.argv[2]), sys.argv[3]
open("/tmp/ca.pem", "w").write(os.environ["CA_PEM"])
with pytds.connect(server=host, port=port, user="sa", password="alpha-pass",
                   database="alphadb", cafile="/tmp/ca.pem", validate_host=(host == "localhost"),
                   enc_login_only=(mode == "login-only"), use_mars=True, autocommit=True,
                   login_timeout=15, timeout=15) as conn:
    a = conn.cursor()
    b = conn.cursor()
    print("CURSOR", type(a).__name__)
    a.execute("select @@version")
    b.execute("SELECT name FROM sys.databases")
    print("B", [r[0] for r in b.fetchall()])
    print("A", a.fetchone()[0])
    big = conn.cursor()
    big.execute("SELECT BIG")
    print("BIG", len(big.fetchall()))
    c = conn.cursor()
    c.copy_to(file=io.StringIO("x\ny\nz\n"), table_or_view="t", columns=["c"])
    print("BULK-OK")
    for i in range(12):
        cur = conn.cursor()
        cur.execute("select @@version")
        cur.fetchall()
        cur.close()
    print("DONE")
"#;

const FREETDS: &str = r#"
import sys, pyodbc
host, port = sys.argv[1], int(sys.argv[2])
conn = pyodbc.connect(
    "DRIVER={FreeTDS};SERVER=%s;PORT=%d;UID=sa;PWD=alpha-pass;DATABASE=alphadb;"
    "TDS_Version=7.4;MARS_Connection=yes;Encryption=require" % (host, port),
    autocommit=True, timeout=15)
a = conn.cursor()
b = conn.cursor()
a.execute("select @@version")
b.execute("SELECT name FROM sys.databases")
print("B", [r[0] for r in b.fetchall()])
print("A", a.fetchone()[0])
big = conn.cursor()
big.execute("SELECT BIG")
print("BIG", len(big.fetchall()))
print("DONE")
"#;

/// `text`, `ntext` and `image` rows from columns that name their base table, then one more
/// request to show that the stream is still in step.
const FREETDS_LONG: &str = r#"
import os, sys, pyodbc
host, port, version = sys.argv[1], int(sys.argv[2]), sys.argv[3]
os.environ["TDSDUMP"] = "/tmp/tds.log"
conn = pyodbc.connect(
    "DRIVER={FreeTDS};SERVER=%s;PORT=%d;UID=sa;PWD=alpha-pass;DATABASE=alphadb;"
    "TDS_Version=%s;Encryption=require" % (host, port, version),
    autocommit=True, timeout=15)
cur = conn.cursor()
cur.execute("SELECT LONG")
print("COLS", [d[0] for d in cur.description])
for row in cur.fetchall():
    print("ROW", tuple(row))
cur.execute("select @@version")
print("AFTER", cur.fetchone()[0])
print("DONE")
"#;

fn assert_interleaved(r: &Run) {
    let Run { client, .. } = r;
    for line in [
        "B ['alphadb', 'appdb']",
        "A Illustrative Server 9.9 on ALPHA-HOST",
        "BIG 300",
        "DONE",
    ] {
        assert!(client.lines().any(|l| l == line), "{line:?}: {client}");
    }
    assert_eq!(r.summary.principal.as_deref(), Some("sa"), "{client}");
    // Every request came over SMP, on more than one session.
    assert!(r.sessions.iter().all(Option::is_some), "{:?}", r.sessions);
    let mut ids: Vec<_> = r.sessions.iter().flatten().collect();
    ids.sort_unstable();
    ids.dedup();
    assert!(ids.len() > 1, "{:?}", r.sessions);
    let anomalies: Vec<_> = r
        .observer
        .log
        .events()
        .into_iter()
        .filter(|e| matches!(e.kind, TdsEventKind::Anomaly { .. }))
        .collect();
    assert!(anomalies.is_empty(), "{anomalies:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pytds_mars_bulk_load_and_tls_versions() {
    if !image_present() {
        return;
    }
    let _guard = DOCKER.lock().await;
    // pytds goes no higher than TLS 1.2, whatever the server offers.
    for (mode, tls13) in [("full", false), ("full", true), ("login-only", false)] {
        let r = run(PYTDS, &[mode], tls13).await;
        assert!(
            r.client.contains("CURSOR _MarsCursor"),
            "{mode}: {}",
            r.client
        );
        assert_interleaved(&r);
        let loads = r.observer.loads.lock().expect("lock");
        assert_eq!(loads.len(), 1, "{mode}: {}", r.client);
        assert_eq!(loads[0].error, None, "{mode}");
        assert_eq!(
            loads[0].rows,
            ["x", "y", "z"].map(|v| vec![Some(v.to_owned())]),
            "{mode}"
        );
        let version = r.summary.tls.as_ref().map(|t| t.version.as_str());
        assert_eq!(version, Some("TLSv1_2"), "{mode}: {}", r.client);
    }
}

/// TLS 1.2 only: offered TLS 1.3 inside pre-login, FreeTDS 1.3.17 sends its change-cipher-spec
/// record and then the encrypted login, but never its Finished message.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn freetds_mars_over_tls() {
    if !image_present() {
        return;
    }
    let _guard = DOCKER.lock().await;
    let r = run(FREETDS, &[], false).await;
    assert_interleaved(&r);
    assert!(r.summary.tls.is_some(), "{}", r.client);
}

/// Both wire forms of the table name: one string at TDS 7.1, counted parts at 7.4.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn freetds_reads_long_columns_with_table_names() {
    if !image_present() {
        return;
    }
    let _guard = DOCKER.lock().await;
    for (version, negotiated) in [("7.1", 0x7100_0001), ("7.4", 0x7400_0004)] {
        let r = run(FREETDS_LONG, &[version], false).await;
        for line in [
            "COLS ['id', 'note', 'wide', 'blob']",
            "ROW (1, 'first note', 'second note', b'bytes')",
            "ROW (2, None, None, None)",
            "AFTER Illustrative Server 9.9 on ALPHA-HOST",
            "DONE",
        ] {
            assert!(
                r.client.lines().any(|l| l == line),
                "{version} {line:?}: {}",
                r.client
            );
        }
        assert_eq!(r.summary.tds_version, Some(negotiated), "{}", r.client);
    }
}
