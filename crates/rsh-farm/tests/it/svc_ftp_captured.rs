//! The vsftpd 3.0.5 capture served by the farm.
//!
//! The catalogue loads the captured engine persona and file system of `rsh-proto-ftp`
//! (`tests/fixtures/captured-vsftpd-3.0.5`, read in place) with the captured TLS persona
//! (`profiles/tls/vsftpd/3.0.5`), the node serves them on a decoy
//! through the real session pipeline (frontend, data listeners, TLS, honey accounts,
//! recorder), and the engine's own scenario runner replays the reference conversations
//! against the farm listener over TCP. Every reply, listing and connection end must match the
//! reference byte for byte, after the runner's normalisation (client address, passive ports)
//! and one more mask: the address a `227` reply announces is the decoy's, a deployment fact.
//! Timings are not compared.
//! One exception is documented on [`GATEWAY_HIDES_RESET`].
//!
//! Left out: scenarios that wait out the reference's delays and timeouts (failed logins,
//! idle reads, `slow`), and `active-mode` (the farm never connects out).
#![cfg(feature = "svc-ftp")]

#[path = "../../../rsh-proto-ftp/tests/parity/net.rs"]
mod net;
#[path = "../../../rsh-proto-ftp/tests/parity/scenario.rs"]
mod scenario;

use std::path::PathBuf;

use rsh_base::Transport;
use rsh_core::fleet::Surface;
use rsh_farm::NodeConfig;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::common::*;
use crate::svc_ftp_support::{FTP, credentials, fixtures, str_at};

/// Name in the lab certificate (the runner sends it as SNI; any certificate is accepted).
const SNI: &str = "ftp.northwind-trading.example";

/// Scenarios replayed: everything the reference answered within a second, plus one failed
/// login (`login-fail-then-ok`) for the delay path.
const REPLAYED: &[&str] = &[
    "login-ok",
    "login-fail-then-ok",
    "login-edge",
    "pre-login-info",
    "pre-login-transfer",
    "pre-login-misc",
    "pre-login-write",
    "pre-login-security",
    "pre-login-error-limit",
    "http-get",
    "http-verbs-lowercase",
    "http-connect",
    "http-post-after-login",
    "http-options-bare",
    "line-limit-crlf",
    "line-limit-lf",
    "line-limit-after-login",
    "control-bytes",
    "post-login-commands",
    "type-mode-stru",
    "site",
    "rest-parse",
    "cwd-paths",
    "size-mdtm",
    "write-refused",
    "list-jsmith",
    "nlst-jsmith",
    "stat-paths",
    "list-upload",
    "list-root",
    "retr",
    "retr-etc",
    "no-data-setup",
    "passive-extended",
    "tls-session",
    "tls-prot-variants",
    "tls-data-no-resume",
    "tls-data-plain-client",
    "auth-ssl",
    "auth-variants",
    "auth-tls-p",
    "list-flags",
    "data-setup-reset",
    "data-setup-kept",
    "login-repeat",
    "list-dot-filter",
];

/// Scenarios where the server closes with the rest of an over-long line unread (before the
/// login, or after it in `line-limit-after-login`). vsftpd then
/// sends FIN and, about 0.3 ms later, a reset (`PROVENANCE.md`, T-close), and so does the farm.
/// The transcripts were recorded through a gateway that turns that reset into a plain close,
/// and whether a client reads the end of the stream or the reset first is a race: an end of
/// stream there may be an error here.
const GATEWAY_HIDES_RESET: [&str; 3] =
    ["line-limit-crlf", "line-limit-lf", "line-limit-after-login"];

/// `rsh-proto-ftp/tests/fixtures/captured-vsftpd-3.0.5`, read in place.
fn captured() -> PathBuf {
    crate_dir().join("../rsh-proto-ftp/tests/fixtures/captured-vsftpd-3.0.5")
}

fn configure(c: &mut NodeConfig) {
    let fx = fixtures();
    let cat = &mut c.catalog;
    for p in cat.personas.values_mut() {
        *p = fx.join("illustrative-persona-vsftpd.yaml");
    }
    let mut put = |kind: &str, name: &str, path: PathBuf| {
        cat.descriptors
            .entry(kind.into())
            .or_default()
            .insert(name.into(), path);
    };
    put(
        "ftp",
        "illustrative-gateway",
        fx.join("illustrative-ftp-service-vsftpd.yaml"),
    );
    put(
        "ftp-persona",
        "captured-vsftpd-3.0.5",
        captured().join("persona.yaml"),
    );
    put(
        "ftp-fs-seed",
        "captured-vsftpd-3.0.5",
        captured().join("fs.yaml"),
    );
    // The reference's TLS behaviour.
    cat.tls_personas.insert(
        "captured-vsftpd-3.0.5".into(),
        crate_dir().join("../../profiles/tls/vsftpd/3.0.5/persona.yaml"),
    );
}

async fn farm() -> Farm {
    Farm::start(FarmOpts {
        configure: Some(Box::new(|c: &mut NodeConfig, _| configure(c))),
        decoys_from: Some(Box::new(|f: &Fleet| {
            let ftp = Surface {
                port: FTP,
                transport: Transport::Tcp,
                protocol: "ftp".into(),
                tls: None,
            };
            vec![f.decoy_with(&f.decoy, DECOY_IP, vec![ftp])]
        })),
        ..FarmOpts::default()
    })
    .await
}

/// The address of a `227` reply is the server's: the reference's lab address, the decoy's
/// here. Both become `{addr}`.
fn mask_pasv_address(t: &mut scenario::Transcript) {
    let re = regex::Regex::new(r"^227 Entering Passive Mode \(\d+,\d+,\d+,\d+,")
        .unwrap_or_else(|e| panic!("{e}"));
    for e in &mut t.events {
        let lines: Vec<String> = e
            .data
            .split_inclusive("\\n")
            .map(|l| {
                re.replace(l, "227 Entering Passive Mode ({addr},")
                    .into_owned()
            })
            .collect();
        e.data = lines.concat();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_farm_answers_the_vsftpd_reference_conversations_byte_for_byte() {
    let file = scenario::load_scenarios(&captured().join("scenarios.yaml"));
    let reference = scenario::load_transcripts(&captured().join("transcripts.json"));
    let mut farm = farm().await;
    let transport = net::TcpTransport {
        addr: farm.addr(DECOY_IP, FTP),
        tls: net::TlsClient::new(SNI),
    };
    // The farm sees the test client as itself.
    let own_ip = "127.0.0.1";
    let target = scenario::Target {
        own_ip: own_ip.to_owned(),
    };
    let mut failures = Vec::new();
    let mut sessions = 0;
    for id in REPLAYED {
        let s = file
            .scenarios
            .iter()
            .find(|s| s.id == *id)
            .unwrap_or_else(|| panic!("{id}: not in scenarios.yaml"));
        let r = reference
            .get(*id)
            .unwrap_or_else(|| panic!("{id}: no reference transcript"));
        let c = scenario::run(s, &transport, &target).await;
        let mut rn = scenario::normalise(r, s, engine_own_ip());
        let mut cn = scenario::normalise(&c, s, own_ip);
        // The reference's own files name 127.0.0.1 (`pasv_address`), which is the client here.
        for e in &mut rn.events {
            e.data = e.data.replace(own_ip, "{own_ip}");
        }
        mask_pasv_address(&mut rn);
        mask_pasv_address(&mut cn);
        if GATEWAY_HIDES_RESET.contains(id) {
            for (theirs, ours) in rn.events.iter().zip(&mut cn.events) {
                if theirs.end == "eof" && ours.end == "error" {
                    "eof".clone_into(&mut ours.end);
                }
            }
        }
        for d in scenario::compare(&rn, &cn) {
            failures.push(format!("{id}: {d}"));
        }
        // One session at a time, as the reference ran them: STAT reports the decoy's client
        // count, which counts the previous session until it has ended.
        sessions += 1;
        farm.wait_summaries(sessions).await;
    }
    assert!(
        failures.is_empty(),
        "{} difference(s):\n{}",
        failures.len(),
        failures.join("\n")
    );

    let v = farm.event_values();
    assert_events_valid(&v);
    // Logins are credential events judged by the decoy's honey accounts; no honey password
    // reaches a published event.
    let accepted = credentials(&v, "accepted");
    assert!(
        accepted.iter().any(|e| str_at(e, "/user/name") == "jsmith"
            && e.pointer("/rshoney/credential/honey_account") == Some(&Value::Bool(true))),
        "{accepted:?}"
    );
    let published = serde_json::to_string(&v).unwrap_or_default();
    assert!(!published.contains("Northwind2026!"));
    farm.stop().await;
}

/// The address the reference saw every client as (lab gateway).
fn engine_own_ip() -> &'static str {
    "10.231.9.2"
}

/// After `AUTH TLS` the handshake is the captured server's: it holds one group, secp256r1,
/// and follows the client's suite order.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn auth_tls_negotiates_as_the_reference_does() {
    let mut farm = farm().await;
    let mut s = TcpStream::connect(farm.addr(DECOY_IP, FTP))
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(reply(&mut s).await.starts_with("220 "));
    s.write_all(b"AUTH TLS\r\n")
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(reply(&mut s).await.starts_with("234 "));
    let (tls, got) = crate::svc_http::negotiate(s, &[]).await;
    assert_eq!(
        got,
        crate::svc_http::Negotiated {
            suite: "TLS13_AES_128_GCM_SHA256".into(),
            group: "secp256r1".into(),
            alpn: None,
        }
    );
    drop(tls);
    farm.stop().await;
}

/// One reply line of the control connection.
async fn reply(s: &mut TcpStream) -> String {
    let mut line = Vec::new();
    while !line.ends_with(b"\n") {
        let mut b = [0u8; 1];
        let n = s.read(&mut b).await.unwrap_or_else(|e| panic!("{e}"));
        assert!(n > 0, "closed after {line:?}");
        line.extend_from_slice(&b);
    }
    String::from_utf8_lossy(&line).into_owned()
}
