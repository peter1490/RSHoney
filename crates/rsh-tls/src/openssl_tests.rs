//! The same scripted client against `openssl s_server` and against this engine with a persona
//! that states what OpenSSL does: every case must end the same way for both. Measured with
//! OpenSSL 3.0.13 and 3.5.9; skips without one of those two series.
//!
//! * `RSH_TLS_OPENSSL=<path>` names the `openssl` to compare with (for another version than
//!   the system's).
//! * `RSH_TLS_OPENSSL_PORT=<port>` compares with a server already listening on that loopback
//!   port, such as `openssl s_server -rev` of another version in a container;
//!   `RSH_TLS_OPENSSL_SERIES` names its series (`3.0` or `3.5`, default `3.5`).
//! * `RSH_TLS_OPENSSL_REPORT=1` prints every outcome.

use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use rsh_base::TestEnv;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::codes::{CipherSuite, NamedGroup, content, ext, hs};
use crate::golden_tests::identity;
use crate::kx::Ephemeral;
use crate::persona::{
    DhParamsRule, DheRules, ExtensionRule, MissingSignatureAlgorithms, MissingSupportedGroups,
    NoCommonFfdhe, Preference, Reaction, RecordVersionRule, TlsPersona, UnofferedCurve,
};
use crate::probe::{build_client_hello, jarm_style_probes, probe_result};
use crate::server::accept;
use crate::testclient::*;

const T0: u64 = 1_767_225_600;

/// The OpenSSL release lines whose behaviour was measured.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Series {
    V30,
    V35,
}

/// The `openssl` to compare with and its series, when it is one that was measured.
pub(crate) fn openssl() -> Option<(PathBuf, Series)> {
    let tool = std::env::var_os("RSH_TLS_OPENSSL")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("openssl"));
    let version = Command::new(&tool).arg("version").output().ok()?.stdout;
    let series = if version.starts_with(b"OpenSSL 3.0.") {
        Series::V30
    } else if version.starts_with(b"OpenSSL 3.5.") {
        Series::V35
    } else {
        return None;
    };
    Some((tool, series))
}

/// A directory under the target directory for the reference server's files.
fn scratch() -> PathBuf {
    let exe = std::env::current_exe().expect("test executable");
    let dir = exe
        .parent()
        .expect("directory")
        .join(format!("rsh-tls-openssl-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("scratch directory");
    dir
}

/// A running `openssl s_server`.
pub(crate) struct Reference {
    child: Child,
    pub port: u16,
}

impl Drop for Reference {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Reference {
    pub(crate) fn start(tool: &std::path::Path, extra: &[&str]) -> Self {
        static KEYS: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
        let dir = KEYS.get_or_init(|| {
            let dir = scratch();
            for (name, key) in [
                ("rsa", &["rsa:2048"][..]),
                ("ec", &["ec", "-pkeyopt", "ec_paramgen_curve:prime256v1"]),
            ] {
                let out = Command::new(tool)
                    .args([
                        "req",
                        "-x509",
                        "-nodes",
                        "-days",
                        "2",
                        "-subj",
                        "/CN=localhost",
                    ])
                    .arg("-newkey")
                    .args(key)
                    .arg("-keyout")
                    .arg(dir.join(format!("{name}.key")))
                    .arg("-out")
                    .arg(dir.join(format!("{name}.pem")))
                    .output()
                    .expect("openssl req");
                assert!(
                    out.status.success(),
                    "openssl req: {}",
                    String::from_utf8_lossy(&out.stderr)
                );
            }
            dir
        });
        let mut command = Command::new(tool);
        command
            .args(["s_server", "-accept", "127.0.0.1:0", "-rev"])
            .arg("-cert")
            .arg(dir.join("rsa.pem"))
            .arg("-key")
            .arg(dir.join("rsa.key"))
            .arg("-dcert")
            .arg(dir.join("ec.pem"))
            .arg("-dkey")
            .arg(dir.join("ec.key"))
            .args(extra)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut child = command.spawn().expect("openssl s_server");
        let mut lines = BufReader::new(child.stdout.take().expect("stdout")).lines();
        let port = loop {
            let line = lines
                .next()
                .expect("s_server ended before accepting")
                .expect("s_server output");
            if let Some(address) = line.strip_prefix("ACCEPT ") {
                break address
                    .rsplit(':')
                    .next()
                    .and_then(|p| p.trim().parse().ok())
                    .expect("port");
            }
        };
        std::thread::spawn(move || lines.for_each(drop));
        Self { child, port }
    }
}

/// This engine on a loopback port, answering each line reversed as `s_server -rev` does.
pub(crate) async fn serve(persona: TlsPersona) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("address").port();
    let persona = Arc::new(persona);
    tokio::spawn(async move {
        while let Ok((io, _)) = listener.accept().await {
            let persona = persona.clone();
            tokio::spawn(async move {
                let env = TestEnv::new(T0, 7);
                let Ok((mut tls, _)) = accept(io, &persona, &identity(), &env).await else {
                    return;
                };
                let mut buf = [0u8; 4096];
                while let Ok(n @ 1..) = tls.read(&mut buf).await {
                    let mut line = buf[..n].to_vec();
                    let end = line.pop_if(|b| *b == b'\n');
                    line.reverse();
                    line.extend(end);
                    if tls.write_all(&line).await.is_err() || tls.flush().await.is_err() {
                        break;
                    }
                }
                let _ = tls.shutdown().await;
            });
        }
    });
    port
}

async fn connect(port: u16) -> Peer<TcpStream> {
    let io = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    Peer::new(io)
}

fn words(end: &End) -> String {
    match end {
        End::Alert(level, description) => format!("alert({level},{description})"),
        End::Eof => "closed".to_owned(),
        End::Protocol(what) => format!("protocol({what})"),
    }
}

/// How long a server may stay quiet before the case counts as ignored or unanswered.
const QUIET: Duration = Duration::from_millis(1500);

/// Sends a line and expects it back reversed.
async fn line(peer: &mut Peer<TcpStream>) -> String {
    let exchange = async {
        // A server that has already answered and closed may refuse the write: what it sent
        // is still there to be read.
        let _ = peer.send(content::APPLICATION_DATA, b"ping\n").await;
        peer.receive(5).await
    };
    match tokio::time::timeout(QUIET, exchange).await {
        Ok(Ok(back)) if back == b"gnip\n" => "ok".to_owned(),
        Ok(Ok(back)) => format!("data({back:?})"),
        Ok(Err(end)) => words(&end),
        Err(_) => "silent".to_owned(),
    }
}

/// What a server makes of raw bytes: the records it answers with, and whether it closes.
async fn raw(port: u16, bytes: &[u8]) -> String {
    let mut io = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    let _ = io.write_all(bytes).await;
    let mut got = Vec::new();
    let mut closed = false;
    loop {
        let mut buf = [0u8; 4096];
        match tokio::time::timeout(QUIET, io.read(&mut buf)).await {
            Ok(Ok(0) | Err(_)) => {
                closed = true;
                break;
            }
            Ok(Ok(n)) => got.extend_from_slice(&buf[..n]),
            Err(_) => break,
        }
        if got.len() > 65_536 {
            break;
        }
    }
    let mut out = Vec::new();
    let mut rest = got.as_slice();
    while let [t @ 20..=23, 3, _, a, b, tail @ ..] = rest {
        let len = usize::from(u16::from_be_bytes([*a, *b]));
        let body = tail.get(..len).unwrap_or(tail);
        let word = match (*t, body) {
            (21, [level, description]) => {
                format!(
                    "alert({level},{description})@3.{}",
                    rest.get(2).unwrap_or(&0)
                )
            }
            (22, [2, _, _, _, major, minor, rest @ ..]) => {
                // random, session ID, suite.
                let at = 33 + rest.get(32).copied().map_or(0, usize::from);
                let suite = rest.get(at..at + 2).unwrap_or(&[0, 0]);
                format!("hello({major}.{minor},{:02x}{:02x})", suite[0], suite[1])
            }
            _ => "flight".to_owned(),
        };
        if word != "flight" || !out.iter().any(|w: &String| w.starts_with("hello")) {
            out.push(word);
        }
        rest = tail.get(len..).unwrap_or(&[]);
    }
    if !rest.is_empty() {
        let start = &rest[..rest.len().min(12)];
        out.push(format!("bytes({:?})", String::from_utf8_lossy(start)));
    }
    out.push(if closed { "closed" } else { "open" }.to_owned());
    out.join(" ")
}

fn hello12() -> Hello {
    Hello::tls12(&[0xc02f, 0x009c])
}

/// The record faults of a TLS 1.2 handshake, by name.
async fn handshake12(port: u16, case: &str) -> String {
    let mut peer = connect(port).await;
    let alert = |level: u8, description: u8| record(content::ALERT, 0x0303, &[level, description]);
    let empty = |ctype: u8| record(ctype, 0x0303, &[]);
    let faults = &mut peer.faults12;
    match case {
        "heartbeat-before-ccs" => {
            faults.before_ccs = vec![record(content::HEARTBEAT, 0x0303, &[1, 0, 0])];
        }
        "heartbeat-before-finished" => {
            faults.sealed_before_finished = vec![(content::HEARTBEAT, vec![1, 0, 0])];
        }
        "ccs-twice" => faults.ccs_twice = true,
        "ccs-value-2" => faults.ccs_body = Some(vec![2]),
        "finished-short" => faults.finished_len_delta = -1,
        "finished-long" => faults.finished_len_delta = 1,
        "plain-handshake-after-ccs" => {
            faults.plain_after_ccs = vec![record(content::HANDSHAKE, 0x0303, &[0, 0, 0, 0])];
        }
        "empty-handshake-before-ccs" => faults.before_ccs = vec![empty(content::HANDSHAKE)],
        "empty-handshake-sealed" => {
            faults.sealed_before_finished = vec![(content::HANDSHAKE, Vec::new())];
        }
        "empty-data-sealed" => {
            faults.sealed_before_finished = vec![(content::APPLICATION_DATA, Vec::new())];
        }
        "user-canceled-before-ccs" => faults.before_ccs = vec![alert(1, 90)],
        "warning-before-ccs" => faults.before_ccs = vec![alert(1, 112)],
        "type99-before-ccs" => faults.before_ccs = vec![record(99, 0x0303, &[0; 4])],
        "type99-sealed" => faults.sealed_before_finished = vec![(99, vec![0; 4])],
        "split-cke-warning" => faults.split_cke = Some((content::ALERT, vec![1, 112])),
        "split-cke-data" => faults.split_cke = Some((content::APPLICATION_DATA, vec![1])),
        "split-cke-empty-data" => {
            faults.split_cke = Some((content::APPLICATION_DATA, Vec::new()));
        }
        "split-cke-ccs" => faults.split_cke = Some((content::CHANGE_CIPHER_SPEC, vec![1])),
        _ => {}
    }
    match tokio::time::timeout(QUIET, peer.handshake12(&hello12(), None)).await {
        Ok(Ok(_)) => line(&mut peer).await,
        Ok(Err(end)) => words(&end),
        Err(_) => "silent".to_owned(),
    }
}

/// The record faults of a TLS 1.3 handshake, by name.
async fn handshake13(port: u16, case: &str) -> String {
    let mut peer = connect(port).await;
    let env = TestEnv::new(T0, 5);
    let key = Ephemeral::generate(29, &env).expect("x25519");
    let ccs = |v: u8| record(content::CHANGE_CIPHER_SPEC, 0x0303, &[v]);
    let alert = |level: u8, description: u8| (content::ALERT, vec![level, description]);
    let faults = &mut peer.faults;
    match case {
        "heartbeat-sealed" => {
            faults.sealed_before_finished = vec![(content::HEARTBEAT, vec![1, 0, 0])];
        }
        "heartbeat-plain" => {
            faults.raw_before_finished = vec![record(content::HEARTBEAT, 0x0303, &[1, 0, 0])];
        }
        "ccs-once" => faults.raw_before_finished = vec![ccs(1)],
        "ccs-twice" => faults.raw_before_finished = vec![ccs(1), ccs(1)],
        "ccs-32" => faults.raw_before_finished = vec![ccs(1); 32],
        "ccs-33" => faults.raw_before_finished = vec![ccs(1); 33],
        "ccs-many" => faults.raw_before_finished = vec![ccs(1); 40],
        "ccs-value-2" => faults.raw_before_finished = vec![ccs(2)],
        "finished-short" => faults.finished_len_delta = -1,
        "finished-long" => faults.finished_len_delta = 1,
        "plain-handshake-after-keys" => {
            faults.raw_before_finished = vec![record(content::HANDSHAKE, 0x0303, &[0, 0, 0, 0])];
        }
        "plain-alert-after-keys" => {
            faults.raw_before_finished = vec![record(content::ALERT, 0x0303, &[1, 90])];
        }
        "empty-handshake-sealed" => {
            faults.sealed_before_finished = vec![(content::HANDSHAKE, Vec::new())];
        }
        "empty-data-sealed" => {
            faults.sealed_before_finished = vec![(content::APPLICATION_DATA, Vec::new())];
        }
        "user-canceled-sealed" => faults.sealed_before_finished = vec![alert(1, 90)],
        "user-canceled-fatal-sealed" => faults.sealed_before_finished = vec![alert(2, 90)],
        "warning-sealed" => faults.sealed_before_finished = vec![alert(1, 112)],
        "type99-sealed" => faults.sealed_before_finished = vec![(99, vec![0; 4])],
        _ => {}
    }
    let offer = Offer13 {
        hello: Hello::tls13(&[0x1301], &[(29, &key.public)]),
        retry: None,
        key: &key,
        psk: None,
        early_records: Vec::new(),
    };
    match tokio::time::timeout(QUIET, peer.handshake13(&offer)).await {
        Ok(Ok(_)) => line(&mut peer).await,
        Ok(Err(end)) => words(&end),
        Err(_) => "silent".to_owned(),
    }
}

/// Faults after a completed handshake.
async fn after(port: u16, tls13: bool, case: &str) -> String {
    let mut peer = connect(port).await;
    let env = TestEnv::new(T0, 5);
    let key = Ephemeral::generate(29, &env).expect("x25519");
    let done = tokio::time::timeout(QUIET, async {
        if tls13 {
            let offer = Offer13 {
                hello: Hello::tls13(&[0x1301], &[(29, &key.public)]),
                retry: None,
                key: &key,
                psk: None,
                early_records: Vec::new(),
            };
            peer.handshake13(&offer).await.map(drop)
        } else {
            peer.handshake12(&hello12(), None).await.map(drop)
        }
    })
    .await;
    if !matches!(done, Ok(Ok(()))) {
        return format!("handshake failed: {done:?}");
    }
    let (ctype, body): (u8, Vec<u8>) = match case {
        "heartbeat" => (content::HEARTBEAT, vec![1, 0, 0]),
        "ccs" => (content::CHANGE_CIPHER_SPEC, vec![1]),
        "empty-handshake" => (content::HANDSHAKE, Vec::new()),
        "empty-data" => (content::APPLICATION_DATA, Vec::new()),
        "user-canceled" => (content::ALERT, vec![1, 90]),
        "warning" => (content::ALERT, vec![1, 112]),
        "type99" => (99, vec![0; 4]),
        "plain-handshake" => {
            let plain = record(content::HANDSHAKE, 0x0303, &[0, 0, 0, 0]);
            let _ = peer.raw(&plain).await;
            return line(&mut peer).await;
        }
        _ => return "unknown case".to_owned(),
    };
    let _ = peer.send(ctype, &body).await;
    line(&mut peer).await
}

fn bare(extensions: Option<&[u8]>, suites: &[u16]) -> Vec<u8> {
    let mut body = vec![3, 3];
    body.extend([5u8; 32]);
    body.push(0);
    body.extend(vec16(&u16s(suites)));
    body.extend([1, 0]);
    if let Some(list) = extensions {
        body.extend(vec16(list));
    }
    let mut message = vec![hs::CLIENT_HELLO, 0];
    message.extend(vec16(&body));
    record(content::HANDSHAKE, 0x0301, &message)
}

/// An SSL 2.0-framed ClientHello offering `version` and the three-byte cipher specs.
pub(crate) fn sslv2(version: u16, specs: &[u32], challenge: usize) -> Vec<u8> {
    let mut body = vec![1];
    body.extend(version.to_be_bytes());
    body.extend(u16::try_from(specs.len() * 3).expect("short").to_be_bytes());
    body.extend(0u16.to_be_bytes());
    body.extend(u16::try_from(challenge).expect("short").to_be_bytes());
    for spec in specs {
        body.extend(&spec.to_be_bytes()[1..]);
    }
    body.extend(std::iter::repeat_n(7u8, challenge));
    let mut out = (0x8000 | u16::try_from(body.len()).expect("short"))
        .to_be_bytes()
        .to_vec();
    out.extend(body);
    out
}

/// Raw first flights.
fn first_flights() -> Vec<(&'static str, Vec<u8>)> {
    let good = hello12().record();
    let before = |extra: Vec<u8>| [extra.as_slice(), &good].concat();
    let after = |extra: Vec<u8>| [good.as_slice(), &extra].concat();
    let no_sigalgs = |suites: &[u16]| {
        Hello::tls12(suites)
            .without(ext::SIGNATURE_ALGORITHMS)
            .record()
    };
    let specs = [0x00_002f, 0x00_0035, 0x00_c02f, 0x01_0080];
    let v2 = sslv2(0x0303, &specs, 16);
    let mut v2_cut = v2.clone();
    v2_cut[8] = 5;
    // The hello in two records, with another record between them.
    let split = |between: Option<(u8, &[u8])>| {
        let message = hello12().encode();
        let (head, tail) = message.split_at(20);
        let mut out = record(content::HANDSHAKE, 0x0301, head);
        if let Some((ctype, body)) = between {
            out.extend(record(ctype, 0x0301, body));
        }
        out.extend(record(content::HANDSHAKE, 0x0301, tail));
        out
    };
    vec![
        ("split-hello", split(None)),
        (
            "split-hello-warning",
            split(Some((content::ALERT, &[1, 112]))),
        ),
        (
            "split-hello-data",
            split(Some((content::APPLICATION_DATA, &[1]))),
        ),
        (
            "split-hello-empty-data",
            split(Some((content::APPLICATION_DATA, &[]))),
        ),
        (
            "split-hello-heartbeat",
            split(Some((content::HEARTBEAT, &[1, 0, 0]))),
        ),
        (
            "split-hello-ccs",
            split(Some((content::CHANGE_CIPHER_SPEC, &[1]))),
        ),
        ("http-get", b"GET / HTTP/1.0\r\n\r\n".to_vec()),
        ("http-post", b"POST / HTTP/1.0\r\n\r\n".to_vec()),
        ("http-options", b"OPTIONS * HTTP/1.0\r\n\r\n".to_vec()),
        ("ssh-banner", b"SSH-2.0-client\r\n".to_vec()),
        ("type99", record(99, 0x0301, &[0; 8])),
        ("type99-version-2", record(99, 0x0201, &[0; 8])),
        ("handshake-version-2", record(22, 0x0201, &[0; 8])),
        (
            "heartbeat-first",
            before(record(content::HEARTBEAT, 0x0301, &[1, 0, 0])),
        ),
        (
            "ccs-first",
            before(record(content::CHANGE_CIPHER_SPEC, 0x0301, &[1])),
        ),
        (
            "data-first",
            before(record(content::APPLICATION_DATA, 0x0301, &[1])),
        ),
        (
            "empty-handshake-first",
            before(record(content::HANDSHAKE, 0x0301, &[])),
        ),
        (
            "empty-data-first",
            before(record(content::APPLICATION_DATA, 0x0301, &[])),
        ),
        (
            "warning-first",
            before(record(content::ALERT, 0x0301, &[1, 112])),
        ),
        (
            "user-canceled-first",
            before(record(content::ALERT, 0x0301, &[1, 90])),
        ),
        (
            "hello-then-heartbeat",
            after(record(content::HEARTBEAT, 0x0303, &[1, 0, 0])),
        ),
        (
            "hello-then-empty-handshake",
            after(record(content::HANDSHAKE, 0x0303, &[])),
        ),
        ("hello-then-type99", after(record(99, 0x0303, &[0; 4]))),
        ("bare-ecdhe", bare(None, &[0xc02f, 0xc013])),
        ("bare-rsa", bare(None, &[0x009c, 0x002f])),
        ("empty-block-rsa", bare(Some(&[]), &[0x009c, 0x002f])),
        ("no-sigalgs-ecdhe", no_sigalgs(&[0xc02f, 0xc013])),
        ("no-sigalgs-rsa", no_sigalgs(&[0x009c, 0x002f])),
        ("sslv2", v2.clone()),
        ("sslv2-tls10", sslv2(0x0301, &specs, 16)),
        ("sslv2-ssl2", sslv2(0x0002, &specs, 16)),
        ("sslv2-unknown-cipher", sslv2(0x0303, &[0x00_fefe], 16)),
        ("sslv2-only-v2-ciphers", sslv2(0x0303, &[0x01_0080], 16)),
        ("sslv2-no-cipher", sslv2(0x0303, &[], 16)),
        ("sslv2-long-challenge", sslv2(0x0303, &specs, 48)),
        ("sslv2-short-challenge", sslv2(0x0303, &specs, 4)),
        ("sslv2-bad-lengths", v2_cut),
        ("sslv2-scsv", sslv2(0x0303, &[0x00_002f, 0x00_00ff], 16)),
        ("sslv2-tls13", sslv2(0x0304, &specs, 16)),
        ("no-ciphers", bare(None, &[])),
        ("no-ciphers-ext", {
            let mut hello = hello12();
            hello.suites.clear();
            hello.record()
        }),
    ]
}

const CASES12: &[&str] = &[
    "clean",
    "heartbeat-before-ccs",
    "heartbeat-before-finished",
    "ccs-twice",
    "ccs-value-2",
    "finished-short",
    "finished-long",
    "plain-handshake-after-ccs",
    "empty-handshake-before-ccs",
    "empty-handshake-sealed",
    "empty-data-sealed",
    "user-canceled-before-ccs",
    "warning-before-ccs",
    "type99-before-ccs",
    "type99-sealed",
    "split-cke-warning",
    "split-cke-data",
    "split-cke-empty-data",
    "split-cke-ccs",
];

const CASES13: &[&str] = &[
    "clean",
    "heartbeat-sealed",
    "heartbeat-plain",
    "ccs-once",
    "ccs-twice",
    "ccs-32",
    "ccs-33",
    "ccs-many",
    "ccs-value-2",
    "finished-short",
    "finished-long",
    "plain-handshake-after-keys",
    "plain-alert-after-keys",
    "empty-handshake-sealed",
    "empty-data-sealed",
    "user-canceled-sealed",
    "user-canceled-fatal-sealed",
    "warning-sealed",
    "type99-sealed",
];

const AFTER: &[&str] = &[
    "heartbeat",
    "ccs",
    "empty-handshake",
    "empty-data",
    "user-canceled",
    "warning",
    "type99",
    "plain-handshake",
];

async fn outcomes(port: u16) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for case in CASES12 {
        out.push((format!("1.2 {case}"), handshake12(port, case).await));
    }
    for case in CASES13 {
        out.push((format!("1.3 {case}"), handshake13(port, case).await));
    }
    for case in AFTER {
        out.push((format!("1.2 after {case}"), after(port, false, case).await));
        out.push((format!("1.3 after {case}"), after(port, true, case).await));
    }
    for (case, bytes) in first_flights() {
        out.push((format!("first {case}"), raw(port, &bytes).await));
    }
    out
}

/// The interop persona with its reactions set to what this OpenSSL series was measured to do,
/// at its default security level.
pub(crate) fn openssl_like(series: Series) -> TlsPersona {
    let text = include_str!("../tests/fixtures/illustrative-interop.yaml");
    let mut persona: TlsPersona = serde_yaml_ng::from_str(text).expect("yaml");
    persona.versions.truncate(2);
    persona.tls12_missing_signature_algorithms = MissingSignatureAlgorithms::RefuseHandshake;
    persona.tls12_missing_supported_groups = MissingSupportedGroups::NoEcdhe;
    persona.tls12_unoffered_ecdsa_curve = UnofferedCurve::Skip;
    persona.records.initial_record_version = RecordVersionRule::ClientHello;
    let r = &mut persona.reactions;
    r.sslv2_hello = Reaction::Continue;
    r.first_record_unknown_type = Some(Reaction::alert(10));
    r.unknown_record_type = Some(Reaction::alert(10));
    r.alert_before_hello = Some(Reaction::alert(10));
    r.unanswered_heartbeat = Some(Reaction::alert(10));
    r.hello_without_extensions = Some(Reaction::alert(40));
    r.hello_empty_extensions_block = Some(Reaction::alert(40));
    r.tls13_repeated_ccs = Some(Reaction::Continue);
    r.tls13_plaintext_record = Some(Reaction::alert(10));
    r.tls13_plaintext_alert = Some(Reaction::Continue);
    r.tls13_empty_handshake_record = Some(Reaction::alert(10));
    r.tls13_user_canceled = Some(Reaction::Continue);
    r.finished_length = Some(Reaction::alert(50));
    // Where the two series differ; 3.5 answers like any unexpected message and any
    // malformed hello, which is the unset behaviour.
    if series == Series::V30 {
        r.tls13_bad_ccs = Some(Reaction::alert(47));
        r.empty_cipher_list = Some(Reaction::alert(47));
    }
    persona
}

/// The interop persona for TLS 1.3 and 1.2 with none of the fields [`openssl_like`] sets.
fn plain() -> TlsPersona {
    let text = include_str!("../tests/fixtures/illustrative-interop.yaml");
    let mut persona: TlsPersona = serde_yaml_ng::from_str(text).expect("yaml");
    persona.versions.truncate(2);
    persona
}

/// The same cases against this engine alone, for machines without OpenSSL. Each line is a
/// case, what [`openssl_like`] answers (equal to OpenSSL 3.0.13 where the test below ran),
/// and what a persona without those fields answers, which is what the engine did before the
/// fields existed. `RSH_TLS_OUTCOMES_WRITE=1` rewrites the file.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fault_outcomes_are_those_recorded() {
    let like = outcomes(serve(openssl_like(Series::V30)).await).await;
    let plain = outcomes(serve(plain()).await).await;
    let got: Vec<String> = like
        .iter()
        .zip(&plain)
        .map(|((case, a), (_, b))| format!("{case}\t{a}\t{b}"))
        .collect();
    if std::env::var_os("RSH_TLS_OUTCOMES_WRITE").is_some() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/golden/fault-outcomes.txt"
        );
        std::fs::write(path, got.join("\n") + "\n").expect("write outcomes");
        return;
    }
    let want: Vec<&str> = include_str!("../tests/golden/fault-outcomes.txt")
        .lines()
        .collect();
    let differ: Vec<String> = got
        .iter()
        .zip(&want)
        .filter(|(g, w)| g != *w)
        .map(|(g, w)| format!("got  {g}\nwant {w}"))
        .collect();
    assert!(differ.is_empty(), "{}", differ.join("\n"));
    assert_eq!(got.len(), want.len());
}

/// A whole handshake that starts with an SSL 2.0-compatible hello.
async fn handshake_from_sslv2(port: u16, version: u16) -> String {
    let mut peer = connect(port).await;
    let specs = [0x00_c02f, 0x00_002f, 0x00_00ff];
    let framed = sslv2(version, &specs, 16);
    let mut hello = Hello::tls12(&[0xc02f, 0x002f]);
    hello.legacy_version = version;
    hello.random = [0; 32];
    hello.random[16..].fill(7);
    hello.extensions.clear();
    peer.sslv2 = Some(framed[2..].to_vec());
    match tokio::time::timeout(QUIET, peer.handshake12(&hello, None)).await {
        Ok(Ok(done)) => format!(
            "{:04x} {:04x} {}",
            done.server_hello.version,
            done.server_hello.suite,
            line(&mut peer).await
        ),
        Ok(Err(end)) => words(&end),
        Err(_) => "silent".to_owned(),
    }
}

/// OpenSSL below security level 1, as older products and Postfix's configuration run it: old
/// versions on, a hello without signature algorithms served, the SSL 2.0 framing accepted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn old_hellos_are_served_as_openssl_serves_them() {
    let running = std::env::var("RSH_TLS_OPENSSL_PORT_LEVEL0")
        .ok()
        .and_then(|p| p.parse::<u16>().ok());
    let started;
    let (port, series) = match running {
        Some(port) => (port, Series::V35),
        None => {
            let Some((tool, series)) = openssl() else {
                eprintln!("SKIP: no OpenSSL 3.0 or 3.5 command line");
                return;
            };
            started = Reference::start(&tool, &["-cipher", "ALL:@SECLEVEL=0"]);
            (started.port, series)
        }
    };
    let mut persona = openssl_like(series);
    let text = include_str!("../tests/fixtures/illustrative-interop.yaml");
    persona.versions = serde_yaml_ng::from_str::<TlsPersona>(text)
        .expect("yaml")
        .versions;
    persona.tls12_missing_signature_algorithms = MissingSignatureAlgorithms::AssumeSha1;
    persona.reactions.hello_without_extensions = None;
    persona.reactions.hello_empty_extensions_block = None;
    let ours = serve(persona).await;

    let mut differ = Vec::new();
    let flights = first_flights();
    let wanted = |name: &str| name.starts_with("sslv2") || name.starts_with("bare");
    for (case, bytes) in flights.iter().filter(|f| wanted(f.0)) {
        // A server flight ends with the two sides waiting for each other.
        let (reference, candidate) = (raw(port, bytes).await, raw(ours, bytes).await);
        if std::env::var_os("RSH_TLS_OPENSSL_REPORT").is_some() {
            eprintln!("{case:40} openssl: {reference:40} ours: {candidate}");
        }
        if reference != candidate {
            differ.push(format!("{case}: openssl {reference}, ours {candidate}"));
        }
    }
    for version in [0x0303, 0x0302, 0x0301] {
        let reference = handshake_from_sslv2(port, version).await;
        let candidate = handshake_from_sslv2(ours, version).await;
        if reference != candidate {
            differ.push(format!(
                "sslv2 handshake {version:04x}: openssl {reference}, ours {candidate}"
            ));
        }
        assert!(candidate.ends_with(" ok"), "{version:04x}: {candidate}");
    }
    assert!(differ.is_empty(), "{}", differ.join("\n"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn faults_end_as_openssl_ends_them() {
    let running = std::env::var("RSH_TLS_OPENSSL_PORT")
        .ok()
        .and_then(|p| p.parse::<u16>().ok());
    let started;
    let (port, series) = match running {
        Some(port) => match std::env::var("RSH_TLS_OPENSSL_SERIES").as_deref() {
            Ok("3.0") => (port, Series::V30),
            _ => (port, Series::V35),
        },
        None => {
            let Some((tool, series)) = openssl() else {
                eprintln!("SKIP: no OpenSSL 3.0 or 3.5 command line");
                return;
            };
            started = Reference::start(&tool, &[]);
            (started.port, series)
        }
    };
    let ours = serve(openssl_like(series)).await;
    let theirs = outcomes(port).await;
    let ours = outcomes(ours).await;
    let report = std::env::var_os("RSH_TLS_OPENSSL_REPORT").is_some();
    let mut differ = Vec::new();
    for ((case, reference), (_, candidate)) in theirs.iter().zip(&ours) {
        if report {
            eprintln!("{case:40} openssl: {reference:40} ours: {candidate}");
        }
        // Known: OpenSSL 3.0.13 answers a ChangeCipherSpec that comes before any hello with
        // record version 0x0303 although the record carried 0x0301, unlike every other
        // record it refuses there. Only the version differs.
        let reference = match case.as_str() {
            "first ccs-first" => &reference.replace("@3.3", "@3.1"),
            _ => reference,
        };
        if reference != candidate {
            differ.push(format!("{case}: openssl {reference}, ours {candidate}"));
        }
    }
    assert!(differ.is_empty(), "{}", differ.join("\n"));
}

// ----- The shape of tickets -----

/// The tickets of two TLS 1.2 handshakes and of one TLS 1.3 handshake.
async fn tickets_of(port: u16) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for _ in 0..2 {
        let mut peer = connect(port).await;
        let done = peer.handshake12(&hello12(), None).await.expect("TLS 1.2");
        out.push(done.session.ticket.expect("a ticket"));
    }
    let mut peer = connect(port).await;
    let env = TestEnv::new(T0, 11);
    let key = Ephemeral::generate(29, &env).expect("x25519");
    let offer = Offer13 {
        hello: Hello::tls13(&[0x1301], &[(29, &key.public)]),
        retry: None,
        key: &key,
        psk: None,
        early_records: Vec::new(),
    };
    let done = peer.handshake13(&offer).await.expect("TLS 1.3");
    assert_eq!(line(&mut peer).await, "ok");
    out.extend(peer.take_tickets(&done).into_iter().map(|t| t.identity));
    out
}

/// What `sessions.ticket_key_name_len: 16` imitates, and that one length does not fit both
/// versions.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn openssl_tickets_begin_with_the_name_of_its_ticket_key() {
    let Some((tool, _)) = openssl() else {
        eprintln!("SKIP: no OpenSSL 3.0 or 3.5 command line");
        return;
    };
    let reference = Reference::start(&tool, &[]);
    let tickets = tickets_of(reference.port).await;
    assert!(tickets.len() >= 3, "{}", tickets.len());
    for ticket in &tickets {
        assert_eq!(ticket[..16], tickets[0][..16]);
    }
    assert_ne!(tickets[0][16..32], tickets[1][16..32]);
    assert_eq!(tickets[0].len(), tickets[1].len());
    assert_ne!(tickets[0].len(), tickets[2].len(), "TLS 1.2 and 1.3");
}

// ----- The facts that JARM, JA3S and JA4S are computed from -----

/// The first record of the answer to `hello`: a ServerHello as its legacy version and, in the
/// form of [`probe_result`], cipher suite, selected version, ALPN and the extensions in the
/// order sent; anything else as its alert or close.
async fn hello_facts(port: u16, hello: &[u8]) -> String {
    let mut io = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    let _ = io.write_all(hello).await;
    let mut seen = Vec::new();
    let mut buf = [0u8; 4096];
    let read = async {
        loop {
            if let Some(&[_, _, _, a, b]) = seen.get(..5)
                && seen.len() >= 5 + usize::from(u16::from_be_bytes([a, b]))
            {
                break;
            }
            match io.read(&mut buf).await {
                Ok(n @ 1..) => seen.extend_from_slice(&buf[..n]),
                _ => break,
            }
        }
    };
    let _ = tokio::time::timeout(QUIET, read).await;
    match seen.first() {
        Some(&content::HANDSHAKE) => {
            let length = usize::from(u16::from_be_bytes([seen[3], seen[4]]));
            format!(
                "legacy={:02x}{:02x} {}",
                seen[9],
                seen[10],
                probe_result(&seen[..5 + length])
            )
        }
        Some(&content::ALERT) => format!("alert({},{})", seen[5], seen[6]),
        _ => "closed".to_owned(),
    }
}

/// The ten JARM-style hellos, then hellos that only an engine with the CCM, ARIA and Camellia
/// suites and the x448 and secp521r1 groups answers as OpenSSL does.
fn fingerprint_hellos() -> Vec<(String, Vec<u8>)> {
    let env = TestEnv::new(T0, 3);
    let mut out: Vec<(String, Vec<u8>)> = jarm_style_probes()
        .into_iter()
        .map(|spec| {
            let hello = build_client_hello(&spec, "localhost", &env);
            (spec.name.to_owned(), hello)
        })
        .collect();
    let families: [(&str, &[u16]); 4] = [
        ("ccm", &[0xc09c, 0xc09d, 0xc09e, 0xc09f, 0xc0ac, 0xc0ad]),
        ("aria", &[0xc050, 0xc061, 0xc05c, 0xc053, 0xc060, 0xc051]),
        (
            "camellia",
            &[0x0041, 0x00c4, 0xc076, 0xc077, 0xc073, 0x0084],
        ),
        ("gcm", &[0xc02f, 0xc030, 0x009e]),
    ];
    for (family, suites) in families {
        for (order, groups) in [("x448", &[30u16, 29][..]), ("p521", &[25, 23])] {
            let mut hello = Hello::tls12(suites).set(supported_groups(groups));
            hello.random = [9; 32];
            out.push((format!("{family}-{order}"), hello.record()));
            hello.suites.reverse();
            out.push((format!("{family}-{order}-reversed"), hello.record()));
        }
    }
    for group in [30u16, 25, 23] {
        let key = Ephemeral::generate(group, &env).expect("group");
        let mut hello = Hello::tls13(&[0x1304, 0x1301, 0x1302], &[(group, &key.public)])
            .set(supported_groups(&[group, 29]));
        hello.random = [9; 32];
        out.push((format!("tls13-group-{group}"), hello.record()));
        // No share for the group the server prefers: a HelloRetryRequest may follow.
        let mut retry = Hello::tls13(&[0x1301], &[]).set(supported_groups(&[group, 29]));
        retry.random = [9; 32];
        out.push((format!("tls13-retry-{group}"), retry.record()));
    }
    out
}

/// The codes of `openssl ciphers -s -V list`: what `s_server -cipher list` can choose from,
/// in its order.
fn openssl_suites(tool: &std::path::Path, list: &str) -> Vec<CipherSuite> {
    let out = Command::new(tool)
        .args(["ciphers", "-s", "-V", list])
        .output()
        .expect("openssl ciphers");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| {
            let code = line.split_whitespace().next()?;
            let (high, low) = code.split_once(',')?;
            let byte = |s: &str| u8::from_str_radix(s.trim_start_matches("0x"), 16).ok();
            Some(CipherSuite(u16::from_be_bytes([byte(high)?, byte(low)?])))
        })
        .collect()
}

/// The persona for an `s_server` started with these settings: what a compiler of personas
/// would write from observing it.
fn compiled(series: Series, suites: Vec<CipherSuite>, server_preference: bool) -> TlsPersona {
    let mut persona = openssl_like(series);
    persona.cipher_suites = suites;
    let preference = if server_preference {
        Preference::Server
    } else {
        Preference::Client
    };
    persona.cipher_preference = preference;
    persona.group_preference = preference;
    persona.groups = [29, 23, 30, 25, 24].map(NamedGroup).to_vec();
    persona.dhe = Some(DheRules {
        params: DhParamsRule::Named {
            group: NamedGroup(256),
        },
        negotiate_ffdhe: false,
        on_no_common_ffdhe: NoCommonFfdhe::SkipDhe,
        pad_public_value: true,
        exponent_bits: 0,
        anonymous: Vec::new(),
    });
    // The order OpenSSL writes them in; `s_server` without `-servername` does not
    // acknowledge the name.
    persona.server_hello.tls12_extensions = [
        ext::RENEGOTIATION_INFO,
        ext::EC_POINT_FORMATS,
        ext::SESSION_TICKET,
        ext::ALPN,
        ext::EXTENDED_MASTER_SECRET,
    ]
    .map(ExtensionRule::new)
    .to_vec();
    persona.alpn.protocols = vec!["http/1.1".to_owned()];
    persona.alpn.on_no_overlap = Reaction::alert(120);
    persona.hello_retry.extensions = [ext::SUPPORTED_VERSIONS, ext::KEY_SHARE]
        .map(ExtensionRule::new)
        .to_vec();
    persona
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn server_hellos_are_those_of_openssl_to_the_fingerprinting_hellos() {
    let Some((tool, series)) = openssl() else {
        eprintln!("SKIP: no OpenSSL 3.0 or 3.5 command line");
        return;
    };
    let hellos = fingerprint_hellos();
    let mut differ = Vec::new();
    let mut hellos_answered = 0;
    for list in ["DEFAULT", "AESCCM:CAMELLIA:ARIA"] {
        for server_preference in [false, true] {
            let mut arguments = vec![
                "-cipher",
                list,
                "-groups",
                "X25519:P-256:X448:P-521:P-384",
                "-alpn",
                "http/1.1",
            ];
            if server_preference {
                arguments.push("-serverpref");
            }
            let reference = Reference::start(&tool, &arguments);
            let persona = compiled(series, openssl_suites(&tool, list), server_preference);
            persona.validate().expect("valid persona");
            let ours = serve(persona).await;
            for (name, hello) in &hellos {
                let theirs = hello_facts(reference.port, hello).await;
                let ours = hello_facts(ours, hello).await;
                if std::env::var_os("RSH_TLS_OPENSSL_REPORT").is_some() {
                    eprintln!("{list} {server_preference} {name:28} openssl: {theirs}");
                }
                hellos_answered += usize::from(theirs.starts_with("legacy="));
                if theirs != ours {
                    differ.push(format!(
                        "{list} serverpref={server_preference} {name}: openssl {theirs}, ours {ours}"
                    ));
                }
            }
        }
    }
    assert!(differ.is_empty(), "{}", differ.join("\n"));
    // The comparison is of server hellos, not of two servers refusing everything.
    assert!(hellos_answered > hellos.len() * 2, "{hellos_answered}");
}
