//! Interoperability with `openssl s_client` and `curl`. Each test skips (passes with a note)
//! when the tool is missing.

mod common;

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use common::{
    After, GREETING, find_tool, outcome_with, persona, pki, roots_pem, scratch_dir, serve_once,
    unique,
};
use rsh_tls::codes::{CipherSuite, NamedGroup, ProtocolVersion};
use rsh_tls::{ServerIdentity, TlsPersona};

fn openssl() -> Option<PathBuf> {
    find_tool(&[
        "/opt/homebrew/bin/openssl",
        "/usr/local/bin/openssl",
        "openssl",
    ])
    .filter(|p| {
        // LibreSSL's s_client lacks -keylogfile; require OpenSSL 3.
        Command::new(p)
            .arg("version")
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).starts_with("OpenSSL 3"))
            .unwrap_or(false)
    })
}

struct ClientRun {
    exit_ok: bool,
    stdout: String,
    stderr: String,
    keylog: String,
}

/// Runs `s_client`: waits for the server greeting, sends `ping`, waits for the server to
/// close. Returns what the client saw.
fn s_client(tool: &Path, port: u16, dir: &Path, args: &[&str]) -> ClientRun {
    let keylog = dir.join(format!("keylog-{}.txt", unique()));
    let _ = std::fs::remove_file(&keylog);
    let mut cmd = Command::new(tool);
    cmd.arg("s_client")
        .arg("-connect")
        .arg(format!("127.0.0.1:{port}"))
        .args([
            "-servername",
            "localhost",
            "-verify_hostname",
            "localhost",
            "-verify_return_error",
            "-quiet",
        ])
        .arg("-CAfile")
        .arg(roots_pem())
        .arg("-keylogfile")
        .arg(&keylog)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => panic!("spawn s_client: {e}"),
    };
    let (tx, rx) = mpsc::channel::<String>();
    let stdout = child.stdout.take();
    let reader = std::thread::spawn(move || {
        let mut all = String::new();
        if let Some(out) = stdout {
            for line in BufReader::new(out).lines() {
                let Ok(line) = line else { break };
                all.push_str(&line);
                all.push('\n');
                let _ = tx.send(line);
            }
        }
        all
    });
    let stderr = child.stderr.take();
    let err_reader = std::thread::spawn(move || {
        let mut s = String::new();
        if let Some(mut e) = stderr {
            let _ = std::io::Read::read_to_string(&mut e, &mut s);
        }
        s
    });
    // Wait for the greeting.
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut greeted = false;
    while Instant::now() < deadline {
        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(line) if line.contains(GREETING) => {
                greeted = true;
                break;
            }
            Ok(_) => {}
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if matches!(child.try_wait(), Ok(Some(_))) {
                    break;
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    if greeted && let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(b"ping\n");
        let _ = stdin.flush();
    }
    let deadline = Instant::now() + Duration::from_secs(15);
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Some(s),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(50)),
            _ => {
                let _ = child.kill();
                break child.wait().ok();
            }
        }
    };
    let stdout = reader.join().unwrap_or_default();
    let stderr = err_reader.join().unwrap_or_default();
    ClientRun {
        exit_ok: greeted && status.is_some_and(|s| s.success()),
        stdout,
        stderr,
        keylog: std::fs::read_to_string(&keylog).unwrap_or_default(),
    }
}

/// One s_client exchange against a persona. Returns the server's handshake info.
async fn exchange(
    p: TlsPersona,
    identity: Arc<ServerIdentity>,
    args: &[&str],
) -> Option<rsh_tls::HandshakeInfo> {
    let tool = match openssl() {
        Some(t) => t,
        None => {
            eprintln!("SKIP: OpenSSL 3 s_client not found");
            return None;
        }
    };
    let dir = scratch_dir("openssl");
    let (addr, server) = serve_once(p, identity, 11, After::Greet).await;
    let args: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
    let client = tokio::task::spawn_blocking(move || {
        let a: Vec<&str> = args.iter().map(String::as_str).collect();
        s_client(&tool, addr.port(), &dir, &a)
    });
    let client = match client.await {
        Ok(c) => c,
        Err(e) => panic!("client thread: {e}"),
    };
    let o = outcome_with(server, &format!("client stderr:\n{}", client.stderr)).await;
    let info = match o.result {
        Ok(i) => i,
        Err(e) => panic!(
            "server failed: {:?}\nclient stderr:\n{}",
            e.kind, client.stderr
        ),
    };
    assert!(
        client.exit_ok,
        "s_client failed\nstdout:\n{}\nstderr:\n{}",
        client.stdout, client.stderr
    );
    assert!(
        client.stdout.contains(GREETING),
        "server->client data not received"
    );
    assert_eq!(o.received, b"ping\n", "client->server data not received");
    for line in &info.keylog {
        assert!(
            client.keylog.contains(line),
            "key-log line missing from OpenSSL's file: {line}\n{}",
            client.keylog
        );
    }
    Some(info)
}

fn check(
    info: Option<rsh_tls::HandshakeInfo>,
    version: ProtocolVersion,
    suite: u16,
) -> Option<rsh_tls::HandshakeInfo> {
    let info = info?;
    assert_eq!(info.version, version);
    assert_eq!(info.cipher_suite, CipherSuite(suite));
    Some(info)
}

fn interop() -> TlsPersona {
    persona("illustrative-interop.yaml")
}

#[tokio::test]
async fn openssl_tls13_default() {
    let info = exchange(interop(), pki().identity.clone(), &["-tls1_3"]).await;
    // OpenSSL lists AES-256-GCM first; the persona follows the client's order.
    check(info, ProtocolVersion::TLS13, 0x1302);
}

#[tokio::test]
async fn openssl_tls13_chacha_and_aes128() {
    let info = exchange(
        interop(),
        pki().identity.clone(),
        &["-tls1_3", "-ciphersuites", "TLS_CHACHA20_POLY1305_SHA256"],
    )
    .await;
    check(info, ProtocolVersion::TLS13, 0x1303);
    let info = exchange(
        interop(),
        pki().identity.clone(),
        &["-tls1_3", "-ciphersuites", "TLS_AES_128_GCM_SHA256"],
    )
    .await;
    check(info, ProtocolVersion::TLS13, 0x1301);
}

#[tokio::test]
async fn openssl_tls13_hello_retry() {
    let mut p = interop();
    p.groups = vec![NamedGroup(24)];
    let info = exchange(
        p,
        pki().identity.clone(),
        &["-tls1_3", "-groups", "X25519:P-384"],
    )
    .await;
    if let Some(info) = check(info, ProtocolVersion::TLS13, 0x1302) {
        assert!(info.hello_retry);
        assert_eq!(info.group, Some(NamedGroup(24)));
    }
}

#[tokio::test]
async fn openssl_tls13_rsa_certificate() {
    let info = exchange(
        interop(),
        pki().rsa_only(),
        &["-tls1_3", "-sigalgs", "rsa_pss_rsae_sha384"],
    )
    .await;
    if let Some(info) = check(info, ProtocolVersion::TLS13, 0x1302) {
        assert_eq!(info.signature_scheme.map(|s| s.0), Some(0x0805));
    }
}

#[tokio::test]
async fn openssl_tls12_suites() {
    for (cipher, code) in [
        ("ECDHE-RSA-AES128-GCM-SHA256", 0xc02f),
        ("ECDHE-ECDSA-AES256-GCM-SHA384", 0xc02c),
        ("ECDHE-ECDSA-CHACHA20-POLY1305", 0xcca9),
        ("ECDHE-RSA-AES256-SHA384", 0xc028),
        ("ECDHE-ECDSA-AES128-SHA256", 0xc023),
        ("ECDHE-RSA-AES128-SHA", 0xc013),
        ("ECDHE-ECDSA-AES256-SHA", 0xc00a),
        ("AES128-GCM-SHA256", 0x009c),
        ("AES256-GCM-SHA384", 0x009d),
        ("AES256-SHA256", 0x003d),
        ("AES128-SHA", 0x002f),
    ] {
        let info = exchange(
            interop(),
            pki().identity.clone(),
            &["-tls1_2", "-cipher", cipher],
        )
        .await;
        if let Some(info) = check(info, ProtocolVersion::TLS12, code) {
            assert!(info.extended_master_secret, "{cipher}");
        } else {
            return;
        }
    }
}

#[tokio::test]
async fn openssl_tls12_without_ems_and_with_tickets_off() {
    let mut p = interop();
    p.server_hello
        .tls12_extensions
        .retain(|r| r.ext_type.0 != 23);
    p.sessions.tls12_tickets = false;
    let info = exchange(
        p,
        pki().identity.clone(),
        &["-tls1_2", "-cipher", "ECDHE-RSA-AES128-GCM-SHA256"],
    )
    .await;
    if let Some(info) = check(info, ProtocolVersion::TLS12, 0xc02f) {
        assert!(!info.extended_master_secret);
    }
}

#[tokio::test]
async fn openssl_tls11_and_tls10_cbc() {
    for (flag, cipher, version, code) in [
        (
            "-tls1_1",
            "ECDHE-RSA-AES128-SHA",
            ProtocolVersion::TLS11,
            0xc013,
        ),
        ("-tls1_1", "AES256-SHA", ProtocolVersion::TLS11, 0x0035),
        (
            "-tls1",
            "ECDHE-ECDSA-AES128-SHA",
            ProtocolVersion::TLS10,
            0xc009,
        ),
        ("-tls1", "AES128-SHA", ProtocolVersion::TLS10, 0x002f),
        (
            "-tls1",
            "ECDHE-RSA-AES256-SHA",
            ProtocolVersion::TLS10,
            0xc014,
        ),
    ] {
        let c = format!("{cipher}:@SECLEVEL=0");
        let info = exchange(interop(), pki().identity.clone(), &[flag, "-cipher", &c]).await;
        if check(info, version, code).is_none() {
            return;
        }
    }
}

#[tokio::test]
async fn openssl_downgrade_sentinel_is_detected() {
    // A TLS 1.3-capable persona answering a TLS 1.2-max client puts DOWNGRD\x01 in the
    // random; OpenSSL ignores it then (it is only checked by 1.3-capable clients).
    let info = exchange(
        interop(),
        pki().identity.clone(),
        &["-tls1_2", "-cipher", "ECDHE-RSA-AES128-GCM-SHA256"],
    )
    .await;
    if let Some(info) = info {
        let sh = rsh_tls::describe::ServerHelloSummary::parse(
            info.server_hello_raw.get(4..).unwrap_or(&[]),
        );
        assert_eq!(sh.and_then(|s| s.downgrade_sentinel), Some(1));
    }
}

#[tokio::test]
async fn curl_https_get() {
    let Some(curl) = find_tool(&["/opt/homebrew/opt/curl/bin/curl", "/usr/bin/curl", "curl"])
    else {
        eprintln!("SKIP: curl not found");
        return;
    };
    for extra in [
        vec![],
        vec!["--tlsv1.2", "--tls-max", "1.2"],
        vec!["--tlsv1.3"],
    ] {
        let (addr, server) = serve_once(interop(), pki().identity.clone(), 13, After::Http).await;
        let port = addr.port();
        let curl = curl.clone();
        let extra2: Vec<String> = extra.iter().map(|s| (*s).to_string()).collect();
        let out = tokio::task::spawn_blocking(move || {
            Command::new(&curl)
                .args(["-sS", "--http1.1", "--max-time", "15", "--cacert"])
                .arg(roots_pem())
                .arg("--resolve")
                .arg(format!("localhost:{port}:127.0.0.1"))
                .args(&extra2)
                .arg(format!("https://localhost:{port}/probe"))
                .output()
        })
        .await;
        let out = match out {
            Ok(Ok(o)) => o,
            other => panic!("curl: {other:?}"),
        };
        let stderr = String::from_utf8_lossy(&out.stderr).to_string();
        let o = outcome_with(server, &format!("curl stderr:\n{stderr}")).await;
        // Some curl builds (macOS SecureTransport) lack TLS 1.3 options: exit code 4.
        if !out.status.success()
            && (out.status.code() == Some(4) || stderr.contains("not supported"))
        {
            eprintln!("SKIP: curl build lacks {extra:?}: {stderr}");
            continue;
        }
        assert!(
            out.status.success(),
            "curl failed: {stderr}; server: {:?}",
            o.result.as_ref().err().map(|e| &e.kind)
        );
        assert_eq!(String::from_utf8_lossy(&out.stdout), "hello from rsh-tls\n");
        let info = match o.result {
            Ok(i) => i,
            Err(e) => panic!("server: {e:?}"),
        };
        assert!(String::from_utf8_lossy(&o.received).starts_with("GET /probe HTTP/1.1\r\n"));
        assert_eq!(info.alpn.as_deref(), Some("http/1.1"));
        assert_eq!(info.sni.as_deref(), Some("localhost"));
    }
}
