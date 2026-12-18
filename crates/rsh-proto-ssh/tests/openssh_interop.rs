//! Interoperability with the real OpenSSH client (`/usr/bin/ssh`). Skips cleanly when the
//! client (or `ssh-keygen`, for key tests) is missing.

mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use common::{HONEY_PASSWORD, HONEY_USER, TestHandler, TestServer};
use rsh_base::CapturedSecret;
use rsh_proto_ssh::{EndReason, SshEvent, SshPersona};
use tokio::io::AsyncWriteExt;

const SSH: &str = "/usr/bin/ssh";

fn have_ssh() -> bool {
    if Path::new(SSH).exists() {
        true
    } else {
        eprintln!("skipping: {SSH} not found");
        false
    }
}

fn have_keygen() -> bool {
    let ok = std::process::Command::new("ssh-keygen")
        .arg("-?")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok();
    if !ok {
        eprintln!("skipping: ssh-keygen not found");
    }
    ok
}

/// Algorithms this client build supports (`ssh -Q`).
fn client_supports(query: &str, alg: &str) -> bool {
    std::process::Command::new(SSH)
        .args(["-Q", query])
        .output()
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .any(|l| l.trim() == alg)
        })
        .unwrap_or(false)
}

struct Askpass {
    _dir: tempfile::TempDir,
    path: PathBuf,
}

fn askpass(answer: &str) -> Askpass {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("askpass.sh");
    std::fs::write(&path, format!("#!/bin/sh\necho '{answer}'\n")).expect("write");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    Askpass { _dir: dir, path }
}

struct Run {
    status: Option<i32>,
    stdout: String,
    stderr: String,
}

fn base_args(port: u16) -> Vec<String> {
    [
        "-F",
        "/dev/null",
        "-p",
        &port.to_string(),
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "UserKnownHostsFile=/dev/null",
        "-o",
        "GlobalKnownHostsFile=/dev/null",
        "-o",
        "LogLevel=ERROR",
        "-o",
        "ConnectTimeout=10",
        "-o",
        "IdentityAgent=none",
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "UpdateHostKeys=no",
        "-o",
        "NumberOfPasswordPrompts=1",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect()
}

async fn run_ssh(args: Vec<String>, askpass: Option<&Askpass>, stdin: Option<&[u8]>) -> Run {
    let mut cmd = tokio::process::Command::new(SSH);
    cmd.args(&args)
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    match askpass {
        Some(a) => {
            cmd.env("SSH_ASKPASS", &a.path)
                .env("SSH_ASKPASS_REQUIRE", "force")
                .env("DISPLAY", ":0");
        }
        None => {
            cmd.env_remove("SSH_ASKPASS")
                .env("SSH_ASKPASS_REQUIRE", "never");
        }
    }
    let mut child = cmd.spawn().expect("spawn ssh");
    if let Some(data) = stdin {
        let mut pipe = child.stdin.take().expect("stdin");
        let data = data.to_vec();
        tokio::spawn(async move {
            // Feed slowly so the interactive session sees separate lines.
            for line in data.split_inclusive(|b| *b == b'\n') {
                tokio::time::sleep(Duration::from_millis(300)).await;
                if pipe.write_all(line).await.is_err() {
                    return;
                }
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        });
    }
    let out = tokio::time::timeout(Duration::from_secs(60), child.wait_with_output())
        .await
        .expect("ssh finished in time")
        .expect("ssh output");
    Run {
        status: out.status.code(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

fn password_args(port: u16, user: &str, extra: &[&str], command: &str) -> Vec<String> {
    let mut a = base_args(port);
    for opt in [
        "PreferredAuthentications=password",
        "PubkeyAuthentication=no",
        "KbdInteractiveAuthentication=no",
    ] {
        a.push("-o".into());
        a.push(opt.into());
    }
    a.extend(extra.iter().map(|s| (*s).to_owned()));
    a.push(format!("{user}@127.0.0.1"));
    if !command.is_empty() {
        a.push(command.to_owned());
    }
    a
}

async fn server(persona: SshPersona) -> (TestServer, Arc<TestHandler>) {
    let handler = TestHandler::new(common::host_keys());
    let server = TestServer::start(persona, handler.clone()).await;
    (server, handler)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn password_accepted_for_honey_account_and_exec_runs() {
    if !have_ssh() {
        return;
    }
    let (mut srv, handler) = server(common::fixture("illustrative-modern.yaml")).await;
    let pass = askpass(HONEY_PASSWORD);
    let run = run_ssh(
        password_args(srv.port, HONEY_USER, &[], "echo hello from honeypot"),
        Some(&pass),
        None,
    )
    .await;
    assert_eq!(run.status, Some(0), "stderr: {}", run.stderr);
    assert_eq!(run.stdout, "hello from honeypot\n");
    let summary = srv.next_summary().await;
    assert_eq!(summary.principal.as_deref(), Some("honey:root"));
    assert_eq!(
        summary.commands,
        vec!["echo hello from honeypot".to_owned()]
    );
    let events = handler.events();
    let id = events.iter().find_map(|e| match e {
        SshEvent::ClientIdentification { text, .. } => Some(text.clone()),
        _ => None,
    });
    assert!(id.is_some_and(|t| t.starts_with("SSH-2.0-OpenSSH")));
    assert!(
        events
            .iter()
            .any(|e| matches!(e, SshEvent::ClientKexInit { hassh, .. } if hassh.len() == 32))
    );
    assert!(events.iter().any(|e| matches!(
        e,
        SshEvent::Negotiated {
            strict_kex: true,
            ..
        }
    )));
    assert!(events.iter().any(|e| matches!(
        e,
        SshEvent::Auth(a) if a.accepted && matches!(&a.credential.secret, CapturedSecret::Plaintext { password } if password == HONEY_PASSWORD)
    )));
    assert!(
        events.iter().any(
            |e| matches!(e, SshEvent::Exec { text, .. } if text == "echo hello from honeypot")
        )
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wrong_password_is_rejected_and_captured() {
    if !have_ssh() {
        return;
    }
    let (mut srv, handler) = server(common::fixture("illustrative-modern.yaml")).await;
    let pass = askpass("wrong-guess");
    let run = run_ssh(
        password_args(srv.port, "admin", &[], "id"),
        Some(&pass),
        None,
    )
    .await;
    assert_eq!(
        run.status,
        Some(255),
        "stdout: {} stderr: {}",
        run.stdout,
        run.stderr
    );
    assert!(run.stderr.contains("Permission denied"), "{}", run.stderr);
    let summary = srv.next_summary().await;
    assert_eq!(summary.principal, None);
    let attempts: Vec<_> = handler
        .events()
        .into_iter()
        .filter_map(|e| match e {
            SshEvent::Auth(a) => Some(a),
            _ => None,
        })
        .collect();
    assert!(attempts.iter().all(|a| !a.accepted));
    assert!(attempts.iter().any(|a| a.credential.username.as_deref() == Some("admin")
        && matches!(&a.credential.secret, CapturedSecret::Plaintext { password } if password == "wrong-guess")));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn public_key_offer_is_captured_and_honey_key_accepted() {
    if !have_ssh() || !have_keygen() {
        return;
    }
    let dir = tempfile::tempdir().expect("tempdir");
    let Some(key) = common::ssh_keygen(dir.path(), "ed25519", None) else {
        return;
    };
    let pubfile = std::fs::read_to_string(key.with_extension("pub")).expect("pub");
    let blob = {
        use base64::Engine as _;
        let b64 = pubfile.split_whitespace().nth(1).expect("base64 field");
        base64::engine::general_purpose::STANDARD
            .decode(b64)
            .expect("b64")
    };
    let fp = rsh_proto_ssh::hostkey::fingerprint_sha256(&blob);
    // Cross-check our fingerprint against ssh-keygen's.
    let lf = std::process::Command::new("ssh-keygen")
        .arg("-lf")
        .arg(key.with_extension("pub"))
        .output()
        .expect("ssh-keygen -l");
    assert!(String::from_utf8_lossy(&lf.stdout).contains(&fp));

    let (mut srv, handler) = server(common::fixture("illustrative-modern.yaml")).await;
    let port = srv.port;
    let key_args = |user: &str| {
        let mut a = base_args(port);
        for opt in [
            "PreferredAuthentications=publickey",
            "PasswordAuthentication=no",
            "KbdInteractiveAuthentication=no",
            "BatchMode=yes",
        ] {
            a.push("-o".into());
            a.push(opt.into());
        }
        a.push("-i".into());
        a.push(key.display().to_string());
        a.push(format!("{user}@127.0.0.1"));
        a.push("echo key ok".into());
        a
    };
    // 1. Unknown key: rejected, but captured.
    let run = run_ssh(key_args(HONEY_USER), None, None).await;
    assert_eq!(run.status, Some(255), "{}", run.stderr);
    let _ = srv.next_summary().await;
    let offered: Vec<_> = handler
        .events()
        .into_iter()
        .filter_map(|e| match e {
            SshEvent::Auth(a) => Some(a),
            _ => None,
        })
        .collect();
    assert!(offered.iter().any(|a| a.with_signature == Some(false)
        && matches!(&a.credential.secret, CapturedSecret::PublicKey { fingerprint_sha256, algorithm, .. }
            if *fingerprint_sha256 == fp && algorithm == "ssh-ed25519")));
    // 2. Honey key: query answered, signature verified, session runs.
    handler.clear();
    handler.policy.keys.lock().expect("lock").push(fp.clone());
    let run = run_ssh(key_args(HONEY_USER), None, None).await;
    assert_eq!(run.status, Some(0), "{}", run.stderr);
    assert_eq!(run.stdout, "key ok\n");
    let _ = srv.next_summary().await;
    assert!(handler.events().iter().any(|e| matches!(
        e,
        SshEvent::Auth(a) if a.accepted && a.with_signature == Some(true)
            && a.signature == Some(rsh_proto_ssh::userkey::SignatureCheck::Valid)
    )));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn interactive_shell_with_pty() {
    if !have_ssh() {
        return;
    }
    let (mut srv, handler) = server(common::fixture("illustrative-modern.yaml")).await;
    let pass = askpass(HONEY_PASSWORD);
    let run = run_ssh(
        password_args(
            srv.port,
            HONEY_USER,
            &["-tt", "-o", "SetEnv=LANG=C.UTF-8 SECRET=x"],
            "",
        ),
        Some(&pass),
        Some(b"whoami\nexit\n"),
    )
    .await;
    assert!(run.stdout.contains("welcome"), "{run:?}", run = run.stdout);
    assert!(run.stdout.contains("echo: whoami"), "{}", run.stdout);
    assert!(run.stdout.contains("bye"), "{}", run.stdout);
    let _ = srv.next_summary().await;
    let events = handler.events();
    assert!(
        events
            .iter()
            .any(|e| matches!(e, SshEvent::PtyRequest { .. }))
    );
    assert!(events.iter().any(|e| matches!(e, SshEvent::Shell { .. })));
    assert!(
        events
            .iter()
            .any(|e| matches!(e, SshEvent::Env { name, accepted: true, .. } if name == "LANG"))
    );
    assert!(
        events
            .iter()
            .any(|e| matches!(e, SshEvent::Env { name, accepted: false, .. } if name == "SECRET"))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stderr_exit_code_and_stdin() {
    if !have_ssh() {
        return;
    }
    let (mut srv, _handler) = server(common::fixture("illustrative-modern.yaml")).await;
    let pass = askpass(HONEY_PASSWORD);
    let run = run_ssh(
        password_args(srv.port, HONEY_USER, &[], "uname -a"),
        Some(&pass),
        None,
    )
    .await;
    assert_eq!(run.status, Some(3));
    assert_eq!(run.stdout, "ran: uname -a\n");
    assert!(run.stderr.contains("err"));
    let _ = srv.next_summary().await;
    let big: Vec<u8> = (0..200_000u32).map(|i| b'a' + (i % 26) as u8).collect();
    let mut with_nl = big.clone();
    with_nl.push(b'\n');
    let run = run_ssh(
        password_args(srv.port, HONEY_USER, &[], "cat"),
        Some(&pass),
        Some(&with_nl),
    )
    .await;
    assert_eq!(run.status, Some(0), "{}", run.stderr);
    assert_eq!(run.stdout.as_bytes(), &with_nl[..]);
    let _ = srv.next_summary().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forwarding_is_captured_never_performed() {
    if !have_ssh() {
        return;
    }
    let (mut srv, handler) = server(common::fixture("illustrative-modern.yaml")).await;
    let pass = askpass(HONEY_PASSWORD);
    // -W asks for a direct-tcpip channel to 10.0.0.1:25.
    let run = run_ssh(
        password_args(srv.port, HONEY_USER, &["-W", "10.0.0.1:25"], ""),
        Some(&pass),
        None,
    )
    .await;
    assert_ne!(run.status, Some(0));
    let _ = srv.next_summary().await;
    assert!(handler.events().iter().any(|e| matches!(
        e,
        SshEvent::DirectTcpip { host, port: 25, accepted: false, .. } if host == "10.0.0.1"
    )));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_persona_keyboard_interactive_and_banner() {
    if !have_ssh() {
        return;
    }
    let (mut srv, handler) = server(common::fixture("illustrative-legacy-appliance.yaml")).await;
    let pass = askpass(HONEY_PASSWORD);
    // OpenSSH only prints the banner at LogLevel INFO or above; the first -o wins.
    let mut args: Vec<String> = base_args(srv.port)
        .into_iter()
        .map(|a| {
            if a == "LogLevel=ERROR" {
                "LogLevel=INFO".into()
            } else {
                a
            }
        })
        .collect();
    for opt in [
        "PreferredAuthentications=keyboard-interactive",
        "PubkeyAuthentication=no",
    ] {
        args.push("-o".into());
        args.push(opt.into());
    }
    args.push(format!("{HONEY_USER}@127.0.0.1"));
    args.push("echo kbd".into());
    let run = run_ssh(args, Some(&pass), None).await;
    assert_eq!(run.status, Some(0), "{}", run.stderr);
    assert_eq!(run.stdout, "kbd\n");
    assert!(
        run.stderr.contains("Authorized access only"),
        "{}",
        run.stderr
    );
    let _ = srv.next_summary().await;
    assert!(handler.events().iter().any(|e| matches!(
        e,
        SshEvent::Auth(a) if a.method == "keyboard-interactive" && a.accepted
    )));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn too_many_failures_get_persona_disconnect() {
    if !have_ssh() {
        return;
    }
    let (mut srv, _handler) = server(common::fixture("illustrative-legacy-appliance.yaml")).await;
    let pass = askpass("nope");
    // Five password prompts against max_attempts 3 (`none` counts too in this persona).
    let args: Vec<String> = password_args(srv.port, "admin", &[], "id")
        .into_iter()
        .map(|a| {
            if a == "NumberOfPasswordPrompts=1" {
                "NumberOfPasswordPrompts=5".into()
            } else {
                a
            }
        })
        .collect();
    let run = run_ssh(args, Some(&pass), None).await;
    assert_eq!(run.status, Some(255));
    let summary = srv.next_summary().await;
    assert_eq!(
        summary.end,
        Some(EndReason::ServerDisconnect {
            code: 14,
            description: "Authentication failed (illustrative)".into()
        })
    );
}

/// One `ssh` run per algorithm, forced with `-o`, against the persona that offers it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn algorithm_matrix() {
    if !have_ssh() {
        return;
    }
    let pass = askpass(HONEY_PASSWORD);
    let cases: Vec<(&str, &str, &str)> = vec![
        // (fixture, ssh -Q query, option=value)
        ("modern", "kex", "KexAlgorithms=mlkem768x25519-sha256"),
        // The illustrative personas do not offer sntrup761 or umac; the captured one does.
        ("captured", "kex", "KexAlgorithms=sntrup761x25519-sha512"),
        (
            "captured",
            "kex",
            "KexAlgorithms=sntrup761x25519-sha512@openssh.com",
        ),
        ("modern", "kex", "KexAlgorithms=curve25519-sha256"),
        (
            "modern",
            "kex",
            "KexAlgorithms=curve25519-sha256@libssh.org",
        ),
        ("modern", "kex", "KexAlgorithms=ecdh-sha2-nistp256"),
        ("modern", "kex", "KexAlgorithms=ecdh-sha2-nistp384"),
        ("modern", "kex", "KexAlgorithms=ecdh-sha2-nistp521"),
        (
            "modern",
            "kex",
            "KexAlgorithms=diffie-hellman-group14-sha256",
        ),
        (
            "modern",
            "kex",
            "KexAlgorithms=diffie-hellman-group16-sha512",
        ),
        (
            "modern",
            "kex",
            "KexAlgorithms=diffie-hellman-group-exchange-sha256",
        ),
        ("legacy", "kex", "KexAlgorithms=diffie-hellman-group14-sha1"),
        ("legacy", "kex", "KexAlgorithms=diffie-hellman-group1-sha1"),
        ("modern", "cipher", "Ciphers=chacha20-poly1305@openssh.com"),
        ("modern", "cipher", "Ciphers=aes128-gcm@openssh.com"),
        ("modern", "cipher", "Ciphers=aes256-gcm@openssh.com"),
        ("modern", "cipher", "Ciphers=aes128-ctr"),
        ("modern", "cipher", "Ciphers=aes192-ctr"),
        ("modern", "cipher", "Ciphers=aes256-ctr"),
        ("legacy", "cipher", "Ciphers=aes128-cbc"),
        ("legacy", "cipher", "Ciphers=aes256-cbc"),
        ("legacy", "cipher", "Ciphers=3des-cbc"),
        ("modern", "mac", "MACs=hmac-sha2-256-etm@openssh.com"),
        ("modern", "mac", "MACs=hmac-sha2-512-etm@openssh.com"),
        ("modern", "mac", "MACs=hmac-sha1-etm@openssh.com"),
        ("modern", "mac", "MACs=hmac-sha2-512"),
        ("legacy", "mac", "MACs=hmac-sha1"),
        ("legacy", "mac", "MACs=hmac-sha1-96"),
        ("legacy", "mac", "MACs=hmac-md5"),
        ("captured", "mac", "MACs=umac-64-etm@openssh.com"),
        ("captured", "mac", "MACs=umac-128-etm@openssh.com"),
        ("captured", "mac", "MACs=umac-64@openssh.com"),
        ("captured", "mac", "MACs=umac-128@openssh.com"),
        ("modern", "key-sig", "HostKeyAlgorithms=ssh-ed25519"),
        ("modern", "key-sig", "HostKeyAlgorithms=ecdsa-sha2-nistp256"),
        ("modern", "key-sig", "HostKeyAlgorithms=rsa-sha2-256"),
        ("modern", "key-sig", "HostKeyAlgorithms=rsa-sha2-512"),
        ("legacy", "key-sig", "HostKeyAlgorithms=ssh-rsa"),
        ("modern", "", "Compression=yes"),
    ];
    let mut tested = Vec::new();
    let mut skipped = Vec::new();
    for fixture in ["modern", "legacy", "captured"] {
        let persona = common::fixture(match fixture {
            "modern" => "illustrative-modern.yaml",
            "legacy" => "illustrative-legacy-appliance.yaml",
            _ => "captured-openssh-10.0p1/persona.yaml",
        });
        let (mut srv, handler) = server(persona).await;
        for (fx, query, opt) in cases.iter().filter(|c| c.0 == fixture) {
            let alg = opt.split_once('=').map(|(_, v)| v).unwrap_or("");
            if !query.is_empty() && !client_supports(query, alg) {
                skipped.push(opt.to_string());
                continue;
            }
            handler.clear();
            let mut extra: Vec<String> = vec!["-o".into(), (*opt).into()];
            if opt.starts_with("Ciphers=") && !alg.contains("gcm") && !alg.contains("chacha") {
                extra.push("-o".into());
                extra.push("MACs=hmac-sha2-256,hmac-sha1".into());
            }
            if opt.starts_with("MACs=") {
                // A MAC is only negotiated with a non-AEAD cipher.
                extra.push("-o".into());
                extra.push("Ciphers=aes128-ctr".into());
            }
            let extra_ref: Vec<&str> = extra.iter().map(String::as_str).collect();
            let run = run_ssh(
                password_args(srv.port, HONEY_USER, &extra_ref, "echo matrix ok"),
                Some(&pass),
                None,
            )
            .await;
            assert_eq!(
                (run.status, run.stdout.as_str()),
                (Some(0), "matrix ok\n"),
                "{fx} {opt}: stderr {}",
                run.stderr
            );
            let summary = srv.next_summary().await;
            let n = summary.negotiated.expect("negotiated");
            let joined = format!(
                "{} {} {} {} {} {}",
                n.kex,
                n.host_key,
                n.cipher_client_to_server,
                n.mac_client_to_server,
                n.compression_client_to_server,
                n.compression_server_to_client
            );
            if opt.starts_with("Compression") {
                assert!(joined.contains("zlib@openssh.com"), "{joined}");
            } else {
                assert!(
                    joined.split(' ').any(|p| p == alg),
                    "{opt} not negotiated: {joined}"
                );
            }
            tested.push(opt.to_string());
        }
    }
    eprintln!("tested: {tested:?}\nskipped (not in this client build): {skipped:?}");
    assert!(tested.len() >= 20, "too few algorithms tested: {tested:?}");
}
