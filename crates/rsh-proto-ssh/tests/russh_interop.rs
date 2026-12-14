//! Interoperability with an independent SSH client implementation (`russh`).

mod common;

use std::borrow::Cow;
use std::sync::Arc;
use std::time::Duration;

use common::{HONEY_PASSWORD, HONEY_USER, TestHandler, TestServer};
use rsh_proto_ssh::SshEvent;
use russh::client::{self, AuthResult};
use russh::keys::{Algorithm, EcdsaCurve, HashAlg, PublicKeyOrCertificate};
use russh::{ChannelMsg, Preferred, cipher, kex, mac};

struct Client {
    seen_key: Arc<std::sync::Mutex<Option<String>>>,
}

impl client::Handler for Client {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        if let PublicKeyOrCertificate::PublicKey { key, .. } = key
            && let Ok(mut k) = self.seen_key.lock()
        {
            *k = Some(key.fingerprint(HashAlg::Sha256).to_string());
        }
        Ok(true)
    }
}

struct Outcome {
    auth: AuthResult,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    exit: Option<u32>,
    host_key_fingerprint: Option<String>,
}

async fn connect_and_exec(
    port: u16,
    preferred: Preferred,
    user: &str,
    password: &str,
    command: &str,
    stdin: Option<&[u8]>,
) -> Outcome {
    let config = Arc::new(client::Config {
        preferred,
        inactivity_timeout: Some(Duration::from_secs(20)),
        ..Default::default()
    });
    let seen_key = Arc::new(std::sync::Mutex::new(None));
    let handler = Client {
        seen_key: seen_key.clone(),
    };
    let mut session = tokio::time::timeout(
        Duration::from_secs(20),
        client::connect(config, ("127.0.0.1", port), handler),
    )
    .await
    .expect("connect in time")
    .expect("connect");
    let auth = session
        .authenticate_password(user, password)
        .await
        .expect("auth exchange");
    let mut out = Outcome {
        auth: auth.clone(),
        stdout: Vec::new(),
        stderr: Vec::new(),
        exit: None,
        host_key_fingerprint: seen_key.lock().ok().and_then(|k| k.clone()),
    };
    if !auth.success() {
        let _ = session
            .disconnect(russh::Disconnect::ByApplication, "", "")
            .await;
        return out;
    }
    let mut channel = session.channel_open_session().await.expect("session");
    channel.exec(true, command).await.expect("exec");
    if let Some(data) = stdin {
        channel.data(data).await.expect("stdin");
        channel.eof().await.expect("eof");
    }
    let collect = async {
        while let Some(msg) = channel.wait().await {
            match msg {
                ChannelMsg::Data { data } => out.stdout.extend_from_slice(&data),
                ChannelMsg::ExtendedData { data, ext: 1 } => out.stderr.extend_from_slice(&data),
                ChannelMsg::ExitStatus { exit_status } => out.exit = Some(exit_status),
                ChannelMsg::Close => break,
                _ => {}
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(20), collect)
        .await
        .expect("channel closed in time");
    let _ = session
        .disconnect(russh::Disconnect::ByApplication, "", "")
        .await;
    out
}

fn preferred(
    kex: &'static [kex::Name],
    key: &'static [Algorithm],
    cipher: &'static [cipher::Name],
    mac: &'static [mac::Name],
) -> Preferred {
    Preferred {
        kex: Cow::Borrowed(kex),
        key: Cow::Borrowed(key),
        cipher: Cow::Borrowed(cipher),
        mac: Cow::Borrowed(mac),
        ..Preferred::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn russh_password_exec_across_algorithms() {
    let handler = TestHandler::new(common::host_keys());
    let mut srv =
        TestServer::start(common::fixture("illustrative-modern.yaml"), handler.clone()).await;
    let ed25519_fp = common::host_keys()
        .for_algorithm("ssh-ed25519")
        .map(|k| k.fingerprint_sha256());

    let cases: Vec<(&str, Preferred)> = vec![
        (
            "curve25519 / ed25519 / chacha20-poly1305",
            preferred(
                &[kex::CURVE25519],
                &[Algorithm::Ed25519],
                &[cipher::CHACHA20_POLY1305],
                &[mac::HMAC_SHA256],
            ),
        ),
        (
            "mlkem768x25519 / ecdsa-p256 / aes256-gcm",
            preferred(
                &[kex::MLKEM768X25519_SHA256],
                &[Algorithm::Ecdsa {
                    curve: EcdsaCurve::NistP256,
                }],
                &[cipher::AES_256_GCM],
                &[mac::HMAC_SHA256],
            ),
        ),
        (
            "ecdh-p256 / rsa-sha2-512 / aes128-ctr + hmac-sha2-256-etm",
            preferred(
                &[kex::ECDH_SHA2_NISTP256],
                &[Algorithm::Rsa {
                    hash: Some(HashAlg::Sha512),
                }],
                &[cipher::AES_128_CTR],
                &[mac::HMAC_SHA256_ETM],
            ),
        ),
        (
            "group14-sha256 / rsa-sha2-256 / aes256-ctr + hmac-sha2-512",
            preferred(
                &[kex::DH_G14_SHA256],
                &[Algorithm::Rsa {
                    hash: Some(HashAlg::Sha256),
                }],
                &[cipher::AES_256_CTR],
                &[mac::HMAC_SHA512],
            ),
        ),
        (
            "gex-sha256 / ed25519 / aes128-gcm",
            preferred(
                &[kex::DH_GEX_SHA256],
                &[Algorithm::Ed25519],
                &[cipher::AES_128_GCM],
                &[mac::HMAC_SHA256],
            ),
        ),
        (
            "group16-sha512 / ed25519 / aes192-ctr + hmac-sha1-etm",
            preferred(
                &[kex::DH_G16_SHA512],
                &[Algorithm::Ed25519],
                &[cipher::AES_192_CTR],
                &[mac::HMAC_SHA1_ETM],
            ),
        ),
    ];
    for (label, pref) in cases {
        handler.clear();
        let out = connect_and_exec(
            srv.port,
            pref,
            HONEY_USER,
            HONEY_PASSWORD,
            "echo russh ok",
            None,
        )
        .await;
        assert!(out.auth.success(), "{label}: auth failed");
        assert_eq!(out.stdout, b"russh ok\n", "{label}");
        assert_eq!(out.exit, Some(0), "{label}");
        if label.contains("/ ed25519 /") {
            assert_eq!(out.host_key_fingerprint, ed25519_fp, "{label}");
        }
        let summary = srv.next_summary().await;
        assert_eq!(
            summary.commands,
            vec!["echo russh ok".to_owned()],
            "{label}"
        );
        assert!(
            handler
                .events()
                .iter()
                .any(|e| matches!(e, SshEvent::ClientIdentification { text, .. } if text.contains("russh"))),
            "{label}: client id captured"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn russh_wrong_password_stdin_and_stderr() {
    let handler = TestHandler::new(common::host_keys());
    let mut srv =
        TestServer::start(common::fixture("illustrative-modern.yaml"), handler.clone()).await;

    let out = connect_and_exec(
        srv.port,
        Preferred::default(),
        "oracle",
        "oracle",
        "id",
        None,
    )
    .await;
    assert!(!out.auth.success());
    let _ = srv.next_summary().await;
    assert!(handler.events().iter().any(|e| matches!(
        e,
        SshEvent::Auth(a) if !a.accepted && a.credential.username.as_deref() == Some("oracle")
    )));

    let payload: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    let out = connect_and_exec(
        srv.port,
        Preferred::default(),
        HONEY_USER,
        HONEY_PASSWORD,
        "cat",
        Some(&payload),
    )
    .await;
    assert_eq!(out.exit, Some(0));
    assert_eq!(out.stdout.len(), payload.len());
    assert!(out.stdout == payload);
    let _ = srv.next_summary().await;

    let out = connect_and_exec(
        srv.port,
        Preferred::default(),
        HONEY_USER,
        HONEY_PASSWORD,
        "ls /",
        None,
    )
    .await;
    assert_eq!(out.exit, Some(3));
    assert_eq!(out.stdout, b"ran: ls /\n");
    assert_eq!(out.stderr, b"err\n");
    let _ = srv.next_summary().await;
}
