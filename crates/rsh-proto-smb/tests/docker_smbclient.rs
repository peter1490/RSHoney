//! End-to-end tests against a real SMB client: Samba's `smbclient` in a small container
//! (`tests/docker/Dockerfile`, image `rsh-proto-smb-smbclient:1`) talks to the engine on an
//! ephemeral loopback port. Skips cleanly when Docker or the image is missing; never needs the
//! internet at test time.
//!
//! The token exchange here is a test-only NTLMSSP double (MD4, HMAC-MD5, RC4) so that the real
//! client can log on anonymously and as the honey account, which also exercises signing with a
//! session key the client derived on its own.

mod common;

use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use common::*;
use hmac::{Hmac, KeyInit, Mac};
use md4::{Digest, Md4};
use parking_lot::Mutex;
use rsh_base::{
    AuthDecision, CapturedCredential, CapturedSecret, ConnInfo, Mechanism, TestEnv, TokenExchange,
    TokenExchangeFactory, TokenStep,
};
use rsh_proto_smb::{AuthOutcome, BasicHandler, SmbEvent, SmbFilesystem, serve_connection};
use tokio::net::TcpListener;

const IMAGE: &str = "rsh-proto-smb-smbclient:1";
const SERVER_CHALLENGE: [u8; 8] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
const NTLMSSP_OID: [u8; 12] = [
    0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a,
];

/// Docker containers run one at a time (memory on the test machine is tight).
static DOCKER: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
static RUN: AtomicU32 = AtomicU32::new(0);

// ---------------------------------------------------------------------------------------------
// NTLMSSP test double
// ---------------------------------------------------------------------------------------------

fn hmac_md5(key: &[u8], parts: &[&[u8]]) -> [u8; 16] {
    let mut m = <Hmac<md5::Md5> as KeyInit>::new_from_slice(key).unwrap_or_else(|e| panic!("{e}"));
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

fn rc4(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut s: Vec<u8> = (0..=255).collect();
    let mut j = 0u8;
    for i in 0..256 {
        j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
        s.swap(i, j as usize);
    }
    let (mut i, mut j) = (0u8, 0u8);
    data.iter()
        .map(|b| {
            i = i.wrapping_add(1);
            j = j.wrapping_add(s[i as usize]);
            s.swap(i as usize, j as usize);
            b ^ s[s[i as usize].wrapping_add(s[j as usize]) as usize]
        })
        .collect()
}

fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let n = content.len();
    if n < 0x80 {
        out.push(n as u8);
    } else if n < 0x100 {
        out.extend_from_slice(&[0x81, n as u8]);
    } else {
        out.extend_from_slice(&[0x82, (n >> 8) as u8, n as u8]);
    }
    out.extend_from_slice(content);
    out
}

fn field(msg: &[u8], at: usize) -> Vec<u8> {
    let len = le16(msg, at) as usize;
    let off = le32(msg, at + 4) as usize;
    msg.get(off..off + len)
        .map(<[u8]>::to_vec)
        .unwrap_or_default()
}

fn challenge_message(client_flags: u32) -> Vec<u8> {
    const KEEP: u32 = 0x0000_0001 // UNICODE
        | 0x0000_0004 // REQUEST_TARGET
        | 0x0000_0010 // SIGN
        | 0x0000_0020 // SEAL
        | 0x0000_0200 // NTLM
        | 0x0000_8000 // ALWAYS_SIGN
        | 0x0008_0000 // EXTENDED_SESSIONSECURITY
        | 0x0200_0000 // VERSION
        | 0x2000_0000 // 128
        | 0x4000_0000 // KEY_EXCH
        | 0x8000_0000; // 56
    let flags = (client_flags & KEEP) | 0x0001_0000 | 0x0080_0000 | 0x0000_0201;
    let target = utf16("RETAIL");
    // No MsvAvTimestamp: the client then sends no MIC, which keeps SPNEGO free of mechListMIC.
    let mut info = Vec::new();
    for (id, v) in [
        (2u16, "RETAIL"),
        (1, "FS-STORE-012"),
        (4, "retail.example"),
        (3, "fs-store-012.retail.example"),
    ] {
        let v = utf16(v);
        info.extend_from_slice(&id.to_le_bytes());
        info.extend_from_slice(&(v.len() as u16).to_le_bytes());
        info.extend_from_slice(&v);
    }
    info.extend_from_slice(&[0, 0, 0, 0]);
    let mut m = b"NTLMSSP\0".to_vec();
    m.extend_from_slice(&2u32.to_le_bytes());
    m.extend_from_slice(&(target.len() as u16).to_le_bytes());
    m.extend_from_slice(&(target.len() as u16).to_le_bytes());
    m.extend_from_slice(&56u32.to_le_bytes());
    m.extend_from_slice(&flags.to_le_bytes());
    m.extend_from_slice(&SERVER_CHALLENGE);
    m.extend_from_slice(&[0; 8]);
    m.extend_from_slice(&(info.len() as u16).to_le_bytes());
    m.extend_from_slice(&(info.len() as u16).to_le_bytes());
    m.extend_from_slice(&((56 + target.len()) as u32).to_le_bytes());
    m.extend_from_slice(&[10, 0, 0x63, 0x45, 0, 0, 0, 15]);
    m.extend_from_slice(&target);
    m.extend_from_slice(&info);
    m
}

struct NtlmAuth;

struct NtlmExchange {
    spnego: bool,
}

impl NtlmExchange {
    fn wrap_challenge(&self, ntlm: Vec<u8>) -> Vec<u8> {
        if !self.spnego {
            return ntlm;
        }
        let mut seq = der(0xa0, &der(0x0a, &[1]));
        seq.extend_from_slice(&der(0xa1, &NTLMSSP_OID));
        seq.extend_from_slice(&der(0xa2, &der(0x04, &ntlm)));
        der(0xa1, &der(0x30, &seq))
    }

    fn final_token(&self) -> Option<Vec<u8>> {
        self.spnego
            .then(|| der(0xa1, &der(0x30, &der(0xa0, &der(0x0a, &[0])))))
    }
}

impl TokenExchange for NtlmExchange {
    fn step(&mut self, token: &[u8]) -> TokenStep {
        let Some(start) = token.windows(8).position(|w| w == b"NTLMSSP\0") else {
            return TokenStep::Failed {
                output: None,
                reason: "no NTLMSSP message".into(),
            };
        };
        let msg = &token[start..];
        if msg.len() < 16 {
            return TokenStep::Failed {
                output: None,
                reason: "short NTLMSSP message".into(),
            };
        }
        match le32(msg, 8) {
            1 => TokenStep::Continue(self.wrap_challenge(challenge_message(le32(msg, 12)))),
            3 if msg.len() >= 64 => {
                let nt = field(msg, 20);
                let domain = from_utf16(&field(msg, 28));
                let user = from_utf16(&field(msg, 36));
                let workstation = from_utf16(&field(msg, 44));
                let enc_key = field(msg, 52);
                let flags = le32(msg, 60);
                let credential = CapturedCredential {
                    mechanism: "ntlm".into(),
                    username: Some(user.clone()),
                    domain: Some(domain.clone()),
                    workstation: Some(workstation),
                    secret: CapturedSecret::ChallengeResponse {
                        scheme: "ntlmv2".into(),
                        challenge: SERVER_CHALLENGE.to_vec(),
                        response: nt.clone(),
                        crackable: None,
                    },
                };
                let mut decision = AuthDecision::Reject;
                let mut session_key = None;
                if user.eq_ignore_ascii_case(HONEY_USER) && nt.len() > 16 {
                    let nt_hash: [u8; 16] = Md4::digest(utf16(HONEY_PASS)).into();
                    let ntowf =
                        hmac_md5(&nt_hash, &[&utf16(&user.to_uppercase()), &utf16(&domain)]);
                    let proof = hmac_md5(&ntowf, &[&SERVER_CHALLENGE, &nt[16..]]);
                    if proof[..] == nt[..16] {
                        let base = hmac_md5(&ntowf, &[&proof]);
                        let exported = if flags & 0x4000_0000 != 0 && enc_key.len() == 16 {
                            rc4(&base, &enc_key)
                        } else {
                            base.to_vec()
                        };
                        decision = AuthDecision::Accept {
                            principal: format!("RETAIL\\{HONEY_USER}"),
                        };
                        session_key = Some(exported);
                    }
                }
                TokenStep::Complete {
                    output: self.final_token(),
                    credential,
                    decision,
                    session_key,
                }
            }
            t => TokenStep::Failed {
                output: None,
                reason: format!("unexpected NTLMSSP message type {t}"),
            },
        }
    }
}

impl TokenExchangeFactory for NtlmAuth {
    fn start(&self, m: Mechanism, _service: &str, _conn: &ConnInfo) -> Box<dyn TokenExchange> {
        Box::new(NtlmExchange {
            spnego: m == Mechanism::Spnego,
        })
    }
}

#[test]
fn rc4_known_answer() {
    // RFC 6229 is keystream-only; the classic "Key"/"Plaintext" vector.
    assert_eq!(
        rc4(b"Key", b"Plaintext"),
        [0xBB, 0xF3, 0x16, 0xE8, 0xD9, 0x40, 0xAF, 0x0A, 0xD3]
    );
}

// ---------------------------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------------------------

fn docker_ready() -> bool {
    let ok = std::process::Command::new("docker")
        .args(["image", "inspect", IMAGE])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !ok {
        eprintln!(
            "skipping: docker or image {IMAGE} unavailable \
             (docker build -t {IMAGE} crates/rsh-proto-smb/tests/docker)"
        );
    }
    ok
}

struct Server {
    port: u16,
    events: Events,
    accept: tokio::task::JoinHandle<()>,
}

async fn serve() -> Server {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
    let events: Events = Arc::new(Mutex::new(Vec::new()));
    let sink = events.clone();
    let public: Arc<dyn SmbFilesystem> = public_fs();
    let finance: Arc<dyn SmbFilesystem> = finance_fs();
    let handler = Arc::new(
        BasicHandler::new(Arc::new(NtlmAuth))
            .with_share("Public", public)
            .with_share("Finance", finance)
            .with_sink(Arc::new(move |_c, e| sink.lock().push(e))),
    );
    let persona = Arc::new(persona());
    let accept = tokio::spawn(async move {
        while let Ok((stream, peer)) = listener.accept().await {
            let mut conn = ConnInfo::for_test();
            conn.peer = peer;
            let (persona, handler) = (persona.clone(), handler.clone());
            tokio::spawn(async move {
                let r =
                    serve_connection(stream, conn, persona, handler, Arc::new(TestEnv::default()))
                        .await;
                if let Err(e) = r {
                    eprintln!("connection ended with {e}");
                }
            });
        }
    });
    Server {
        port,
        events,
        accept,
    }
}

struct Output {
    ok: bool,
    stdout: String,
    stderr: String,
}

async fn smbclient(args: &[&str]) -> Output {
    let name = format!(
        "rsh-proto-smb-e2e-{}-{}",
        std::process::id(),
        RUN.fetch_add(1, Ordering::SeqCst)
    );
    let mut cmd = tokio::process::Command::new("docker");
    cmd.args([
        "run",
        "--rm",
        "--name",
        &name,
        "--memory",
        "128m",
        "--add-host=host.docker.internal:host-gateway",
        IMAGE,
    ])
    .args(args)
    .kill_on_drop(true);
    let out = tokio::time::timeout(Duration::from_secs(120), cmd.output()).await;
    let out = match out {
        Ok(Ok(o)) => o,
        other => {
            let _ = std::process::Command::new("docker")
                .args(["rm", "-f", &name])
                .output();
            panic!("smbclient did not finish: {other:?}");
        }
    };
    let o = Output {
        ok: out.status.success(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    };
    eprintln!("$ smbclient {}\n{}{}", args.join(" "), o.stdout, o.stderr);
    o
}

// ---------------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn smbclient_anonymous_lists_shares_directory_and_reads_a_file() {
    if !docker_ready() {
        return;
    }
    let _guard = DOCKER.lock().await;
    let server = serve().await;
    let port = server.port.to_string();

    let list = smbclient(&["-L", "//host.docker.internal", "-p", &port, "-N", "-g"]).await;
    assert!(
        list.stdout.contains("Disk|Public|Store documents"),
        "share list"
    );
    assert!(list.stdout.contains("Disk|Finance|"));
    assert!(list.stdout.contains("IPC|IPC$|Remote IPC"));

    let get = smbclient(&[
        "//host.docker.internal/Public",
        "-p",
        &port,
        "-N",
        "-c",
        "ls; cd Archives; ls; cd \\; get Bienvenue.txt /dev/stdout",
    ])
    .await;
    assert!(get.ok, "smbclient failed: {}", get.stderr);
    for name in ["Bienvenue.txt", "Procedures", "Plans", "inventaire.csv"] {
        assert!(get.stdout.contains(name), "listing has {name}");
    }
    assert!(get.stdout.contains("Bienvenue au magasin 012"));

    server.accept.abort();
    let ev = server.events.lock();
    assert!(ev.iter().any(|e| matches!(
        e,
        SmbEvent::Authentication {
            outcome: AuthOutcome::Anonymous,
            ..
        }
    )));
    assert!(ev.iter().any(|e| matches!(
        e,
        SmbEvent::RpcCall { operation: Some(op), .. } if op == "NetrShareEnum"
    )));
    assert!(ev.iter().any(|e| matches!(
        e,
        SmbEvent::FileRead { path, returned: 26, .. } if path == "\\Bienvenue.txt"
    )));
    let dialects: Vec<u16> = ev
        .iter()
        .filter_map(|e| match e {
            SmbEvent::Negotiate(n) => n.selected_dialect,
            _ => None,
        })
        .collect();
    assert!(
        dialects.contains(&0x0311),
        "real client negotiated 3.1.1: {dialects:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn smbclient_honey_account_signed_session() {
    if !docker_ready() {
        return;
    }
    let _guard = DOCKER.lock().await;
    let server = serve().await;
    let port = server.port.to_string();
    let user = format!("{HONEY_USER}%{HONEY_PASS}");

    for (proto, share) in [
        ("SMB3_11", "Finance"),
        ("SMB3_00", "Finance"),
        ("SMB2_10", "Public"),
    ] {
        let out = smbclient(&[
            &format!("//host.docker.internal/{share}"),
            "-p",
            &port,
            "-U",
            &user,
            "-W",
            "RETAIL",
            "--use-kerberos=off",
            "--client-protection=sign",
            "-m",
            proto,
            "-c",
            "ls",
        ])
        .await;
        assert!(out.ok, "{proto}: {}", out.stderr);
        assert!(
            out.stdout.contains("Budget 2026.xlsx") || out.stdout.contains("Bienvenue.txt"),
            "{proto}: listing"
        );
    }

    let bad = smbclient(&[
        "//host.docker.internal/Finance",
        "-p",
        &port,
        "-U",
        "administrator%Password1",
        "-W",
        "RETAIL",
        "--use-kerberos=off",
        "-c",
        "ls",
    ])
    .await;
    assert!(!bad.ok);
    assert!(format!("{}{}", bad.stdout, bad.stderr).contains("NT_STATUS_LOGON_FAILURE"));

    server.accept.abort();
    let ev = server.events.lock();
    let signed = ev
        .iter()
        .filter(|e| {
            matches!(
                e,
                SmbEvent::Authentication {
                    outcome: AuthOutcome::Authenticated,
                    signing: true,
                    ..
                }
            )
        })
        .count();
    assert_eq!(signed, 3, "three signed honey sessions");
    assert!(!ev.iter().any(|e| matches!(
        e,
        SmbEvent::Anomaly {
            kind: rsh_proto_smb::AnomalyKind::BadSignature,
            ..
        }
    )));
    assert!(ev.iter().any(|e| matches!(
        e,
        SmbEvent::Authentication { outcome: AuthOutcome::Rejected, credential, .. }
            if credential.username.as_deref() == Some("administrator")
    )));
}
