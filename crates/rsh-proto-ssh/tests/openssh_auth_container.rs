//! `hostbased` and `gssapi-with-mic` with the OpenSSH client, which needs root for the first
//! and a Kerberos realm for the second: both run in a container built from
//! `tests/docker/auth-client`. Linux only; skips when the image is missing.
#![cfg(target_os = "linux")]

mod common;

use std::process::{Command, Stdio};
use std::time::Duration;

use common::{TestHandler, TestServer};
use rsh_base::CapturedSecret;
use rsh_proto_ssh::userkey::SignatureCheck;
use rsh_proto_ssh::{AuthAttempt, SshEvent};

const IMAGE: &str = "rsh-proto-ssh-auth-client:1";
/// Kerberos 5 (RFC 4121), DER encoded.
const KRB5: &[u8] = b"\x06\x09\x2a\x86\x48\x86\xf7\x12\x01\x02\x02";

fn have_image() -> bool {
    let ok = Command::new("docker")
        .args(["image", "inspect", IMAGE])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !ok {
        eprintln!("skipping: Docker or the image {IMAGE} is missing");
    }
    ok
}

/// Runs the client script and returns what it printed.
async fn client(mode: &str, arguments: &[u16]) -> String {
    let name = format!("rsh-proto-ssh-{mode}-{}", std::process::id());
    let mut command = tokio::process::Command::new("docker");
    command
        .args(["run", "--rm", "--network", "host", "--memory", "256m"])
        .args(["--name", &name, IMAGE, mode])
        .args(arguments.iter().map(u16::to_string))
        .stdin(Stdio::null())
        .kill_on_drop(true);
    let output = tokio::time::timeout(Duration::from_secs(90), command.output()).await;
    let Ok(output) = output else {
        // Only the client process was stopped: the container is removed by name.
        let _ = Command::new("docker").args(["rm", "-f", &name]).status();
        panic!("the {mode} client did not finish");
    };
    let output = output.expect("docker run");
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

async fn server() -> (TestServer, std::sync::Arc<TestHandler>) {
    let mut persona = common::fixture("illustrative-modern.yaml");
    for method in ["hostbased", "gssapi-with-mic"] {
        persona.auth.methods.push(method.to_owned());
    }
    persona.auth.gssapi_mechanisms = vec!["06092a864886f712010202".to_owned()];
    let handler = TestHandler::new(common::host_keys());
    (TestServer::start(persona, handler.clone()).await, handler)
}

fn attempt(events: &[SshEvent], method: &str, printed: &str) -> AuthAttempt {
    events
        .iter()
        .find_map(|e| match e {
            SshEvent::Auth(a) if a.method == method => Some((**a).clone()),
            _ => None,
        })
        .unwrap_or_else(|| panic!("no {method} attempt; the client said:\n{printed}"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hostbased_is_captured_with_its_claim_and_refused() {
    if !have_image() {
        return;
    }
    let (server, handler) = server().await;
    let printed = client("hostbased", &[server.port]).await;
    let a = attempt(&handler.events(), "hostbased", &printed);
    assert!(!a.accepted);
    assert_eq!(a.signature, Some(SignatureCheck::Valid), "{printed}");
    let claim = a.hostbased.expect("claim");
    assert_eq!(claim.user_name, "root");
    assert!(claim.host_name.ends_with('.'), "{claim:?}");
    let CapturedSecret::PublicKey {
        fingerprint_sha256, ..
    } = a.credential.secret
    else {
        panic!("not a key: {:?}", a.credential.secret);
    };
    // One of the client machine's host keys, as its own `ssh-keygen -l` prints it.
    assert!(printed.contains(&fingerprint_sha256), "{printed}");
    assert!(printed.contains("Permission denied"), "{printed}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_kerberos_token_is_captured_and_refused() {
    if !have_image() {
        return;
    }
    let (server, handler) = server().await;
    // A port for the KDC: free now on both transports.
    let kdc = {
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        tcp.local_addr().expect("address").port()
    };
    let printed = client("gssapi", &[server.port, kdc]).await;
    // The client offers one mechanism per request: those the persona does not list are
    // refused at once, and Kerberos gets as far as the token.
    let events = handler.events();
    let a = events
        .iter()
        .find_map(|e| match e {
            SshEvent::Auth(a) if a.gssapi.as_ref().is_some_and(|o| !o.token.is_empty()) => {
                Some((**a).clone())
            }
            _ => None,
        })
        .unwrap_or_else(|| panic!("no token: {events:?}\nthe client said:\n{printed}"));
    assert_eq!(a.method, "gssapi-with-mic");
    assert!(!a.accepted);
    assert_eq!(a.credential.username.as_deref(), Some("alice"));
    let offer = a.gssapi.expect("offer");
    assert!(offer.mechanisms.iter().any(|m| m == KRB5), "{offer:?}");
    // A GSS-API initial context token holding the AP-REQ, whose ticket names the service.
    assert_eq!(offer.token.first(), Some(&0x60), "{printed}");
    for part in [&b"EXAMPLE.TEST"[..], b"localhost"] {
        assert!(offer.token.windows(part.len()).any(|w| w == part));
    }
    assert!(matches!(
        a.credential.secret,
        CapturedSecret::ChallengeResponse { response, .. } if response == offer.token
    ));
    assert!(printed.contains("Permission denied"), "{printed}");
}
