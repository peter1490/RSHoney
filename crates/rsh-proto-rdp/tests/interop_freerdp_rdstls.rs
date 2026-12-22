//! RDSTLS against libfreerdp (the small client of `tests/docker/rdstls`), over real TLS: the
//! client sends what a redirected client sends (redirection GUID, user, domain, password blob)
//! and reads the engine's Capabilities and Authentication Response. (libfreerdp 3.15 cannot send
//! the auto-reconnect form of the request; `tests/rdstls_activation.rs` covers it.)
//!
//! Skips cleanly when Docker or the image is missing. Build the image once (with network):
//! `docker build -t rsh-proto-rdp-rdstls:1 crates/rsh-proto-rdp/tests/docker/rdstls`.

mod common;

use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{HONEY_USER, RustlsUpgrader, rdstls_persona, rustls_upgrader};
use rsh_base::{
    AuthDecision, AuthPolicy, BoxFuture, CapturedCredential, CapturedSecret, ConnInfo, TlsUpgrader,
    TokenExchangeFactory,
};
use rsh_proto_rdp::{
    CredentialSource, DisconnectReason, RdpEvent, RdpExtensionEvent, RdpHandler, RdpSummary,
    serve_connection,
};
use tokio::net::TcpListener;

const IMAGE: &str = "rsh-proto-rdp-rdstls:1";
const GUID: &str = "dGhpcy1pcy1hLXRlc3QtZ3VpZA==";
/// The redirection password blob: opaque to the engine, which records it as sent.
const BLOB: &str = "0102030405060708090a0b0c0d0e0f10a5a5a5a5";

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

/// Accepts the redirection credential of one user.
struct AcceptUser;

impl AuthPolicy for AcceptUser {
    fn check<'a>(
        &'a self,
        _: &'a ConnInfo,
        _: &'a str,
        credential: &'a CapturedCredential,
    ) -> BoxFuture<'a, AuthDecision> {
        let ok = credential.username.as_deref() == Some(HONEY_USER);
        Box::pin(async move {
            if ok {
                AuthDecision::Accept {
                    principal: HONEY_USER.to_owned(),
                }
            } else {
                AuthDecision::Reject
            }
        })
    }
    fn known_password(&self, _: &str, _: &str, _: Option<&str>) -> Option<String> {
        None
    }
}

struct Recorder {
    events: Mutex<Vec<RdpEvent>>,
    extensions: Mutex<Vec<RdpExtensionEvent>>,
    upgrader: Arc<RustlsUpgrader>,
}

impl RdpHandler for Recorder {
    fn on_event(&self, _: &ConnInfo, event: RdpEvent) {
        self.events.lock().unwrap().push(event);
    }
    fn on_extension_event(&self, _: &ConnInfo, event: RdpExtensionEvent) {
        self.extensions.lock().unwrap().push(event);
    }
    fn tls_upgrader(&self) -> Option<Arc<dyn TlsUpgrader>> {
        Some(self.upgrader.clone())
    }
    fn token_exchange(&self) -> Option<Arc<dyn TokenExchangeFactory>> {
        None
    }
    fn auth_policy(&self) -> Arc<dyn AuthPolicy> {
        Arc::new(AcceptUser)
    }
}

struct Run {
    summary: RdpSummary,
    events: Vec<RdpEvent>,
    extensions: Vec<RdpExtensionEvent>,
    client: String,
}

impl Run {
    fn diag(&self) -> String {
        format!(
            "{:#?}\n{:#?}\n{:#?}\n{}",
            self.summary, self.events, self.extensions, self.client
        )
    }
}

async fn run(args: &[&str]) -> Run {
    let (upgrader, _) = rustls_upgrader();
    let handler = Arc::new(Recorder {
        events: Mutex::default(),
        extensions: Mutex::default(),
        upgrader: Arc::new(upgrader),
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let h = handler.clone();
    let server = tokio::spawn(async move {
        let (tcp, peer) = listener.accept().await.unwrap();
        let mut conn = ConnInfo::for_test();
        conn.peer = peer;
        serve_connection(
            tcp,
            conn,
            Arc::new(rdstls_persona()),
            h,
            Arc::new(rsh_base::TestEnv::default()),
        )
        .await
    });
    let (network, host): (&[&str], &str) = if cfg!(target_os = "linux") {
        (&["--network", "host"], "127.0.0.1")
    } else {
        (&[], "host.docker.internal")
    };
    let name = format!("rsh-proto-rdp-rdstls-{}-{port}", std::process::id());
    let mut cmd = tokio::process::Command::new("docker");
    cmd.args([
        "run", "--rm", "--name", &name, "--memory", "256m", "--ulimit", "core=1:1",
    ])
    .args(network)
    .args([IMAGE, host, &port.to_string()])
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
    let summary = tokio::time::timeout(Duration::from_secs(60), server)
        .await
        .expect("engine did not finish")
        .unwrap()
        .unwrap();
    let events = handler.events.lock().unwrap().clone();
    let extensions = handler.extensions.lock().unwrap().clone();
    Run {
        summary,
        events,
        extensions,
        client,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn libfreerdp_rdstls_password_accepted_and_refused() {
    if !image_present() {
        return;
    }

    // Accepted: the client goes on through MCS to the Client Info PDU.
    let r = run(&[HONEY_USER, "CORP", GUID, BLOB]).await;
    let diag = r.diag();
    assert_eq!(
        r.summary.authenticated_principal.as_deref(),
        Some(HONEY_USER),
        "{diag}"
    );
    let request = r
        .extensions
        .iter()
        .find_map(|e| match e {
            RdpExtensionEvent::RdstlsAuthRequest { request } => Some(request.clone()),
            _ => None,
        })
        .unwrap_or_else(|| panic!("no authentication request: {diag}"));
    assert_eq!(request.header.version, 1, "{diag}");
    assert_eq!(request.header.data_type, 1, "{diag}");
    assert_eq!(request.redirection_guid.as_deref(), Some(GUID), "{diag}");
    assert_eq!(request.password_len, Some(BLOB.len() / 2), "{diag}");
    let captured = r
        .events
        .iter()
        .find_map(|e| match e {
            RdpEvent::Credential {
                source: CredentialSource::Rdstls,
                credential,
                ..
            } => Some(credential.clone()),
            _ => None,
        })
        .unwrap_or_else(|| panic!("no credential: {diag}"));
    // The strings carry their terminating NUL on the wire; the credential does not.
    assert_eq!(captured.username.as_deref(), Some(HONEY_USER), "{diag}");
    assert_eq!(captured.domain.as_deref(), Some("CORP"), "{diag}");
    assert_eq!(
        captured.secret,
        CapturedSecret::Hash {
            scheme: "rdstls-redirection-password".to_owned(),
            value: BLOB.to_owned()
        },
        "{diag}"
    );
    assert!(
        r.events
            .iter()
            .any(|e| matches!(e, RdpEvent::ClientInfo { .. })),
        "the client did not get past RDSTLS: {diag}"
    );

    // Refused: the persona's result code reaches the client.
    let r = run(&["mallory", "CORP", GUID, BLOB]).await;
    let diag = r.diag();
    assert_eq!(
        r.summary.disconnect,
        DisconnectReason::AuthenticationFailed,
        "{diag}"
    );
    assert!(r.summary.authenticated_principal.is_none(), "{diag}");
    assert!(r.client.contains("LOGON_FAILURE"), "{diag}");
    assert!(r.client.contains("connected=0"), "{diag}");
}
