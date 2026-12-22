//! Standard RDP security against a real client: FreeRDP 3 with `/sec:rdp` in Docker, against the
//! engine on an ephemeral port, with the illustrative persona
//! `illustrative-windows-server-standard` (proprietary certificate, 40-, 56- and 128-bit keys,
//! and FIPS).
//!
//! Every run goes through the Security Exchange, the Client Info PDU, licensing, Demand /
//! Confirm Active and the finalisation, and then past 4,096 encrypted packets in one direction
//! so that the key update of [MS-RDPBCGR] 5.3.7.1 runs (FIPS has none, 5.3.7.2: there it
//! checks that the CBC chaining and the encryption count stay in step):
//!
//! - server to client: the persona plays 4,300 Set Error Info PDUs (code 0) before the Font Map,
//!   and `xfreerdp3` must decrypt and verify every one of them;
//! - client to server: `xdotool` clicks in the client's window, so that the engine decrypts more
//!   than 4,096 fast-path input PDUs.
//!
//! In both, `xfreerdp3` runs a full session on a virtual X server.
//!
//! FreeRDP only logs a bad MAC ("invalid packet signature") and carries on, so the client log is
//! checked for it.
//!
//! The last test lets FreeRDP's own automatic reconnection use the cookie the engine issues.
//!
//! Skips cleanly when Docker or an image is missing. Build the images once (with network):
//! `docker build -t rsh-proto-rdp-freerdp:1 crates/rsh-proto-rdp/tests/docker`
//! `docker build -t rsh-proto-rdp-xvfb:2 crates/rsh-proto-rdp/tests/docker/xvfb`

mod common;

use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{AcceptOne, HONEY_PASSWORD, HONEY_USER, persona, rustls_upgrader};
use rsh_base::{
    AuthDecision, AuthPolicy, BoxFuture, CapturedCredential, CapturedSecret, ConnInfo, TlsUpgrader,
    TokenExchangeFactory,
};
use rsh_proto_rdp::persona::{
    ActivationPersona, ClientActivationPdu, FinalisationStep, LicenseEncryption,
    ServerActivationPdu,
};
use rsh_proto_rdp::{
    CredentialSource, DisconnectReason, MemoryReconnectStore, RdpEvent, RdpExtensionEvent,
    RdpHandler, RdpPersona, RdpSummary, ReconnectOutcome, ReconnectStore, serve_connection,
};

const X_IMAGE: &str = "rsh-proto-rdp-xvfb:2";
/// Containers run one at a time.
static DOCKER: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn image_present(image: &str) -> bool {
    let ok = std::process::Command::new("docker")
        .args(["image", "inspect", image])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !ok {
        eprintln!("skipping: Docker or image {image} not available");
    }
    ok
}

#[derive(Default)]
struct Recorder {
    events: Mutex<Vec<RdpEvent>>,
    extensions: Mutex<Vec<RdpExtensionEvent>>,
}

impl RdpHandler for Recorder {
    fn on_event(&self, _: &ConnInfo, event: RdpEvent) {
        self.events.lock().unwrap().push(event);
    }
    fn on_extension_event(&self, _: &ConnInfo, event: RdpExtensionEvent) {
        self.extensions.lock().unwrap().push(event);
    }
    fn tls_upgrader(&self) -> Option<Arc<dyn TlsUpgrader>> {
        None
    }
    fn token_exchange(&self) -> Option<Arc<dyn TokenExchangeFactory>> {
        None
    }
    fn auth_policy(&self) -> Arc<dyn AuthPolicy> {
        Arc::new(AcceptOne)
    }
}

#[derive(Clone, Copy, Debug)]
struct Variant {
    method: u32,
    client_method: &'static str,
    salted: bool,
    license: LicenseEncryption,
}

const fn variant(method: u32, client_method: &'static str, salted: bool) -> Variant {
    Variant {
        method,
        client_method,
        salted,
        license: if salted {
            LicenseEncryption::Always
        } else {
            LicenseEncryption::Never
        },
    }
}

/// `ENCRYPTION_METHOD_40BIT` 0x01, `_56BIT` 0x08, `_128BIT` 0x02, `_FIPS` 0x10
/// ([MS-RDPBCGR] 2.2.1.4.3).
const VARIANTS: [Variant; 7] = [
    variant(0x01, "40", false),
    variant(0x01, "40", true),
    variant(0x08, "56", false),
    variant(0x08, "56", true),
    variant(0x02, "128", false),
    variant(0x02, "128", true),
    // Triple DES, at encryption level 4, with the licensing PDU encrypted too.
    Variant {
        method: 0x10,
        client_method: "FIPS",
        salted: false,
        license: LicenseEncryption::Always,
    },
];

/// `ENC_SALTED_CHECKSUM` in the general capability set's `extraFlags`: a client that sees it
/// salts the MAC of what it sends.
const ENC_SALTED_CHECKSUM: u8 = 0x10;
/// Offset of `extraFlags` in the general capability set data.
const EXTRA_FLAGS_AT: usize = 10;

fn activation(p: &mut RdpPersona) -> &mut ActivationPersona {
    p.activation.as_mut().unwrap()
}

fn persona_for(v: Variant) -> RdpPersona {
    let mut p = persona("illustrative-windows-server-standard");
    let ss = p.standard_security.as_mut().unwrap();
    ss.method_preference = vec![v.method];
    ss.secure_checksum = v.salted;
    ss.license_encryption = v.license;
    if v.method == 0x10 {
        ss.encryption_level = 4;
    }
    let general = activation(&mut p)
        .capability_sets
        .iter_mut()
        .find(|c| c.capability_type == 1)
        .unwrap();
    if !v.salted {
        general.data[EXTRA_FLAGS_AT] &= !ENC_SALTED_CHECKSUM;
    } else {
        assert_ne!(general.data[EXTRA_FLAGS_AT] & ENC_SALTED_CHECKSUM, 0);
    }
    p.timeouts.session_total_ms = 120_000;
    p
}

struct Run {
    summary: RdpSummary,
    events: Vec<RdpEvent>,
    extensions: Vec<RdpExtensionEvent>,
    client: String,
}

impl Run {
    /// The tail of the run, for assertion messages.
    fn diag(&self) -> String {
        let lines: Vec<&str> = self.client.lines().collect();
        let tail = lines[lines.len().saturating_sub(60)..].join("\n");
        let anomalies: Vec<_> = self
            .events
            .iter()
            .filter(|e| matches!(e, RdpEvent::Anomaly { .. }))
            .take(10)
            .collect();
        format!("{:#?}\n{anomalies:#?}\n{tail}", self.summary)
    }

    fn mac_mismatches(&self) -> usize {
        self.extensions
            .iter()
            .filter(|e| matches!(e, RdpExtensionEvent::MacMismatch { .. }))
            .count()
    }
}

/// Where the client in a container finds the engine.
///
/// On Linux the container has no network but loopback (an X server's abstract socket would
/// otherwise be shared with the whole machine): `socat` in it forwards a loopback port to a
/// Unix socket in a directory mounted into it. Elsewhere it reaches the host over TCP.
mod door {
    #[cfg(target_os = "linux")]
    pub use unix::Door;

    #[cfg(not(target_os = "linux"))]
    pub use tcp::Door;

    #[cfg(target_os = "linux")]
    mod unix {
        use std::os::fd::AsRawFd as _;
        use std::path::PathBuf;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use rsh_base::{BoxedIo, ConnInfo};
        use tokio::net::UnixListener;

        static DOORS: AtomicUsize = AtomicUsize::new(0);

        pub struct Door {
            listener: UnixListener,
            dir: PathBuf,
            pub id: String,
        }

        impl Door {
            pub async fn open() -> Self {
                let id = format!(
                    "{}-{}",
                    std::process::id(),
                    DOORS.fetch_add(1, Ordering::SeqCst)
                );
                let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("rdp-door-{id}"));
                let _ = std::fs::remove_dir_all(&dir);
                std::fs::create_dir_all(&dir).unwrap();
                // A Unix socket path is at most 107 bytes; bound through the open directory
                // it stays short however deep the target directory is.
                let handle = std::fs::File::open(&dir).unwrap();
                let short = format!("/proc/self/fd/{}/s", handle.as_raw_fd());
                let listener = UnixListener::bind(short).unwrap();
                Self { listener, dir, id }
            }

            pub async fn accept(&self) -> (BoxedIo, ConnInfo) {
                let (stream, _) = self.listener.accept().await.unwrap();
                (Box::new(stream), ConnInfo::for_test())
            }

            /// What `docker run` needs to reach this door.
            pub fn docker_args(&self) -> Vec<String> {
                vec![
                    "--network".to_owned(),
                    "none".to_owned(),
                    "-v".to_owned(),
                    format!("{}:/door", self.dir.display()),
                ]
            }

            /// The address the client is given.
            pub fn address(&self) -> String {
                "127.0.0.1:3389".to_owned()
            }
        }

        impl Drop for Door {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.dir);
            }
        }
    }

    #[cfg(not(target_os = "linux"))]
    mod tcp {
        use rsh_base::{BoxedIo, ConnInfo};
        use tokio::net::TcpListener;

        pub struct Door {
            listener: TcpListener,
            port: u16,
            pub id: String,
        }

        impl Door {
            pub async fn open() -> Self {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let port = listener.local_addr().unwrap().port();
                let id = format!("{}-{port}", std::process::id());
                Self { listener, port, id }
            }

            pub async fn accept(&self) -> (BoxedIo, ConnInfo) {
                let (stream, peer) = self.listener.accept().await.unwrap();
                let mut conn = ConnInfo::for_test();
                conn.peer = peer;
                (Box::new(stream), conn)
            }

            pub fn docker_args(&self) -> Vec<String> {
                Vec::new()
            }

            pub fn address(&self) -> String {
                format!("host.docker.internal:{}", self.port)
            }
        }
    }
}

use door::Door;

/// Serves one connection with `persona` and runs `docker run` with `args` against it.
async fn run(persona: RdpPersona, image: &str, args: impl FnOnce(&str) -> Vec<String>) -> Run {
    let handler = Arc::new(Recorder::default());
    let door = Arc::new(Door::open().await);
    let h = handler.clone();
    let accepting = door.clone();
    let server = tokio::spawn(async move {
        let (io, conn) = accepting.accept().await;
        serve_connection(
            io,
            conn,
            Arc::new(persona),
            h,
            Arc::new(rsh_base::TestEnv::default()),
        )
        .await
    });
    let name = format!("rsh-proto-rdp-stdsec-{}", door.id);
    let mut cmd = tokio::process::Command::new("docker");
    cmd.args([
        "run", "--rm", "--name", &name, "--memory", "512m", "--ulimit", "core=1:1",
    ])
    .args(door.docker_args())
    .arg(image)
    .args(args(&door.address()))
    .stdin(Stdio::null())
    .kill_on_drop(true);
    let out = tokio::time::timeout(Duration::from_secs(150), cmd.output()).await;
    let _ = std::process::Command::new("docker")
        .args(["rm", "-f", &name])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let out = out.expect("freerdp timed out").expect("docker run");
    let client = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let summary = tokio::time::timeout(Duration::from_secs(60), server)
        .await
        .unwrap_or_else(|_| panic!("engine did not finish: {client}"))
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

fn client_args(server: &str, v: Variant) -> Vec<String> {
    vec![
        format!("/v:{server}"),
        format!("/u:{HONEY_USER}"),
        "/d:CORP".to_owned(),
        format!("/p:{HONEY_PASSWORD}"),
        "/sec:rdp".to_owned(),
        format!("/encryption-methods:{}", v.client_method),
        "/cert:ignore".to_owned(),
        "/size:1024x768".to_owned(),
    ]
}

/// What every standard-security run must show, whatever follows the finalisation.
fn assert_standard_security(r: &Run, v: Variant) {
    let diag = r.diag();
    assert_eq!(r.mac_mismatches(), 0, "{v:?}: {diag}");
    assert!(
        !r.client.contains("invalid packet signature"),
        "{v:?}: the client rejected a server MAC: {diag}"
    );
    assert_eq!(r.summary.encryption_method, Some(v.method), "{v:?}: {diag}");
    assert_eq!(
        r.summary.authenticated_principal.as_deref(),
        Some(HONEY_USER),
        "{v:?}: {diag}"
    );
    assert!(
        r.extensions
            .iter()
            .any(|e| matches!(e, RdpExtensionEvent::SecurityExchange { .. })),
        "{v:?}: {diag}"
    );
    let captured = r
        .events
        .iter()
        .find_map(|e| match e {
            RdpEvent::Credential {
                source: CredentialSource::ClientInfo,
                credential,
                ..
            } => Some(credential.clone()),
            _ => None,
        })
        .unwrap_or_else(|| panic!("{v:?}: no Client Info credential: {diag}"));
    assert_eq!(captured.username.as_deref(), Some(HONEY_USER), "{diag}");
    assert_eq!(captured.domain.as_deref(), Some("CORP"), "{diag}");
    assert_eq!(
        captured.secret,
        CapturedSecret::Plaintext {
            password: HONEY_PASSWORD.to_owned()
        },
        "{v:?}: {diag}"
    );
    // The Confirm Active of a real client, decrypted and decoded.
    let confirm = r
        .extensions
        .iter()
        .find_map(|e| match e {
            RdpExtensionEvent::ConfirmActive { confirm } => Some(confirm.clone()),
            _ => None,
        })
        .unwrap_or_else(|| panic!("{v:?}: no Confirm Active: {diag}"));
    assert_eq!(confirm.share_id, 0x0001_03ea, "{v:?}");
    assert!(confirm.general.is_some(), "{v:?}: {confirm:?}");
    assert!(confirm.oddities.is_empty(), "{v:?}: {confirm:?}");
    assert!(confirm.capability_sets.len() > 10, "{v:?}: {confirm:?}");
}

/// Server to client: 4,300 extra PDUs between the Font List and the Font Map. Right after them
/// the persona ends the session with a Set Error Info PDU: the client names that code only if it
/// is still in step after the key update.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn freerdp_standard_security_server_key_update() {
    if !image_present(X_IMAGE) {
        return;
    }
    let _guard = DOCKER.lock().await;
    for v in VARIANTS {
        let mut p = persona_for(v);
        let steps = &mut activation(&mut p).finalisation;
        let font_map = steps.pop().unwrap();
        for _ in 0..4_300 {
            steps.push(FinalisationStep {
                after: ClientActivationPdu::FontList,
                send: ServerActivationPdu::Raw {
                    pdu_type2: 0x2F, // Set Error Info, ERRINFO_SUCCESS
                    payload: vec![0; 4],
                },
            });
        }
        steps.push(font_map);
        let r = run(p, X_IMAGE, |server| client_args(server, v)).await;
        assert_standard_security(&r, v);
        let diag = r.diag();
        assert!(r.summary.activated, "{v:?}: {diag}");
        assert_eq!(
            r.summary.disconnect,
            DisconnectReason::SessionEnded,
            "{v:?}: {diag}"
        );
        // endings.accepted.error_info of the persona: ERRINFO_SERVER_INSUFFICIENT_PRIVILEGES.
        assert!(
            r.client.contains("INSUFFICIENT_PRIVILEGES"),
            "{v:?}: the client did not read the last PDU: {diag}"
        );
    }
}

/// Client to server: more than 4,096 fast-path input PDUs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn freerdp_standard_security_client_key_update() {
    if !image_present(X_IMAGE) {
        return;
    }
    let _guard = DOCKER.lock().await;
    for v in VARIANTS {
        let mut p = persona_for(v);
        let a = activation(&mut p);
        // FreeRDP sends no Persistent Key List here, so the engine stays in the activation
        // phase and keeps decrypting input until `max_client_pdus`.
        a.complete_after = ClientActivationPdu::PersistentKeyList;
        a.max_client_pdus = 4_600;
        let r = run(p, X_IMAGE, |server| client_args(server, v)).await;
        assert_standard_security(&r, v);
        let diag = r.diag();
        let input = r
            .extensions
            .iter()
            .filter(|e| matches!(e, RdpExtensionEvent::FastPathPdu { header, .. } if header & 0x80 != 0))
            .count();
        assert!(
            input > 4_200,
            "{v:?}: only {input} encrypted input PDUs: {diag}"
        );
        assert_eq!(
            r.summary.disconnect,
            DisconnectReason::ProtocolViolation {
                violation: rsh_proto_rdp::persona::ViolationKind::LimitExceeded
            },
            "{v:?}: {diag}"
        );
    }
}

/// Accepts the honey password once, then nothing.
#[derive(Default)]
struct AcceptFirst(AtomicBool);

impl AuthPolicy for AcceptFirst {
    fn check<'a>(
        &'a self,
        conn: &'a ConnInfo,
        service: &'a str,
        credential: &'a CapturedCredential,
    ) -> BoxFuture<'a, AuthDecision> {
        if self.0.swap(true, Ordering::SeqCst) {
            Box::pin(async { AuthDecision::Reject })
        } else {
            AcceptOne.check(conn, service, credential)
        }
    }

    fn known_password(&self, _: &str, _: &str, _: Option<&str>) -> Option<String> {
        None
    }
}

/// A handler that keeps auto-reconnect cookies across connections.
struct Reconnecting {
    extensions: Mutex<Vec<RdpExtensionEvent>>,
    store: Arc<MemoryReconnectStore>,
    policy: Arc<AcceptFirst>,
    tls: Option<Arc<dyn TlsUpgrader>>,
}

impl RdpHandler for Reconnecting {
    fn on_event(&self, _: &ConnInfo, _: RdpEvent) {}
    fn on_extension_event(&self, _: &ConnInfo, event: RdpExtensionEvent) {
        self.extensions.lock().unwrap().push(event);
    }
    fn tls_upgrader(&self) -> Option<Arc<dyn TlsUpgrader>> {
        self.tls.clone()
    }
    fn auth_policy(&self) -> Arc<dyn AuthPolicy> {
        self.policy.clone()
    }
    fn reconnect_store(&self) -> Option<Arc<dyn ReconnectStore>> {
        Some(self.store.clone())
    }
}

/// The engine hands out a cookie and drops the connection without a word; `xfreerdp3`
/// reconnects by itself and presents the verifier. The policy rejects the password by then, so
/// only the cookie can give the session back. Under standard security the verifier covers the
/// client random; under TLS it covers zeros.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn freerdp_reconnects_with_the_cookie() {
    if !image_present(X_IMAGE) {
        return;
    }
    let _guard = DOCKER.lock().await;
    for (name, security) in [("standard", "/sec:rdp"), ("tls", "/sec:tls")] {
        let mut p = persona(&format!("illustrative-windows-server-{name}"));
        let standard = persona("illustrative-windows-server-standard");
        p.activation = standard.activation.clone();
        let a = activation(&mut p);
        a.finalisation.push(FinalisationStep {
            after: ClientActivationPdu::FontList,
            send: ServerActivationPdu::AutoReconnectCookie { first_logon_id: 2 },
        });
        p.endings.accepted.error_info = None;
        p.endings.accepted.disconnect_reason = None;
        p.endings.rejected = p.endings.accepted;
        p.timeouts.session_total_ms = 60_000;

        let tls = (name == "tls").then(|| Arc::new(rustls_upgrader().0) as Arc<dyn TlsUpgrader>);
        let handler = Arc::new(Reconnecting {
            extensions: Mutex::default(),
            store: Arc::new(MemoryReconnectStore::new(8)),
            policy: Arc::new(AcceptFirst::default()),
            tls,
        });
        let door = Arc::new(Door::open().await);
        let persona = Arc::new(p);
        let h = handler.clone();
        let accepting = door.clone();
        let server = tokio::spawn(async move {
            let mut summaries = Vec::new();
            while summaries.len() < 2 {
                let (io, conn) = accepting.accept().await;
                let env = Arc::new(rsh_base::TestEnv::default());
                let summary = serve_connection(io, conn, persona.clone(), h.clone(), env)
                    .await
                    .unwrap();
                summaries.push(summary);
            }
            summaries
        });

        let container = format!("rsh-proto-rdp-reconnect-{}", door.id);
        let mut cmd = tokio::process::Command::new("docker");
        cmd.args([
            "run", "--rm", "--name", &container, "--memory", "512m", "--ulimit", "core=1:1",
        ]);
        cmd.args(door.docker_args());
        cmd.arg(X_IMAGE)
            .args([
                format!("/v:{}", door.address()),
                format!("/u:{HONEY_USER}"),
                "/d:CORP".to_owned(),
                format!("/p:{HONEY_PASSWORD}"),
                security.to_owned(),
                "/cert:ignore".to_owned(),
                "+auto-reconnect".to_owned(),
                "/auto-reconnect-max-retries:1".to_owned(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let client = cmd.spawn().expect("docker run");
        let served = tokio::time::timeout(Duration::from_secs(90), server).await;
        let _ = std::process::Command::new("docker")
            .args(["rm", "-f", &container])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let out = client.wait_with_output().await.expect("docker run");
        let log = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let extensions = handler.extensions.lock().unwrap().clone();
        let summaries = served
            .unwrap_or_else(|_| panic!("{name}: no second connection: {extensions:?}\n{log}"))
            .unwrap();
        let checked: Vec<_> = extensions
            .iter()
            .filter_map(|e| match e {
                RdpExtensionEvent::AutoReconnectChecked {
                    logon_id,
                    outcome,
                    principal,
                } => Some((*logon_id, *outcome, principal.clone())),
                _ => None,
            })
            .collect();
        assert_eq!(
            checked,
            vec![(
                Some(2),
                ReconnectOutcome::Valid,
                Some(HONEY_USER.to_owned())
            )],
            "{name}: {log}"
        );
        assert_eq!(
            summaries[1].authenticated_principal.as_deref(),
            Some(HONEY_USER),
            "{name}: {log}"
        );
        assert!(summaries[1].activated, "{name}: {log}");
    }
}
