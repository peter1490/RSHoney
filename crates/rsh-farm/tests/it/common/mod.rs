//! Shared helpers for the farm's integration tests: a signed fleet, a farm node started on
//! ephemeral loopback ports with an in-memory bus, recorder and twin driver, and clients.
#![allow(dead_code)]
// `ring::default_provider` is deprecated only because it lacks post-quantum groups.
#![allow(deprecated)]

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use ed25519_dalek::SigningKey;
use parking_lot::Mutex;
use rsh_base::{Env, SystemEnv, Transport};
use rsh_bus::{BusError, OutboundMessage, PublishAck, Publisher};
use rsh_core::event::{Event, EventLimits};
use rsh_core::fleet::signing::{generate_signing_key, key_id_for};
use rsh_core::fleet::*;
use rsh_core::ids::{DecoyId, PersonaId, SensorId};
use rsh_core::{ExposureClass, Timestamp};
use rsh_farm::NodeConfig;
use rsh_farm::config::BundleLocation;
use rsh_farm::frontend::{Endpoint, Frontend};
use rsh_farm::kill_list::KillListSource;
use rsh_farm::node::{Node, NodeHandle, NodeOptions};
use rsh_farm::services::Service;
use rsh_recorder::{MemorySink, ObjectSink, Sha256Digest};
use rsh_twin::{ContainmentProbe, TwinDriver};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// The decoy's logical address (documentation range); the frontend binds it to loopback.
pub const DECOY_IP: [u8; 4] = [192, 0, 2, 10];
/// A second decoy's address.
pub const DECOY2_IP: [u8; 4] = [192, 0, 2, 11];
/// The profile served.
pub const PROFILE: &str = "illustrative-gateway@4.2.1";
/// The node's name.
pub const NODE: &str = "farm-test";
/// Host header the profile goldens were made with.
pub const HOST: &str = "gw.example.test";

/// A small part of the 2 MiB a tokio worker has in production.
pub const SMALL_STACK: usize = 768 * 1024;

/// Runs `sessions` with `stack` bytes of stack for each worker thread. A stack overflow aborts
/// the node: here it aborts the test binary.
pub fn on_worker_stacks(stack: usize, sessions: impl std::future::Future<Output = ()>) {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_stack_size(stack)
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("{e}"))
        .block_on(sessions);
}

pub fn crate_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// The shipped `.rs` files of a service family: every file of the named directories under
/// `src/services`, then the named modules of `src/shared` the family is built from. Source
/// scans use it so that moving a helper into `src/shared` does not drop it from the scan.
pub fn service_sources(dirs: &[&str], shared: &[&str]) -> Vec<PathBuf> {
    let root = crate_dir().join("src");
    let mut files = Vec::new();
    for dir in dirs {
        let entries = std::fs::read_dir(root.join("services").join(dir))
            .unwrap_or_else(|e| panic!("{dir}: {e}"));
        let mut found: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("rs"))
            .collect();
        found.sort();
        files.extend(found);
    }
    for name in shared {
        let path = root.join("shared").join(name);
        assert!(path.is_file(), "{} is missing", path.display());
        files.push(path);
    }
    files
}

/// rsh-profile's illustrative bundle, referenced in place.
pub fn bundle_dir() -> PathBuf {
    crate_dir().join("../rsh-profile/tests/fixtures/illustrative-gateway")
}

pub fn golden(name: &str) -> Vec<u8> {
    let p = crate_dir().join("../rsh-profile/tests/golden").join(name);
    std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

/// The body of a golden HTTP/1 answer.
pub fn golden_body(name: &str) -> Vec<u8> {
    let g = golden(name);
    let at = g
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or_else(|| panic!("{name}: no head"));
    g[at + 4..].to_vec()
}

pub fn decoy_addr(ip: [u8; 4], port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::from(ip), port)
}

// ---------------------------------------------------------------------------------------------
// Bus
// ---------------------------------------------------------------------------------------------

/// Collects published messages; can simulate an outage.
#[derive(Default)]
pub struct TestPublisher {
    msgs: Mutex<Vec<OutboundMessage>>,
    down: AtomicBool,
    pub attempts: AtomicU64,
}

impl TestPublisher {
    pub fn set_down(&self, down: bool) {
        self.down.store(down, Ordering::SeqCst);
    }

    pub fn messages(&self) -> Vec<OutboundMessage> {
        self.msgs.lock().clone()
    }
}

#[async_trait::async_trait]
impl Publisher for TestPublisher {
    async fn publish(&self, msg: OutboundMessage) -> Result<PublishAck, BusError> {
        self.attempts.fetch_add(1, Ordering::SeqCst);
        if self.down.load(Ordering::SeqCst) {
            return Err(BusError::Backend("bus down (test)".into()));
        }
        let mut m = self.msgs.lock();
        m.push(msg);
        Ok(PublishAck {
            stream: "TEST".into(),
            sequence: m.len() as u64,
            duplicate: false,
        })
    }

    fn is_connected(&self) -> bool {
        !self.down.load(Ordering::SeqCst)
    }
}

// ---------------------------------------------------------------------------------------------
// Fleet
// ---------------------------------------------------------------------------------------------

/// A fleet signing key and the ids of the test decoys.
pub struct Fleet {
    pub key: SigningKey,
    pub key_id: String,
    pub persona: PersonaId,
    pub decoy: DecoyId,
    pub decoy2: DecoyId,
    pub sensor: SensorId,
    /// Twin pools declared in every desired state written.
    pub twin_pools: Vec<TwinPoolSpec>,
}

impl Fleet {
    pub fn new() -> Self {
        let env = SystemEnv::new();
        let key = generate_signing_key(&env);
        let key_id = key_id_for(&key.verifying_key());
        Self {
            key,
            key_id,
            persona: PersonaId::generate(&env),
            decoy: DecoyId::generate(&env),
            decoy2: DecoyId::generate(&env),
            sensor: SensorId::generate(&env),
            twin_pools: Vec::new(),
        }
    }

    pub fn public_hex(&self) -> String {
        hex::encode(self.key.verifying_key().to_bytes())
    }

    pub fn surface_http() -> Surface {
        Surface {
            port: 80,
            transport: Transport::Tcp,
            protocol: "http".into(),
            tls: None,
        }
    }

    pub fn surface_https() -> Surface {
        Surface {
            port: 443,
            transport: Transport::Tcp,
            protocol: "https".into(),
            tls: Some(SurfaceTls {
                tls_persona: "illustrative-modern".into(),
                certificate: "web".into(),
            }),
        }
    }

    /// A decoy serving the illustrative profile.
    pub fn decoy_with(&self, id: &DecoyId, ip: [u8; 4], surfaces: Vec<Surface>) -> Decoy {
        Decoy {
            id: *id,
            name: Some("gw-edge-01".into()),
            persona: self.persona,
            profiles: vec![ProfileBinding {
                profile: PROFILE.parse().unwrap_or_else(|e| panic!("{e:?}")),
                surfaces,
                vuln_packs: vec!["illustrative-traversal".into()],
            }],
            addresses: vec![IpAddr::from(ip)],
            sensor_group: "lab".into(),
            exposure: ExposureClass::Lab,
            twin_policy: TwinQualificationPolicy {
                enabled: false,
                pool: None,
                min_stage: None,
                on_honey_credential: false,
                on_watched_actor: false,
                max_concurrent: 1,
                max_session_seconds: 600,
            },
            egress: EgressPolicy {
                mode: EgressMode::DenyAll,
                fetch_proxy: None,
                controlled_callback: None,
            },
            lifecycle: LifecycleState::Active,
            approvals: vec![],
            labels: Default::default(),
        }
    }

    /// The default decoy: HTTP on 80 and HTTPS on 443.
    pub fn decoy(&self) -> Decoy {
        self.decoy_with(
            &self.decoy,
            DECOY_IP,
            vec![Self::surface_http(), Self::surface_https()],
        )
    }

    pub fn state(&self, generation: u64, decoys: Vec<Decoy>) -> DesiredState {
        let mut addresses: Vec<IpAddr> = vec![IpAddr::from(DECOY_IP), IpAddr::from(DECOY2_IP)];
        for d in &decoys {
            for a in &d.addresses {
                if !addresses.contains(a) {
                    addresses.push(*a);
                }
            }
        }
        DesiredState {
            generation,
            issued_at: Timestamp::now(&SystemEnv::new()),
            audience: None,
            decoys,
            sensors: vec![Sensor {
                id: self.sensor,
                name: "lab-sensor".into(),
                group: "lab".into(),
                provider: None,
                region: None,
                addresses,
                tunnel_public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
                state: NodeState::Active,
                killed: false,
            }],
            farm_nodes: vec![FarmNode {
                name: NODE.into(),
                region: None,
                max_sessions: 1000,
                state: NodeState::Active,
                labels: Default::default(),
            }],
            twin_pools: self.twin_pools.clone(),
            twins_disabled: false,
            internal_ranges: vec![],
        }
    }

    pub fn signed(&self, state: &DesiredState) -> Vec<u8> {
        let doc = state
            .sign(&self.key, &self.key_id)
            .unwrap_or_else(|e| panic!("sign: {e}"));
        serde_json::to_vec(&doc).unwrap_or_else(|e| panic!("{e}"))
    }

    pub fn write(&self, path: &Path, state: &DesiredState) {
        std::fs::write(path, self.signed(state)).unwrap_or_else(|e| panic!("{e}"));
    }
}

// ---------------------------------------------------------------------------------------------
// Farm
// ---------------------------------------------------------------------------------------------

/// Paths of the catalogue fixtures.
pub fn base_config(dir: &Path, fleet: &Fleet) -> NodeConfig {
    let mut c = NodeConfig::minimal(NODE);
    c.node.state_dir = Some(dir.join("state"));
    c.desired_state.file = Some(dir.join("desired.json"));
    c.desired_state.poll_interval_ms = 3_600_000;
    c.desired_state
        .trusted_keys
        .insert(fleet.key_id.clone(), fleet.public_hex());
    let cat = &mut c.catalog;
    cat.personas.insert(
        fleet.persona.to_string(),
        crate_dir().join("tests/fixtures/illustrative-persona-gw-edge-01.yaml"),
    );
    cat.bundles
        .insert(PROFILE.into(), BundleLocation::Path(bundle_dir()));
    cat.require_bundle_signature = false;
    cat.tls_personas.insert(
        "illustrative-modern".into(),
        crate_dir().join("../rsh-tls/tests/fixtures/illustrative-modern.yaml"),
    );
    cat.certificates.insert(
        "illustrative-chain-rsa".into(),
        crate_dir().join("../rsh-tls/tests/fixtures/illustrative-chain-rsa.yaml"),
    );
    cat.h2_personas.insert(
        "illustrative-alpha".into(),
        crate_dir().join("../rsh-http2/tests/fixtures/illustrative-alpha.yaml"),
    );
    cat.h2_by_profile
        .insert("illustrative-gateway".into(), "illustrative-alpha".into());
    c.frontend
        .bind_map
        .insert(IpAddr::from(DECOY_IP), IpAddr::from([127, 0, 0, 1]));
    c.frontend
        .bind_map
        .insert(IpAddr::from(DECOY2_IP), IpAddr::from([127, 0, 0, 1]));
    c.frontend.ephemeral_ports = true;
    c.ops.listen = Some(SocketAddr::from(([127, 0, 0, 1], 0)));
    c.limits.drain_deadline_ms = 2_000;
    c
}

/// Edits the node configuration (with the test directory).
pub type Configure = Box<dyn FnOnce(&mut NodeConfig, &Path)>;
/// Builds the decoys from the fleet.
pub type DecoysFrom = Box<dyn FnOnce(&Fleet) -> Vec<Decoy>>;

/// How to start a test farm.
pub struct FarmOpts {
    pub decoys: Option<Vec<Decoy>>,
    pub configure: Option<Configure>,
    pub services: Vec<Arc<dyn Service>>,
    pub object_sink: Option<Arc<dyn ObjectSink>>,
    pub twin_probes: Vec<Arc<dyn ContainmentProbe>>,
    pub frontend: Option<Arc<dyn Frontend>>,
    pub write_state: bool,
    pub twin_pools: Vec<TwinPoolSpec>,
    /// Builds the decoys from the fleet (used when `decoys` is `None`).
    pub decoys_from: Option<DecoysFrom>,
    /// Kill-list source, instead of the control plane's.
    pub kill_source: Option<Arc<dyn KillListSource>>,
    /// Twin driver, instead of the configured one.
    pub twin_driver: Option<Arc<dyn TwinDriver>>,
}

impl Default for FarmOpts {
    fn default() -> Self {
        Self {
            decoys: None,
            configure: None,
            services: Vec::new(),
            object_sink: None,
            twin_probes: Vec::new(),
            frontend: None,
            write_state: true,
            twin_pools: Vec::new(),
            decoys_from: None,
            kill_source: None,
            twin_driver: None,
        }
    }
}

pub struct Farm {
    pub node: Option<NodeHandle>,
    pub publisher: Arc<TestPublisher>,
    pub sink: Arc<MemorySink>,
    pub fleet: Fleet,
    pub dir: tempfile::TempDir,
    pub state_file: PathBuf,
    pub generation: u64,
}

impl Farm {
    pub async fn start(opts: FarmOpts) -> Farm {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let mut fleet = Fleet::new();
        fleet.twin_pools = opts.twin_pools;
        let mut config = base_config(dir.path(), &fleet);
        if let Some(f) = opts.configure {
            f(&mut config, dir.path());
        }
        let state_file = dir.path().join("desired.json");
        let decoys = match (opts.decoys, opts.decoys_from) {
            (Some(d), _) => d,
            (None, Some(f)) => f(&fleet),
            (None, None) => vec![fleet.decoy()],
        };
        if opts.write_state {
            fleet.write(&state_file, &fleet.state(1, decoys));
        }
        let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
        let publisher = Arc::new(TestPublisher::default());
        let sink = Arc::new(MemorySink::new());
        let mut options = NodeOptions::new(env);
        options.publisher = Some(publisher.clone());
        options.object_sink = Some(
            opts.object_sink
                .unwrap_or_else(|| sink.clone() as Arc<dyn ObjectSink>),
        );
        options.services = opts.services;
        options.twin_probes = opts.twin_probes;
        options.frontend = opts.frontend;
        options.kill_source = opts.kill_source;
        options.twin_driver = opts.twin_driver;
        let node = Node::start(config, options)
            .await
            .unwrap_or_else(|e| panic!("node start: {e}"));
        Farm {
            node: Some(node),
            publisher,
            sink,
            fleet,
            dir,
            state_file,
            generation: 1,
        }
    }

    pub fn node(&self) -> &NodeHandle {
        self.node.as_ref().unwrap_or_else(|| panic!("node stopped"))
    }

    /// The real address of a decoy endpoint.
    pub fn addr(&self, ip: [u8; 4], port: u16) -> SocketAddr {
        self.node()
            .bound(&Endpoint::tcp(decoy_addr(ip, port)))
            .unwrap_or_else(|| panic!("{ip:?}:{port} not bound"))
    }

    pub fn http_addr(&self) -> SocketAddr {
        self.addr(DECOY_IP, 80)
    }

    pub fn https_addr(&self) -> SocketAddr {
        self.addr(DECOY_IP, 443)
    }

    /// Writes a new desired state and applies it.
    pub async fn apply(&mut self, decoys: Vec<Decoy>) -> rsh_farm::reconcile::ReconcileReport {
        self.generation += 1;
        self.fleet
            .write(&self.state_file, &self.fleet.state(self.generation, decoys));
        match self.node().poll_now().await {
            Ok(Some(r)) => r,
            other => panic!("apply: {other:?}"),
        }
    }

    /// Every event published so far.
    pub fn events(&self) -> Vec<Event> {
        self.publisher
            .messages()
            .iter()
            .map(|m| {
                Event::from_json_slice(&m.payload, &EventLimits::default())
                    .unwrap_or_else(|e| panic!("event does not parse: {e}"))
            })
            .collect()
    }

    pub fn event_values(&self) -> Vec<serde_json::Value> {
        self.publisher
            .messages()
            .iter()
            .map(|m| serde_json::from_slice(&m.payload).unwrap_or_else(|e| panic!("{e}")))
            .collect()
    }

    /// Waits until `pred` holds for the published events.
    pub async fn wait_for(
        &self,
        what: &str,
        pred: impl Fn(&[serde_json::Value]) -> bool,
    ) -> Vec<serde_json::Value> {
        for _ in 0..200 {
            let v = self.event_values();
            if pred(&v) {
                return v;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let v = self.event_values();
        panic!(
            "timed out waiting for {what}; {} events:\n{}",
            v.len(),
            v.iter()
                .map(|e| e.to_string())
                .collect::<Vec<_>>()
                .join("\n")
        );
    }

    /// Waits for `n` connection-close summaries.
    pub async fn wait_summaries(&self, n: usize) -> Vec<serde_json::Value> {
        self.wait_for("session summaries", |v| summaries(v).len() >= n)
            .await
    }

    /// A stored object by hex digest.
    pub fn object(&self, hex_digest: &str) -> Option<Bytes> {
        let raw = hex::decode(hex_digest).ok()?;
        let d = Sha256Digest(raw.try_into().ok()?);
        self.sink.get(&d)
    }

    pub async fn stop(&mut self) -> rsh_farm::node::ShutdownReport {
        let node = self.node.take().unwrap_or_else(|| panic!("node stopped"));
        node.shutdown().await
    }
}

// ---------------------------------------------------------------------------------------------
// Event helpers
// ---------------------------------------------------------------------------------------------

pub fn dataset(e: &serde_json::Value) -> &str {
    e.pointer("/event/dataset")
        .and_then(|v| v.as_str())
        .unwrap_or("")
}

pub fn summaries(v: &[serde_json::Value]) -> Vec<&serde_json::Value> {
    v.iter()
        .filter(|e| {
            dataset(e) == "rshoney.connection"
                && e.pointer("/rshoney/connection/phase")
                    .and_then(|p| p.as_str())
                    == Some("close")
        })
        .collect()
}

pub fn of_dataset<'a>(v: &'a [serde_json::Value], ds: &str) -> Vec<&'a serde_json::Value> {
    v.iter().filter(|e| dataset(e) == ds).collect()
}

pub fn session_of(e: &serde_json::Value) -> &str {
    e.pointer("/rshoney/session/id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
}

/// Validates every event with rsh-core's checks and its JSON schema.
pub fn assert_events_valid(events: &[serde_json::Value]) {
    let schema = rsh_core::schema::event_schema();
    let validator = jsonschema::validator_for(&schema).unwrap_or_else(|e| panic!("schema: {e}"));
    for e in events {
        let errors: Vec<String> = validator.iter_errors(e).map(|x| x.to_string()).collect();
        assert!(errors.is_empty(), "schema errors {errors:?} in {e}");
        let parsed = Event::from_json_value(e.clone()).unwrap_or_else(|err| panic!("{err}: {e}"));
        let issues: Vec<_> = parsed
            .validate()
            .into_iter()
            .filter(|i| i.severity == rsh_core::event::IssueSeverity::Error)
            .collect();
        assert!(issues.is_empty(), "issues {issues:?} in {e}");
    }
}

// ---------------------------------------------------------------------------------------------
// Clients
// ---------------------------------------------------------------------------------------------

pub fn get_request(path: &str) -> Vec<u8> {
    format!("GET {path} HTTP/1.1\r\nHost: {HOST}\r\nUser-Agent: rsh-farm-test\r\n\r\n").into_bytes()
}

pub fn post_form(path: &str, body: &str) -> Vec<u8> {
    format!(
        "POST {path} HTTP/1.1\r\nHost: {HOST}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// Reads one HTTP/1 response with a Content-Length (or until close).
pub async fn read_response<S: tokio::io::AsyncRead + Unpin>(s: &mut S) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
            if let Some(cl) = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .and_then(|v| v.trim().parse::<usize>().ok())
                && buf.len() >= end + 4 + cl
            {
                buf.truncate(end + 4 + cl);
                return buf;
            }
        }
        let n = match tokio::time::timeout(Duration::from_secs(10), s.read(&mut chunk)).await {
            Ok(Ok(n)) => n,
            Ok(Err(_)) => 0,
            Err(_) => panic!(
                "response timed out; got {:?}",
                String::from_utf8_lossy(&buf)
            ),
        };
        if n == 0 {
            return buf;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

/// One request on a fresh clear connection; returns the response bytes.
pub async fn http_once(addr: SocketAddr, request: &[u8]) -> Vec<u8> {
    let mut s = TcpStream::connect(addr)
        .await
        .unwrap_or_else(|e| panic!("connect {addr}: {e}"));
    s.write_all(request).await.unwrap_or_else(|e| panic!("{e}"));
    read_response(&mut s).await
}

/// A TLS client certificate verifier that accepts any server certificate (the decoys serve
/// generated ones); signatures are still checked with the provider's algorithms.
#[derive(Debug)]
pub struct AcceptAny(pub Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// A TLS client connection with `alpn`.
pub async fn tls_connect(
    addr: SocketAddr,
    alpn: &[&[u8]],
) -> tokio_rustls::client::TlsStream<TcpStream> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap_or_else(|e| panic!("{e}"))
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny(provider)))
        .with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
    let tcp = TcpStream::connect(addr)
        .await
        .unwrap_or_else(|e| panic!("connect {addr}: {e}"));
    let name = rustls::pki_types::ServerName::try_from("localhost")
        .unwrap_or_else(|e| panic!("{e}"))
        .to_owned();
    tokio::time::timeout(Duration::from_secs(20), connector.connect(name, tcp))
        .await
        .unwrap_or_else(|_| panic!("TLS handshake timed out"))
        .unwrap_or_else(|e| panic!("TLS handshake: {e}"))
}

/// Finds an executable on PATH.
pub fn find_tool(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|d| d.join(name))
        .find(|p| p.is_file())
}

/// Wait helper.
pub async fn eventually(what: &str, mut f: impl FnMut() -> bool) {
    for _ in 0..200 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("timed out waiting for {what}");
}

pub fn btree<K: Ord, V>(items: Vec<(K, V)>) -> BTreeMap<K, V> {
    items.into_iter().collect()
}

/// A counter from the node's metrics page (`rsh_farm_<name>`), 0 when absent.
pub fn metric_value(text: &str, name: &str) -> u64 {
    text.lines()
        .find_map(|l| l.strip_prefix(&format!("rsh_farm_{name} ")))
        .and_then(|v| v.trim().parse::<f64>().ok())
        .map_or(0, |v| v as u64)
}

// ---------------------------------------------------------------------------------------------
// Secret sweeps: no persona password in any published event or log line
// ---------------------------------------------------------------------------------------------

/// Every log line at TRACE level, through the farm's own JSON subscriber, captured for the
/// current thread. Run the test on a current-thread runtime so that every task the node
/// spawns logs here.
pub struct TraceLogs {
    buf: Arc<Mutex<Vec<u8>>>,
    _guard: tracing::subscriber::DefaultGuard,
}

struct TraceWriter(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for TraceWriter {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().extend_from_slice(b);
        Ok(b.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Keeps tracing on its general path for the rest of the test binary; call it before setting
/// a scoped subscriber. While a single dispatcher is registered, tracing-core computes a
/// callsite's interest from the default subscriber of whichever thread hits the callsite
/// first: a parallel test thread without a subscriber would then cache "never" for the
/// farm's callsites, and a sweep's own subscriber would see nothing. A second, permanent
/// dispatcher makes tracing ask every live subscriber instead.
pub fn keep_tracing_general() {
    static SECOND: std::sync::OnceLock<tracing::Dispatch> = std::sync::OnceLock::new();
    SECOND.get_or_init(|| tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default()));
}

impl TraceLogs {
    /// Starts capturing.
    pub fn start() -> Self {
        keep_tracing_general();
        let buf = Arc::new(Mutex::new(Vec::new()));
        let writer = {
            let buf = buf.clone();
            move || TraceWriter(buf.clone())
        };
        let guard =
            tracing::subscriber::set_default(rsh_farm::logging::subscriber(Some("trace"), writer));
        // Callsites other tests registered before this subscriber existed cached "never".
        tracing::callsite::rebuild_interest_cache();
        Self { buf, _guard: guard }
    }

    /// What was logged so far.
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.buf.lock()).into_owned()
    }
}

/// Runs a sweep test on its own thread with a large stack and a current-thread runtime, so
/// that [`TraceLogs`] sees every task and the deep futures of the bigger services (SMB in a
/// debug build) do not overflow the test harness's default stack.
pub fn traced_test<F, Fut>(f: F)
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()>,
{
    let thread = std::thread::Builder::new()
        .name("traced-test".into())
        .stack_size(64 << 20)
        .spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap_or_else(|e| panic!("runtime: {e}"));
            rt.block_on(f());
        })
        .unwrap_or_else(|e| panic!("test thread: {e}"));
    if let Err(p) = thread.join() {
        std::panic::resume_unwind(p);
    }
}

/// Asserts that none of `secrets` appears in a published event (the raw bus payloads) or in
/// `logs`, that events were published and that logs were captured.
pub fn assert_secrets_absent(farm: &Farm, logs: &TraceLogs, secrets: &[&str]) {
    let payloads: Vec<String> = farm
        .publisher
        .messages()
        .iter()
        .map(|m| String::from_utf8_lossy(&m.payload).into_owned())
        .collect();
    assert!(!payloads.is_empty(), "no event was published");
    let log = logs.text();
    assert!(log.contains("rsh_farm"), "no log captured");
    for secret in secrets {
        assert!(!secret.is_empty());
        for p in &payloads {
            assert!(!p.contains(secret), "{secret:?} in a published event: {p}");
        }
        assert!(!log.contains(secret), "{secret:?} in a log line");
    }
}

/// Whether some published event (raw payload) holds `text`: the sweeps use it to show that
/// the attacker's input did reach the events, redacted.
pub fn published_contains(farm: &Farm, text: &str) -> bool {
    farm.publisher
        .messages()
        .iter()
        .any(|m| String::from_utf8_lossy(&m.payload).contains(text))
}

/// The mark of a stored object that holds a credential, at the end of its label.
pub const CREDENTIAL_MARK: &str = "access=credential";

/// The labels of the stored bodies of every session ended so far, with their digests, from
/// the verified manifests.
pub fn artifact_labels(farm: &Farm, events: &[serde_json::Value]) -> Vec<(String, String)> {
    let key = farm.node().manifest_key();
    let mut out = Vec::new();
    for summary in summaries(events) {
        let digest = summary
            .pointer("/rshoney/capture/manifest_sha256")
            .and_then(|v| v.as_str())
            .unwrap_or_else(|| panic!("no manifest in {summary}"));
        let bytes = farm
            .object(digest)
            .unwrap_or_else(|| panic!("manifest not stored"));
        let manifest = rsh_recorder::verify_manifest_json(&bytes, std::slice::from_ref(&key))
            .unwrap_or_else(|e| panic!("manifest: {e}"));
        for a in manifest.artifacts {
            if let rsh_recorder::ArtifactKind::Body { label, .. } = a.kind {
                out.push((a.sha256.to_hex(), label.unwrap_or_default()));
            }
        }
    }
    out
}
