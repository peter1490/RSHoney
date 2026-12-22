//! The lab replica behaves towards a client as a decoy node does: `before: body` interim
//! responses leave before the body is read, the others before the answer, a `before_body`
//! route answers on the head, and `HEAD` is answered without a body.
//!
//! The bundle is written by hand: `UNVERIFIED — not captured from a reference system`.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use rsh_base::{Env, SystemEnv};
use rsh_lab::capture::model::{Condition, ConditionKind};
use rsh_lab::capture::view::Captures;
use rsh_lab::capture::{CaptureOptions, capture};
use rsh_lab::corpus::load_set;
use rsh_lab::replica::{self, Replica};
use rsh_lab::target::load_target;
use rsh_profile::{Bundle, DecoyConfig, LoadOptions, MemoryStateStore, Runtime, RuntimeDeps};
use sha2::Digest as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const PROFILE: &str = r#"# UNVERIFIED — not captured from a reference system
format: rsh-profile/1
id: illustrative-replica
product: { vendor: Illustrative, name: Replica, version: "0", build: "0" }
source: { reference: none, captured: "2026-01-01", corpus: [] }
head_as_get: true
fidelity_gate:
  tool_parity: 0
  byte_parity: 0
  detector_hits: 0
  consistency_contradictions: 0
"#;

const ROUTES: &str = r#"# UNVERIFIED — not captured from a reference system
routes:
  - id: upload
    match: { exact: { method: POST, target: /upload } }
    response:
      status: HTTP/1.1 200 OK
      headers: [[Content-Length, "2"]]
      body: { text: ok }
  - id: locked
    match: { exact: { method: POST, target: /locked } }
    before_body: { body: drain }
    response:
      status: HTTP/1.1 401 Unauthorized
      headers: [[Content-Length, "0"]]
  - id: page
    match: { exact: { method: GET, target: / } }
    response:
      status: HTTP/1.1 200 OK
      headers: [[Content-Length, "${body.length}"]]
      body: { text: hello }
  - id: count
    match: { exact: { method: GET, target: /count } }
    response:
      status: HTTP/1.1 200 OK
      headers: [[Content-Length, "${body.length}"]]
      body: { text: "n=${request_count(scope=decoy)}" }
      connection: close
"#;

const INTERIM: &str = r#"# UNVERIFIED — not captured from a reference system
interim:
  - route: upload
    before: body
    status: HTTP/1.1 100 Illustrative Continue
  - route: upload
    status: HTTP/1.1 103 Illustrative Hints
    headers: [[Link, "</x>; rel=preload"]]
"#;

fn bundle() -> Arc<Bundle> {
    let files: BTreeMap<String, Bytes> = [
        ("profile.yaml", PROFILE),
        ("routes/r.yaml", ROUTES),
        ("interim/i.yaml", INTERIM),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), Bytes::from_static(v.as_bytes())))
    .collect();
    let options = LoadOptions {
        require_manifest: false,
        ..LoadOptions::default()
    };
    Arc::new(Bundle::from_files(files, &options).unwrap_or_else(|e| panic!("{e}")))
}

fn runtime(bundle: Arc<Bundle>) -> Result<Runtime, String> {
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let store = Arc::new(MemoryStateStore::new(env.clone(), 100));
    let config = DecoyConfig {
        decoy_id: "lab".into(),
        facts: Default::default(),
        enabled_packs: Vec::new(),
        state_ttls: Default::default(),
    };
    Runtime::new(bundle, config, RuntimeDeps::new(env, store)).map_err(|e| e.to_string())
}

async fn start() -> Replica {
    let bundle = bundle();
    let policy = replica::policy_of(&bundle).unwrap();
    let runtime = runtime(bundle).unwrap();
    replica::start(
        Arc::new(runtime),
        policy,
        "lab",
        Arc::new(SystemEnv::new()),
        None,
    )
    .await
    .unwrap()
}

/// Reads until `end` has arrived, or five seconds pass.
async fn read_until(s: &mut TcpStream, end: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 1024];
    while !out.windows(end.len()).any(|w| w == end) {
        let n = tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf))
            .await
            .unwrap_or_else(|_| panic!("nothing more after {:?}", String::from_utf8_lossy(&out)))
            .unwrap();
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    out
}

async fn connect(addr: SocketAddr) -> TcpStream {
    TcpStream::connect(addr).await.unwrap()
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

#[tokio::test]
async fn interim_responses_bracket_the_body() {
    let replica = start().await;
    let mut s = connect(replica.addr()).await;
    s.write_all(
        b"POST /upload HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nExpect: 100-continue\r\n\r\n",
    )
    .await
    .unwrap();
    // The profile's own 100, once, in place of the engine's: the body is not sent yet.
    let first = read_until(&mut s, b"\r\n\r\n").await;
    assert_eq!(text(&first), "HTTP/1.1 100 Illustrative Continue\r\n\r\n");
    s.write_all(b"data").await.unwrap();
    let rest = read_until(&mut s, b"\r\n\r\nok").await;
    assert_eq!(
        text(&rest),
        "HTTP/1.1 103 Illustrative Hints\r\nLink: </x>; rel=preload\r\n\r\n\
         HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
    );
}

#[tokio::test]
async fn a_before_body_route_answers_on_the_head() {
    let replica = start().await;
    let mut s = connect(replica.addr()).await;
    s.write_all(b"POST /locked HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\n\r\n")
        .await
        .unwrap();
    let answer = read_until(&mut s, b"\r\n\r\n").await;
    assert_eq!(
        text(&answer),
        "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n"
    );
    // The body is drained, and the connection serves the next request.
    s.write_all(b"dataGET / HTTP/1.1\r\nHost: a\r\n\r\n")
        .await
        .unwrap();
    let next = read_until(&mut s, b"hello").await;
    assert_eq!(
        text(&next),
        "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"
    );
    assert_eq!(replica.counts(), (2, 0));
}

#[tokio::test]
async fn head_is_answered_without_a_body() {
    let replica = start().await;
    let mut s = connect(replica.addr()).await;
    s.write_all(
        b"HEAD / HTTP/1.1\r\nHost: a\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n",
    )
    .await
    .unwrap();
    let both = read_until(&mut s, b"hello").await;
    let head = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n";
    assert_eq!(text(&both), format!("{head}{head}hello"));
}

/// The answer to one request on a connection of its own.
async fn exchange(addr: SocketAddr, request: &[u8], end: &[u8]) -> String {
    let mut s = connect(addr).await;
    s.write_all(request).await.unwrap();
    text(&read_until(&mut s, end).await)
}

const FRESH_PROBES: &str = r#"set: fresh
version: 1
format: 2
defaults: { transport: tcp, service: http }
probes:
  - id: count-fresh
    fresh_server: true
    steps:
      - send: 'GET /count HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n'
      - recv: { until: close, timeout_ms: 5000 }
  - id: count-again
    steps:
      - send: 'GET /count HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n'
      - recv: { until: close, timeout_ms: 5000 }
"#;

/// A probe that needs a fresh server restarts the replica, not the server the target's
/// command would restart.
#[tokio::test]
async fn a_fresh_server_probe_restarts_the_replica_only() {
    let replica = start().await;
    let dir = tempfile::tempdir().unwrap();
    let set = dir.path().join("fresh");
    std::fs::create_dir_all(&set).unwrap();
    std::fs::write(set.join("probes.yaml"), FRESH_PROBES).unwrap();
    // The restart command fails: running it would fail the capture.
    let target = dir.path().join("target.yaml");
    std::fs::write(
        &target,
        format!(
            "ref: r\nvariant: A\nservices:\n  http: \"{}\"\nproduct:\n  deployment:\n    restart: [\"false\"]\n",
            replica.addr()
        ),
    )
    .unwrap();
    let set = load_set(&set).unwrap();
    let target = load_target(&target).unwrap();
    let bundle = bundle();
    let mut options = CaptureOptions::new(Condition {
        kind: ConditionKind::Immediate,
        label: "replica".into(),
        note: None,
    });
    options.reps = 2;
    options.fresh = Some(replica.fresh_server(move || runtime(bundle.clone())));
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let out = capture(&set, &target, &options, env, &dir.path().join("captures"))
        .await
        .unwrap();
    let captured = Captures::load(&[out]).unwrap();
    let answers: Vec<String> = captured
        .runs
        .iter()
        .map(|r| {
            let body = text(&r.rx);
            format!("{} {}", r.run.probe, body.rsplit("\r\n").next().unwrap())
        })
        .collect();
    assert_eq!(
        answers,
        [
            "count-fresh n=1",
            "count-again n=2",
            "count-fresh n=1",
            "count-again n=2"
        ]
    );
    // Outside a capture the replica keeps counting.
    let next = exchange(
        replica.addr(),
        b"GET /count HTTP/1.1\r\nHost: a\r\n\r\n",
        b"n=3",
    )
    .await;
    assert!(next.ends_with("n=3"), "{next}");
}

/// The TLS port serves the same profile through `rsh-tls`, with a certificate shaped like a
/// reference's but with its own key.
#[tokio::test]
async fn the_tls_port_serves_the_profile_under_a_certificate_of_the_reference_shape() {
    use rsh_fingerprint::x509::{parse_certificate, x509_shape_fingerprint};
    use rsh_lab::replica::ReplicaTls;
    use rsh_lab::tlsref::certificate::identity_of;

    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    // UNVERIFIED — not captured from a reference system.
    let template = serde_yaml_ng::from_str(
        "leaf:\n  serial: { mode: random, bytes: 16 }\n  signature: rsa_sha256\n  \
         subject: [ { attr: CN, value: www.example.test } ]\n  validity:\n    \
         not_before: { mode: relative, seconds: -3600 }\n    \
         not_after: { mode: after_not_before, seconds: 86400 }\n  \
         key: { type: rsa, bits: 2048 }\n  extensions:\n    - kind: subject_alt_name\n      \
         names: [ { type: dns, value: www.example.test } ]\n",
    )
    .unwrap();
    let reference = rsh_tls::cert::generate(&template, env.as_ref())
        .unwrap()
        .chain_to_send();
    let identity = identity_of(&reference, vec!["www.example.test".into()], env.as_ref()).unwrap();
    let persona: rsh_tls::TlsPersona = serde_yaml_ng::from_str(include_str!(
        "../../../profiles/tls/nginx/1.30.9/persona.yaml"
    ))
    .unwrap();

    let bundle = bundle();
    let policy = replica::policy_of(&bundle).unwrap();
    let runtime = runtime(bundle).unwrap();
    let replica = replica::start(
        Arc::new(runtime),
        policy,
        "lab",
        env,
        Some(ReplicaTls {
            persona: Arc::new(persona),
            identity: Arc::new(identity),
        }),
    )
    .await
    .unwrap();

    let tcp = connect(replica.tls_addr().unwrap()).await;
    let seen = Arc::new(Seen(Default::default()));
    // Test-only client; post-quantum key exchange (the deprecation reason) is irrelevant.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(seen.clone())
        .with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from("www.example.test").unwrap();
    let mut tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(name, tcp)
        .await
        .unwrap();
    tls.write_all(b"GET / HTTP/1.1\r\nHost: www.example.test\r\n\r\n")
        .await
        .unwrap();
    let mut out = Vec::new();
    let mut buf = [0u8; 1024];
    while !out.windows(5).any(|w| w == b"hello") {
        let n = tokio::time::timeout(Duration::from_secs(5), tls.read(&mut buf))
            .await
            .expect("an answer")
            .unwrap();
        assert!(n > 0, "closed after {:?}", text(&out));
        out.extend_from_slice(&buf[..n]);
    }
    assert!(
        text(&out).starts_with("HTTP/1.1 200 OK\r\n"),
        "{}",
        text(&out)
    );
    let served = seen.0.lock().unwrap().clone().expect("a certificate");
    assert_ne!(served, reference[0]);
    assert_eq!(
        x509_shape_fingerprint(&parse_certificate(&served).unwrap()).value,
        x509_shape_fingerprint(&parse_certificate(&reference[0]).unwrap()).value,
    );
}

/// Accepts any certificate and keeps the leaf.
#[derive(Debug)]
struct Seen(std::sync::Mutex<Option<Vec<u8>>>);

impl rustls::client::danger::ServerCertVerifier for Seen {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        *self.0.lock().unwrap() = Some(end_entity.to_vec());
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        #[allow(deprecated)]
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// UNVERIFIED — not captured from a reference system: the requests of the TLS round trip.
const TLS_SET: &str = r#"set: illustrative-tls
version: 1
defaults: { transport: tcp, service: http }
probes:
  - id: plain-root
    steps:
      - send: "GET / HTTP/1.1\r\nHost: {{target.host}}\r\nConnection: close\r\n\r\n"
      - recv: { until: idle, idle_ms: 300, timeout_ms: 5000 }
  - id: tls-root
    transport: tls
    service: https
    steps:
      - send: "GET / HTTP/1.1\r\nHost: {{target.host}}\r\nConnection: close\r\n\r\n"
      - recv: { until: idle, idle_ms: 300, timeout_ms: 5000 }
  - id: plain-to-tls-port
    service: https
    steps:
      - send: "GET / HTTP/1.1\r\nHost: {{target.host}}\r\n\r\n"
      - recv: { until: close, timeout_ms: 5000 }
  - id: hello-without-sni
    service: https
    steps:
      - send_hex: "16030100610100005d0303202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f000012c02fc030c02bc02c009e009c002f003500ff01000022000a00060004001d0017000b00020100000d000e000c040305030804080504010501"
      - recv: { until: idle, idle_ms: 300, timeout_ms: 5000 }
"#;

/// The certificate the made-up reference of a TLS test serves under.
fn template_of_the_reference() -> rsh_tls::cert::ChainTemplate {
    serde_yaml_ng::from_str(
        "leaf:\n  serial: { mode: random, bytes: 16 }\n  signature: rsa_sha256\n  \
         subject: [ { attr: CN, value: www.example.test } ]\n  validity:\n    \
         not_before: { mode: relative, seconds: -3600 }\n    \
         not_after: { mode: after_not_before, seconds: 86400 }\n  \
         key: { type: rsa, bits: 2048 }\n",
    )
    .unwrap()
}

/// A TLS surface goes through the whole pipeline: captured, analysed, compiled with an
/// `https` surface, replayed over TLS under a certificate of the reference's shape, and its
/// fingerprints compared.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tls_surface_is_compiled_replayed_and_its_fingerprints_compared() {
    use rsh_lab::analysis::{AnalyzeOptions, analyze};
    use rsh_lab::compiler::build::{BuildOptions, build};
    use rsh_lab::compiler::{CompilerConfig, Source, compile, write_bundle};
    use rsh_lab::differ::{DiffOptions, diff};
    use rsh_lab::replica::ReplicaTls;
    use rsh_lab::tlsref::certificate::identity_of;
    use rsh_profile::{CheckState, GateCheck};

    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let persona_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../profiles/tls/nginx/1.30.9/persona.yaml");
    let persona: rsh_tls::TlsPersona =
        serde_yaml_ng::from_str(&std::fs::read_to_string(&persona_path).unwrap()).unwrap();
    let env_again = env.clone();
    let chain = rsh_tls::cert::generate(&template_of_the_reference(), env.as_ref())
        .unwrap()
        .chain_to_send();
    let identity = identity_of(&chain, vec!["www.example.test".into()], env.as_ref()).unwrap();
    let source = bundle();
    let policy = replica::policy_of(&source).unwrap();
    let reference = replica::start(
        Arc::new(runtime(source).unwrap()),
        policy,
        "reference",
        env.clone(),
        Some(ReplicaTls {
            persona: Arc::new(persona),
            identity: Arc::new(identity),
        }),
    )
    .await
    .unwrap();

    let dir = tempfile::tempdir().unwrap();
    let corpus = dir.path().join("illustrative-tls");
    std::fs::create_dir_all(&corpus).unwrap();
    std::fs::write(corpus.join("set.yaml"), TLS_SET).unwrap();
    let target = dir.path().join("target.yaml");
    std::fs::write(
        &target,
        format!(
            "ref: illustrative-reference\nvariant: A\nhost: www.example.test\nservices:\n  \
             http: {{ host: 127.0.0.1, port: {} }}\n  \
             https: {{ host: 127.0.0.1, port: {}, sni: www.example.test }}\n",
            reference.addr().port(),
            reference.tls_addr().unwrap().port(),
        ),
    )
    .unwrap();
    let set = load_set(&corpus).unwrap();
    let target = load_target(&target).unwrap();
    let mut options = CaptureOptions::new(Condition {
        kind: ConditionKind::Immediate,
        label: "immediate".into(),
        note: None,
    });
    options.reps = 3;
    let captured = capture(
        &set,
        &target,
        &options,
        env.clone(),
        &dir.path().join("captures"),
    )
    .await
    .unwrap();
    assert!(captured.join("jarm.json").is_file(), "no JARM scan");

    let dirs = vec![captured];
    let caps = Captures::load(&dirs).unwrap();
    let analysis = analyze(&caps, &AnalyzeOptions::default()).unwrap();
    assert!(analysis.verdict.ok, "{:#?}", analysis.issues);
    let analysis_path = dir.path().join("analysis.json");
    std::fs::write(&analysis_path, serde_json::to_vec(&analysis).unwrap()).unwrap();
    let sources = vec![Source::load(&analysis_path, &dirs).unwrap()];
    let mut config = CompilerConfig::default();
    config.profile.vendor = Some("Illustrative".into());
    config.profile.name = Some("Replica".into());
    config.profile.version = Some("0".into());
    config.profile.build = Some("test".into());
    config.tls_persona = Some("nginx/1.30.9".into());
    let compiled = compile(&sources, &config, env.clone()).await.unwrap();
    let out = dir.path().join("bundle");
    write_bundle(&compiled, &out).unwrap();
    let profile = std::fs::read_to_string(out.join("profile.yaml")).unwrap();
    assert!(profile.contains("proto: https"), "{profile}");
    assert!(profile.contains("tls_persona: nginx/1.30.9"), "{profile}");

    let mut build_options = BuildOptions::new(vec![corpus.clone()], dir.path().join("replica"));
    build_options.reps = 2;
    // Another product version's persona answers this set alike: the measurement would pass
    // and say nothing about the persona the surfaces name. Refused before anything is replayed.
    let other = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../profiles/tls/nginx/1.28.3/persona.yaml");
    build_options.tls_persona = Some(other.clone());
    let refused = build(&out, &sources, &build_options, env.clone())
        .await
        .unwrap_err()
        .to_string();
    assert!(
        refused.contains("the persona is `nginx-1.28.3`") && refused.contains("`nginx/1.30.9`"),
        "{refused}"
    );
    let served_wrong =
        rsh_lab::compiler::build::serve(&out, &sources, None, Some(&other), env.clone()).await;
    assert!(
        served_wrong.is_err(),
        "serve took another product's persona"
    );
    build_options.tls_persona = Some(persona_path.clone());
    let built = build(&out, &sources, &build_options, env.clone())
        .await
        .unwrap();
    // The measurement names what served TLS, for a host to compare its own with.
    let measured = rsh_profile::Bundle::load_dir(&out, &rsh_profile::LoadOptions::default())
        .unwrap()
        .gate_verdict(&rsh_profile::GatePolicy::default())
        .tls_personas;
    let digest = sha2::Sha256::digest(std::fs::read(&persona_path).unwrap());
    assert_eq!(measured.len(), 1, "{measured:?}");
    assert_eq!(measured[0].name, "nginx/1.30.9");
    assert_eq!(measured[0].sha256, hex::encode(digest));
    let report = &built.report;
    assert!(report.skipped.is_empty(), "{:?}", report.skipped);
    let state = |check: GateCheck| {
        report
            .checks
            .iter()
            .find(|(c, _, _)| *c == check)
            .map(|(_, s, d)| (*s, d.clone()))
            .unwrap()
    };
    let (bytes, detail) = state(GateCheck::Bytes);
    assert_eq!(bytes, CheckState::Passed, "{detail}: {:?}", report.probes);
    let (prints, detail) = state(GateCheck::Fingerprints);
    assert_eq!(prints, CheckState::Passed, "{detail}");
    for kind in ["ja3s", "x509_shape", "tls_session", "jarm"] {
        assert!(detail.contains(kind), "{kind} not compared: {detail}");
    }

    // The same bundle served to stay up, for the external tools: both ports answer.
    let served = rsh_lab::compiler::build::serve(&out, &sources, None, Some(&persona_path), env)
        .await
        .unwrap();
    let tls_port = served.tls_addr().expect("a TLS port").port();
    let target = dir.path().join("served.yaml");
    std::fs::write(
        &target,
        format!(
            "ref: illustrative-served\nvariant: A\nhost: www.example.test\nservices:\n  \
             http: {{ host: 127.0.0.1, port: {} }}\n  \
             https: {{ host: 127.0.0.1, port: {tls_port}, sni: www.example.test }}\n",
            served.addr().port(),
        ),
    )
    .unwrap();
    let again = capture(
        &set,
        &load_target(&target).unwrap(),
        &options,
        Arc::new(SystemEnv::new()),
        &dir.path().join("served"),
    )
    .await
    .unwrap();
    let report = diff(
        &analysis,
        &Captures::load(&[again]).unwrap(),
        &DiffOptions {
            timing: false,
            ..DiffOptions::default()
        },
    );
    let failed: Vec<&str> = report
        .probes
        .iter()
        // A raw ClientHello is answered with random bytes: the gate compares it by shape.
        .filter(|p| !p.passed && p.probe != "hello-without-sni")
        .map(|p| p.probe.as_str())
        .collect();
    assert!(failed.is_empty(), "{failed:?}");
    reference.stop();

    // A reference whose TLS stack is another server's answers the hand-built ClientHello with
    // another flight: the bundle, served with the persona it names, is not that server.
    let other_stack = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../profiles/tls/apache-httpd/2.4.72/persona.yaml");
    let other: rsh_tls::TlsPersona =
        serde_yaml_ng::from_str(&std::fs::read_to_string(&other_stack).unwrap()).unwrap();
    let source = self::bundle();
    let policy = replica::policy_of(&source).unwrap();
    let chain = rsh_tls::cert::generate(&template_of_the_reference(), env_again.as_ref())
        .unwrap()
        .chain_to_send();
    let identity =
        identity_of(&chain, vec!["www.example.test".into()], env_again.as_ref()).unwrap();
    let reference = replica::start(
        Arc::new(runtime(source).unwrap()),
        policy,
        "reference",
        env_again.clone(),
        Some(ReplicaTls {
            persona: Arc::new(other),
            identity: Arc::new(identity),
        }),
    )
    .await
    .unwrap();
    std::fs::write(
        dir.path().join("other.yaml"),
        format!(
            "ref: illustrative-reference\nvariant: A\nhost: www.example.test\nservices:\n  \
             http: {{ host: 127.0.0.1, port: {} }}\n  \
             https: {{ host: 127.0.0.1, port: {}, sni: www.example.test }}\n",
            reference.addr().port(),
            reference.tls_addr().unwrap().port(),
        ),
    )
    .unwrap();
    let captured = capture(
        &set,
        &load_target(&dir.path().join("other.yaml")).unwrap(),
        &options,
        env_again.clone(),
        &dir.path().join("other-captures"),
    )
    .await
    .unwrap();
    reference.stop();
    let dirs = vec![captured];
    let analysis = analyze(&Captures::load(&dirs).unwrap(), &AnalyzeOptions::default()).unwrap();
    let analysis_path = dir.path().join("other-analysis.json");
    std::fs::write(&analysis_path, serde_json::to_vec(&analysis).unwrap()).unwrap();
    let sources = vec![Source::load(&analysis_path, &dirs).unwrap()];
    let built = build(&out, &sources, &build_options, env_again)
        .await
        .unwrap();
    let (_, state, detail) = built
        .report
        .checks
        .iter()
        .find(|(c, _, _)| *c == GateCheck::Bytes)
        .unwrap();
    assert_eq!(*state, CheckState::Failed, "{detail}");
    let flight = built
        .report
        .probes
        .iter()
        .find(|p| p.probe == "hello-without-sni")
        .unwrap();
    assert_eq!(flight.tier, "failed", "{flight:?}");
    assert!(
        flight
            .first_difference
            .as_deref()
            .is_some_and(|d| d.contains("the TLS flight differs")),
        "{flight:?}"
    );
}
