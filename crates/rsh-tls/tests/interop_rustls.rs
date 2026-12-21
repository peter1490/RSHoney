//! Interoperability with the rustls client (ring provider), TLS 1.2 and TLS 1.3.
// `ring::default_provider` is deprecated only because it lacks post-quantum groups.
#![allow(deprecated)]

mod common;

use std::sync::Arc;

use common::{After, Server, outcome, persona, pki, serve_once, with_psk_resumption};
use rsh_tls::codes::{CipherSuite, NamedGroup, ProtocolVersion};
use rsh_tls::{ServerIdentity, TlsPersona};
use rustls::crypto::{CryptoProvider, ring};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, HandshakeKind, RootCertStore, SupportedCipherSuite};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

struct Client {
    suites: Vec<SupportedCipherSuite>,
    groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
    versions: Vec<&'static rustls::SupportedProtocolVersion>,
    alpn: Vec<Vec<u8>>,
    sni: &'static str,
}

impl Client {
    fn new(versions: Vec<&'static rustls::SupportedProtocolVersion>) -> Self {
        Self {
            suites: ring::default_provider().cipher_suites,
            groups: vec![
                ring::kx_group::X25519,
                ring::kx_group::SECP256R1,
                ring::kx_group::SECP384R1,
            ],
            versions,
            alpn: Vec::new(),
            sni: "localhost",
        }
    }

    fn suite(mut self, name: &str) -> Self {
        self.suites = ring::ALL_CIPHER_SUITES
            .iter()
            .filter(|s| format!("{:?}", s.suite()) == name)
            .copied()
            .collect();
        assert_eq!(self.suites.len(), 1, "unknown rustls suite {name}");
        self
    }

    fn config(&self) -> (ClientConfig, Arc<KeyLogCapture>) {
        let provider = CryptoProvider {
            cipher_suites: self.suites.clone(),
            kx_groups: self.groups.clone(),
            ..ring::default_provider()
        };
        let mut roots = RootCertStore::empty();
        let p = pki();
        for der in [p.rsa_root(), p.ecdsa_root()] {
            if let Err(e) = roots.add(CertificateDer::from(der)) {
                panic!("root: {e}");
            }
        }
        let builder = match ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&self.versions)
        {
            Ok(b) => b,
            Err(e) => panic!("rustls config: {e}"),
        };
        let mut cfg = builder.with_root_certificates(roots).with_no_client_auth();
        cfg.alpn_protocols = self.alpn.clone();
        let capture = Arc::new(KeyLogCapture::default());
        cfg.key_log = capture.clone();
        (cfg, capture)
    }
}

/// Captures rustls' key-log lines so they can be compared with ours.
#[derive(Debug, Default)]
struct KeyLogCapture(std::sync::Mutex<Vec<String>>);

impl rustls::KeyLog for KeyLogCapture {
    fn log(&self, label: &str, client_random: &[u8], secret: &[u8]) {
        if let Ok(mut v) = self.0.lock() {
            v.push(format!("{label} {} {}", hex(client_random), hex(secret)));
        }
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

struct Run {
    info: rsh_tls::HandshakeInfo,
    client_keylog: Vec<String>,
    client_alpn: Option<Vec<u8>>,
}

async fn run(p: TlsPersona, identity: Arc<ServerIdentity>, client: Client) -> Run {
    let (addr, server) = serve_once(p, identity, 7, After::Echo).await;
    let (cfg, keylog) = client.config();
    let connector = TlsConnector::from(Arc::new(cfg));
    let tcp = match TcpStream::connect(addr).await {
        Ok(t) => t,
        Err(e) => panic!("connect: {e}"),
    };
    let name = match ServerName::try_from(client.sni.to_string()) {
        Ok(n) => n,
        Err(e) => panic!("name: {e}"),
    };
    let mut tls = match connector.connect(name, tcp).await {
        Ok(t) => t,
        Err(e) => {
            let o = outcome(server).await;
            panic!(
                "rustls handshake failed: {e}; server said {:?}",
                o.result.err().map(|e| e.kind)
            );
        }
    };
    let client_alpn = tls.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
    // A message larger than one record, to exercise fragmentation both ways.
    let msg: Vec<u8> = (0..40_000u32).map(|i| (i % 251) as u8).collect();
    let mut echoed = vec![0u8; msg.len()];
    tls_write(&mut tls, &msg).await;
    if let Err(e) = tls.read_exact(&mut echoed).await {
        panic!("read echo: {e}");
    }
    assert_eq!(echoed, msg, "echo mismatch");
    let _ = tls.shutdown().await;
    drop(tls);
    let o = outcome(server).await;
    let info = match o.result {
        Ok(i) => i,
        Err(e) => panic!("server error: {e:?}"),
    };
    assert_eq!(o.received, msg);
    let client_keylog = keylog.0.lock().map(|v| v.clone()).unwrap_or_default();
    Run {
        info,
        client_keylog,
        client_alpn,
    }
}

async fn tls_write(tls: &mut tokio_rustls::client::TlsStream<TcpStream>, msg: &[u8]) {
    if let Err(e) = tls.write_all(msg).await {
        panic!("write: {e}");
    }
    if let Err(e) = tls.flush().await {
        panic!("flush: {e}");
    }
}

fn assert_keylog_agrees(run: &Run) {
    assert!(!run.info.keylog.is_empty(), "server produced no key log");
    for line in &run.info.keylog {
        assert!(
            run.client_keylog.contains(line),
            "server key-log line not produced by the client: {line}\nclient: {:#?}",
            run.client_keylog
        );
    }
}

const TLS12: &rustls::SupportedProtocolVersion = &rustls::version::TLS12;
const TLS13: &rustls::SupportedProtocolVersion = &rustls::version::TLS13;

#[tokio::test]
async fn tls13_all_suites() {
    for (name, code) in [
        ("TLS13_AES_128_GCM_SHA256", 0x1301),
        ("TLS13_AES_256_GCM_SHA384", 0x1302),
        ("TLS13_CHACHA20_POLY1305_SHA256", 0x1303),
    ] {
        let r = run(
            persona("illustrative-interop.yaml"),
            pki().identity.clone(),
            Client::new(vec![TLS13]).suite(name),
        )
        .await;
        assert_eq!(r.info.version, ProtocolVersion::TLS13);
        assert_eq!(r.info.cipher_suite, CipherSuite(code));
        assert_eq!(r.info.summary.version, "TLSv1.3");
        assert!(!r.info.hello_retry);
        assert_keylog_agrees(&r);
        assert_eq!(r.info.keylog.len(), 5);
    }
}

#[tokio::test]
async fn tls13_rsa_and_ecdsa_certificates() {
    // ECDSA only: CertificateVerify with ecdsa_secp256r1_sha256.
    let r = run(
        persona("illustrative-interop.yaml"),
        pki().ecdsa_only(),
        Client::new(vec![TLS13]),
    )
    .await;
    assert_eq!(r.info.signature_scheme.map(|s| s.0), Some(0x0403));
    // RSA only: CertificateVerify with RSA-PSS (rustls lists PSS-SHA512 first and the
    // persona follows the client's order).
    let r = run(
        persona("illustrative-interop.yaml"),
        pki().rsa_only(),
        Client::new(vec![TLS13]),
    )
    .await;
    assert_eq!(r.info.signature_scheme.map(|s| s.0), Some(0x0806));
    // With server preference the persona's first RSA scheme (PSS-SHA256) wins.
    let mut p = persona("illustrative-interop.yaml");
    p.signature_preference = rsh_tls::persona::Preference::Server;
    let r = run(p, pki().rsa_only(), Client::new(vec![TLS13])).await;
    assert_eq!(r.info.signature_scheme.map(|s| s.0), Some(0x0804));
}

#[tokio::test]
async fn tls13_hello_retry_request() {
    let mut p = persona("illustrative-interop.yaml");
    // rustls sends a key share for its first group only (x25519 here); the persona only
    // accepts P-384, so the server must ask again.
    p.groups = vec![NamedGroup(24)];
    let r = run(p, pki().identity.clone(), Client::new(vec![TLS13])).await;
    assert!(r.info.hello_retry);
    assert_eq!(r.info.group, Some(NamedGroup(24)));
    assert!(r.info.initial_client_hello_raw.is_some());
    assert_keylog_agrees(&r);
}

#[tokio::test]
async fn tls13_hello_retry_with_cookie() {
    let mut p = persona("illustrative-interop.yaml");
    p.groups = vec![NamedGroup(23)];
    p.hello_retry.cookie_len = 32;
    let r = run(p, pki().identity.clone(), Client::new(vec![TLS13])).await;
    assert!(r.info.hello_retry);
    assert_eq!(r.info.group, Some(NamedGroup(23)));
}

#[tokio::test]
async fn tls13_alpn_and_sni() {
    let mut c = Client::new(vec![TLS13]);
    c.alpn = vec![b"http/1.1".to_vec(), b"h2".to_vec()];
    let r = run(
        persona("illustrative-interop.yaml"),
        pki().identity.clone(),
        c,
    )
    .await;
    // Server preference: h2 first in the persona.
    assert_eq!(r.info.alpn.as_deref(), Some("h2"));
    assert_eq!(r.client_alpn.as_deref(), Some(&b"h2"[..]));
    assert_eq!(r.info.sni.as_deref(), Some("localhost"));
}

#[tokio::test]
async fn tls12_ecdhe_suites() {
    for (name, code, ecdsa) in [
        ("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", 0xc02f, false),
        ("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", 0xc030, false),
        ("TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", 0xcca8, false),
        ("TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", 0xc02b, true),
        ("TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", 0xc02c, true),
        (
            "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
            0xcca9,
            true,
        ),
    ] {
        let r = run(
            persona("illustrative-interop.yaml"),
            pki().identity.clone(),
            Client::new(vec![TLS12]).suite(name),
        )
        .await;
        assert_eq!(r.info.version, ProtocolVersion::TLS12, "{name}");
        assert_eq!(r.info.cipher_suite, CipherSuite(code), "{name}");
        assert!(
            r.info.extended_master_secret,
            "{name}: rustls always offers EMS"
        );
        let scheme = r.info.signature_scheme.map(|s| s.0);
        if ecdsa {
            // In TLS 1.2 the ECDSA scheme names only the hash; rustls lists SHA-384 first.
            assert!(
                matches!(scheme, Some(0x0403 | 0x0503)),
                "{name}: {scheme:?}"
            );
        } else {
            assert!(
                matches!(scheme, Some(0x0804..=0x0806) | Some(0x0401..=0x0601)),
                "{name}: {scheme:?}"
            );
        }
        assert_keylog_agrees(&r);
    }
}

#[tokio::test]
async fn tls12_groups() {
    for g in [29u16, 23, 24] {
        let mut p = persona("illustrative-interop.yaml");
        p.groups = vec![NamedGroup(g)];
        let r = run(p, pki().identity.clone(), Client::new(vec![TLS12])).await;
        assert_eq!(r.info.group, Some(NamedGroup(g)));
    }
}

#[tokio::test]
async fn tls12_random_explicit_nonce_and_fragmentation() {
    let mut p = persona("illustrative-interop.yaml");
    p.records.gcm_explicit_nonce = rsh_tls::persona::ExplicitNonce::Random;
    p.records.max_fragment = 1000;
    p.records.handshake_fragment = 200;
    p.records.coalesce_handshake = false;
    p.records.single_write_flight = false;
    let r = run(
        p,
        pki().identity.clone(),
        Client::new(vec![TLS12]).suite("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"),
    )
    .await;
    assert_eq!(r.info.cipher_suite, CipherSuite(0xc02f));
}

#[tokio::test]
async fn tls13_fragmented_records() {
    let mut p = persona("illustrative-interop.yaml");
    p.records.max_fragment = 512;
    p.records.handshake_fragment = 100;
    p.records.tls13_compat_ccs = rsh_tls::persona::CompatCcs::Always;
    let r = run(p, pki().identity.clone(), Client::new(vec![TLS13])).await;
    assert_eq!(r.info.version, ProtocolVersion::TLS13);
}

#[tokio::test]
async fn upgrader_adapter_hands_over_a_working_stream() {
    use rsh_base::{ConnInfo, TlsUpgrader};
    let p = Arc::new(persona("illustrative-interop.yaml"));
    let env: Arc<dyn rsh_base::Env> = Arc::new(common::now_env(3));
    let up = rsh_tls::PersonaUpgrader::new(p, pki().identity.clone(), env);
    let listener = match tokio::net::TcpListener::bind("127.0.0.1:0").await {
        Ok(l) => l,
        Err(e) => panic!("bind: {e}"),
    };
    let addr = match listener.local_addr() {
        Ok(a) => a,
        Err(e) => panic!("{e}"),
    };
    let server = tokio::spawn(async move {
        let (tcp, peer) = match listener.accept().await {
            Ok(x) => x,
            Err(e) => panic!("accept: {e}"),
        };
        let mut conn = ConnInfo::for_test();
        conn.peer = peer;
        conn.local = addr;
        let (mut io, summary) = match up.upgrade(Box::new(tcp), &conn).await {
            Ok(x) => x,
            Err(e) => panic!("upgrade: {e}"),
        };
        let mut buf = [0u8; 5];
        if let Err(e) = io.read_exact(&mut buf).await {
            panic!("read: {e}");
        }
        let _ = io.write_all(&buf).await;
        let _ = io.flush().await;
        let _ = io.shutdown().await;
        summary
    });
    let cfg = Arc::new(Client::new(vec![TLS13, TLS12]).config().0);
    let tcp = match TcpStream::connect(addr).await {
        Ok(t) => t,
        Err(e) => panic!("connect: {e}"),
    };
    let name = match ServerName::try_from("localhost") {
        Ok(n) => n,
        Err(e) => panic!("{e}"),
    };
    let mut tls = match TlsConnector::from(cfg).connect(name, tcp).await {
        Ok(t) => t,
        Err(e) => panic!("handshake: {e}"),
    };
    tls_write(&mut tls, b"hello").await;
    let mut back = [0u8; 5];
    if let Err(e) = tls.read_exact(&mut back).await {
        panic!("read: {e}");
    }
    assert_eq!(&back, b"hello");
    let summary = match server.await {
        Ok(s) => s,
        Err(e) => panic!("{e}"),
    };
    assert_eq!(summary.version, "TLSv1.3");
    // Client preference: rustls lists AES-256-GCM first.
    assert_eq!(summary.cipher_suite, "TLS_AES_256_GCM_SHA384");
    assert_eq!(summary.sni.as_deref(), Some("localhost"));
}

#[tokio::test]
async fn tls13_key_update_from_client() {
    let (addr, server) = serve_once(
        persona("illustrative-interop.yaml"),
        pki().identity.clone(),
        9,
        After::Echo,
    )
    .await;
    let (cfg, _) = Client::new(vec![TLS13]).config();
    let tcp = match TcpStream::connect(addr).await {
        Ok(t) => t,
        Err(e) => panic!("connect: {e}"),
    };
    let name = match ServerName::try_from("localhost") {
        Ok(n) => n,
        Err(e) => panic!("{e}"),
    };
    let mut tls = match TlsConnector::from(Arc::new(cfg)).connect(name, tcp).await {
        Ok(t) => t,
        Err(e) => panic!("handshake: {e}"),
    };
    for round in 0..3u8 {
        // KeyUpdate(update_requested): the server must switch its read keys, answer with its
        // own KeyUpdate and switch its write keys.
        if let Err(e) = tls.get_mut().1.refresh_traffic_keys() {
            panic!("refresh: {e}");
        }
        let msg = vec![round; 3000];
        tls_write(&mut tls, &msg).await;
        let mut back = vec![0u8; msg.len()];
        if let Err(e) = tls.read_exact(&mut back).await {
            panic!("read after key update {round}: {e}");
        }
        assert_eq!(back, msg);
    }
    let _ = tls.shutdown().await;
    drop(tls);
    let o = outcome(server).await;
    assert!(o.result.is_ok());
    assert_eq!(o.received.len(), 9000);
}

/// One connection with `cfg`, which keeps rustls' session store: an echo, then close.
/// Returns how rustls saw the handshake and what the server saw.
async fn connect_again(
    cfg: &Arc<ClientConfig>,
    server: &mut Server,
) -> (Option<HandshakeKind>, rsh_tls::HandshakeInfo) {
    let tcp = match TcpStream::connect(server.addr).await {
        Ok(t) => t,
        Err(e) => panic!("connect: {e}"),
    };
    let name = match ServerName::try_from("localhost") {
        Ok(n) => n,
        Err(e) => panic!("{e}"),
    };
    let mut tls = match TlsConnector::from(cfg.clone()).connect(name, tcp).await {
        Ok(t) => t,
        Err(e) => panic!("handshake: {e}"),
    };
    let kind = tls.get_ref().1.handshake_kind();
    tls_write(&mut tls, b"again").await;
    let mut back = [0u8; 5];
    if let Err(e) = tls.read_exact(&mut back).await {
        panic!("read: {e}");
    }
    assert_eq!(&back, b"again");
    let _ = tls.shutdown().await;
    drop(tls);
    (kind, server.info("rustls").await)
}

#[tokio::test]
async fn tls12_resumption_by_ticket_and_by_session_id() {
    for tickets in [true, false] {
        let mut p = persona("illustrative-interop.yaml");
        p.sessions.tls12_tickets = tickets;
        p.sessions.tls12_ticket_resumption = tickets;
        p.sessions.tls12_session_id_resumption = !tickets;
        p.sessions.tls12_session_lifetime = 300;
        let mut server = Server::start(p, pki().identity.clone(), After::Echo).await;
        let cfg = Arc::new(Client::new(vec![TLS12]).config().0);
        let (kind, info) = connect_again(&cfg, &mut server).await;
        assert_eq!(kind, Some(HandshakeKind::Full), "tickets={tickets}");
        assert!(!info.resumed);
        for _ in 0..2 {
            let (kind, info) = connect_again(&cfg, &mut server).await;
            assert_eq!(kind, Some(HandshakeKind::Resumed), "tickets={tickets}");
            assert!(info.resumed);
        }
    }
}

#[tokio::test]
async fn tls13_resumption_by_psk() {
    for (suite, group) in [
        ("TLS13_AES_128_GCM_SHA256", 29),
        ("TLS13_AES_256_GCM_SHA384", 29),
        // rustls sends an X25519 share first, so the first connection retries. It then
        // remembers the group; resumption after a retry is tested with s_client.
        ("TLS13_CHACHA20_POLY1305_SHA256", 24),
    ] {
        let mut p = with_psk_resumption(persona("illustrative-interop.yaml"));
        p.groups = vec![NamedGroup(group)];
        // rustls offers each ticket once, so single use costs it nothing.
        p.sessions.tls13_ticket_use = rsh_tls::persona::TicketUse::SingleUse;
        p.sessions.tls13_ticket_age_tolerance_ms = Some(30_000);
        let mut server = Server::start(p, pki().identity.clone(), After::Echo).await;
        let cfg = Arc::new(Client::new(vec![TLS13]).suite(suite).config().0);
        let (kind, info) = connect_again(&cfg, &mut server).await;
        assert_ne!(kind, Some(HandshakeKind::Resumed), "{suite}");
        assert!(!info.resumed);
        assert_eq!(info.hello_retry, group == 24, "{suite}");
        for round in 0..3 {
            let (kind, info) = connect_again(&cfg, &mut server).await;
            assert_eq!(kind, Some(HandshakeKind::Resumed), "{suite} {round}");
            assert!(info.resumed, "{suite} {round}");
        }
    }
}

#[tokio::test]
async fn a_hello_request_is_declined_and_the_connection_goes_on() {
    let mut p = persona("illustrative-interop.yaml");
    p.post_handshake.hello_request = Some(rsh_tls::persona::HelloRequestRule {
        after_client_bytes: 5,
    });
    let mut server = Server::start(p, pki().identity.clone(), After::Echo).await;
    let cfg = Arc::new(Client::new(vec![TLS12]).config().0);
    let tcp = TcpStream::connect(server.addr).await.expect("connect");
    let name = ServerName::try_from("localhost").expect("name");
    let mut tls = TlsConnector::from(cfg)
        .connect(name, tcp)
        .await
        .expect("handshake");
    // Each echo after the first is read past the HelloRequest and after our alert.
    for message in [b"ping1", b"ping2", b"ping3"] {
        tls_write(&mut tls, message).await;
        let mut back = [0u8; 5];
        tls.read_exact(&mut back).await.expect("echo");
        assert_eq!(&back, message);
    }
    tls.shutdown().await.expect("shutdown");
    drop(tls);
    let o = server.next("rustls").await;
    assert!(o.result.is_ok());
    assert_eq!(o.received, b"ping1ping2ping3");
    // no_renegotiation is a warning; nothing was renegotiated.
    assert!(o.renegotiations.is_empty(), "{:?}", o.renegotiations);
}
