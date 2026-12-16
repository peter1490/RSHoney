//! Helpers for the directory service tests: a farm with LDAP, LDAPS, CLDAP and Kerberos
//! surfaces built from the svc-directory fixtures, a minimal LDAP client on the engine's own
//! codec, the Kerberos engine's test client (included in place), and event lookups.
#![allow(dead_code)]
// `ring::default_provider` is deprecated only because it lacks post-quantum groups.
#![allow(deprecated)]

/// rsh-proto-kerberos's test client (request builders, reply parsing, keys).
#[path = "../../../../rsh-proto-kerberos/tests/common/mod.rs"]
pub mod krb_client;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use rsh_base::Transport;
use rsh_core::fleet::Surface;
use rsh_farm::NodeConfig;
use rsh_farm::frontend::channel::ChannelFrontend;
use rsh_farm::frontend::{Endpoint, Frontend};
use rsh_proto_ldap::ber::{DecodeLimits, Tolerance};
use rsh_proto_ldap::msg::{
    BindAuth, BindRequest, LdapMessage, LdapResult, ProtocolOp, SearchRequest, SearchResultEntry,
    decode_message, encode_minimal,
};
use rsh_proto_ldap::{Filter, Octets};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

use crate::common::*;

// ---------------------------------------------------------------------------------------------
// Farm
// ---------------------------------------------------------------------------------------------

/// Surface ports of the directory decoy.
pub const LDAP: u16 = 389;
pub const LDAPS: u16 = 636;
pub const KDC: u16 = 88;
pub const KPASSWD: u16 = 464;

/// Facts of `illustrative-persona-dc-01.yaml` as the documents use them.
pub const BASE_DN: &str = "dc=corp,dc=example";
pub const DNS_DOMAIN: &str = "corp.example";
pub const NETBIOS: &str = "CORP";
pub const REALM: &str = "CORP.EXAMPLE";
pub const HOST_FQDN: &str = "dc01.corp.example";

/// Honey accounts of the persona (test bait, invented).
pub const ALICE: (&str, &str) = ("alice", "Winter-Alpha-2026!");
pub const SVC_BACKUP: (&str, &str) = ("svc-backup", "Roast-Backup-2026");
pub const LEGACY: (&str, &str) = ("legacy.scanner", "Roast-Legacy-2026");
pub const BOB: (&str, &str) = ("bob", "bob-Password-1");

/// Every honey password, for leak checks.
pub const HONEY_PASSWORDS: [&str; 4] = [ALICE.1, SVC_BACKUP.1, LEGACY.1, BOB.1];

/// The svc-directory fixture directory.
pub fn fixtures() -> PathBuf {
    crate_dir().join("tests/fixtures/svc-directory")
}

/// The engines' crate directory.
pub fn engines() -> PathBuf {
    crate_dir().join("..")
}

/// A surface.
pub fn surface(port: u16, transport: Transport, protocol: &str) -> Surface {
    Surface {
        port,
        transport,
        protocol: protocol.into(),
        tls: None,
    }
}

/// LDAP, LDAPS and CLDAP surfaces (TLS from the LDAP descriptor).
pub fn ldap_surfaces() -> Vec<Surface> {
    vec![
        surface(LDAP, Transport::Tcp, "ldap"),
        surface(LDAPS, Transport::Tcp, "ldaps"),
        surface(LDAP, Transport::Udp, "cldap"),
    ]
}

/// Kerberos surfaces over TCP and UDP.
pub fn kerberos_surfaces() -> Vec<Surface> {
    vec![
        surface(KDC, Transport::Tcp, "kerberos"),
        surface(KDC, Transport::Udp, "kerberos"),
    ]
}

/// Which documents the farm is built from.
#[derive(Clone, Debug)]
pub struct DirOpts {
    /// LDAP service descriptor (`None`: none registered).
    pub ldap: Option<PathBuf>,
    /// Kerberos service descriptor (`None`: none registered).
    pub kerberos: Option<PathBuf>,
    /// Surfaces.
    pub surfaces: Vec<Surface>,
    /// Drive the node through an in-memory frontend.
    pub channel: bool,
}

impl DirOpts {
    /// LDAP only, with the alpha descriptor.
    pub fn ldap() -> Self {
        Self {
            ldap: Some(fixtures().join("illustrative-ldap-service.yaml")),
            kerberos: None,
            surfaces: ldap_surfaces(),
            channel: false,
        }
    }

    /// LDAP and LDAPS with the beta descriptor, whose persona has no CLDAP section.
    pub fn beta() -> Self {
        Self {
            ldap: Some(fixtures().join("illustrative-ldap-service-beta.yaml")),
            kerberos: None,
            surfaces: vec![
                surface(LDAP, Transport::Tcp, "ldap"),
                surface(LDAPS, Transport::Tcp, "ldaps"),
            ],
            channel: false,
        }
    }

    /// Kerberos only, with descriptor A.
    pub fn kerberos() -> Self {
        Self {
            ldap: None,
            kerberos: Some(fixtures().join("illustrative-kerberos-service.yaml")),
            surfaces: kerberos_surfaces(),
            channel: false,
        }
    }

    /// Every directory surface.
    pub fn all() -> Self {
        let mut s = ldap_surfaces();
        s.extend(kerberos_surfaces());
        Self {
            ldap: Some(fixtures().join("illustrative-ldap-service.yaml")),
            kerberos: Some(fixtures().join("illustrative-kerberos-service.yaml")),
            surfaces: s,
            channel: false,
        }
    }
}

/// Registers the decoy persona, the service descriptors and the documents they name.
pub fn configure_directory(c: &mut NodeConfig, opts: &DirOpts) {
    let fx = fixtures();
    let cat = &mut c.catalog;
    for p in cat.personas.values_mut() {
        *p = fx.join("illustrative-persona-dc-01.yaml");
    }
    let mut put = |kind: &str, name: &str, path: PathBuf| {
        cat.descriptors
            .entry(kind.into())
            .or_default()
            .insert(name.into(), path);
    };
    if let Some(p) = &opts.ldap {
        put("ldap", "illustrative-gateway", p.clone());
    }
    if let Some(p) = &opts.kerberos {
        put("kerberos", "illustrative-gateway", p.clone());
    }
    put(
        "ldap-persona",
        "illustrative-farm-dc-alpha",
        fx.join("illustrative-ldap-persona-alpha.yaml"),
    );
    put(
        "ldap-persona",
        "illustrative-farm-dc-beta",
        fx.join("illustrative-ldap-persona-beta.yaml"),
    );
    put(
        "ldap-directory",
        "illustrative-farm-directory",
        fx.join("illustrative-ldap-directory.yaml"),
    );
    put(
        "ldap-shapes",
        "illustrative-heuristic-shapes",
        engines().join("rsh-proto-ldap/descriptors/heuristic-enumeration-shapes.yaml"),
    );
    put(
        "kerberos-persona",
        "illustrative-farm-kdc-a",
        fx.join("illustrative-kerberos-persona-a.yaml"),
    );
    put(
        "kerberos-persona",
        "illustrative-farm-kdc-b",
        fx.join("illustrative-kerberos-persona-b.yaml"),
    );
    put(
        "kerberos-directory",
        "illustrative-farm-principals",
        fx.join("illustrative-kerberos-directory.yaml"),
    );
    for n in [
        "illustrative-domain-member",
        "illustrative-standalone-server",
    ] {
        cat.ntlm_personas.insert(
            n.into(),
            engines().join(format!("rsh-proto-ntlm/tests/fixtures/{n}.yaml")),
        );
    }
}

/// A farm serving one directory decoy.
pub struct DirFarm {
    pub farm: Farm,
    pub channel: Option<Arc<ChannelFrontend>>,
}

impl DirFarm {
    pub async fn start(opts: DirOpts) -> Self {
        let channel = opts.channel.then(|| Arc::new(ChannelFrontend::new(4096)));
        let surfaces = opts.surfaces.clone();
        let farm = Farm::start(FarmOpts {
            configure: Some(Box::new(move |c: &mut NodeConfig, _| {
                configure_directory(c, &opts);
            })),
            decoys_from: Some(Box::new(move |f: &Fleet| {
                vec![f.decoy_with(&f.decoy, DECOY_IP, surfaces)]
            })),
            frontend: channel.clone().map(|c| c as Arc<dyn Frontend>),
            ..FarmOpts::default()
        })
        .await;
        Self { farm, channel }
    }

    /// The real socket of a decoy TCP port.
    pub fn tcp(&self, port: u16) -> SocketAddr {
        self.farm.addr(DECOY_IP, port)
    }

    /// The real socket of a decoy UDP port.
    pub fn udp(&self, port: u16) -> SocketAddr {
        self.farm
            .node()
            .bound(&Endpoint::udp(decoy_addr(DECOY_IP, port)))
            .unwrap_or_else(|| panic!("udp {port} not bound"))
    }

    /// Whether the decoy serves `port` over TCP.
    pub fn serves_tcp(&self, port: u16) -> bool {
        self.farm
            .node()
            .bound(&Endpoint::tcp(decoy_addr(DECOY_IP, port)))
            .is_some()
    }

    /// Delivers a datagram through the in-memory frontend.
    pub async fn inject(&self, peer: SocketAddr, port: u16, payload: &[u8]) -> bool {
        let ch = self
            .channel
            .as_ref()
            .unwrap_or_else(|| panic!("no channel frontend"));
        ch.datagram(
            peer,
            Endpoint::udp(decoy_addr(DECOY_IP, port)),
            bytes::Bytes::copy_from_slice(payload),
        )
        .await
    }
}

/// Writes `text` as a descriptor file in `dir` and returns its path.
pub fn write_descriptor(dir: &Path, name: &str, text: &str) -> PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, text).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
    p
}

// ---------------------------------------------------------------------------------------------
// LDAP client
// ---------------------------------------------------------------------------------------------

/// A byte stream (TCP or TLS).
pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

pub const IO_TIMEOUT: Duration = Duration::from_secs(15);

/// Accepts any server certificate (the decoys serve test certificates).
#[derive(Debug)]
pub struct AnyCert(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for AnyCert {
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

/// TLS client over an existing stream (any certificate accepted).
pub async fn client_tls(io: Box<dyn Stream>) -> tokio_rustls::client::TlsStream<Box<dyn Stream>> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap_or_else(|e| panic!("{e}"))
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCert(provider)))
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
    let name = rustls::pki_types::ServerName::try_from("localhost")
        .unwrap_or_else(|e| panic!("{e}"))
        .to_owned();
    tokio::time::timeout(IO_TIMEOUT, connector.connect(name, io))
        .await
        .unwrap_or_else(|_| panic!("TLS handshake timed out"))
        .unwrap_or_else(|e| panic!("TLS handshake: {e}"))
}

/// The length of the BER element at the start of `buf`, when its header is complete.
fn frame_len(buf: &[u8]) -> Option<usize> {
    let first = *buf.get(1)?;
    if first & 0x80 == 0 {
        return Some(2 + usize::from(first));
    }
    let n = usize::from(first & 0x7f);
    let bytes = buf.get(2..2 + n)?;
    let len = bytes.iter().fold(0usize, |a, b| (a << 8) | usize::from(*b));
    Some(2 + n + len)
}

/// A minimal LDAP client.
pub struct Ldap {
    io: Option<Box<dyn Stream>>,
    buf: Vec<u8>,
    next_id: i64,
}

/// What a search returned.
#[derive(Debug, Default)]
pub struct SearchOut {
    pub entries: Vec<SearchResultEntry>,
    pub references: Vec<Vec<String>>,
    pub done: Option<LdapResult>,
    pub controls: Vec<rsh_proto_ldap::msg::Control>,
}

impl SearchOut {
    pub fn code(&self) -> i64 {
        self.done.as_ref().map_or(-1, |d| d.code)
    }

    pub fn dns(&self) -> Vec<String> {
        self.entries
            .iter()
            .map(|e| e.dn.lossy().into_owned())
            .collect()
    }

    /// Values of `attr` in the entry `dn`.
    pub fn values(&self, dn: &str, attr: &str) -> Vec<String> {
        self.entries
            .iter()
            .filter(|e| e.dn.lossy().eq_ignore_ascii_case(dn))
            .flat_map(|e| e.attributes.iter())
            .filter(|a| a.name.lossy().eq_ignore_ascii_case(attr))
            .flat_map(|a| a.values.iter().map(|v| v.lossy().into_owned()))
            .collect()
    }
}

impl Ldap {
    pub async fn tcp(addr: SocketAddr) -> Ldap {
        let s = TcpStream::connect(addr)
            .await
            .unwrap_or_else(|e| panic!("connect {addr}: {e}"));
        Ldap::over(Box::new(s))
    }

    pub async fn tls(addr: SocketAddr) -> Ldap {
        let s = TcpStream::connect(addr)
            .await
            .unwrap_or_else(|e| panic!("connect {addr}: {e}"));
        Ldap::over(Box::new(client_tls(Box::new(s)).await))
    }

    pub fn over(io: Box<dyn Stream>) -> Ldap {
        Ldap {
            io: Some(io),
            buf: Vec::new(),
            next_id: 1,
        }
    }

    fn io(&mut self) -> &mut Box<dyn Stream> {
        self.io.as_mut().unwrap_or_else(|| panic!("stream taken"))
    }

    pub async fn send_raw(&mut self, bytes: &[u8]) {
        let io = self.io();
        tokio::time::timeout(IO_TIMEOUT, async {
            io.write_all(bytes).await?;
            io.flush().await
        })
        .await
        .unwrap_or_else(|_| panic!("write timed out"))
        .unwrap_or_else(|e| panic!("write: {e}"));
    }

    /// Sends `op` with a new message id; returns the id.
    pub async fn send(&mut self, op: ProtocolOp) -> i64 {
        self.send_with(op, None).await
    }

    pub async fn send_with(
        &mut self,
        op: ProtocolOp,
        controls: Option<Vec<rsh_proto_ldap::msg::Control>>,
    ) -> i64 {
        let id = self.next_id;
        self.next_id += 1;
        let mut m = LdapMessage::new(id, op);
        m.controls = controls;
        let bytes = encode_minimal(&m);
        self.send_raw(&bytes).await;
        id
    }

    /// The next message, or `None` when the server closed.
    pub async fn recv(&mut self) -> Option<LdapMessage> {
        loop {
            if let Some(n) = frame_len(&self.buf)
                && self.buf.len() >= n
            {
                let frame: Vec<u8> = self.buf.drain(..n).collect();
                let d = decode_message(&frame, DecodeLimits::default(), Tolerance::lenient())
                    .unwrap_or_else(|e| panic!("reply does not decode: {e:?}"));
                return Some(d.message);
            }
            let mut chunk = vec![0u8; 16_384];
            let io = self.io();
            let n = tokio::time::timeout(IO_TIMEOUT, io.read(&mut chunk))
                .await
                .unwrap_or_else(|_| panic!("read timed out"))
                .unwrap_or(0);
            if n == 0 {
                return None;
            }
            self.buf.extend_from_slice(&chunk[..n]);
        }
    }

    fn expect(m: Option<LdapMessage>) -> LdapMessage {
        m.unwrap_or_else(|| panic!("server closed the connection"))
    }

    /// A simple bind; returns the result.
    pub async fn bind(&mut self, name: &str, password: &str) -> LdapResult {
        self.send(ProtocolOp::BindRequest(BindRequest {
            version: 3,
            name: Octets(name.as_bytes().to_vec()),
            auth: BindAuth::Simple(Octets(password.as_bytes().to_vec())),
        }))
        .await;
        match Self::expect(self.recv().await).op {
            ProtocolOp::BindResponse { result, .. } => result,
            other => panic!("expected a bind response, got {other:?}"),
        }
    }

    /// A SASL bind leg; returns the result and the server's credentials.
    pub async fn sasl(
        &mut self,
        mechanism: &str,
        creds: Option<Vec<u8>>,
    ) -> (LdapResult, Option<Vec<u8>>) {
        self.send(ProtocolOp::BindRequest(BindRequest {
            version: 3,
            name: Octets(Vec::new()),
            auth: BindAuth::Sasl {
                mechanism: Octets(mechanism.as_bytes().to_vec()),
                credentials: creds.map(Octets),
            },
        }))
        .await;
        match Self::expect(self.recv().await).op {
            ProtocolOp::BindResponse {
                result,
                server_sasl_creds,
            } => (result, server_sasl_creds.map(|c| c.0)),
            other => panic!("expected a bind response, got {other:?}"),
        }
    }

    /// A search; collects entries until the done message.
    pub async fn search(
        &mut self,
        base: &str,
        scope: i64,
        filter: &str,
        attrs: &[&str],
    ) -> SearchOut {
        self.search_with(base, scope, filter, attrs, 0, None).await
    }

    pub async fn search_with(
        &mut self,
        base: &str,
        scope: i64,
        filter: &str,
        attrs: &[&str],
        size_limit: i64,
        controls: Option<Vec<rsh_proto_ldap::msg::Control>>,
    ) -> SearchOut {
        let filter = Filter::parse_str(filter).unwrap_or_else(|e| panic!("filter: {e:?}"));
        let id = self
            .send_with(
                ProtocolOp::SearchRequest(SearchRequest {
                    base: Octets(base.as_bytes().to_vec()),
                    scope,
                    deref: 0,
                    size_limit,
                    time_limit: 0,
                    types_only: false,
                    filter,
                    attributes: attrs
                        .iter()
                        .map(|a| Octets(a.as_bytes().to_vec()))
                        .collect(),
                }),
                controls,
            )
            .await;
        let mut out = SearchOut::default();
        loop {
            let Some(m) = self.recv().await else {
                return out;
            };
            assert_eq!(m.message_id, id, "reply to another message");
            match m.op {
                ProtocolOp::SearchResultEntry(e) => out.entries.push(e),
                ProtocolOp::SearchResultReference(r) => out
                    .references
                    .push(r.iter().map(|u| u.lossy().into_owned()).collect()),
                ProtocolOp::SearchResultDone(r) => {
                    out.done = Some(r);
                    out.controls = m.controls.unwrap_or_default();
                    return out;
                }
                other => panic!("unexpected {other:?}"),
            }
        }
    }

    /// An extended operation; returns the result.
    pub async fn extended(&mut self, oid: &str, value: Option<Vec<u8>>) -> LdapResult {
        self.send(ProtocolOp::ExtendedRequest {
            name: Octets(oid.as_bytes().to_vec()),
            value: value.map(Octets),
        })
        .await;
        match Self::expect(self.recv().await).op {
            ProtocolOp::ExtendedResponse { result, .. } => result,
            other => panic!("expected an extended response, got {other:?}"),
        }
    }

    /// StartTLS, then the handshake.
    pub async fn start_tls(&mut self) -> LdapResult {
        let r = self.extended(STARTTLS_OID, None).await;
        if r.code == 0 {
            assert!(self.buf.is_empty(), "bytes after the StartTLS response");
            let io = self.io.take().unwrap_or_else(|| panic!("stream taken"));
            self.io = Some(Box::new(client_tls(io).await));
        }
        r
    }

    pub async fn unbind(&mut self) {
        self.send(ProtocolOp::UnbindRequest).await;
    }

    /// Waits until the server closes (returns `true`) or `wait` passes.
    pub async fn closed_within(&mut self, wait: Duration) -> bool {
        let mut chunk = [0u8; 512];
        let io = self.io();
        loop {
            match tokio::time::timeout(wait, io.read(&mut chunk)).await {
                Ok(Ok(0)) | Ok(Err(_)) => return true,
                Ok(Ok(_)) => continue,
                Err(_) => return false,
            }
        }
    }
}

pub const STARTTLS_OID: &str = "1.3.6.1.4.1.1466.20037";
pub const PAGED_OID: &str = "1.2.840.113556.1.4.319";

/// A CLDAP root query (base "", scope base).
pub fn cldap_query(id: i64, filter: &str, attrs: &[&str]) -> Vec<u8> {
    let filter = Filter::parse_str(filter).unwrap_or_else(|e| panic!("filter: {e:?}"));
    encode_minimal(&LdapMessage::new(
        id,
        ProtocolOp::SearchRequest(SearchRequest {
            base: Octets(Vec::new()),
            scope: 0,
            deref: 0,
            size_limit: 0,
            time_limit: 0,
            types_only: false,
            filter,
            attributes: attrs
                .iter()
                .map(|a| Octets(a.as_bytes().to_vec()))
                .collect(),
        }),
    ))
}

// ---------------------------------------------------------------------------------------------
// UDP client
// ---------------------------------------------------------------------------------------------

/// A UDP client on an ephemeral loopback port.
pub struct Udp {
    pub sock: UdpSocket,
}

impl Udp {
    pub async fn new() -> Self {
        let sock = UdpSocket::bind("127.0.0.1:0")
            .await
            .unwrap_or_else(|e| panic!("bind: {e}"));
        Self { sock }
    }

    pub async fn send(&self, to: SocketAddr, bytes: &[u8]) {
        self.sock
            .send_to(bytes, to)
            .await
            .unwrap_or_else(|e| panic!("send: {e}"));
    }

    pub async fn recv(&self, wait: Duration) -> Option<Vec<u8>> {
        let mut buf = vec![0u8; 65_536];
        match tokio::time::timeout(wait, self.sock.recv_from(&mut buf)).await {
            Ok(Ok((n, _))) => {
                buf.truncate(n);
                Some(buf)
            }
            _ => None,
        }
    }

    pub async fn ask(&self, to: SocketAddr, bytes: &[u8]) -> Option<Vec<u8>> {
        self.send(to, bytes).await;
        self.recv(Duration::from_secs(3)).await
    }
}

// ---------------------------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------------------------

pub fn str_at<'a>(e: &'a serde_json::Value, p: &str) -> Option<&'a str> {
    e.pointer(p).and_then(|v| v.as_str())
}

/// `rshoney.ldap` events of `operation`.
pub fn ldap_ops<'a>(v: &'a [serde_json::Value], operation: &str) -> Vec<&'a serde_json::Value> {
    of_dataset(v, "rshoney.ldap")
        .into_iter()
        .filter(|e| str_at(e, "/rshoney/ldap/operation") == Some(operation))
        .collect()
}

/// Credential events of `service`.
pub fn credentials<'a>(v: &'a [serde_json::Value], service: &str) -> Vec<&'a serde_json::Value> {
    of_dataset(v, "rshoney.credential")
        .into_iter()
        .filter(|e| str_at(e, "/rshoney/credential/service") == Some(service))
        .collect()
}

/// Honeytoken events with `action`.
pub fn honeytokens<'a>(v: &'a [serde_json::Value], action: &str) -> Vec<&'a serde_json::Value> {
    of_dataset(v, "rshoney.honeytoken")
        .into_iter()
        .filter(|e| str_at(e, "/rshoney/honeytoken/action") == Some(action))
        .collect()
}

/// Polls `f` every 50 ms for up to `secs` seconds.
pub async fn until(what: &str, secs: u64, mut f: impl FnMut() -> bool) {
    let rounds = secs.saturating_mul(20).max(1);
    for _ in 0..rounds {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(f(), "timed out waiting for {what}");
}

/// Every published event as one text, for leak checks.
pub fn all_text(v: &[serde_json::Value]) -> String {
    v.iter()
        .map(|e| e.to_string())
        .collect::<Vec<_>>()
        .join("\n")
}

/// A TCP listener that records whether anything connected (to prove nothing is followed).
pub struct Watch {
    pub addr: SocketAddr,
    hits: Arc<std::sync::atomic::AtomicU64>,
    task: tokio::task::JoinHandle<()>,
}

impl Watch {
    pub async fn start() -> Self {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        let addr = l.local_addr().unwrap_or_else(|e| panic!("{e}"));
        let hits = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let h = hits.clone();
        let task = tokio::spawn(async move {
            while let Ok((_s, _)) = l.accept().await {
                h.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        });
        Self { addr, hits, task }
    }

    pub fn hits(&self) -> u64 {
        self.hits.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        self.task.abort();
    }
}

// ---------------------------------------------------------------------------------------------
// Kerberos client (on the engine's test toolkit)
// ---------------------------------------------------------------------------------------------

pub use krb_client::{Creds, Req, decrypt_part, decrypt_ticket, enc_ts, name, parse};
use rsh_proto_kerberos::crypto::{self, Etype, Key};
use rsh_proto_kerberos::msg::padata;
use rsh_proto_kerberos::msg::{
    ApReq, Authenticator, Checksum, EncryptedData, KString, KerberosFlags, PaData, PrincipalName,
    app,
};

/// Seconds since the Unix epoch.
pub fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0))
}

/// The RFC 4120 default salt in the decoy's realm.
pub fn salt(user: &str) -> Vec<u8> {
    format!("{REALM}{user}").into_bytes()
}

/// The key of `user` with `password`.
pub fn key(e: Etype, user: &str, password: &str) -> Key {
    crypto::string_to_key(e, password.as_bytes(), &salt(user), None)
        .unwrap_or_else(|e| panic!("{e}"))
}

/// An AS-REQ for `user` in the decoy's realm.
pub fn as_req(user: &str, etypes: &[i32]) -> Req {
    let mut r = Req::as_req(user, etypes, unix_now());
    r.realm = REALM.to_owned();
    r.sname = Some(name(2, &["krbtgt", REALM]));
    r
}

/// An AS-REQ for `user` with a PA-ENC-TIMESTAMP under `password`.
pub fn as_req_preauth(user: &str, password: &str, e: Etype) -> Vec<u8> {
    let mut r = as_req(user, &[e.id()]);
    let env = rsh_base::SystemEnv::new();
    r.padata
        .push(enc_ts(&key(e, user, password), unix_now(), &env));
    r.encode()
}

/// A TGS-REQ in the decoy's realm for `sname`, presenting `creds`.
pub fn tgs_req(creds: &Creds, sname: PrincipalName, etypes: &[i32]) -> Vec<u8> {
    let env = rsh_base::SystemEnv::new();
    let now = unix_now();
    let mut req = Req {
        app_tag: app::TGS_REQ,
        pvno: 5,
        options: 0x4000_0000,
        cname: None,
        realm: REALM.to_owned(),
        sname: Some(sname),
        till: now + 36_000,
        rtime: None,
        nonce: 0x0abc_def1,
        etypes: etypes.to_vec(),
        padata: Vec::new(),
        addresses: None,
        additional_tickets: None,
    };
    let body = req.body().encode();
    let ctype = creds.session.etype().checksum_type();
    let sum = crypto::checksum(ctype, &creds.session, 6, &body).unwrap_or_else(|e| panic!("{e}"));
    let auth = Authenticator {
        vno: 5,
        crealm: KString::general(&creds.crealm),
        cname: creds.cname.clone(),
        cksum: Some(Checksum {
            cksumtype: ctype,
            checksum: sum,
            extra: Vec::new(),
        }),
        cusec: 0,
        ctime: krb_client::ktime(now),
        subkey: None,
        seq_number: None,
        authorization_data: None,
        extra: Vec::new(),
    };
    let cipher = crypto::encrypt_with_env(&creds.session, 7, &auth.encode(), &env)
        .unwrap_or_else(|e| panic!("{e}"));
    let ap = ApReq {
        pvno: 5,
        msg_type: 14,
        ap_options: KerberosFlags::from_u32(0),
        ticket: creds.ticket.clone(),
        authenticator: EncryptedData {
            etype: creds.session.etype().id(),
            kvno: None,
            cipher,
            extra: Vec::new(),
        },
        extra: Vec::new(),
    };
    req.padata
        .push(PaData::new(padata::PA_TGS_REQ, ap.encode()));
    req.encode()
}

/// One Kerberos request over TCP (4-byte length prefix); the reply body.
pub async fn krb_tcp(addr: SocketAddr, msg: &[u8]) -> Option<Vec<u8>> {
    let mut s = TcpStream::connect(addr).await.ok()?;
    krb_tcp_on(&mut s, msg).await
}

/// One Kerberos request on an open TCP connection.
pub async fn krb_tcp_on(s: &mut TcpStream, msg: &[u8]) -> Option<Vec<u8>> {
    let len = u32::try_from(msg.len()).ok()?;
    let mut framed = len.to_be_bytes().to_vec();
    framed.extend_from_slice(msg);
    s.write_all(&framed).await.ok()?;
    let mut head = [0u8; 4];
    tokio::time::timeout(IO_TIMEOUT, s.read_exact(&mut head))
        .await
        .ok()?
        .ok()?;
    let n = usize::try_from(u32::from_be_bytes(head)).ok()?;
    let mut body = vec![0u8; n];
    tokio::time::timeout(IO_TIMEOUT, s.read_exact(&mut body))
        .await
        .ok()?
        .ok()?;
    Some(body)
}

/// Logs in as `user` over UDP and returns the TGT.
pub async fn tgt(udp: &Udp, kdc: SocketAddr, user: &str, password: &str) -> Creds {
    let e = Etype::Aes256Sha1;
    let reply = udp
        .ask(kdc, &as_req_preauth(user, password, e))
        .await
        .unwrap_or_else(|| panic!("no AS reply"));
    let rep = parse(&reply).rep();
    let part = decrypt_part(&rep, &key(e, user, password), 3)
        .unwrap_or_else(|| panic!("AS-REP does not open with {user}'s password"));
    Creds::from_rep(&rep, &part)
}

/// `rshoney.line` events of the Kerberos service with `verb`.
pub fn krb_lines<'a>(v: &'a [serde_json::Value], verb: &str) -> Vec<&'a serde_json::Value> {
    of_dataset(v, "rshoney.line")
        .into_iter()
        .filter(|e| {
            str_at(e, "/rshoney/line/protocol") == Some("kerberos")
                && str_at(e, "/rshoney/line/verb") == Some(verb)
        })
        .collect()
}

// ---------------------------------------------------------------------------------------------
// Log capture
// ---------------------------------------------------------------------------------------------

/// A tracing writer into memory.
#[derive(Clone, Default)]
pub struct LogBuf(pub Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for LogBuf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        if let Ok(mut g) = self.0.lock() {
            g.extend_from_slice(b);
        }
        Ok(b.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogBuf {
    type Writer = LogBuf;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

impl LogBuf {
    pub fn text(&self) -> String {
        self.0
            .lock()
            .map(|g| String::from_utf8_lossy(&g).into_owned())
            .unwrap_or_default()
    }
}
