//! TLS termination with a sink certificate authority: every server name a twin asks for gets
//! a leaf certificate issued on the fly and signed by the sink CA (whose certificate is
//! installed in twin images' trust stores).
//!
//! Key generation and handshake randomness are drawn by `rcgen`/`rustls` from the `ring`
//! provider, not from `rsh_base::Env`; certificate validity times and serial numbers do come
//! from `Env`.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, SerialNumber,
};
use rsh_base::{BoxFuture, BoxedIo, ConnInfo, Env, TlsSummary, TlsUpgrader, UpgradeError};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert, ServerSessionMemoryCache};
use rustls::sign::CertifiedKey;
use rustls::{ProtocolVersion, ServerConfig};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncReadExt;

use crate::config::ConfigError;

/// Key algorithm for generated keys.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyAlgorithm {
    #[default]
    EcdsaP256,
    EcdsaP384,
    Ed25519,
}

impl KeyAlgorithm {
    fn rcgen(self) -> &'static rcgen::SignatureAlgorithm {
        match self {
            Self::EcdsaP256 => &rcgen::PKCS_ECDSA_P256_SHA256,
            Self::EcdsaP384 => &rcgen::PKCS_ECDSA_P384_SHA384,
            Self::Ed25519 => &rcgen::PKCS_ED25519,
        }
    }
}

/// Where the sink CA comes from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum CaSource {
    /// Generate a fresh CA at start-up (twins must then be given its certificate).
    Generate {
        common_name: String,
        #[serde(default)]
        organization: Option<String>,
        #[serde(default)]
        country: Option<String>,
        validity_days: u32,
        backdate_days: u32,
    },
    /// Load a CA prepared beforehand (stable across restarts, baked into twin images).
    Pem { cert_pem: String, key_pem: String },
}

impl Default for CaSource {
    fn default() -> Self {
        Self::Generate {
            common_name: "Root CA".into(),
            organization: None,
            country: None,
            validity_days: 3_650,
            backdate_days: 400,
        }
    }
}

/// TLS termination settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TlsConfig {
    /// Terminate TLS at all (otherwise TLS streams are recorded as opaque bytes).
    pub enabled: bool,
    pub ca: CaSource,
    /// Algorithm of generated CA and leaf keys.
    pub key_algorithm: KeyAlgorithm,
    pub leaf_validity_days: u32,
    pub leaf_backdate_days: u32,
    pub leaf_organization: Option<String>,
    /// Name used when the client sends no SNI; `None` issues for the destination address.
    pub default_name: Option<String>,
    /// ALPN protocols offered (empty: ALPN ignored).
    pub alpn: Vec<String>,
    pub tls12: bool,
    pub tls13: bool,
    /// Leaf certificates kept in memory.
    pub cert_cache_size: usize,
    /// Resumable TLS sessions kept in memory.
    pub session_cache_size: usize,
    pub handshake_timeout_ms: u64,
}

impl Default for TlsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            ca: CaSource::default(),
            key_algorithm: KeyAlgorithm::default(),
            leaf_validity_days: 90,
            leaf_backdate_days: 7,
            leaf_organization: None,
            default_name: None,
            alpn: Vec::new(),
            tls12: true,
            tls13: true,
            cert_cache_size: 1_024,
            session_cache_size: 1_024,
            handshake_timeout_ms: 10_000,
        }
    }
}

impl TlsConfig {
    pub(crate) fn validate(&self) -> Result<(), ConfigError> {
        if !self.tls12 && !self.tls13 {
            return Err(ConfigError::new("tls: enable at least one of tls12, tls13"));
        }
        if self.cert_cache_size == 0 {
            return Err(ConfigError::new("tls.cert_cache_size must be > 0"));
        }
        if self.leaf_validity_days == 0 {
            return Err(ConfigError::new("tls.leaf_validity_days must be > 0"));
        }
        Ok(())
    }
}

/// TLS set-up or handshake failure.
#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    #[error("certificate generation failed: {0}")]
    Certificate(String),
    #[error("TLS configuration failed: {0}")]
    Config(String),
    #[error("TLS handshake failed: {0}")]
    Handshake(String),
    #[error("TLS handshake timed out")]
    Timeout,
}

fn cert_err(e: impl std::fmt::Display) -> TlsError {
    TlsError::Certificate(e.to_string())
}

/// The name a leaf certificate is issued for.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum LeafName {
    Dns(String),
    Ip(IpAddr),
}

impl LeafName {
    fn key(&self) -> String {
        match self {
            Self::Dns(n) => format!("dns:{}", n.to_ascii_lowercase()),
            Self::Ip(ip) => format!("ip:{ip}"),
        }
    }

    fn text(&self) -> String {
        match self {
            Self::Dns(n) => n.to_ascii_lowercase(),
            Self::Ip(ip) => ip.to_string(),
        }
    }
}

/// The sink certificate authority.
pub struct SinkCa {
    cert_der: CertificateDer<'static>,
    cert_pem: String,
    key_pem: String,
    issuer: Issuer<'static, KeyPair>,
}

impl std::fmt::Debug for SinkCa {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SinkCa")
            .field("cert_der_len", &self.cert_der.len())
            .finish_non_exhaustive()
    }
}

fn serial(env: &dyn Env) -> SerialNumber {
    let mut bytes = rsh_base::random_array::<16>(env);
    bytes[0] &= 0x7f;
    if bytes[0] == 0 {
        bytes[0] = 0x01;
    }
    SerialNumber::from_slice(&bytes)
}

fn validity(
    env: &dyn Env,
    backdate_days: u32,
    days: u32,
) -> (time::OffsetDateTime, time::OffsetDateTime) {
    let now = time::OffsetDateTime::from(env.now());
    let day = time::Duration::days(1);
    let before = now
        .checked_sub(day.saturating_mul(i32::try_from(backdate_days).unwrap_or(i32::MAX)))
        .unwrap_or(now);
    let after = now
        .checked_add(day.saturating_mul(i32::try_from(days).unwrap_or(i32::MAX)))
        .unwrap_or(now);
    (before, after)
}

impl SinkCa {
    /// Builds the CA described by `source`.
    pub fn from_source(
        source: &CaSource,
        algorithm: KeyAlgorithm,
        env: &dyn Env,
    ) -> Result<Self, TlsError> {
        match source {
            CaSource::Generate {
                common_name,
                organization,
                country,
                validity_days,
                backdate_days,
            } => {
                let key = KeyPair::generate_for(algorithm.rcgen()).map_err(cert_err)?;
                let mut params = CertificateParams::default();
                let mut dn = DistinguishedName::new();
                if let Some(c) = country {
                    dn.push(DnType::CountryName, c.as_str());
                }
                if let Some(o) = organization {
                    dn.push(DnType::OrganizationName, o.as_str());
                }
                dn.push(DnType::CommonName, common_name.as_str());
                params.distinguished_name = dn;
                params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
                params.key_usages = vec![
                    KeyUsagePurpose::KeyCertSign,
                    KeyUsagePurpose::CrlSign,
                    KeyUsagePurpose::DigitalSignature,
                ];
                let (nb, na) = validity(env, *backdate_days, *validity_days);
                params.not_before = nb;
                params.not_after = na;
                params.serial_number = Some(serial(env));
                let cert = params.self_signed(&key).map_err(cert_err)?;
                let key_pem = key.serialize_pem();
                Ok(Self {
                    cert_der: cert.der().clone(),
                    cert_pem: cert.pem(),
                    key_pem,
                    issuer: Issuer::new(params, key),
                })
            }
            CaSource::Pem { cert_pem, key_pem } => {
                let key = KeyPair::from_pem(key_pem).map_err(cert_err)?;
                let cert_der =
                    CertificateDer::from_pem_slice(cert_pem.as_bytes()).map_err(cert_err)?;
                let issuer = Issuer::from_ca_cert_der(&cert_der, key).map_err(cert_err)?;
                Ok(Self {
                    cert_der,
                    cert_pem: cert_pem.clone(),
                    key_pem: key_pem.clone(),
                    issuer,
                })
            }
        }
    }

    /// The CA certificate in PEM (install it in twin trust stores).
    pub fn cert_pem(&self) -> &str {
        &self.cert_pem
    }

    /// The CA certificate in DER.
    pub fn cert_der(&self) -> &[u8] {
        &self.cert_der
    }

    /// The CA private key in PKCS#8 PEM (to persist a generated CA; handle as a secret).
    pub fn key_pem(&self) -> &str {
        &self.key_pem
    }

    /// Issues a leaf certificate for `name`. Returns the DER chain (leaf, CA) and the leaf
    /// key in PKCS#8 DER.
    pub fn issue(
        &self,
        name: &LeafName,
        cfg: &TlsConfig,
        env: &dyn Env,
    ) -> Result<(Vec<CertificateDer<'static>>, Vec<u8>), TlsError> {
        let key = KeyPair::generate_for(cfg.key_algorithm.rcgen()).map_err(cert_err)?;
        let mut params = CertificateParams::new(vec![name.text()]).map_err(cert_err)?;
        let mut dn = DistinguishedName::new();
        if let Some(o) = &cfg.leaf_organization {
            dn.push(DnType::OrganizationName, o.as_str());
        }
        dn.push(DnType::CommonName, name.text());
        params.distinguished_name = dn;
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        let (nb, na) = validity(env, cfg.leaf_backdate_days, cfg.leaf_validity_days);
        params.not_before = nb;
        params.not_after = na;
        params.serial_number = Some(serial(env));
        let cert = params.signed_by(&key, &self.issuer).map_err(cert_err)?;
        Ok((
            vec![cert.der().clone(), self.cert_der.clone()],
            key.serialize_der(),
        ))
    }
}

/// The `ring` crypto provider. rustls 0.23.48 deprecated it only because it lacks
/// post-quantum key exchange; it is kept for consistency with `rsh-tls` and to avoid the
/// heavy C build of `aws-lc-rs`.
#[allow(deprecated)]
pub(crate) fn ring_provider() -> CryptoProvider {
    rustls::crypto::ring::default_provider()
}

#[derive(Debug)]
struct FixedCert(Arc<CertifiedKey>);

impl ResolvesServerCert for FixedCert {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

#[derive(Default)]
struct CertCache {
    map: HashMap<String, Arc<CertifiedKey>>,
    order: VecDeque<String>,
}

/// A successful termination.
pub struct TlsAccepted {
    /// The decrypted stream.
    pub io: BoxedIo,
    pub summary: TlsSummary,
    /// ALPN protocols the client offered.
    pub alpn_offered: Vec<String>,
}

/// A failed termination, with what was learned from the ClientHello.
#[derive(Debug)]
pub struct TlsFailure {
    pub sni: Option<String>,
    pub alpn_offered: Vec<String>,
    pub error: TlsError,
}

/// TLS terminator issuing certificates from the sink CA.
pub struct SinkTls {
    ca: SinkCa,
    cfg: TlsConfig,
    cache: Mutex<CertCache>,
    provider: Arc<CryptoProvider>,
    sessions: Arc<ServerSessionMemoryCache>,
    env: Arc<dyn Env>,
}

impl std::fmt::Debug for SinkTls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SinkTls")
            .field("ca", &self.ca)
            .finish_non_exhaustive()
    }
}

fn version_name(v: Option<ProtocolVersion>) -> String {
    match v {
        Some(ProtocolVersion::TLSv1_3) => "TLSv1.3".into(),
        Some(ProtocolVersion::TLSv1_2) => "TLSv1.2".into(),
        Some(other) => format!("{other:?}"),
        None => String::new(),
    }
}

impl SinkTls {
    /// Builds the CA and the terminator.
    pub fn new(cfg: TlsConfig, env: Arc<dyn Env>) -> Result<Self, TlsError> {
        let ca = SinkCa::from_source(&cfg.ca, cfg.key_algorithm, env.as_ref())?;
        let sessions = ServerSessionMemoryCache::new(cfg.session_cache_size.max(1));
        Ok(Self {
            ca,
            cache: Mutex::new(CertCache::default()),
            provider: Arc::new(ring_provider()),
            sessions,
            cfg,
            env,
        })
    }

    /// The sink CA.
    pub fn ca(&self) -> &SinkCa {
        &self.ca
    }

    /// Certificate and key for `name`, from the cache or freshly issued.
    pub fn certified_key(&self, name: &LeafName) -> Result<Arc<CertifiedKey>, TlsError> {
        let key = name.key();
        if let Some(ck) = self.cache.lock().map.get(&key) {
            return Ok(Arc::clone(ck));
        }
        let (chain, key_der) = self.ca.issue(name, &self.cfg, self.env.as_ref())?;
        let pk = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der));
        let signer = self
            .provider
            .key_provider
            .load_private_key(pk)
            .map_err(|e| TlsError::Config(e.to_string()))?;
        let ck = Arc::new(CertifiedKey::new(chain, signer));
        let mut cache = self.cache.lock();
        while cache.map.len() >= self.cfg.cert_cache_size.max(1) {
            match cache.order.pop_front() {
                Some(old) => {
                    cache.map.remove(&old);
                }
                None => break,
            }
        }
        if cache.map.insert(key.clone(), Arc::clone(&ck)).is_none() {
            cache.order.push_back(key);
        }
        Ok(ck)
    }

    fn server_config(&self, ck: Arc<CertifiedKey>) -> Result<Arc<ServerConfig>, TlsError> {
        let mut versions: Vec<&'static rustls::SupportedProtocolVersion> = Vec::new();
        if self.cfg.tls13 {
            versions.push(&rustls::version::TLS13);
        }
        if self.cfg.tls12 {
            versions.push(&rustls::version::TLS12);
        }
        let mut config = ServerConfig::builder_with_provider(Arc::clone(&self.provider))
            .with_protocol_versions(&versions)
            .map_err(|e| TlsError::Config(e.to_string()))?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(FixedCert(ck)));
        config.alpn_protocols = self
            .cfg
            .alpn
            .iter()
            .map(|p| p.as_bytes().to_vec())
            .collect();
        config.session_storage = self.sessions.clone();
        Ok(Arc::new(config))
    }

    fn leaf_name(&self, sni: Option<&str>, fallback: IpAddr) -> LeafName {
        if let Some(s) = sni
            && !s.is_empty()
            && s.bytes().all(|b| b.is_ascii_graphic())
            && s.len() <= 253
        {
            return LeafName::Dns(s.to_owned());
        }
        match &self.cfg.default_name {
            Some(n) if !n.is_empty() => LeafName::Dns(n.clone()),
            _ => LeafName::Ip(fallback),
        }
    }

    /// Performs the server handshake on `io`. `fallback` is the destination address, used
    /// for the certificate when the client sends no SNI and no default name is configured.
    pub async fn accept(&self, io: BoxedIo, fallback: IpAddr) -> Result<TlsAccepted, TlsFailure> {
        let timeout = Duration::from_millis(self.cfg.handshake_timeout_ms.max(1));
        let lazy = tokio_rustls::LazyConfigAcceptor::new(rustls::server::Acceptor::default(), io);
        let start = match tokio::time::timeout(timeout, lazy).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                return Err(TlsFailure {
                    sni: None,
                    alpn_offered: Vec::new(),
                    error: TlsError::Handshake(e.to_string()),
                });
            }
            Err(_) => {
                return Err(TlsFailure {
                    sni: None,
                    alpn_offered: Vec::new(),
                    error: TlsError::Timeout,
                });
            }
        };
        let hello = start.client_hello();
        let sni = hello.server_name().map(str::to_owned);
        let alpn_offered: Vec<String> = hello
            .alpn()
            .map(|it| {
                it.map(|p| String::from_utf8_lossy(p).into_owned())
                    .collect()
            })
            .unwrap_or_default();
        let fail = |error: TlsError| TlsFailure {
            sni: sni.clone(),
            alpn_offered: alpn_offered.clone(),
            error,
        };
        let name = self.leaf_name(sni.as_deref(), fallback);
        let config = self
            .certified_key(&name)
            .and_then(|ck| self.server_config(ck))
            .map_err(fail)?;
        let stream = match tokio::time::timeout(timeout, start.into_stream(config)).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => return Err(fail(TlsError::Handshake(e.to_string()))),
            Err(_) => return Err(fail(TlsError::Timeout)),
        };
        let (_, conn) = stream.get_ref();
        let summary = TlsSummary {
            version: version_name(conn.protocol_version()),
            cipher_suite: conn
                .negotiated_cipher_suite()
                .map(|s| {
                    s.suite()
                        .as_str()
                        .map(str::to_owned)
                        .unwrap_or_else(|| format!("{:?}", s.suite()))
                })
                .unwrap_or_default(),
            sni: sni.clone(),
            alpn: conn
                .alpn_protocol()
                .map(|p| String::from_utf8_lossy(p).into_owned()),
        };
        Ok(TlsAccepted {
            io: Box::new(stream),
            summary,
            alpn_offered,
        })
    }
}

impl TlsUpgrader for SinkTls {
    fn upgrade<'a>(
        &'a self,
        io: BoxedIo,
        conn: &'a ConnInfo,
    ) -> BoxFuture<'a, Result<(BoxedIo, TlsSummary), UpgradeError>> {
        Box::pin(async move {
            self.accept(io, conn.local.ip())
                .await
                .map(|a| (a.io, a.summary))
                .map_err(|f| UpgradeError(f.error.to_string()))
        })
    }
}

/// Reads the TLS records carrying the first handshake message (the ClientHello), starting
/// with `initial` bytes already read. Returns all bytes read and whether the message is
/// complete. Stops at `limit` bytes, on a non-handshake record, at EOF, or after `timeout`.
pub async fn capture_client_hello<R: tokio::io::AsyncRead + Unpin>(
    io: &mut R,
    initial: Vec<u8>,
    limit: usize,
    timeout: Duration,
) -> (Vec<u8>, bool) {
    let mut bytes = initial;
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        match client_hello_complete(&bytes) {
            Some(done) if done || bytes.len() >= limit => return (bytes, done),
            None => return (bytes, false),
            Some(_) => {}
        }
        let mut chunk = [0u8; 4096];
        let want = limit.saturating_sub(bytes.len()).min(chunk.len());
        let buf = chunk.get_mut(..want).unwrap_or_default();
        match tokio::time::timeout_at(deadline, io.read(buf)).await {
            Ok(Ok(n)) if n > 0 => bytes.extend_from_slice(buf.get(..n).unwrap_or_default()),
            _ => return (bytes, false),
        }
    }
}

/// `Some(true)` when `bytes` hold a complete first handshake message, `Some(false)` when more
/// bytes are needed, `None` when the bytes are not TLS handshake records.
pub fn client_hello_complete(bytes: &[u8]) -> Option<bool> {
    let mut pos = 0usize;
    let mut handshake: Vec<u8> = Vec::new();
    loop {
        let Some(header) = bytes.get(pos..pos.checked_add(5)?) else {
            return Some(false);
        };
        if header.first() != Some(&0x16) {
            return if pos == 0 { None } else { Some(false) };
        }
        let len = usize::from(u16::from_be_bytes([*header.get(3)?, *header.get(4)?]));
        let start = pos.checked_add(5)?;
        let end = start.checked_add(len)?;
        let Some(payload) = bytes.get(start..end) else {
            return Some(false);
        };
        handshake.extend_from_slice(payload);
        pos = end;
        if let Some(h) = handshake.get(..4) {
            let msg_len = usize::from(h[1]) << 16 | usize::from(h[2]) << 8 | usize::from(h[3]);
            if handshake.len() >= msg_len.saturating_add(4) {
                return Some(true);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsh_base::TestEnv;

    #[test]
    fn issues_leaf_signed_by_ca() {
        let env: Arc<dyn Env> = Arc::new(TestEnv::default());
        let tls = SinkTls::new(TlsConfig::default(), env).unwrap();
        let a = tls
            .certified_key(&LeafName::Dns("C2.Example.com".into()))
            .unwrap();
        let b = tls
            .certified_key(&LeafName::Dns("c2.example.com".into()))
            .unwrap();
        assert!(Arc::ptr_eq(&a, &b), "cache is case-insensitive");
        assert_eq!(a.cert.len(), 2);
        assert_eq!(a.cert[1].as_ref(), tls.ca().cert_der());
        assert!(
            tls.ca()
                .cert_pem()
                .starts_with("-----BEGIN CERTIFICATE-----")
        );
        let ip = tls
            .certified_key(&LeafName::Ip("192.0.2.7".parse().unwrap()))
            .unwrap();
        assert!(!Arc::ptr_eq(&a, &ip));
    }

    #[test]
    fn cache_is_bounded() {
        let env: Arc<dyn Env> = Arc::new(TestEnv::default());
        let cfg = TlsConfig {
            cert_cache_size: 2,
            ..TlsConfig::default()
        };
        let tls = SinkTls::new(cfg, env).unwrap();
        for i in 0..5 {
            tls.certified_key(&LeafName::Dns(format!("h{i}.example")))
                .unwrap();
        }
        assert_eq!(tls.cache.lock().map.len(), 2);
    }

    #[test]
    fn pem_ca_roundtrip() {
        let env: Arc<dyn Env> = Arc::new(TestEnv::default());
        let first = SinkTls::new(TlsConfig::default(), Arc::clone(&env)).unwrap();
        let cfg = TlsConfig {
            ca: CaSource::Pem {
                cert_pem: first.ca().cert_pem().to_owned(),
                key_pem: first.ca().key_pem().to_owned(),
            },
            ..TlsConfig::default()
        };
        let second = SinkTls::new(cfg, env).unwrap();
        assert_eq!(second.ca().cert_der(), first.ca().cert_der());
        second
            .certified_key(&LeafName::Dns("x.example".into()))
            .unwrap();
    }

    #[test]
    fn client_hello_framing() {
        assert_eq!(client_hello_complete(b"GET /"), None);
        assert_eq!(client_hello_complete(&[0x16, 3, 1]), Some(false));
        // One record carrying a 4-byte handshake header with 2 bytes of body.
        let one = [0x16, 3, 1, 0, 6, 1, 0, 0, 2, 0xaa, 0xbb];
        assert_eq!(client_hello_complete(&one), Some(true));
        // Message split across two records.
        let split = [
            0x16, 3, 1, 0, 4, 1, 0, 0, 2, //
            0x16, 3, 1, 0, 2, 0xaa, 0xbb,
        ];
        assert_eq!(client_hello_complete(&split[..9]), Some(false));
        assert_eq!(client_hello_complete(&split), Some(true));
    }
}
