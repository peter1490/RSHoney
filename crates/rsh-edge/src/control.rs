//! The signed desired-state document a sensor may pull from the control plane.
//!
//! The control plane never connects to a sensor (docs/02 §2.9); a sensor with `control`
//! configured pulls this document over HTTPS (rustls only) at an interval. Nothing in it is
//! applied before its Ed25519 signature verifies against the key pinned in the local file.
//!
//! ```json
//! { "payload": "<base64 of the DesiredState JSON>", "signature": "<base64, 64 bytes>" }
//! ```
//!
//! The signature covers the exact payload bytes. The payload carries a version that must
//! increase (replaying an older signed document is refused), the sensor id it is for, and an
//! optional expiry. It replaces the decoy list, farm nodes, seed, caps, claims and path
//! settings of the local file; it can never change the key file, interface, privileges or the
//! control settings themselves.

use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use ed25519_dalek::{Signature, VerifyingKey};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::config::{ClaimConfig, FarmNode, SensorConfig};
use crate::limit::{CaptureCaps, ReplyCaps};
use crate::path::PathConfig;

/// The signed envelope as fetched.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedDocument {
    pub payload: String,
    pub signature: String,
}

/// The desired state of one sensor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DesiredState {
    /// Strictly increasing per sensor.
    pub version: u64,
    /// Must equal the local `sensor_id`.
    pub sensor_id: String,
    /// Seconds since the Unix epoch after which the document must not be applied.
    #[serde(default)]
    pub expires_at: Option<u64>,
    pub decoys: Vec<IpNet>,
    pub farm_nodes: Vec<FarmNode>,
    #[serde(default)]
    pub selection_seed: u64,
    #[serde(default)]
    pub capture_caps: Option<CaptureCaps>,
    #[serde(default)]
    pub reply_caps: Option<ReplyCaps>,
    #[serde(default)]
    pub claim: Option<ClaimConfig>,
    #[serde(default)]
    pub path: Option<PathConfig>,
}

impl DesiredState {
    /// The configuration that results from applying this document to `base`.
    pub fn apply_to(&self, base: &SensorConfig) -> SensorConfig {
        let mut cfg = base.clone();
        cfg.decoys = self.decoys.clone();
        cfg.farm_nodes = self.farm_nodes.clone();
        cfg.selection_seed = self.selection_seed;
        if let Some(c) = &self.capture_caps {
            cfg.capture_caps = c.clone();
        }
        if let Some(r) = &self.reply_caps {
            cfg.reply_caps = r.clone();
        }
        cfg.claim = self.claim.clone();
        if let Some(p) = &self.path {
            cfg.path = p.clone();
        }
        cfg
    }
}

/// Why a document was refused.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ControlError {
    #[error("document larger than {0} bytes")]
    TooLarge(usize),
    #[error("document envelope is not valid JSON: {0}")]
    Envelope(String),
    #[error("payload or signature is not valid base64")]
    Encoding,
    #[error("signature does not verify against the pinned key")]
    BadSignature,
    #[error("payload is not a valid desired state: {0}")]
    Payload(String),
    #[error("document is for sensor {0:?}")]
    WrongSensor(String),
    #[error("document version {got} is not newer than the applied version {current}")]
    Stale { got: u64, current: u64 },
    #[error("document expired at {0}")]
    Expired(u64),
    #[error("signing key is not a base64 Ed25519 public key")]
    Key,
    #[error("fetch failed: {0}")]
    Fetch(String),
}

/// Parses a pinned Ed25519 public key (base64, 32 bytes).
pub fn parse_verifying_key(text: &str) -> Result<VerifyingKey, ControlError> {
    let bytes = B64.decode(text.trim()).map_err(|_| ControlError::Key)?;
    let arr: [u8; 32] = bytes.as_slice().try_into().map_err(|_| ControlError::Key)?;
    VerifyingKey::from_bytes(&arr).map_err(|_| ControlError::Key)
}

/// Verifies a fetched document and returns its desired state. Checks, in order: size, envelope,
/// encoding, signature (strict verification) over the exact payload bytes, payload schema,
/// sensor id, expiry, version.
pub fn verify_document(
    bytes: &[u8],
    key: &VerifyingKey,
    max_len: usize,
    sensor_id: &str,
    current_version: u64,
    now: SystemTime,
) -> Result<DesiredState, ControlError> {
    if bytes.len() > max_len {
        return Err(ControlError::TooLarge(max_len));
    }
    let doc: SignedDocument =
        serde_json::from_slice(bytes).map_err(|e| ControlError::Envelope(e.to_string()))?;
    let payload = B64
        .decode(doc.payload.trim())
        .map_err(|_| ControlError::Encoding)?;
    let sig_bytes = B64
        .decode(doc.signature.trim())
        .map_err(|_| ControlError::Encoding)?;
    let sig_arr: [u8; 64] = sig_bytes
        .as_slice()
        .try_into()
        .map_err(|_| ControlError::Encoding)?;
    let sig = Signature::from_bytes(&sig_arr);
    key.verify_strict(&payload, &sig)
        .map_err(|_| ControlError::BadSignature)?;
    let state: DesiredState =
        serde_json::from_slice(&payload).map_err(|e| ControlError::Payload(e.to_string()))?;
    if state.sensor_id != sensor_id {
        return Err(ControlError::WrongSensor(state.sensor_id));
    }
    if let Some(exp) = state.expires_at {
        let now_s = now
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if now_s >= exp {
            return Err(ControlError::Expired(exp));
        }
    }
    if state.version <= current_version {
        return Err(ControlError::Stale {
            got: state.version,
            current: current_version,
        });
    }
    Ok(state)
}

/// Builds a signed document (used by tests and by tooling that signs documents).
pub fn sign_document(state: &DesiredState, key: &ed25519_dalek::SigningKey) -> Vec<u8> {
    use ed25519_dalek::Signer;
    let payload = serde_json::to_vec(state).unwrap_or_default();
    let sig = key.sign(&payload);
    let doc = SignedDocument {
        payload: B64.encode(&payload),
        signature: B64.encode(sig.to_bytes()),
    };
    serde_json::to_vec(&doc).unwrap_or_default()
}

/// HTTPS fetcher (rustls with the ring provider; web roots or a pinned CA file).
#[cfg(feature = "control-pull")]
pub mod fetch {
    use std::time::Duration;

    use super::ControlError;
    use crate::config::ControlConfig;

    /// A reusable fetcher.
    #[derive(Debug, Clone)]
    pub struct Fetcher {
        client: reqwest::Client,
        url: String,
        max: usize,
    }

    impl Fetcher {
        /// Builds the HTTP client: TLS 1.2+ through rustls, no redirects, no proxies from
        /// the environment, the configured timeout.
        pub fn new(cfg: &ControlConfig) -> Result<Self, ControlError> {
            let mut roots = rustls::RootCertStore::empty();
            match &cfg.ca_file {
                Some(path) => {
                    let pem = std::fs::read(path)
                        .map_err(|e| ControlError::Fetch(format!("ca_file: {e}")))?;
                    let mut added = 0usize;
                    use rustls::pki_types::pem::PemObject;
                    for cert in rustls::pki_types::CertificateDer::pem_slice_iter(&pem) {
                        let cert =
                            cert.map_err(|e| ControlError::Fetch(format!("ca_file: {e}")))?;
                        roots
                            .add(cert)
                            .map_err(|e| ControlError::Fetch(format!("ca_file: {e}")))?;
                        added += 1;
                    }
                    if added == 0 {
                        return Err(ControlError::Fetch("ca_file holds no certificate".into()));
                    }
                }
                None => roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
            }
            // ring is the workspace's TLS provider (no C toolchain, no OpenSSL). It lacks
            // post-quantum key exchange, hence the deprecation; the document's integrity rests
            // on its Ed25519 signature, not on the channel.
            #[allow(deprecated)]
            let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
            let tls = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| ControlError::Fetch(e.to_string()))?
                .with_root_certificates(roots)
                .with_no_client_auth();
            let client = reqwest::Client::builder()
                .use_preconfigured_tls(tls)
                .https_only(true)
                .redirect(reqwest::redirect::Policy::none())
                .no_proxy()
                .timeout(Duration::from_secs(u64::from(cfg.timeout_secs)))
                .build()
                .map_err(|e| ControlError::Fetch(e.to_string()))?;
            Ok(Self {
                client,
                url: cfg.url.clone(),
                max: usize::try_from(cfg.max_document_bytes).unwrap_or(usize::MAX),
            })
        }

        /// Fetches the document body, refusing more than `max_document_bytes`.
        pub async fn fetch(&self) -> Result<Vec<u8>, ControlError> {
            let mut resp = self
                .client
                .get(&self.url)
                .send()
                .await
                .map_err(|e| ControlError::Fetch(e.to_string()))?;
            if !resp.status().is_success() {
                return Err(ControlError::Fetch(format!("HTTP {}", resp.status())));
            }
            let mut body = Vec::new();
            while let Some(chunk) = resp
                .chunk()
                .await
                .map_err(|e| ControlError::Fetch(e.to_string()))?
            {
                if body.len().saturating_add(chunk.len()) > self.max {
                    return Err(ControlError::TooLarge(self.max));
                }
                body.extend_from_slice(&chunk);
            }
            Ok(body)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::PublicKey;
    use ed25519_dalek::SigningKey;
    use std::time::Duration;

    fn state(version: u64) -> DesiredState {
        DesiredState {
            version,
            sensor_id: "edge-test-1".to_owned(),
            expires_at: None,
            decoys: vec!["198.51.100.30/32".parse().expect("net")],
            farm_nodes: vec![FarmNode {
                name: "farm-b".to_owned(),
                endpoint: "192.0.2.11:51820".parse().expect("addr"),
                public_key: PublicKey([5u8; 32]),
                preshared_key_file: None,
            }],
            selection_seed: 9,
            capture_caps: None,
            reply_caps: None,
            claim: None,
            path: None,
        }
    }

    fn now() -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_800_000_000)
    }

    #[test]
    fn verifies_and_refuses() {
        let sk = SigningKey::from_bytes(&[11u8; 32]);
        let vk = sk.verifying_key();
        let doc = sign_document(&state(5), &sk);
        let got = verify_document(&doc, &vk, 65536, "edge-test-1", 4, now()).expect("valid");
        assert_eq!(got, state(5));
        // Replay of an old version.
        assert_eq!(
            verify_document(&doc, &vk, 65536, "edge-test-1", 5, now()),
            Err(ControlError::Stale { got: 5, current: 5 })
        );
        // Another sensor's document.
        assert!(matches!(
            verify_document(&doc, &vk, 65536, "edge-other", 0, now()),
            Err(ControlError::WrongSensor(_))
        ));
        // Wrong key.
        let other = SigningKey::from_bytes(&[12u8; 32]).verifying_key();
        assert_eq!(
            verify_document(&doc, &other, 65536, "edge-test-1", 0, now()),
            Err(ControlError::BadSignature)
        );
        // Tampered payload.
        let mut env: SignedDocument = serde_json::from_slice(&doc).expect("json");
        let mut payload = B64.decode(&env.payload).expect("b64");
        if let Some(b) = payload.iter_mut().find(|b| **b == b'9') {
            *b = b'8';
        }
        env.payload = B64.encode(&payload);
        let tampered = serde_json::to_vec(&env).expect("json");
        assert_eq!(
            verify_document(&tampered, &vk, 65536, "edge-test-1", 0, now()),
            Err(ControlError::BadSignature)
        );
        // Size bound and garbage.
        assert_eq!(
            verify_document(&doc, &vk, 10, "edge-test-1", 0, now()),
            Err(ControlError::TooLarge(10))
        );
        assert!(matches!(
            verify_document(b"\xff\x00", &vk, 100, "edge-test-1", 0, now()),
            Err(ControlError::Envelope(_))
        ));
        // Expired.
        let mut s = state(6);
        s.expires_at = Some(1_700_000_000);
        let doc = sign_document(&s, &sk);
        assert_eq!(
            verify_document(&doc, &vk, 65536, "edge-test-1", 0, now()),
            Err(ControlError::Expired(1_700_000_000))
        );
    }

    #[test]
    fn overlay_keeps_local_only_fields() {
        let base = crate::config::tests::sample(PublicKey([9u8; 32]));
        let cfg = state(1).apply_to(&base);
        assert_eq!(cfg.private_key_file, base.private_key_file);
        assert_eq!(cfg.capture, base.capture);
        assert_eq!(cfg.decoys, state(1).decoys);
        assert_eq!(cfg.selection_seed, 9);
        cfg.validate().expect("valid");
    }

    #[test]
    fn key_parsing() {
        let sk = SigningKey::from_bytes(&[11u8; 32]);
        let b64 = B64.encode(sk.verifying_key().to_bytes());
        assert!(parse_verifying_key(&b64).is_ok());
        assert!(parse_verifying_key("AAAA").is_err());
    }
}
