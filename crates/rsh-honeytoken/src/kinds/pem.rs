//! Private-key-shaped blobs that parse but belong to nobody.
//!
//! Ed25519 in PKCS#8 (RFC 8410): any 32-byte string is a valid private key, so the whole seed
//! is the carrier (a 255-bit envelope with a ≥ 175-bit tag) and the key loads in standard
//! tools, which derive a public key that matches no deployed system.
//!
//! Recognition: the kind's extractor finds the fixed DER prefix in any byte layer (raw
//! binary, or the scanner's base64-decoded layers), and parses PEM armour spanning several
//! lines.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use num_bigint::BigUint;
use num_traits::One;
use serde::{Deserialize, Serialize};

use crate::error::{HoneytokenError, Result};
use crate::kind::{
    AssembleContext, Assembled, Carrier, CarrierDomain, Extracted, TokenKind, check_ident,
};
use crate::prp::fixed_width;
use crate::types::{KindClass, Transformation};

/// DER prefix of an Ed25519 PKCS#8 v1 `PrivateKeyInfo` (RFC 8410 §7), before the 32-byte seed.
const ED25519_PKCS8_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];
/// Most matches examined per layer.
const MAX_MATCHES: usize = 256;
/// Largest PEM block examined.
const MAX_ARMOR: usize = 64 * 1024;

/// Key algorithm and encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivateKeyAlgorithm {
    /// Ed25519, PKCS#8 v1, PEM label `PRIVATE KEY`.
    Ed25519Pkcs8,
}

/// Descriptor of a private-key kind.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivateKeySpec {
    /// Kind id.
    pub id: String,
    /// Algorithm.
    pub algorithm: PrivateKeyAlgorithm,
    /// PEM line width (default 64, as OpenSSL writes it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line_width: Option<usize>,
}

/// The private-key kind.
#[derive(Debug)]
pub struct PrivateKeyKind {
    spec: PrivateKeySpec,
    carriers: Vec<Carrier>,
}

impl PrivateKeyKind {
    /// Validates the descriptor.
    pub fn new(spec: &PrivateKeySpec) -> Result<Self> {
        check_ident("kind id", &spec.id)?;
        if spec
            .line_width
            .is_some_and(|w| !(4..=1024).contains(&w) || w % 4 != 0)
        {
            return Err(HoneytokenError::Descriptor(
                "PEM line width must be a multiple of 4 in 4..=1024".into(),
            ));
        }
        let size = match spec.algorithm {
            PrivateKeyAlgorithm::Ed25519Pkcs8 => BigUint::one() << 256u32,
        };
        Ok(Self {
            spec: spec.clone(),
            carriers: vec![Carrier {
                role: "key".into(),
                domain: CarrierDomain::Integer(size),
                tier: None,
                free_text: false,
            }],
        })
    }

    fn label(&self) -> &'static str {
        match self.spec.algorithm {
            PrivateKeyAlgorithm::Ed25519Pkcs8 => "PRIVATE KEY",
        }
    }

    fn find_der(
        &self,
        bytes: &[u8],
        out: &mut Vec<Extracted>,
        transforms: &[Transformation],
        span: Option<(usize, usize)>,
    ) {
        let mut from = 0usize;
        let mut found = 0usize;
        while found < MAX_MATCHES {
            let Some(rest) = bytes.get(from..) else { break };
            let Some(rel) = find(rest, &ED25519_PKCS8_PREFIX) else {
                break;
            };
            let start = from + rel;
            let seed_start = start + ED25519_PKCS8_PREFIX.len();
            if let Some(seed) = bytes.get(seed_start..seed_start + 32) {
                let (s, e) = span.unwrap_or((start, seed_start + 32));
                out.push(Extracted {
                    carrier: 0,
                    value: BigUint::from_bytes_be(seed),
                    start: s,
                    end: e,
                    transformations: transforms.to_vec(),
                });
                found += 1;
            }
            from = start + 1;
        }
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    memchr::memmem::find(hay, needle)
}

impl TokenKind for PrivateKeyKind {
    fn id(&self) -> &str {
        &self.spec.id
    }

    fn class(&self) -> KindClass {
        KindClass::PrivateKey
    }

    fn carriers(&self) -> &[Carrier] {
        &self.carriers
    }

    fn assemble(&self, ctx: &AssembleContext<'_>) -> Result<Assembled> {
        let value = ctx
            .value("key")
            .ok_or_else(|| HoneytokenError::Internal("missing key carrier".into()))?;
        let mut der = ED25519_PKCS8_PREFIX.to_vec();
        der.extend(fixed_width(value, 256));
        let b64 = STANDARD.encode(&der);
        let width = self.spec.line_width.unwrap_or(64);
        let mut pem = format!("-----BEGIN {}-----\n", self.label());
        for chunk in b64.as_bytes().chunks(width) {
            pem.push_str(&String::from_utf8_lossy(chunk));
            pem.push('\n');
        }
        pem.push_str(&format!("-----END {}-----\n", self.label()));
        Ok(Assembled {
            value: pem,
            extra_exact: Vec::new(),
        })
    }

    fn has_extractor(&self) -> bool {
        true
    }

    fn extract(&self, layer: &[u8], out: &mut Vec<Extracted>) {
        self.find_der(layer, out, &[Transformation::Der], None);
        let begin = format!("-----BEGIN {}-----", self.label());
        let end = format!("-----END {}-----", self.label());
        let mut from = 0usize;
        let mut blocks = 0usize;
        while blocks < MAX_MATCHES {
            let Some(rest) = layer.get(from..) else { break };
            let Some(rel) = find(rest, begin.as_bytes()) else {
                break;
            };
            let start = from + rel;
            let body_start = start + begin.len();
            let window_end = layer.len().min(body_start.saturating_add(MAX_ARMOR));
            let Some(window) = layer.get(body_start..window_end) else {
                break;
            };
            let Some(end_rel) = find(window, end.as_bytes()) else {
                from = body_start;
                continue;
            };
            let body = window.get(..end_rel).unwrap_or_default();
            let cleaned: Vec<u8> = body
                .iter()
                .copied()
                .filter(|b| b.is_ascii_alphanumeric() || *b == b'+' || *b == b'/' || *b == b'=')
                .collect();
            if let Ok(der) = STANDARD.decode(&cleaned) {
                let block_end = body_start + end_rel + end.len();
                self.find_der(
                    &der,
                    out,
                    &[Transformation::PemArmor],
                    Some((start, block_end)),
                );
            }
            blocks += 1;
            from = body_start + end_rel;
        }
    }
}
