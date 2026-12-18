//! Cipher suites this engine can actually negotiate.
//!
//! A persona may list any suite. Selection only ever lands on a suite present in this table;
//! the others are skipped and reported (see [`crate::TlsPersona::validate`]). This table holds
//! algorithm facts from the IANA registry and the defining RFCs, not behaviour.

use crate::codes::ProtocolVersion;
use crate::crypto::HashAlg;

/// Key exchange.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kx {
    /// TLS 1.3: key exchange is negotiated separately.
    Tls13,
    Ecdhe,
    /// Finite-field ephemeral Diffie–Hellman (needs the persona's `dhe` section).
    Dhe,
    /// Static RSA key transport.
    Rsa,
}

/// Server authentication.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Auth {
    /// TLS 1.3: signature scheme negotiated separately.
    Any,
    Rsa,
    Ecdsa,
}

/// Bulk cipher.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Bulk {
    Aes128Gcm,
    Aes256Gcm,
    Chacha20Poly1305,
    Aes128Cbc,
    Aes256Cbc,
    TripleDesCbc,
}

impl Bulk {
    pub(crate) fn key_len(self) -> usize {
        match self {
            Bulk::Aes128Gcm | Bulk::Aes128Cbc => 16,
            Bulk::Aes256Gcm | Bulk::Chacha20Poly1305 | Bulk::Aes256Cbc => 32,
            Bulk::TripleDesCbc => 24,
        }
    }

    /// Length of the implicit IV taken from the TLS 1.2 key block.
    pub(crate) fn fixed_iv_len(self, version: u16) -> usize {
        match self {
            Bulk::Aes128Gcm | Bulk::Aes256Gcm => 4,
            Bulk::Chacha20Poly1305 => 12,
            Bulk::Aes128Cbc | Bulk::Aes256Cbc | Bulk::TripleDesCbc => {
                if version <= ProtocolVersion::TLS10.0 {
                    self.block_len()
                } else {
                    0
                }
            }
        }
    }

    pub(crate) fn block_len(self) -> usize {
        match self {
            Bulk::TripleDesCbc => 8,
            _ => 16,
        }
    }

    pub(crate) fn is_aead(self) -> bool {
        matches!(
            self,
            Bulk::Aes128Gcm | Bulk::Aes256Gcm | Bulk::Chacha20Poly1305
        )
    }
}

/// Record MAC for CBC suites.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mac {
    Aead,
    Sha1,
    Sha256,
    Sha384,
}

impl Mac {
    pub(crate) fn hash(self) -> Option<HashAlg> {
        match self {
            Mac::Aead => None,
            Mac::Sha1 => Some(HashAlg::Sha1),
            Mac::Sha256 => Some(HashAlg::Sha256),
            Mac::Sha384 => Some(HashAlg::Sha384),
        }
    }

    pub(crate) fn key_len(self) -> usize {
        self.hash().map(HashAlg::output_len).unwrap_or(0)
    }
}

/// Facts about one implemented suite.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SuiteInfo {
    pub code: u16,
    pub kx: Kx,
    pub auth: Auth,
    pub bulk: Bulk,
    pub mac: Mac,
    /// PRF hash for TLS 1.2, HKDF hash for TLS 1.3.
    pub prf: HashAlg,
    pub min_version: u16,
    pub max_version: u16,
}

impl SuiteInfo {
    pub(crate) fn usable_in(&self, version: u16) -> bool {
        version >= self.min_version && version <= self.max_version
    }

    pub(crate) fn uses_ecc(&self) -> bool {
        self.kx == Kx::Ecdhe || self.auth == Auth::Ecdsa
    }
}

const V10: u16 = 0x0301;
const V12: u16 = 0x0303;
const V13: u16 = 0x0304;

macro_rules! suite {
    ($code:literal, $kx:ident, $auth:ident, $bulk:ident, $mac:ident, $prf:ident, $min:ident, $max:ident) => {
        SuiteInfo {
            code: $code,
            kx: Kx::$kx,
            auth: Auth::$auth,
            bulk: Bulk::$bulk,
            mac: Mac::$mac,
            prf: HashAlg::$prf,
            min_version: $min,
            max_version: $max,
        }
    };
}

static SUITES: &[SuiteInfo] = &[
    // TLS 1.3
    suite!(0x1301, Tls13, Any, Aes128Gcm, Aead, Sha256, V13, V13),
    suite!(0x1302, Tls13, Any, Aes256Gcm, Aead, Sha384, V13, V13),
    suite!(0x1303, Tls13, Any, Chacha20Poly1305, Aead, Sha256, V13, V13),
    // ECDHE, AEAD (TLS 1.2)
    suite!(0xc02b, Ecdhe, Ecdsa, Aes128Gcm, Aead, Sha256, V12, V12),
    suite!(0xc02c, Ecdhe, Ecdsa, Aes256Gcm, Aead, Sha384, V12, V12),
    suite!(0xc02f, Ecdhe, Rsa, Aes128Gcm, Aead, Sha256, V12, V12),
    suite!(0xc030, Ecdhe, Rsa, Aes256Gcm, Aead, Sha384, V12, V12),
    suite!(0xcca8, Ecdhe, Rsa, Chacha20Poly1305, Aead, Sha256, V12, V12),
    suite!(
        0xcca9,
        Ecdhe,
        Ecdsa,
        Chacha20Poly1305,
        Aead,
        Sha256,
        V12,
        V12
    ),
    // ECDHE, CBC
    suite!(0xc009, Ecdhe, Ecdsa, Aes128Cbc, Sha1, Sha256, V10, V12),
    suite!(0xc00a, Ecdhe, Ecdsa, Aes256Cbc, Sha1, Sha256, V10, V12),
    suite!(0xc013, Ecdhe, Rsa, Aes128Cbc, Sha1, Sha256, V10, V12),
    suite!(0xc014, Ecdhe, Rsa, Aes256Cbc, Sha1, Sha256, V10, V12),
    suite!(0xc023, Ecdhe, Ecdsa, Aes128Cbc, Sha256, Sha256, V12, V12),
    suite!(0xc024, Ecdhe, Ecdsa, Aes256Cbc, Sha384, Sha384, V12, V12),
    suite!(0xc027, Ecdhe, Rsa, Aes128Cbc, Sha256, Sha256, V12, V12),
    suite!(0xc028, Ecdhe, Rsa, Aes256Cbc, Sha384, Sha384, V12, V12),
    suite!(0xc008, Ecdhe, Ecdsa, TripleDesCbc, Sha1, Sha256, V10, V12),
    suite!(0xc012, Ecdhe, Rsa, TripleDesCbc, Sha1, Sha256, V10, V12),
    // DHE-RSA (finite-field; negotiable only when the persona has a `dhe` section)
    suite!(0x009e, Dhe, Rsa, Aes128Gcm, Aead, Sha256, V12, V12),
    suite!(0x009f, Dhe, Rsa, Aes256Gcm, Aead, Sha384, V12, V12),
    suite!(0xccaa, Dhe, Rsa, Chacha20Poly1305, Aead, Sha256, V12, V12),
    suite!(0x0033, Dhe, Rsa, Aes128Cbc, Sha1, Sha256, V10, V12),
    suite!(0x0039, Dhe, Rsa, Aes256Cbc, Sha1, Sha256, V10, V12),
    suite!(0x0067, Dhe, Rsa, Aes128Cbc, Sha256, Sha256, V12, V12),
    suite!(0x006b, Dhe, Rsa, Aes256Cbc, Sha256, Sha256, V12, V12),
    suite!(0x0016, Dhe, Rsa, TripleDesCbc, Sha1, Sha256, V10, V12),
    // Static RSA
    suite!(0x009c, Rsa, Rsa, Aes128Gcm, Aead, Sha256, V12, V12),
    suite!(0x009d, Rsa, Rsa, Aes256Gcm, Aead, Sha384, V12, V12),
    suite!(0x002f, Rsa, Rsa, Aes128Cbc, Sha1, Sha256, V10, V12),
    suite!(0x0035, Rsa, Rsa, Aes256Cbc, Sha1, Sha256, V10, V12),
    suite!(0x003c, Rsa, Rsa, Aes128Cbc, Sha256, Sha256, V12, V12),
    suite!(0x003d, Rsa, Rsa, Aes256Cbc, Sha256, Sha256, V12, V12),
    suite!(0x000a, Rsa, Rsa, TripleDesCbc, Sha1, Sha256, V10, V12),
];

/// The implemented suite with this code, if any.
pub(crate) fn lookup(code: u16) -> Option<&'static SuiteInfo> {
    SUITES.iter().find(|s| s.code == code)
}

/// Codes of every implemented suite, for documentation and validation.
pub fn implemented_cipher_suites() -> Vec<crate::codes::CipherSuite> {
    SUITES
        .iter()
        .map(|s| crate::codes::CipherSuite(s.code))
        .collect()
}

/// Protocol versions the engine implements.
pub fn implemented_versions() -> Vec<ProtocolVersion> {
    vec![
        ProtocolVersion::TLS13,
        ProtocolVersion::TLS12,
        ProtocolVersion::TLS11,
        ProtocolVersion::TLS10,
    ]
}

/// Named groups the engine implements for key exchange.
pub fn implemented_groups() -> Vec<crate::codes::NamedGroup> {
    crate::kx::IMPLEMENTED_GROUPS
        .iter()
        .map(|g| crate::codes::NamedGroup(*g))
        .collect()
}
