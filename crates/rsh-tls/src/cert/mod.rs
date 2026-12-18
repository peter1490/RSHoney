//! Certificate factory.
//!
//! Product default certificates have recognisable shapes: which name attributes appear and in
//! which order, PrintableString or UTF8String, serial length, validity period and its
//! encoding, key size, signature algorithm, which extensions appear, their order and
//! criticality. A [`CertTemplate`] states each of these; [`generate`] builds a self-signed
//! certificate or a chain issued by generated CAs. Everything is encoded by a small DER writer
//! in this module, so nothing is reordered or normalised behind the template's back.
//!
//! Templates for real products are compiled from captured certificates; nothing here models a
//! product.

mod der;

use base64::Engine as _;
use rsh_base::Env;
use serde::{Deserialize, Serialize};

use crate::crypto::HashAlg;
use crate::identity::CertifiedKey;
use crate::keys::{KeyError, PrivateKey};
use der::tag;

/// Errors building a certificate.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CertError {
    /// An extension or EKU OID that is not valid dotted notation.
    #[error("unknown attribute or invalid OID {0:?}")]
    BadOid(String),
    /// Hexadecimal input that does not decode (names the field).
    #[error("invalid hexadecimal in {0}")]
    BadHex(&'static str),
    /// A time that does not parse or is out of range.
    #[error("invalid time {0:?}")]
    BadTime(String),
    /// A value the chosen ASN.1 string type cannot carry (value, type).
    #[error("value {0:?} cannot be encoded as {1}")]
    BadString(String, &'static str),
    /// A subjectAltName IP address that does not parse.
    #[error("invalid IP address {0:?}")]
    BadIp(String),
    /// The signature algorithm does not match the issuer's key type.
    #[error("signature algorithm does not match the issuer key")]
    AlgorithmMismatch,
    /// Key generation or signing failed.
    #[error(transparent)]
    Key(#[from] KeyError),
    /// A signed certificate timestamp that cannot be encoded (what is wrong).
    #[error("invalid signed certificate timestamp: {0}")]
    BadSct(String),
}

/// X.509 version.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CertVersion {
    /// v1: no version field, no extensions.
    V1,
    /// v3: version field and extensions.
    #[default]
    V3,
}

/// Serial number. YAML: `{ mode: random, bytes: 16 }` or `{ mode: fixed, hex: "01a2" }`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "mode", deny_unknown_fields)]
pub enum SerialSpec {
    /// `bytes` random bytes; `positive` clears the top bit so no sign byte is needed.
    Random {
        /// Number of serial bytes.
        bytes: u8,
        /// Clear the top bit so the INTEGER needs no leading zero.
        #[serde(default = "yes")]
        positive: bool,
    },
    /// The INTEGER content octets, exactly as given.
    Fixed {
        /// Hexadecimal octets.
        hex: String,
    },
}

fn yes() -> bool {
    true
}

/// Certificate signature algorithm.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CertSignature {
    /// sha1WithRSAEncryption.
    RsaSha1,
    /// sha256WithRSAEncryption.
    RsaSha256,
    /// sha384WithRSAEncryption.
    RsaSha384,
    /// sha512WithRSAEncryption.
    RsaSha512,
    /// ecdsa-with-SHA1.
    EcdsaSha1,
    /// ecdsa-with-SHA256.
    EcdsaSha256,
    /// ecdsa-with-SHA384.
    EcdsaSha384,
    /// ecdsa-with-SHA512.
    EcdsaSha512,
}

impl CertSignature {
    fn oid(self) -> &'static str {
        match self {
            CertSignature::RsaSha1 => "1.2.840.113549.1.1.5",
            CertSignature::RsaSha256 => "1.2.840.113549.1.1.11",
            CertSignature::RsaSha384 => "1.2.840.113549.1.1.12",
            CertSignature::RsaSha512 => "1.2.840.113549.1.1.13",
            CertSignature::EcdsaSha1 => "1.2.840.10045.4.1",
            CertSignature::EcdsaSha256 => "1.2.840.10045.4.3.2",
            CertSignature::EcdsaSha384 => "1.2.840.10045.4.3.3",
            CertSignature::EcdsaSha512 => "1.2.840.10045.4.3.4",
        }
    }

    fn hash(self) -> HashAlg {
        match self {
            CertSignature::RsaSha1 | CertSignature::EcdsaSha1 => HashAlg::Sha1,
            CertSignature::RsaSha256 | CertSignature::EcdsaSha256 => HashAlg::Sha256,
            CertSignature::RsaSha384 | CertSignature::EcdsaSha384 => HashAlg::Sha384,
            CertSignature::RsaSha512 | CertSignature::EcdsaSha512 => HashAlg::Sha512,
        }
    }

    fn is_rsa(self) -> bool {
        matches!(
            self,
            CertSignature::RsaSha1
                | CertSignature::RsaSha256
                | CertSignature::RsaSha384
                | CertSignature::RsaSha512
        )
    }
}

/// ASN.1 string type of a name attribute value.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StringEncoding {
    /// UTF8String.
    #[default]
    Utf8,
    /// PrintableString (restricted character set).
    Printable,
    /// IA5String (ASCII).
    Ia5,
    /// TeletexString (ASCII only here).
    Teletex,
    /// VisibleString.
    Visible,
    /// BMPString (UTF-16BE).
    Bmp,
}

/// One attribute of a distinguished name.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NameAttr {
    /// Short name (`CN`, `O`, `OU`, `C`, `ST`, `L`, `emailAddress`, `DC`, `serialNumber`,
    /// `street`, `title`, `UID`, `unstructuredName`) or a dotted OID.
    pub attr: String,
    /// The value text.
    pub value: String,
    /// ASN.1 string type of the value.
    #[serde(default)]
    pub encoding: StringEncoding,
}

/// One relative distinguished name: usually one attribute, sometimes several (multi-valued
/// RDN, kept in the given order).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum RdnSpec {
    /// One attribute in its own RDN (the usual form).
    Single(NameAttr),
    /// A multi-valued RDN, attributes in the given order.
    Multi(Vec<NameAttr>),
}

/// A point in time for validity. YAML: `{ mode: relative, seconds: -3600 }`,
/// `{ mode: absolute, time: "2025-01-01T00:00:00Z" }`, `{ mode: after_not_before, seconds: 86400 }`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "mode", deny_unknown_fields)]
pub enum TimeSpec {
    /// Relative to the environment's current time.
    Relative {
        /// Offset in seconds (negative: in the past).
        seconds: i64,
    },
    /// A fixed instant.
    Absolute {
        /// RFC 3339 UTC timestamp.
        time: String,
    },
    /// After `not_before` (only meaningful for `not_after`).
    AfterNotBefore {
        /// Offset in seconds.
        seconds: u64,
    },
}

/// Validity time encoding.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimeEncoding {
    /// UTCTime for 1950–2049, GeneralizedTime otherwise (RFC 5280).
    #[default]
    Auto,
    /// Always UTCTime.
    UtcTime,
    /// Always GeneralizedTime.
    GeneralizedTime,
}

/// Rounding applied to relative times.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Truncate {
    /// Keep seconds.
    #[default]
    None,
    /// Round down to the minute.
    Minute,
    /// Round down to the hour.
    Hour,
    /// Round down to midnight UTC.
    Day,
}

/// Validity period.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValiditySpec {
    /// Start of validity.
    pub not_before: TimeSpec,
    /// End of validity.
    pub not_after: TimeSpec,
    /// UTCTime / GeneralizedTime choice (`auto`: the RFC 5280 rule, UTCTime before 2050).
    #[serde(default)]
    pub encoding: TimeEncoding,
    /// Rounds clock-relative times down (absolute times are emitted exactly).
    #[serde(default)]
    pub truncate: Truncate,
}

/// Key to generate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "type")]
pub enum KeySpec {
    /// RSA key.
    Rsa {
        /// Modulus size in bits (512–8192).
        bits: u16,
        /// Public exponent.
        #[serde(default = "e65537")]
        exponent: u64,
    },
    /// ECDSA key on P-256.
    EcdsaP256,
    /// ECDSA key on P-384.
    EcdsaP384,
}

fn e65537() -> u64 {
    65537
}

impl KeySpec {
    /// Generates a key of this shape.
    pub fn generate(self, env: &dyn Env) -> Result<PrivateKey, KeyError> {
        match self {
            KeySpec::Rsa { bits, exponent } => {
                PrivateKey::generate_rsa(usize::from(bits), exponent, env)
            }
            KeySpec::EcdsaP256 => Ok(PrivateKey::generate_p256(env)),
            KeySpec::EcdsaP384 => Ok(PrivateKey::generate_p384(env)),
        }
    }
}

/// `KeyUsage` bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyUsageBit {
    /// digitalSignature (bit 0).
    DigitalSignature,
    /// nonRepudiation / contentCommitment (bit 1).
    NonRepudiation,
    /// keyEncipherment (bit 2).
    KeyEncipherment,
    /// dataEncipherment (bit 3).
    DataEncipherment,
    /// keyAgreement (bit 4).
    KeyAgreement,
    /// keyCertSign (bit 5).
    KeyCertSign,
    /// cRLSign (bit 6).
    CrlSign,
    /// encipherOnly (bit 7).
    EncipherOnly,
    /// decipherOnly (bit 8).
    DecipherOnly,
}

impl KeyUsageBit {
    fn index(self) -> usize {
        match self {
            KeyUsageBit::DigitalSignature => 0,
            KeyUsageBit::NonRepudiation => 1,
            KeyUsageBit::KeyEncipherment => 2,
            KeyUsageBit::DataEncipherment => 3,
            KeyUsageBit::KeyAgreement => 4,
            KeyUsageBit::KeyCertSign => 5,
            KeyUsageBit::CrlSign => 6,
            KeyUsageBit::EncipherOnly => 7,
            KeyUsageBit::DecipherOnly => 8,
        }
    }
}

/// A subject alternative name. YAML: `{ type: dns, value: www.example.com }`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "type", content = "value")]
pub enum GeneralName {
    /// dNSName.
    Dns(String),
    /// iPAddress (IPv4 or IPv6 text).
    Ip(String),
    /// rfc822Name.
    Email(String),
    /// uniformResourceIdentifier.
    Uri(String),
}

/// Subject key identifier derivation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyIdMethod {
    /// SHA-1 of the subjectPublicKey bits (RFC 5280 §4.2.1.2 method 1).
    #[default]
    Sha1,
    /// Random bytes (`length` of the extension).
    Random,
}

fn twenty() -> u8 {
    20
}

/// One extension, emitted at its position in [`CertTemplate::extensions`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind", deny_unknown_fields)]
pub enum CertExtension {
    /// basicConstraints (2.5.29.19).
    BasicConstraints {
        /// Mark the extension critical.
        #[serde(default)]
        critical: bool,
        /// cA flag.
        ca: bool,
        /// Encode `cA FALSE` explicitly (not DER, but some products do).
        #[serde(default)]
        explicit_false: bool,
        /// pathLenConstraint.
        #[serde(default)]
        path_len: Option<u8>,
    },
    /// keyUsage (2.5.29.15).
    KeyUsage {
        /// Mark the extension critical.
        #[serde(default)]
        critical: bool,
        /// Bits to set.
        usages: Vec<KeyUsageBit>,
    },
    /// extKeyUsage (2.5.29.37).
    ExtendedKeyUsage {
        /// Mark the extension critical.
        #[serde(default)]
        critical: bool,
        /// `server_auth`, `client_auth`, `code_signing`, `email_protection`, `time_stamping`,
        /// `ocsp_signing` or a dotted OID.
        purposes: Vec<String>,
    },
    /// subjectAltName (2.5.29.17).
    SubjectAltName {
        /// Mark the extension critical.
        #[serde(default)]
        critical: bool,
        /// Names in wire order.
        names: Vec<GeneralName>,
    },
    /// subjectKeyIdentifier (2.5.29.14).
    SubjectKeyIdentifier {
        /// How the identifier is derived.
        #[serde(default)]
        method: KeyIdMethod,
        /// Identifier length for the `random` method.
        #[serde(default = "twenty")]
        length: u8,
    },
    /// authorityKeyIdentifier (2.5.29.35).
    AuthorityKeyIdentifier {
        /// Include keyIdentifier (the issuer's subject key identifier).
        #[serde(default = "yes")]
        key_id: bool,
        /// Include authorityCertIssuer and authorityCertSerialNumber.
        #[serde(default)]
        issuer_and_serial: bool,
    },
    /// Certificate Transparency SCT list (1.3.6.1.4.1.11129.2.4.2, RFC 6962 §3.3): an
    /// OCTET STRING holding the TLS-encoded `SignedCertificateTimestampList`.
    SctList {
        /// Mark the extension critical.
        #[serde(default)]
        critical: bool,
        /// The timestamps, in list order.
        scts: Vec<SctSpec>,
    },
    /// Any other extension, with its DER value (the content of `extnValue`).
    Raw {
        /// Dotted OID.
        oid: String,
        /// Mark the extension critical.
        #[serde(default)]
        critical: bool,
        /// DER extnValue contents, hexadecimal.
        value_hex: String,
    },
}

/// One signed certificate timestamp (RFC 6962 §3.2). A decoy cannot obtain a log's
/// signature, so a generated SCT carries the reference's shape (log ID, timestamp offset,
/// signature algorithm and length) with random signature bytes.
///
/// YAML: `{ mode: raw, hex: "00a4b9…" }` (one captured SCT, without its length prefix) or
/// `{ mode: generated, log_id: "…", timestamp: { mode: after_not_before, millis: 3000 },
/// signature_algorithm: ecdsa_secp256r1_sha256, signature: { mode: random_ecdsa, bytes: 32 } }`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "mode", deny_unknown_fields)]
pub enum SctSpec {
    /// A captured SCT, sent as is.
    Raw {
        /// The serialised SCT, hexadecimal.
        hex: String,
    },
    /// An SCT built from its fields.
    Generated {
        /// `sct_version` (0 = v1).
        #[serde(default)]
        version: u8,
        /// The 32-byte log ID (SHA-256 of the log's key), hexadecimal.
        log_id: String,
        /// The timestamp.
        timestamp: SctTime,
        /// `CtExtensions`, hexadecimal (usually empty).
        #[serde(default)]
        extensions_hex: String,
        /// Hash and signature algorithm of the `digitally-signed` struct.
        signature_algorithm: crate::codes::SignatureScheme,
        /// The signature bytes.
        signature: SctSignature,
    },
}

/// SCT timestamp, milliseconds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "mode", deny_unknown_fields)]
pub enum SctTime {
    /// Offset from the certificate's notBefore (negative: before it).
    AfterNotBefore {
        /// Offset in milliseconds.
        millis: i64,
    },
    /// Offset from the environment's current time.
    Relative {
        /// Offset in milliseconds.
        millis: i64,
    },
    /// A fixed instant, milliseconds since the Unix epoch.
    Absolute {
        /// Milliseconds since the epoch.
        millis: u64,
    },
}

/// SCT signature bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "mode", deny_unknown_fields)]
pub enum SctSignature {
    /// Fixed bytes, hexadecimal.
    Fixed {
        /// The signature.
        hex: String,
    },
    /// A DER `SEQUENCE { INTEGER r, INTEGER s }` of two random values of `bytes` octets each
    /// (an ECDSA signature's shape: its length varies like a real one).
    RandomEcdsa {
        /// Size of `r` and `s` (32 for P-256).
        bytes: u8,
    },
    /// Random opaque bytes (an RSA signature's shape).
    Random {
        /// Signature length.
        length: u16,
    },
}

/// Largest SCT list accepted (it must fit a TLS extension).
const MAX_SCT_LIST: usize = 65_535;

fn sct_bytes(spec: &SctSpec, not_before: i64, env: &dyn Env) -> Result<Vec<u8>, CertError> {
    match spec {
        SctSpec::Raw { hex } => crate::hexser::decode(hex).map_err(|_| CertError::BadHex("sct")),
        SctSpec::Generated {
            version,
            log_id,
            timestamp,
            extensions_hex,
            signature_algorithm,
            signature,
        } => {
            let id = crate::hexser::decode(log_id).map_err(|_| CertError::BadHex("sct log_id"))?;
            if id.len() != 32 {
                return Err(CertError::BadSct("log_id must be 32 bytes".to_owned()));
            }
            let exts = crate::hexser::decode(extensions_hex)
                .map_err(|_| CertError::BadHex("sct extensions"))?;
            let now_ms = i64::try_from(rsh_base::unix_seconds(env))
                .unwrap_or(i64::MAX)
                .saturating_mul(1000);
            let ts = match timestamp {
                SctTime::AfterNotBefore { millis } => {
                    not_before.saturating_mul(1000).saturating_add(*millis)
                }
                SctTime::Relative { millis } => now_ms.saturating_add(*millis),
                SctTime::Absolute { millis } => i64::try_from(*millis).unwrap_or(i64::MAX),
            };
            let ts = u64::try_from(ts.max(0)).unwrap_or(0);
            let sig = match signature {
                SctSignature::Fixed { hex } => {
                    crate::hexser::decode(hex).map_err(|_| CertError::BadHex("sct signature"))?
                }
                SctSignature::RandomEcdsa { bytes } => {
                    let n = usize::from((*bytes).max(1));
                    let mut r = vec![0u8; n];
                    let mut s = vec![0u8; n];
                    env.fill_random(&mut r);
                    env.fill_random(&mut s);
                    der::seq(&[der::uint(&r), der::uint(&s)])
                }
                SctSignature::Random { length } => {
                    let mut b = vec![0u8; usize::from(*length)];
                    env.fill_random(&mut b);
                    b
                }
            };
            if exts.len() > 0xffff || sig.len() > 0xffff {
                return Err(CertError::BadSct("field too long".to_owned()));
            }
            let mut out = vec![*version];
            out.extend_from_slice(&id);
            out.extend_from_slice(&ts.to_be_bytes());
            out.extend_from_slice(&u16::try_from(exts.len()).unwrap_or(0).to_be_bytes());
            out.extend_from_slice(&exts);
            out.extend_from_slice(&signature_algorithm.0.to_be_bytes());
            out.extend_from_slice(&u16::try_from(sig.len()).unwrap_or(0).to_be_bytes());
            out.extend_from_slice(&sig);
            Ok(out)
        }
    }
}

/// Encodes `scts` as a TLS `SignedCertificateTimestampList` (RFC 6962 §3.3): the body of the
/// `signed_certificate_timestamp` TLS extension ([`CertifiedKey::with_sct_list`]) and the
/// content of the certificate extension. `not_before` (Unix seconds) anchors
/// `after_not_before` timestamps.
pub fn sct_list(scts: &[SctSpec], not_before: i64, env: &dyn Env) -> Result<Vec<u8>, CertError> {
    let mut inner = Vec::new();
    for spec in scts {
        let sct = sct_bytes(spec, not_before, env)?;
        if sct.is_empty() || sct.len() > 0xffff {
            return Err(CertError::BadSct(
                "an SCT must be 1 to 65535 bytes".to_owned(),
            ));
        }
        inner.extend_from_slice(&u16::try_from(sct.len()).unwrap_or(0).to_be_bytes());
        inner.extend_from_slice(&sct);
    }
    if inner.len() > MAX_SCT_LIST.saturating_sub(2) {
        return Err(CertError::BadSct("list too long".to_owned()));
    }
    let mut out = u16::try_from(inner.len())
        .unwrap_or(0)
        .to_be_bytes()
        .to_vec();
    out.extend_from_slice(&inner);
    Ok(out)
}

/// Everything that shapes one certificate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CertTemplate {
    /// Certificate version.
    #[serde(default)]
    pub version: CertVersion,
    /// Serial number.
    pub serial: SerialSpec,
    /// Signature algorithm used by the issuer to sign this certificate.
    pub signature: CertSignature,
    /// RSA signature AlgorithmIdentifier carries an explicit NULL parameter (true is the
    /// common encoding; some encoders omit it).
    #[serde(default = "yes")]
    pub rsa_null_params: bool,
    /// Subject RDNs in wire order.
    pub subject: Vec<RdnSpec>,
    /// Issuer name for a self-signed certificate that does not repeat its subject (rare).
    /// Ignored when the certificate is issued by a template CA.
    #[serde(default)]
    pub issuer: Option<Vec<RdnSpec>>,
    /// Validity period.
    pub validity: ValiditySpec,
    /// Key to generate for this certificate.
    pub key: KeySpec,
    /// Extensions in wire order.
    #[serde(default)]
    pub extensions: Vec<CertExtension>,
}

/// A leaf and the CAs above it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChainTemplate {
    /// The end-entity certificate.
    pub leaf: CertTemplate,
    /// Issuers from the one that signs the leaf up to the root. Empty: self-signed leaf.
    #[serde(default)]
    pub issuers: Vec<CertTemplate>,
    /// Include the root in the chain the server sends.
    #[serde(default)]
    pub send_root: bool,
}

/// A generated certificate and its key.
#[derive(Clone, Debug)]
pub struct GeneratedCert {
    /// DER certificate.
    pub der: Vec<u8>,
    /// Its private key.
    pub key: PrivateKey,
}

/// A generated chain, leaf first.
#[derive(Clone, Debug)]
pub struct GeneratedChain {
    /// Leaf, then each issuer up to the root.
    pub certs: Vec<GeneratedCert>,
    /// Whether the root is part of the chain sent to clients.
    pub send_root: bool,
}

impl GeneratedChain {
    /// The DER certificates a server sends (leaf first; the root only if `send_root`).
    pub fn chain_to_send(&self) -> Vec<Vec<u8>> {
        let n = if self.send_root || self.certs.len() <= 1 {
            self.certs.len()
        } else {
            self.certs.len().saturating_sub(1)
        };
        self.certs.iter().take(n).map(|c| c.der.clone()).collect()
    }

    /// The self-signed top of the chain (the trust anchor).
    pub fn root_der(&self) -> Option<&[u8]> {
        self.certs.last().map(|c| c.der.as_slice())
    }

    /// The leaf key and the chain to send, ready for a [`crate::ServerIdentity`].
    pub fn certified_key(&self) -> Option<CertifiedKey> {
        let leaf = self.certs.first()?;
        Some(CertifiedKey::new(self.chain_to_send(), leaf.key.clone()))
    }
}

/// Issuer data needed to sign a certificate.
struct Issuer<'a> {
    /// The issuer's subject name.
    name: Vec<u8>,
    /// The name of whoever issued the issuer's certificate (for `authorityCertIssuer`).
    its_issuer: Vec<u8>,
    key: &'a PrivateKey,
    serial: Vec<u8>,
    key_id: Vec<u8>,
}

/// What a child certificate needs from its parent.
struct Parent {
    name: Vec<u8>,
    its_issuer: Vec<u8>,
    key: PrivateKey,
    serial: Vec<u8>,
    key_id: Vec<u8>,
}

/// Builds a chain from `template` with keys generated from `env`.
pub fn generate(template: &ChainTemplate, env: &dyn Env) -> Result<GeneratedChain, CertError> {
    // Generate root first, then down to the leaf.
    let mut built: Vec<GeneratedCert> = Vec::new();
    let mut parent: Option<Parent> = None;
    let mut order: Vec<&CertTemplate> = template.issuers.iter().rev().collect();
    order.push(&template.leaf);
    for t in order {
        let key = t.key.generate(env)?;
        let issued = match &parent {
            None => issue(t, &key, None, env)?,
            Some(p) => issue(
                t,
                &key,
                Some(Issuer {
                    name: p.name.clone(),
                    its_issuer: p.its_issuer.clone(),
                    key: &p.key,
                    serial: p.serial.clone(),
                    key_id: p.key_id.clone(),
                }),
                env,
            )?,
        };
        let der = issued.der.clone();
        parent = Some(Parent {
            name: issued.subject,
            its_issuer: issued.issuer,
            key: key.clone(),
            serial: issued.serial,
            key_id: issued.key_id,
        });
        built.push(GeneratedCert { der, key });
    }
    built.reverse();
    Ok(GeneratedChain {
        certs: built,
        send_root: template.send_root,
    })
}

/// Builds one self-signed certificate.
pub fn self_signed(template: &CertTemplate, env: &dyn Env) -> Result<GeneratedCert, CertError> {
    let key = template.key.generate(env)?;
    let issued = issue(template, &key, None, env)?;
    Ok(GeneratedCert {
        der: issued.der,
        key,
    })
}

/// An issued certificate and the values its children need.
struct Issued {
    der: Vec<u8>,
    subject: Vec<u8>,
    issuer: Vec<u8>,
    serial: Vec<u8>,
    key_id: Vec<u8>,
}

/// Issues a certificate for `subject_key`.
fn issue(
    t: &CertTemplate,
    subject_key: &PrivateKey,
    issuer: Option<Issuer<'_>>,
    env: &dyn Env,
) -> Result<Issued, CertError> {
    let signer = issuer.as_ref().map(|i| i.key).unwrap_or(subject_key);
    if t.signature.is_rsa() != signer.is_rsa() {
        return Err(CertError::AlgorithmMismatch);
    }
    let subject = encode_name(&t.subject)?;
    let issuer_name = match &issuer {
        Some(i) => i.name.clone(),
        None => match &t.issuer {
            Some(n) => encode_name(n)?,
            None => subject.clone(),
        },
    };
    let serial_content = match &t.serial {
        SerialSpec::Random { bytes, positive } => {
            let mut b = vec![0u8; usize::from((*bytes).max(1))];
            env.fill_random(&mut b);
            if *positive && let Some(first) = b.first_mut() {
                *first &= 0x7f;
                if *first == 0 {
                    *first = 1;
                }
            }
            b
        }
        SerialSpec::Fixed { hex } => {
            crate::hexser::decode(hex).map_err(|_| CertError::BadHex("serial"))?
        }
    };
    let serial = der::tlv(tag::INTEGER, &serial_content);
    let sig_alg = {
        let oid = der::oid(t.signature.oid())
            .ok_or_else(|| CertError::BadOid(t.signature.oid().to_owned()))?;
        if t.signature.is_rsa() && t.rsa_null_params {
            der::seq(&[oid, der::null()])
        } else {
            der::seq(&[oid])
        }
    };
    let spki = subject_key.public_key_spki_der()?;
    let ski = match t.extensions.iter().find_map(|e| match e {
        CertExtension::SubjectKeyIdentifier { method, length } => Some((*method, *length)),
        _ => None,
    }) {
        Some((KeyIdMethod::Random, n)) => {
            let mut b = vec![0u8; usize::from(n)];
            env.fill_random(&mut b);
            b
        }
        _ => HashAlg::Sha1.hash(&subject_key.public_key_bits()?),
    };
    let (not_before, not_after) = validity_times(&t.validity, env)?;
    let validity = der::seq(&[
        encode_time(not_before, t.validity.encoding)?,
        encode_time(not_after, t.validity.encoding)?,
    ]);

    let mut tbs_parts = Vec::new();
    if t.version == CertVersion::V3 {
        tbs_parts.push(der::tlv(0xa0, &der::small_uint(2)));
    }
    tbs_parts.push(serial);
    tbs_parts.push(sig_alg.clone());
    tbs_parts.push(issuer_name.clone());
    tbs_parts.push(validity);
    tbs_parts.push(subject.clone());
    tbs_parts.push(spki);
    if t.version == CertVersion::V3 && !t.extensions.is_empty() {
        let mut exts = Vec::new();
        for e in &t.extensions {
            exts.push(encode_extension(
                e,
                &ski,
                issuer.as_ref(),
                &issuer_name,
                &serial_content,
                not_before,
                env,
            )?);
        }
        tbs_parts.push(der::tlv(0xa3, &der::seq(&exts)));
    }
    let tbs = der::seq(&tbs_parts);
    let sig = signer.sign_certificate(t.signature.hash(), &tbs)?;
    let cert = der::seq(&[tbs, sig_alg, der::bits(0, &sig)]);
    Ok(Issued {
        der: cert,
        subject,
        issuer: issuer_name,
        serial: serial_content,
        key_id: ski,
    })
}

fn attr_oid(name: &str) -> Option<&'static str> {
    Some(match name {
        "CN" | "commonName" => "2.5.4.3",
        "SN" | "surname" => "2.5.4.4",
        "serialNumber" => "2.5.4.5",
        "C" | "countryName" => "2.5.4.6",
        "L" | "localityName" => "2.5.4.7",
        "ST" | "stateOrProvinceName" => "2.5.4.8",
        "street" | "streetAddress" => "2.5.4.9",
        "O" | "organizationName" => "2.5.4.10",
        "OU" | "organizationalUnitName" => "2.5.4.11",
        "title" => "2.5.4.12",
        "emailAddress" => "1.2.840.113549.1.9.1",
        "unstructuredName" => "1.2.840.113549.1.9.2",
        "DC" | "domainComponent" => "0.9.2342.19200300.100.1.25",
        "UID" | "userId" => "0.9.2342.19200300.100.1.1",
        _ => return None,
    })
}

fn encode_string(value: &str, enc: StringEncoding) -> Result<Vec<u8>, CertError> {
    let printable = |c: char| c.is_ascii_alphanumeric() || " '()+,-./:=?".contains(c);
    match enc {
        StringEncoding::Utf8 => Ok(der::tlv(tag::UTF8_STRING, value.as_bytes())),
        StringEncoding::Printable if value.chars().all(printable) => {
            Ok(der::tlv(tag::PRINTABLE_STRING, value.as_bytes()))
        }
        StringEncoding::Printable => Err(CertError::BadString(value.to_owned(), "PrintableString")),
        StringEncoding::Ia5 if value.is_ascii() => Ok(der::tlv(tag::IA5_STRING, value.as_bytes())),
        StringEncoding::Ia5 => Err(CertError::BadString(value.to_owned(), "IA5String")),
        StringEncoding::Visible if value.chars().all(|c| c.is_ascii_graphic() || c == ' ') => {
            Ok(der::tlv(tag::VISIBLE_STRING, value.as_bytes()))
        }
        StringEncoding::Visible => Err(CertError::BadString(value.to_owned(), "VisibleString")),
        StringEncoding::Teletex if value.is_ascii() => {
            Ok(der::tlv(tag::TELETEX_STRING, value.as_bytes()))
        }
        StringEncoding::Teletex => Err(CertError::BadString(value.to_owned(), "TeletexString")),
        StringEncoding::Bmp => {
            let mut b = Vec::new();
            for u in value.encode_utf16() {
                b.extend_from_slice(&u.to_be_bytes());
            }
            Ok(der::tlv(tag::BMP_STRING, &b))
        }
    }
}

fn encode_attr(a: &NameAttr) -> Result<Vec<u8>, CertError> {
    let dotted = attr_oid(&a.attr).unwrap_or(a.attr.as_str());
    let oid = der::oid(dotted).ok_or_else(|| CertError::BadOid(a.attr.clone()))?;
    Ok(der::seq(&[oid, encode_string(&a.value, a.encoding)?]))
}

fn encode_name(rdns: &[RdnSpec]) -> Result<Vec<u8>, CertError> {
    let mut parts = Vec::new();
    for rdn in rdns {
        let attrs = match rdn {
            RdnSpec::Single(a) => vec![encode_attr(a)?],
            RdnSpec::Multi(list) => list.iter().map(encode_attr).collect::<Result<_, _>>()?,
        };
        parts.push(der::cons(tag::SET, &attrs));
    }
    Ok(der::seq(&parts))
}

fn resolve_time(spec: &TimeSpec, base: i64, env: &dyn Env) -> Result<i64, CertError> {
    let now = i64::try_from(rsh_base::unix_seconds(env)).unwrap_or(i64::MAX);
    match spec {
        TimeSpec::Relative { seconds } => Ok(now.saturating_add(*seconds)),
        TimeSpec::AfterNotBefore { seconds } => {
            Ok(base.saturating_add(i64::try_from(*seconds).unwrap_or(i64::MAX)))
        }
        TimeSpec::Absolute { time: text } => {
            time::OffsetDateTime::parse(text, &time::format_description::well_known::Rfc3339)
                .map(|t| t.unix_timestamp())
                .map_err(|_| CertError::BadTime(text.clone()))
        }
    }
}

fn truncate(t: i64, tr: Truncate) -> i64 {
    let unit = match tr {
        Truncate::None => return t,
        Truncate::Minute => 60,
        Truncate::Hour => 3600,
        Truncate::Day => 86_400,
    };
    t.saturating_sub(t.rem_euclid(unit))
}

fn encode_time(secs: i64, enc: TimeEncoding) -> Result<Vec<u8>, CertError> {
    let dt = time::OffsetDateTime::from_unix_timestamp(secs)
        .map_err(|_| CertError::BadTime(secs.to_string()))?;
    let year = dt.year();
    let utc = match enc {
        TimeEncoding::Auto => (1950..2050).contains(&year),
        TimeEncoding::UtcTime => true,
        TimeEncoding::GeneralizedTime => false,
    };
    let rest = format!(
        "{:02}{:02}{:02}{:02}{:02}Z",
        u8::from(dt.month()),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second()
    );
    if utc {
        Ok(der::tlv(
            tag::UTC_TIME,
            format!("{:02}{rest}", year.rem_euclid(100)).as_bytes(),
        ))
    } else {
        Ok(der::tlv(
            tag::GENERALIZED_TIME,
            format!("{year:04}{rest}").as_bytes(),
        ))
    }
}

/// notBefore and notAfter, Unix seconds.
fn validity_times(v: &ValiditySpec, env: &dyn Env) -> Result<(i64, i64), CertError> {
    // Truncation applies to times computed from the clock; absolute times are exact.
    let nb = resolve_time(&v.not_before, 0, env)?;
    let nb = if matches!(v.not_before, TimeSpec::Relative { .. }) {
        truncate(nb, v.truncate)
    } else {
        nb
    };
    let na = resolve_time(&v.not_after, nb, env)?;
    let na = if matches!(v.not_after, TimeSpec::Relative { .. }) {
        truncate(na, v.truncate)
    } else {
        na
    };
    Ok((nb, na))
}

fn eku_oid(name: &str) -> &str {
    match name {
        "server_auth" => "1.3.6.1.5.5.7.3.1",
        "client_auth" => "1.3.6.1.5.5.7.3.2",
        "code_signing" => "1.3.6.1.5.5.7.3.3",
        "email_protection" => "1.3.6.1.5.5.7.3.4",
        "time_stamping" => "1.3.6.1.5.5.7.3.8",
        "ocsp_signing" => "1.3.6.1.5.5.7.3.9",
        other => other,
    }
}

fn extension(oid: &str, critical: bool, value: Vec<u8>) -> Result<Vec<u8>, CertError> {
    let mut parts = vec![der::oid(oid).ok_or_else(|| CertError::BadOid(oid.to_owned()))?];
    if critical {
        parts.push(der::boolean(true));
    }
    parts.push(der::octets(&value));
    Ok(der::seq(&parts))
}

fn encode_extension(
    e: &CertExtension,
    ski: &[u8],
    issuer: Option<&Issuer<'_>>,
    issuer_name: &[u8],
    own_serial: &[u8],
    not_before: i64,
    env: &dyn Env,
) -> Result<Vec<u8>, CertError> {
    match e {
        CertExtension::BasicConstraints {
            critical,
            ca,
            explicit_false,
            path_len,
        } => {
            let mut parts = Vec::new();
            if *ca || *explicit_false {
                parts.push(der::boolean(*ca));
            }
            if let Some(p) = path_len {
                parts.push(der::small_uint(u64::from(*p)));
            }
            extension("2.5.29.19", *critical, der::seq(&parts))
        }
        CertExtension::KeyUsage { critical, usages } => {
            let mut bits = [0u8; 2];
            let mut highest = 0usize;
            for u in usages {
                let i = u.index();
                let (byte, bit) = (i / 8, 7usize.saturating_sub(i % 8));
                if let Some(b) = bits.get_mut(byte) {
                    *b |= 1u8 << bit;
                }
                highest = highest.max(i.saturating_add(1));
            }
            let nbytes = highest.div_ceil(8).max(1);
            let unused =
                u8::try_from(nbytes.saturating_mul(8).saturating_sub(highest)).unwrap_or(0);
            extension(
                "2.5.29.15",
                *critical,
                der::bits(unused, bits.get(..nbytes).unwrap_or(&[])),
            )
        }
        CertExtension::ExtendedKeyUsage { critical, purposes } => {
            let oids = purposes
                .iter()
                .map(|p| der::oid(eku_oid(p)).ok_or_else(|| CertError::BadOid(p.clone())))
                .collect::<Result<Vec<_>, _>>()?;
            extension("2.5.29.37", *critical, der::seq(&oids))
        }
        CertExtension::SubjectAltName { critical, names } => {
            let mut parts = Vec::new();
            for n in names {
                parts.push(match n {
                    GeneralName::Dns(d) => der::tlv(0x82, d.as_bytes()),
                    GeneralName::Email(m) => der::tlv(0x81, m.as_bytes()),
                    GeneralName::Uri(u) => der::tlv(0x86, u.as_bytes()),
                    GeneralName::Ip(ip) => {
                        let addr: std::net::IpAddr =
                            ip.parse().map_err(|_| CertError::BadIp(ip.clone()))?;
                        match addr {
                            std::net::IpAddr::V4(a) => der::tlv(0x87, &a.octets()),
                            std::net::IpAddr::V6(a) => der::tlv(0x87, &a.octets()),
                        }
                    }
                });
            }
            extension("2.5.29.17", *critical, der::seq(&parts))
        }
        CertExtension::SubjectKeyIdentifier { .. } => {
            extension("2.5.29.14", false, der::octets(ski))
        }
        CertExtension::AuthorityKeyIdentifier {
            key_id,
            issuer_and_serial,
        } => {
            // Self-signed: the authority is the subject itself.
            let (kid, serial) = match issuer {
                Some(i) => (i.key_id.clone(), i.serial.clone()),
                None => (ski.to_vec(), own_serial.to_vec()),
            };
            let mut parts = Vec::new();
            if *key_id {
                parts.push(der::tlv(0x80, &kid));
            }
            if *issuer_and_serial {
                let name = issuer
                    .map(|i| i.its_issuer.clone())
                    .unwrap_or_else(|| issuer_name.to_vec());
                parts.push(der::tlv(0xa1, &der::tlv(0xa4, &name)));
                parts.push(der::tlv(0x82, &serial));
            }
            extension("2.5.29.35", false, der::seq(&parts))
        }
        CertExtension::SctList { critical, scts } => {
            let list = sct_list(scts, not_before, env)?;
            extension("1.3.6.1.4.1.11129.2.4.2", *critical, der::octets(&list))
        }
        CertExtension::Raw {
            oid,
            critical,
            value_hex,
        } => {
            let v =
                crate::hexser::decode(value_hex).map_err(|_| CertError::BadHex("raw extension"))?;
            extension(oid, *critical, v)
        }
    }
}

/// PEM encoding of DER data (`label` such as `CERTIFICATE` or `PRIVATE KEY`).
pub fn to_pem(label: &str, der: &[u8]) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(&String::from_utf8_lossy(chunk));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}
