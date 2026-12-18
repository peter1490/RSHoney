//! Certificate shape: the structure of a certificate, without its per-installation values,
//! so a decoy's certificate can be compared with a reference's.

use serde::{Deserialize, Serialize};

use super::der::{Class, DerReader, Tlv, oid_to_string, string_type_name, string_value, tag};
use crate::FingerprintError;
use crate::fingerprint::{Fingerprint, FingerprintKind};
use crate::hashing::sha256_hex;

/// Algorithm identifier parameters, by form.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "form", content = "value", rename_all = "snake_case")]
pub enum AlgorithmParams {
    /// No parameters field.
    Absent,
    /// Explicit NULL.
    Null,
    /// An OID (for example a named curve).
    Oid(String),
    /// Anything else: tag octet and SHA-256 prefix of the encoding.
    Other(String),
}

impl AlgorithmParams {
    fn canonical(&self) -> String {
        match self {
            Self::Absent => "absent".into(),
            Self::Null => "NULL".into(),
            Self::Oid(o) => format!("OID:{o}"),
            Self::Other(s) => format!("other:{s}"),
        }
    }
}

/// An AlgorithmIdentifier's shape.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlgorithmShape {
    /// Algorithm OID, dotted.
    pub oid: String,
    /// Parameters form.
    pub params: AlgorithmParams,
}

impl AlgorithmShape {
    fn canonical(&self) -> String {
        format!("{}({})", self.oid, self.params.canonical())
    }
}

/// One attribute of a distinguished name: type and string encoding (value kept aside).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttributeShape {
    /// Attribute type OID, dotted (2.5.4.3 = CN…).
    pub oid: String,
    /// ASN.1 string type of the value (`PrintableString`, `UTF8String`…).
    pub encoding: String,
}

/// A distinguished name: RDNs in order, each a set of attributes in encoded order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NameShape {
    /// Relative distinguished names.
    pub rdns: Vec<Vec<AttributeShape>>,
}

impl NameShape {
    fn canonical(&self) -> String {
        self.rdns
            .iter()
            .map(|rdn| {
                let inner: Vec<String> = rdn
                    .iter()
                    .map(|a| format!("{}:{}", a.oid, a.encoding))
                    .collect();
                format!("[{}]", inner.join("+"))
            })
            .collect()
    }
}

/// Validity encoding and span.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidityShape {
    /// `UTCTime` or `GeneralizedTime` (or another tag name if malformed).
    pub not_before_encoding: String,
    /// Same for notAfter.
    pub not_after_encoding: String,
    /// notAfter − notBefore in seconds, when both parse.
    pub span_seconds: Option<i64>,
}

/// Public key shape.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyShape {
    /// `rsa`, `rsa-pss`, `ec`, `ed25519`, `ed448`, `x25519`, `x448`, `dsa` or `other`.
    pub key_type: String,
    /// Key size in bits, when known.
    pub bits: Option<u32>,
    /// SubjectPublicKeyInfo algorithm.
    pub algorithm: AlgorithmShape,
}

/// One extension's shape.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtensionShape {
    /// Extension OID, dotted.
    pub oid: String,
    /// Critical flag.
    pub critical: bool,
    /// The critical field was encoded although FALSE (a DER violation some products emit).
    pub critical_encoded_false: bool,
    /// Value shape for well-known extensions (basicConstraints, keyUsage, extKeyUsage,
    /// subjectAltName, certificatePolicies, authority and subject information access, CRL
    /// distribution points); empty otherwise.
    pub value_shape: String,
}

/// The structure of a certificate. Excludes per-installation values (names, serial value,
/// dates, key material); those are in [`CertificateValues`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertificateShape {
    /// Version number (1–3) and whether the `[0]` version field was present.
    pub version: u8,
    /// Whether `[0] version` was encoded.
    pub version_encoded: bool,
    /// Serial number length in octets as encoded.
    pub serial_len: usize,
    /// The serial starts with a 0x00 sign-padding octet. Informational, not hashed: random
    /// serials get this padding whenever their top bit is set, so it varies between
    /// certificates from the same generator. The canonical form uses
    /// [`CertificateShape::serial_nominal_len`].
    pub serial_leading_zero: bool,
    /// The serial is negative (high bit set without padding).
    pub serial_negative: bool,
    /// Signature algorithm inside tbsCertificate.
    pub tbs_signature: AlgorithmShape,
    /// Issuer name shape.
    pub issuer: NameShape,
    /// Validity shape.
    pub validity: ValidityShape,
    /// Subject name shape.
    pub subject: NameShape,
    /// Public key shape.
    pub key: KeyShape,
    /// issuerUniqueID present.
    pub issuer_unique_id: bool,
    /// subjectUniqueID present.
    pub subject_unique_id: bool,
    /// Extensions in encoded order.
    pub extensions: Vec<ExtensionShape>,
    /// Outer signature algorithm.
    pub signature: AlgorithmShape,
    /// Signature length in octets (BIT STRING content minus the unused-bits octet). `None`
    /// for algorithms whose DER signature encoding varies with the signature value (ECDSA,
    /// DSA, SM2: `SEQUENCE { r INTEGER, s INTEGER }` is 70–72 octets for P-256), so that two
    /// certificates from the same issuer setup keep the same shape.
    pub signature_len: Option<usize>,
    /// Issuer and subject are byte-identical.
    pub self_issued: bool,
    /// Structural oddities.
    pub anomalies: Vec<String>,
}

/// Per-installation values, reported alongside the shape but not part of it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct CertificateValues {
    /// Serial number, hex.
    pub serial_hex: String,
    /// Issuer attributes `(oid, value)` in order.
    pub issuer: Vec<(String, String)>,
    /// Subject attributes `(oid, value)` in order.
    pub subject: Vec<(String, String)>,
    /// notBefore as encoded.
    pub not_before: String,
    /// notAfter as encoded.
    pub not_after: String,
    /// subjectAltName entries as `kind:value`.
    pub subject_alt_names: Vec<String>,
    /// certificatePolicies qualifiers as `policy-oid/cps:value` or
    /// `policy-oid/unotice:explicit-text`.
    #[serde(default)]
    pub policy_qualifiers: Vec<String>,
    /// authorityInfoAccess entries as `method:kind:value` (`ocsp:uri:http://…`).
    #[serde(default)]
    pub authority_info_access: Vec<String>,
    /// subjectInfoAccess entries, same form.
    #[serde(default)]
    pub subject_info_access: Vec<String>,
    /// CRL distribution point names as `kind:value`.
    #[serde(default)]
    pub crl_distribution_points: Vec<String>,
    /// SHA-256 of the whole DER certificate, hex.
    pub sha256: String,
}

/// A difference found by [`compare_shapes`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShapeDifference {
    /// Canonical field name.
    pub field: String,
    /// Value on the reference.
    pub reference: Option<String>,
    /// Value on the candidate.
    pub candidate: Option<String>,
}

/// A parsed certificate: shape plus values, plus the raw parts needed by JA4X.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedCertificate {
    /// The shape.
    pub shape: CertificateShape,
    /// The values.
    pub values: CertificateValues,
    /// Issuer attribute-type OIDs as DER content octets, in order (for JA4X).
    pub issuer_oid_octets: Vec<Vec<u8>>,
    /// Subject attribute-type OIDs as DER content octets, in order.
    pub subject_oid_octets: Vec<Vec<u8>>,
    /// Extension OIDs as DER content octets, in order.
    pub extension_oid_octets: Vec<Vec<u8>>,
}

fn algorithm(t: &Tlv<'_>) -> Result<AlgorithmShape, FingerprintError> {
    if !t.is_universal(tag::SEQUENCE) {
        return Err(FingerprintError::Malformed(
            "AlgorithmIdentifier is not a SEQUENCE".into(),
        ));
    }
    let mut r = DerReader::new(t.content);
    let oid = r.expect(tag::OID, "algorithm OID")?;
    let params = if r.is_empty() {
        AlgorithmParams::Absent
    } else {
        let p = r.read()?;
        if p.is_universal(tag::NULL) {
            AlgorithmParams::Null
        } else if p.is_universal(tag::OID) {
            AlgorithmParams::Oid(oid_to_string(p.content))
        } else {
            let h = sha256_hex(p.raw);
            AlgorithmParams::Other(format!(
                "{:#04x}/{}",
                p.first_octet,
                h.get(..16).unwrap_or(&h)
            ))
        }
    };
    Ok(AlgorithmShape {
        oid: oid_to_string(oid.content),
        params,
    })
}

struct NameParts {
    shape: NameShape,
    values: Vec<(String, String)>,
    oid_octets: Vec<Vec<u8>>,
}

fn name(t: &Tlv<'_>) -> Result<NameParts, FingerprintError> {
    if !t.is_universal(tag::SEQUENCE) {
        return Err(FingerprintError::Malformed("Name is not a SEQUENCE".into()));
    }
    let mut out = NameParts {
        shape: NameShape { rdns: Vec::new() },
        values: Vec::new(),
        oid_octets: Vec::new(),
    };
    let mut r = DerReader::new(t.content);
    while !r.is_empty() {
        let set = r.read()?;
        if !set.is_universal(tag::SET) {
            return Err(FingerprintError::Malformed("RDN is not a SET".into()));
        }
        let mut rdn = Vec::new();
        let mut sr = DerReader::new(set.content);
        while !sr.is_empty() {
            let atv = sr.expect(tag::SEQUENCE, "AttributeTypeAndValue")?;
            let mut ar = DerReader::new(atv.content);
            let oid = ar.expect(tag::OID, "attribute type")?;
            let value = ar.read()?;
            let oid_s = oid_to_string(oid.content);
            rdn.push(AttributeShape {
                oid: oid_s.clone(),
                encoding: string_type_name(&value),
            });
            out.values.push((oid_s, string_value(&value)));
            out.oid_octets.push(oid.content.to_vec());
        }
        out.shape.rdns.push(rdn);
    }
    Ok(out)
}

/// Parses `UTCTime` / `GeneralizedTime` to Unix seconds.
fn parse_time(t: &Tlv<'_>) -> Option<i64> {
    let s = std::str::from_utf8(t.content).ok()?;
    let s = s.strip_suffix('Z')?;
    let (year, rest) = if t.is_universal(tag::UTC_TIME) {
        let yy: i64 = s.get(0..2)?.parse().ok()?;
        (if yy < 50 { 2000 + yy } else { 1900 + yy }, s.get(2..)?)
    } else if t.is_universal(tag::GENERALIZED_TIME) {
        (s.get(0..4)?.parse().ok()?, s.get(4..)?)
    } else {
        return None;
    };
    // Drop fractional seconds (GeneralizedTime) if any.
    let rest = rest.split('.').next()?;
    if !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let num = |a: usize, b: usize| -> Option<i64> { rest.get(a..b)?.parse().ok() };
    let month = num(0, 2)?;
    let day = num(2, 4)?;
    let hour = num(4, 6)?;
    let minute = num(6, 8)?;
    let second = if rest.len() >= 10 { num(8, 10)? } else { 0 };
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    // Days from civil (H. Hinnant), all values small.
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + hour * 3_600 + minute * 60 + second)
}

fn time_encoding(t: &Tlv<'_>) -> String {
    if t.is_universal(tag::UTC_TIME) {
        "UTCTime".into()
    } else if t.is_universal(tag::GENERALIZED_TIME) {
        "GeneralizedTime".into()
    } else {
        format!("tag{:#04x}", t.first_octet)
    }
}

/// Bit length of a big-endian unsigned integer (leading zero octets ignored).
fn bit_len(bytes: &[u8]) -> u32 {
    let mut iter = bytes.iter().skip_while(|b| **b == 0);
    let Some(first) = iter.next() else {
        return 0;
    };
    let rest = u32::try_from(iter.count()).unwrap_or(u32::MAX / 16);
    rest.saturating_mul(8)
        .saturating_add(8 - first.leading_zeros())
}

fn curve_bits(oid: &str) -> Option<u32> {
    Some(match oid {
        "1.2.840.10045.3.1.1" => 192,
        "1.3.132.0.33" => 224,
        "1.2.840.10045.3.1.7" | "1.3.132.0.10" | "1.3.36.3.3.2.8.1.1.7" => 256,
        "1.3.132.0.34" | "1.3.36.3.3.2.8.1.1.11" => 384,
        "1.3.36.3.3.2.8.1.1.13" => 512,
        "1.3.132.0.35" => 521,
        _ => return None,
    })
}

fn key_shape(spki: &Tlv<'_>) -> Result<KeyShape, FingerprintError> {
    let mut r = DerReader::new(spki.content);
    let alg = algorithm(&r.read()?)?;
    let bits_tlv = r.expect(tag::BIT_STRING, "subjectPublicKey")?;
    let key = bits_tlv.content.get(1..).unwrap_or(&[]);
    let (key_type, bits) = match alg.oid.as_str() {
        "1.2.840.113549.1.1.1" | "1.2.840.113549.1.1.10" => {
            let kt = if alg.oid.ends_with(".10") {
                "rsa-pss"
            } else {
                "rsa"
            };
            let bits = DerReader::new(key)
                .expect(tag::SEQUENCE, "RSAPublicKey")
                .and_then(|seq| DerReader::new(seq.content).expect(tag::INTEGER, "modulus"))
                .map(|n| bit_len(n.content))
                .ok();
            (kt, bits)
        }
        "1.2.840.10045.2.1" => {
            let from_curve = match &alg.params {
                AlgorithmParams::Oid(c) => curve_bits(c),
                _ => None,
            };
            let from_point = match key.first() {
                Some(4) => u32::try_from(key.len().saturating_sub(1) / 2)
                    .ok()
                    .map(|n| n.saturating_mul(8)),
                _ => None,
            };
            ("ec", from_curve.or(from_point))
        }
        "1.3.101.112" => ("ed25519", Some(256)),
        "1.3.101.113" => ("ed448", Some(456)),
        "1.3.101.110" => ("x25519", Some(256)),
        "1.3.101.111" => ("x448", Some(448)),
        "1.2.840.10040.4.1" => {
            let bits = match &alg.params {
                AlgorithmParams::Other(_) => {
                    // Re-read the parameters: SEQUENCE { p, q, g }.
                    let mut ar = DerReader::new(spki.content);
                    ar.read()
                        .ok()
                        .and_then(|a| {
                            let mut inner = DerReader::new(a.content);
                            let _oid = inner.read().ok()?;
                            let params = inner.read().ok()?;
                            DerReader::new(params.content)
                                .expect(tag::INTEGER, "p")
                                .ok()
                        })
                        .map(|p| bit_len(p.content))
                }
                _ => None,
            };
            ("dsa", bits)
        }
        _ => ("other", None),
    };
    Ok(KeyShape {
        key_type: key_type.into(),
        bits,
        algorithm: alg,
    })
}

const GENERAL_NAME_KINDS: [&str; 9] = [
    "other", "email", "dns", "x400", "dirname", "edi", "uri", "ip", "rid",
];

fn general_name_value(t: &Tlv<'_>) -> String {
    match t.number {
        1 | 2 | 6 => String::from_utf8_lossy(t.content).into_owned(),
        7 => match t.content.len() {
            4 => t
                .content
                .iter()
                .map(u8::to_string)
                .collect::<Vec<_>>()
                .join("."),
            16 => <[u8; 16]>::try_from(t.content)
                .map(|a| std::net::Ipv6Addr::from(a).to_string())
                .unwrap_or_else(|_| hex::encode(t.content)),
            _ => hex::encode(t.content),
        },
        _ => hex::encode(t.content),
    }
}

/// Values collected from extensions while shaping them.
#[derive(Default)]
struct ExtValues {
    sans: Vec<String>,
    policy_qualifiers: Vec<String>,
    aia: Vec<String>,
    sia: Vec<String>,
    crl_dps: Vec<String>,
}

/// Values kept per list (a hostile certificate may carry thousands).
const MAX_VALUES: usize = 256;

fn keep(list: &mut Vec<String>, v: String) {
    if list.len() < MAX_VALUES {
        list.push(v);
    }
}

fn general_name_kind(t: &Tlv<'_>) -> &'static str {
    if t.class == Class::Context {
        usize::try_from(t.number)
            .ok()
            .and_then(|n| GENERAL_NAME_KINDS.get(n))
            .copied()
            .unwrap_or("unknown")
    } else {
        "unknown"
    }
}

/// Short name of a qualifier or access-method OID.
fn pkix_name(oid: &str) -> String {
    match oid {
        "1.3.6.1.5.5.7.2.1" => "cps".into(),
        "1.3.6.1.5.5.7.2.2" => "unotice".into(),
        "1.3.6.1.5.5.7.48.1" => "ocsp".into(),
        "1.3.6.1.5.5.7.48.2" => "ca_issuers".into(),
        "1.3.6.1.5.5.7.48.3" => "time_stamping".into(),
        "1.3.6.1.5.5.7.48.5" => "ca_repository".into(),
        other => other.to_owned(),
    }
}

/// certificatePolicies (RFC 5280 §4.2.1.4): `policies=oid{qualifier,…};oid`.
fn policies_shape(value: &[u8], out: &mut ExtValues) -> Option<String> {
    let seq = DerReader::new(value)
        .expect(tag::SEQUENCE, "policies")
        .ok()?;
    let mut r = DerReader::new(seq.content);
    let mut items = Vec::new();
    while !r.is_empty() {
        let info = r.expect(tag::SEQUENCE, "PolicyInformation").ok()?;
        let mut ir = DerReader::new(info.content);
        let policy = oid_to_string(ir.expect(tag::OID, "policyIdentifier").ok()?.content);
        let mut quals = Vec::new();
        if !ir.is_empty() {
            let qs = ir.expect(tag::SEQUENCE, "policyQualifiers").ok()?;
            let mut qr = DerReader::new(qs.content);
            while !qr.is_empty() {
                let q = qr.expect(tag::SEQUENCE, "PolicyQualifierInfo").ok()?;
                let mut qq = DerReader::new(q.content);
                let qid = pkix_name(&oid_to_string(
                    qq.expect(tag::OID, "qualifierId").ok()?.content,
                ));
                let shape = match (qid.as_str(), qq.read().ok()) {
                    ("cps", Some(v)) => {
                        keep(
                            &mut out.policy_qualifiers,
                            format!("{policy}/cps:{}", string_value(&v)),
                        );
                        format!("cps:{}", string_type_name(&v))
                    }
                    ("unotice", Some(v)) => {
                        // UserNotice ::= SEQUENCE { noticeRef NoticeReference OPTIONAL,
                        // explicitText DisplayText OPTIONAL }
                        let mut ur = DerReader::new(v.content);
                        let mut notice_ref = false;
                        let mut text = "absent".to_owned();
                        while !ur.is_empty() {
                            let t = ur.read().ok()?;
                            if t.is_universal(tag::SEQUENCE) {
                                notice_ref = true;
                            } else {
                                text = string_type_name(&t);
                                keep(
                                    &mut out.policy_qualifiers,
                                    format!("{policy}/unotice:{}", string_value(&t)),
                                );
                            }
                        }
                        format!("unotice(ref={notice_ref},text={text})")
                    }
                    (other, Some(v)) => format!("{other}:{}", string_type_name(&v)),
                    (other, None) => format!("{other}:absent"),
                };
                quals.push(shape);
            }
        }
        if quals.is_empty() {
            items.push(policy);
        } else {
            items.push(format!("{policy}{{{}}}", quals.join(",")));
        }
    }
    Some(format!("policies={}", items.join(";")))
}

/// authorityInfoAccess / subjectInfoAccess (RFC 5280 §4.2.2): `access=method:kind,…`.
fn access_shape(value: &[u8], values: &mut Vec<String>) -> Option<String> {
    let seq = DerReader::new(value).expect(tag::SEQUENCE, "access").ok()?;
    let mut r = DerReader::new(seq.content);
    let mut items = Vec::new();
    while !r.is_empty() {
        let ad = r.expect(tag::SEQUENCE, "AccessDescription").ok()?;
        let mut ar = DerReader::new(ad.content);
        let method = pkix_name(&oid_to_string(
            ar.expect(tag::OID, "accessMethod").ok()?.content,
        ));
        let loc = ar.read().ok()?;
        let kind = general_name_kind(&loc);
        keep(
            values,
            format!("{method}:{kind}:{}", general_name_value(&loc)),
        );
        items.push(format!("{method}:{kind}"));
    }
    Some(format!("access={}", items.join(",")))
}

/// cRLDistributionPoints (RFC 5280 §4.2.1.13): `dps=[name;reasons;issuer],…`.
fn crl_dp_shape(value: &[u8], out: &mut ExtValues) -> Option<String> {
    let seq = DerReader::new(value)
        .expect(tag::SEQUENCE, "crlDistributionPoints")
        .ok()?;
    let mut r = DerReader::new(seq.content);
    let mut items = Vec::new();
    while !r.is_empty() {
        let dp = r.expect(tag::SEQUENCE, "DistributionPoint").ok()?;
        let mut dr = DerReader::new(dp.content);
        let mut name = "absent".to_owned();
        let mut reasons = "absent".to_owned();
        let mut issuer = "absent".to_owned();
        while !dr.is_empty() {
            let t = dr.read().ok()?;
            if t.class != Class::Context {
                return None;
            }
            match t.number {
                0 => {
                    // DistributionPointName: fullName [0] GeneralNames | [1] RDN.
                    let n = DerReader::new(t.content).read().ok()?;
                    name = match (n.class, n.number) {
                        (Class::Context, 0) => {
                            let mut gr = DerReader::new(n.content);
                            let mut kinds = Vec::new();
                            while !gr.is_empty() {
                                let g = gr.read().ok()?;
                                let kind = general_name_kind(&g);
                                keep(
                                    &mut out.crl_dps,
                                    format!("{kind}:{}", general_name_value(&g)),
                                );
                                kinds.push(kind);
                            }
                            format!("full:{}", kinds.join("+"))
                        }
                        (Class::Context, 1) => "relative".into(),
                        _ => "unknown".into(),
                    };
                }
                1 => reasons = hex::encode(t.content),
                2 => {
                    let mut gr = DerReader::new(t.content);
                    let mut kinds = Vec::new();
                    while !gr.is_empty() {
                        kinds.push(general_name_kind(&gr.read().ok()?));
                    }
                    issuer = kinds.join("+");
                }
                _ => return None,
            }
        }
        items.push(format!("[{name};reasons={reasons};issuer={issuer}]"));
    }
    Some(format!("dps={}", items.join(",")))
}

/// Value shape of well-known extensions; also collects their per-installation values.
fn extension_value_shape(oid: &str, value: &[u8], vals: &mut ExtValues) -> String {
    let mut parse = || -> Option<String> {
        match oid {
            // certificatePolicies
            "2.5.29.32" => policies_shape(value, vals),
            // authorityInfoAccess
            "1.3.6.1.5.5.7.1.1" => access_shape(value, &mut vals.aia),
            // subjectInfoAccess
            "1.3.6.1.5.5.7.1.11" => access_shape(value, &mut vals.sia),
            // cRLDistributionPoints
            "2.5.29.31" => crl_dp_shape(value, vals),
            // basicConstraints
            "2.5.29.19" => {
                let seq = DerReader::new(value).expect(tag::SEQUENCE, "bc").ok()?;
                let mut r = DerReader::new(seq.content);
                let mut ca = "absent".to_owned();
                let mut pathlen = "absent".to_owned();
                while !r.is_empty() {
                    let t = r.read().ok()?;
                    if t.is_universal(tag::BOOLEAN) {
                        ca = if t.content.first().copied().unwrap_or(0) != 0 {
                            "true".into()
                        } else {
                            "false".into()
                        };
                    } else if t.is_universal(tag::INTEGER) {
                        pathlen = hex::encode(t.content);
                    }
                }
                Some(format!("ca={ca},pathlen={pathlen}"))
            }
            // keyUsage
            "2.5.29.15" => {
                let bits = DerReader::new(value).expect(tag::BIT_STRING, "ku").ok()?;
                Some(format!("bits={}", hex::encode(bits.content)))
            }
            // extKeyUsage
            "2.5.29.37" => {
                let seq = DerReader::new(value).expect(tag::SEQUENCE, "eku").ok()?;
                let mut r = DerReader::new(seq.content);
                let mut oids = Vec::new();
                while !r.is_empty() {
                    let t = r.read().ok()?;
                    oids.push(oid_to_string(t.content));
                }
                Some(format!("eku={}", oids.join(",")))
            }
            // subjectAltName
            "2.5.29.17" => {
                let seq = DerReader::new(value).expect(tag::SEQUENCE, "san").ok()?;
                let mut r = DerReader::new(seq.content);
                let mut kinds = Vec::new();
                while !r.is_empty() {
                    let t = r.read().ok()?;
                    let kind = if t.class == Class::Context {
                        usize::try_from(t.number)
                            .ok()
                            .and_then(|n| GENERAL_NAME_KINDS.get(n))
                            .copied()
                            .unwrap_or("unknown")
                    } else {
                        "unknown"
                    };
                    kinds.push(kind);
                    keep(&mut vals.sans, format!("{kind}:{}", general_name_value(&t)));
                }
                Some(format!("names={}", kinds.join(",")))
            }
            _ => Some(String::new()),
        }
    };
    parse().unwrap_or_else(|| "unparsed".into())
}

/// Signature algorithms whose signature value is a DER `SEQUENCE { r, s }` of variable length.
fn variable_length_signature(oid: &str) -> bool {
    // ecdsa-with-SHA1 / -SHA2 (1.2.840.10045.4.*), dsa-with-SHA1 (1.2.840.10040.4.3), SM2
    // (1.2.156.10197.1.501), NIST dsa-with-sha2/sha3 and ecdsa-with-sha3 (…3.4.3.1–12).
    if oid.starts_with("1.2.840.10045.4.")
        || oid == "1.2.840.10040.4.3"
        || oid == "1.2.156.10197.1.501"
    {
        return true;
    }
    oid.strip_prefix("2.16.840.1.101.3.4.3.")
        .and_then(|n| n.parse::<u32>().ok())
        .is_some_and(|n| (1..=12).contains(&n))
}

/// The `signature_len` shape field; records an anomaly when an ECDSA/DSA signature value is
/// not `SEQUENCE { INTEGER, INTEGER }`.
fn signature_length_shape(oid: &str, bits: &[u8], anomalies: &mut Vec<String>) -> Option<usize> {
    let value = bits.get(1..).unwrap_or(&[]);
    if !variable_length_signature(oid) {
        return Some(value.len());
    }
    let well_formed = DerReader::new(value)
        .expect(tag::SEQUENCE, "Dss-Sig-Value")
        .ok()
        .is_some_and(|seq| {
            let mut r = DerReader::new(seq.content);
            r.expect(tag::INTEGER, "r").is_ok()
                && r.expect(tag::INTEGER, "s").is_ok()
                && r.is_empty()
        });
    if !well_formed || bits.first().copied() != Some(0) {
        anomalies.push("signature value is not a DER SEQUENCE { INTEGER, INTEGER }".into());
    }
    None
}

/// Parses a DER certificate into shape and values.
pub fn parse_certificate(der: &[u8]) -> Result<ParsedCertificate, FingerprintError> {
    let mut anomalies = Vec::new();
    let mut top = DerReader::new(der);
    let cert = top.expect(tag::SEQUENCE, "Certificate")?;
    if !top.is_empty() {
        anomalies.push(format!("{} bytes after the certificate", top.remaining()));
    }
    let mut cr = DerReader::new(cert.content);
    let tbs = cr.expect(tag::SEQUENCE, "tbsCertificate")?;
    let outer_sig = algorithm(&cr.read()?)?;
    let sig_bits = cr.expect(tag::BIT_STRING, "signatureValue")?;
    if !cr.is_empty() {
        anomalies.push("extra fields after signatureValue".into());
    }

    let mut tr = DerReader::new(tbs.content);
    let mut version = 1u8;
    let mut version_encoded = false;
    if let Ok(t) = tr.peek()
        && t.is(Class::Context, true, 0)
    {
        let t = tr.read()?;
        version_encoded = true;
        let v = DerReader::new(t.content).expect(tag::INTEGER, "version")?;
        version = match v.content {
            [n] => n.saturating_add(1),
            _ => {
                anomalies.push("unusual version encoding".into());
                0
            }
        };
        if version == 1 {
            anomalies.push("v1 version encoded explicitly".into());
        }
    }
    let serial = tr.expect(tag::INTEGER, "serialNumber")?;
    let tbs_sig = algorithm(&tr.read()?)?;
    let issuer_tlv = tr.read()?;
    let issuer = name(&issuer_tlv)?;
    let validity = tr.expect(tag::SEQUENCE, "validity")?;
    let mut vr = DerReader::new(validity.content);
    let nb = vr.read()?;
    let na = vr.read()?;
    let subject_tlv = tr.read()?;
    let subject = name(&subject_tlv)?;
    let spki = tr.expect(tag::SEQUENCE, "subjectPublicKeyInfo")?;
    let key = key_shape(&spki)?;

    let mut issuer_unique_id = false;
    let mut subject_unique_id = false;
    let mut extensions = Vec::new();
    let mut extension_oid_octets = Vec::new();
    let mut ext_values = ExtValues::default();
    while !tr.is_empty() {
        let t = tr.read()?;
        match (t.class, t.number) {
            (Class::Context, 1) => issuer_unique_id = true,
            (Class::Context, 2) => subject_unique_id = true,
            (Class::Context, 3) => {
                let seq = DerReader::new(t.content).expect(tag::SEQUENCE, "Extensions")?;
                let mut er = DerReader::new(seq.content);
                while !er.is_empty() {
                    let ext = er.expect(tag::SEQUENCE, "Extension")?;
                    let mut xr = DerReader::new(ext.content);
                    let oid = xr.expect(tag::OID, "extnID")?;
                    let mut critical = false;
                    let mut critical_encoded_false = false;
                    let mut next = xr.read()?;
                    if next.is_universal(tag::BOOLEAN) {
                        critical = next.content.first().copied().unwrap_or(0) != 0;
                        critical_encoded_false = !critical;
                        next = xr.read()?;
                    }
                    if !next.is_universal(tag::OCTET_STRING) {
                        anomalies.push("extension value is not an OCTET STRING".into());
                    }
                    let oid_s = oid_to_string(oid.content);
                    let value_shape = extension_value_shape(&oid_s, next.content, &mut ext_values);
                    extensions.push(ExtensionShape {
                        oid: oid_s,
                        critical,
                        critical_encoded_false,
                        value_shape,
                    });
                    extension_oid_octets.push(oid.content.to_vec());
                }
            }
            _ => anomalies.push(format!(
                "unexpected tbsCertificate field {:#04x}",
                t.first_octet
            )),
        }
    }

    let signature_len = signature_length_shape(&outer_sig.oid, sig_bits.content, &mut anomalies);
    let serial_bytes = serial.content;
    let not_before = parse_time(&nb);
    let not_after = parse_time(&na);
    let shape = CertificateShape {
        version,
        version_encoded,
        serial_len: serial_bytes.len(),
        serial_leading_zero: matches!(serial_bytes, [0, next, ..] if next & 0x80 != 0),
        serial_negative: serial_bytes.first().is_some_and(|b| b & 0x80 != 0),
        tbs_signature: tbs_sig,
        issuer: issuer.shape,
        validity: ValidityShape {
            not_before_encoding: time_encoding(&nb),
            not_after_encoding: time_encoding(&na),
            span_seconds: match (not_before, not_after) {
                (Some(b), Some(a)) => a.checked_sub(b),
                _ => None,
            },
        },
        subject: subject.shape,
        key,
        issuer_unique_id,
        subject_unique_id,
        extensions,
        signature: outer_sig,
        signature_len,
        self_issued: issuer_tlv.raw == subject_tlv.raw,
        anomalies,
    };
    let values = CertificateValues {
        serial_hex: hex::encode(serial_bytes),
        issuer: issuer.values,
        subject: subject.values,
        not_before: String::from_utf8_lossy(nb.content).into_owned(),
        not_after: String::from_utf8_lossy(na.content).into_owned(),
        subject_alt_names: ext_values.sans,
        policy_qualifiers: ext_values.policy_qualifiers,
        authority_info_access: ext_values.aia,
        subject_info_access: ext_values.sia,
        crl_distribution_points: ext_values.crl_dps,
        sha256: sha256_hex(der),
    };
    Ok(ParsedCertificate {
        shape,
        values,
        issuer_oid_octets: issuer.oid_octets,
        subject_oid_octets: subject.oid_octets,
        extension_oid_octets,
    })
}

impl CertificateShape {
    /// Serial length without the sign-padding octet: the generator's nominal size (a random
    /// serial whose top octet happens to be zero is still one octet shorter).
    pub fn serial_nominal_len(&self) -> usize {
        if self.serial_leading_zero {
            self.serial_len.saturating_sub(1)
        } else {
            self.serial_len
        }
    }

    /// Canonical `field=value` lines, in a fixed order. This is the hash pre-image.
    pub fn canonical_lines(&self) -> Vec<(String, String)> {
        let b = |v: bool| if v { "1" } else { "0" };
        let ext: Vec<String> = self
            .extensions
            .iter()
            .map(|e| {
                let mut s = e.oid.clone();
                if e.critical {
                    s.push('!');
                }
                if e.critical_encoded_false {
                    s.push('?');
                }
                if !e.value_shape.is_empty() {
                    s.push_str(&format!("({})", e.value_shape));
                }
                s
            })
            .collect();
        vec![
            (
                "version".into(),
                format!(
                    "v{}{}",
                    self.version,
                    if self.version_encoded {
                        ""
                    } else {
                        "(implicit)"
                    }
                ),
            ),
            (
                "serial".into(),
                format!(
                    "len:{},neg:{}",
                    self.serial_nominal_len(),
                    b(self.serial_negative)
                ),
            ),
            ("tbs_signature".into(), self.tbs_signature.canonical()),
            ("issuer".into(), self.issuer.canonical()),
            (
                "validity".into(),
                format!(
                    "{}/{}/{}",
                    self.validity.not_before_encoding,
                    self.validity.not_after_encoding,
                    self.validity
                        .span_seconds
                        .map_or_else(|| "?".to_owned(), |s| s.to_string())
                ),
            ),
            ("subject".into(), self.subject.canonical()),
            (
                "key".into(),
                format!(
                    "{}:{}:{}",
                    self.key.key_type,
                    self.key
                        .bits
                        .map_or_else(|| "?".to_owned(), |b| b.to_string()),
                    self.key.algorithm.canonical()
                ),
            ),
            (
                "unique_ids".into(),
                format!(
                    "issuer:{},subject:{}",
                    b(self.issuer_unique_id),
                    b(self.subject_unique_id)
                ),
            ),
            ("extensions".into(), ext.join(",")),
            ("signature".into(), self.signature.canonical()),
            (
                "signature_len".into(),
                self.signature_len
                    .map_or_else(|| "var".to_owned(), |n| n.to_string()),
            ),
            ("self_issued".into(), b(self.self_issued).into()),
        ]
    }

    /// Canonical shape string (lines joined by `\n`).
    pub fn canonical(&self) -> String {
        self.canonical_lines()
            .into_iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// SHA-256 (hex) of the canonical shape string.
    pub fn hash(&self) -> String {
        sha256_hex(self.canonical().as_bytes())
    }
}

/// Field-by-field differences between a reference shape and a candidate shape. Empty means
/// equal shapes.
pub fn compare_shapes(
    reference: &CertificateShape,
    candidate: &CertificateShape,
) -> Vec<ShapeDifference> {
    let a = reference.canonical_lines();
    let b = candidate.canonical_lines();
    let mut out = Vec::new();
    for ((ka, va), (_, vb)) in a.iter().zip(b.iter()) {
        if va != vb {
            out.push(ShapeDifference {
                field: ka.clone(),
                reference: Some(va.clone()),
                candidate: Some(vb.clone()),
            });
        }
    }
    out
}

/// The certificate shape as a uniform [`Fingerprint`] (details: `shape` (canonical string),
/// `values`, `anomalies`).
pub fn x509_shape_fingerprint(cert: &ParsedCertificate) -> Fingerprint {
    let canonical = cert.shape.canonical();
    Fingerprint::new(
        FingerprintKind::X509Shape,
        sha256_hex(canonical.as_bytes()),
        Some(canonical),
    )
    .with_detail(
        "values",
        serde_json::to_value(&cert.values).unwrap_or(serde_json::Value::Null),
    )
    .with_detail("anomalies", cert.shape.anomalies.clone())
}

/// Extracts every `CERTIFICATE` block of a PEM text as DER.
pub fn pem_certificates(pem: &str) -> Vec<Vec<u8>> {
    use base64::Engine as _;
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut out = Vec::new();
    let mut rest = pem;
    while let Some(start) = rest.find(BEGIN) {
        let after = rest.get(start.saturating_add(BEGIN.len())..).unwrap_or("");
        let Some(end) = after.find(END) else { break };
        let body: String = after
            .get(..end)
            .unwrap_or("")
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        if let Ok(der) = base64::engine::general_purpose::STANDARD.decode(body.as_bytes()) {
            out.push(der);
        }
        rest = after.get(end.saturating_add(END.len())..).unwrap_or("");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut v = vec![tag, u8::try_from(content.len()).unwrap_or(0)];
        v.extend_from_slice(content);
        v
    }

    #[test]
    fn times_parse() {
        let utc = tlv(0x17, b"700101000000Z");
        let t = DerReader::new(&utc).read().ok();
        assert_eq!(t.as_ref().and_then(parse_time), Some(0));
        let gen_t = tlv(0x18, b"20500101000000Z");
        let t = DerReader::new(&gen_t).read().ok();
        assert_eq!(t.as_ref().and_then(parse_time), Some(2_524_608_000));
        let utc49 = tlv(0x17, b"491231235959Z");
        let t = DerReader::new(&utc49).read().ok();
        assert_eq!(t.as_ref().and_then(parse_time), Some(2_524_607_999));
        let bad = tlv(0x17, b"701301000000Z");
        let t = DerReader::new(&bad).read().ok();
        assert_eq!(t.as_ref().and_then(parse_time), None);
    }

    #[test]
    fn bit_lengths() {
        assert_eq!(bit_len(&[0x00, 0x80, 0x00]), 16);
        assert_eq!(bit_len(&[0x01]), 1);
        assert_eq!(bit_len(&[0x00]), 0);
        assert_eq!(bit_len(&[]), 0);
    }
}
