//! A certificate of the same shape as a captured one, for a replica: its own key, serial and
//! signature; the reference's name attributes in order with their string types, validity span
//! and encodings, key type and size, signature algorithm, and extensions in order with their
//! criticality. Extension values that do not depend on the key (basicConstraints, keyUsage,
//! extendedKeyUsage and any other) are copied byte for byte; the key identifiers are made anew.
//! The subject alternative names are the reference's: the replica serves the same site name as
//! the lab reference it is compared with.
//!
//! Not reproduced: the age of the certificate (notBefore is set one hour in the past), a
//! criticality encoded as an explicit `FALSE`, and an RSA public exponent other than 65537.

use rsh_base::Env;
use rsh_fingerprint::x509::{CertificateShape, ParsedCertificate, parse_certificate};
use rsh_tls::cert::{
    CertExtension, CertSignature, CertTemplate, CertVersion, ChainTemplate, GeneralName,
    KeyIdMethod, KeySpec, NameAttr, RdnSpec, SerialSpec, StringEncoding, TimeEncoding, TimeSpec,
    Truncate, ValiditySpec,
};
use rsh_tls::{CertifiedKey, IdentityEntry, ServerIdentity};

use crate::error::LabError;

const OID_SKI: &str = "2.5.29.14";
const OID_SAN: &str = "2.5.29.17";
const OID_AKI: &str = "2.5.29.35";

/// How long before now the generated certificate's validity starts, in seconds.
const NOT_BEFORE_AGE: i64 = -3600;

fn bad(what: impl Into<String>) -> LabError {
    LabError::Invalid(format!("certificate of the same shape: {}", what.into()))
}

/// One DER element: its identifier octet, its content, and what follows it. Single-octet tags
/// and definite lengths only, which is all a certificate holds.
fn tlv(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = data.split_first()?;
    let (&first, mut rest) = rest.split_first()?;
    let len = if first < 0x80 {
        usize::from(first)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 || rest.len() < n {
            return None;
        }
        let (head, tail) = rest.split_at(n);
        rest = tail;
        head.iter().fold(0usize, |a, b| {
            a.saturating_mul(256).saturating_add(usize::from(*b))
        })
    };
    if rest.len() < len {
        return None;
    }
    let (content, rest) = rest.split_at(len);
    Some((tag, content, rest))
}

/// The `extnValue` contents of the certificate's extensions, in order.
fn extension_values(der: &[u8]) -> Option<Vec<&[u8]>> {
    let (_, cert, _) = tlv(der)?;
    let (_, tbs, _) = tlv(cert)?;
    let mut rest = tbs;
    while !rest.is_empty() {
        let (tag, content, next) = tlv(rest)?;
        rest = next;
        // [3] EXPLICIT Extensions.
        if tag != 0xa3 {
            continue;
        }
        let (_, mut list, _) = tlv(content)?;
        let mut out = Vec::new();
        while !list.is_empty() {
            let (_, extension, next) = tlv(list)?;
            list = next;
            let (_, _oid, after_oid) = tlv(extension)?;
            let (tag, value, after) = tlv(after_oid)?;
            let value = if tag == 0x01 { tlv(after)?.1 } else { value };
            out.push(value);
        }
        return Some(out);
    }
    Some(Vec::new())
}

fn encoding(name: &str) -> Result<StringEncoding, LabError> {
    Ok(match name {
        "UTF8String" => StringEncoding::Utf8,
        "PrintableString" => StringEncoding::Printable,
        "IA5String" => StringEncoding::Ia5,
        "TeletexString" => StringEncoding::Teletex,
        "VisibleString" => StringEncoding::Visible,
        "BMPString" => StringEncoding::Bmp,
        other => return Err(bad(format!("name string type {other}"))),
    })
}

/// A distinguished name: the captured shape with the captured values, in the same order.
fn name(
    rdns: &[Vec<rsh_fingerprint::x509::AttributeShape>],
    values: &[(String, String)],
) -> Result<Vec<RdnSpec>, LabError> {
    let mut values = values.iter();
    let mut out = Vec::new();
    for rdn in rdns {
        let mut attrs = Vec::new();
        for a in rdn {
            let (_, value) = values.next().ok_or_else(|| bad("name without a value"))?;
            attrs.push(NameAttr {
                attr: a.oid.clone(),
                value: value.clone(),
                encoding: encoding(&a.encoding)?,
            });
        }
        out.push(match attrs.len() {
            1 => RdnSpec::Single(attrs.remove(0)),
            _ => RdnSpec::Multi(attrs),
        });
    }
    Ok(out)
}

fn signature(shape: &CertificateShape) -> Result<CertSignature, LabError> {
    Ok(match shape.signature.oid.as_str() {
        "1.2.840.113549.1.1.5" => CertSignature::RsaSha1,
        "1.2.840.113549.1.1.11" => CertSignature::RsaSha256,
        "1.2.840.113549.1.1.12" => CertSignature::RsaSha384,
        "1.2.840.113549.1.1.13" => CertSignature::RsaSha512,
        "1.2.840.10045.4.1" => CertSignature::EcdsaSha1,
        "1.2.840.10045.4.3.2" => CertSignature::EcdsaSha256,
        "1.2.840.10045.4.3.3" => CertSignature::EcdsaSha384,
        "1.2.840.10045.4.3.4" => CertSignature::EcdsaSha512,
        other => return Err(bad(format!("signature algorithm {other}"))),
    })
}

fn key(shape: &CertificateShape) -> Result<KeySpec, LabError> {
    use rsh_fingerprint::x509::AlgorithmParams;
    match shape.key.key_type.as_str() {
        "rsa" => Ok(KeySpec::Rsa {
            bits: shape
                .key
                .bits
                .and_then(|b| u16::try_from(b).ok())
                .ok_or_else(|| bad("RSA key size"))?,
            exponent: 65537,
        }),
        "ec" => match &shape.key.algorithm.params {
            AlgorithmParams::Oid(o) if o == "1.2.840.10045.3.1.7" => Ok(KeySpec::EcdsaP256),
            AlgorithmParams::Oid(o) if o == "1.3.132.0.34" => Ok(KeySpec::EcdsaP384),
            _ => Err(bad("elliptic curve")),
        },
        other => Err(bad(format!("key type {other}"))),
    }
}

/// A serial of the captured length, sign and leading zero, with random digits.
fn serial(shape: &CertificateShape, env: &dyn Env) -> Result<SerialSpec, LabError> {
    let len = shape.serial_len;
    if len == 0 || len > 64 {
        return Err(bad(format!("serial of {len} bytes")));
    }
    let mut bytes = vec![0u8; len];
    env.fill_random(&mut bytes);
    if let Some(first) = bytes.first_mut() {
        if shape.serial_leading_zero {
            *first = 0;
        } else if shape.serial_negative {
            *first |= 0x80;
        } else {
            // Positive and minimal: no leading zero octet.
            *first = (*first & 0x7f).max(1);
        }
    }
    if shape.serial_leading_zero
        && let Some(second) = bytes.get_mut(1)
    {
        *second |= 0x80;
    }
    Ok(SerialSpec::Fixed {
        hex: hex::encode(bytes),
    })
}

fn san(values: &[String]) -> Option<Vec<GeneralName>> {
    values
        .iter()
        .map(|v| {
            let (kind, value) = v.split_once(':')?;
            let value = value.to_owned();
            Some(match kind {
                "dns" => GeneralName::Dns(value),
                "ip" => GeneralName::Ip(value),
                "email" => GeneralName::Email(value),
                "uri" => GeneralName::Uri(value),
                _ => return None,
            })
        })
        .collect()
}

fn extensions(parsed: &ParsedCertificate, der: &[u8]) -> Result<Vec<CertExtension>, LabError> {
    let values = extension_values(der).ok_or_else(|| bad("unreadable extensions"))?;
    if values.len() != parsed.shape.extensions.len() {
        return Err(bad("extension count"));
    }
    let mut out = Vec::new();
    for (shape, value) in parsed.shape.extensions.iter().zip(values) {
        let raw = || CertExtension::Raw {
            oid: shape.oid.clone(),
            critical: shape.critical,
            value_hex: hex::encode(value),
        };
        out.push(match shape.oid.as_str() {
            OID_SAN => match san(&parsed.values.subject_alt_names) {
                Some(names) => CertExtension::SubjectAltName {
                    critical: shape.critical,
                    names,
                },
                None => raw(),
            },
            OID_SKI => {
                // extnValue holds an OCTET STRING.
                let len = tlv(value).map_or(20, |(_, id, _)| id.len());
                CertExtension::SubjectKeyIdentifier {
                    method: if len == 20 {
                        KeyIdMethod::Sha1
                    } else {
                        KeyIdMethod::Random
                    },
                    length: u8::try_from(len).map_err(|_| bad("key identifier length"))?,
                }
            }
            OID_AKI => {
                let (_, mut fields, _) =
                    tlv(value).ok_or_else(|| bad("authority key identifier"))?;
                let (mut key_id, mut issuer_and_serial) = (false, false);
                while let Some((tag, _, next)) = tlv(fields) {
                    fields = next;
                    match tag {
                        0x80 => key_id = true,
                        0xa1 | 0x82 => issuer_and_serial = true,
                        _ => {}
                    }
                }
                CertExtension::AuthorityKeyIdentifier {
                    key_id,
                    issuer_and_serial,
                }
            }
            _ => raw(),
        });
    }
    Ok(out)
}

fn certificate(der: &[u8], env: &dyn Env) -> Result<CertTemplate, LabError> {
    let parsed = parse_certificate(der).map_err(|e| bad(e.to_string()))?;
    let shape = &parsed.shape;
    let subject = name(&shape.subject.rdns, &parsed.values.subject)?;
    let generalized = shape.validity.not_before_encoding == "GeneralizedTime";
    Ok(CertTemplate {
        version: if shape.version == 1 {
            CertVersion::V1
        } else {
            CertVersion::V3
        },
        serial: serial(shape, env)?,
        signature: signature(shape)?,
        rsa_null_params: matches!(
            shape.signature.params,
            rsh_fingerprint::x509::AlgorithmParams::Null
        ),
        issuer: if shape.self_issued {
            None
        } else {
            Some(name(&shape.issuer.rdns, &parsed.values.issuer)?)
        },
        subject,
        validity: ValiditySpec {
            not_before: TimeSpec::Relative {
                seconds: NOT_BEFORE_AGE,
            },
            not_after: TimeSpec::AfterNotBefore {
                seconds: shape
                    .validity
                    .span_seconds
                    .and_then(|s| u64::try_from(s).ok())
                    .ok_or_else(|| bad("validity span"))?,
            },
            encoding: if generalized {
                TimeEncoding::GeneralizedTime
            } else {
                TimeEncoding::Auto
            },
            truncate: Truncate::None,
        },
        key: key(shape)?,
        extensions: extensions(&parsed, der)?,
    })
}

/// The template of a certificate chain shaped like `chain` (DER, leaf first, as the server
/// sent it). A chain whose last certificate is not self-signed gets an unsent root above it.
pub fn template_of(chain: &[Vec<u8>], env: &dyn Env) -> Result<ChainTemplate, LabError> {
    let (leaf, above) = chain.split_first().ok_or_else(|| bad("no certificate"))?;
    let leaf = certificate(leaf, env)?;
    let mut issuers = above
        .iter()
        .map(|der| certificate(der, env))
        .collect::<Result<Vec<_>, _>>()?;
    let top = issuers.last().unwrap_or(&leaf);
    let send_root = match &top.issuer {
        None => !issuers.is_empty(),
        Some(name) if !issuers.is_empty() => {
            // The server sent no root: sign the last certificate with one of its own that is
            // not sent.
            let root = CertTemplate {
                subject: name.clone(),
                issuer: None,
                ..top.clone()
            };
            issuers.push(root);
            false
        }
        // A lone leaf issued by an unsent CA: `issuer` states the name.
        Some(_) => false,
    };
    for t in &mut issuers {
        if t.issuer.is_some() {
            t.issuer = None;
        }
    }
    Ok(ChainTemplate {
        leaf,
        issuers,
        send_root,
    })
}

/// A server identity for `names` with a certificate chain shaped like `chain`.
pub fn identity_of(
    chain: &[Vec<u8>],
    names: Vec<String>,
    env: &dyn Env,
) -> Result<ServerIdentity, LabError> {
    let template = template_of(chain, env)?;
    let generated = rsh_tls::cert::generate(&template, env).map_err(|e| bad(e.to_string()))?;
    let key: CertifiedKey = generated.certified_key().ok_or_else(|| bad("no key"))?;
    Ok(ServerIdentity {
        entries: vec![IdentityEntry {
            names,
            keys: vec![key],
        }],
        default_entry: 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use rsh_base::SystemEnv;
    use rsh_fingerprint::x509::x509_shape_fingerprint;

    fn template(json: serde_json::Value) -> ChainTemplate {
        serde_json::from_value(json).expect("template")
    }

    fn site() -> serde_json::Value {
        serde_json::json!({"leaf": {
            "serial": {"mode": "random", "bytes": 20},
            "signature": "rsa_sha256",
            "subject": [
                {"attr": "C", "value": "GB", "encoding": "printable"},
                {"attr": "L", "value": "London"},
                {"attr": "O", "value": "Example Trading Ltd"},
                {"attr": "CN", "value": "www.example.test"}
            ],
            "validity": {
                "not_before": {"mode": "relative", "seconds": -86400},
                "not_after": {"mode": "after_not_before", "seconds": 71_280_000}
            },
            "key": {"type": "rsa", "bits": 2048},
            "extensions": [
                {"kind": "subject_alt_name", "names": [
                    {"type": "dns", "value": "www.example.test"},
                    {"type": "dns", "value": "example.test"}]},
                {"kind": "basic_constraints", "critical": true, "ca": false},
                {"kind": "key_usage", "critical": true,
                 "usages": ["digital_signature", "key_encipherment"]},
                {"kind": "extended_key_usage", "purposes": ["server_auth"]},
                {"kind": "subject_key_identifier"},
                {"kind": "authority_key_identifier"}
            ]
        }})
    }

    fn shape_of(der: &[u8]) -> String {
        x509_shape_fingerprint(&parse_certificate(der).expect("parsed")).value
    }

    #[test]
    fn a_generated_certificate_has_the_reference_shape_but_its_own_key() {
        let env = SystemEnv::new();
        let reference = rsh_tls::cert::generate(&template(site()), &env).expect("reference");
        let chain = reference.chain_to_send();
        let identity = identity_of(&chain, vec!["www.example.test".into()], &env).expect("same");
        let own = &identity.entries[0].keys[0].chain;
        assert_eq!(own.len(), 1);
        assert_ne!(own[0], chain[0]);
        assert_eq!(shape_of(&own[0]), shape_of(&chain[0]));
    }

    #[test]
    fn a_chain_without_its_root_is_rebuilt_under_an_unsent_one() {
        let env = SystemEnv::new();
        let mut t = site();
        let mut ca = t["leaf"].clone();
        ca["subject"] = serde_json::json!([{"attr": "CN", "value": "Example CA"}]);
        ca["extensions"] = serde_json::json!([
            {"kind": "basic_constraints", "critical": true, "ca": true},
            {"kind": "subject_key_identifier"}
        ]);
        let mut root = ca.clone();
        root["subject"] = serde_json::json!([{"attr": "CN", "value": "Example Root"}]);
        t["issuers"] = serde_json::json!([ca, root]);
        let reference = rsh_tls::cert::generate(&template(t), &env).expect("reference");
        let chain = reference.chain_to_send();
        assert_eq!(chain.len(), 2, "the root is not sent");
        let identity = identity_of(&chain, Vec::new(), &env).expect("same");
        let own = &identity.entries[0].keys[0].chain;
        assert_eq!(own.len(), 2);
        for (a, b) in own.iter().zip(&chain) {
            assert_eq!(shape_of(a), shape_of(b));
        }
    }

    proptest! {
        #[test]
        fn arbitrary_bytes_never_panic(der in proptest::collection::vec(any::<u8>(), 0..512)) {
            let _ = extension_values(&der);
            let _ = template_of(&[der], &SystemEnv::new());
        }
    }
}
