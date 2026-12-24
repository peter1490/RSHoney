//! The outer layers of FAST (RFC 6113) and PKINIT (RFC 4556, and the Windows 2000 variant of
//! [MS-PKCA]) pre-authentication, decoded far enough to record what the client presented:
//! the FAST armor ticket and the encrypted request's type, the PKINIT certificates (subject,
//! issuer, serial, UPN, fingerprint) and the AuthPack fields. Nothing is decrypted or
//! verified here.
//!
//! The inner FAST structures (RFC 6113 §5.4) are also here, for the KDC to read and write once
//! it has the armor key.

use serde::Serialize;

use super::ap::ApReq;
use super::kdc::KdcReqBody;
use super::types::{
    Checksum, EncryptedData, EncryptionKey, KString, KerberosFlags, PaData, PrincipalName,
    decode_padata, encode_padata,
};
use crate::der::{self, CLASS_CONTEXT, CLASS_UNIVERSAL, DecodeError, Decoder, Tlv};
use crate::time::KerberosTime;

/// `FX_FAST_ARMOR_AP_REQUEST`.
pub const FX_FAST_ARMOR_AP_REQUEST: i32 = 1;
/// Most certificates summarised from one PKINIT request.
pub const MAX_CERTIFICATES: usize = 8;

/// `KrbFastArmor`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FastArmor {
    /// armor-type.
    pub armor_type: i32,
    /// armor-value (an AP-REQ for type 1), hex when serialised.
    #[serde(with = "crate::serde_hex")]
    pub armor_value: Vec<u8>,
}

/// `KrbFastArmoredReq`, the `armored-data` choice of PA-FX-FAST-REQUEST.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FastArmoredReq {
    /// armor (absent for TGS requests, which are armored by their TGT).
    pub armor: Option<FastArmor>,
    /// req-checksum.
    pub req_checksum: Checksum,
    /// enc-fast-req.
    pub enc_fast_req: EncryptedData,
}

impl FastArmoredReq {
    /// The armor AP-REQ, when the armor is of type 1 and decodes.
    pub fn armor_ap_req(&self, dec: &mut Decoder<'_>) -> Option<ApReq> {
        let a = self.armor.as_ref()?;
        if a.armor_type != FX_FAST_ARMOR_AP_REQUEST {
            return None;
        }
        ApReq::decode_bytes(dec, &a.armor_value, 0).ok()
    }
}

/// Decodes a PA-FX-FAST-REQUEST value.
pub fn decode_fast_request(
    dec: &mut Decoder<'_>,
    bytes: &[u8],
) -> Result<FastArmoredReq, DecodeError> {
    const AT: &str = "PA-FX-FAST-REQUEST";
    let choice = dec.single(bytes, 0, AT)?;
    if choice.tag.class != CLASS_CONTEXT || choice.tag.number != 0 {
        return Err(DecodeError::Malformed("PA-FX-FAST-REQUEST choice"));
    }
    let seq = dec.inner(&choice, 0, AT)?;
    let f = dec.fields(&seq, 2, AT, &[0, 1, 2])?;
    let armor = match f.get(0) {
        None => None,
        Some(t) => {
            const AA: &str = "KrbFastArmor";
            let af = dec.fields(&t, 4, AA, &[0, 1])?;
            Some(FastArmor {
                armor_type: dec.int32(&af.req(0)?, AA)?,
                armor_value: dec.octets(&af.req(1)?, AA)?,
            })
        }
    };
    Ok(FastArmoredReq {
        armor,
        req_checksum: Checksum::decode(dec, &f.req(1)?, 4)?,
        enc_fast_req: EncryptedData::decode(dec, &f.req(2)?, 4)?,
    })
}

impl FastArmoredReq {
    /// The PA-FX-FAST-REQUEST value (`armored-data` choice).
    pub fn encode(&self) -> Vec<u8> {
        let armor = self.armor.as_ref().map(|a| {
            der::explicit_sequence(
                &[
                    (0, Some(der::integer(i64::from(a.armor_type)))),
                    (1, Some(der::octet_string(&a.armor_value))),
                ],
                &[],
            )
        });
        let inner = der::explicit_sequence(
            &[
                (0, armor),
                (1, Some(self.req_checksum.encode())),
                (2, Some(self.enc_fast_req.encode())),
            ],
            &[],
        );
        der::tlv(der::Tag::context(0), &inner)
    }
}

/// `KrbFastReq`: what the client put inside the armor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FastReq {
    /// fast-options.
    pub options: KerberosFlags,
    /// The inner PA-DATA.
    pub padata: Vec<PaData>,
    /// The request body that replaces the outer one.
    pub body: KdcReqBody,
}

impl FastReq {
    /// DER element.
    pub fn encode(&self) -> Vec<u8> {
        der::explicit_sequence(
            &[
                (0, Some(self.options.encode())),
                (1, Some(encode_padata(&self.padata))),
                (2, Some(self.body.encode())),
            ],
            &[],
        )
    }

    /// Decodes the plaintext of enc-fast-req.
    pub fn decode(dec: &mut Decoder<'_>, bytes: &[u8]) -> Result<Self, DecodeError> {
        const AT: &str = "KrbFastReq";
        let seq = dec.single(bytes, 0, AT)?;
        let f = dec.fields(&seq, 1, AT, &[0, 1, 2])?;
        // An empty padata list is normal here: it must not count as a deviation.
        let pa = f.req(1)?;
        let padata = if pa.value.is_empty() {
            Vec::new()
        } else {
            decode_padata(dec, &pa, 3, AT)?
        };
        Ok(Self {
            options: KerberosFlags::decode(dec, &f.req(0)?, AT)?,
            padata,
            body: KdcReqBody::decode(dec, &f.req(2)?, 3)?,
        })
    }
}

/// `KrbFastFinished`: proof that the KDC saw the armored request and issued this ticket.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FastFinished {
    /// timestamp and usec.
    pub timestamp: KerberosTime,
    pub usec: u32,
    /// The client of the issued ticket.
    pub crealm: KString,
    pub cname: PrincipalName,
    /// Checksum of the ticket with the armor key.
    pub ticket_checksum: Checksum,
}

impl FastFinished {
    fn encode(&self) -> Vec<u8> {
        der::explicit_sequence(
            &[
                (0, Some(self.timestamp.encode())),
                (1, Some(der::integer(i64::from(self.usec)))),
                (2, Some(self.crealm.encode())),
                (3, Some(self.cname.encode())),
                (4, Some(self.ticket_checksum.encode())),
            ],
            &[],
        )
    }

    fn decode(dec: &mut Decoder<'_>, tlv: &Tlv<'_>) -> Result<Self, DecodeError> {
        const AT: &str = "KrbFastFinished";
        let f = dec.fields(tlv, 2, AT, &[0, 1, 2, 3, 4])?;
        Ok(Self {
            timestamp: KerberosTime::decode(dec, &f.req(0)?, AT)?,
            usec: dec.uint32(&f.req(1)?, AT)?,
            crealm: KString::decode(dec, &f.req(2)?, AT)?,
            cname: PrincipalName::decode(dec, &f.req(3)?, 4)?,
            ticket_checksum: Checksum::decode(dec, &f.req(4)?, 4)?,
        })
    }
}

/// `KrbFastResponse`: the armored part of a KDC reply or error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FastResponse {
    /// The PA-DATA moved inside the armor.
    pub padata: Vec<PaData>,
    /// Key mixed into the reply key.
    pub strengthen_key: Option<EncryptionKey>,
    /// Present in successful replies.
    pub finished: Option<FastFinished>,
    /// The nonce of the armored request.
    pub nonce: u32,
}

impl FastResponse {
    /// DER element.
    pub fn encode(&self) -> Vec<u8> {
        self.encode_with(false)
    }

    /// DER element; see [`crate::msg::EncKdcRepPart::encode_with`].
    pub fn encode_with(&self, signed_nonce: bool) -> Vec<u8> {
        der::explicit_sequence(
            &[
                (0, Some(encode_padata(&self.padata))),
                (1, self.strengthen_key.as_ref().map(EncryptionKey::encode)),
                (2, self.finished.as_ref().map(FastFinished::encode)),
                (3, Some(super::kdc::nonce_integer(self.nonce, signed_nonce))),
            ],
            &[],
        )
    }

    /// Decodes the plaintext of enc-fast-rep.
    pub fn decode(dec: &mut Decoder<'_>, bytes: &[u8]) -> Result<Self, DecodeError> {
        const AT: &str = "KrbFastResponse";
        let seq = dec.single(bytes, 0, AT)?;
        let f = dec.fields(&seq, 1, AT, &[0, 1, 2, 3])?;
        let pa = f.req(0)?;
        let padata = if pa.value.is_empty() {
            Vec::new()
        } else {
            decode_padata(dec, &pa, 3, AT)?
        };
        Ok(Self {
            padata,
            strengthen_key: f
                .get(1)
                .map(|t| EncryptionKey::decode(dec, &t, 3))
                .transpose()?,
            finished: f
                .get(2)
                .map(|t| FastFinished::decode(dec, &t))
                .transpose()?,
            nonce: dec.uint32(&f.req(3)?, AT)?,
        })
    }
}

/// The PA-FX-FAST-REPLY value carrying `enc_fast_rep`.
pub fn encode_fast_reply(enc_fast_rep: &EncryptedData) -> Vec<u8> {
    let armored = der::explicit_sequence(&[(0, Some(enc_fast_rep.encode()))], &[]);
    der::tlv(der::Tag::context(0), &armored)
}

/// The enc-fast-rep of a PA-FX-FAST-REPLY value.
pub fn decode_fast_reply(
    dec: &mut Decoder<'_>,
    bytes: &[u8],
) -> Result<EncryptedData, DecodeError> {
    const AT: &str = "PA-FX-FAST-REPLY";
    let choice = dec.single(bytes, 0, AT)?;
    if choice.tag.class != CLASS_CONTEXT || choice.tag.number != 0 {
        return Err(DecodeError::Malformed("PA-FX-FAST-REPLY choice"));
    }
    let seq = dec.inner(&choice, 0, AT)?;
    let f = dec.fields(&seq, 2, AT, &[0])?;
    EncryptedData::decode(dec, &f.req(0)?, 4)
}

/// Dotted text of an OBJECT IDENTIFIER's contents.
pub fn oid_text(bytes: &[u8]) -> String {
    let mut parts: Vec<u64> = Vec::new();
    let mut acc: u64 = 0;
    for b in bytes {
        acc = acc.saturating_mul(128).saturating_add(u64::from(b & 0x7f));
        if b & 0x80 == 0 {
            if parts.is_empty() {
                let first = (acc / 40).min(2);
                parts.push(first);
                parts.push(acc.saturating_sub(first.saturating_mul(40)));
            } else {
                parts.push(acc);
            }
            acc = 0;
        }
    }
    parts
        .iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join(".")
}

fn is_universal(t: &Tlv<'_>, number: u32) -> bool {
    t.tag.class == CLASS_UNIVERSAL && t.tag.number == number
}

fn is_context(t: &Tlv<'_>, number: u32) -> bool {
    t.tag.class == CLASS_CONTEXT && t.tag.number == number
}

/// A certificate presented in a PKINIT request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CertificateSummary {
    /// SHA-256 of the DER certificate, hex.
    pub sha256: String,
    /// Serial number, hex.
    pub serial: String,
    /// Subject and issuer as `CN=…, O=…` (attributes in the order sent).
    pub subject: String,
    pub issuer: String,
    /// notBefore and notAfter as sent.
    pub not_before: String,
    pub not_after: String,
    /// Subject public key algorithm OID.
    pub key_algorithm: String,
    /// Microsoft UPNs and e-mail addresses of the subject alternative name.
    pub upns: Vec<String>,
    pub emails: Vec<String>,
    /// The certificate, hex when serialised.
    #[serde(with = "crate::serde_hex")]
    pub der: Vec<u8>,
}

fn attribute_name(oid: &str) -> String {
    match oid {
        "2.5.4.3" => "CN".to_owned(),
        "2.5.4.6" => "C".to_owned(),
        "2.5.4.7" => "L".to_owned(),
        "2.5.4.8" => "ST".to_owned(),
        "2.5.4.10" => "O".to_owned(),
        "2.5.4.11" => "OU".to_owned(),
        "0.9.2342.19200300.100.1.25" => "DC".to_owned(),
        "1.2.840.113549.1.9.1" => "E".to_owned(),
        other => other.to_owned(),
    }
}

fn text_value(t: &Tlv<'_>) -> String {
    if t.tag.class == CLASS_UNIVERSAL && t.tag.number == 30 {
        // BMPString.
        let units: Vec<u16> = t
            .value
            .chunks_exact(2)
            .map(|c| {
                u16::from_be_bytes([
                    c.first().copied().unwrap_or(0),
                    c.get(1).copied().unwrap_or(0),
                ])
            })
            .collect();
        return String::from_utf16_lossy(&units);
    }
    crate::msg::types::escape(t.value)
}

/// `Name` as text.
fn name_text(dec: &mut Decoder<'_>, name: &Tlv<'_>, depth: u32) -> String {
    let mut out = Vec::new();
    let Ok(rdns) = dec.children(name, depth, "Name") else {
        return String::new();
    };
    for rdn in rdns.iter().take(32) {
        let Ok(atvs) = dec.children(rdn, depth.saturating_add(1), "RDN") else {
            continue;
        };
        for atv in atvs.iter().take(8) {
            let Ok(pair) = dec.children(atv, depth.saturating_add(2), "AttributeTypeAndValue")
            else {
                continue;
            };
            if let [ty, value, ..] = pair.as_slice()
                && is_universal(ty, 6)
            {
                out.push(format!(
                    "{}={}",
                    attribute_name(&oid_text(ty.value)),
                    text_value(value)
                ));
            }
        }
    }
    out.join(", ")
}

/// UPNs (`otherName` 1.3.6.1.4.1.311.20.2.3) and rfc822 names of a GeneralNames value.
fn san_names(dec: &mut Decoder<'_>, value: &[u8], depth: u32) -> (Vec<String>, Vec<String>) {
    let mut upns = Vec::new();
    let mut emails = Vec::new();
    let Ok(seq) = dec.single(value, depth, "GeneralNames") else {
        return (upns, emails);
    };
    let Ok(names) = dec.children(&seq, depth, "GeneralNames") else {
        return (upns, emails);
    };
    for gn in names.iter().take(16) {
        if is_context(gn, 1) && !gn.tag.constructed {
            emails.push(crate::msg::types::escape(gn.value));
        } else if is_context(gn, 0) && gn.tag.constructed {
            let Ok(parts) = dec.children(gn, depth.saturating_add(1), "otherName") else {
                continue;
            };
            if let [ty, val, ..] = parts.as_slice()
                && is_universal(ty, 6)
                && oid_text(ty.value) == "1.3.6.1.4.1.311.20.2.3"
                && let Ok(inner) = dec.inner(val, depth.saturating_add(2), "otherName value")
            {
                upns.push(text_value(&inner));
            }
        }
    }
    (upns, emails)
}

/// Summarises one DER certificate.
pub fn summarize_certificate(
    dec: &mut Decoder<'_>,
    cert: &Tlv<'_>,
    depth: u32,
) -> Option<CertificateSummary> {
    use sha2::Digest;
    let parts = dec.children(cert, depth, "Certificate").ok()?;
    let tbs = parts.first()?;
    let fields = dec
        .children(tbs, depth.saturating_add(1), "TBSCertificate")
        .ok()?;
    let mut it = fields.iter().peekable();
    if it.peek().is_some_and(|t| is_context(t, 0)) {
        it.next();
    }
    let serial = it.next()?;
    let _sig = it.next()?;
    let issuer = it.next()?;
    let validity = it.next()?;
    let subject = it.next()?;
    let spki = it.next()?;
    let times = dec
        .children(validity, depth.saturating_add(2), "Validity")
        .unwrap_or_default();
    let time = |i: usize| {
        times
            .get(i)
            .map(|t| crate::msg::types::escape(t.value))
            .unwrap_or_default()
    };
    let key_algorithm = dec
        .children(spki, depth.saturating_add(2), "SubjectPublicKeyInfo")
        .ok()
        .and_then(|v| v.first().copied())
        .and_then(|alg| {
            dec.children(&alg, depth.saturating_add(3), "AlgorithmIdentifier")
                .ok()
        })
        .and_then(|v| v.first().map(|o| oid_text(o.value)))
        .unwrap_or_default();
    let mut upns = Vec::new();
    let mut emails = Vec::new();
    for rest in it {
        if !is_context(rest, 3) {
            continue;
        }
        let Ok(exts) = dec.inner(rest, depth.saturating_add(2), "Extensions") else {
            continue;
        };
        let Ok(list) = dec.children(&exts, depth.saturating_add(3), "Extensions") else {
            continue;
        };
        for ext in list.iter().take(32) {
            let Ok(e) = dec.children(ext, depth.saturating_add(4), "Extension") else {
                continue;
            };
            let (Some(id), Some(value)) = (e.first(), e.last()) else {
                continue;
            };
            if is_universal(id, 6) && oid_text(id.value) == "2.5.29.17" && is_universal(value, 4) {
                let (u, m) = san_names(dec, value.value, depth.saturating_add(5));
                upns.extend(u);
                emails.extend(m);
            }
        }
    }
    Some(CertificateSummary {
        sha256: hex::encode(sha2::Sha256::digest(cert.raw)),
        serial: hex::encode(serial.value),
        subject: name_text(dec, subject, depth.saturating_add(2)),
        issuer: name_text(dec, issuer, depth.saturating_add(2)),
        not_before: time(0),
        not_after: time(1),
        key_algorithm,
        upns,
        emails,
        der: cert.raw.to_vec(),
    })
}

/// `PKAuthenticator` fields.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PkAuthenticatorSummary {
    pub cusec: Option<i64>,
    /// ctime as sent.
    pub ctime: Option<String>,
    pub nonce: Option<i64>,
    /// Length of paChecksum.
    pub pa_checksum_len: Option<usize>,
    /// A freshness token was included.
    pub freshness_token: bool,
}

/// A decoded PA-PK-AS-REQ (or its Windows 2000 form).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PkAsReqSummary {
    /// Length of signedAuthPack.
    pub signed_auth_pack_len: usize,
    /// CMS contentType and eContentType.
    pub content_type: Option<String>,
    pub econtent_type: Option<String>,
    /// Digest algorithm OIDs.
    pub digest_algorithms: Vec<String>,
    /// Certificates of the SignedData (bounded).
    pub certificates: Vec<CertificateSummary>,
    /// signerInfos count.
    pub signer_infos: usize,
    /// The AuthPack, when the eContent decodes.
    pub pk_authenticator: Option<PkAuthenticatorSummary>,
    /// clientPublicValue (Diffie-Hellman) present.
    pub client_public_value: bool,
    /// supportedCMSTypes count.
    pub supported_cms_types: usize,
    /// Optional fields after signedAuthPack (trustedCertifiers, kdcPkId…), by tag number.
    pub other_fields: Vec<u32>,
}

fn auth_pack(dec: &mut Decoder<'_>, bytes: &[u8]) -> Option<(PkAuthenticatorSummary, bool, usize)> {
    let seq = dec.single(bytes, 6, "AuthPack").ok()?;
    let fields = dec.children(&seq, 6, "AuthPack").ok()?;
    let mut pk = None;
    let mut dh = false;
    let mut cms = 0usize;
    for f in &fields {
        if is_context(f, 0) {
            let inner = dec.inner(f, 7, "PKAuthenticator").ok()?;
            let parts = dec.children(&inner, 8, "PKAuthenticator").ok()?;
            let mut s = PkAuthenticatorSummary {
                cusec: None,
                ctime: None,
                nonce: None,
                pa_checksum_len: None,
                freshness_token: false,
            };
            for p in &parts {
                let Ok(v) = dec.inner(p, 9, "PKAuthenticator field") else {
                    continue;
                };
                match p.tag.number {
                    0 => s.cusec = dec.integer(&v, "cusec").ok(),
                    1 => s.ctime = Some(crate::msg::types::escape(v.value)),
                    2 => s.nonce = dec.integer(&v, "nonce").ok(),
                    3 => s.pa_checksum_len = Some(v.value.len()),
                    4 => s.freshness_token = true,
                    _ => {}
                }
            }
            pk = Some(s);
        } else if is_context(f, 1) {
            dh = true;
        } else if is_context(f, 2) {
            cms = dec
                .inner(f, 7, "supportedCMSTypes")
                .ok()
                .and_then(|t| dec.children(&t, 8, "supportedCMSTypes").ok())
                .map_or(0, |v| v.len());
        }
    }
    Some((pk?, dh, cms))
}

/// Decodes a PA-PK-AS-REQ value (`signedAuthPack [0] IMPLICIT OCTET STRING` first).
pub fn decode_pk_as_req(
    dec: &mut Decoder<'_>,
    bytes: &[u8],
) -> Result<PkAsReqSummary, DecodeError> {
    const AT: &str = "PA-PK-AS-REQ";
    let seq = dec.single(bytes, 0, AT)?;
    let fields = dec.children(&seq, 1, AT)?;
    let first = fields.first().ok_or(DecodeError::Malformed(
        "PA-PK-AS-REQ without signedAuthPack",
    ))?;
    if !is_context(first, 0) {
        return Err(DecodeError::Malformed("PA-PK-AS-REQ signedAuthPack tag"));
    }
    let other_fields = fields.iter().skip(1).map(|t| t.tag.number).collect();
    let signed = first.value;
    let mut out = PkAsReqSummary {
        signed_auth_pack_len: signed.len(),
        content_type: None,
        econtent_type: None,
        digest_algorithms: Vec::new(),
        certificates: Vec::new(),
        signer_infos: 0,
        pk_authenticator: None,
        client_public_value: false,
        supported_cms_types: 0,
        other_fields,
    };
    // ContentInfo ::= SEQUENCE { contentType OID, content [0] EXPLICIT SignedData }
    let ci = dec.single(signed, 2, "ContentInfo")?;
    let ci_parts = dec.children(&ci, 2, "ContentInfo")?;
    let (Some(ct), Some(content)) = (ci_parts.first(), ci_parts.get(1)) else {
        return Ok(out);
    };
    if is_universal(ct, 6) {
        out.content_type = Some(oid_text(ct.value));
    }
    let sd = dec.inner(content, 3, "SignedData")?;
    let sd_parts = dec.children(&sd, 4, "SignedData")?;
    // version, digestAlgorithms, encapContentInfo, [0] certificates, [1] crls, signerInfos
    if let Some(algs) = sd_parts.get(1)
        && let Ok(list) = dec.children(algs, 5, "digestAlgorithms")
    {
        for a in list.iter().take(8) {
            if let Ok(v) = dec.children(a, 6, "AlgorithmIdentifier")
                && let Some(o) = v.first()
            {
                out.digest_algorithms.push(oid_text(o.value));
            }
        }
    }
    if let Some(eci) = sd_parts.get(2)
        && let Ok(v) = dec.children(eci, 5, "EncapsulatedContentInfo")
    {
        if let Some(t) = v.first()
            && is_universal(t, 6)
        {
            out.econtent_type = Some(oid_text(t.value));
        }
        if let Some(w) = v.get(1)
            && let Ok(octets) = dec.inner(w, 5, "eContent")
            && let Some((pk, dh, cms)) = auth_pack(dec, octets.value)
        {
            out.pk_authenticator = Some(pk);
            out.client_public_value = dh;
            out.supported_cms_types = cms;
        }
    }
    // The sender may repeat the certificates element: the limit is one for the request.
    let mut examined = 0_usize;
    for part in sd_parts.iter().skip(3) {
        if is_context(part, 0) && part.tag.constructed {
            let room = MAX_CERTIFICATES.saturating_sub(examined);
            if room > 0
                && let Ok(certs) = dec.children(part, 5, "certificates")
            {
                for c in certs.iter().take(room) {
                    examined = examined.saturating_add(1);
                    if let Some(s) = summarize_certificate(dec, c, 6) {
                        out.certificates.push(s);
                    }
                }
            }
        } else if is_universal(part, 17) {
            out.signer_infos = dec.children(part, 5, "signerInfos").map_or(0, |v| v.len());
        }
    }
    Ok(out)
}
