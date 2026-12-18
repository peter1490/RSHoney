//! X.509 shape on certificates produced by an independent encoder (rcgen), and on
//! hand-assembled DER; JA4X against published example values (feature `ja4plus`).

use rcgen::{
    CertificateParams, DistinguishedName, DnType, DnValue, KeyPair, SanType, SerialNumber,
    date_time_ymd,
};
use rsh_fingerprint::x509::{self, AlgorithmParams, compare_shapes, parse_certificate};

fn params(cn: &str, host: &str) -> CertificateParams {
    let mut p = CertificateParams::new(Vec::<String>::new()).expect("params");
    let mut dn = DistinguishedName::new();
    dn.push(
        DnType::CountryName,
        DnValue::PrintableString("FR".try_into().expect("ps")),
    );
    dn.push(DnType::OrganizationName, "Example Org");
    dn.push(DnType::CommonName, cn);
    p.distinguished_name = dn;
    p.subject_alt_names = vec![
        SanType::DnsName(host.try_into().expect("ia5")),
        SanType::IpAddress("192.0.2.1".parse().expect("ip")),
    ];
    p.not_before = date_time_ymd(2025, 1, 1);
    p.not_after = date_time_ymd(2026, 1, 1);
    p.serial_number = Some(SerialNumber::from_slice(&[0x01, 0x02, 0x03, 0x04]));
    p
}

fn der(p: &CertificateParams, key: &KeyPair) -> Vec<u8> {
    p.self_signed(key).expect("sign").der().to_vec()
}

#[test]
fn shape_of_rcgen_p256_certificate() {
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("key");
    let cert = parse_certificate(&der(&params("decoy-01", "a.example"), &key)).expect("parse");
    let s = &cert.shape;
    assert_eq!(s.version, 3);
    assert!(s.version_encoded);
    assert_eq!(s.serial_len, 4);
    assert_eq!(s.key.key_type, "ec");
    assert_eq!(s.key.bits, Some(256));
    assert_eq!(
        s.key.algorithm.params,
        AlgorithmParams::Oid("1.2.840.10045.3.1.7".into())
    );
    assert_eq!(s.tbs_signature.oid, "1.2.840.10045.4.3.2");
    assert_eq!(s.tbs_signature.params, AlgorithmParams::Absent);
    assert_eq!(s.signature, s.tbs_signature);
    assert_eq!(s.validity.not_before_encoding, "UTCTime");
    assert_eq!(s.validity.span_seconds, Some(365 * 86_400));
    assert!(s.self_issued);
    let subject: Vec<(String, String)> = s
        .subject
        .rdns
        .iter()
        .flatten()
        .map(|a| (a.oid.clone(), a.encoding.clone()))
        .collect();
    assert_eq!(
        subject,
        vec![
            ("2.5.4.6".into(), "PrintableString".into()),
            ("2.5.4.10".into(), "UTF8String".into()),
            ("2.5.4.3".into(), "UTF8String".into()),
        ]
    );
    let san = s
        .extensions
        .iter()
        .find(|e| e.oid == "2.5.29.17")
        .expect("SAN extension");
    assert_eq!(san.value_shape, "names=dns,ip");
    assert_eq!(
        cert.values.subject_alt_names,
        vec!["dns:a.example".to_owned(), "ip:192.0.2.1".to_owned()]
    );
    assert_eq!(
        cert.values.subject.last().map(|v| v.1.as_str()),
        Some("decoy-01")
    );
    assert!(s.anomalies.is_empty(), "{:?}", s.anomalies);
}

/// ECDSA signature values are DER `SEQUENCE { r, s }` whose length varies with r and s
/// (70–72 octets for P-256), and serials gain a sign-padding octet when their top bit is set;
/// the shape must depend on neither.
#[test]
fn ecdsa_signature_length_is_not_part_of_the_shape() {
    let p = params("decoy", "a.example");
    let mut hashes = std::collections::BTreeSet::new();
    let mut lengths = std::collections::BTreeSet::new();
    for i in 0..24u8 {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("key");
        // Serials with and without the top bit set: DER adds a sign-padding octet to half.
        let mut p = p.clone();
        p.serial_number = Some(SerialNumber::from_slice(&[i.wrapping_mul(37) | 1, 2, 3, 4]));
        let der = der(&p, &key);
        let cert = parse_certificate(&der).expect("parse");
        assert_eq!(cert.shape.signature_len, None);
        assert!(
            cert.shape.anomalies.is_empty(),
            "{:?}",
            cert.shape.anomalies
        );
        assert!(cert.shape.canonical().contains("\nsignature_len=var\n"));
        hashes.insert(cert.shape.hash());
        lengths.insert(der.len());
    }
    assert_eq!(hashes.len(), 1, "DER lengths seen: {lengths:?}");
}

#[test]
fn same_shape_for_different_values_and_keys() {
    let k1 = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("key");
    let k2 = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("key");
    let a = parse_certificate(&der(&params("reference", "ref.example"), &k1)).expect("a");
    let b = parse_certificate(&der(&params("decoy-77", "other.example"), &k2)).expect("b");
    assert_eq!(compare_shapes(&a.shape, &b.shape), vec![]);
    assert_eq!(a.shape.hash(), b.shape.hash());
    let fa = x509::x509_shape_fingerprint(&a);
    let fb = x509::x509_shape_fingerprint(&b);
    assert_eq!(fa.value, fb.value);
    assert_ne!(a.values.sha256, b.values.sha256);
}

#[test]
fn shape_differences_are_reported_by_field() {
    let k1 = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("key");
    let k2 = KeyPair::generate_for(&rcgen::PKCS_ED25519).expect("key");
    let mut longer = params("decoy", "a.example");
    longer.not_after = date_time_ymd(2035, 1, 1);
    longer.not_before = date_time_ymd(2025, 1, 1);
    let a = parse_certificate(&der(&params("ref", "a.example"), &k1)).expect("a");
    let b = parse_certificate(&der(&longer, &k2)).expect("b");
    assert_eq!(b.shape.key.key_type, "ed25519");
    let fields: Vec<String> = compare_shapes(&a.shape, &b.shape)
        .into_iter()
        .map(|d| d.field)
        .collect();
    for f in [
        "tbs_signature",
        "validity",
        "key",
        "signature",
        "signature_len",
    ] {
        assert!(fields.contains(&f.to_owned()), "missing {f} in {fields:?}");
    }
    assert!(!fields.contains(&"subject".to_owned()));
}

#[test]
fn pem_round_trip() {
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).expect("key");
    let cert = params("x", "x.example").self_signed(&key).expect("sign");
    let pem = format!("junk\n{}\n{}", cert.pem(), cert.pem());
    let ders = x509::pem_certificates(&pem);
    assert_eq!(ders.len(), 2);
    assert_eq!(ders.first().map(Vec::as_slice), Some(cert.der().as_ref()));
    let parsed = parse_certificate(&ders[0]).expect("parse");
    assert_eq!(parsed.shape.key.bits, Some(384));
}

// ---------------------------------------------------------------------------------------
// Hand-assembled DER (RSA key, chosen name and extension layouts).
// ---------------------------------------------------------------------------------------

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    let n = content.len();
    if n < 0x80 {
        v.push(n as u8);
    } else if n < 0x100 {
        v.extend_from_slice(&[0x81, n as u8]);
    } else {
        v.extend_from_slice(&[0x82, (n >> 8) as u8, n as u8]);
    }
    v.extend_from_slice(content);
    v
}

fn cat(parts: &[Vec<u8>]) -> Vec<u8> {
    parts.concat()
}

const C: &[u8] = &[0x55, 0x04, 0x06];
const ST: &[u8] = &[0x55, 0x04, 0x08];
const L: &[u8] = &[0x55, 0x04, 0x07];
const O: &[u8] = &[0x55, 0x04, 0x0a];
const OU: &[u8] = &[0x55, 0x04, 0x0b];
const CN: &[u8] = &[0x55, 0x04, 0x03];
const SKI: &[u8] = &[0x55, 0x1d, 0x0e];
const AKI: &[u8] = &[0x55, 0x1d, 0x23];
const BC: &[u8] = &[0x55, 0x1d, 0x13];
const KU: &[u8] = &[0x55, 0x1d, 0x0f];
const EKU: &[u8] = &[0x55, 0x1d, 0x25];
const SHA256_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
const RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];

fn name(oids: &[&[u8]]) -> Vec<u8> {
    let rdns: Vec<Vec<u8>> = oids
        .iter()
        .map(|o| tlv(0x31, &tlv(0x30, &cat(&[tlv(0x06, o), tlv(0x13, b"XX")]))))
        .collect();
    tlv(0x30, &cat(&rdns))
}

fn hand_cert(issuer: &[&[u8]], subject: &[&[u8]], exts: &[&[u8]]) -> Vec<u8> {
    let alg = tlv(0x30, &cat(&[tlv(0x06, SHA256_RSA), tlv(0x05, &[])]));
    let mut modulus = vec![0x00, 0xc0];
    modulus.extend_from_slice(&[0x5a; 255]);
    let rsa_key = tlv(0x30, &cat(&[tlv(0x02, &modulus), tlv(0x02, &[1, 0, 1])]));
    let mut bits = vec![0];
    bits.extend_from_slice(&rsa_key);
    let spki = tlv(
        0x30,
        &cat(&[
            tlv(0x30, &cat(&[tlv(0x06, RSA), tlv(0x05, &[])])),
            tlv(0x03, &bits),
        ]),
    );
    let mut tbs_parts = vec![
        tlv(0xa0, &tlv(0x02, &[2])),
        tlv(0x02, &[0x00, 0x9a, 0x01]),
        alg.clone(),
        name(issuer),
        tlv(
            0x30,
            &cat(&[tlv(0x17, b"200101000000Z"), tlv(0x18, b"20300101000000Z")]),
        ),
        name(subject),
        spki,
    ];
    if !exts.is_empty() {
        let list: Vec<Vec<u8>> = exts
            .iter()
            .map(|o| tlv(0x30, &cat(&[tlv(0x06, o), tlv(0x04, &tlv(0x04, &[7; 20]))])))
            .collect();
        tbs_parts.push(tlv(0xa3, &tlv(0x30, &cat(&list))));
    }
    let mut sig = vec![0];
    sig.extend_from_slice(&[0x33; 256]);
    tlv(
        0x30,
        &cat(&[tlv(0x30, &cat(&tbs_parts)), alg, tlv(0x03, &sig)]),
    )
}

#[test]
fn hand_assembled_rsa_certificate_shape() {
    let der = hand_cert(&[C, CN], &[C, O, CN], &[SKI, BC]);
    let cert = parse_certificate(&der).expect("parse");
    let s = &cert.shape;
    assert_eq!(s.key.key_type, "rsa");
    assert_eq!(s.key.bits, Some(2048));
    assert_eq!(s.key.algorithm.params, AlgorithmParams::Null);
    assert!(s.serial_leading_zero);
    assert_eq!(s.serial_len, 3);
    assert_eq!(s.serial_nominal_len(), 2);
    assert!(s.canonical().contains("\nserial=len:2,neg:0\n"));
    assert_eq!(s.validity.not_after_encoding, "GeneralizedTime");
    // 2020-01-01 → 2030-01-01: 3653 days.
    assert_eq!(s.validity.span_seconds, Some(3653 * 86_400));
    assert!(!s.self_issued);
    assert_eq!(s.signature_len, Some(256));
    assert_eq!(
        s.canonical().lines().find(|l| l.starts_with("issuer=")),
        Some("issuer=[2.5.4.6:PrintableString][2.5.4.3:PrintableString]")
    );
    assert_eq!(
        s.canonical().lines().find(|l| l.starts_with("extensions=")),
        Some("extensions=2.5.29.14,2.5.29.19(unparsed)")
    );
}

#[test]
fn shape_keeps_encoded_order_of_names_and_extensions() {
    let a =
        parse_certificate(&hand_cert(&[C, ST, L, O, OU, CN], &[CN], &[AKI, KU, EKU])).expect("a");
    let b =
        parse_certificate(&hand_cert(&[C, ST, O, L, OU, CN], &[CN], &[AKI, EKU, KU])).expect("b");
    let canonical = a.shape.canonical();
    let issuer = canonical
        .lines()
        .find(|l| l.starts_with("issuer="))
        .expect("issuer line");
    let oids: Vec<&str> = issuer
        .trim_start_matches("issuer=[")
        .trim_end_matches(']')
        .split("][")
        .map(|a| a.split(':').next().unwrap_or(""))
        .collect();
    assert_eq!(
        oids,
        [
            "2.5.4.6", "2.5.4.8", "2.5.4.7", "2.5.4.10", "2.5.4.11", "2.5.4.3"
        ]
    );
    let fields: Vec<String> = compare_shapes(&a.shape, &b.shape)
        .into_iter()
        .map(|d| d.field)
        .collect();
    assert_eq!(fields, ["issuer", "extensions"]);
}

#[test]
fn truncated_and_garbage_certificates_error_without_panic() {
    let der = hand_cert(&[C, CN], &[CN], &[SKI]);
    for n in 0..der.len() {
        let _ = parse_certificate(der.get(..n).unwrap_or(&[]));
    }
    assert!(parse_certificate(&[0x30, 0x03, 0x02, 0x01]).is_err());
}

/// JA4X example values published in the JA4+ README. The certificates' attribute and
/// extension OID lists are not published; they were recovered by searching SHA-256
/// pre-images over common OIDs, which pins down the format (hex of OID content octets,
/// comma separated) unambiguously.
#[cfg(feature = "ja4plus")]
#[test]
fn ja4x_reproduces_published_examples() {
    type Oids<'a> = &'a [&'a [u8]];
    let cases: [(Oids, Oids, Oids, &str); 4] = [
        // Cobalt Strike.
        (
            &[C, ST, L, O, OU, CN],
            &[C, ST, L, O, OU, CN],
            &[SKI],
            "2166164053c1_2166164053c1_30d204a01551",
        ),
        // Pikabot.
        (
            &[C, ST, O, OU, L, CN],
            &[C, ST, O, OU, L, CN],
            &[SKI, AKI, BC],
            "1a59268f55e5_1a59268f55e5_795797892f9c",
        ),
        // SoftEther VPN.
        (
            &[CN, O, OU, C],
            &[CN, O, OU, C],
            &[BC, KU, EKU],
            "d55f458d5a6c_d55f458d5a6c_0fc8c171b6ae",
        ),
        // Qakbot (no extensions).
        (
            &[C, ST, L, O, CN],
            &[C, OU, CN],
            &[],
            "2bab15409345_af684594efb4_000000000000",
        ),
    ];
    for (issuer, subject, exts, want) in cases {
        let cert = parse_certificate(&hand_cert(issuer, subject, exts)).expect("parse");
        assert_eq!(x509::ja4x(&cert).ja4x, want);
    }
    let cert = parse_certificate(&hand_cert(&[CN], &[CN], &[SKI, BC])).expect("parse");
    assert_eq!(x509::ja4x(&cert).ja4x_r, "550403_550403_551d0e,551d13");
}
