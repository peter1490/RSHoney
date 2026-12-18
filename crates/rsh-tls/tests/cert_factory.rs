//! Certificate factory: the template controls field order, string types, serial, validity
//! encoding, key, signature algorithm and extension order, byte for byte.

mod common;

use std::process::Command;

use common::{chain_template, find_tool, scratch_dir};
use rsh_base::TestEnv;
use rsh_tls::cert::{self, CertTemplate, CertVersion, SerialSpec, TimeEncoding, TimeSpec};

const T0: u64 = 1_767_225_600; // 2026-01-01T00:00:00Z

fn env() -> TestEnv {
    TestEnv::new(T0, 77)
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn oid_tlv(dotted_der: &[u8]) -> Vec<u8> {
    let mut v = vec![0x06, u8::try_from(dotted_der.len()).unwrap_or(0)];
    v.extend_from_slice(dotted_der);
    v
}

fn leaf_template() -> CertTemplate {
    chain_template("illustrative-chain-rsa.yaml").leaf
}

fn self_signed(t: &CertTemplate) -> Vec<u8> {
    match cert::self_signed(t, &env()) {
        Ok(c) => c.der,
        Err(e) => panic!("generate: {e}"),
    }
}

#[test]
fn subject_order_and_string_types_follow_template() {
    let der = self_signed(&leaf_template());
    // C=ZZ (PrintableString), O=Example Test Org (UTF8String), CN=localhost (UTF8String).
    let c = [
        0x31, 0x0b, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02, b'Z', b'Z',
    ];
    let mut o = vec![
        0x31, 0x19, 0x30, 0x17, 0x06, 0x03, 0x55, 0x04, 0x0a, 0x0c, 0x10,
    ];
    o.extend_from_slice(b"Example Test Org");
    let mut cn = vec![
        0x31, 0x12, 0x30, 0x10, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x09,
    ];
    cn.extend_from_slice(b"localhost");
    let mut name = c.to_vec();
    name.extend_from_slice(&o);
    name.extend_from_slice(&cn);
    assert!(
        find(&der, &name).is_some(),
        "subject RDNs not in template order/encoding"
    );

    // Reordered template, other string types: the bytes follow.
    let mut t = leaf_template();
    t.subject.reverse();
    for rdn in &mut t.subject {
        if let cert::RdnSpec::Single(a) = rdn {
            a.encoding = cert::StringEncoding::Teletex;
        }
    }
    let der2 = self_signed(&t);
    let mut cn_t = vec![
        0x31, 0x12, 0x30, 0x10, 0x06, 0x03, 0x55, 0x04, 0x03, 0x14, 0x09,
    ];
    cn_t.extend_from_slice(b"localhost");
    let pos_cn = find(&der2, &cn_t);
    let pos_c = find(
        &der2,
        &[0x06, 0x03, 0x55, 0x04, 0x06, 0x14, 0x02, b'Z', b'Z'],
    );
    assert!(pos_cn.is_some() && pos_c.is_some());
    assert!(pos_cn < pos_c, "CN must now come first");
}

#[test]
fn issuer_of_leaf_is_subject_of_root() {
    let chain = match cert::generate(&chain_template("illustrative-chain-rsa.yaml"), &env()) {
        Ok(c) => c,
        Err(e) => panic!("{e}"),
    };
    assert_eq!(chain.certs.len(), 2);
    assert_eq!(
        chain.chain_to_send().len(),
        1,
        "root not sent unless send_root"
    );
    let mut root_cn = vec![0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 0x11];
    root_cn.extend_from_slice(b"Example Test Root");
    let leaf = chain
        .certs
        .first()
        .map(|c| c.der.clone())
        .unwrap_or_default();
    assert!(
        find(&leaf, &root_cn).is_some(),
        "leaf issuer carries the root's name with its encoding"
    );
}

#[test]
fn serial_signature_and_key_follow_template() {
    let mut t = leaf_template();
    t.serial = SerialSpec::Fixed {
        hex: "00ff10".into(),
    };
    let der = self_signed(&t);
    assert!(
        find(&der, &[0x02, 0x03, 0x00, 0xff, 0x10]).is_some(),
        "fixed serial bytes verbatim"
    );
    // sha256WithRSAEncryption with NULL parameters.
    let alg = [
        0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00,
    ];
    assert!(find(&der, &alg).is_some());
    t.rsa_null_params = false;
    let der = self_signed(&t);
    assert!(find(&der, &alg).is_none());
    assert!(
        find(
            &der,
            &[
                0x30, 0x0b, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b
            ]
        )
        .is_some()
    );

    // Random serial: requested length, positive.
    let mut t = leaf_template();
    t.serial = SerialSpec::Random {
        bytes: 9,
        positive: true,
    };
    let a = self_signed(&t);
    let pos = find(&a, &[0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x09])
        .unwrap_or_else(|| panic!("serial header"));
    assert!(a.get(pos + 7).is_some_and(|b| *b < 0x80));

    // Key size.
    let mut t = leaf_template();
    t.key = cert::KeySpec::Rsa {
        bits: 1024,
        exponent: 65537,
    };
    let c = cert::self_signed(&t, &env()).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(c.key.bits(), 1024);
}

#[test]
fn extension_order_follows_template() {
    let der = self_signed(&leaf_template());
    let oids: [&[u8]; 6] = [
        &[0x55, 0x1d, 0x13], // basicConstraints
        &[0x55, 0x1d, 0x0f], // keyUsage
        &[0x55, 0x1d, 0x25], // extKeyUsage
        &[0x55, 0x1d, 0x11], // subjectAltName
        &[0x55, 0x1d, 0x0e], // subjectKeyIdentifier
        &[0x55, 0x1d, 0x23], // authorityKeyIdentifier
    ];
    let pos: Vec<usize> = oids
        .iter()
        .map(|o| find(&der, &oid_tlv(o)).unwrap_or(usize::MAX))
        .collect();
    assert!(pos.iter().all(|p| *p != usize::MAX), "{pos:?}");
    assert!(
        pos.windows(2).all(|w| w[0] < w[1]),
        "extension order {pos:?}"
    );

    let mut t = leaf_template();
    t.extensions.reverse();
    let der = self_signed(&t);
    let pos: Vec<usize> = oids
        .iter()
        .map(|o| find(&der, &oid_tlv(o)).unwrap_or(usize::MAX))
        .collect();
    assert!(
        pos.windows(2).all(|w| w[0] > w[1]),
        "reversed order {pos:?}"
    );
}

#[test]
fn validity_encoding_follows_template() {
    let mut t = leaf_template();
    t.validity.not_before = TimeSpec::Absolute {
        time: "2049-12-31T23:59:59Z".into(),
    };
    t.validity.not_after = TimeSpec::Absolute {
        time: "2050-01-01T00:00:00Z".into(),
    };
    t.validity.encoding = TimeEncoding::Auto;
    let der = self_signed(&t);
    assert!(
        find(&der, b"\x17\x0d491231235959Z").is_some(),
        "UTCTime before 2050"
    );
    assert!(
        find(&der, b"\x18\x0f20500101000000Z").is_some(),
        "GeneralizedTime from 2050"
    );
    t.validity.encoding = TimeEncoding::GeneralizedTime;
    let der = self_signed(&t);
    assert!(find(&der, b"\x18\x0f20491231235959Z").is_some());

    // Relative with minute truncation: seconds are zero.
    let mut t = leaf_template();
    t.validity.not_before = TimeSpec::Relative { seconds: -4_000 };
    t.validity.truncate = cert::Truncate::Minute;
    let der = self_signed(&t);
    // 2026-01-01T00:00:00Z - 4000 s = 2025-12-31T22:53:20Z, truncated to 22:53:00.
    assert!(find(&der, b"\x17\x0d251231225300Z").is_some());
}

#[test]
fn v1_certificates_have_no_version_or_extensions() {
    let mut t = leaf_template();
    t.version = CertVersion::V1;
    t.extensions.clear();
    let der = self_signed(&t);
    assert!(find(&der, &[0xa0, 0x03, 0x02, 0x01, 0x02]).is_none());
    assert!(find(&der, &oid_tlv(&[0x55, 0x1d, 0x13])).is_none());
}

#[test]
fn generation_is_deterministic_for_a_seed() {
    let a = cert::generate(&chain_template("illustrative-chain-ecdsa.yaml"), &env())
        .unwrap_or_else(|e| panic!("{e}"));
    let b = cert::generate(&chain_template("illustrative-chain-ecdsa.yaml"), &env())
        .unwrap_or_else(|e| panic!("{e}"));
    let da: Vec<Vec<u8>> = a.certs.iter().map(|c| c.der.clone()).collect();
    let db: Vec<Vec<u8>> = b.certs.iter().map(|c| c.der.clone()).collect();
    assert_eq!(da, db);
    assert_eq!(da.len(), 3);
}

#[test]
fn openssl_parses_and_verifies_generated_chains() {
    let Some(openssl) = find_tool(&[
        "/opt/homebrew/bin/openssl",
        "/usr/local/bin/openssl",
        "openssl",
    ]) else {
        eprintln!("SKIP: openssl not found");
        return;
    };
    let dir = scratch_dir("certs");
    let now = common::now_env(1);
    for f in [
        "illustrative-chain-rsa.yaml",
        "illustrative-chain-ecdsa.yaml",
    ] {
        let chain = cert::generate(&chain_template(f), &now).unwrap_or_else(|e| panic!("{e}"));
        let leaf = dir.join("leaf.pem");
        let root = dir.join("root.pem");
        let untrusted = dir.join("untrusted.pem");
        let pem = |c: &cert::GeneratedCert| cert::to_pem("CERTIFICATE", &c.der);
        let _ = std::fs::write(&leaf, chain.certs.first().map(pem).unwrap_or_default());
        let _ = std::fs::write(&root, chain.certs.last().map(pem).unwrap_or_default());
        let mids: String = chain
            .certs
            .iter()
            .skip(1)
            .take(chain.certs.len().saturating_sub(2))
            .map(pem)
            .collect();
        let mut args = vec![
            "verify".to_string(),
            "-CAfile".into(),
            root.display().to_string(),
        ];
        if !mids.is_empty() {
            let _ = std::fs::write(&untrusted, mids);
            args.push("-untrusted".into());
            args.push(untrusted.display().to_string());
        }
        args.push(leaf.display().to_string());
        let out = Command::new(&openssl)
            .args(&args)
            .output()
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(
            out.status.success(),
            "{f}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text = Command::new(&openssl)
            .args(["x509", "-noout", "-subject", "-nameopt", "RFC2253", "-in"])
            .arg(&leaf)
            .output()
            .unwrap_or_else(|e| panic!("{e}"));
        let subject = String::from_utf8_lossy(&text.stdout).to_string();
        if f.contains("rsa") {
            // RFC 2253 prints the RDN sequence last-to-first.
            assert_eq!(
                subject.trim(),
                "subject=CN=localhost,O=Example Test Org,C=ZZ"
            );
        }
    }
}
