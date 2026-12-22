//! Signature authentication with certificates built in the test: the verdicts a real initiator
//! cannot produce (a wrong signature, a forged or unconstrained chain) and the cases that run
//! without Docker. `tests/interop.rs` covers the same code against strongSwan.
//!
//! Keys are fixed scalars and signatures are deterministic (RFC 6979), so nothing here is
//! random.

mod support;

use std::str::FromStr;
use std::time::Duration;

use p256::ecdsa::signature::hazmat::PrehashSigner;
use p256::ecdsa::{DerSignature, Signature, SigningKey, signature::Signer};
use proptest::collection::vec;
use proptest::prelude::*;
use rsh_proto_ike::codec::{AuthV2, Body, CertLike, IdV1, Payload, pt};
use rsh_proto_ike::crypto::ikev1::{self, Phase1};
use rsh_proto_ike::crypto::{EncrAlg, HashAlg, ikev2};
use rsh_proto_ike::event::SignatureVerdict;
use rsh_proto_ike::persona::{SignatureAnswer, SignatureAuth};
use rsh_proto_ike::{Action, IkePersona};
use sha2::{Digest, Sha256};
use support::*;
use x509_cert::Certificate;
use x509_cert::TbsCertificate;
use x509_cert::builder::profile::BuilderProfile;
use x509_cert::builder::{Builder, CertificateBuilder};
use x509_cert::der::{Encode, EncodePem, pem::LineEnding};
use x509_cert::ext::pkix::{BasicConstraints, KeyUsage, KeyUsages};
use x509_cert::ext::{Extension, ToExtension};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::{SubjectPublicKeyInfoOwned, SubjectPublicKeyInfoRef};
use x509_cert::time::{Time, Validity};

/// 2020-01-01 and 2035-01-01: around the harness clock.
const NOT_BEFORE: u64 = 1_577_836_800;
const NOT_AFTER: u64 = 2_051_222_400;

fn key(n: u8) -> SigningKey {
    SigningKey::from_slice(&[n; 32]).expect("scalar below the order")
}

#[derive(Clone, Default)]
struct Constraints {
    basic: Option<(bool, Option<u8>)>,
    usage: Option<KeyUsages>,
}

struct Profile {
    subject: Name,
    issuer: Name,
    constraints: Constraints,
}

impl BuilderProfile for Profile {
    fn get_issuer(&self, _: &Name) -> Name {
        self.issuer.clone()
    }

    fn get_subject(&self) -> Name {
        self.subject.clone()
    }

    fn build_extensions(
        &self,
        _: SubjectPublicKeyInfoRef<'_>,
        _: SubjectPublicKeyInfoRef<'_>,
        tbs: &TbsCertificate,
    ) -> Result<Vec<Extension>, x509_cert::builder::Error> {
        let mut out = Vec::new();
        if let Some((ca, path_len_constraint)) = self.constraints.basic {
            let basic = BasicConstraints {
                ca,
                path_len_constraint,
            };
            out.push((true, &basic).to_extension(tbs.subject(), &out)?);
        }
        if let Some(usage) = self.constraints.usage {
            let usage = KeyUsage(usage.into());
            out.push((true, &usage).to_extension(tbs.subject(), &out)?);
        }
        Ok(out)
    }
}

struct Holder {
    key: SigningKey,
    cert: Certificate,
}

impl Holder {
    fn der(&self) -> Vec<u8> {
        self.cert.to_der().expect("DER")
    }

    fn pem(&self) -> String {
        self.cert.to_pem(LineEnding::LF).expect("PEM")
    }
}

fn holder(
    name: &'static str,
    scalar: u8,
    issuer: Option<&Holder>,
    constraints: Constraints,
    not_after: u64,
) -> Holder {
    let key = key(scalar);
    let subject = Name::from_str(&format!("CN={name}")).expect("name");
    let profile = Profile {
        issuer: issuer.map_or_else(
            || subject.clone(),
            |i| i.cert.tbs_certificate().subject().clone(),
        ),
        subject,
        constraints,
    };
    let time = |s| {
        Time::UtcTime(
            x509_cert::der::asn1::UtcTime::from_unix_duration(Duration::from_secs(s))
                .expect("time"),
        )
    };
    let builder = CertificateBuilder::new(
        profile,
        SerialNumber::from(u32::from(scalar)),
        Validity::new(time(NOT_BEFORE), time(not_after)),
        SubjectPublicKeyInfoOwned::from_key(key.verifying_key()).expect("spki"),
    )
    .expect("builder");
    let signer = issuer.map_or(&key, |i| &i.key);
    let cert = builder
        .build::<_, DerSignature>(signer)
        .expect("certificate");
    Holder { key, cert }
}

fn ca() -> Constraints {
    Constraints {
        basic: Some((true, None)),
        usage: Some(KeyUsages::KeyCertSign),
    }
}

fn root() -> Holder {
    holder("root", 1, None, ca(), NOT_AFTER)
}

fn leaf(issuer: &Holder) -> Holder {
    holder("leaf", 9, Some(issuer), Constraints::default(), NOT_AFTER)
}

fn config(anchor: &Holder) -> SignatureAuth {
    SignatureAuth {
        trust_anchors: vec![anchor.pem()],
        check_validity: true,
        max_chain: 8,
        on_valid: SignatureAnswer::Policy,
        on_untrusted: SignatureAnswer::Policy,
        on_invalid: SignatureAnswer::Reject,
        on_unverifiable: SignatureAnswer::Reject,
    }
}

/// What the responder concluded from one attempt.
struct Verdict {
    verdict: SignatureVerdict,
    detail: Option<String>,
    matches: Option<bool>,
    chain: Vec<String>,
    asked_policy: bool,
}

fn cert_payload(der: Vec<u8>, ptype: u8) -> Payload {
    Payload::new(
        ptype,
        0,
        Body::Cert(CertLike {
            encoding: 4,
            data: der,
        }),
    )
}

fn verdict_of(h: &Harness, actions: &[Action]) -> Verdict {
    let c = credentials(&h.events()).pop().expect("a credential");
    let check = c.signature.clone().expect("a verification");
    Verdict {
        verdict: check.verdict,
        detail: check.detail,
        matches: c.matches_persona_key,
        chain: check.chain.iter().map(|i| i.subject.clone()).collect(),
        asked_policy: !authorizations(actions).is_empty(),
    }
}

/// IKEv2: IKE_SA_INIT, then IKE_AUTH with AUTH method 9 signed by `signer` and the
/// certificates given.
fn v2_attempt(persona: IkePersona, signer: &SigningKey, certs: Vec<Vec<u8>>) -> Verdict {
    let (h, actions) = v2_exchange(persona, certs, |signed| {
        let sig: Signature = signer.sign(signed);
        (9, sig.to_bytes().to_vec())
    });
    verdict_of(&h, &actions)
}

/// IKE_SA_INIT and IKE_AUTH; `auth` makes the AUTH method and data from the signed octets.
fn v2_exchange(
    persona: IkePersona,
    certs: Vec<Vec<u8>>,
    auth: impl FnOnce(&[u8]) -> (u8, Vec<u8>),
) -> (Harness, Vec<Action>) {
    let mut h = Harness::with(
        persona,
        support::config(),
        5,
        std::sync::Arc::new(TestAuth::default()),
    );
    let mut c = V2Client::new(3, v2_sa(vec![v2_cbc_proposal(19)]), 19);
    let m1 = c.sa_init();
    let mut s = c.session(&one_send(&h.send(PEER, LOCAL, &m1)));
    let idi = V2Session::idi(3, b"alice@example.test");
    let idi_b = Payload::new(pt::V2_IDI, 0, Body::IdV2(idi.clone()))
        .encode_body()
        .unwrap();
    let signed = ikev2::signed_octets(s.suite.prf, &s.msg1, &s.nr, &s.keys.sk_pi, &idi_b);
    let (method, data) = auth(&signed);
    let mut inner = vec![Payload::new(pt::V2_IDI, 0, Body::IdV2(idi))];
    inner.extend(certs.into_iter().map(|d| cert_payload(d, pt::V2_CERT)));
    inner.push(Payload::new(
        pt::V2_AUTH,
        0,
        Body::AuthV2(AuthV2 {
            method,
            reserved: vec![0; 3],
            data,
        }),
    ));
    inner.extend(child_payloads());
    let msg = s.sealed(35, inner);
    let actions = h.send(PEER, LOCAL, &msg);
    (h, actions)
}

fn v2_persona(anchor: &Holder) -> IkePersona {
    let mut p = persona("gateway-a");
    p.ikev2.as_mut().unwrap().auth.signature = Some(config(anchor));
    p
}

#[test]
fn a_certificate_under_the_anchor_is_valid_and_the_farm_is_asked() {
    let root = root();
    let alice = leaf(&root);
    let v = v2_attempt(v2_persona(&root), &alice.key, vec![alice.der()]);
    assert_eq!(v.verdict, SignatureVerdict::Valid, "{:?}", v.detail);
    assert_eq!(v.matches, Some(true));
    assert_eq!(v.chain, ["CN=leaf"]);
    assert!(v.asked_policy);
}

#[test]
fn a_signature_of_another_key_is_bad_and_refused_without_asking() {
    let root = root();
    let alice = leaf(&root);
    let v = v2_attempt(v2_persona(&root), &key(44), vec![alice.der()]);
    assert_eq!(v.verdict, SignatureVerdict::BadSignature, "{:?}", v.detail);
    assert_eq!(v.matches, Some(false));
    assert!(!v.asked_policy, "on_invalid is reject");
}

#[test]
fn an_intermediate_authority_is_followed() {
    let root = root();
    let int = holder("int", 2, Some(&root), ca(), NOT_AFTER);
    let alice = leaf(&int);
    let v = v2_attempt(v2_persona(&root), &alice.key, vec![alice.der(), int.der()]);
    assert_eq!(v.verdict, SignatureVerdict::Valid, "{:?}", v.detail);
    assert_eq!(v.chain, ["CN=leaf", "CN=int"]);
}

/// Anyone holding a certificate of the authority can sign another: the chain must not be
/// accepted on names and signatures alone.
#[test]
fn a_chain_through_a_certificate_that_is_not_an_authority_is_untrusted() {
    let root = root();
    for (name, constraints) in [
        ("no constraints", Constraints::default()),
        (
            "cA false",
            Constraints {
                basic: Some((false, None)),
                usage: None,
            },
        ),
        (
            "no keyCertSign",
            Constraints {
                basic: Some((true, None)),
                usage: Some(KeyUsages::DigitalSignature),
            },
        ),
    ] {
        let middle = holder("middle", 2, Some(&root), constraints, NOT_AFTER);
        let forged = leaf(&middle);
        let v = v2_attempt(
            v2_persona(&root),
            &forged.key,
            vec![forged.der(), middle.der()],
        );
        assert_eq!(
            v.verdict,
            SignatureVerdict::Untrusted,
            "{name}: {:?}",
            v.detail
        );
        assert_eq!(v.matches, Some(false), "{name}");
    }
}

#[test]
fn a_path_length_constraint_limits_the_authorities_below() {
    let root = root();
    let narrow = holder(
        "narrow",
        2,
        Some(&root),
        Constraints {
            basic: Some((true, Some(0))),
            usage: None,
        },
        NOT_AFTER,
    );
    // Allowed to sign end certificates...
    let alice = leaf(&narrow);
    let v = v2_attempt(
        v2_persona(&root),
        &alice.key,
        vec![alice.der(), narrow.der()],
    );
    assert_eq!(v.verdict, SignatureVerdict::Valid, "{:?}", v.detail);
    // ...but not another authority.
    let lower = holder("lower", 3, Some(&narrow), ca(), NOT_AFTER);
    let alice = leaf(&lower);
    let v = v2_attempt(
        v2_persona(&root),
        &alice.key,
        vec![alice.der(), lower.der(), narrow.der()],
    );
    assert_eq!(v.verdict, SignatureVerdict::Untrusted, "{:?}", v.detail);
}

#[test]
fn expiry_absence_and_garbage_each_have_their_verdict() {
    let root = root();
    let old = holder(
        "leaf",
        9,
        Some(&root),
        Constraints::default(),
        NOT_BEFORE + 1,
    );
    let v = v2_attempt(v2_persona(&root), &old.key, vec![old.der()]);
    assert_eq!(v.verdict, SignatureVerdict::Expired);
    assert_eq!(v.matches, Some(false));

    let alice = leaf(&root);
    let v = v2_attempt(v2_persona(&root), &alice.key, vec![]);
    assert_eq!(v.verdict, SignatureVerdict::NoCertificate);
    assert_eq!(v.matches, None);
    assert!(!v.asked_policy, "on_unverifiable is reject");

    let v = v2_attempt(v2_persona(&root), &alice.key, vec![vec![0x30, 0x82, 0xff]]);
    assert_eq!(v.verdict, SignatureVerdict::Malformed, "{:?}", v.detail);

    // A certificate of another authority.
    let other = holder("root", 7, None, ca(), NOT_AFTER);
    let stranger = leaf(&other);
    let v = v2_attempt(v2_persona(&root), &stranger.key, vec![stranger.der()]);
    assert_eq!(v.verdict, SignatureVerdict::Untrusted);
}

/// IKEv1 main mode with ECDSA-256: HASH_I is computed with SHA-256 as PRF even when the
/// proposal negotiated SHA-1, and signed as it is.
#[test]
fn ikev1_ecdsa_signs_the_curve_hash_of_the_identity_proof() {
    let root = root();
    let alice = leaf(&root);
    for (prf_over_hash_i, expected) in [
        (HashAlg::Sha256, SignatureVerdict::Valid),
        // The negotiated PRF (SHA-1 here) is not what these initiators sign.
        (HashAlg::Sha1, SignatureVerdict::BadSignature),
    ] {
        let mut p = persona("gateway-a");
        let v1 = p.ikev1.as_mut().unwrap();
        v1.main_mode_signature = Some(config(&root));
        v1.aggressive_mode = false;
        for t in &mut v1.transforms {
            t.auth_method = vec![9];
        }
        let mut h = Harness::with(
            p,
            support::config(),
            5,
            std::sync::Arc::new(TestAuth::default()),
        );
        let mut c = V1Client::new(
            4,
            &[V1Offer {
                auth: 9,
                ..V1_AES128_SHA1_PSK_G2
            }],
        );
        let mm2 = one_send(&h.send(PEER, LOCAL, &c.mm1()));
        let mm3 = c.mm3(&mm2, None);
        let mm4 = one_send(&h.send(PEER, LOCAL, &mm3));
        c.read_mm4(&mm4);
        let skeyid = ikev1::skeyid_sig(HashAlg::Sha1, &c.ni, &c.nr, &c.shared);
        let g_xi = c.g_xi();
        let phase1 = Phase1 {
            g_xi: &g_xi,
            g_xr: &c.g_xr,
            cky_i: &c.i_spi,
            cky_r: &c.r_spi,
            sai_b: &c.sai_b,
        };
        let keys = ikev1::derive(
            HashAlg::Sha1,
            &skeyid,
            &c.shared,
            &phase1,
            EncrAlg::AesCbc { key_bits: 128 },
        )
        .expect("keys");
        let hash_i = ikev1::hash_i(prf_over_hash_i, &skeyid, &phase1, &c.idii_b());
        let digest: [u8; 32] = if hash_i.len() == 32 {
            hash_i.clone().try_into().unwrap()
        } else {
            // 20 octets of SHA-1: what a signer of the negotiated-PRF value would hash.
            Sha256::digest(&hash_i).into()
        };
        let sig: Signature = alice.key.sign_prehash(&digest).expect("sign");
        let idii: IdV1 = c.idii.clone();
        let mm5 = c.encrypted(
            2,
            0,
            EncrAlg::AesCbc { key_bits: 128 },
            &keys.enc_key,
            &keys.iv,
            vec![
                Payload::new(pt::V1_ID, 0, Body::IdV1(idii)),
                cert_payload(alice.der(), pt::V1_CERT),
                Payload::new(
                    pt::V1_SIG,
                    0,
                    Body::Sig {
                        data: sig.to_bytes().to_vec(),
                    },
                ),
            ],
        );
        let actions = h.send(PEER, LOCAL, &mm5);
        let v = verdict_of(&h, &actions);
        assert_eq!(v.verdict, expected, "{prf_over_hash_i:?}: {:?}", v.detail);
        assert_eq!(v.asked_policy, expected == SignatureVerdict::Valid);
    }
}

/// RFC 7427 "Digital Signature" (method 14): ECDSA values are DER by convention, `r ‖ s` is
/// accepted too; an algorithm the crate does not serve cannot be verified.
#[test]
fn method_14_takes_der_or_raw_ecdsa_and_refuses_unknown_algorithms() {
    // AlgorithmIdentifier of ecdsa-with-SHA256 (1.2.840.10045.4.3.2) and one that is not.
    const ECDSA_SHA256: &[u8] = &[
        0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02,
    ];
    const ED25519: &[u8] = &[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70];
    let root = root();
    let alice = leaf(&root);
    let cases = [
        (ECDSA_SHA256, true, SignatureVerdict::Valid),
        (ECDSA_SHA256, false, SignatureVerdict::Valid),
        (ED25519, false, SignatureVerdict::Unsupported),
    ];
    for (algorithm, der, expected) in cases {
        let (h, actions) = v2_exchange(v2_persona(&root), vec![alice.der()], |signed| {
            let sig: Signature = alice.key.sign(signed);
            let mut data = vec![u8::try_from(algorithm.len()).unwrap()];
            data.extend_from_slice(algorithm);
            if der {
                data.extend_from_slice(sig.to_der().as_bytes());
            } else {
                data.extend_from_slice(&sig.to_bytes());
            }
            (14, data)
        });
        let v = verdict_of(&h, &actions);
        assert_eq!(v.verdict, expected, "der {der}: {:?}", v.detail);
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 96, ..ProptestConfig::default() })]

    /// Certificates, chains, methods and signatures of any content: a verdict or a refusal,
    /// never a panic and never `valid` without the right key.
    #[test]
    fn arbitrary_certificates_and_signatures(
        flips in vec((any::<usize>(), 1u8..=255), 0..6),
        cut in any::<Option<usize>>(),
        extra in vec(vec(any::<u8>(), 0..80), 0..4),
        method in any::<u8>(),
        data in vec(any::<u8>(), 0..160),
    ) {
        let root = root();
        let int = holder("int", 2, Some(&root), ca(), NOT_AFTER);
        let alice = leaf(&int);
        let mut damaged = alice.der();
        for (i, x) in flips {
            let n = damaged.len();
            damaged[i % n] ^= x;
        }
        if let Some(c) = cut {
            let n = damaged.len();
            damaged.truncate(c % (n + 1));
        }
        let mut certs = vec![damaged, int.der()];
        certs.extend(extra);
        let (h, _) = v2_exchange(v2_persona(&root), certs, |_| (method, data));
        for c in credentials(&h.events()) {
            if let Some(check) = c.signature {
                prop_assert_ne!(check.verdict, SignatureVerdict::Valid);
            }
        }
    }
}

/// The reserved field of the key exchange payload sent is the persona's.
#[test]
fn the_key_exchange_reserved_field_is_the_personas() {
    for reserved in [0u16, 0x1234] {
        let mut p = persona("gateway-a");
        p.ikev2.as_mut().unwrap().ke_reserved = reserved;
        let mut h = Harness::with(
            p,
            support::config(),
            5,
            std::sync::Arc::new(TestAuth::default()),
        );
        let mut c = V2Client::new(3, v2_sa(vec![v2_cbc_proposal(19)]), 19);
        let response = parse(&one_send(&h.send(PEER, LOCAL, &c.sa_init())));
        let ke = response
            .payloads
            .iter()
            .find_map(|p| match &p.body {
                Body::KeV2(k) => Some(k),
                _ => None,
            })
            .expect("KE");
        assert_eq!(ke.reserved, reserved);
    }
}
