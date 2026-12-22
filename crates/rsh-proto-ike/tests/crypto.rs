//! Known-answer and consistency tests for the cryptographic building blocks.
//!
//! Sources of the expected values:
//! - X25519: RFC 7748 §5.2 (first iteration vector) and §6.1 (Alice and Bob).
//! - MODP groups 2 and 14: computed offline with Python's `pow(2, x, p)`, where `p` comes from
//!   the RFC 2409/3526 formula `2^n - 2^(n-64) - 1 + 2^64 * (floor(2^(n-130) * pi) + k)` and the
//!   secrets are `SHA-256("rsh-ike-kat-x")` and `SHA-256("rsh-ike-kat-y")`.
//! - AES-GCM: computed offline with OpenSSL through Python's `cryptography`.
//! - Key derivations: recomputed here step by step from the RFC definitions with HMAC.

use rsh_proto_ike::crypto::cipher::{self, EncrAlg, Integ};
use rsh_proto_ike::crypto::dh::{self, DhGroup};
use rsh_proto_ike::crypto::ikev1::{self, Phase1};
use rsh_proto_ike::crypto::ikev2::{self, V2Suite};
use rsh_proto_ike::crypto::prf::HashAlg;
use sha2::Digest;

const MODP2_PUBLIC_X: &str = concat!(
    "82dc0c5425dd77a181b13e2c6287e885d85bafeaea303fa0f8d0c38d480c4e6a",
    "f39e872cdf521747e0c2083c11e3d130f7f741dd0326d93fc5f3d7adee9d8c53",
    "21e14116c965f4f83a9665405ea5f571258a5b4c79a3502c4e310d692d2a3f27",
    "7530d71bfdffea1f254798d631ba21f1ffd12a1aafcac1bfdec07d1576b3b0a4",
);
const MODP2_SHARED: &str = concat!(
    "b10fdf5e4200c8ce9ac22f1f4595001d7031988afc9ce30cb71cc14fb2f93735",
    "d4bf757dcdd5ea9efbe6dae575f46ea5c8b1a2545b25077c077d5aeef23d95fc",
    "74df946c9feb460a4191cfbf76bc01d1572d56c7d51154e905f6ccadb206fb16",
    "e0d9810f47761e5f2de55f3bacd598f8e5bfc5a0a8505bad15d04ea6e5f88fdc",
);
const MODP14_PUBLIC_X: &str = concat!(
    "601237154a3bfbc3ed7d820e23fe7db4a2460388d82c717cde1d0756dc077696",
    "706377a40e397a004ec346de0e14a43722309acf8056838495a91379715267d5",
    "a1942fa8a88ac6796f7c37c26cfe2cda08474522b5f0547d8fed5720f5126106",
    "19ba172837bd6edc1fd3d894eefdb1b5555466cd5b6e520281ed45be77e89ee5",
    "4d3bbd2f191fc74041046e168cec46833faf230b50fa81781626e79fea0359b9",
    "4bedd8f33625ef8d106dcb570c9484bc68cb5b69f8cd06bcc925e602ad620ebf",
    "b28e9851f447e6625510ca97a2f8ec37cce36e239c33ff86b05c04cb2192b7f5",
    "4b77e886950c249a261b22dda2e8a512cf80808168d34f7b183ff71d50b125c1",
);
const MODP14_SHARED: &str = concat!(
    "b6c2c517c10eff1d9f5fd15db9ea0a5a1a03a3817d50bc860950219f0a32c614",
    "b9211db59c782ada184b68bafa121e2cb68d8458ccfc785bc97e392c66dee507",
    "bc33bf794f48da75df6d1dc9e5e794e2f4d074979adb34a899874f577e489e8a",
    "217aac983b2b93aca134dc72b16955c1cb5d2a47e51adb26de96a9de57213677",
    "613e649b4bd63026a6dbbfc02d96bbb89e3207726bdf59024b3dbef869d37798",
    "c7207e6b6eaf1d7c777092d45400fd12f05e1ecbb5e2dd2d9fcb26229b33d13e",
    "adc4e637da13a9b86ecebe58d95bb20a179d98f2d340ac71798d7f2ace6be736",
    "0e70a2443a3dd6f8489d75f16bf0cb3519037820927168538b204f1cc9224a24",
);

fn h(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}

fn sha256(s: &[u8]) -> Vec<u8> {
    sha2::Sha256::digest(s).to_vec()
}

#[test]
fn x25519_rfc7748_vectors() {
    let out = dh::shared_from_secret(
        DhGroup::Curve25519,
        &h("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"),
        &h("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"),
    )
    .unwrap();
    assert_eq!(
        hex::encode(&*out),
        "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"
    );
    let a = h("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    let b = h("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
    let pa = dh::public_from_secret(DhGroup::Curve25519, &a).unwrap();
    let pb = dh::public_from_secret(DhGroup::Curve25519, &b).unwrap();
    assert_eq!(
        hex::encode(&pa),
        "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
    );
    assert_eq!(
        hex::encode(&pb),
        "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
    );
    let s1 = dh::shared_from_secret(DhGroup::Curve25519, &a, &pb).unwrap();
    let s2 = dh::shared_from_secret(DhGroup::Curve25519, &b, &pa).unwrap();
    assert_eq!(*s1, *s2);
    assert_eq!(
        hex::encode(&*s1),
        "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
    );
    // The all-zero shared secret (low-order point) is refused.
    assert!(dh::shared_from_secret(DhGroup::Curve25519, &a, &[0u8; 32]).is_err());
}

#[test]
fn modp_known_answers() {
    let x = sha256(b"rsh-ike-kat-x");
    let y = sha256(b"rsh-ike-kat-y");
    for (group, public_x, shared) in [
        (DhGroup::Modp1024, MODP2_PUBLIC_X, MODP2_SHARED),
        (DhGroup::Modp2048, MODP14_PUBLIC_X, MODP14_SHARED),
    ] {
        let gx = dh::public_from_secret(group, &x).unwrap();
        assert_eq!(hex::encode(&gx), public_x, "{group:?}");
        assert_eq!(gx.len(), group.public_len());
        let gy = dh::public_from_secret(group, &y).unwrap();
        let s = dh::shared_from_secret(group, &x, &gy).unwrap();
        assert_eq!(hex::encode(&*s), shared, "{group:?}");
        // Degenerate public values are refused.
        let mut one = vec![0u8; group.public_len()];
        *one.last_mut().unwrap() = 1;
        assert!(dh::shared_from_secret(group, &x, &one).is_err());
        assert!(dh::shared_from_secret(group, &x, &vec![0xff; group.public_len()]).is_err());
    }
}

#[test]
fn every_group_agrees_with_itself() {
    let env = rsh_base::TestEnv::new(1, 99);
    for id in [1u16, 2, 5, 14, 19, 20, 21, 31] {
        let g = DhGroup::from_id(id).unwrap();
        let a = dh::generate(g, &env).unwrap();
        let b = dh::generate(g, &env).unwrap();
        assert_eq!(a.public.len(), g.public_len(), "{g:?}");
        let s1 = a.agree(&b.public).unwrap();
        let s2 = b.agree(&a.public).unwrap();
        assert_eq!(*s1, *s2, "{g:?}");
        // A wrong-length or off-curve value is an error, never a panic.
        assert!(a.agree(&b.public[1..]).is_err(), "{g:?}");
        if matches!(id, 19..=21) {
            let mut bad = b.public.clone();
            let n = bad.len();
            bad[n - 1] ^= 1;
            assert!(a.agree(&bad).is_err(), "{g:?} off-curve");
            assert_eq!(s1.len(), g.public_len() / 2, "ECP shares the x coordinate");
        }
    }
}

#[test]
fn ikev2_key_derivation_follows_rfc7296() {
    let suite = V2Suite {
        prf: HashAlg::Sha256,
        integ: Some(Integ::HmacSha2_256_128),
        encr: EncrAlg::AesCbc { key_bits: 128 },
    };
    let (ni, nr, gir) = (vec![1u8; 32], vec![2u8; 32], vec![3u8; 64]);
    let (spi_i, spi_r) = ([4u8; 8], [5u8; 8]);
    let keys = ikev2::derive(&suite, &ni, &nr, &gir, &spi_i, &spi_r).unwrap();
    // SKEYSEED = prf(Ni | Nr, g^ir); prf+ = T1 | T2 | ..., Tn = prf(K, Tn-1 | S | n).
    let skeyseed = HashAlg::Sha256.hmac(&[ni.clone(), nr.clone()].concat(), &[&gir]);
    let seed = [ni.as_slice(), &nr, &spi_i, &spi_r].concat();
    let mut stream = Vec::new();
    let mut t: Vec<u8> = Vec::new();
    for n in 1u8..=8 {
        t = HashAlg::Sha256.hmac(&skeyseed, &[&t, &seed, &[n]]);
        stream.extend_from_slice(&t);
    }
    let parts = [32, 32, 32, 16, 16, 32, 32];
    let mut pos = 0;
    let mut expect = Vec::new();
    for l in parts {
        expect.push(stream[pos..pos + l].to_vec());
        pos += l;
    }
    let got = [
        &keys.sk_d,
        &keys.sk_ai,
        &keys.sk_ar,
        &keys.sk_ei,
        &keys.sk_er,
        &keys.sk_pi,
        &keys.sk_pr,
    ];
    for (g, e) in got.iter().zip(expect) {
        assert_eq!(g.as_slice(), e.as_slice());
    }
    // Shared-key AUTH = prf(prf(K, "Key Pad for IKEv2"), signed octets).
    let signed = ikev2::signed_octets(HashAlg::Sha256, b"msg1", &nr, &keys.sk_pi, b"idi");
    assert_eq!(
        signed,
        [
            b"msg1".as_slice(),
            &nr,
            &HashAlg::Sha256.hmac(&keys.sk_pi, &[b"idi"])
        ]
        .concat()
    );
    let auth = ikev2::psk_auth(HashAlg::Sha256, b"secret", &signed);
    let pad = HashAlg::Sha256.hmac(b"secret", &[b"Key Pad for IKEv2"]);
    assert_eq!(auth, HashAlg::Sha256.hmac(&pad, &[&signed]));
    let line = ikev2::psk_line(HashAlg::Sha256, &signed, &auth);
    assert_eq!(ikev2::check_psk_line(&line, b"secret"), Some(true));
    assert_eq!(ikev2::check_psk_line(&line, b"Secret"), Some(false));
    assert_eq!(ikev2::check_psk_line("$ikev2-psk$md4$00$00", b"x"), None);
}

#[test]
fn ikev2_encrypted_payload_round_trip_and_tamper() {
    for suite in [
        V2Suite {
            prf: HashAlg::Sha256,
            integ: Some(Integ::HmacSha2_256_128),
            encr: EncrAlg::AesCbc { key_bits: 256 },
        },
        V2Suite {
            prf: HashAlg::Sha256,
            integ: None,
            encr: EncrAlg::AesGcm16 { key_bits: 128 },
        },
        V2Suite {
            prf: HashAlg::Sha1,
            integ: Some(Integ::HmacSha1_96),
            encr: EncrAlg::TdesCbc,
        },
    ] {
        let ke = vec![7u8; suite.encr.key_len()];
        let ka = vec![8u8; suite.integ.map(|i| i.key_len()).unwrap_or(0)];
        let iv = vec![9u8; suite.encr.iv_len()];
        let block = suite.encr.block_len();
        let mut pt = b"inner payloads".to_vec();
        let pad = if suite.encr.is_aead() {
            0
        } else {
            (block - (pt.len() + 1) % block) % block
        };
        pt.extend(std::iter::repeat_n(0, pad));
        pt.push(pad as u8);
        let total = 32 + iv.len() + pt.len() + suite.icv_len();
        let mut prefix = vec![0u8; 28];
        prefix[24..28].copy_from_slice(&(total as u32).to_be_bytes());
        prefix.extend_from_slice(&[0, 0, ((total - 28) >> 8) as u8, (total - 28) as u8]);
        let msg = ikev2::seal(&suite, &ke, &ka, &prefix, &iv, &pt).unwrap();
        assert_eq!(msg.len(), total);
        let open = ikev2::open(&suite, &ke, &ka, &msg, 32).unwrap();
        assert_eq!(open, b"inner payloads");
        for i in [0usize, 30, 40, total - 1] {
            let mut bad = msg.clone();
            bad[i] ^= 0x80;
            assert!(
                ikev2::open(&suite, &ke, &ka, &bad, 32).is_err(),
                "{suite:?} byte {i}"
            );
        }
        assert!(ikev2::open(&suite, &ke, &ka, &msg[..20], 32).is_err());
    }
}

#[test]
fn ikev1_key_derivation_follows_rfc2409() {
    let prf = HashAlg::Sha1;
    let encr = EncrAlg::AesCbc { key_bits: 256 };
    let (ni, nr, gxy) = (vec![1u8; 16], vec![2u8; 16], vec![3u8; 128]);
    let (ci, cr) = ([4u8; 8], [5u8; 8]);
    let (gxi, gxr, sai) = (vec![6u8; 128], vec![7u8; 128], vec![8u8; 40]);
    let skeyid = ikev1::skeyid_psk(prf, b"psk", &ni, &nr);
    assert_eq!(*skeyid, prf.hmac(b"psk", &[&ni, &nr]));
    let p1 = Phase1 {
        g_xi: &gxi,
        g_xr: &gxr,
        cky_i: &ci,
        cky_r: &cr,
        sai_b: &sai,
    };
    let keys = ikev1::derive(prf, &skeyid, &gxy, &p1, encr).unwrap();
    let d = prf.hmac(&skeyid, &[&gxy, &ci, &cr, &[0]]);
    let a = prf.hmac(&skeyid, &[&d, &gxy, &ci, &cr, &[1]]);
    let e = prf.hmac(&skeyid, &[&a, &gxy, &ci, &cr, &[2]]);
    assert_eq!(*keys.skeyid_d, d);
    assert_eq!(*keys.skeyid_a, a);
    assert_eq!(*keys.skeyid_e, e);
    // SHA-1 gives 20 bytes; AES-256 needs 32: K1 = prf(SKEYID_e, 0), K2 = prf(SKEYID_e, K1).
    let k1 = prf.hmac(&e, &[&[0]]);
    let k2 = prf.hmac(&e, &[&k1]);
    assert_eq!(*keys.enc_key, [k1, k2].concat()[..32].to_vec());
    assert_eq!(keys.iv, prf.digest(&[&gxi, &gxr])[..16].to_vec());
    let hash_i = ikev1::hash_i(prf, &skeyid, &p1, b"idii");
    assert_eq!(
        hash_i,
        prf.hmac(&skeyid, &[&gxi, &gxr, &ci, &cr, &sai, b"idii"])
    );
    let hash_r = ikev1::hash_r(prf, &skeyid, &p1, b"idir");
    assert_eq!(
        hash_r,
        prf.hmac(&skeyid, &[&gxr, &gxi, &cr, &ci, &sai, b"idir"])
    );
    // The audit line holds the nine fields in order and verifies only the right key.
    let line = ikev1::psk_crack_line([&gxr, &gxi, &cr, &ci, &sai, b"idir", &ni, &nr, &hash_r]);
    let fields: Vec<&str> = line.split(':').collect();
    assert_eq!(fields.len(), 9);
    assert_eq!(fields[5], hex::encode(b"idir"));
    assert_eq!(ikev1::check_psk_crack_line(&line, prf, b"psk"), Some(true));
    assert_eq!(ikev1::check_psk_crack_line(&line, prf, b"psq"), Some(false));
    assert_eq!(ikev1::check_psk_crack_line("zz:00", prf, b"psk"), None);
    // Informational exchanges: IV = hash(last block | M-ID), HASH(1) = prf(SKEYID_a, M-ID | N).
    let iv = ikev1::informational_iv(prf, &[9u8; 16], 0x01020304, 16);
    assert_eq!(iv, prf.digest(&[&[9u8; 16], &[1, 2, 3, 4]])[..16].to_vec());
    let h1 = ikev1::informational_hash(prf, &a, 0x01020304, b"n");
    assert_eq!(h1, prf.hmac(&a, &[&[1, 2, 3, 4], b"n"]));
}

#[test]
fn cbc_ciphers_round_trip() {
    for (alg, key_len) in [
        (EncrAlg::DesCbc, 8),
        (EncrAlg::TdesCbc, 24),
        (EncrAlg::AesCbc { key_bits: 128 }, 16),
        (EncrAlg::AesCbc { key_bits: 192 }, 24),
        (EncrAlg::AesCbc { key_bits: 256 }, 32),
    ] {
        assert_eq!(alg.key_len(), key_len);
        let key = vec![0x11; key_len];
        let iv = vec![0x22; alg.block_len()];
        let mut data = vec![0x33; alg.block_len() * 3];
        let orig = data.clone();
        cipher::cbc_encrypt(alg, &key, &iv, &mut data).unwrap();
        assert_ne!(data, orig);
        cipher::cbc_decrypt(alg, &key, &iv, &mut data).unwrap();
        assert_eq!(data, orig);
        assert!(cipher::cbc_decrypt(alg, &key[1..], &iv, &mut data).is_err());
    }
}

/// Every key length a persona may ask for is computed.
#[test]
fn aes_gcm_known_answers() {
    let key: Vec<u8> = (0..32).collect();
    let salt = [0xa0, 0xa1, 0xa2, 0xa3];
    let iv: Vec<u8> = (0..8).collect();
    for (key_bits, expected) in [
        (
            128u16,
            "054e4847efb5a6d2bc32b1c26ecfb68c8bcfc86bfa9aa2d2d4bbaa5841473ce6f4",
        ),
        (
            192,
            "854e6fa238c2eb57ab5bdc68b195e02050df97dd1e8ce9ed4c3bf3c159b9b35388",
        ),
        (
            256,
            "8b2dc92e0c92d42c63117934314d49b6f9d6602a74078e0735db664aeaa5cf3b2a",
        ),
    ] {
        let alg = EncrAlg::from_ikev2(20, Some(u64::from(key_bits))).unwrap();
        let salted = [&key[..usize::from(key_bits / 8)], &salt].concat();
        let mut data = b"sixteen byte msg+".to_vec();
        let tag = cipher::aead_seal(alg, &salted, &iv, b"aad", &mut data).unwrap();
        assert_eq!(hex::encode([&data[..], &tag].concat()), expected);
        cipher::aead_open(alg, &salted, &iv, b"aad", &mut data, &tag).unwrap();
        assert_eq!(data, b"sixteen byte msg+");
        assert!(cipher::aead_open(alg, &salted, &iv, b"other", &mut data, &tag).is_err());
    }
}
