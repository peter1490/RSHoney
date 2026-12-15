//! Known-answer tests for the USM primitives. Sources are named on each vector.

use rsh_proto_snmp::usm::{self, AuthProtocol, PrivProtocol};

fn h(s: &str) -> Vec<u8> {
    hex::decode(s.replace(' ', "")).unwrap()
}

/// RFC 3414 Appendix A.3.1 (MD5) and A.3.2 (SHA): password "maplesyrup", engine id
/// 00 00 00 00 00 00 00 00 00 00 00 02.
#[test]
fn rfc3414_a3_password_to_key_and_localisation() {
    let engine = h("000000000000000000000002");
    let ku = usm::password_to_key(AuthProtocol::HmacMd5, b"maplesyrup").unwrap();
    assert_eq!(ku, h("9faf3283884e92834ebc9847d8edd963"));
    assert_eq!(
        usm::localize_key(AuthProtocol::HmacMd5, &ku, &engine),
        h("526f5eed9fcce26f8964c2930787d82b")
    );
    let ku = usm::password_to_key(AuthProtocol::HmacSha1, b"maplesyrup").unwrap();
    assert_eq!(ku, h("9fb5cc0381497b3793528939ff788d5d79145211"));
    assert_eq!(
        usm::localize_key(AuthProtocol::HmacSha1, &ku, &engine),
        h("6695febc9288e36282235fc7151f128497b38f3f")
    );
    assert!(usm::password_to_key(AuthProtocol::HmacMd5, b"").is_err());
}

/// HMAC test case 1 of RFC 2104 (MD5), RFC 2202 (SHA-1) and RFC 4231 (SHA-2):
/// key = 0x0b repeated (16 or 20 octets), data = "Hi There".
#[test]
fn hmac_known_answers() {
    let k16 = [0x0bu8; 16];
    let k20 = [0x0bu8; 20];
    let d = b"Hi There";
    assert_eq!(
        usm::hmac(AuthProtocol::HmacMd5, &k16, d),
        h("9294727a3638bb1c13f48ef8158bfc9d")
    );
    assert_eq!(
        usm::hmac(AuthProtocol::HmacSha1, &k20, d),
        h("b617318655057264e28bc0b6fb378c8ef146be00")
    );
    assert_eq!(
        usm::hmac(AuthProtocol::HmacSha224, &k20, d),
        h("896fb1128abbdf196832107cd49df33f47b4b1169912ba4f53684b22")
    );
    assert_eq!(
        usm::hmac(AuthProtocol::HmacSha256, &k20, d),
        h("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
    );
    assert_eq!(
        usm::hmac(AuthProtocol::HmacSha384, &k20, d),
        h(
            "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6"
        )
    );
    assert_eq!(
        usm::hmac(AuthProtocol::HmacSha512, &k20, d),
        h(
            "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854"
        )
    );
    // Truncation lengths of RFC 3414 / RFC 7860.
    let full = usm::hmac(AuthProtocol::HmacSha256, &k20, d);
    assert_eq!(
        usm::auth_digest(AuthProtocol::HmacSha256, &k20, d),
        full[..24]
    );
    assert!(usm::verify_digest(
        AuthProtocol::HmacSha256,
        &k20,
        d,
        &full[..24]
    ));
    assert!(!usm::verify_digest(
        AuthProtocol::HmacSha256,
        &k20,
        d,
        &full[..23]
    ));
}

/// NIST SP 800-38A, F.3.13 / F.3.15 / F.3.17 (CFB128-AES Encrypt), first two blocks.
#[test]
fn nist_cfb128_aes() {
    let iv: [u8; 16] = h("000102030405060708090a0b0c0d0e0f").try_into().unwrap();
    let pt = h("6bc1bee22e409f96e93d7e117393172a ae2d8a571e03ac9c9eb76fac45af8e51");
    let cases = [
        (
            PrivProtocol::Aes128,
            "2b7e151628aed2a6abf7158809cf4f3c",
            "3b3fd92eb72dad20333449f8e83cfb4a c8a64537a0b3a93fcde3cdad9f1ce58b",
        ),
        (
            PrivProtocol::Aes192,
            "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b",
            "cdc80d6fddf18cab34c25909c99a4174 67ce7f7f81173621961a2b70171d3d7a",
        ),
        (
            PrivProtocol::Aes256,
            "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
            "dc7e84bfda79164b7ecd8486985d3860 39ffed143b28b1c832113c6331e5407b",
        ),
    ];
    for (p, key, ct) in cases {
        let mut buf = pt.clone();
        usm::aes_cfb(p, &h(key), &iv, &mut buf, true).unwrap();
        assert_eq!(buf, h(ct), "{p:?}");
        usm::aes_cfb(p, &h(key), &iv, &mut buf, false).unwrap();
        assert_eq!(buf, pt);
    }
}

/// FIPS 81 CBC example (key 0123456789abcdef, IV 1234567890abcdef, "Now is the time for
/// all "), through the USM DES path with a zero salt so that IV = pre-IV.
#[test]
fn fips81_des_cbc_through_usm() {
    let key = h("0123456789abcdef 1234567890abcdef");
    let pt = b"Now is the time for all ";
    let ct = usm::encrypt(PrivProtocol::Des, &key, 0, 0, &[0u8; 8], pt).unwrap();
    assert_eq!(ct, h("e5c7cdde872bf27c 43e934008c389c0f 683788499a7c05f6"));
    let back = usm::decrypt(PrivProtocol::Des, &key, 0, 0, &[0u8; 8], &ct).unwrap();
    assert_eq!(back, pt);
}

/// RFC 3826 §3.1.2.1: the AES IV is boots ‖ time ‖ salt. Checked by building the IV by hand
/// and comparing with the USM path.
#[test]
fn rfc3826_iv_construction() {
    let key = h("2b7e151628aed2a6abf7158809cf4f3c");
    let salt = [9u8, 8, 7, 6, 5, 4, 3, 2];
    let pt = b"scoped pdu bytes, any length";
    let via_usm = usm::encrypt(
        PrivProtocol::Aes128,
        &key,
        0x01020304,
        0x0a0b0c0d,
        &salt,
        pt,
    )
    .unwrap();
    let mut iv = [0u8; 16];
    iv[..4].copy_from_slice(&[1, 2, 3, 4]);
    iv[4..8].copy_from_slice(&[0x0a, 0x0b, 0x0c, 0x0d]);
    iv[8..].copy_from_slice(&salt);
    let mut manual = pt.to_vec();
    usm::aes_cfb(PrivProtocol::Aes128, &key, &iv, &mut manual, true).unwrap();
    assert_eq!(via_usm, manual);
}

/// Key extension: Blumenthal appends H(K); Reeder appends a re-localised key. Both keep the
/// localised key as prefix, and they differ from each other.
#[test]
fn key_extension_shapes() {
    let engine = h("000000000000000000000002");
    let ku = usm::password_to_key(AuthProtocol::HmacSha1, b"maplesyrup").unwrap();
    let kul = usm::localize_key(AuthProtocol::HmacSha1, &ku, &engine);
    let b = usm::priv_key(AuthProtocol::HmacSha1, PrivProtocol::Aes256, &kul, &engine).unwrap();
    let r = usm::priv_key(
        AuthProtocol::HmacSha1,
        PrivProtocol::Aes256Reeder,
        &kul,
        &engine,
    )
    .unwrap();
    assert_eq!(b.len(), 32);
    assert_eq!(&b[..20], &kul[..]);
    assert_eq!(&b[20..], &usm::hash(AuthProtocol::HmacSha1, &[&kul])[..12]);
    assert_eq!(&r[..20], &kul[..]);
    let ku2 = usm::password_to_key(AuthProtocol::HmacSha1, &kul).unwrap();
    let k2 = usm::localize_key(AuthProtocol::HmacSha1, &ku2, &engine);
    assert_eq!(&r[20..], &k2[..12]);
    let d = usm::priv_key(AuthProtocol::HmacSha1, PrivProtocol::Des, &kul, &engine).unwrap();
    assert_eq!(d, kul[..16]);
}
