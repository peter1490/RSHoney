//! Known-answer tests from published RFC vectors. Each block names its source.

use rsh_proto_kerberos::crypto::{
    self, Etype, Key, cts_decrypt, cts_encrypt, nfold, string_to_key, vectors,
};

fn h(s: &str) -> Vec<u8> {
    let clean: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    hex::decode(clean).unwrap_or_else(|e| panic!("bad hex in test vector: {e}"))
}

// RFC 3961 Appendix A.1 — n-fold.
#[test]
fn rfc3961_a1_nfold() {
    let cases: &[(&[u8], usize, &str)] = &[
        (b"012345", 8, "be072631276b1955"),
        (b"password", 7, "78a07b6caf85fa"),
        (b"Rough Consensus, and Running Code", 8, "bb6ed30870b7f0e0"),
        (
            b"password",
            21,
            "59e4a8ca7c0385c3c37b3f6d2000247cb6e6bd5b3e",
        ),
        (
            b"MASSACHVSETTS INSTITVTE OF TECHNOLOGY",
            24,
            "db3b0d8f0b061e603282b308a50841229ad798fab9540c1b",
        ),
        (b"Q", 21, "518a54a2 15a8452a 518a54a2 15a8452a 518a54a2 15"),
        (b"ba", 21, "fb25d531 ae897449 9f52fd92 ea9857c4 ba24cf29 7e"),
        (b"kerberos", 8, "6b657262 65726f73"),
        (b"kerberos", 16, "6b657262 65726f73 7b9b5b2b 93132b93"),
        (
            b"kerberos",
            21,
            "8372c236 344e5f15 50cd0747 e15d62ca 7a5a3bce a4",
        ),
        (
            b"kerberos",
            32,
            "6b657262 65726f73 7b9b5b2b 93132b93 5c9bdcda d95c9899 c4cae4de e6d6cae4",
        ),
    ];
    for (input, n, want) in cases {
        assert_eq!(nfold(input, *n), h(want), "{}-fold of {:?}", n * 8, input);
    }
}

// RFC 3962 Appendix B — PBKDF2-HMAC-SHA1 intermediate and string-to-key for etypes 17 and 18.
#[test]
fn rfc3962_b_string_to_key() {
    let x64 = "X".repeat(64);
    let x65 = "X".repeat(65);
    let gclef = [0xf0u8, 0x9d, 0x84, 0x9e];
    // (iterations, password, salt, pbkdf2-128, pbkdf2-256, aes128 key, aes256 key)
    type Case<'a> = (u32, &'a [u8], Vec<u8>, &'a str, &'a str, &'a str, &'a str);
    let cases: Vec<Case<'_>> = vec![
        (
            1,
            b"password",
            b"ATHENA.MIT.EDUraeburn".to_vec(),
            "cd ed b5 28 1b b2 f8 01 56 5a 11 22 b2 56 35 15",
            "42 26 3c 6e 89 f4 fc 28 b8 df 68 ee 09 79 9f 15",
            "cd ed b5 28 1b b2 f8 01 56 5a 11 22 b2 56 35 15 0a d1 f7 a0 4b b9 f3 a3 33 ec c0 e2 e1 f7 08 37",
            "fe 69 7b 52 bc 0d 3c e1 44 32 ba 03 6a 92 e6 5b bb 52 28 09 90 a2 fa 27 88 39 98 d7 2a f3 01 61",
        ),
        (
            2,
            b"password",
            b"ATHENA.MIT.EDUraeburn".to_vec(),
            "01 db ee 7f 4a 9e 24 3e 98 8b 62 c7 3c da 93 5d",
            "c6 51 bf 29 e2 30 0a c2 7f a4 69 d6 93 bd da 13",
            "01 db ee 7f 4a 9e 24 3e 98 8b 62 c7 3c da 93 5d a0 53 78 b9 32 44 ec 8f 48 a9 9e 61 ad 79 9d 86",
            "a2 e1 6d 16 b3 60 69 c1 35 d5 e9 d2 e2 5f 89 61 02 68 56 18 b9 59 14 b4 67 c6 76 22 22 58 24 ff",
        ),
        (
            1200,
            b"password",
            b"ATHENA.MIT.EDUraeburn".to_vec(),
            "5c 08 eb 61 fd f7 1e 4e 4e c3 cf 6b a1 f5 51 2b",
            "4c 01 cd 46 d6 32 d0 1e 6d be 23 0a 01 ed 64 2a",
            "5c 08 eb 61 fd f7 1e 4e 4e c3 cf 6b a1 f5 51 2b a7 e5 2d db c5 e5 14 2f 70 8a 31 e2 e6 2b 1e 13",
            "55 a6 ac 74 0a d1 7b 48 46 94 10 51 e1 e8 b0 a7 54 8d 93 b0 ab 30 a8 bc 3f f1 62 80 38 2b 8c 2a",
        ),
        (
            5,
            b"password",
            h("1234567878563412"),
            "d1 da a7 86 15 f2 87 e6 a1 c8 b1 20 d7 06 2a 49",
            "e9 b2 3d 52 27 37 47 dd 5c 35 cb 55 be 61 9d 8e",
            "d1 da a7 86 15 f2 87 e6 a1 c8 b1 20 d7 06 2a 49 3f 98 d2 03 e6 be 49 a6 ad f4 fa 57 4b 6e 64 ee",
            "97 a4 e7 86 be 20 d8 1a 38 2d 5e bc 96 d5 90 9c ab cd ad c8 7c a4 8f 57 45 04 15 9f 16 c3 6e 31",
        ),
        (
            1200,
            x64.as_bytes(),
            b"pass phrase equals block size".to_vec(),
            "13 9c 30 c0 96 6b c3 2b a5 5f db f2 12 53 0a c9",
            "59 d1 bb 78 9a 82 8b 1a a5 4e f9 c2 88 3f 69 ed",
            "13 9c 30 c0 96 6b c3 2b a5 5f db f2 12 53 0a c9 c5 ec 59 f1 a4 52 f5 cc 9a d9 40 fe a0 59 8e d1",
            "89 ad ee 36 08 db 8b c7 1f 1b fb fe 45 94 86 b0 56 18 b7 0c ba e2 20 92 53 4e 56 c5 53 ba 4b 34",
        ),
        (
            1200,
            x65.as_bytes(),
            b"pass phrase exceeds block size".to_vec(),
            "9c ca d6 d4 68 77 0c d5 1b 10 e6 a6 87 21 be 61",
            "cb 80 05 dc 5f 90 17 9a 7f 02 10 4c 00 18 75 1d",
            "9c ca d6 d4 68 77 0c d5 1b 10 e6 a6 87 21 be 61 1a 8b 4d 28 26 01 db 3b 36 be 92 46 91 5e c8 2a",
            "d7 8c 5c 9c b8 72 a8 c9 da d4 69 7f 0b b5 b2 d2 14 96 c8 2b eb 2c ae da 21 12 fc ee a0 57 40 1b",
        ),
        (
            50,
            &gclef,
            b"EXAMPLE.COMpianist".to_vec(),
            "6b 9c f2 6d 45 45 5a 43 a5 b8 bb 27 6a 40 3b 39",
            "f1 49 c1 f2 e1 54 a7 34 52 d4 3e 7f e6 2a 56 e5",
            "6b 9c f2 6d 45 45 5a 43 a5 b8 bb 27 6a 40 3b 39 e7 fe 37 a0 c4 1e 02 c2 81 ff 30 69 e1 e9 4f 52",
            "4b 6d 98 39 f8 44 06 df 1f 09 cc 16 6d b4 b8 3c 57 18 48 b7 84 a3 d6 bd c3 46 58 9a 3e 39 3f 9e",
        ),
    ];
    for (iter, pw, salt, p128, k128, p256, k256) in cases {
        assert_eq!(
            vectors::pbkdf2_sha1(pw, &salt, iter, 16),
            h(p128),
            "pbkdf2 128 iter {iter}"
        );
        assert_eq!(
            vectors::pbkdf2_sha1(pw, &salt, iter, 32),
            h(p256),
            "pbkdf2 256 iter {iter}"
        );
        let params = iter.to_be_bytes();
        let k = string_to_key(Etype::Aes128Sha1, pw, &salt, Some(&params))
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(k.bytes(), h(k128).as_slice(), "aes128 key iter {iter}");
        let k = string_to_key(Etype::Aes256Sha1, pw, &salt, Some(&params))
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(k.bytes(), h(k256).as_slice(), "aes256 key iter {iter}");
    }
}

// RFC 3962 Appendix B — AES-128 CBC with ciphertext stealing, IV zero, key "chicken teriyaki".
#[test]
fn rfc3962_b_cts() {
    let key = h("63 68 69 63 6b 65 6e 20 74 65 72 69 79 61 6b 69");
    let input = h(
        "49 20 77 6f 75 6c 64 20 6c 69 6b 65 20 74 68 65 20 47 65 6e 65 72 61 6c 20 47 61 75 27 73 20 43
         68 69 63 6b 65 6e 2c 20 70 6c 65 61 73 65 2c 20 61 6e 64 20 77 6f 6e 74 6f 6e 20 73 6f 75 70 2e",
    );
    let cases: &[(usize, &str)] = &[
        (17, "c6 35 35 68 f2 bf 8c b4 d8 a5 80 36 2d a7 ff 7f 97"),
        (31, "fc 00 78 3e 0e fd b2 c1 d4 45 d4 c8 ef f7 ed 22 97 68 72 68 d6 ec cc c0 c0 7b 25 e2 5e cf e5"),
        (32, "39 31 25 23 a7 86 62 d5 be 7f cb cc 98 eb f5 a8 97 68 72 68 d6 ec cc c0 c0 7b 25 e2 5e cf e5 84"),
        (
            47,
            "97 68 72 68 d6 ec cc c0 c0 7b 25 e2 5e cf e5 84 b3 ff fd 94 0c 16 a1 8c 1b 55 49 d2 f8 38 02 9e
             39 31 25 23 a7 86 62 d5 be 7f cb cc 98 eb f5",
        ),
        (
            48,
            "97 68 72 68 d6 ec cc c0 c0 7b 25 e2 5e cf e5 84 9d ad 8b bb 96 c4 cd c0 3b c1 03 e1 a1 94 bb d8
             39 31 25 23 a7 86 62 d5 be 7f cb cc 98 eb f5 a8",
        ),
        (
            64,
            "97 68 72 68 d6 ec cc c0 c0 7b 25 e2 5e cf e5 84 39 31 25 23 a7 86 62 d5 be 7f cb cc 98 eb f5 a8
             48 07 ef e8 36 ee 89 a5 26 73 0d bc 2f 7b c8 40 9d ad 8b bb 96 c4 cd c0 3b c1 03 e1 a1 94 bb d8",
        ),
    ];
    for (len, want) in cases {
        let p = &input[..*len];
        let c = cts_encrypt(&key, &[0; 16], p).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(c, h(want), "encrypt {len}");
        let back = cts_decrypt(&key, &[0; 16], &c).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(back, p, "decrypt {len}");
    }
}

// RFC 8009 Appendix A — string-to-key, key derivation, encryption and checksums.
#[test]
fn rfc8009_a_string_to_key() {
    let salt = h(
        "10 DF 9D D7 83 E5 BC 8A CE A1 73 0E 74 35 5F 61 41 54 48 45 4E 41 2E 4D 49 54 2E 45 44 55 72 61 65 62 75 72 6E",
    );
    let params = 32_768u32.to_be_bytes();
    let k = string_to_key(Etype::Aes128Sha256, b"password", &salt, Some(&params))
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        k.bytes(),
        h("08 9B CA 48 B1 05 EA 6E A7 7C A5 D2 F3 9D C5 E7").as_slice()
    );
    let k = string_to_key(Etype::Aes256Sha384, b"password", &salt, None)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        k.bytes(),
        h("45 BD 80 6D BF 6A 83 3A 9C FF C1 C9 45 89 A2 22 36 7A 79 BC 21 C4 13 71 89 06 E9 F5 78 A7 84 67").as_slice()
    );
}

struct Sha2Case {
    etype: Etype,
    base: &'static str,
    kc: &'static str,
    ke: &'static str,
    ki: &'static str,
    encryptions: &'static [(&'static str, &'static str, &'static str)],
    checksum: &'static str,
}

const SHA2_CASES: &[Sha2Case] = &[
    Sha2Case {
        etype: Etype::Aes128Sha256,
        base: "37 05 D9 60 80 C1 77 28 A0 E8 00 EA B6 E0 D2 3C",
        kc: "B3 1A 01 8A 48 F5 47 76 F4 03 E9 A3 96 32 5D C3",
        ke: "9B 19 7D D1 E8 C5 60 9D 6E 67 C3 E3 7C 62 C7 2E",
        ki: "9F DA 0E 56 AB 2D 85 E1 56 9A 68 86 96 C2 6A 6C",
        encryptions: &[
            (
                "",
                "7E 58 95 EA F2 67 24 35 BA D8 17 F5 45 A3 71 48",
                "EF 85 FB 89 0B B8 47 2F 4D AB 20 39 4D CA 78 1D AD 87 7E DA 39 D5 0C 87 0C 0D 5A 0A 8E 48 C7 18",
            ),
            (
                "00 01 02 03 04 05",
                "7B CA 28 5E 2F D4 13 0F B5 5B 1A 5C 83 BC 5B 24",
                "84 D7 F3 07 54 ED 98 7B AB 0B F3 50 6B EB 09 CF B5 54 02 CE F7 E6 87 7C E9 9E 24 7E 52 D1 6E D4 42 1D FD F8 97 6C",
            ),
            (
                "00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F",
                "56 AB 21 71 3F F6 2C 0A 14 57 20 0F 6F A9 94 8F",
                "35 17 D6 40 F5 0D DC 8A D3 62 87 22 B3 56 9D 2A E0 74 93 FA 82 63 25 40 80 EA 65 C1 00 8E 8F C2 95 FB 48 52 E7 D8 3E 1E 7C 48 C3 7E EB E6 B0 D3",
            ),
            (
                "00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F 10 11 12 13 14",
                "A7 A4 E2 9A 47 28 CE 10 66 4F B6 4E 49 AD 3F AC",
                "72 0F 73 B1 8D 98 59 CD 6C CB 43 46 11 5C D3 36 C7 0F 58 ED C0 C4 43 7C 55 73 54 4C 31 C8 13 BC E1 E6 D0 72 C1 86 B3 9A 41 3C 2F 92 CA 9B 83 34 A2 87 FF CB FC",
            ),
        ],
        checksum: "D7 83 67 18 66 43 D6 7B 41 1C BA 91 39 FC 1D EE",
    },
    Sha2Case {
        etype: Etype::Aes256Sha384,
        base: "6D 40 4D 37 FA F7 9F 9D F0 D3 35 68 D3 20 66 98 00 EB 48 36 47 2E A8 A0 26 D1 6B 71 82 46 0C 52",
        kc: "EF 57 18 BE 86 CC 84 96 3D 8B BB 50 31 E9 F5 C4 BA 41 F2 8F AF 69 E7 3D",
        ke: "56 AB 22 BE E6 3D 82 D7 BC 52 27 F6 77 3F 8E A7 A5 EB 1C 82 51 60 C3 83 12 98 0C 44 2E 5C 7E 49",
        ki: "69 B1 65 14 E3 CD 8E 56 B8 20 10 D5 C7 30 12 B6 22 C4 D0 0F FC 23 ED 1F",
        encryptions: &[
            (
                "",
                "F7 64 E9 FA 15 C2 76 47 8B 2C 7D 0C 4E 5F 58 E4",
                "41 F5 3F A5 BF E7 02 6D 91 FA F9 BE 95 91 95 A0 58 70 72 73 A9 6A 40 F0 A0 19 60 62 1A C6 12 74 8B 9B BF BE 7E B4 CE 3C",
            ),
            (
                "00 01 02 03 04 05",
                "B8 0D 32 51 C1 F6 47 14 94 25 6F FE 71 2D 0B 9A",
                "4E D7 B3 7C 2B CA C8 F7 4F 23 C1 CF 07 E6 2B C7 B7 5F B3 F6 37 B9 F5 59 C7 F6 64 F6 9E AB 7B 60 92 23 75 26 EA 0D 1F 61 CB 20 D6 9D 10 F2",
            ),
            (
                "00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F",
                "53 BF 8A 0D 10 52 65 D4 E2 76 42 86 24 CE 5E 63",
                "BC 47 FF EC 79 98 EB 91 E8 11 5C F8 D1 9D AC 4B BB E2 E1 63 E8 7D D3 7F 49 BE CA 92 02 77 64 F6 8C F5 1F 14 D7 98 C2 27 3F 35 DF 57 4D 1F 93 2E 40 C4 FF 25 5B 36 A2 66",
            ),
            (
                "00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F 10 11 12 13 14",
                "76 3E 65 36 7E 86 4F 02 F5 51 53 C7 E3 B5 8A F1",
                "40 01 3E 2D F5 8E 87 51 95 7D 28 78 BC D2 D6 FE 10 1C CF D5 56 CB 1E AE 79 DB 3C 3E E8 64 29 F2 B2 A6 02 AC 86 FE F6 EC B6 47 D6 29 5F AE 07 7A 1F EB 51 75 08 D2 C1 6B 41 92 E0 1F 62",
            ),
        ],
        checksum: "45 EE 79 15 67 EE FC A3 7F 4A C1 E0 22 2D E8 0D 43 C3 BF A0 66 99 67 2A",
    },
];

#[test]
fn rfc8009_a_derivation_encryption_checksum() {
    let data = h("00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F 10 11 12 13 14");
    for case in SHA2_CASES {
        let base = h(case.base);
        let (kbits, hbits) = if case.etype == Etype::Aes256Sha384 {
            (256, 192)
        } else {
            (128, 128)
        };
        let label = |s: u8| [0u8, 0, 0, 2, s];
        assert_eq!(
            vectors::kdf_sha2(case.etype, &base, &label(0x99), hbits),
            Some(h(case.kc))
        );
        assert_eq!(
            vectors::kdf_sha2(case.etype, &base, &label(0xAA), kbits),
            Some(h(case.ke))
        );
        assert_eq!(
            vectors::kdf_sha2(case.etype, &base, &label(0x55), hbits),
            Some(h(case.ki))
        );
        let key = Key::from_bytes(case.etype, &base).unwrap_or_else(|e| panic!("{e}"));
        for (pt, conf, want) in case.encryptions {
            let (pt, conf, want) = (h(pt), h(conf), h(want));
            assert_eq!(
                vectors::sha2_encrypt_raw(case.etype, &h(case.ke), &h(case.ki), &pt, &conf),
                Some(want.clone())
            );
            // Through the public API with usage 2, which derives the same Ke and Ki.
            let ct = crypto::encrypt(&key, 2, &pt, &conf).unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(ct, want);
            assert_eq!(crypto::decrypt(&key, 2, &ct), Ok(pt.clone()));
            let mut bad = ct.clone();
            if let Some(b) = bad.first_mut() {
                *b ^= 1;
            }
            assert!(crypto::decrypt(&key, 2, &bad).is_err());
        }
        assert_eq!(
            vectors::sha2_checksum_raw(case.etype, &h(case.kc), &data),
            h(case.checksum)
        );
        assert_eq!(
            crypto::checksum(case.etype.checksum_type(), &key, 2, &data),
            Ok(h(case.checksum))
        );
    }
}

// RFC 4757 §2 — rc4-hmac string-to-key of "foo".
#[test]
fn rfc4757_string_to_key() {
    let k =
        string_to_key(Etype::Rc4Hmac, b"foo", b"ignored", None).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        k.bytes(),
        h("ac 8e 65 7f 83 df 82 be ea 5d 43 bd af 78 00 cc").as_slice()
    );
}

// RFC 6229 §2 — RC4 keystream, 40-bit key 0x0102030405, offset 0.
#[test]
fn rfc6229_rc4_keystream() {
    use rc4::{KeyInit, Rc4, StreamCipher};
    let mut c = Rc4::new_from_slice(&h("0102030405")).unwrap_or_else(|e| panic!("{e}"));
    let mut buf = [0u8; 16];
    c.apply_keystream(&mut buf);
    assert_eq!(
        buf.to_vec(),
        h("b2 39 63 05 f0 3d c0 27 cc c3 52 4a 0a 11 18 a8")
    );
}

// RFC 2202 §2 — HMAC-MD5 test cases 1 and 2 (the primitive under rc4-hmac).
#[test]
fn rfc2202_hmac_md5() {
    use hmac::{Hmac, KeyInit, Mac};
    for (key, data, want) in [
        (
            h("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"),
            b"Hi There".to_vec(),
            "9294727a3638bb1c13f48ef8158bfc9d",
        ),
        (
            b"Jefe".to_vec(),
            b"what do ya want for nothing?".to_vec(),
            "750c783e6ab0b503eaa86e310a5db738",
        ),
    ] {
        let mut m =
            <Hmac<md5::Md5> as KeyInit>::new_from_slice(&key).unwrap_or_else(|e| panic!("{e}"));
        m.update(&data);
        assert_eq!(m.finalize().into_bytes().to_vec(), h(want));
    }
}

// Round trips for every type and every key usage the KDC uses; wrong key and wrong usage fail.
#[test]
fn round_trips_all_types() {
    let env = rsh_base::TestEnv::new(1_767_225_600, 7);
    for etype in Etype::ALL {
        let k = Key::random(etype, &env);
        let other = Key::random(etype, &env);
        for len in [0usize, 1, 15, 16, 17, 31, 32, 33, 100] {
            let pt: Vec<u8> = (0..len).map(|i| i as u8).collect();
            for usage in [1u32, 2, 3, 7, 8, 9, 11] {
                let ct = crypto::encrypt_with_env(&k, usage, &pt, &env)
                    .unwrap_or_else(|e| panic!("{e}"));
                assert_eq!(
                    crypto::decrypt(&k, usage, &ct),
                    Ok(pt.clone()),
                    "{etype:?} {len} {usage}"
                );
                assert!(crypto::decrypt(&other, usage, &ct).is_err());
                let wrong_usage = if usage == 1 { 2 } else { 1 };
                // rc4-hmac maps 3 to 8; skip the pair that collides by design.
                if !(etype == Etype::Rc4Hmac
                    && [3, 8].contains(&usage)
                    && [3, 8].contains(&wrong_usage))
                {
                    assert!(crypto::decrypt(&k, wrong_usage, &ct).is_err());
                }
            }
        }
        let c1 = crypto::checksum(etype.checksum_type(), &k, 6, b"body")
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            crypto::verify_checksum(etype.checksum_type(), &k, 6, b"body", &c1),
            Ok(true)
        );
        assert_eq!(
            crypto::verify_checksum(etype.checksum_type(), &k, 6, b"bodx", &c1),
            Ok(false)
        );
        assert!(crypto::checksum(12345, &k, 6, b"x").is_err());
    }
}

// RFC 4757 §3 as its errata and both deployed implementations have it: the AS-REP part
// (usage 3) is derived as 8 and the GSS sequence usage 23 as 13. The TGS-REP part under a
// subkey (usage 9) is its own.
#[test]
fn rc4_translates_only_usages_3_and_23() {
    let env = rsh_base::TestEnv::new(1_767_225_600, 7);
    let k = Key::random(Etype::Rc4Hmac, &env);
    let under = |usage: u32, open: u32| {
        let ct = crypto::encrypt_with_env(&k, usage, b"plaintext", &env)
            .unwrap_or_else(|e| panic!("{e}"));
        crypto::decrypt(&k, open, &ct).is_ok()
    };
    assert!(under(3, 8) && under(8, 3));
    assert!(under(23, 13) && under(13, 23));
    assert!(under(9, 9));
    assert!(!under(9, 8) && !under(8, 9) && !under(9, 3));
}

#[test]
fn short_and_garbage_ciphertexts_fail_cleanly() {
    let env = rsh_base::TestEnv::default();
    for etype in Etype::ALL {
        let k = Key::random(etype, &env);
        for len in 0..80 {
            let junk = vec![0x5au8; len];
            assert!(crypto::decrypt(&k, 1, &junk).is_err());
        }
    }
}

/// PRF and KRB-FX-CF2 (RFC 6113 §5.1) against answers computed by MIT libkrb5
/// (tests/fixtures/mit-1.22.5-prf-cf2.json records the generator).
#[test]
fn prf_and_fx_cf2_match_mit_known_answers() {
    #[derive(serde::Deserialize)]
    struct Prf {
        etype: i32,
        key: String,
        input: String,
        output: String,
    }
    #[derive(serde::Deserialize)]
    struct Cf2 {
        etype1: i32,
        key1: String,
        etype2: i32,
        key2: String,
        pepper1: String,
        pepper2: String,
        etype: i32,
        output: String,
    }
    #[derive(serde::Deserialize)]
    struct File {
        prf: Vec<Prf>,
        cf2: Vec<Cf2>,
    }
    let text = include_str!("fixtures/mit-1.22.5-prf-cf2.json");
    let v: File = serde_json::from_str(text).expect("fixture");
    let key = |e: i32, h: &str| {
        let e = Etype::from_id(e).expect("etype");
        Key::from_bytes(e, &hex::decode(h).expect("hex")).expect("key")
    };
    assert_eq!(v.prf.len(), 5);
    for c in &v.prf {
        let out =
            crypto::prf(&key(c.etype, &c.key), &hex::decode(&c.input).expect("hex")).expect("prf");
        assert_eq!(hex::encode(out), c.output, "PRF of etype {}", c.etype);
    }
    assert_eq!(v.cf2.len(), 16);
    for c in &v.cf2 {
        let out = crypto::fx_cf2(
            &key(c.etype1, &c.key1),
            &key(c.etype2, &c.key2),
            c.pepper1.as_bytes(),
            c.pepper2.as_bytes(),
        )
        .expect("cf2");
        assert_eq!(out.etype().id(), c.etype);
        assert_eq!(
            hex::encode(out.bytes()),
            c.output,
            "CF2 of etypes {} and {} with peppers {} / {}",
            c.etype1,
            c.etype2,
            c.pepper1,
            c.pepper2
        );
    }
}
