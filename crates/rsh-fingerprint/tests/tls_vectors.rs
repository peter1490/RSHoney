//! TLS fingerprints against published vectors (JA3 README, JA4 technical specification) and
//! hand-derived expectations where no vector exists.

use rsh_fingerprint::FingerprintError;
use rsh_fingerprint::tls::{
    self, ClientHello, HelloFlavor, Ja4Transport, ServerHello, TlsLimits, build, ext,
};

const GREASE_A: u16 = 0x3a3a;
const GREASE_B: u16 = 0xdada;

/// salesforce/ja3 README, "How it works": string → MD5, both published.
#[test]
fn ja3_readme_vectors_from_strings() {
    let a = tls::ja3_from_parts(
        769,
        &[47, 53, 5, 10, 49161, 49162, 49171, 49172, 50, 56, 19, 4],
        &[0, 10, 11],
        &[23, 24, 25],
        &[0],
    );
    assert_eq!(
        a.string,
        "769,47-53-5-10-49161-49162-49171-49172-50-56-19-4,0-10-11,23-24-25,0"
    );
    assert_eq!(a.hash, "ada70206e40642a3e4461f35503241d5");
    let b = tls::ja3_from_parts(
        769,
        &[4, 5, 10, 9, 100, 98, 3, 6, 19, 18, 99],
        &[],
        &[],
        &[],
    );
    assert_eq!(b.string, "769,4-5-10-9-100-98-3-6-19-18-99,,,");
    assert_eq!(b.hash, "de350869b8c85de67a350c8d186f11e6");
}

/// The same published vectors, reached by parsing ClientHello bytes built from the
/// documented field values (GREASE added to check it is ignored).
#[test]
fn ja3_readme_vectors_from_bytes() {
    let ciphers = [
        GREASE_A, 47, 53, 5, 10, 49161, 49162, 49171, 49172, 50, 56, 19, 4,
    ];
    let exts = vec![
        build::extension(GREASE_B, &[]),
        build::sni(b"example.test"),
        build::u16_list_ext(ext::SUPPORTED_GROUPS, &[GREASE_A, 23, 24, 25]),
        build::extension(ext::EC_POINT_FORMATS, &[1, 0]),
    ];
    let hs = build::client_hello(0x0301, &[7; 32], &[], &ciphers, &[0], &exts);
    let ch = ClientHello::parse(&hs).expect("parse");
    assert!(!ch.truncated);
    let j = tls::ja3(&ch);
    assert_eq!(j.hash, "ada70206e40642a3e4461f35503241d5", "{}", j.string);

    // No extensions block at all → empty trailing fields.
    let mut body = Vec::new();
    body.extend_from_slice(&0x0301u16.to_be_bytes());
    body.extend_from_slice(&[9; 32]);
    body.push(0);
    let suites = [4u16, 5, 10, 9, 100, 98, 3, 6, 19, 18, 99];
    body.extend_from_slice(&build::len16(suites.len() * 2));
    for s in suites {
        body.extend_from_slice(&s.to_be_bytes());
    }
    body.extend_from_slice(&[1, 0]);
    let hs = build::handshake(1, &body);
    let ch = ClientHello::parse(&hs).expect("parse");
    assert!(ch.extensions.is_empty());
    assert_eq!(tls::ja3(&ch).hash, "de350869b8c85de67a350c8d186f11e6");
}

/// The JA4 example of `technical_details/JA4.md`: ClientHello rebuilt from the documented
/// original-order lists (JA4_ro), with GREASE values added where Chrome puts them.
fn ja4_spec_client_hello() -> Vec<u8> {
    let ciphers = [
        GREASE_A, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
        0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
    ];
    let sigs = [
        0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
    ];
    let order = [
        0x001b, 0x0000, 0x0033, 0x0010, 0x4469, 0x0017, 0x002d, 0x000d, 0x0005, 0x0023, 0x0012,
        0x002b, 0xff01, 0x000b, 0x000a, 0x0015,
    ];
    let mut exts = vec![build::extension(GREASE_B, &[])];
    for t in order {
        exts.push(match t {
            0x0000 => build::sni(b"www.example.com"),
            0x0010 => build::alpn(&[b"h2", b"http/1.1"]),
            0x000d => build::u16_list_ext(0x000d, &sigs),
            0x002b => build::u16_list8_ext(0x002b, &[GREASE_A, 0x0304, 0x0303]),
            0x000a => build::u16_list_ext(0x000a, &[GREASE_B, 0x001d, 0x0017, 0x0018]),
            0x000b => build::extension(0x000b, &[1, 0]),
            other => build::extension(other, &[0]),
        });
    }
    exts.push(build::extension(GREASE_A, &[0]));
    build::client_hello(0x0303, &[1; 32], &[2; 32], &ciphers, &[0], &exts)
}

#[test]
fn ja4_specification_example() {
    let ch = ClientHello::parse(&ja4_spec_client_hello()).expect("parse");
    let j = tls::ja4(&ch, Ja4Transport::Tcp);
    assert_eq!(j.ja4, "t13d1516h2_8daaf6152771_e5627efa2ab1");
    assert_eq!(
        j.ja4_r,
        "t13d1516h2_002f,0035,009c,009d,1301,1302,1303,c013,c014,c02b,c02c,c02f,c030,cca8,cca9_0005,000a,000b,000d,0012,0015,0017,001b,0023,002b,002d,0033,4469,ff01_0403,0804,0401,0503,0805,0501,0806,0601"
    );
    assert_eq!(
        j.ja4_ro,
        "t13d1516h2_1301,1302,1303,c02b,c02f,c02c,c030,cca9,cca8,c013,c014,009c,009d,002f,0035_001b,0000,0033,0010,4469,0017,002d,000d,0005,0023,0012,002b,ff01,000b,000a,0015_0403,0804,0401,0503,0805,0501,0806,0601"
    );
    assert_eq!(j.ja4_o, "t13d1516h2_acb858a92679_18f69afefd3d");
    let fp = tls::ja4_fingerprint(&ch, Ja4Transport::Tcp);
    assert_eq!(fp.value, j.ja4);
    assert_eq!(
        fp.detail("sni"),
        Some(&serde_json::json!("www.example.com"))
    );
}

/// JA4.md: "If there are no signature algorithms … the string ends without an underscore",
/// published value `6d807ffa2a79` for the example extension list.
#[test]
fn ja4_without_signature_algorithms_uses_published_hash() {
    let raw = ja4_spec_client_hello();
    let ch = ClientHello::parse(&raw).expect("parse");
    let mut ch2 = ch.clone();
    // Keep the extension type (it is counted and hashed) but empty its body.
    for e in &mut ch2.extensions {
        if e.ext_type == 0x000d {
            e.data.clear();
        }
    }
    let j = tls::ja4(&ch2, Ja4Transport::Tcp);
    assert!(j.ja4.ends_with("_6d807ffa2a79"), "{}", j.ja4);
}

#[test]
fn ja4_record_stream_split_across_records() {
    let hs = ja4_spec_client_hello();
    let (a, b) = hs.split_at(100);
    let mut stream = build::record(22, 0x0301, a);
    stream.extend(build::record(22, 0x0301, b));
    // Application data after the handshake must be ignored.
    stream.extend(build::record(23, 0x0303, &[0; 10]));
    let ch = ClientHello::parse(&stream).expect("parse");
    assert_eq!(
        tls::ja4(&ch, Ja4Transport::Tcp).ja4,
        "t13d1516h2_8daaf6152771_e5627efa2ab1"
    );
    assert_eq!(
        tls::ja4(&ch, Ja4Transport::Quic).ja4,
        "q13d1516h2_8daaf6152771_e5627efa2ab1"
    );
}

#[test]
fn ja4_edge_cases_hand_derived() {
    // No SNI, no ALPN, no extensions at all, TLS 1.2: a = t12i0100 + "00".
    let hs = build::client_hello(0x0303, &[0; 32], &[], &[0x002f], &[0], &[]);
    let ch = ClientHello::parse(&hs).expect("parse");
    let j = tls::ja4(&ch, Ja4Transport::Tcp);
    assert!(j.ja4.starts_with("t12i010000_"), "{}", j.ja4);
    assert!(j.ja4.ends_with("_000000000000"), "{}", j.ja4);
    // No ciphers at all.
    let hs = build::client_hello(0x0303, &[0; 32], &[], &[], &[0], &[]);
    let ch = ClientHello::parse(&hs).expect("parse");
    assert_eq!(
        tls::ja4(&ch, Ja4Transport::Tcp).ja4,
        "t12i000000_000000000000_000000000000"
    );
}

#[test]
fn dtls_client_hello_with_cookie() {
    // DTLS 1.2 ClientHello: 12-byte handshake header, cookie after the session id.
    let mut body = Vec::new();
    body.extend_from_slice(&0xfefdu16.to_be_bytes());
    body.extend_from_slice(&[5; 32]);
    body.push(0); // session id
    body.push(4);
    body.extend_from_slice(&[0xaa; 4]); // cookie
    body.extend_from_slice(&build::len16(2));
    body.extend_from_slice(&0xc02bu16.to_be_bytes());
    body.extend_from_slice(&[1, 0]);
    let exts = build::alpn(&[b"webrtc"]);
    body.extend_from_slice(&build::len16(exts.len()));
    body.extend_from_slice(&exts);
    let mut hs = vec![1];
    hs.extend_from_slice(&build::len24(body.len()));
    hs.extend_from_slice(&[0, 0]); // message_seq
    hs.extend_from_slice(&[0, 0, 0]); // fragment_offset
    hs.extend_from_slice(&build::len24(body.len()));
    hs.extend_from_slice(&body);
    let ch = ClientHello::parse_with(&hs, HelloFlavor::Dtls, &TlsLimits::default()).expect("parse");
    assert_eq!(ch.cookie, vec![0xaa; 4]);
    assert_eq!(ch.cipher_suites, vec![0xc02b]);
    let j = tls::ja4(&ch, Ja4Transport::for_flavor(HelloFlavor::Dtls));
    assert!(j.ja4.starts_with("dd2i0101wc_"), "{}", j.ja4);
}

#[test]
fn sslv2_hello_is_reported_unsupported() {
    let v2 = [
        0x80, 0x2e, 0x01, 0x00, 0x02, 0x00, 0x15, 0x00, 0x00, 0x00, 0x10,
    ];
    assert_eq!(
        ClientHello::parse(&v2),
        Err(FingerprintError::Unsupported(
            "SSLv2-compatible ClientHello"
        ))
    );
}

#[test]
fn truncated_client_hello_is_flagged_not_rejected() {
    let hs = ja4_spec_client_hello();
    let cut = hs.get(..hs.len() - 40).expect("slice");
    let ch = ClientHello::parse(cut).expect("parse");
    assert!(ch.truncated);
    assert_eq!(ch.cipher_suites.len(), 16);
    assert!(!ch.extensions.is_empty());
    let fp = tls::ja3_fingerprint(&ch);
    assert_eq!(fp.detail("truncated"), Some(&serde_json::json!(true)));
}

/// JA3S: no published byte-level vector; expectation derived by hand from the JA3S
/// definition (`771,49199,65281-11-35`) and its MD5.
#[test]
fn ja3s_hand_derived() {
    let exts = vec![
        build::extension(0xff01, &[0]),
        build::extension(0x000b, &[1, 0]),
        build::extension(0x0023, &[]),
    ];
    let hs = build::server_hello(0x0303, &[3; 32], &[4; 32], 0xc02f, Some(&exts));
    let stream = build::record(22, 0x0303, &hs);
    let sh = ServerHello::parse(&stream).expect("parse");
    let j = tls::ja3s(&sh);
    assert_eq!(j.string, "771,49199,65281-11-35");
    assert_eq!(j.hash, "ccc514751b175866924439bdbb5bba34");
    assert!(!sh.is_hello_retry_request());
    assert_eq!(sh.selected_version(), 0x0303);
}

/// salesforce/ja3 README, "JA3S" section: two published JA3S MD5 values (C2 server
/// responses). The README gives only the hashes; their strings (`769,49172,65281-11` and
/// `771,60,65281`) were recovered by an MD5 pre-image search over versions, common cipher
/// suites and server extension sequences. Here they are produced from ServerHello bytes.
#[test]
fn ja3s_readme_vectors_from_bytes() {
    let cases = [
        (
            0x0301,
            0xc014,
            vec![
                build::extension(0xff01, &[0]),
                build::extension(0x000b, &[1, 0]),
            ],
            "769,49172,65281-11",
            "623de93db17d313345d7ea481e7443cf",
        ),
        (
            0x0303,
            0x003c,
            vec![build::extension(0xff01, &[0])],
            "771,60,65281",
            "80b3a14bccc8598a1f3bbe83e71f735f",
        ),
    ];
    for (version, cipher, exts, string, hash) in cases {
        let hs = build::server_hello(version, &[5; 32], &[], cipher, Some(&exts));
        let sh = ServerHello::parse(&build::record(22, version, &hs)).expect("parse");
        let j = tls::ja3s(&sh);
        assert_eq!(j.string, string);
        assert_eq!(j.hash, hash);
    }
}

#[test]
fn server_hello_tls13_selected_version() {
    let exts = vec![
        build::extension(ext::SUPPORTED_VERSIONS, &[3, 4]),
        build::extension(0x0033, &[0, 0x1d, 0, 2, 9, 9]),
    ];
    let hs = build::server_hello(0x0303, &[3; 32], &[], 0x1301, Some(&exts));
    let sh = ServerHello::parse(&hs).expect("parse");
    assert_eq!(sh.selected_version(), 0x0304);
    assert_eq!(tls::ja3s(&sh).string, "771,4865,43-51");
}

/// JA4S (JA4+). `t130200_1301_a56c5b993250` is a published example (JA4+ README, Sliver):
/// TLS 1.3, two extensions, no ALPN, cipher 0x1301; `a56c5b993250` is SHA-256/12 of
/// `002b,0033`, the extension pair every TLS 1.3 ServerHello without HRR carries.
#[cfg(feature = "ja4plus")]
#[test]
fn ja4s_reproduces_published_example() {
    let exts = vec![
        build::extension(ext::SUPPORTED_VERSIONS, &[3, 4]),
        build::extension(0x0033, &[0, 0x1d, 0, 2, 9, 9]),
    ];
    let hs = build::server_hello(0x0303, &[3; 32], &[], 0x1301, Some(&exts));
    let sh = ServerHello::parse(&hs).expect("parse");
    let j = tls::ja4s(&sh, Ja4Transport::Tcp);
    assert_eq!(j.ja4s, "t130200_1301_a56c5b993250");
    assert_eq!(j.ja4s_r, "t130200_1301_002b,0033");
    let hs = build::server_hello(0x0303, &[3; 32], &[], 0x1302, Some(&exts));
    let sh = ServerHello::parse(&hs).expect("parse");
    // SoftEther VPN example from the same README.
    assert_eq!(
        tls::ja4s(&sh, Ja4Transport::Tcp).ja4s,
        "t130200_1302_a56c5b993250"
    );
}
