//! Known-answer tests for the key schedule and record protection.
//!
//! Sources:
//! - TLS 1.3 values are from RFC 8448 §3 ("Simple 1-RTT Handshake"), fetched from
//!   rfc-editor.org at development time and transcribed here.
//! - TLS 1.0–1.2 PRF values were produced with `openssl kdf ... TLS1-PRF` (OpenSSL 3.6.3) at
//!   development time, so they are an independent implementation's answer, not ours.

use std::time::{Duration, SystemTime};

use rsh_base::Env;

use crate::codes::content;
use crate::crypto::{HashAlg, derive_secret, hkdf_expand_label, hkdf_extract, prf};
use crate::hello::ClientHelloInfo;
use crate::kx::Ephemeral;
use crate::psk::{binder, parse_offered, resumption_master_secret, ticket_psk};
use crate::record::{BlockKey, Cipher, DirState};
use crate::suites::Bulk;
use crate::tls13::{app_secrets, finished_verify_data, handshake_secrets, traffic_state};

fn h(s: &str) -> Vec<u8> {
    crate::hexser::decode(s).unwrap_or_default()
}

/// An environment that hands out fixed bytes, to load known private keys.
struct FixedEnv(Vec<u8>);

impl Env for FixedEnv {
    fn now(&self) -> SystemTime {
        SystemTime::UNIX_EPOCH
    }
    fn monotonic(&self) -> Duration {
        Duration::ZERO
    }
    fn fill_random(&self, buf: &mut [u8]) {
        for (d, s) in buf.iter_mut().zip(self.0.iter().cycle()) {
            *d = *s;
        }
    }
}

// ----- RFC 8448 §3 -----

const CLIENT_HELLO: &str = "01 00 00 c0 03 03 cb 34 ec b1 e7 81 63
         ba 1c 38 c6 da cb 19 6a 6d ff a2 1a 8d 99 12 ec 18 a2 ef 62 83
         02 4d ec e7 00 00 06 13 01 13 03 13 02 01 00 00 91 00 00 00 0b
         00 09 00 00 06 73 65 72 76 65 72 ff 01 00 01 00 00 0a 00 14 00
         12 00 1d 00 17 00 18 00 19 01 00 01 01 01 02 01 03 01 04 00 23
         00 00 00 33 00 26 00 24 00 1d 00 20 99 38 1d e5 60 e4 bd 43 d2
         3d 8e 43 5a 7d ba fe b3 c0 6e 51 c1 3c ae 4d 54 13 69 1e 52 9a
         af 2c 00 2b 00 03 02 03 04 00 0d 00 20 00 1e 04 03 05 03 06 03
         02 03 08 04 08 05 08 06 04 01 05 01 06 01 02 01 04 02 05 02 06
         02 02 02 00 2d 00 02 01 01 00 1c 00 02 40 01";

const SERVER_HELLO: &str = "02 00 00 56 03 03 a6 af 06 a4 12 18 60
         dc 5e 6e 60 24 9c d3 4c 95 93 0c 8a c5 cb 14 34 da c1 55 77 2e
         d3 e2 69 28 00 13 01 00 00 2e 00 33 00 24 00 1d 00 20 c9 82 88
         76 11 20 95 fe 66 76 2b db f7 c6 72 e1 56 d6 cc 25 3b 83 3d f1
         dd 69 b1 b0 4e 75 1f 0f 00 2b 00 02 03 04";

const SERVER_X25519_PRIVATE: &str = "b1 58 0e ea df 6d d5 89 b8 ef 4f 2d 56
         52 57 8c c8 10 e9 98 01 91 ec 8d 05 83 08 ce a2 16 a2 1e";
const SERVER_X25519_PUBLIC: &str = "c9 82 88 76 11 20 95 fe 66 76 2b db f7 c6
         72 e1 56 d6 cc 25 3b 83 3d f1 dd 69 b1 b0 4e 75 1f 0f";
const CLIENT_X25519_PUBLIC: &str = "99 38 1d e5 60 e4 bd 43 d2 3d 8e 43 5a 7d
         ba fe b3 c0 6e 51 c1 3c ae 4d 54 13 69 1e 52 9a af 2c";
const SHARED: &str = "8b d4 05 4f b5 5b 9d 63 fd fb ac f9 f0 4b 9f 0d
         35 e6 d6 3f 53 75 63 ef d4 62 72 90 0f 89 49 2d";

const TH_SERVER_HELLO: &str = "86 0c 06 ed c0 78 58 ee 8e 78 f0 e7 42 8c 58 ed
         d6 b4 3f 2c a3 e6 e9 5f 02 ed 06 3c f0 e1 ca d8";
const TH_SERVER_FINISHED: &str = "96 08 10 2a 0f 1c cc 6d b6 25 0b 7b 7e 41 7b 1a
         00 0e aa da 3d aa e4 77 7a 76 86 c9 ff 83 df 13";

const EARLY: &str = "33 ad 0a 1c 60 7e c0 3b 09 e6 cd 98 93 68 0c
         e2 10 ad f3 00 aa 1f 26 60 e1 b2 2e 10 f1 70 f9 2a";
const DERIVED_HS: &str = "6f 26 15 a1 08 c7 02 c5 67 8f 54 fc 9d ba
         b6 97 16 c0 76 18 9c 48 25 0c eb ea c3 57 6c 36 11 ba";
const HANDSHAKE_SECRET: &str = "1d c8 26 e9 36 06 aa 6f dc 0a ad c1 2f 74 1b
         01 04 6a a6 b9 9f 69 1e d2 21 a9 f0 ca 04 3f be ac";
const C_HS: &str = "b3 ed db 12 6e 06 7f 35 a7 80 b3 ab f4 5e
         2d 8f 3b 1a 95 07 38 f5 2e 96 00 74 6a 0e 27 a5 5a 21";
const S_HS: &str = "b6 7b 7d 69 0c c1 6c 4e 75 e5 42 13 cb 2d
         37 b4 e9 c9 12 bc de d9 10 5d 42 be fd 59 d3 91 ad 38";
const C_AP: &str = "9e 40 64 6c e7 9a 7f 9d c0 5a f8 88 9b ce
         65 52 87 5a fa 0b 06 df 00 87 f7 92 eb b7 c1 75 04 a5";
const S_AP: &str = "a1 1a f9 f0 55 31 f8 56 ad 47 11 6b 45 a9
         50 32 82 04 b4 f4 4b fb 6b 3a 4b 4f 1f 3f cb 63 16 43";
const EXP_MASTER: &str = "fe 22 f8 81 17 6e da 18 eb 8f 44 52 9e 67
         92 c5 0c 9a 3f 89 45 2f 68 d8 ae 31 1b 43 09 d3 cf 50";

#[test]
fn rfc8448_x25519_share_and_shared_secret() {
    let env = FixedEnv(h(SERVER_X25519_PRIVATE));
    let eph = Ephemeral::generate(29, &env);
    assert!(eph.is_some());
    if let Some(eph) = eph {
        assert_eq!(eph.public, h(SERVER_X25519_PUBLIC));
        assert_eq!(eph.agree(&h(CLIENT_X25519_PUBLIC)).ok(), Some(h(SHARED)));
    }
}

#[test]
fn rfc8448_transcript_hash_through_server_hello() {
    let mut t = h(CLIENT_HELLO);
    assert_eq!(t.len(), 196);
    t.extend_from_slice(&h(SERVER_HELLO));
    assert_eq!(HashAlg::Sha256.hash(&t), h(TH_SERVER_HELLO));
}

#[test]
fn rfc8448_early_and_derived_secrets() {
    let early = hkdf_extract(HashAlg::Sha256, &[], &[0u8; 32]);
    assert_eq!(early, h(EARLY));
    let derived = derive_secret(
        HashAlg::Sha256,
        &early,
        b"derived",
        &HashAlg::Sha256.hash(&[]),
    );
    assert_eq!(derived, h(DERIVED_HS));
}

#[test]
fn rfc8448_handshake_and_application_secrets() {
    let hs = handshake_secrets(HashAlg::Sha256, None, &h(SHARED), &h(TH_SERVER_HELLO));
    assert_eq!(hs.handshake_secret, h(HANDSHAKE_SECRET));
    assert_eq!(hs.client, h(C_HS));
    assert_eq!(hs.server, h(S_HS));
    let app = app_secrets(
        HashAlg::Sha256,
        &hs.handshake_secret,
        &h(TH_SERVER_FINISHED),
    );
    assert_eq!(app.client, h(C_AP));
    assert_eq!(app.server, h(S_AP));
    assert_eq!(app.exporter, h(EXP_MASTER));
}

#[test]
fn rfc8448_traffic_keys() {
    let k = |secret: &str, label: &[u8], len| {
        hkdf_expand_label(HashAlg::Sha256, &h(secret), label, &[], len)
    };
    assert_eq!(
        k(S_HS, b"key", 16),
        h("3f ce 51 60 09 c2 17 27 d0 f2 e4 e8 6e e4 03 bc")
    );
    assert_eq!(k(S_HS, b"iv", 12), h("5d 31 3e b2 67 12 76 ee 13 00 0b 30"));
    assert_eq!(
        k(C_HS, b"key", 16),
        h("db fa a6 93 d1 76 2c 5b 66 6a f5 d9 50 25 8d 01")
    );
    assert_eq!(k(C_HS, b"iv", 12), h("5b d3 c7 1b 83 6e 0b 76 bb 73 26 5f"));
    assert_eq!(
        k(S_AP, b"key", 16),
        h("9f 02 28 3b 6c 9c 07 ef c2 6b b9 f2 ac 92 e3 56")
    );
    assert_eq!(k(S_AP, b"iv", 12), h("cf 78 2b 88 dd 83 54 9a ad f1 e9 84"));
    assert_eq!(
        k(C_AP, b"key", 16),
        h("17 42 2d da 59 6e d5 d9 ac d8 90 e3 c6 3f 50 51")
    );
    assert_eq!(k(C_AP, b"iv", 12), h("5b 78 92 3d ee 08 57 90 33 e5 23 d9"));
}

#[test]
fn rfc8448_finished_keys() {
    assert_eq!(
        hkdf_expand_label(HashAlg::Sha256, &h(S_HS), b"finished", &[], 32),
        h(
            "00 8d 3b 66 f8 16 ea 55 9f 96 b5 37 e8 85 c3 1f c0 68 bf 49 2c 65 2f 01 f2 88 a1 d8 cd c1 9f c8"
        )
    );
    // The client Finished covers the transcript through the server Finished.
    assert_eq!(
        finished_verify_data(HashAlg::Sha256, &h(C_HS), &h(TH_SERVER_FINISHED)),
        h(
            "a8 ec 43 6d 67 76 34 ae 52 5a c1 fc eb e1 1a 03 9e c1 76 94 fa c6 e9 85 27 b6 42 f2 ed d5 ce 61"
        )
    );
}

fn no_rng(_: &mut [u8]) {}

#[test]
fn rfc8448_open_client_finished_record() {
    let mut st = traffic_state(HashAlg::Sha256, Bulk::Aes128Gcm, &h(C_HS));
    assert!(st.is_some());
    let Some(st) = st.as_mut() else { return };
    let record = h("17 03 03 00 35 75 ec 4d c2 38 cc e6
         0b 29 80 44 a7 1e 21 9c 56 cc 77 b0 51 7f e9 b9 3c 7a 4b fc 44
         d8 7f 38 f8 03 38 ac 98 fc 46 de b3 84 bd 1c ae ac ab 68 67 d7
         26 c4 05 46");
    let opened = st.open_record(
        content::APPLICATION_DATA,
        0x0303,
        record.get(5..).unwrap_or(&[]),
    );
    assert_eq!(
        opened,
        Ok((
            content::HANDSHAKE,
            h(
                "14 00 00 20 a8 ec 43 6d 67 76 34 ae 52 5a c1 fc eb e1 1a 03 9e c1 76 94 fa c6 e9 85 27 b6 42 f2 ed d5 ce 61"
            )
        ))
    );
}

#[test]
fn rfc8448_seal_server_application_records() {
    let st = traffic_state(HashAlg::Sha256, Bulk::Aes128Gcm, &h(S_AP));
    assert!(st.is_some());
    let Some(mut st) = st else { return };
    // Sequence 0 carried the NewSessionTicket; the application data record is sequence 1.
    st.seq = 1;
    let payload: Vec<u8> = (0u8..50).collect();
    let rec = st.seal_record(content::APPLICATION_DATA, 0x0303, &payload, &mut no_rng);
    assert_eq!(
        rec,
        Ok(h("17 03 03 00 43 2e 93 7e 11 ef 4a c7
         40 e5 38 ad 36 00 5f c4 a4 69 32 fc 32 25 d0 5f 82 aa 1b 36 e3
         0e fa f9 7d 90 e6 df fc 60 2d cb 50 1a 59 a8 fc c4 9c 4b f2 e5
         f0 a2 1c 00 47 c2 ab f3 32 54 0d d0 32 e1 67 c2 95 5d"))
    );
    // close_notify, sequence 2.
    let rec = st.seal_record(content::ALERT, 0x0303, &[1, 0], &mut no_rng);
    assert_eq!(
        rec,
        Ok(h(
            "17 03 03 00 13 b5 8f d6 71 66 eb f5 99 d2 47 20 cf be 7e fa 7a 88 64 a9"
        ))
    );
}

#[test]
fn rfc8448_open_client_application_records() {
    let st = traffic_state(HashAlg::Sha256, Bulk::Aes128Gcm, &h(C_AP));
    assert!(st.is_some());
    let Some(mut st) = st else { return };
    let rec = h("17 03 03 00 43 a2 3f 70 54 b6 2c 94
         d0 af fa fe 82 28 ba 55 cb ef ac ea 42 f9 14 aa 66 bc ab 3f 2b
         98 19 a8 a5 b4 6b 39 5b d5 4a 9a 20 44 1e 2b 62 97 4e 1f 5a 62
         92 a2 97 70 14 bd 1e 3d ea e6 3a ee bb 21 69 49 15 e4");
    let payload: Vec<u8> = (0u8..50).collect();
    assert_eq!(
        st.open_record(
            content::APPLICATION_DATA,
            0x0303,
            rec.get(5..).unwrap_or(&[])
        ),
        Ok((content::APPLICATION_DATA, payload))
    );
    let alert = h("17 03 03 00 13 c9 87 27 60 65 56 66 b7 4d 7f f1 15 3e fd 6d b6 d0 b0 e3");
    assert_eq!(
        st.open_record(
            content::APPLICATION_DATA,
            0x0303,
            alert.get(5..).unwrap_or(&[])
        ),
        Ok((content::ALERT, vec![1, 0]))
    );
}

#[test]
fn rfc8448_tampered_record_is_rejected() {
    let st = traffic_state(HashAlg::Sha256, Bulk::Aes128Gcm, &h(C_AP));
    let Some(mut st) = st else { return };
    let mut alert = h("17 03 03 00 13 c9 87 27 60 65 56 66 b7 4d 7f f1 15 3e fd 6d b6 d0 b0 e3");
    if let Some(b) = alert.get_mut(10) {
        *b ^= 1;
    }
    assert!(
        st.open_record(
            content::APPLICATION_DATA,
            0x0303,
            alert.get(5..).unwrap_or(&[])
        )
        .is_err()
    );
}

// ----- RFC 8448 §3 (NewSessionTicket) and §4 (resumption) -----

const RES_MASTER_HASH: &str = "20 91 45 a9 6e e8 e2 a1 22 ff 81 00 47 cc 95 26
         84 65 8d 60 49 e8 64 29 42 6d b8 7c 54 ad 14 3d";
const RES_MASTER: &str = "7d f2 35 f2 03 1d 2a 05 12 87 d0 2b 02 41
         b0 bf da f8 6c c8 56 23 1f 2d 5a ba 46 c4 34 ec 19 6c";
const RESUMPTION_PSK: &str = "4e cd 0e b6 ec 3b 4d 87 f5 d6 02 8f 92 2c
         a4 c5 85 1a 27 7f d4 13 11 c9 e6 2d 2c 94 92 e1 c4 f3";
/// The 512-byte ClientHello of §4, binders included.
const RESUMED_HELLO: &[&str] = &[
    "010001fc03031bc3ceb6bbe39cff938355b5a50adb6db21b7a6af649d7b4bc41",
    "9d7876487d95000006130113031302010001cd0000000b000900000673657276",
    "6572ff01000100000a00140012001d0017001800190100010101020103010400",
    "3300260024001d0020e4ffb68ac05f8d96c99da26698346c6be16482badddafe",
    "051a66b4f18d668f0b002a0000002b0003020304000d0020001e040305030603",
    "020308040805080604010501060102010402050206020202002d00020101001c",
    "0002400100150057000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "2900dd00b800b22c035d829359ee5ff7af4ec900000000262a6494dc486d2c8a",
    "34cb33fa90bf1b0070ad3c498883c9367c09a2be785abc55cd226097a3a98211",
    "7283f82a03a143efd3ff5dd36d64e861be7fd61d2827db279cce145077d454a3",
    "664d4e6da4d29ee03725a6a4dafcd0fc67d2aea70529513e3da2677fa5906c5b",
    "3f7d8f92f228bda40dda721470f9fbf297b5aea617646fac5c03272e970727c6",
    "21a79141ef5f7de6505e5bfbc388e93343694093934ae4d357fad6aacb002120",
    "3add4fb2d8fdf822a0ca3cf7678ef5e88dae990141c5924d57bb6fa31b9e5f9d",
];

#[test]
fn rfc8448_resumption_secret_and_ticket_psk() {
    let master =
        resumption_master_secret(HashAlg::Sha256, &h(HANDSHAKE_SECRET), &h(RES_MASTER_HASH));
    assert_eq!(master, h(RES_MASTER));
    let psk = ticket_psk(HashAlg::Sha256, &master, &[0, 0]);
    assert_eq!(psk, h(RESUMPTION_PSK));
}

#[test]
fn rfc8448_psk_binder() {
    let message = h(&RESUMED_HELLO.concat());
    assert_eq!(message.len(), 512);
    let hello = ClientHelloInfo::parse(&message[4..], 0x0301).expect("parses");
    let extension = hello.extension(41).expect("pre_shared_key");
    let offered = parse_offered(extension).expect("well formed");
    assert_eq!(offered.identities.len(), 1);
    assert_eq!(offered.identities[0].identity.len(), 0xb2);
    let truncated = &message[..message.len() - offered.binders_len];
    assert_eq!(truncated.len(), 477);
    let ours = binder(
        HashAlg::Sha256,
        &h(RESUMPTION_PSK),
        &HashAlg::Sha256.hash(truncated),
    );
    assert_eq!(ours, offered.binders[0]);
}

// ----- 3DES-CBC records -----
//
// No TLS client available to the tests offers 3DES, so these records were computed with
// independent implementations: HMAC-SHA1 from Python's hashlib over the RFC 5246 §6.2.3.1
// input, CBC padding, then `openssl enc -des-ede3-cbc -nopad` (OpenSSL 3.0.13).

const TDES_PLAIN: &[u8] = b"RSHoney 3DES known answer";

fn tdes_state(chained_iv: Option<Vec<u8>>) -> DirState {
    let key: Vec<u8> = (0x10..0x10 + 24).collect();
    DirState {
        cipher: Cipher::Cbc {
            key: BlockKey::new(Bulk::TripleDesCbc, &key).expect("key"),
            mac: HashAlg::Sha1,
            mac_key: (0x40..0x40 + 20).collect(),
            chained_iv,
            etm: false,
        },
        seq: 0,
    }
}

fn tdes_iv(buf: &mut [u8]) {
    for (b, v) in buf.iter_mut().zip(0xa0u8..) {
        *b = v;
    }
}

#[test]
fn tdes_tls12_record_matches_openssl() {
    let body = h(
        "a0a1a2a3a4a5a6a72bd28f6dc9944aa3114215aaba95674c4943e1d981ee58c6\
                  e9cb6522a88f60c06ea90a9165110e7338754d20d879cf77",
    );
    let record = tdes_state(None)
        .seal_record(23, 0x0303, TDES_PLAIN, &mut tdes_iv)
        .expect("seal");
    assert_eq!(record[..3], [23, 3, 3]);
    assert_eq!(record[5..], body);
    let (ctype, plain) = tdes_state(None)
        .open_record(23, 0x0303, &body)
        .expect("open");
    assert_eq!((ctype, plain.as_slice()), (23, TDES_PLAIN));
}

#[test]
fn tdes_tls10_chained_records_match_openssl() {
    let iv: Vec<u8> = (0xa0..0xa8).collect();
    let records = [
        (
            TDES_PLAIN,
            "2bd28f6dc9944aa3114215aaba95674c4943e1d981ee58c6\
             b16d2e2c013324557630826f418c9755971574d84eea0135",
        ),
        (
            b"second record".as_slice(),
            "1dbc42373af37823a8b67e9281b0769d8c972a2937ab6d8b\
             05f9be26626dadc3bb3578ff1cc655f5",
        ),
    ];
    let mut write = tdes_state(Some(iv.clone()));
    let mut read = tdes_state(Some(iv));
    for (plain, expected) in records {
        let body = h(expected);
        let record = write
            .seal_record(23, 0x0301, plain, &mut no_rng)
            .expect("seal");
        assert_eq!(record[5..], body);
        let (_, opened) = read.open_record(23, 0x0301, &body).expect("open");
        assert_eq!(opened, plain);
    }
}

// ----- TLS 1.0–1.2 PRF (answers from OpenSSL's TLS1-PRF) -----

#[test]
fn prf_tls12_sha256_matches_openssl() {
    let mut seed = Vec::new();
    seed.extend_from_slice(&h("a0ba9f936cda311827a6f796ffd5198c"));
    let out = prf(
        0x0303,
        HashAlg::Sha256,
        &h("9bbe436ba940f017b17652849a71db35"),
        b"test label",
        &seed,
        100,
    );
    assert_eq!(
        out,
        h(
            "E3:F2:29:BA:72:7B:E1:7B:8D:12:26:20:55:7C:D4:53:C2:AA:B2:1D:07:C3:D4:95:32:9B:52:D4:E6:1E:DB:5A:\
           6B:30:17:91:E9:0D:35:C9:C9:A4:6B:4E:14:BA:F9:AF:0F:A0:22:F7:07:7D:EF:17:AB:FD:37:97:C0:56:4B:AB:\
           4F:BC:91:66:6E:9D:EF:9B:97:FC:E3:4F:79:67:89:BA:A4:80:82:D1:22:EE:42:C5:A7:2E:5A:51:10:FF:F7:01:\
           87:34:7B:66"
        )
    );
}

#[test]
fn prf_tls12_sha384_matches_openssl() {
    let out = prf(
        0x0303,
        HashAlg::Sha384,
        &h("b80b733d6ceefcdc71566ea48e5567df"),
        b"test label",
        &h("cd665cf6a8447dd6ff8b27555edb7465"),
        64,
    );
    assert_eq!(
        out,
        h(
            "7B:0C:18:E9:CE:D4:10:ED:18:04:F2:CF:A3:4A:33:6A:1C:14:DF:FB:49:00:BB:5F:D7:94:21:07:E8:1C:83:CD:\
           E9:CA:0F:AA:60:BE:9F:E3:4F:82:B1:23:3C:91:46:A0:E5:34:CB:40:0F:ED:27:00:88:4F:9D:C2:36:F8:0E:DD"
        )
    );
}

#[test]
fn prf_tls10_md5_sha1_matches_openssl() {
    // The hash argument is ignored below TLS 1.2.
    let out = prf(
        0x0301,
        HashAlg::Sha256,
        &h("9bbe436ba940f017b17652849a71db35"),
        b"test label",
        &h("a0ba9f936cda311827a6f796ffd5198c"),
        100,
    );
    assert_eq!(
        out,
        h(
            "66:17:40:E6:F9:8B:C9:01:EF:D2:73:85:02:A7:1C:03:F7:6D:D2:F8:62:98:54:9B:11:48:EF:F0:67:14:CF:0F:\
           6B:7C:53:2C:D8:C6:9F:15:30:E0:BB:68:0E:EC:34:C4:95:FA:75:A8:BF:CC:9C:33:54:84:C0:D3:D1:94:AB:6E:\
           32:97:59:03:C5:0E:BC:DB:E9:D6:7C:05:91:BD:BD:80:DD:DC:C3:6D:33:CC:D5:8A:DF:96:CA:AE:17:3F:48:DC:\
           40:F9:83:E2"
        )
    );
}
