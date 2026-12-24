//! Hostile input: arbitrary bytes never panic, and render/parse is a bijection.

mod common;

use std::sync::{Arc, OnceLock};

use common::*;
use proptest::prelude::*;
use rsh_base::{CapturedCredential, CapturedSecret, TestEnv};
use rsh_honeytoken::kinds::pem::{PrivateKeyAlgorithm, PrivateKeySpec};
use rsh_honeytoken::{
    ActiveSet, Discriminator, KindSpec, Minter, MinterConfig, PlacementId, ScanLimits, Scanner,
};

struct Fixture {
    minter: Minter,
    scanner: Scanner,
    env: Arc<TestEnv>,
}

fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| {
        let env = env(81);
        let minter = minter(env.as_ref());
        let records: Vec<_> = minter
            .kind_ids()
            .iter()
            .enumerate()
            .map(|(i, k)| {
                let p = minter
                    .new_placement(PlacementId(i as u32), env.as_ref())
                    .unwrap();
                minter
                    .mint(k, &p, &Discriminator::None, env.as_ref())
                    .unwrap()
                    .record()
            })
            .collect();
        let limits = ScanLimits {
            window_size: 512,
            overlap: 128,
            ..ScanLimits::default()
        };
        let scanner = minter
            .scanner(env.clone())
            .with_active_set(ActiveSet::new(records).unwrap())
            .with_limits(limits);
        Fixture {
            minter,
            scanner,
            env,
        }
    })
}

/// Fragments that steer random input into the decoders and extractors.
fn fragment() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        proptest::collection::vec(any::<u8>(), 0..64),
        Just(b"$6$rounds=5000$".to_vec()),
        Just(b"$1$".to_vec()),
        Just(b"$2b$04$".to_vec()),
        Just(b"pbkdf2_sha256$1000$".to_vec()),
        Just(b"-----BEGIN PRIVATE KEY-----\n".to_vec()),
        Just(b"\n-----END PRIVATE KEY-----".to_vec()),
        Just(vec![
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20
        ]),
        Just(b"Authorization: Basic ".to_vec()),
        Just(vec![0x5c, b'u', b'd', b'8', b'3', b'd']),
        Just(b"%2F%".to_vec()),
        "[A-Za-z0-9+/=_-]{0,80}".prop_map(String::into_bytes),
        "[0-9a-f]{0,70}".prop_map(String::into_bytes),
        "[A-Z][a-z]{3,7}[A-Z][a-z]{3,7}[0-9]{4}[!#$%*?]".prop_map(String::into_bytes),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, ..ProptestConfig::default() })]

    #[test]
    fn scanning_arbitrary_bytes_never_panics(parts in proptest::collection::vec(fragment(), 0..24)) {
        let f = fixture();
        let bytes: Vec<u8> = parts.concat();
        let report = f.scanner.scan(&bytes);
        for t in &report.trips {
            prop_assert!(t.location.offset + t.location.length <= bytes.len() as u64);
        }
        let mut stream = f.scanner.stream();
        for chunk in bytes.chunks(37) {
            let _ = stream.feed(chunk);
            prop_assert!(stream.buffered() <= 512 + 128);
        }
        let _ = stream.finish();
    }

    #[test]
    fn direct_verification_and_canary_decoding_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..300), s in ".{0,200}") {
        let f = fixture();
        for id in f.minter.kind_ids() {
            for c in f.minter.kind(id).unwrap().carriers() {
                let _ = f.scanner.verify_candidate(id, &c.role, &bytes);
            }
        }
        let _ = f.scanner.decode_canary_hit(&s);
        let _ = f.scanner.decode_canary_hit(&String::from_utf8_lossy(&bytes));
    }

    #[test]
    fn credential_checks_never_panic(u in ".{0,80}", p in proptest::collection::vec(any::<u8>(), 0..120), h in ".{0,120}") {
        let f = fixture();
        for secret in [
            CapturedSecret::PlaintextBytes { password: p.clone() },
            CapturedSecret::Plaintext { password: String::from_utf8_lossy(&p).into_owned() },
            CapturedSecret::Hash { scheme: "x".into(), value: h.clone() },
        ] {
            let cred = CapturedCredential { mechanism: "plain".into(), username: Some(u.clone()), domain: Some(h.clone()), workstation: None, secret };
            let _ = f.scanner.check_credential(&cred);
        }
    }

    #[test]
    fn render_parse_bijection(seed in any::<u64>()) {
        let f = fixture();
        let env = TestEnv::new(START, seed);
        for id in f.minter.kind_ids() {
            for c in f.minter.kind(id).unwrap().carriers() {
                let Some(fmt) = c.domain.format() else { continue };
                let v = random_below(&env, fmt.size());
                let s = fmt.render(&v).unwrap();
                prop_assert!(s.len() >= fmt.min_len() && s.len() <= fmt.max_len());
                prop_assert!(fmt.parse(s.as_bytes()).contains(&v), "{id}/{}: {s}", c.role);
            }
        }
        let _ = &f.env;
    }
}

/// A scanner that opens encrypted OpenSSH keys (one bcrypt round), and the key it minted.
fn sealed_fixture() -> &'static (Scanner, Vec<u8>) {
    static F: OnceLock<(Scanner, Vec<u8>)> = OnceLock::new();
    F.get_or_init(|| {
        let env = env(83);
        let mut spec = PrivateKeySpec::new("sealed", PrivateKeyAlgorithm::Ed25519Openssh);
        spec.passphrase = Some("illustrative".into());
        spec.kdf_rounds = Some(1);
        let minter = Minter::from_specs(
            keyring(env.as_ref()),
            &[KindSpec::PrivateKey(spec)],
            MinterConfig::default(),
        )
        .unwrap();
        let p = minter.new_placement(PlacementId(1), env.as_ref()).unwrap();
        let token = minter
            .mint("sealed", &p, &Discriminator::None, env.as_ref())
            .unwrap();
        let armoured: String = token
            .value
            .lines()
            .filter(|l| !l.starts_with('-'))
            .collect();
        use base64::Engine as _;
        let blob = base64::engine::general_purpose::STANDARD
            .decode(armoured)
            .unwrap();
        (minter.scanner(env), blob)
    })
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, ..ProptestConfig::default() })]

    /// The reader of encrypted keys: a real blob cut, patched and extended.
    #[test]
    fn damaged_encrypted_keys_never_panic(
        cut in 0usize..600,
        patches in proptest::collection::vec((0usize..600, any::<u8>()), 0..12),
        tail in proptest::collection::vec(any::<u8>(), 0..64),
    ) {
        let (scanner, blob) = sealed_fixture();
        let mut bytes = blob.clone();
        for (at, value) in patches {
            let len = bytes.len();
            if let Some(byte) = bytes.get_mut(at % len) {
                *byte = value;
            }
        }
        bytes.truncate(cut);
        bytes.extend_from_slice(&tail);
        let _ = scanner.scan(&bytes);
        let mut prefixed = b"openssh-key-v1\0".to_vec();
        prefixed.extend_from_slice(&tail);
        let _ = scanner.scan(&prefixed);
    }

    #[test]
    fn exchanges_of_arbitrary_bytes_never_panic(
        challenge in proptest::collection::vec(any::<u8>(), 0..200),
        response in proptest::collection::vec(any::<u8>(), 0..200),
        password in ".{0,40}",
    ) {
        let f = fixture();
        for scheme in [
            "kerberos-pa-enc-timestamp-aes128-cts-hmac-sha256-128",
            "kerberos-pa-enc-timestamp-aes256-cts-hmac-sha384-192",
            "scram-sha-256",
            "http-digest-md5",
            "lm",
        ] {
            let cred = CapturedCredential {
                mechanism: scheme.into(),
                username: Some(password.clone()),
                domain: None,
                workstation: None,
                secret: CapturedSecret::ChallengeResponse {
                    scheme: scheme.into(),
                    challenge: challenge.clone(),
                    response: response.clone(),
                    crackable: None,
                },
            };
            // A few candidates: each AES or SCRAM one runs thousands of rounds.
            let _ = f
                .scanner
                .clone()
                .with_challenge_budget(2)
                .check_credential_report(&cred);
        }
    }
}
