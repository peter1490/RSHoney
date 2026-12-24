//! Minted private keys and token signatures, judged by `openssl` and `ssh-keygen`. A test
//! says so and passes when the tool is not installed.

mod common;

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use common::*;
use rsh_base::{CapturedCredential, CapturedSecret};
use rsh_honeytoken::kinds::jwt::{ClaimSource, JsonField, JwtAlgorithm, JwtSpec};
use rsh_honeytoken::kinds::pem::{PrivateKeyAlgorithm, PrivateKeySpec};
use rsh_honeytoken::{
    ActiveSet, Discriminator, FormatSpec, KeyId, KindSpec, Minter, MinterConfig, NotTried,
    PlacementId, ScanLimits, Token,
};

/// Runs a tool; `None` when it is not installed. A failing tool fails the test.
fn run(program: &str, args: &[&std::ffi::OsStr]) -> Option<Vec<u8>> {
    match Command::new(program).args(args).output() {
        Ok(o) => {
            assert!(
                o.status.success(),
                "{program} {args:?}: {}",
                String::from_utf8_lossy(&o.stderr)
            );
            Some(o.stdout)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("{program} not installed: check skipped");
            None
        }
        Err(e) => panic!("{program}: {e}"),
    }
}

macro_rules! tool {
    ($program:literal, $($arg:expr),+) => {
        run($program, &[$(std::ffi::OsStr::new(&$arg)),+])
    };
}

fn file(dir: &Path, name: &str, content: &[u8]) -> PathBuf {
    let path = dir.join(name);
    std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(&path)
        .unwrap()
        .write_all(content)
        .unwrap();
    path
}

fn mint(specs: &[KindSpec], seed: u64) -> (Minter, std::sync::Arc<rsh_base::TestEnv>, Vec<Token>) {
    let e = env(seed);
    let m = Minter::from_specs(keyring(e.as_ref()), specs, MinterConfig::default()).unwrap();
    let p = m.new_placement(PlacementId(5), e.as_ref()).unwrap();
    let tokens = specs
        .iter()
        .map(|s| {
            let id = match s {
                KindSpec::PrivateKey(k) => &k.id,
                KindSpec::Jwt(j) => &j.id,
                _ => unreachable!(),
            };
            m.mint(id, &p, &Discriminator::None, e.as_ref()).unwrap()
        })
        .collect();
    (m, e, tokens)
}

fn public_key(token: &Token) -> Vec<u8> {
    let value = token
        .exact_values
        .iter()
        .find(|v| v.role.as_deref() == Some("public_key"))
        .expect("public key");
    STANDARD.decode(&value.value).unwrap()
}

const ALGORITHMS: [PrivateKeyAlgorithm; 14] = [
    PrivateKeyAlgorithm::Ed25519Pkcs8,
    PrivateKeyAlgorithm::Ed25519Openssh,
    PrivateKeyAlgorithm::RsaPkcs1,
    PrivateKeyAlgorithm::RsaPkcs8,
    PrivateKeyAlgorithm::RsaOpenssh,
    PrivateKeyAlgorithm::EcdsaP256Sec1,
    PrivateKeyAlgorithm::EcdsaP256Pkcs8,
    PrivateKeyAlgorithm::EcdsaP256Openssh,
    PrivateKeyAlgorithm::EcdsaP384Sec1,
    PrivateKeyAlgorithm::EcdsaP384Pkcs8,
    PrivateKeyAlgorithm::EcdsaP384Openssh,
    PrivateKeyAlgorithm::EcdsaP521Sec1,
    PrivateKeyAlgorithm::EcdsaP521Pkcs8,
    PrivateKeyAlgorithm::EcdsaP521Openssh,
];

#[test]
fn every_private_key_is_valid_and_recognised_from_its_public_half() {
    let specs: Vec<KindSpec> = ALGORITHMS
        .iter()
        .map(|a| {
            let mut spec = PrivateKeySpec::new(&format!("key-{a:?}").to_lowercase(), *a);
            if format!("{a:?}").ends_with("Openssh") {
                spec.comment = Some("svc@decoy".into());
            }
            KindSpec::PrivateKey(spec)
        })
        .collect();
    let (m, env, tokens) = mint(&specs, 71);
    let dir = tempfile::tempdir().unwrap();
    let records = tokens.iter().map(Token::record).collect();
    let scanner = m
        .scanner(env.clone())
        .with_active_set(ActiveSet::new(records).unwrap());
    for (algorithm, token) in ALGORITHMS.iter().zip(&tokens) {
        let openssh = token.value.contains("OPENSSH PRIVATE KEY");
        let path = file(dir.path(), "key", token.value.as_bytes());
        let blob = public_key(token);
        if !openssh && let Some(out) = tool!("openssl", "pkey", "-in", path, "-check", "-noout") {
            let out = String::from_utf8_lossy(&out);
            // OpenSSL has no check for Ed25519: it prints nothing and succeeds.
            assert!(!out.contains("invalid"), "{algorithm:?}: {out}");
        }
        if *algorithm == PrivateKeyAlgorithm::Ed25519Pkcs8 {
            // ssh-keygen does not read this form: compare the public half through openssl.
            if let Some(spki) = tool!("openssl", "pkey", "-in", path, "-pubout", "-outform", "DER")
            {
                assert_eq!(spki[spki.len() - 32..], blob[blob.len() - 32..]);
            }
        } else if let Some(out) = tool!("ssh-keygen", "-y", "-f", path) {
            let line = String::from_utf8(out).unwrap();
            let fields: Vec<&str> = line.split_whitespace().collect();
            assert_eq!(STANDARD.decode(fields[1]).unwrap(), blob, "{algorithm:?}");
            if openssh {
                assert_eq!(fields.get(2), Some(&"svc@decoy"), "{algorithm:?}");
            }
        }
        // The public key offered over SSH is enough to name the token.
        let offered = CapturedCredential {
            mechanism: "publickey".into(),
            username: Some("root".into()),
            domain: None,
            workstation: None,
            secret: CapturedSecret::PublicKey {
                algorithm: "any".into(),
                fingerprint_sha256: "SHA256:unused".into(),
                blob,
            },
        };
        let trips = scanner.check_credential(&offered);
        assert!(
            trips.iter().any(|t| t.kind == token.kind),
            "{algorithm:?}: {trips:?}"
        );
        // The private key itself is found wherever it is pasted.
        let log = format!("cat <<EOF > id\n{}\nEOF\n", token.value);
        let trips = scanner.scan(log.as_bytes()).trips;
        assert!(
            trips.iter().any(|t| t.kind == token.kind),
            "{algorithm:?}: {trips:?}"
        );
    }
}

#[test]
fn an_rsa_public_key_verifies_without_any_registry() {
    let specs: Vec<KindSpec> = [2048, 3072]
        .iter()
        .map(|bits| {
            let mut spec =
                PrivateKeySpec::new(&format!("rsa-{bits}"), PrivateKeyAlgorithm::RsaPkcs8);
            spec.bits = Some(*bits);
            KindSpec::PrivateKey(spec)
        })
        .collect();
    let (m, env, tokens) = mint(&specs, 72);
    let dir = tempfile::tempdir().unwrap();
    for (bits, token) in [2048usize, 3072].iter().zip(&tokens) {
        let path = file(dir.path(), "key", token.value.as_bytes());
        if let Some(out) = tool!("openssl", "rsa", "-in", path, "-check", "-noout", "-text") {
            let out = String::from_utf8_lossy(&out);
            assert!(out.contains("RSA key ok"), "{out}");
            assert!(out.contains(&format!("({bits} bit")), "{out}");
        }
        let blob = public_key(token);
        let line = format!("ssh-rsa {} intruder@host", STANDARD.encode(&blob));
        let trips = m.scanner(env.clone()).scan(line.as_bytes()).trips;
        assert!(trips.iter().any(|t| t.kind == token.kind), "{trips:?}");
    }
}

fn jwt_spec(algorithm: JwtAlgorithm, name: &str) -> KindSpec {
    KindSpec::Jwt(JwtSpec {
        id: format!("jwt-{}", name.to_lowercase()),
        jti: FormatSpec::hex(32),
        jti_tier: None,
        algorithm,
        header: vec![
            JsonField::literal("alg", name.into()),
            JsonField::literal("typ", "JWT".into()),
        ],
        claims: vec![
            JsonField::literal("sub", "svc-backup".into()),
            JsonField::generated("iat", ClaimSource::IssuedAt),
            JsonField::generated("exp", ClaimSource::Expiry),
            JsonField::generated("jti", ClaimSource::Jti),
        ],
        lifetime_secs: 3600,
        signing_secret: None,
        rsa_bits: None,
    })
}

/// The `ECDSA-Sig-Value` DER of a JOSE `r ‖ s` signature.
fn ecdsa_der(signature: &[u8]) -> Vec<u8> {
    let (r, s) = signature.split_at(signature.len() / 2);
    let integer = |v: &[u8]| {
        let start = v.iter().position(|b| *b != 0).unwrap_or(v.len() - 1);
        let mut body = v[start..].to_vec();
        if body[0] & 0x80 != 0 {
            body.insert(0, 0);
        }
        [vec![0x02, body.len() as u8], body].concat()
    };
    let body = [integer(r), integer(s)].concat();
    let mut out = vec![0x30];
    if body.len() >= 128 {
        out.push(0x81);
    }
    out.push(body.len() as u8);
    out.extend(body);
    out
}

/// `(signed input, signature)` of a compact JWT, with its header checked.
fn parts(token: &str, algorithm: &str) -> (Vec<u8>, Vec<u8>) {
    let fields: Vec<&str> = token.split('.').collect();
    assert_eq!(fields.len(), 3, "{token}");
    let header: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(fields[0]).unwrap()).unwrap();
    assert_eq!(header["alg"], algorithm);
    (
        format!("{}.{}", fields[0], fields[1]).into_bytes(),
        URL_SAFE_NO_PAD.decode(fields[2]).unwrap(),
    )
}

#[test]
fn asymmetric_token_signatures_verify_with_openssl() {
    let cases = [
        (JwtAlgorithm::RS256, "RS256", "-sha256"),
        (JwtAlgorithm::RS384, "RS384", "-sha384"),
        (JwtAlgorithm::RS512, "RS512", "-sha512"),
        (JwtAlgorithm::ES256, "ES256", "-sha256"),
        (JwtAlgorithm::ES384, "ES384", "-sha384"),
        (JwtAlgorithm::ES512, "ES512", "-sha512"),
        // Ed25519 takes the message itself: no digest.
        (JwtAlgorithm::EdDSA, "EdDSA", ""),
    ];
    let specs: Vec<KindSpec> = cases.iter().map(|(a, n, _)| jwt_spec(*a, n)).collect();
    let (m, env, tokens) = mint(&specs, 73);
    let dir = tempfile::tempdir().unwrap();
    for ((_, name, digest), token) in cases.iter().zip(&tokens) {
        let pair = m.decoy_key_pair(&token.kind, KeyId(1)).unwrap();
        assert_eq!(pair.algorithm, *name);
        let (signed, mut signature) = parts(&token.value, name);
        if name.starts_with("ES") {
            signature = ecdsa_der(&signature);
        }
        let public = file(dir.path(), "pub.pem", pair.public_pem.as_bytes());
        let private = file(dir.path(), "key.pem", pair.private_pem.as_bytes());
        let data = file(dir.path(), "data", &signed);
        let sig = file(dir.path(), "sig", &signature);
        if digest.is_empty() {
            if let Some(out) = tool!(
                "openssl", "pkeyutl", "-verify", "-pubin", "-inkey", public, "-rawin", "-in", data,
                "-sigfile", sig
            ) {
                assert!(
                    String::from_utf8_lossy(&out).contains("Verified Successfully"),
                    "{name}"
                );
            }
        } else if let Some(out) = tool!(
            "openssl",
            "dgst",
            digest,
            "-verify",
            public,
            "-signature",
            sig,
            data
        ) {
            assert!(
                String::from_utf8_lossy(&out).contains("Verified OK"),
                "{name}"
            );
        }
        // The private half handed to the decoy belongs to the public half.
        if let Some(derived) = tool!("openssl", "pkey", "-in", private, "-pubout") {
            assert_eq!(String::from_utf8_lossy(&derived), pair.public_pem, "{name}");
        }
        // The JWK names the same numbers as the PEM.
        if let Some(der) = tool!(
            "openssl", "pkey", "-in", private, "-pubout", "-outform", "DER"
        ) {
            let member = |k: &str| {
                URL_SAFE_NO_PAD
                    .decode(pair.jwk[k].as_str().unwrap())
                    .unwrap()
            };
            let numbers = if name.starts_with("ES") {
                [member("x"), member("y")].concat()
            } else if *name == "EdDSA" {
                assert_eq!(pair.jwk["kty"], "OKP");
                assert_eq!(pair.jwk["crv"], "Ed25519");
                member("x")
            } else {
                assert_eq!(member("e"), [1, 0, 1], "{name}");
                member("n")
            };
            assert!(
                der.windows(numbers.len()).any(|w| w == numbers),
                "{name}: JWK differs from the key"
            );
        }
        let trips = m.scanner(env.clone()).scan(token.value.as_bytes()).trips;
        assert!(trips.iter().any(|t| t.kind == token.kind), "{name}");
    }
}

#[test]
fn hmac_token_signatures_verify_with_openssl() {
    let cases = [
        (JwtAlgorithm::HS256, "HS256", "-sha256"),
        (JwtAlgorithm::HS384, "HS384", "-sha384"),
        (JwtAlgorithm::HS512, "HS512", "-sha512"),
    ];
    let specs: Vec<KindSpec> = cases.iter().map(|(a, n, _)| jwt_spec(*a, n)).collect();
    let (m, _, tokens) = mint(&specs, 74);
    let dir = tempfile::tempdir().unwrap();
    for ((_, name, digest), token) in cases.iter().zip(&tokens) {
        let secret = m
            .kind_secret(&token.kind, KeyId(1), "jwt-signing", 32)
            .unwrap();
        let (signed, signature) = parts(&token.value, name);
        let data = file(dir.path(), "data", &signed);
        let key = format!("hexkey:{}", hex::encode(&secret));
        if let Some(mac) = tool!(
            "openssl", "dgst", digest, "-mac", "HMAC", "-macopt", key, "-binary", data
        ) {
            assert_eq!(mac, signature, "{name}");
        }
    }
}

/// Encrypted OpenSSH keys, judged by `ssh-keygen`, and recognised with the passphrase alone:
/// without an active set, only the private section can name an Ed25519 or ECDSA token.
#[test]
fn encrypted_openssh_keys_open_with_the_passphrase_and_are_recognised() {
    const PASSPHRASE: &str = "correct horse 42";
    let algorithms = [
        PrivateKeyAlgorithm::Ed25519Openssh,
        PrivateKeyAlgorithm::RsaOpenssh,
        PrivateKeyAlgorithm::EcdsaP256Openssh,
        PrivateKeyAlgorithm::EcdsaP384Openssh,
        PrivateKeyAlgorithm::EcdsaP521Openssh,
    ];
    let specs: Vec<KindSpec> = algorithms
        .iter()
        .map(|a| {
            let mut spec = PrivateKeySpec::new(&format!("sealed-{a:?}").to_lowercase(), *a);
            spec.comment = Some("svc@decoy".into());
            spec.passphrase = Some(PASSPHRASE.into());
            KindSpec::PrivateKey(spec)
        })
        .collect();
    let (m, env, tokens) = mint(&specs, 74);
    let dir = tempfile::tempdir().unwrap();
    for (algorithm, token) in algorithms.iter().zip(&tokens) {
        assert!(
            token
                .value
                .starts_with("-----BEGIN OPENSSH PRIVATE KEY-----\n")
        );
        // aes256-ctr and bcrypt, as `ssh-keygen` names them.
        let body: String = token
            .value
            .lines()
            .filter(|l| !l.starts_with('-'))
            .collect();
        let blob = STANDARD.decode(body).unwrap();
        assert!(
            blob.starts_with(b"openssh-key-v1\0\0\0\0\x0aaes256-ctr\0\0\0\x06bcrypt"),
            "{algorithm:?}"
        );
        let path = file(dir.path(), "key", token.value.as_bytes());
        if let Some(out) = tool!("ssh-keygen", "-y", "-P", PASSPHRASE, "-f", path) {
            let line = String::from_utf8(out).unwrap();
            let fields: Vec<&str> = line.split_whitespace().collect();
            assert_eq!(
                STANDARD.decode(fields[1]).unwrap(),
                public_key(token),
                "{algorithm:?}"
            );
            assert_eq!(fields.get(2), Some(&"svc@decoy"), "{algorithm:?}");
            let wrong = Command::new("ssh-keygen")
                .args(["-y", "-P", "wrong", "-f"])
                .arg(&path)
                .output()
                .unwrap();
            assert!(!wrong.status.success(), "{algorithm:?}");
        }
        let log = format!("cat id\n{}\n$", token.value);
        let trips = m.scanner(env.clone()).scan(log.as_bytes()).trips;
        assert!(
            trips.iter().any(|t| t.kind == token.kind),
            "{algorithm:?}: {trips:?}"
        );
        // Written again by `ssh-keygen`, under its own salt, it is still opened.
        if tool!(
            "ssh-keygen",
            "-p",
            "-q",
            "-P",
            PASSPHRASE,
            "-N",
            PASSPHRASE,
            "-f",
            path
        )
        .is_some()
        {
            let rewritten = std::fs::read_to_string(&path).unwrap();
            assert_ne!(rewritten, token.value, "{algorithm:?}");
            let trips = m.scanner(env.clone()).scan(rewritten.as_bytes()).trips;
            assert!(
                trips.iter().any(|t| t.kind == token.kind),
                "{algorithm:?}: {trips:?}"
            );
        }
        // Minting again gives the same text: the salt is derived, not drawn.
        let p = m.new_placement(PlacementId(5), env.as_ref()).unwrap();
        let again = m
            .mint(&token.kind, &p, &Discriminator::None, env.as_ref())
            .unwrap();
        assert_eq!(again.value, token.value, "{algorithm:?}");
    }
}

#[test]
fn passphrases_and_rounds_are_checked_when_the_descriptor_is_loaded() {
    let e = env(75);
    let ring = keyring(e.as_ref());
    let spec = |algorithm, passphrase: Option<&str>, rounds| {
        let mut spec = PrivateKeySpec::new("k", algorithm);
        spec.passphrase = passphrase.map(str::to_owned);
        spec.kdf_rounds = rounds;
        Minter::from_specs(
            ring.clone(),
            &[KindSpec::PrivateKey(spec)],
            MinterConfig::default(),
        )
        .map(|_| ())
    };
    use PrivateKeyAlgorithm::{EcdsaP256Pkcs8, Ed25519Openssh};
    assert!(spec(Ed25519Openssh, Some("x"), Some(16)).is_ok());
    assert!(spec(Ed25519Openssh, Some(""), None).is_err());
    assert!(spec(Ed25519Openssh, Some("x"), Some(0)).is_err());
    assert!(spec(Ed25519Openssh, Some("x"), Some(65)).is_err());
    assert!(spec(Ed25519Openssh, None, Some(16)).is_err());
    assert!(spec(EcdsaP256Pkcs8, Some("x"), None).is_err());
}

/// An encrypted `openssh-key-v1` blob of an Ed25519 key that nobody minted: what anyone can
/// write, with a salt and rounds of their choice.
fn sealed_decoy(salt: u32, rounds: u32) -> Vec<u8> {
    fn string(out: &mut Vec<u8>, bytes: &[u8]) {
        out.extend((bytes.len() as u32).to_be_bytes());
        out.extend(bytes);
    }
    let mut blob = b"openssh-key-v1\0".to_vec();
    string(&mut blob, b"aes256-ctr");
    string(&mut blob, b"bcrypt");
    let mut options = Vec::new();
    let mut octets = [7u8; 16];
    octets[..4].copy_from_slice(&salt.to_be_bytes());
    string(&mut options, &octets);
    options.extend(rounds.to_be_bytes());
    string(&mut blob, &options);
    blob.extend(1u32.to_be_bytes());
    let mut public = Vec::new();
    string(&mut public, b"ssh-ed25519");
    string(&mut public, &[9u8; 32]);
    string(&mut blob, &public);
    string(&mut blob, &[1u8; 32]);
    blob
}

/// The bytes choose how many encrypted keys there are to open and each costs a derivation,
/// so derivations are counted per window, whatever the number of layers, and over time
/// across scans. The descriptor writes one round to keep the test quick.
#[test]
fn encrypted_keys_cost_no_more_than_the_budget() {
    let mut spec = PrivateKeySpec::new("sealed", PrivateKeyAlgorithm::Ed25519Openssh);
    spec.passphrase = Some("illustrative".into());
    spec.kdf_rounds = Some(1);
    let (m, env, tokens) = mint(&[KindSpec::PrivateKey(spec)], 76);
    let many = |count: u32, rounds: u32| -> String {
        (0..count)
            .map(|i| STANDARD.encode(sealed_decoy(i, rounds)) + " ")
            .collect()
    };

    // One derivation for each of the first four keys of a window, and the rest are said.
    let report = m.scanner(env.clone()).scan(many(64, 1).as_bytes());
    assert_eq!(report.stats.key_derivations, 4, "{:?}", report.stats);
    assert!(report.stats.keys_not_tried >= 60, "{:?}", report.stats);
    assert!(report.stats.truncated);
    assert!(report.trips.is_empty());

    // Keys sealed with rounds that neither `ssh-keygen` nor the descriptor writes are not
    // derived at all.
    for rounds in [2, 17, 64] {
        let report = m.scanner(env.clone()).scan(many(8, rounds).as_bytes());
        assert_eq!(report.stats.key_derivations, 0, "{rounds}");
        assert!(!report.stats.truncated, "{rounds}");
    }

    // The budget of all scans: three rounds are three keys, whatever number of scans asks.
    let scanner = m.scanner(env.clone()).with_sealed_key_budget(3, 0);
    let mut made = 0;
    for i in 0..10 {
        let one = STANDARD.encode(sealed_decoy(100 + i, 1));
        made += scanner.scan(one.as_bytes()).stats.key_derivations;
    }
    assert_eq!(made, 3);

    // The real key after eight decoys in the same armour: found when the window allows nine
    // derivations, and reported as not tried when it allows four.
    let decoys: String = (0..8)
        .map(|i| {
            format!(
                "-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----\n",
                STANDARD.encode(sealed_decoy(200 + i, 1))
            )
        })
        .collect();
    let text = format!("{decoys}{}", tokens[0].value);
    let small = m.scanner(env.clone()).scan(text.as_bytes());
    assert!(small.trips.is_empty(), "{:?}", small.trips);
    assert!(small.stats.truncated);
    let limits = ScanLimits {
        max_key_derivations: 16,
        ..ScanLimits::default()
    };
    let large = m
        .scanner(env.clone())
        .with_limits(limits)
        .scan(text.as_bytes());
    assert!(
        large.trips.iter().any(|t| t.kind == "sealed"),
        "{:?}",
        large.stats
    );

    // A credential check says why it did not try everything.
    let credential = CapturedCredential {
        mechanism: "password".into(),
        username: None,
        domain: None,
        workstation: None,
        secret: CapturedSecret::Plaintext {
            password: many(8, 1),
        },
    };
    let report = m
        .scanner(env)
        .with_sealed_key_budget(0, 0)
        .check_credential_report(&credential);
    assert!(report.not_all_tried);
    assert_eq!(report.not_tried, [NotTried::Budget]);

    // Limits stored before the field existed still load.
    let mut stored = serde_json::to_value(ScanLimits::default()).unwrap();
    stored
        .as_object_mut()
        .unwrap()
        .remove("max_key_derivations");
    let loaded: ScanLimits = serde_json::from_value(stored).unwrap();
    assert_eq!(loaded, ScanLimits::default());
}
