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
    ActiveSet, Discriminator, FormatSpec, KeyId, KindSpec, Minter, MinterConfig, PlacementId, Token,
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

const ALGORITHMS: [PrivateKeyAlgorithm; 8] = [
    PrivateKeyAlgorithm::Ed25519Pkcs8,
    PrivateKeyAlgorithm::Ed25519Openssh,
    PrivateKeyAlgorithm::RsaPkcs1,
    PrivateKeyAlgorithm::RsaPkcs8,
    PrivateKeyAlgorithm::RsaOpenssh,
    PrivateKeyAlgorithm::EcdsaP256Sec1,
    PrivateKeyAlgorithm::EcdsaP256Pkcs8,
    PrivateKeyAlgorithm::EcdsaP256Openssh,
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
