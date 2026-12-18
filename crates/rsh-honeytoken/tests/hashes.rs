//! Hash formats checked against an external reference (OpenSSL) when available, and against
//! the bcrypt crate's verifier.

mod common;

use std::process::Command;

use common::*;
use rsh_honeytoken::kinds::crypt::{md5_crypt, sha512_crypt};
use rsh_honeytoken::{Discriminator, PlacementId};

fn openssl_passwd(flag: &str, salt: &str, pw: &str) -> Option<String> {
    let out = Command::new("openssl")
        .args(["passwd", flag, "-salt", salt, pw])
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

#[test]
fn crypt_matches_openssl() {
    let cases = [
        ("saltstring", "Hello world!"),
        ("abcdefgh", "Kabomi-Tuvo2041!"),
        ("x", "p"),
        (
            "0123456789abcdef",
            "a much longer password that exceeds sixty-four bytes in total length!!",
        ),
    ];
    let mut compared = 0;
    for (salt, pw) in cases {
        if let Some(reference) = openssl_passwd("-6", salt, pw) {
            assert_eq!(
                sha512_crypt(pw.as_bytes(), salt.as_bytes(), None),
                reference,
                "sha512-crypt {salt}/{pw}"
            );
            compared += 1;
        }
        let s8: String = salt.chars().take(8).collect();
        if let Some(reference) = openssl_passwd("-1", &s8, pw) {
            assert_eq!(
                md5_crypt(pw.as_bytes(), s8.as_bytes()),
                reference,
                "md5-crypt {s8}/{pw}"
            );
            compared += 1;
        }
    }
    if compared == 0 {
        eprintln!("openssl not available: crypt cross-check skipped");
    }
}

#[test]
fn minted_hashes_verify_with_reference_implementations() {
    let env = env(61);
    let m = minter(env.as_ref());
    let p = m.new_placement(PlacementId(3), env.as_ref()).unwrap();
    let t = m
        .mint("hash-bcrypt", &p, &Discriminator::None, env.as_ref())
        .unwrap();
    assert!(t.value.starts_with("$2b$04$"), "{}", t.value);
    assert!(bcrypt::verify(t.part("password").unwrap(), &t.value).unwrap());

    let t = m
        .mint("hash-sha512crypt", &p, &Discriminator::None, env.as_ref())
        .unwrap();
    let salt = t.part("salt").unwrap();
    if let Some(reference) = openssl_passwd("-6", salt, t.part("password").unwrap()) {
        assert_eq!(t.value, reference);
    }
    let t = m
        .mint("hash-md5crypt", &p, &Discriminator::None, env.as_ref())
        .unwrap();
    if let Some(reference) =
        openssl_passwd("-1", t.part("salt").unwrap(), t.part("password").unwrap())
    {
        assert_eq!(t.value, reference);
    }
    let t = m
        .mint("hash-pbkdf2", &p, &Discriminator::None, env.as_ref())
        .unwrap();
    let fields: Vec<&str> = t.value.split('$').collect();
    assert_eq!(fields.len(), 4);
    assert_eq!(fields[0], "pbkdf2_sha256");
    assert_eq!(fields[1], "1000");
    assert_eq!(fields[2], t.part("salt").unwrap());
}

#[test]
fn private_key_parses_in_openssl() {
    let env = env(62);
    let m = minter(env.as_ref());
    let p = m.new_placement(PlacementId(4), env.as_ref()).unwrap();
    let t = m
        .mint("pem-ed25519", &p, &Discriminator::None, env.as_ref())
        .unwrap();
    assert!(t.value.starts_with("-----BEGIN PRIVATE KEY-----\n"));
    let dir = std::env::temp_dir().join(format!("rsh-honeytoken-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("key.pem");
    std::fs::write(&path, &t.value).unwrap();
    let out = Command::new("openssl")
        .args(["pkey", "-in"])
        .arg(&path)
        .args(["-noout", "-text"])
        .output();
    let _ = std::fs::remove_dir_all(&dir);
    match out {
        Ok(o) if o.status.success() => {
            let text = String::from_utf8_lossy(&o.stdout);
            assert!(text.contains("ED25519 Private-Key"), "{text}");
        }
        Ok(o) => panic!(
            "openssl rejected the key: {}",
            String::from_utf8_lossy(&o.stderr)
        ),
        Err(_) => eprintln!("openssl not available: PEM parse check skipped"),
    }
}
