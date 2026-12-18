//! SSH host keys: supplied by the catalogue, or generated once per decoy and kept.
//!
//! A generated key's private material is kept with [`Catalog::persistent`] under
//! `ssh-hostkey/<decoy>.<type>[.<bits>]`, so a decoy presents the same host key across
//! restarts and versions (a changed host key is a strong honeypot tell). What is kept is the
//! key material itself (Ed25519 seed, ECDSA scalar, RSA PKCS#8), never a derivation seed, so
//! an upgrade of a key-generation library cannot change a decoy's key.

use rsh_base::Env;
use rsh_proto_ssh::{HostKey, HostKeySet};

use super::descriptor::{HostKeySpec, KIND_SSH_HOSTKEY};
use crate::catalog::Catalog;

/// Kept-item kind of generated host keys.
pub const KEPT_KIND: &str = "ssh-hostkey";
const RSA_BITS: std::ops::RangeInclusive<usize> = 512..=8192;
const RSA_EXPONENT: u64 = 65_537;
const ECDSA_TRIES: usize = 64;

/// Loads or generates every key of `specs` for decoy `decoy`.
pub fn load(
    specs: &[HostKeySpec],
    decoy: &str,
    catalog: &Catalog,
    env: &dyn Env,
) -> Result<HostKeySet, String> {
    if specs.is_empty() {
        return Err("the descriptor lists no host_keys".into());
    }
    let mut set = HostKeySet::new();
    for spec in specs {
        let key = match &spec.openssh {
            Some(name) => {
                let text = catalog
                    .descriptor(KIND_SSH_HOSTKEY, name)
                    .map_err(|e| e.to_string())?;
                HostKey::from_openssh(&text).map_err(|e| format!("host key {name}: {e}"))?
            }
            None => generated(spec, decoy, catalog, env)?,
        };
        if key.key_type() != spec.key_type {
            return Err(format!(
                "host key {} is a {} key",
                spec.key_type,
                key.key_type()
            ));
        }
        if set.keys().iter().any(|k| k.key_type() == key.key_type()) {
            return Err(format!("two host keys of type {}", spec.key_type));
        }
        set.insert(key);
    }
    Ok(set)
}

fn kept_name(spec: &HostKeySpec, decoy: &str) -> String {
    match spec.bits {
        Some(b) => format!("{decoy}.{}.{b}", spec.key_type),
        None => format!("{decoy}.{}", spec.key_type),
    }
}

fn generated(
    spec: &HostKeySpec,
    decoy: &str,
    catalog: &Catalog,
    env: &dyn Env,
) -> Result<HostKey, String> {
    let kind = spec.key_type.as_str();
    let bits = match kind {
        "ssh-rsa" => {
            let b = spec
                .bits
                .ok_or("a generated ssh-rsa host key needs `bits`")?;
            if !RSA_BITS.contains(&b) {
                return Err(format!("unsupported RSA modulus size {b}"));
            }
            Some(b)
        }
        "ssh-ed25519" | "ecdsa-sha2-nistp256" | "ecdsa-sha2-nistp384" | "ecdsa-sha2-nistp521" => {
            if spec.bits.is_some() {
                return Err(format!("`bits` does not apply to {kind}"));
            }
            None
        }
        other => return Err(format!("cannot generate a host key of type {other}")),
    };
    let mut make = || material(kind, bits, env);
    let bytes = catalog
        .persistent(KEPT_KIND, &kept_name(spec, decoy), &mut make)
        .map_err(|e| e.to_string())?;
    from_material(kind, &bytes).map_err(|e| format!("kept host key {kind}: {e}"))
}

/// Fresh private material for `kind` (empty only if generation failed).
fn material(kind: &str, bits: Option<usize>, env: &dyn Env) -> Vec<u8> {
    match kind {
        "ssh-ed25519" => {
            let mut seed = vec![0u8; 32];
            env.fill_random(&mut seed);
            seed
        }
        "ecdsa-sha2-nistp256" => scalar(32, 0xff, env, |s| {
            HostKey::ecdsa_p256_from_scalar(s).is_ok()
        }),
        "ecdsa-sha2-nistp384" => scalar(48, 0xff, env, |s| {
            HostKey::ecdsa_p384_from_scalar(s).is_ok()
        }),
        "ecdsa-sha2-nistp521" => scalar(66, 0x01, env, |s| {
            HostKey::ecdsa_p521_from_scalar(s).is_ok()
        }),
        "ssh-rsa" => bits
            .and_then(|b| rsh_tls::PrivateKey::generate_rsa(b, RSA_EXPONENT, env).ok())
            .and_then(|k| k.to_pkcs8_der().ok())
            .unwrap_or_default(),
        _ => Vec::new(),
    }
}

fn scalar(len: usize, top_mask: u8, env: &dyn Env, valid: impl Fn(&[u8]) -> bool) -> Vec<u8> {
    for _ in 0..ECDSA_TRIES {
        let mut s = vec![0u8; len];
        env.fill_random(&mut s);
        if let Some(b) = s.first_mut() {
            *b &= top_mask;
        }
        if valid(&s) {
            return s;
        }
    }
    Vec::new()
}

/// The host key for kept material.
pub fn from_material(kind: &str, bytes: &[u8]) -> Result<HostKey, String> {
    match kind {
        "ssh-ed25519" => {
            let seed: [u8; 32] = bytes.try_into().map_err(|_| "not a 32-byte seed")?;
            Ok(HostKey::ed25519_from_seed(&seed))
        }
        "ecdsa-sha2-nistp256" => HostKey::ecdsa_p256_from_scalar(bytes).map_err(|e| e.to_string()),
        "ecdsa-sha2-nistp384" => HostKey::ecdsa_p384_from_scalar(bytes).map_err(|e| e.to_string()),
        "ecdsa-sha2-nistp521" => HostKey::ecdsa_p521_from_scalar(bytes).map_err(|e| e.to_string()),
        "ssh-rsa" => {
            let c = rsa_components(bytes).ok_or("not an RSA PKCS#8 key")?;
            HostKey::rsa_from_components(c.n, c.e, c.d, c.p, c.q).map_err(|e| e.to_string())
        }
        other => Err(format!("unknown key type {other}")),
    }
}

// ---------------------------------------------------------------------------------------------
// PKCS#8 RSA parsing (only what the kept material needs)
// ---------------------------------------------------------------------------------------------

struct RsaParts<'a> {
    n: &'a [u8],
    e: &'a [u8],
    d: &'a [u8],
    p: &'a [u8],
    q: &'a [u8],
}

/// One DER element: (tag, content, rest).
fn tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 {
            return None;
        }
        let (len_bytes, rest) = (rest.get(..n)?, rest.get(n..)?);
        let len = len_bytes.iter().try_fold(0usize, |acc, b| {
            acc.checked_mul(256)?.checked_add(usize::from(*b))
        })?;
        (len, rest)
    };
    Some((tag, rest.get(..len)?, rest.get(len..)?))
}

fn integer(input: &[u8]) -> Option<(&[u8], &[u8])> {
    let (tag, content, rest) = tlv(input)?;
    if tag != 0x02 {
        return None;
    }
    let start = content
        .iter()
        .position(|b| *b != 0)
        .unwrap_or(content.len());
    Some((content.get(start..)?, rest))
}

fn rsa_components(der: &[u8]) -> Option<RsaParts<'_>> {
    const SEQUENCE: u8 = 0x30;
    const OCTET_STRING: u8 = 0x04;
    let (tag, info, _) = tlv(der)?;
    if tag != SEQUENCE {
        return None;
    }
    let (_version, rest) = integer(info)?;
    let (alg_tag, _alg, rest) = tlv(rest)?;
    if alg_tag != SEQUENCE {
        return None;
    }
    let (key_tag, key, _) = tlv(rest)?;
    if key_tag != OCTET_STRING {
        return None;
    }
    let (seq_tag, body, _) = tlv(key)?;
    if seq_tag != SEQUENCE {
        return None;
    }
    let (_v, rest) = integer(body)?;
    let (n, rest) = integer(rest)?;
    let (e, rest) = integer(rest)?;
    let (d, rest) = integer(rest)?;
    let (p, rest) = integer(rest)?;
    let (q, _) = integer(rest)?;
    Some(RsaParts { n, e, d, p, q })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::config::CatalogConfig;

    fn catalog(dir: &std::path::Path) -> Catalog {
        let env: Arc<dyn Env> = Arc::new(rsh_base::SystemEnv::new());
        Catalog::new(CatalogConfig::default(), Some(dir.to_path_buf()), env).expect("catalog")
    }

    fn spec(t: &str, bits: Option<usize>) -> HostKeySpec {
        HostKeySpec {
            key_type: t.into(),
            bits,
            openssh: None,
        }
    }

    #[test]
    fn generated_keys_are_kept_across_catalogues() {
        let dir = tempfile::tempdir().expect("tempdir");
        let env = rsh_base::SystemEnv::new();
        let specs = vec![
            spec("ssh-ed25519", None),
            spec("ecdsa-sha2-nistp256", None),
            spec("ecdsa-sha2-nistp384", None),
            spec("ecdsa-sha2-nistp521", None),
            spec("ssh-rsa", Some(1024)),
        ];
        let a = load(&specs, "dcy_a", &catalog(dir.path()), &env).expect("a");
        let again = load(&specs, "dcy_a", &catalog(dir.path()), &env).expect("again");
        let other = load(&specs, "dcy_b", &catalog(dir.path()), &env).expect("other");
        let fps = |s: &HostKeySet| {
            s.keys()
                .iter()
                .map(HostKey::fingerprint_sha256)
                .collect::<Vec<_>>()
        };
        assert_eq!(fps(&a).len(), 5);
        assert_eq!(fps(&a), fps(&again));
        for (x, y) in fps(&a).iter().zip(fps(&other).iter()) {
            assert_ne!(x, y);
        }
        assert!(a.for_algorithm("rsa-sha2-512").is_some());
    }

    #[test]
    fn bad_specs_are_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let env = rsh_base::SystemEnv::new();
        let cat = catalog(dir.path());
        assert!(load(&[], "dcy_a", &cat, &env).is_err());
        assert!(load(&[spec("ssh-rsa", None)], "dcy_a", &cat, &env).is_err());
        assert!(load(&[spec("ssh-rsa", Some(64))], "dcy_a", &cat, &env).is_err());
        assert!(load(&[spec("ssh-dss", None)], "dcy_a", &cat, &env).is_err());
        assert!(load(&[spec("ssh-ed25519", Some(256))], "dcy_a", &cat, &env).is_err());
        let two = [spec("ssh-ed25519", None), spec("ssh-ed25519", None)];
        assert!(load(&two, "dcy_a", &cat, &env).is_err());
        assert!(from_material("ssh-ed25519", &[1, 2, 3]).is_err());
        assert!(from_material("ssh-rsa", &[0x30, 0x82, 0xff]).is_err());
    }

    proptest::proptest! {
        #[test]
        fn der_parsing_never_panics(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..512)) {
            let _ = rsa_components(&bytes);
            let _ = from_material("ssh-rsa", &bytes);
            let _ = from_material("ecdsa-sha2-nistp521", &bytes);
        }
    }
}
