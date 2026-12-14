//! Ephemeral (EC)DH key exchange: X25519, P-256 and P-384.

use rsh_base::Env;

/// Wire values of the groups implemented here.
pub(crate) const IMPLEMENTED_GROUPS: &[u16] = &[GROUP_X25519, GROUP_P256, GROUP_P384];

pub(crate) const GROUP_P256: u16 = 23;
pub(crate) const GROUP_P384: u16 = 24;
pub(crate) const GROUP_X25519: u16 = 29;

/// True if this engine can perform key exchange on `group`.
pub(crate) fn is_implemented(group: u16) -> bool {
    IMPLEMENTED_GROUPS.contains(&group)
}

/// Failure of a key exchange with the peer's share.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct KxError;

enum Secret {
    X25519(x25519_dalek::StaticSecret),
    P256(p256::SecretKey),
    P384(p384::SecretKey),
}

/// One ephemeral key pair.
pub(crate) struct Ephemeral {
    pub group: u16,
    secret: Secret,
    /// Public share in TLS encoding (raw X25519 bytes or an uncompressed SEC1 point).
    pub public: Vec<u8>,
}

impl std::fmt::Debug for Ephemeral {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ephemeral")
            .field("group", &self.group)
            .finish_non_exhaustive()
    }
}

impl Ephemeral {
    /// Generates a key pair on `group`, or `None` if the group is not implemented.
    pub(crate) fn generate(group: u16, env: &dyn Env) -> Option<Self> {
        match group {
            GROUP_X25519 => {
                let mut b = [0u8; 32];
                env.fill_random(&mut b);
                let s = x25519_dalek::StaticSecret::from(b);
                let public = x25519_dalek::PublicKey::from(&s).as_bytes().to_vec();
                Some(Self {
                    group,
                    secret: Secret::X25519(s),
                    public,
                })
            }
            GROUP_P256 => {
                use p256::elliptic_curve::Generate;
                let s = p256::SecretKey::generate_from_rng(&mut crate::crypto::EnvRng(env));
                let public = s.public_key().to_sec1_bytes().to_vec();
                Some(Self {
                    group,
                    secret: Secret::P256(s),
                    public,
                })
            }
            GROUP_P384 => {
                use p384::elliptic_curve::Generate;
                let s = p384::SecretKey::generate_from_rng(&mut crate::crypto::EnvRng(env));
                let public = s.public_key().to_sec1_bytes().to_vec();
                Some(Self {
                    group,
                    secret: Secret::P384(s),
                    public,
                })
            }
            _ => None,
        }
    }

    /// Computes the shared secret with the peer's share. Rejects malformed points, compressed
    /// points (TLS requires the uncompressed form) and the all-zero X25519 output.
    pub(crate) fn agree(&self, peer: &[u8]) -> Result<Vec<u8>, KxError> {
        match &self.secret {
            Secret::X25519(s) => {
                let bytes: [u8; 32] = peer.try_into().map_err(|_| KxError)?;
                let shared = s.diffie_hellman(&x25519_dalek::PublicKey::from(bytes));
                if !shared.was_contributory() {
                    return Err(KxError);
                }
                Ok(shared.as_bytes().to_vec())
            }
            Secret::P256(s) => {
                if peer.len() != 65 || peer.first() != Some(&4) {
                    return Err(KxError);
                }
                let pk = p256::PublicKey::from_sec1_bytes(peer).map_err(|_| KxError)?;
                Ok(s.diffie_hellman(&pk).raw_secret_bytes().to_vec())
            }
            Secret::P384(s) => {
                if peer.len() != 97 || peer.first() != Some(&4) {
                    return Err(KxError);
                }
                let pk = p384::PublicKey::from_sec1_bytes(peer).map_err(|_| KxError)?;
                Ok(s.diffie_hellman(&pk).raw_secret_bytes().to_vec())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_group_agrees_with_itself() {
        let env = rsh_base::TestEnv::default();
        for g in IMPLEMENTED_GROUPS {
            let a = Ephemeral::generate(*g, &env).expect("implemented");
            let b = Ephemeral::generate(*g, &env).expect("implemented");
            let s1 = a.agree(&b.public).expect("valid point");
            let s2 = b.agree(&a.public).expect("valid point");
            assert_eq!(s1, s2);
        }
    }

    #[test]
    fn rejects_garbage_points() {
        let env = rsh_base::TestEnv::default();
        let a = Ephemeral::generate(GROUP_P256, &env).expect("implemented");
        assert!(a.agree(&[4u8; 65]).is_err());
        assert!(a.agree(&[]).is_err());
        let x = Ephemeral::generate(GROUP_X25519, &env).expect("implemented");
        assert!(x.agree(&[0u8; 32]).is_err());
        assert!(x.agree(&[1u8; 31]).is_err());
    }
}
