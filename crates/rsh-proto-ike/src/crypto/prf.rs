//! Hash functions, HMAC-based PRFs, the AES-based IKEv2 PRFs and the IKEv2 `prf+`
//! construction (RFC 7296 §2.13).

use hmac::digest::KeyInit;
use hmac::{Hmac, Mac};
use md5::{Digest, Md5};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Sha256, Sha384, Sha512};
use zeroize::Zeroizing;

/// Hash function underlying a PRF (IKEv2) or the negotiated hash (IKEv1).
///
/// The two AES variants are IKEv2 PRFs only, not hash functions: for them
/// [`HashAlg::hmac`] computes the AES-based PRF, and [`HashAlg::digest`] (which the crate never
/// asks of them: persona validation refuses them wherever a digest is needed) the PRF under
/// the all-zero key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HashAlg {
    Md5,
    Sha1,
    Sha256,
    Sha384,
    Sha512,
    /// `PRF_AES128_XCBC` (RFC 4434).
    AesXcbcPrf128,
    /// `PRF_AES128_CMAC` (RFC 4615).
    AesCmacPrf128,
}

macro_rules! hmac_with {
    ($d:ty, $key:expr, $parts:expr) => {{
        match <Hmac<$d> as KeyInit>::new_from_slice($key) {
            Ok(mut m) => {
                for p in $parts {
                    m.update(p);
                }
                m.finalize().into_bytes().to_vec()
            }
            // HMAC accepts keys of any length; unreachable in practice.
            Err(_) => Vec::new(),
        }
    }};
}

macro_rules! digest_with {
    ($d:ty, $parts:expr) => {{
        let mut h = <$d>::new();
        for p in $parts {
            h.update(p);
        }
        h.finalize().to_vec()
    }};
}

impl HashAlg {
    /// IKEv2 "Transform Type 2" (PRF) identifier.
    pub fn from_ikev2_prf(id: u16) -> Option<Self> {
        Some(match id {
            1 => Self::Md5,
            2 => Self::Sha1,
            4 => Self::AesXcbcPrf128,
            8 => Self::AesCmacPrf128,
            5 => Self::Sha256,
            6 => Self::Sha384,
            7 => Self::Sha512,
            _ => return None,
        })
    }

    /// IKEv1 "Hash Algorithm" attribute value (RFC 2409 App. A, RFC 4868).
    pub fn from_ikev1_hash(id: u64) -> Option<Self> {
        Some(match id {
            1 => Self::Md5,
            2 => Self::Sha1,
            4 => Self::Sha256,
            5 => Self::Sha384,
            6 => Self::Sha512,
            _ => return None,
        })
    }

    /// Whether this is a hash function (and not one of the AES-based PRFs).
    pub fn is_hash(self) -> bool {
        !matches!(self, Self::AesXcbcPrf128 | Self::AesCmacPrf128)
    }

    /// Whether the PRF takes a fixed-length key (RFC 7296 §2.14: SKEYSEED then uses the
    /// first half of the key length from each nonce).
    pub fn fixed_key_len(self) -> Option<usize> {
        match self {
            Self::AesXcbcPrf128 | Self::AesCmacPrf128 => Some(16),
            _ => None,
        }
    }

    /// Output length in bytes.
    pub fn output_len(self) -> usize {
        match self {
            Self::AesXcbcPrf128 | Self::AesCmacPrf128 => 16,
            Self::Md5 => 16,
            Self::Sha1 => 20,
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    /// Plain digest of the concatenation of `parts`.
    pub fn digest(self, parts: &[&[u8]]) -> Vec<u8> {
        match self {
            Self::Md5 => digest_with!(Md5, parts),
            Self::Sha1 => digest_with!(Sha1, parts),
            Self::Sha256 => digest_with!(Sha256, parts),
            Self::Sha384 => digest_with!(Sha384, parts),
            Self::Sha512 => digest_with!(Sha512, parts),
            Self::AesXcbcPrf128 | Self::AesCmacPrf128 => self.hmac(&[0u8; 16], parts),
        }
    }

    /// HMAC of the concatenation of `parts`.
    pub fn hmac(self, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        match self {
            Self::Md5 => hmac_with!(Md5, key, parts),
            Self::Sha1 => hmac_with!(Sha1, key, parts),
            Self::Sha256 => hmac_with!(Sha256, key, parts),
            Self::Sha384 => hmac_with!(Sha384, key, parts),
            Self::Sha512 => hmac_with!(Sha512, key, parts),
            Self::AesXcbcPrf128 => super::aesmac::xcbc_prf(key, &parts.concat()).to_vec(),
            Self::AesCmacPrf128 => super::aesmac::cmac_prf(key, &parts.concat()).to_vec(),
        }
    }
}

/// `prf+ (K, S) = T1 | T2 | ...` truncated to `len` bytes, where `T1 = prf(K, S | 0x01)` and
/// `Tn = prf(K, Tn-1 | S | n)` (RFC 7296 §2.13). At most 255 blocks.
pub fn prf_plus(alg: HashAlg, key: &[u8], seed: &[u8], len: usize) -> Option<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::with_capacity(len));
    let mut prev: Vec<u8> = Vec::new();
    let mut counter: u8 = 1;
    while out.len() < len {
        let t = alg.hmac(key, &[&prev, seed, &[counter]]);
        out.extend_from_slice(&t);
        prev = t;
        counter = counter.checked_add(1)?;
    }
    out.truncate(len);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 2202 test case 1 (HMAC-MD5, HMAC-SHA-1) and RFC 4231 test case 1 (HMAC-SHA-2).
    #[test]
    fn hmac_known_answers() {
        let data = b"Hi There";
        assert_eq!(
            hex::encode(HashAlg::Md5.hmac(&[0x0b; 16], &[data])),
            "9294727a3638bb1c13f48ef8158bfc9d"
        );
        assert_eq!(
            hex::encode(HashAlg::Sha1.hmac(&[0x0b; 20], &[data])),
            "b617318655057264e28bc0b6fb378c8ef146be00"
        );
        assert_eq!(
            hex::encode(HashAlg::Sha256.hmac(&[0x0b; 20], &[data])),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
    }

    #[test]
    fn hmac_parts_are_concatenated() {
        assert_eq!(
            HashAlg::Sha256.hmac(b"k", &[b"ab", b"c"]),
            HashAlg::Sha256.hmac(b"k", &[b"abc"])
        );
    }

    #[test]
    fn prf_plus_matches_definition() {
        let k = b"key";
        let s = b"seed";
        let out = prf_plus(HashAlg::Sha1, k, s, 50).unwrap();
        let t1 = HashAlg::Sha1.hmac(k, &[s, &[1]]);
        let t2 = HashAlg::Sha1.hmac(k, &[&t1, s, &[2]]);
        let t3 = HashAlg::Sha1.hmac(k, &[&t2, s, &[3]]);
        let expect = [t1, t2, t3].concat();
        assert_eq!(&out[..], &expect[..50]);
    }
}
