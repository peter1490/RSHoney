//! SMB2/3 message signing, key derivation and the 3.1.1 pre-authentication integrity hash.
//!
//! * 2.0.2 and 2.1: HMAC-SHA256 keyed with the session key (MS-SMB2 3.1.4.1).
//! * 3.0, 3.0.2, 3.1.1: AES-128-CMAC keyed with a key derived by the SP800-108 counter-mode KDF
//!   (MS-SMB2 3.1.4.2), with the pre-authentication hash as context for 3.1.1.

use aes::Aes128;
use cmac::Cmac;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256, Sha512};

/// Offset of the `Signature` field in an SMB2 header.
pub(crate) const SIGNATURE_OFFSET: usize = 48;
/// Offset of the `Flags` field in an SMB2 header.
pub(crate) const FLAGS_OFFSET: usize = 16;
/// `SMB2_FLAGS_SIGNED`.
pub(crate) const FLAG_SIGNED: u32 = 0x0000_0008;

/// Signing algorithm of a session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SigningAlgo {
    HmacSha256,
    AesCmac,
}

/// A session's signing key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SigningKey {
    pub(crate) algo: SigningAlgo,
    pub(crate) key: [u8; 16],
}

/// The 16-byte `Session.SessionKey`: the GSS key truncated or zero-padded to 16 bytes.
pub(crate) fn session_key16(gss_key: &[u8]) -> [u8; 16] {
    let mut k = [0u8; 16];
    for (d, s) in k.iter_mut().zip(gss_key.iter()) {
        *d = *s;
    }
    k
}

/// SP800-108 KDF in counter mode with HMAC-SHA256, one iteration, L = 128.
pub(crate) fn kdf(key: &[u8; 16], label: &[u8], context: &[u8]) -> [u8; 16] {
    let mut out = [0u8; 16];
    let Ok(mut mac) = <Hmac<Sha256> as KeyInit>::new_from_slice(key) else {
        return out;
    };
    mac.update(&1u32.to_be_bytes());
    mac.update(label);
    mac.update(&[0]);
    mac.update(context);
    mac.update(&128u32.to_be_bytes());
    let tag = mac.finalize().into_bytes();
    for (d, s) in out.iter_mut().zip(tag.iter()) {
        *d = *s;
    }
    out
}

/// Derives the signing key of a session.
///
/// `signing_algo_id` is the algorithm negotiated through `SMB2_SIGNING_CAPABILITIES`
/// (0 HMAC-SHA256, 1 AES-CMAC), if any.
pub(crate) fn derive_signing_key(
    dialect: u16,
    gss_key: &[u8],
    preauth: Option<&[u8; 64]>,
    signing_algo_id: Option<u16>,
) -> SigningKey {
    let session_key = session_key16(gss_key);
    if dialect < 0x0300 {
        return SigningKey {
            algo: SigningAlgo::HmacSha256,
            key: session_key,
        };
    }
    let key = if dialect >= 0x0311 {
        let ctx: &[u8] = match preauth {
            Some(h) => h,
            None => &[],
        };
        kdf(&session_key, b"SMBSigningKey\0", ctx)
    } else {
        kdf(&session_key, b"SMB2AESCMAC\0", b"SmbSign\0")
    };
    let algo = match signing_algo_id {
        Some(0) => SigningAlgo::HmacSha256,
        _ => SigningAlgo::AesCmac,
    };
    SigningKey { algo, key }
}

fn mac16(key: &SigningKey, msg: &[u8]) -> [u8; 16] {
    let mut out = [0u8; 16];
    match key.algo {
        SigningAlgo::HmacSha256 => {
            if let Ok(mut m) = <Hmac<Sha256> as KeyInit>::new_from_slice(&key.key) {
                m.update(msg);
                let tag = m.finalize().into_bytes();
                for (d, s) in out.iter_mut().zip(tag.iter()) {
                    *d = *s;
                }
            }
        }
        SigningAlgo::AesCmac => {
            if let Ok(mut m) = <Cmac<Aes128> as KeyInit>::new_from_slice(&key.key) {
                m.update(msg);
                let tag = m.finalize().into_bytes();
                for (d, s) in out.iter_mut().zip(tag.iter()) {
                    *d = *s;
                }
            }
        }
    }
    out
}

/// Signs one SMB2 message in place: sets `SMB2_FLAGS_SIGNED`, zeroes then fills `Signature`.
/// Messages shorter than a header are left untouched.
pub(crate) fn sign(key: &SigningKey, msg: &mut [u8]) {
    if msg.len() < 64 {
        return;
    }
    let mut flags = [0u8; 4];
    flags.copy_from_slice(&msg[FLAGS_OFFSET..FLAGS_OFFSET + 4]);
    let f = u32::from_le_bytes(flags) | FLAG_SIGNED;
    msg[FLAGS_OFFSET..FLAGS_OFFSET + 4].copy_from_slice(&f.to_le_bytes());
    msg[SIGNATURE_OFFSET..SIGNATURE_OFFSET + 16].fill(0);
    let sig = mac16(key, msg);
    msg[SIGNATURE_OFFSET..SIGNATURE_OFFSET + 16].copy_from_slice(&sig);
}

/// Verifies the signature of one SMB2 message.
pub(crate) fn verify(key: &SigningKey, msg: &[u8]) -> bool {
    if msg.len() < 64 {
        return false;
    }
    let mut copy = msg.to_vec();
    let mut got = [0u8; 16];
    got.copy_from_slice(&copy[SIGNATURE_OFFSET..SIGNATURE_OFFSET + 16]);
    copy[SIGNATURE_OFFSET..SIGNATURE_OFFSET + 16].fill(0);
    let want = mac16(key, &copy);
    // Constant-time comparison.
    got.iter()
        .zip(want.iter())
        .fold(0u8, |acc, (a, b)| acc | (a ^ b))
        == 0
}

/// `H = SHA-512(H || message)`.
pub(crate) fn preauth_update(hash: &mut [u8; 64], message: &[u8]) {
    let mut h = Sha512::new();
    h.update(&hash[..]);
    h.update(message);
    let out = h.finalize();
    for (d, s) in hash.iter_mut().zip(out.iter()) {
        *d = *s;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        hex::decode(s).unwrap_or_default()
    }

    #[test]
    fn aes_cmac_rfc4493_vectors() {
        // RFC 4493 section 4, key 2b7e1516…, example 2 (16-byte message).
        let mut key = [0u8; 16];
        key.copy_from_slice(&unhex("2b7e151628aed2a6abf7158809cf4f3c"));
        let k = SigningKey {
            algo: SigningAlgo::AesCmac,
            key,
        };
        assert_eq!(
            mac16(&k, &unhex("6bc1bee22e409f96e93d7e117393172a")).to_vec(),
            unhex("070a16b46b4d4144f79bdd9dd04a287c")
        );
        assert_eq!(
            mac16(&k, &[]).to_vec(),
            unhex("bb1d6929e95937287fa37d129b756746")
        );
    }

    #[test]
    fn hmac_sha256_rfc4231_case2_truncated() {
        // RFC 4231 test case 2 uses key "Jefe"; we key with 16 bytes, so check the KDF instead
        // against an independent computation: HMAC-SHA256(k, 00000001 || label || 00 || ctx || 00000080).
        let key = [0x11u8; 16];
        let got = kdf(&key, b"SMB2AESCMAC\0", b"SmbSign\0");
        let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(&key).unwrap_or_else(|_| panic!());
        let mut input = vec![0, 0, 0, 1];
        input.extend_from_slice(b"SMB2AESCMAC\0");
        input.push(0);
        input.extend_from_slice(b"SmbSign\0");
        input.extend_from_slice(&[0, 0, 0, 0x80]);
        m.update(&input);
        let full = m.finalize().into_bytes();
        assert_eq!(got.to_vec(), full[..16].to_vec());
    }

    #[test]
    fn sign_then_verify() {
        let key = derive_signing_key(0x0311, &[7u8; 16], Some(&[3u8; 64]), None);
        assert_eq!(key.algo, SigningAlgo::AesCmac);
        let mut msg = vec![0u8; 80];
        msg[..4].copy_from_slice(b"\xfeSMB");
        sign(&key, &mut msg);
        assert!(verify(&key, &msg));
        assert_eq!(msg[FLAGS_OFFSET] & 0x08, 0x08);
        msg[70] ^= 1;
        assert!(!verify(&key, &msg));
        let k2 = derive_signing_key(0x0210, &[7u8; 8], None, None);
        assert_eq!(k2.algo, SigningAlgo::HmacSha256);
        assert_eq!(&k2.key[..8], &[7u8; 8]);
        assert_eq!(&k2.key[8..], &[0u8; 8]);
    }

    #[test]
    fn preauth_chain() {
        let mut h = [0u8; 64];
        preauth_update(&mut h, b"abc");
        let mut expect = Sha512::new();
        expect.update([0u8; 64]);
        expect.update(b"abc");
        assert_eq!(h.to_vec(), expect.finalize().to_vec());
    }
}
