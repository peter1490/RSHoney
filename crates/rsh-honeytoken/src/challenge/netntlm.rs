//! NTLMv1, NTLMv1 with extended session security, and LM responses (MS-NLMP 3.3.1).

use des::Des;
use des::cipher::{BlockCipherEncrypt, KeyInit};
use md4::Md4;
use md5::Md5;
use sha2::Digest;

use super::{ct_eq, utf16le};

/// The constant LM encrypts with each half of the password.
const LM_PLAINTEXT: [u8; 8] = *b"KGS!@#$%";

/// DES of `block` under seven key bytes, spread over the eight DES expects (the parity bits
/// are ignored by the cipher).
fn des7(key: &[u8], block: [u8; 8]) -> Option<[u8; 8]> {
    let mut wide = [0u8; 8];
    let bits = key.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b));
    for (i, slot) in wide.iter_mut().enumerate() {
        *slot = u8::try_from((bits >> (49 - 7 * i)) & 0x7f).ok()? << 1;
    }
    let cipher = Des::new_from_slice(&wide).ok()?;
    let mut out = block.into();
    cipher.encrypt_block(&mut out);
    Some(out.into())
}

/// `DESL`: the 16-byte hash padded to three DES keys, each encrypting the challenge.
fn desl(hash: &[u8; 16], challenge: [u8; 8]) -> Option<[u8; 24]> {
    let mut keys = [0u8; 21];
    keys.get_mut(..16)?.copy_from_slice(hash);
    let mut out = [0u8; 24];
    for (key, slot) in keys.chunks_exact(7).zip(out.chunks_exact_mut(8)) {
        slot.copy_from_slice(&des7(key, challenge)?);
    }
    Some(out)
}

fn nt_hash(password: &str) -> [u8; 16] {
    Md4::digest(utf16le(password)).into()
}

/// The LM hash. Only ASCII passwords can be computed: anything else depends on the code page
/// of the client. A longer password is cut at 14 characters, as the clients that still send
/// a response for one do.
fn lm_hash(password: &str) -> Option<[u8; 16]> {
    if !password.is_ascii() {
        return None;
    }
    let cut = password.get(..password.len().min(14))?;
    let mut upper = [0u8; 14];
    upper
        .get_mut(..cut.len())?
        .copy_from_slice(cut.to_ascii_uppercase().as_bytes());
    let mut out = [0u8; 16];
    for (key, slot) in upper.chunks_exact(7).zip(out.chunks_exact_mut(8)) {
        slot.copy_from_slice(&des7(key, LM_PLAINTEXT)?);
    }
    Some(out)
}

/// `response` is `LM ‖ NT` (or the NT response alone); the NT response decides.
pub(super) fn v1(password: &str, challenge: &[u8], response: &[u8]) -> bool {
    let Ok(challenge) = <[u8; 8]>::try_from(challenge) else {
        return false;
    };
    let nt = match response.len() {
        24 => response,
        48 => response.get(24..).unwrap_or_default(),
        _ => return false,
    };
    desl(&nt_hash(password), challenge).is_some_and(|e| ct_eq(&e, nt))
}

/// Extended session security: the client's challenge is the start of the LM field.
pub(super) fn v1_ess(password: &str, challenge: &[u8], response: &[u8]) -> bool {
    let (Some(client), Some(nt), 48) = (response.get(..8), response.get(24..), response.len())
    else {
        return false;
    };
    if challenge.len() != 8 {
        return false;
    }
    let mut h = Md5::new();
    h.update(challenge);
    h.update(client);
    let digest = h.finalize();
    let Some(mixed) = digest.get(..8).and_then(|d| <[u8; 8]>::try_from(d).ok()) else {
        return false;
    };
    desl(&nt_hash(password), mixed).is_some_and(|e| ct_eq(&e, nt))
}

/// A response computed from the LM hash.
pub(super) fn lm(password: &str, challenge: &[u8], response: &[u8]) -> bool {
    let Ok(challenge) = <[u8; 8]>::try_from(challenge) else {
        return false;
    };
    lm_hash(password)
        .and_then(|h| desl(&h, challenge))
        .is_some_and(|e| ct_eq(&e, response))
}
