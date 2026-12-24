//! SMB2/3 message signing, key derivation and the 3.1.1 pre-authentication integrity hash.
//!
//! * 2.0.2 and 2.1: HMAC-SHA256 keyed with the session key (MS-SMB2 3.1.4.1).
//! * 3.0, 3.0.2, 3.1.1: AES-128-CMAC keyed with a key derived by the SP800-108 counter-mode KDF
//!   (MS-SMB2 3.1.4.2), with the pre-authentication hash as context for 3.1.1.
//! * 3.1.1 with `SMB2_SIGNING_CAPABILITIES`: HMAC-SHA256, AES-128-CMAC or AES-128-GMAC as
//!   negotiated (MS-SMB2 3.1.4.1: the GMAC nonce is the `MessageId` followed by a 32-bit word
//!   whose bit 0 marks a response and bit 1 a `CANCEL` request).
//! * SMB 3.x encryption (MS-SMB2 2.2.41, 3.1.4.3): the `SMB2_TRANSFORM_HEADER`, AES-128/256 in
//!   CCM or GCM mode, keys derived with the same KDF (`SMB2AESCCM` / `ServerIn `, `ServerOut`
//!   for 3.0 and 3.0.2; `SMBC2SCipherKey` / `SMBS2CCipherKey` with the pre-authentication hash
//!   for 3.1.1, L = 256 for the 256-bit ciphers).

use aes::{Aes128, Aes256};
use aes_gcm::aead::inout::InOutBuf;
use aes_gcm::aead::{Nonce, Tag};
use aes_gcm::{AeadInOut, Aes128Gcm, Aes256Gcm};
use ccm::consts::{U11, U16};
use cmac::Cmac;
use des::Des;
use des::cipher::BlockCipherDecrypt;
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
    AesGmac,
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

/// The key higher-level protocols (the RPC services on pipes) are given: the session key, or
/// for SMB 3.x the application key derived from it (MS-SMB2 3.3.5.5.3).
pub(crate) fn derive_application_key(
    dialect: u16,
    gss_key: &[u8],
    preauth: Option<&[u8; 64]>,
) -> [u8; 16] {
    let session_key = session_key16(gss_key);
    if dialect < 0x0300 {
        session_key
    } else if dialect >= 0x0311 {
        let context: &[u8] = match preauth {
            Some(h) => h,
            None => &[],
        };
        kdf(&session_key, b"SMBAppKey\0", context)
    } else {
        kdf(&session_key, b"SMB2APP\0", b"SmbRpc\0")
    }
}

/// Longest secret [`decrypt_secret`] takes.
const MAX_SECRET: usize = 4096;

/// The clear text of a secret encrypted with the session key (MS-LSAD 5.1.2): DES in ECB mode
/// with keys taken seven bytes at a time, the first block holding the length and a version.
pub(crate) fn decrypt_secret(data: &[u8], session_key: &[u8; 16]) -> Option<Vec<u8>> {
    if data.len() < 8 || !data.len().is_multiple_of(8) || data.len() > MAX_SECRET {
        return None;
    }
    let mut at = 0usize;
    let mut clear = Vec::with_capacity(data.len());
    for block in data.chunks_exact(8) {
        let seven: [u8; 7] = session_key.get(at..at + 7)?.try_into().ok()?;
        // Seven bytes spread over eight, the lowest bit of each being parity.
        let bits = seven.iter().fold(0u64, |a, b| (a << 8) | u64::from(*b));
        let key: [u8; 8] = std::array::from_fn(|i| (((bits >> (49 - 7 * i)) & 0x7F) << 1) as u8);
        let mut out: [u8; 8] = block.try_into().ok()?;
        <Des as KeyInit>::new(&key.into()).decrypt_block((&mut out).into());
        clear.extend_from_slice(&out);
        at += 7;
        if at + 7 > session_key.len() {
            at = 7 - (at + 7 - session_key.len());
        }
    }
    let length = usize::try_from(u32::from_le_bytes(clear.get(..4)?.try_into().ok()?)).ok()?;
    if clear.get(4..8)? != 1u32.to_le_bytes() {
        return None;
    }
    clear
        .get(8..8usize.checked_add(length)?)
        .map(<[u8]>::to_vec)
}

/// SP800-108 KDF in counter mode with HMAC-SHA256, one iteration, L = 128.
pub(crate) fn kdf(key: &[u8; 16], label: &[u8], context: &[u8]) -> [u8; 16] {
    let mut out = [0u8; 16];
    let full = kdf_bits(key, label, context, 128);
    for (d, s) in out.iter_mut().zip(full.iter()) {
        *d = *s;
    }
    out
}

/// SP800-108 KDF in counter mode with HMAC-SHA256, one iteration, `bits` = 128 or 256: the
/// first `bits / 8` bytes of `HMAC(key, 00000001 || label || 00 || context || L)`.
fn kdf_bits(key: &[u8], label: &[u8], context: &[u8], bits: u32) -> Vec<u8> {
    let Ok(mut mac) = <Hmac<Sha256> as KeyInit>::new_from_slice(key) else {
        return vec![0u8; (bits / 8) as usize];
    };
    mac.update(&1u32.to_be_bytes());
    mac.update(label);
    mac.update(&[0]);
    mac.update(context);
    mac.update(&bits.to_be_bytes());
    let tag = mac.finalize().into_bytes();
    tag.iter().take((bits / 8) as usize).copied().collect()
}

/// Length of an `SMB2_TRANSFORM_HEADER`.
pub(crate) const TRANSFORM_LEN: usize = 52;

/// An SMB 3.x cipher (MS-SMB2 2.2.3.1.2 cipher identifiers 1 to 4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CipherAlgo {
    Aes128Ccm,
    Aes128Gcm,
    Aes256Ccm,
    Aes256Gcm,
}

impl CipherAlgo {
    /// The cipher with this identifier.
    pub(crate) fn from_id(id: u16) -> Option<Self> {
        match id {
            1 => Some(Self::Aes128Ccm),
            2 => Some(Self::Aes128Gcm),
            3 => Some(Self::Aes256Ccm),
            4 => Some(Self::Aes256Gcm),
            _ => None,
        }
    }

    /// Bytes of the transform header's 16-byte `Nonce` field the cipher uses.
    pub(crate) fn nonce_len(self) -> usize {
        match self {
            Self::Aes128Ccm | Self::Aes256Ccm => 11,
            Self::Aes128Gcm | Self::Aes256Gcm => 12,
        }
    }

    fn key_bits(self) -> u32 {
        match self {
            Self::Aes128Ccm | Self::Aes128Gcm => 128,
            Self::Aes256Ccm | Self::Aes256Gcm => 256,
        }
    }
}

/// A session's encryption keys, from the server's point of view.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CipherKeys {
    pub(crate) algo: CipherAlgo,
    /// Decrypts what the client sends (`Session.DecryptionKey`).
    pub(crate) server_in: Vec<u8>,
    /// Encrypts what the server sends (`Session.EncryptionKey`).
    pub(crate) server_out: Vec<u8>,
}

/// Derives a session's encryption keys for dialect 3.0 and later (MS-SMB2 3.3.5.5.3).
/// `None` below 3.0 or for an unknown cipher.
pub(crate) fn derive_cipher_keys(
    dialect: u16,
    gss_key: &[u8],
    preauth: Option<&[u8; 64]>,
    cipher_id: u16,
) -> Option<CipherKeys> {
    if dialect < 0x0300 {
        return None;
    }
    let algo = CipherAlgo::from_id(cipher_id)?;
    let bits = algo.key_bits();
    // 128-bit keys derive from Session.SessionKey (16 bytes), 256-bit keys from the full key.
    let key16 = session_key16(gss_key);
    let base: &[u8] = if bits == 256 && !gss_key.is_empty() {
        gss_key
    } else {
        &key16
    };
    let (server_in, server_out) = if dialect >= 0x0311 {
        let ctx: &[u8] = match preauth {
            Some(h) => h,
            None => &[],
        };
        (
            kdf_bits(base, b"SMBC2SCipherKey\0", ctx, bits),
            kdf_bits(base, b"SMBS2CCipherKey\0", ctx, bits),
        )
    } else {
        (
            kdf_bits(base, b"SMB2AESCCM\0", b"ServerIn \0", bits),
            kdf_bits(base, b"SMB2AESCCM\0", b"ServerOut\0", bits),
        )
    };
    Some(CipherKeys {
        algo,
        server_in,
        server_out,
    })
}

type Aes128Ccm = ccm::Ccm<Aes128, U16, U11>;
type Aes256Ccm = ccm::Ccm<Aes256, U16, U11>;

fn seal_with<A: AeadInOut + KeyInit>(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    buf: &mut [u8],
) -> Option<[u8; 16]> {
    let cipher = A::new_from_slice(key).ok()?;
    let nonce = Nonce::<A>::try_from(nonce).ok()?;
    let tag = cipher
        .encrypt_inout_detached(&nonce, aad, InOutBuf::from(buf))
        .ok()?;
    let mut out = [0u8; 16];
    if tag.len() != 16 {
        return None;
    }
    out.copy_from_slice(tag.as_slice());
    Some(out)
}

fn open_with<A: AeadInOut + KeyInit>(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    buf: &mut [u8],
    tag: &[u8],
) -> bool {
    let Ok(cipher) = A::new_from_slice(key) else {
        return false;
    };
    let (Ok(nonce), Ok(tag)) = (Nonce::<A>::try_from(nonce), Tag::<A>::try_from(tag)) else {
        return false;
    };
    cipher
        .decrypt_inout_detached(&nonce, aad, InOutBuf::from(buf), &tag)
        .is_ok()
}

/// Decrypts a transform message (`0xFD 'SMB'`). Returns the header's `SessionId` and the
/// plaintext, or `None` when the header is malformed or authentication fails.
pub(crate) fn decrypt(keys: &CipherKeys, msg: &[u8]) -> Option<Vec<u8>> {
    let header = msg.get(..TRANSFORM_LEN)?;
    let body = msg.get(TRANSFORM_LEN..)?;
    let size = u32::from_le_bytes(header.get(36..40)?.try_into().ok()?);
    if usize::try_from(size).ok()? != body.len() {
        return None;
    }
    let tag = header.get(4..20)?;
    let nonce = header.get(20..20 + keys.algo.nonce_len())?;
    let aad = header.get(20..TRANSFORM_LEN)?;
    let mut buf = body.to_vec();
    let key = &keys.server_in;
    let ok = match keys.algo {
        CipherAlgo::Aes128Ccm => open_with::<Aes128Ccm>(key, nonce, aad, &mut buf, tag),
        CipherAlgo::Aes128Gcm => open_with::<Aes128Gcm>(key, nonce, aad, &mut buf, tag),
        CipherAlgo::Aes256Ccm => open_with::<Aes256Ccm>(key, nonce, aad, &mut buf, tag),
        CipherAlgo::Aes256Gcm => open_with::<Aes256Gcm>(key, nonce, aad, &mut buf, tag),
    };
    ok.then_some(buf)
}

/// `SessionId` of a transform message.
pub(crate) fn transform_session_id(msg: &[u8]) -> Option<u64> {
    Some(u64::from_le_bytes(msg.get(44..52)?.try_into().ok()?))
}

/// Builds a transform message around `plain` (MS-SMB2 3.1.4.3): `nonce` fills the first
/// `nonce_len` bytes of the `Nonce` field, the rest stays zero; `Flags` is 1 (encrypted).
pub(crate) fn encrypt(
    keys: &CipherKeys,
    nonce: &[u8; 16],
    session_id: u64,
    plain: &[u8],
) -> Option<Vec<u8>> {
    let size = u32::try_from(plain.len()).ok()?;
    let n = keys.algo.nonce_len();
    let mut out = Vec::with_capacity(TRANSFORM_LEN + plain.len());
    out.extend_from_slice(b"\xfdSMB");
    out.extend_from_slice(&[0u8; 16]);
    let mut field = [0u8; 16];
    field[..n].copy_from_slice(nonce.get(..n)?);
    out.extend_from_slice(&field);
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&session_id.to_le_bytes());
    let mut buf = plain.to_vec();
    let aad = out.get(20..TRANSFORM_LEN)?.to_vec();
    let key = &keys.server_out;
    let nonce = &field[..n];
    let tag = match keys.algo {
        CipherAlgo::Aes128Ccm => seal_with::<Aes128Ccm>(key, nonce, &aad, &mut buf),
        CipherAlgo::Aes128Gcm => seal_with::<Aes128Gcm>(key, nonce, &aad, &mut buf),
        CipherAlgo::Aes256Ccm => seal_with::<Aes256Ccm>(key, nonce, &aad, &mut buf),
        CipherAlgo::Aes256Gcm => seal_with::<Aes256Gcm>(key, nonce, &aad, &mut buf),
    }?;
    out.get_mut(4..20)?.copy_from_slice(&tag);
    out.extend_from_slice(&buf);
    Some(out)
}

/// Derives the signing key of a session.
///
/// `signing_algo_id` is the algorithm negotiated through `SMB2_SIGNING_CAPABILITIES`
/// (0 HMAC-SHA256, 1 AES-CMAC, 2 AES-GMAC), if any.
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
        Some(2) => SigningAlgo::AesGmac,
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
        SigningAlgo::AesGmac => {
            if let Some(tag) = gmac(&key.key, msg) {
                out = tag;
            }
        }
    }
    out
}

/// AES-128-GMAC of a whole SMB2 message (signature field already zeroed): AES-GCM with the
/// message as associated data and no plaintext.
fn gmac(key: &[u8; 16], msg: &[u8]) -> Option<[u8; 16]> {
    let mut nonce = [0u8; 12];
    nonce[..8].copy_from_slice(msg.get(24..32)?);
    let flags = u32::from_le_bytes(msg.get(16..20)?.try_into().ok()?);
    let command = u16::from_le_bytes(msg.get(12..14)?.try_into().ok()?);
    let mut word = 0u32;
    if flags & 0x1 != 0 {
        word |= 0x1;
    }
    if command == 0x000C {
        word |= 0x2;
    }
    nonce[8..].copy_from_slice(&word.to_le_bytes());
    let cipher = <Aes128Gcm as KeyInit>::new_from_slice(key).ok()?;
    let mut empty: [u8; 0] = [];
    let tag = cipher
        .encrypt_inout_detached(
            &Nonce::<Aes128Gcm>::from(nonce),
            msg,
            InOutBuf::from(&mut empty[..]),
        )
        .ok()?;
    let mut out = [0u8; 16];
    out.copy_from_slice(tag.as_slice());
    Some(out)
}

/// RC4 of one 16-byte block (MS-NLMP `RC4K`), for the session key an anonymous NTLM logon
/// chooses.
pub(crate) fn rc4(key: &[u8; 16], data: [u8; 16]) -> [u8; 16] {
    let mut s = [0u8; 256];
    for (i, b) in (0..=u8::MAX).zip(s.iter_mut()) {
        *b = i;
    }
    let mut j = 0u8;
    for (i, k) in (0..=u8::MAX).zip(key.iter().cycle()) {
        j = j.wrapping_add(s[usize::from(i)]).wrapping_add(*k);
        s.swap(usize::from(i), usize::from(j));
    }
    let (mut i, mut j) = (0u8, 0u8);
    let mut out = data;
    for b in &mut out {
        i = i.wrapping_add(1);
        j = j.wrapping_add(s[usize::from(i)]);
        s.swap(usize::from(i), usize::from(j));
        *b ^= s[usize::from(s[usize::from(i)].wrapping_add(s[usize::from(j)]))];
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
    fn rc4_matches_rfc_6229() {
        // RFC 6229, key 0x0102030405060708090a0b0c0d0e0f10, keystream offset 0.
        let key: [u8; 16] = std::array::from_fn(|i| u8::try_from(i + 1).unwrap_or(0));
        let stream = rc4(&key, [0; 16]);
        assert_eq!(hex::encode(stream), "9ac7cc9a609d1ef7b2932899cde41b97");
    }

    /// The example of MS-LSAD 5.1.2: "Password123".
    #[test]
    fn ms_lsad_secret_example() {
        let key: [u8; 16] = unhex("4e98c910b2a988d792fb5aa33e8ef786")
            .try_into()
            .unwrap_or_default();
        let cipher = unhex("af784403fba092278c95fc7e88564ccd7cd0c241da6f14415626cda581e9223d");
        let password: Vec<u8> = "Password123"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert_eq!(decrypt_secret(&cipher, &key), Some(password));
        assert_eq!(decrypt_secret(&cipher, &[0; 16]), None);
        assert_eq!(decrypt_secret(cipher.get(..16).unwrap_or(&[]), &key), None);
        assert_eq!(decrypt_secret(cipher.get(..7).unwrap_or(&[]), &key), None);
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
    fn aes_gmac_is_gcm_with_empty_plaintext() {
        // NIST GCM test case 2 (key 0, IV 0, one zero block of plaintext) gives tag
        // ab6e47d42cec13bdf53a67b21257bddf; with no plaintext and no AAD (test case 1) the tag
        // is 58e2fccefa7e3061367f1d57a4e7455a. A 32-byte "message" of zeroes is used as AAD here,
        // so check instead that signing and verification agree and depend on direction.
        let key = SigningKey {
            algo: SigningAlgo::AesGmac,
            key: [0u8; 16],
        };
        let mut req = vec![0u8; 80];
        req[..4].copy_from_slice(b"\xfeSMB");
        let mut resp = req.clone();
        resp[16] = 0x01;
        sign(&key, &mut req);
        sign(&key, &mut resp);
        assert!(verify(&key, &req));
        assert!(verify(&key, &resp));
        assert_ne!(req[48..64], resp[48..64]);
        let cipher =
            <Aes128Gcm as KeyInit>::new_from_slice(&[0u8; 16]).unwrap_or_else(|_| panic!());
        let mut empty: [u8; 0] = [];
        let tag = cipher
            .encrypt_inout_detached(
                &Nonce::<Aes128Gcm>::from([0u8; 12]),
                &[],
                InOutBuf::from(&mut empty[..]),
            )
            .unwrap_or_else(|_| panic!());
        assert_eq!(
            tag.as_slice(),
            unhex("58e2fccefa7e3061367f1d57a4e7455a").as_slice()
        );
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

    #[test]
    fn transform_round_trip_every_cipher() {
        for id in 1u16..=4 {
            let keys = derive_cipher_keys(0x0311, &[9u8; 16], Some(&[5u8; 64]), id)
                .unwrap_or_else(|| panic!("cipher {id}"));
            assert_ne!(keys.server_in, keys.server_out);
            assert_eq!(keys.server_in.len(), if id >= 3 { 32 } else { 16 });
            // The client encrypts with what the server decrypts with.
            let client = CipherKeys {
                algo: keys.algo,
                server_in: keys.server_out.clone(),
                server_out: keys.server_in.clone(),
            };
            let plain = b"\xfeSMB@\0\0\0 a request".to_vec();
            let sealed = encrypt(&client, &[0x33; 16], 0x1234, &plain)
                .unwrap_or_else(|| panic!("seal {id}"));
            assert_eq!(&sealed[..4], b"\xfdSMB");
            assert_eq!(transform_session_id(&sealed), Some(0x1234));
            // Bytes of the nonce field past the cipher's nonce length stay zero.
            let n = keys.algo.nonce_len();
            assert!(sealed[20 + n..36].iter().all(|b| *b == 0));
            assert_eq!(decrypt(&keys, &sealed), Some(plain.clone()));
            let mut bad = sealed.clone();
            let last = bad.len() - 1;
            bad[last] ^= 1;
            assert_eq!(decrypt(&keys, &bad), None, "tampered body");
            let mut bad = sealed.clone();
            bad[44] ^= 1;
            assert_eq!(decrypt(&keys, &bad), None, "tampered header (AAD)");
            let mut short = sealed.clone();
            short.truncate(TRANSFORM_LEN - 1);
            assert_eq!(decrypt(&keys, &short), None);
        }
        assert!(derive_cipher_keys(0x0210, &[9u8; 16], None, 1).is_none());
        assert!(derive_cipher_keys(0x0311, &[9u8; 16], None, 7).is_none());
    }

    #[test]
    fn cipher_keys_30_use_the_ccm_labels() {
        let keys =
            derive_cipher_keys(0x0300, &[1u8; 16], None, 1).unwrap_or_else(|| panic!("keys"));
        assert_eq!(
            keys.server_in,
            kdf(&[1u8; 16], b"SMB2AESCCM\0", b"ServerIn \0").to_vec()
        );
        assert_eq!(
            keys.server_out,
            kdf(&[1u8; 16], b"SMB2AESCCM\0", b"ServerOut\0").to_vec()
        );
    }
}
