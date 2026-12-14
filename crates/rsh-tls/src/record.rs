//! Record protection: TLS 1.2 AEAD (AES-GCM, ChaCha20-Poly1305), TLS 1.0–1.2 CBC with
//! HMAC (MAC-then-encrypt), and TLS 1.3 AEAD.

use aes::cipher::array::Array;
use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use aes_gcm::aead::AeadInOut;
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use chacha20poly1305::ChaCha20Poly1305;

use crate::codes::content;
use crate::crypto::{HashAlg, ct_eq, hmac};
use crate::persona::ExplicitNonce;
use crate::suites::Bulk;

/// Largest plaintext fragment (RFC 8446 §5.1, RFC 5246 §6.2.1).
pub(crate) const MAX_PLAINTEXT: usize = 16_384;
const TAG_LEN: usize = 16;

/// Failure to protect or unprotect a record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RecordError {
    /// Authentication failed (bad MAC, bad tag, bad padding).
    BadMac,
    /// Plaintext longer than the protocol allows.
    Overflow,
    /// Structurally impossible ciphertext length.
    Decode,
    /// Sequence number exhausted or key setup failure.
    Internal,
}

/// An AEAD key.
pub(crate) enum AeadKey {
    Aes128Gcm(Box<Aes128Gcm>),
    Aes256Gcm(Box<Aes256Gcm>),
    Chacha(Box<ChaCha20Poly1305>),
}

impl AeadKey {
    pub(crate) fn new(bulk: Bulk, key: &[u8]) -> Result<Self, RecordError> {
        match bulk {
            Bulk::Aes128Gcm => Aes128Gcm::new_from_slice(key)
                .map(|k| AeadKey::Aes128Gcm(Box::new(k)))
                .map_err(|_| RecordError::Internal),
            Bulk::Aes256Gcm => Aes256Gcm::new_from_slice(key)
                .map(|k| AeadKey::Aes256Gcm(Box::new(k)))
                .map_err(|_| RecordError::Internal),
            Bulk::Chacha20Poly1305 => ChaCha20Poly1305::new_from_slice(key)
                .map(|k| AeadKey::Chacha(Box::new(k)))
                .map_err(|_| RecordError::Internal),
            _ => Err(RecordError::Internal),
        }
    }

    /// Encrypts `data` in place and appends the tag.
    fn seal(&self, nonce: [u8; 12], aad: &[u8], data: &mut Vec<u8>) -> Result<(), RecordError> {
        let nonce = Array::from(nonce);
        let tag = match self {
            AeadKey::Aes128Gcm(k) => k
                .encrypt_inout_detached(&nonce, aad, data.as_mut_slice().into())
                .map(|t| t.to_vec()),
            AeadKey::Aes256Gcm(k) => k
                .encrypt_inout_detached(&nonce, aad, data.as_mut_slice().into())
                .map(|t| t.to_vec()),
            AeadKey::Chacha(k) => k
                .encrypt_inout_detached(&nonce, aad, data.as_mut_slice().into())
                .map(|t| t.to_vec()),
        }
        .map_err(|_| RecordError::Internal)?;
        data.extend_from_slice(&tag);
        Ok(())
    }

    /// Verifies and decrypts `data` (ciphertext ‖ tag) in place, removing the tag.
    fn open(&self, nonce: [u8; 12], aad: &[u8], data: &mut Vec<u8>) -> Result<(), RecordError> {
        let split = data.len().checked_sub(TAG_LEN).ok_or(RecordError::BadMac)?;
        let nonce = Array::from(nonce);
        let (ct, tag) = data.split_at_mut(split);
        let tag: [u8; TAG_LEN] = (&*tag).try_into().map_err(|_| RecordError::BadMac)?;
        let tag = Array::from(tag);
        let ok = match self {
            AeadKey::Aes128Gcm(k) => k.decrypt_inout_detached(&nonce, aad, ct.into(), &tag),
            AeadKey::Aes256Gcm(k) => k.decrypt_inout_detached(&nonce, aad, ct.into(), &tag),
            AeadKey::Chacha(k) => k.decrypt_inout_detached(&nonce, aad, ct.into(), &tag),
        };
        ok.map_err(|_| RecordError::BadMac)?;
        data.truncate(split);
        Ok(())
    }
}

/// A block cipher for CBC suites.
pub(crate) enum BlockKey {
    Aes128(Box<aes::Aes128>),
    Aes256(Box<aes::Aes256>),
    Tdes(Box<des::TdesEde3>),
}

impl BlockKey {
    pub(crate) fn new(bulk: Bulk, key: &[u8]) -> Result<Self, RecordError> {
        match bulk {
            Bulk::Aes128Cbc => aes::Aes128::new_from_slice(key)
                .map(|k| BlockKey::Aes128(Box::new(k)))
                .map_err(|_| RecordError::Internal),
            Bulk::Aes256Cbc => aes::Aes256::new_from_slice(key)
                .map(|k| BlockKey::Aes256(Box::new(k)))
                .map_err(|_| RecordError::Internal),
            Bulk::TripleDesCbc => des::TdesEde3::new_from_slice(key)
                .map(|k| BlockKey::Tdes(Box::new(k)))
                .map_err(|_| RecordError::Internal),
            _ => Err(RecordError::Internal),
        }
    }

    fn block_len(&self) -> usize {
        match self {
            BlockKey::Tdes(_) => 8,
            _ => 16,
        }
    }

    fn encrypt_block(&self, block: &mut [u8]) {
        match self {
            BlockKey::Aes128(c) => {
                if let Ok(b) = <&mut Array<u8, _>>::try_from(block) {
                    c.encrypt_block(b);
                }
            }
            BlockKey::Aes256(c) => {
                if let Ok(b) = <&mut Array<u8, _>>::try_from(block) {
                    c.encrypt_block(b);
                }
            }
            BlockKey::Tdes(c) => {
                if let Ok(b) = <&mut Array<u8, _>>::try_from(block) {
                    c.encrypt_block(b);
                }
            }
        }
    }

    fn decrypt_block(&self, block: &mut [u8]) {
        match self {
            BlockKey::Aes128(c) => {
                if let Ok(b) = <&mut Array<u8, _>>::try_from(block) {
                    c.decrypt_block(b);
                }
            }
            BlockKey::Aes256(c) => {
                if let Ok(b) = <&mut Array<u8, _>>::try_from(block) {
                    c.decrypt_block(b);
                }
            }
            BlockKey::Tdes(c) => {
                if let Ok(b) = <&mut Array<u8, _>>::try_from(block) {
                    c.decrypt_block(b);
                }
            }
        }
    }

    /// CBC-encrypts `data` (a whole number of blocks) in place starting from `iv`; returns the
    /// last ciphertext block.
    fn cbc_encrypt(&self, iv: &[u8], data: &mut [u8]) -> Vec<u8> {
        let mut prev = iv.to_vec();
        for chunk in data.chunks_mut(self.block_len()) {
            for (c, p) in chunk.iter_mut().zip(prev.iter()) {
                *c ^= *p;
            }
            self.encrypt_block(chunk);
            prev.clear();
            prev.extend_from_slice(chunk);
        }
        prev
    }

    /// CBC-decrypts `data` in place; returns the last ciphertext block.
    fn cbc_decrypt(&self, iv: &[u8], data: &mut [u8]) -> Vec<u8> {
        let mut prev = iv.to_vec();
        let mut saved = Vec::with_capacity(self.block_len());
        for chunk in data.chunks_mut(self.block_len()) {
            saved.clear();
            saved.extend_from_slice(chunk);
            self.decrypt_block(chunk);
            for (c, p) in chunk.iter_mut().zip(prev.iter()) {
                *c ^= *p;
            }
            std::mem::swap(&mut prev, &mut saved);
        }
        prev
    }
}

/// Protection state of one direction.
pub(crate) enum Cipher {
    Null,
    /// TLS 1.2 AES-GCM (`fixed_iv` 4 bytes, explicit nonce on the wire) or ChaCha20-Poly1305
    /// (`fixed_iv` 12 bytes, RFC 7905 nonce).
    Aead12 {
        key: AeadKey,
        fixed_iv: Vec<u8>,
        explicit: ExplicitNonce,
    },
    /// TLS 1.0–1.2 CBC. `chained_iv` holds the TLS 1.0 implicit IV; TLS 1.1+ use explicit IVs.
    Cbc {
        key: BlockKey,
        mac: HashAlg,
        mac_key: Vec<u8>,
        chained_iv: Option<Vec<u8>>,
    },
    /// TLS 1.3.
    Aead13 {
        key: AeadKey,
        iv: [u8; 12],
    },
}

impl std::fmt::Debug for Cipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Cipher::Null => "Null",
            Cipher::Aead12 { .. } => "Aead12",
            Cipher::Cbc { .. } => "Cbc",
            Cipher::Aead13 { .. } => "Aead13",
        })
    }
}

/// Protection plus sequence number for one direction.
#[derive(Debug)]
pub(crate) struct DirState {
    pub cipher: Cipher,
    pub seq: u64,
}

impl Default for DirState {
    fn default() -> Self {
        Self {
            cipher: Cipher::Null,
            seq: 0,
        }
    }
}

fn nonce_xor(iv: &[u8], seq: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    for (d, s) in n.iter_mut().zip(iv.iter()) {
        *d = *s;
    }
    for (d, s) in n.iter_mut().skip(4).zip(seq.to_be_bytes().iter()) {
        *d ^= *s;
    }
    n
}

fn aad12(seq: u64, ctype: u8, version: u16, len: usize) -> Vec<u8> {
    let mut a = Vec::with_capacity(13);
    a.extend_from_slice(&seq.to_be_bytes());
    a.push(ctype);
    a.extend_from_slice(&version.to_be_bytes());
    a.extend_from_slice(&u16::try_from(len).unwrap_or(u16::MAX).to_be_bytes());
    a
}

/// Builds a record header.
pub(crate) fn header(ctype: u8, version: u16, len: usize) -> Result<[u8; 5], RecordError> {
    let len = u16::try_from(len).map_err(|_| RecordError::Overflow)?;
    let v = version.to_be_bytes();
    let l = len.to_be_bytes();
    Ok([ctype, v[0], v[1], l[0], l[1]])
}

impl DirState {
    pub(crate) fn is_protected(&self) -> bool {
        !matches!(self.cipher, Cipher::Null)
    }

    pub(crate) fn is_tls13(&self) -> bool {
        matches!(self.cipher, Cipher::Aead13 { .. })
    }

    fn next_seq(&mut self) -> Result<u64, RecordError> {
        let s = self.seq;
        self.seq = self.seq.checked_add(1).ok_or(RecordError::Internal)?;
        Ok(s)
    }

    /// Protects one fragment and returns the complete record (header included).
    pub(crate) fn seal_record(
        &mut self,
        ctype: u8,
        version: u16,
        plaintext: &[u8],
        rng: &mut dyn FnMut(&mut [u8]),
    ) -> Result<Vec<u8>, RecordError> {
        if plaintext.len() > MAX_PLAINTEXT {
            return Err(RecordError::Overflow);
        }
        let seq = self.seq;
        let (outer_type, body) = match &mut self.cipher {
            Cipher::Null => (ctype, plaintext.to_vec()),
            Cipher::Aead12 {
                key,
                fixed_iv,
                explicit,
            } => {
                let aad = aad12(seq, ctype, version, plaintext.len());
                let mut data = plaintext.to_vec();
                if fixed_iv.len() == 4 {
                    let mut exp = [0u8; 8];
                    match explicit {
                        ExplicitNonce::Sequence => exp = seq.to_be_bytes(),
                        ExplicitNonce::Random => rng(&mut exp),
                    }
                    let mut nonce = [0u8; 12];
                    for (d, s) in nonce.iter_mut().zip(fixed_iv.iter().chain(exp.iter())) {
                        *d = *s;
                    }
                    key.seal(nonce, &aad, &mut data)?;
                    let mut body = exp.to_vec();
                    body.extend_from_slice(&data);
                    (ctype, body)
                } else {
                    key.seal(nonce_xor(fixed_iv, seq), &aad, &mut data)?;
                    (ctype, data)
                }
            }
            Cipher::Cbc {
                key,
                mac,
                mac_key,
                chained_iv,
            } => {
                let mut data = plaintext.to_vec();
                let tag = hmac(
                    *mac,
                    mac_key,
                    &[&aad12(seq, ctype, version, plaintext.len()), plaintext],
                );
                data.extend_from_slice(&tag);
                let bl = key.block_len();
                let rem = data.len().saturating_add(1).checked_rem(bl).unwrap_or(0);
                let pad = bl.saturating_sub(rem).checked_rem(bl).unwrap_or(0);
                let pad_byte = u8::try_from(pad).map_err(|_| RecordError::Internal)?;
                data.extend(std::iter::repeat_n(pad_byte, pad.saturating_add(1)));
                match chained_iv {
                    Some(iv) => {
                        let last = key.cbc_encrypt(iv, &mut data);
                        *iv = last;
                        (ctype, data)
                    }
                    None => {
                        let mut iv = vec![0u8; bl];
                        rng(&mut iv);
                        key.cbc_encrypt(&iv, &mut data);
                        let mut body = iv;
                        body.extend_from_slice(&data);
                        (ctype, body)
                    }
                }
            }
            Cipher::Aead13 { key, iv } => {
                let mut data = plaintext.to_vec();
                data.push(ctype);
                let len = data.len().saturating_add(TAG_LEN);
                let hdr = header(content::APPLICATION_DATA, 0x0303, len)?;
                key.seal(nonce_xor(iv, seq), &hdr, &mut data)?;
                (content::APPLICATION_DATA, data)
            }
        };
        self.next_seq()?;
        let record_version = if self.is_tls13() { 0x0303 } else { version };
        let mut out = header(outer_type, record_version, body.len())?.to_vec();
        out.extend_from_slice(&body);
        Ok(out)
    }

    /// Unprotects one record body. Returns the inner content type and the plaintext.
    pub(crate) fn open_record(
        &mut self,
        ctype: u8,
        version: u16,
        body: &[u8],
    ) -> Result<(u8, Vec<u8>), RecordError> {
        let seq = self.seq;
        let out = match &mut self.cipher {
            Cipher::Null => (ctype, body.to_vec()),
            Cipher::Aead12 { key, fixed_iv, .. } => {
                if fixed_iv.len() == 4 {
                    let exp = body.get(..8).ok_or(RecordError::BadMac)?;
                    let mut data = body.get(8..).unwrap_or(&[]).to_vec();
                    let plain_len = data.len().checked_sub(TAG_LEN).ok_or(RecordError::BadMac)?;
                    let aad = aad12(seq, ctype, version, plain_len);
                    let mut nonce = [0u8; 12];
                    for (d, s) in nonce.iter_mut().zip(fixed_iv.iter().chain(exp.iter())) {
                        *d = *s;
                    }
                    key.open(nonce, &aad, &mut data)?;
                    (ctype, data)
                } else {
                    let mut data = body.to_vec();
                    let plain_len = data.len().checked_sub(TAG_LEN).ok_or(RecordError::BadMac)?;
                    let aad = aad12(seq, ctype, version, plain_len);
                    key.open(nonce_xor(fixed_iv, seq), &aad, &mut data)?;
                    (ctype, data)
                }
            }
            Cipher::Cbc {
                key,
                mac,
                mac_key,
                chained_iv,
            } => {
                let bl = key.block_len();
                let mac_len = mac.output_len();
                let (iv, ct) = match chained_iv {
                    Some(iv) => (iv.clone(), body),
                    None => (
                        body.get(..bl).ok_or(RecordError::BadMac)?.to_vec(),
                        body.get(bl..).unwrap_or(&[]),
                    ),
                };
                if ct.is_empty()
                    || ct.len().checked_rem(bl) != Some(0)
                    || ct.len() < mac_len.saturating_add(1)
                {
                    return Err(RecordError::BadMac);
                }
                let mut data = ct.to_vec();
                let last = key.cbc_decrypt(&iv, &mut data);
                if let Some(chained) = chained_iv {
                    *chained = last;
                }
                // Padding check, then MAC check. Both failures report the same error.
                let pad = usize::from(*data.last().ok_or(RecordError::BadMac)?);
                let total_pad = pad.saturating_add(1);
                let mut ok = total_pad.saturating_add(mac_len) <= data.len();
                let pad_start = data.len().saturating_sub(total_pad);
                if ok {
                    ok = data
                        .get(pad_start..)
                        .is_some_and(|p| p.iter().all(|b| usize::from(*b) == pad));
                }
                let content_end = if ok {
                    pad_start.saturating_sub(mac_len)
                } else {
                    data.len().saturating_sub(mac_len)
                };
                let content = data.get(..content_end).unwrap_or(&[]);
                let got = data
                    .get(content_end..content_end.saturating_add(mac_len))
                    .unwrap_or(&[]);
                let want = hmac(
                    *mac,
                    mac_key,
                    &[&aad12(seq, ctype, version, content.len()), content],
                );
                if !(ct_eq(got, &want) && ok) {
                    return Err(RecordError::BadMac);
                }
                let content = content.to_vec();
                (ctype, content)
            }
            Cipher::Aead13 { key, iv } => {
                if ctype != content::APPLICATION_DATA {
                    // Only CCS may appear unprotected; the caller handles it before calling us.
                    return Err(RecordError::Decode);
                }
                let mut data = body.to_vec();
                let hdr = header(ctype, version, body.len())?;
                key.open(nonce_xor(iv, seq), &hdr, &mut data)?;
                // Strip zero padding; the last non-zero byte is the real type.
                let pos = data
                    .iter()
                    .rposition(|b| *b != 0)
                    .ok_or(RecordError::Decode)?;
                let inner = *data.get(pos).ok_or(RecordError::Decode)?;
                data.truncate(pos);
                (inner, data)
            }
        };
        if out.1.len() > MAX_PLAINTEXT {
            return Err(RecordError::Overflow);
        }
        self.next_seq()?;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn no_rng(_: &mut [u8]) {}

    #[test]
    fn cbc_round_trip_all_ciphers_and_versions() {
        for (bulk, klen) in [
            (Bulk::Aes128Cbc, 16),
            (Bulk::Aes256Cbc, 32),
            (Bulk::TripleDesCbc, 24),
        ] {
            for chained in [true, false] {
                let bl = bulk.block_len();
                let mk = || Cipher::Cbc {
                    key: BlockKey::new(bulk, &vec![7u8; klen]).expect("key"),
                    mac: HashAlg::Sha1,
                    mac_key: vec![9u8; 20],
                    chained_iv: if chained { Some(vec![1u8; bl]) } else { None },
                };
                let mut tx = DirState {
                    cipher: mk(),
                    seq: 0,
                };
                let mut rx = DirState {
                    cipher: mk(),
                    seq: 0,
                };
                let mut counter = 0u8;
                let mut rng = |b: &mut [u8]| {
                    for x in b.iter_mut() {
                        counter = counter.wrapping_add(1);
                        *x = counter;
                    }
                };
                for len in [0usize, 1, 15, 16, 17, 100] {
                    let msg = vec![0x42u8; len];
                    let rec = tx.seal_record(23, 0x0302, &msg, &mut rng).expect("seal");
                    let (t, p) = rx
                        .open_record(23, 0x0302, rec.get(5..).unwrap_or(&[]))
                        .expect("open");
                    assert_eq!((t, p), (23, msg));
                }
            }
        }
    }

    #[test]
    fn tampering_is_detected() {
        let mut tx = DirState {
            cipher: Cipher::Aead13 {
                key: AeadKey::new(Bulk::Aes128Gcm, &[1u8; 16]).expect("key"),
                iv: [2u8; 12],
            },
            seq: 0,
        };
        let mut rx = DirState {
            cipher: Cipher::Aead13 {
                key: AeadKey::new(Bulk::Aes128Gcm, &[1u8; 16]).expect("key"),
                iv: [2u8; 12],
            },
            seq: 0,
        };
        let mut rec = tx
            .seal_record(22, 0x0303, b"hello", &mut no_rng)
            .expect("seal");
        if let Some(b) = rec.get_mut(7) {
            *b ^= 1;
        }
        assert_eq!(
            rx.open_record(23, 0x0303, rec.get(5..).unwrap_or(&[])),
            Err(RecordError::BadMac)
        );
    }
}
