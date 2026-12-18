//! Packet protection: ciphers, MACs and AEADs for one direction.

use aes::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit, StreamCipher, StreamCipherSeek};
use aes_gcm::aead::{AeadInOut, KeyInit};
use hmac::Mac;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Key, IV and block sizes of a cipher.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CipherSpec {
    pub key_len: usize,
    pub iv_len: usize,
    pub block: usize,
}

/// Sizes of a cipher by name.
pub(crate) fn cipher_spec(name: &str) -> Option<CipherSpec> {
    let (key_len, iv_len, block) = match name {
        "chacha20-poly1305@openssh.com" => (64, 0, 8),
        "aes128-gcm@openssh.com" => (16, 12, 16),
        "aes256-gcm@openssh.com" => (32, 12, 16),
        "aes128-ctr" | "aes128-cbc" => (16, 16, 16),
        "aes192-ctr" | "aes192-cbc" => (24, 16, 16),
        "aes256-ctr" | "aes256-cbc" | "rijndael-cbc@lysator.liu.se" => (32, 16, 16),
        "3des-cbc" => (24, 8, 8),
        _ => return None,
    };
    Some(CipherSpec {
        key_len,
        iv_len,
        block,
    })
}

/// Key and output sizes of a MAC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct MacSpec {
    pub key_len: usize,
    pub out_len: usize,
    pub etm: bool,
}

/// Sizes of a MAC by name (empty name: none, for AEAD ciphers).
pub(crate) fn mac_spec(name: &str) -> Option<MacSpec> {
    let (base, etm) = match name.strip_suffix("-etm@openssh.com") {
        Some(b) => (b, true),
        None => (name, false),
    };
    let (key_len, out_len) = match base {
        "hmac-sha2-256" => (32, 32),
        "hmac-sha2-512" => (64, 64),
        "hmac-sha1" => (20, 20),
        "hmac-sha1-96" => (20, 12),
        "hmac-md5" => (16, 16),
        "hmac-md5-96" => (16, 12),
        "umac-64" | "umac-64@openssh.com" => (16, 8),
        "umac-128" | "umac-128@openssh.com" => (16, 16),
        _ => return None,
    };
    Some(MacSpec {
        key_len,
        out_len,
        etm,
    })
}

/// Which way the state transforms data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Direction {
    Seal,
    Open,
}

type Aes128Ctr = ctr::Ctr128BE<aes::Aes128>;
type Aes192Ctr = ctr::Ctr128BE<aes::Aes192>;
type Aes256Ctr = ctr::Ctr128BE<aes::Aes256>;

/// A stateful non-AEAD cipher.
pub(crate) enum BlockState {
    Ctr128(Box<Aes128Ctr>),
    Ctr192(Box<Aes192Ctr>),
    Ctr256(Box<Aes256Ctr>),
    CbcEnc128(Box<cbc::Encryptor<aes::Aes128>>),
    CbcEnc192(Box<cbc::Encryptor<aes::Aes192>>),
    CbcEnc256(Box<cbc::Encryptor<aes::Aes256>>),
    CbcDec128(Box<cbc::Decryptor<aes::Aes128>>),
    CbcDec192(Box<cbc::Decryptor<aes::Aes192>>),
    CbcDec256(Box<cbc::Decryptor<aes::Aes256>>),
    TdesEnc(Box<cbc::Encryptor<des::TdesEde3>>),
    TdesDec(Box<cbc::Decryptor<des::TdesEde3>>),
}

macro_rules! cbc_apply {
    ($c:expr, $data:expr, $bs:expr, $method:ident) => {{
        for chunk in $data.chunks_exact_mut($bs) {
            match chunk.try_into() {
                Ok(block) => $c.$method(block),
                Err(_) => return false,
            }
        }
        true
    }};
}

impl BlockState {
    fn new(name: &str, dir: Direction, key: &[u8], iv: &[u8]) -> Option<Self> {
        use BlockState::*;
        let seal = dir == Direction::Seal;
        Some(match name {
            "aes128-ctr" => Ctr128(Box::new(Aes128Ctr::new_from_slices(key, iv).ok()?)),
            "aes192-ctr" => Ctr192(Box::new(Aes192Ctr::new_from_slices(key, iv).ok()?)),
            "aes256-ctr" => Ctr256(Box::new(Aes256Ctr::new_from_slices(key, iv).ok()?)),
            "aes128-cbc" if seal => {
                CbcEnc128(Box::new(cbc::Encryptor::new_from_slices(key, iv).ok()?))
            }
            "aes192-cbc" if seal => {
                CbcEnc192(Box::new(cbc::Encryptor::new_from_slices(key, iv).ok()?))
            }
            "aes256-cbc" | "rijndael-cbc@lysator.liu.se" if seal => {
                CbcEnc256(Box::new(cbc::Encryptor::new_from_slices(key, iv).ok()?))
            }
            "aes128-cbc" => CbcDec128(Box::new(cbc::Decryptor::new_from_slices(key, iv).ok()?)),
            "aes192-cbc" => CbcDec192(Box::new(cbc::Decryptor::new_from_slices(key, iv).ok()?)),
            "aes256-cbc" | "rijndael-cbc@lysator.liu.se" => {
                CbcDec256(Box::new(cbc::Decryptor::new_from_slices(key, iv).ok()?))
            }
            "3des-cbc" if seal => TdesEnc(Box::new(cbc::Encryptor::new_from_slices(key, iv).ok()?)),
            "3des-cbc" => TdesDec(Box::new(cbc::Decryptor::new_from_slices(key, iv).ok()?)),
            _ => return None,
        })
    }

    fn block_size(&self) -> usize {
        match self {
            BlockState::TdesEnc(_) | BlockState::TdesDec(_) => 8,
            _ => 16,
        }
    }

    /// Transforms `data` in place; its length must be a multiple of the block size.
    fn apply(&mut self, data: &mut [u8]) -> bool {
        let bs = self.block_size();
        if !data.len().is_multiple_of(bs) {
            return false;
        }
        match self {
            BlockState::Ctr128(c) => c.try_apply_keystream(data).is_ok(),
            BlockState::Ctr192(c) => c.try_apply_keystream(data).is_ok(),
            BlockState::Ctr256(c) => c.try_apply_keystream(data).is_ok(),
            BlockState::CbcEnc128(c) => cbc_apply!(c, data, bs, encrypt_block),
            BlockState::CbcEnc192(c) => cbc_apply!(c, data, bs, encrypt_block),
            BlockState::CbcEnc256(c) => cbc_apply!(c, data, bs, encrypt_block),
            BlockState::CbcDec128(c) => cbc_apply!(c, data, bs, decrypt_block),
            BlockState::CbcDec192(c) => cbc_apply!(c, data, bs, decrypt_block),
            BlockState::CbcDec256(c) => cbc_apply!(c, data, bs, decrypt_block),
            BlockState::TdesEnc(c) => cbc_apply!(c, data, bs, encrypt_block),
            BlockState::TdesDec(c) => cbc_apply!(c, data, bs, decrypt_block),
        }
    }
}

/// A MAC (HMAC or UMAC) keyed for one direction.
pub(crate) struct MacState {
    kind: MacKind,
    key: Zeroizing<Vec<u8>>,
    out_len: usize,
    umac: Option<Box<crate::umac::Umac>>,
}

#[derive(Clone, Copy)]
enum MacKind {
    Sha1,
    Sha256,
    Sha512,
    Md5,
    /// UMAC: the sequence number is the nonce, not part of the data.
    Umac,
}

macro_rules! hmac_parts {
    ($digest:ty, $key:expr, $seq:expr, $parts:expr) => {{
        match <hmac::Hmac<$digest> as KeyInit>::new_from_slice($key) {
            Ok(mut m) => {
                m.update(&$seq.to_be_bytes());
                for p in $parts {
                    m.update(p);
                }
                m.finalize().into_bytes().to_vec()
            }
            Err(_) => Vec::new(),
        }
    }};
}

impl MacState {
    fn new(name: &str, key: &[u8]) -> Option<Self> {
        let spec = mac_spec(name)?;
        let base = name.strip_suffix("-etm@openssh.com").unwrap_or(name);
        let kind = match base {
            "hmac-sha1" | "hmac-sha1-96" => MacKind::Sha1,
            "hmac-sha2-256" => MacKind::Sha256,
            "hmac-sha2-512" => MacKind::Sha512,
            "hmac-md5" | "hmac-md5-96" => MacKind::Md5,
            b if b.starts_with("umac-") => MacKind::Umac,
            _ => return None,
        };
        let key = Zeroizing::new(key.get(..spec.key_len)?.to_vec());
        let umac = match kind {
            MacKind::Umac => Some(Box::new(crate::umac::Umac::new(&key, spec.out_len)?)),
            _ => None,
        };
        Some(Self {
            kind,
            key,
            out_len: spec.out_len,
            umac,
        })
    }

    fn compute(&self, seq: u32, parts: &[&[u8]]) -> Vec<u8> {
        let mut full = match self.kind {
            MacKind::Sha1 => hmac_parts!(sha1::Sha1, &self.key, seq, parts),
            MacKind::Sha256 => hmac_parts!(sha2::Sha256, &self.key, seq, parts),
            MacKind::Sha512 => hmac_parts!(sha2::Sha512, &self.key, seq, parts),
            MacKind::Md5 => hmac_parts!(md5::Md5, &self.key, seq, parts),
            MacKind::Umac => self
                .umac
                .as_ref()
                .and_then(|u| u.tag(u64::from(seq), parts))
                .unwrap_or_default(),
        };
        full.truncate(self.out_len);
        full
    }

    fn verify(&self, seq: u32, parts: &[&[u8]], tag: &[u8]) -> bool {
        let expected = self.compute(seq, parts);
        expected.len() == tag.len() && bool::from(expected.ct_eq(tag))
    }
}

/// An AEAD for one direction.
pub(crate) enum AeadState {
    ChaCha {
        main: Zeroizing<[u8; 32]>,
        header: Zeroizing<[u8; 32]>,
    },
    Gcm128 {
        cipher: Box<aes_gcm::Aes128Gcm>,
        fixed: [u8; 4],
        counter: u64,
    },
    Gcm256 {
        cipher: Box<aes_gcm::Aes256Gcm>,
        fixed: [u8; 4],
        counter: u64,
    },
}

/// Protection of one direction of the binary packet protocol.
pub(crate) enum Protection {
    Plain,
    Aead(AeadState),
    Block {
        cipher: BlockState,
        mac: MacState,
        etm: bool,
    },
}

/// Failure to unprotect a packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OpenError {
    Mac,
    Length,
}

fn gcm_nonce(fixed: &[u8; 4], counter: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[..4].copy_from_slice(fixed);
    n[4..].copy_from_slice(&counter.to_be_bytes());
    n
}

fn chacha(key: &[u8; 32], seq: u32) -> Option<chacha20::ChaCha20Legacy> {
    let nonce = u64::from(seq).to_be_bytes();
    chacha20::ChaCha20Legacy::new_from_slices(key, &nonce).ok()
}

impl Protection {
    /// Builds the protection for `cipher` and `mac` from derived key material.
    pub(crate) fn new(
        cipher: &str,
        mac: &str,
        dir: Direction,
        key: &[u8],
        iv: &[u8],
        mac_key: &[u8],
    ) -> Option<Self> {
        let spec = cipher_spec(cipher)?;
        let key = key.get(..spec.key_len)?;
        let iv = iv.get(..spec.iv_len)?;
        match cipher {
            "chacha20-poly1305@openssh.com" => {
                let mut main = Zeroizing::new([0u8; 32]);
                let mut header = Zeroizing::new([0u8; 32]);
                main.copy_from_slice(key.get(..32)?);
                header.copy_from_slice(key.get(32..64)?);
                Some(Protection::Aead(AeadState::ChaCha { main, header }))
            }
            "aes128-gcm@openssh.com" | "aes256-gcm@openssh.com" => {
                let fixed: [u8; 4] = iv.get(..4)?.try_into().ok()?;
                let counter = u64::from_be_bytes(iv.get(4..12)?.try_into().ok()?);
                if cipher.starts_with("aes128") {
                    let c = aes_gcm::Aes128Gcm::new_from_slice(key).ok()?;
                    Some(Protection::Aead(AeadState::Gcm128 {
                        cipher: Box::new(c),
                        fixed,
                        counter,
                    }))
                } else {
                    let c = aes_gcm::Aes256Gcm::new_from_slice(key).ok()?;
                    Some(Protection::Aead(AeadState::Gcm256 {
                        cipher: Box::new(c),
                        fixed,
                        counter,
                    }))
                }
            }
            _ => {
                let spec_mac = mac_spec(mac)?;
                Some(Protection::Block {
                    cipher: BlockState::new(cipher, dir, key, iv)?,
                    mac: MacState::new(mac, mac_key)?,
                    etm: spec_mac.etm,
                })
            }
        }
    }

    /// Cipher block size used for padding alignment.
    pub(crate) fn block_size(&self) -> usize {
        match self {
            Protection::Plain => 8,
            Protection::Aead(AeadState::ChaCha { .. }) => 8,
            Protection::Aead(_) => 16,
            Protection::Block { cipher, .. } => cipher.block_size(),
        }
    }

    /// Bytes of MAC or tag after each packet.
    pub(crate) fn tag_len(&self) -> usize {
        match self {
            Protection::Plain => 0,
            Protection::Aead(_) => 16,
            Protection::Block { mac, .. } => mac.out_len,
        }
    }

    /// Whether `packet_length` travels outside the encrypted, padded area (ETM and AEAD).
    pub(crate) fn length_excluded_from_padding(&self) -> bool {
        match self {
            Protection::Plain => false,
            Protection::Aead(_) => true,
            Protection::Block { etm, .. } => *etm,
        }
    }

    /// Seals a packet (`packet_length || padding_length || payload || padding`) in place and
    /// returns the tag to append.
    pub(crate) fn seal(&mut self, seq: u32, packet: &mut [u8]) -> Option<Vec<u8>> {
        match self {
            Protection::Plain => Some(Vec::new()),
            Protection::Aead(AeadState::ChaCha { main, header }) => {
                let (len, body) = packet.split_at_mut_checked(4)?;
                chacha(header, seq)?.try_apply_keystream(len).ok()?;
                let mut c = chacha(main, seq)?;
                let mut poly_key = Zeroizing::new([0u8; 64]);
                c.try_apply_keystream(poly_key.as_mut()).ok()?;
                c.try_seek(64u64).ok()?;
                c.try_apply_keystream(body).ok()?;
                let mac = poly1305::Poly1305::new_from_slice(poly_key.get(..32)?).ok()?;
                Some(mac.compute_unpadded(packet).to_vec())
            }
            Protection::Aead(AeadState::Gcm128 {
                cipher,
                fixed,
                counter,
            }) => {
                let nonce = gcm_nonce(fixed, *counter);
                let (len, body) = packet.split_at_mut_checked(4)?;
                let tag = cipher
                    .encrypt_inout_detached(&nonce.into(), len, body.into())
                    .ok()?;
                *counter = counter.wrapping_add(1);
                Some(tag.to_vec())
            }
            Protection::Aead(AeadState::Gcm256 {
                cipher,
                fixed,
                counter,
            }) => {
                let nonce = gcm_nonce(fixed, *counter);
                let (len, body) = packet.split_at_mut_checked(4)?;
                let tag = cipher
                    .encrypt_inout_detached(&nonce.into(), len, body.into())
                    .ok()?;
                *counter = counter.wrapping_add(1);
                Some(tag.to_vec())
            }
            Protection::Block { cipher, mac, etm } => {
                if *etm {
                    let (_, body) = packet.split_at_mut_checked(4)?;
                    if !cipher.apply(body) {
                        return None;
                    }
                    Some(mac.compute(seq, &[packet]))
                } else {
                    let tag = mac.compute(seq, &[packet]);
                    if !cipher.apply(packet) {
                        return None;
                    }
                    Some(tag)
                }
            }
        }
    }

    /// For modes whose length is readable from the first 4 bytes without decrypting the
    /// stream (plain, ETM, GCM) or with a per-packet key (ChaCha20): the packet length.
    /// `None` for encrypt-and-MAC block modes, which must use [`Protection::open_first_block`].
    pub(crate) fn peek_length(&self, seq: u32, first4: &[u8; 4]) -> Option<u32> {
        match self {
            Protection::Plain
            | Protection::Aead(AeadState::Gcm128 { .. })
            | Protection::Aead(AeadState::Gcm256 { .. }) => Some(u32::from_be_bytes(*first4)),
            Protection::Aead(AeadState::ChaCha { header, .. }) => {
                let mut len = *first4;
                chacha(header, seq)?.try_apply_keystream(&mut len).ok()?;
                Some(u32::from_be_bytes(len))
            }
            Protection::Block { etm: true, .. } => Some(u32::from_be_bytes(*first4)),
            Protection::Block { etm: false, .. } => None,
        }
    }

    /// Encrypt-and-MAC block modes: decrypts the first block in place (advancing the cipher
    /// state) so the length can be read.
    pub(crate) fn open_first_block(&mut self, block: &mut [u8]) -> bool {
        match self {
            Protection::Block {
                cipher, etm: false, ..
            } => cipher.apply(block),
            _ => false,
        }
    }

    /// Opens a complete packet in place. `packet` is `packet_length || rest` (for
    /// encrypt-and-MAC modes, the first `first_done` bytes are already decrypted) and `tag`
    /// the trailing MAC or tag. On success `packet` holds the plaintext packet.
    pub(crate) fn open(
        &mut self,
        seq: u32,
        packet: &mut [u8],
        first_done: usize,
        tag: &[u8],
    ) -> Result<(), OpenError> {
        match self {
            Protection::Plain => Ok(()),
            Protection::Aead(AeadState::ChaCha { main, header }) => {
                let mut c = chacha(main, seq).ok_or(OpenError::Mac)?;
                let mut poly_key = Zeroizing::new([0u8; 64]);
                c.try_apply_keystream(poly_key.as_mut())
                    .map_err(|_| OpenError::Mac)?;
                let key = poly_key.get(..32).ok_or(OpenError::Mac)?;
                let mac = poly1305::Poly1305::new_from_slice(key).map_err(|_| OpenError::Mac)?;
                let expected = mac.compute_unpadded(packet);
                if !bool::from(expected.as_slice().ct_eq(tag)) {
                    return Err(OpenError::Mac);
                }
                let (len, body) = packet.split_at_mut_checked(4).ok_or(OpenError::Length)?;
                c.try_seek(64u64).map_err(|_| OpenError::Mac)?;
                c.try_apply_keystream(body).map_err(|_| OpenError::Mac)?;
                chacha(header, seq)
                    .ok_or(OpenError::Mac)?
                    .try_apply_keystream(len)
                    .map_err(|_| OpenError::Mac)?;
                Ok(())
            }
            Protection::Aead(AeadState::Gcm128 {
                cipher,
                fixed,
                counter,
            }) => {
                let nonce = gcm_nonce(fixed, *counter);
                let (len, body) = packet.split_at_mut_checked(4).ok_or(OpenError::Length)?;
                let tag: [u8; 16] = tag.try_into().map_err(|_| OpenError::Mac)?;
                cipher
                    .decrypt_inout_detached(&nonce.into(), len, body.into(), &tag.into())
                    .map_err(|_| OpenError::Mac)?;
                *counter = counter.wrapping_add(1);
                Ok(())
            }
            Protection::Aead(AeadState::Gcm256 {
                cipher,
                fixed,
                counter,
            }) => {
                let nonce = gcm_nonce(fixed, *counter);
                let (len, body) = packet.split_at_mut_checked(4).ok_or(OpenError::Length)?;
                let tag: [u8; 16] = tag.try_into().map_err(|_| OpenError::Mac)?;
                cipher
                    .decrypt_inout_detached(&nonce.into(), len, body.into(), &tag.into())
                    .map_err(|_| OpenError::Mac)?;
                *counter = counter.wrapping_add(1);
                Ok(())
            }
            Protection::Block { cipher, mac, etm } => {
                if *etm {
                    if !mac.verify(seq, &[packet], tag) {
                        return Err(OpenError::Mac);
                    }
                    let body = packet.get_mut(4..).ok_or(OpenError::Length)?;
                    if !cipher.apply(body) {
                        return Err(OpenError::Length);
                    }
                    Ok(())
                } else {
                    let rest = packet.get_mut(first_done..).ok_or(OpenError::Length)?;
                    if !cipher.apply(rest) {
                        return Err(OpenError::Length);
                    }
                    if !mac.verify(seq, &[packet], tag) {
                        return Err(OpenError::Mac);
                    }
                    Ok(())
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip(cipher: &str, mac: &str) {
        let key = [7u8; 64];
        let iv = [9u8; 16];
        let mac_key = [3u8; 64];
        let mut seal = Protection::new(cipher, mac, Direction::Seal, &key, &iv, &mac_key)
            .unwrap_or_else(|| panic!("{cipher} {mac}"));
        let mut open = Protection::new(cipher, mac, Direction::Open, &key, &iv, &mac_key)
            .unwrap_or_else(|| panic!("{cipher} {mac}"));
        for seq in 0..3u32 {
            let bs = seal.block_size();
            let total = if seal.length_excluded_from_padding() {
                4 + bs * 4
            } else {
                bs * 4
            };
            let mut pkt = vec![0u8; total];
            let len = u32::try_from(total - 4).unwrap_or(0);
            pkt[..4].copy_from_slice(&len.to_be_bytes());
            pkt[4] = 4;
            for (i, b) in pkt.iter_mut().enumerate().skip(5) {
                *b = u8::try_from(i % 251).unwrap_or(0);
            }
            let plain = pkt.clone();
            let tag = seal.seal(seq, &mut pkt).expect("seal");
            assert_ne!(pkt, plain, "{cipher}");
            let first4: [u8; 4] = pkt[..4].try_into().unwrap_or([0; 4]);
            let mut done = 0;
            match open.peek_length(seq, &first4) {
                Some(l) => assert_eq!(l, len),
                None => {
                    assert!(open.open_first_block(&mut pkt[..bs]));
                    done = bs;
                }
            }
            open.open(seq, &mut pkt, done, &tag).expect("open");
            assert_eq!(pkt, plain, "{cipher} {mac}");
        }
    }

    #[test]
    fn every_cipher_round_trips() {
        for c in crate::algorithms::CIPHER_IMPLEMENTED {
            for m in crate::algorithms::MAC_IMPLEMENTED {
                round_trip(c, m);
            }
        }
    }

    #[test]
    fn tampering_is_detected() {
        let mut seal = Protection::new(
            "chacha20-poly1305@openssh.com",
            "",
            Direction::Seal,
            &[1; 64],
            &[],
            &[],
        )
        .expect("seal");
        let mut open = Protection::new(
            "chacha20-poly1305@openssh.com",
            "",
            Direction::Open,
            &[1; 64],
            &[],
            &[],
        )
        .expect("open");
        let mut pkt = vec![0u8; 16];
        pkt[..4].copy_from_slice(&12u32.to_be_bytes());
        pkt[4] = 4;
        let tag = seal.seal(0, &mut pkt).expect("seal");
        pkt[7] ^= 1;
        assert_eq!(open.open(0, &mut pkt, 0, &tag), Err(OpenError::Mac));
    }
}
