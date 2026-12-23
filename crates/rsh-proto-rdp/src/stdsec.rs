//! Standard RDP security ([MS-RDPBCGR] 5.3): the RSA decryption of the client random, the
//! session key derivation, RC4 encryption with key updates and the MAC of protected PDUs
//! ([`StandardSecurity`], 40-, 56- and 128-bit), and Triple DES with HMAC-SHA1
//! ([`FipsSecurity`]).
//!
//! Everything here runs on attacker-supplied lengths: no panics, no unchecked indexing.

use des::TdesEde3;
use des::cipher::{Block, BlockCipherDecrypt, BlockCipherEncrypt};
use hmac::{Hmac, KeyInit, Mac};
use md5::{Digest as _, Md5};
use num_bigint::BigUint;
use sha1::Sha1;

use crate::codec::reader::{DecodeError, Reader};
use crate::persona::{
    ENCRYPTION_METHOD_40BIT, ENCRYPTION_METHOD_56BIT, ENCRYPTION_METHOD_128BIT,
    RsaPrivateKeyPersona,
};
use crate::sealing::Rc4;

/// Length of the client and server randoms.
pub const RANDOM_LEN: usize = 32;
/// Padding after the encrypted client random.
pub const EXCHANGE_PADDING: usize = 8;
/// Packets after which an RC4 key is updated (5.3.7).
const KEY_UPDATE_INTERVAL: u32 = 4096;
/// `0xD1269E`: the salt of reduced (40- and 56-bit) keys.
const REDUCED_KEY_SALT: [u8; 3] = [0xD1, 0x26, 0x9E];
const PAD1: [u8; 40] = [0x36; 40];
const PAD2: [u8; 48] = [0x5C; 48];
/// Initialisation vector of the FIPS Triple DES streams (5.3.6.2).
const FIPS_IV: [u8; 8] = [0x12, 0x34, 0x56, 0x78, 0x90, 0xAB, 0xCD, 0xEF];
/// Triple DES block length.
const BLOCK: usize = 8;

/// Constant-time equality of two byte strings of equal public length.
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Big-endian bytes without leading zeros.
pub fn trim_be(b: &[u8]) -> &[u8] {
    let start = b.iter().position(|x| *x != 0).unwrap_or(b.len());
    b.get(start..).unwrap_or_default()
}

/// The public key of a proprietary server certificate ([MS-RDPBCGR] 2.2.1.4.3.1.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProprietaryCertificate {
    /// `dwVersion` (1, possibly with the temporary bit).
    pub version: u32,
    pub sig_alg_id: u32,
    pub key_alg_id: u32,
    /// `pubExp`.
    pub public_exponent: u32,
    /// `bitlen`.
    pub bit_len: u32,
    /// The modulus, big-endian, without the padding.
    pub modulus_be: Vec<u8>,
}

/// Decodes a proprietary certificate (`dwVersion` 1). X.509 chains are refused.
pub fn parse_proprietary_certificate(cert: &[u8]) -> Result<ProprietaryCertificate, DecodeError> {
    let mut r = Reader::new(cert);
    let version = r.u32_le("certificate dwVersion")?;
    if version & 0x7FFF_FFFF != 1 {
        return Err(r.invalid("certificate dwVersion", "not a proprietary certificate"));
    }
    let sig_alg_id = r.u32_le("certificate dwSigAlgId")?;
    let key_alg_id = r.u32_le("certificate dwKeyAlgId")?;
    let _blob_type = r.u16_le("certificate wPublicKeyBlobType")?;
    let blob_len = r.u16_le("certificate wPublicKeyBlobLen")?;
    let blob = r.take(usize::from(blob_len), "certificate PublicKeyBlob")?;
    let mut k = Reader::new(blob);
    let magic = k.u32_le("RSA_PUBLIC_KEY magic")?;
    if magic != 0x3141_5352 {
        return Err(k.invalid("RSA_PUBLIC_KEY magic", "not RSA1"));
    }
    let key_len = k.u32_le("RSA_PUBLIC_KEY keylen")?;
    let bit_len = k.u32_le("RSA_PUBLIC_KEY bitlen")?;
    let _data_len = k.u32_le("RSA_PUBLIC_KEY datalen")?;
    let public_exponent = k.u32_le("RSA_PUBLIC_KEY pubExp")?;
    let modulus_le = k.take(
        usize::try_from(key_len).unwrap_or(usize::MAX),
        "RSA_PUBLIC_KEY modulus",
    )?;
    let mut modulus_be = modulus_le.to_vec();
    modulus_be.reverse();
    Ok(ProprietaryCertificate {
        version,
        sig_alg_id,
        key_alg_id,
        public_exponent,
        bit_len,
        modulus_be: trim_be(&modulus_be).to_vec(),
    })
}

/// The decoy's RSA private key.
#[derive(Clone)]
pub struct RsaKey {
    n: BigUint,
    d: BigUint,
    len: usize,
}

impl std::fmt::Debug for RsaKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RsaKey")
            .field("modulus_bytes", &self.len)
            .finish_non_exhaustive()
    }
}

impl RsaKey {
    /// From the persona's big-endian modulus and private exponent.
    pub fn from_persona(k: &RsaPrivateKeyPersona) -> Option<Self> {
        let modulus = trim_be(&k.modulus);
        if modulus.is_empty() {
            return None;
        }
        Some(Self {
            n: BigUint::from_bytes_be(modulus),
            d: BigUint::from_bytes_be(&k.private_exponent),
            len: modulus.len(),
        })
    }

    /// Modulus length in bytes.
    pub fn modulus_len(&self) -> usize {
        self.len
    }

    /// Raw RSA decryption of a little-endian cipher text of the modulus length (5.3.4.1).
    /// Returns the little-endian plaintext, `modulus_len` bytes; `None` when the cipher
    /// text is not smaller than the modulus.
    pub fn decrypt_le(&self, cipher_le: &[u8]) -> Option<Vec<u8>> {
        let c = BigUint::from_bytes_le(cipher_le);
        if c >= self.n {
            return None;
        }
        let m = c.modpow(&self.d, &self.n);
        let mut out = m.to_bytes_le();
        if out.len() > self.len {
            return None;
        }
        out.resize(self.len, 0);
        Some(out)
    }
}

/// Recovers the 32-byte client random from `encryptedClientRandom`: the first
/// `modulus_len` bytes are the little-endian cipher text, the rest is padding.
pub fn decrypt_client_random(
    key: &RsaKey,
    encrypted: &[u8],
) -> Result<[u8; RANDOM_LEN], &'static str> {
    let n = key.modulus_len();
    let cipher = encrypted
        .get(..n)
        .ok_or("encrypted client random shorter than the modulus")?;
    let plain = key
        .decrypt_le(cipher)
        .ok_or("encrypted client random not below the modulus")?;
    let random = plain
        .get(..RANDOM_LEN)
        .ok_or("modulus shorter than 32 bytes")?;
    let mut out = [0u8; RANDOM_LEN];
    out.copy_from_slice(random);
    Ok(out)
}

/// Key strength of a non-FIPS method.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyStrength {
    Bits40,
    Bits56,
    Bits128,
}

impl KeyStrength {
    /// From an `ENCRYPTION_METHOD_*` value.
    pub fn from_method(method: u32) -> Option<Self> {
        match method {
            ENCRYPTION_METHOD_40BIT => Some(Self::Bits40),
            ENCRYPTION_METHOD_56BIT => Some(Self::Bits56),
            ENCRYPTION_METHOD_128BIT => Some(Self::Bits128),
            _ => None,
        }
    }

    /// RC4 and MAC key length.
    pub fn key_len(self) -> usize {
        match self {
            Self::Bits40 | Self::Bits56 => 8,
            Self::Bits128 => 16,
        }
    }

    /// Applies the 40- or 56-bit salt to the first bytes of a key.
    fn reduce(self, key: &mut [u8]) {
        let n = match self {
            Self::Bits40 => 3,
            Self::Bits56 => 1,
            Self::Bits128 => 0,
        };
        for (k, s) in key.iter_mut().zip(REDUCED_KEY_SALT.iter().take(n)) {
            *k = *s;
        }
    }
}

fn sha1(parts: &[&[u8]]) -> [u8; 20] {
    let mut h = Sha1::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn md5(parts: &[&[u8]]) -> [u8; 16] {
    let mut h = Md5::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// `SaltedHash(S, I) = MD5(S + SHA(I + S + ClientRandom + ServerRandom))`, three times with
/// `I` = `x`, `xx`, `xxx` (`A`/`BB`/`CCC` for the master secret, `X`/`YY`/`ZZZ` for the
/// session key blob).
fn hash_48(secret: &[u8; 48], letter: u8, client: &[u8], server: &[u8]) -> [u8; 48] {
    let mut out = [0u8; 48];
    for (i, chunk) in out.chunks_mut(16).enumerate() {
        let pad = vec![letter.wrapping_add(i as u8); i.saturating_add(1)];
        let s = sha1(&[&pad, secret, client, server]);
        let m = md5(&[secret, &s]);
        chunk.copy_from_slice(&m);
    }
    out
}

/// The three keys of a session, as the server uses them.
#[derive(Clone)]
pub struct SessionKeys {
    pub mac_key: Vec<u8>,
    /// Server-to-client key (`InitialClientDecryptKey`).
    pub encrypt_key: Vec<u8>,
    /// Client-to-server key (`InitialClientEncryptKey`).
    pub decrypt_key: Vec<u8>,
}

impl std::fmt::Debug for SessionKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionKeys").finish_non_exhaustive()
    }
}

/// Derives the session keys from the two randoms (5.3.5.1), already reduced to `strength`.
pub fn derive_keys(
    client_random: &[u8; RANDOM_LEN],
    server_random: &[u8; RANDOM_LEN],
    strength: KeyStrength,
) -> SessionKeys {
    let mut pre_master = [0u8; 48];
    for (d, s) in pre_master.iter_mut().zip(
        client_random
            .iter()
            .take(24)
            .chain(server_random.iter().take(24)),
    ) {
        *d = *s;
    }
    let master = hash_48(&pre_master, b'A', client_random, server_random);
    let blob = hash_48(&master, b'X', client_random, server_random);
    let final_hash = |k: &[u8]| md5(&[k, client_random, server_random]);
    let len = strength.key_len();
    let take = |b: &[u8]| {
        let mut v = b.get(..len).unwrap_or_default().to_vec();
        strength.reduce(&mut v);
        v
    };
    SessionKeys {
        mac_key: take(blob.get(..16).unwrap_or_default()),
        encrypt_key: take(&final_hash(blob.get(16..32).unwrap_or_default())),
        decrypt_key: take(&final_hash(blob.get(32..48).unwrap_or_default())),
    }
}

/// One direction of RC4 with the 4096-packet key update.
#[derive(Clone)]
struct Direction {
    initial: Vec<u8>,
    current: Vec<u8>,
    rc4: Rc4,
    /// Packets since the last key update.
    use_count: u32,
    /// Packets processed so far (the salted MAC's `EncryptionCount`).
    total: u32,
}

impl Direction {
    fn new(key: Vec<u8>) -> Self {
        Self {
            rc4: Rc4::new(&key),
            initial: key.clone(),
            current: key,
            use_count: 0,
            total: 0,
        }
    }

    /// 5.3.7: `NewKey = RC4(TempKey)(TempKey)`, `TempKey = MD5(Initial + Pad2 + SHA(Initial +
    /// Pad1 + Current))`.
    fn update(&mut self, strength: KeyStrength) {
        let len = strength.key_len();
        let s = sha1(&[&self.initial, &PAD1, &self.current]);
        let m = md5(&[&self.initial, &PAD2, &s]);
        let mut temp = m.get(..len).unwrap_or_default().to_vec();
        let mut rc4 = Rc4::new(&temp);
        rc4.apply(&mut temp);
        strength.reduce(&mut temp);
        self.rc4 = Rc4::new(&temp);
        self.current = temp;
        self.use_count = 0;
    }

    fn apply(&mut self, data: &mut [u8], strength: KeyStrength) {
        if self.use_count >= KEY_UPDATE_INTERVAL {
            self.update(strength);
        }
        self.rc4.apply(data);
        self.use_count = self.use_count.saturating_add(1);
        self.total = self.total.saturating_add(1);
    }
}

/// The MAC did not verify.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MacMismatch;

/// The MAC of 5.3.6.1 with an empty key: what a server that has no session keys (the client
/// skipped the Security Exchange) writes over the plain text it sends.
pub fn unkeyed_mac(data: &[u8]) -> [u8; 8] {
    let len = u32::try_from(data.len()).unwrap_or(u32::MAX).to_le_bytes();
    let s = sha1(&[&PAD1, &len, data]);
    let m = md5(&[&PAD2, &s]);
    let mut out = [0u8; 8];
    for (d, s) in out.iter_mut().zip(m.iter()) {
        *d = *s;
    }
    out
}

/// Server-side standard RDP security state after a successful Security Exchange.
#[derive(Clone)]
pub struct StandardSecurity {
    strength: KeyStrength,
    mac_key: Vec<u8>,
    enc: Direction,
    dec: Direction,
}

impl std::fmt::Debug for StandardSecurity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StandardSecurity")
            .field("strength", &self.strength)
            .finish_non_exhaustive()
    }
}

impl StandardSecurity {
    /// Session state from the two randoms.
    pub fn new(
        client_random: &[u8; RANDOM_LEN],
        server_random: &[u8; RANDOM_LEN],
        strength: KeyStrength,
    ) -> Self {
        let keys = derive_keys(client_random, server_random, strength);
        Self {
            strength,
            mac_key: keys.mac_key,
            enc: Direction::new(keys.encrypt_key),
            dec: Direction::new(keys.decrypt_key),
        }
    }

    /// The MAC of `data` (5.3.6.1), salted with `count` when `Some` (5.3.6.1.1).
    pub fn mac(&self, data: &[u8], count: Option<u32>) -> [u8; 8] {
        let len = u32::try_from(data.len()).unwrap_or(u32::MAX).to_le_bytes();
        let count_bytes = count.map(u32::to_le_bytes);
        let salt: &[u8] = match &count_bytes {
            Some(c) => c,
            None => &[],
        };
        let s = sha1(&[&self.mac_key, &PAD1, &len, data, salt]);
        let m = md5(&[&self.mac_key, &PAD2, &s]);
        let mut out = [0u8; 8];
        for (d, s) in out.iter_mut().zip(m.iter()) {
            *d = *s;
        }
        out
    }

    /// Decrypts a client PDU and verifies its MAC (salted when `salted`).
    pub fn decrypt(
        &mut self,
        mac: &[u8; 8],
        cipher: &[u8],
        salted: bool,
    ) -> Result<Vec<u8>, MacMismatch> {
        let count = self.dec.total;
        let mut plain = cipher.to_vec();
        self.dec.apply(&mut plain, self.strength);
        let expect = self.mac(&plain, salted.then_some(count));
        if ct_eq(&expect, mac) {
            Ok(plain)
        } else {
            Err(MacMismatch)
        }
    }

    /// Encrypts a server PDU; returns its MAC and cipher text.
    pub fn encrypt(&mut self, plain: &[u8], salted: bool) -> ([u8; 8], Vec<u8>) {
        let mac = self.mac(plain, salted.then_some(self.enc.total));
        let mut out = plain.to_vec();
        self.enc.apply(&mut out, self.strength);
        (mac, out)
    }
}

/// A 160-bit hash and its first byte as a 192-bit Triple DES key with odd parity (5.3.5.2).
pub fn expand_des_key(t: &[u8; 20]) -> [u8; 24] {
    // The 168 bits, every byte reversed.
    let mut bits = [0u8; 21];
    for (d, s) in bits.iter_mut().zip(t.iter().chain(t.iter().take(1))) {
        *d = s.reverse_bits();
    }
    let mut out = [0u8; 24];
    for (i, o) in out.iter_mut().enumerate() {
        // Seven bits from bit 7*i on, followed by a zero bit, the byte then reversed.
        let at = i.saturating_mul(7);
        let byte = |n: usize| bits.get(n).copied().unwrap_or(0);
        let window = u16::from_be_bytes([byte(at / 8), byte((at / 8).saturating_add(1))]);
        let [seven, _] = (window << (at % 8)).to_be_bytes();
        let b = (seven & 0xFE).reverse_bits() & 0xFE;
        *o = b | u8::from(b.count_ones() % 2 == 0);
    }
    out
}

/// One direction of the FIPS stream: CBC whose chaining value carries over from PDU to PDU.
#[derive(Clone)]
struct CbcStream {
    cipher: TdesEde3,
    chain: [u8; BLOCK],
    /// PDUs processed so far (the MAC's `EncryptionCount`).
    total: u32,
}

impl CbcStream {
    fn new(hash: &[u8; 20]) -> Self {
        Self {
            cipher: TdesEde3::new(&expand_des_key(hash).into()),
            chain: FIPS_IV,
            total: 0,
        }
    }

    /// Encrypts whole blocks in place.
    fn encrypt(&mut self, data: &mut [u8]) {
        for chunk in data.chunks_exact_mut(BLOCK) {
            let mut block = Block::<TdesEde3>::default();
            for ((b, p), c) in block.iter_mut().zip(chunk.iter()).zip(self.chain) {
                *b = *p ^ c;
            }
            self.cipher.encrypt_block(&mut block);
            chunk.copy_from_slice(&block);
            self.chain.copy_from_slice(&block);
        }
        self.total = self.total.saturating_add(1);
    }

    /// Decrypts whole blocks in place.
    fn decrypt(&mut self, data: &mut [u8]) {
        for chunk in data.chunks_exact_mut(BLOCK) {
            let mut block = Block::<TdesEde3>::default();
            block.copy_from_slice(chunk);
            self.cipher.decrypt_block(&mut block);
            let previous = self.chain;
            self.chain.copy_from_slice(chunk);
            for ((p, b), c) in chunk.iter_mut().zip(block.iter()).zip(previous) {
                *p = *b ^ c;
            }
        }
        self.total = self.total.saturating_add(1);
    }
}

/// Why a FIPS PDU was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FipsError {
    /// Not whole blocks, or more padding than a block.
    Length,
    /// The MAC did not verify.
    Mac,
}

/// Server-side FIPS security state after a successful Security Exchange. Keys are never
/// updated (5.3.7.2).
#[derive(Clone)]
pub struct FipsSecurity {
    hmac_key: [u8; 20],
    enc: CbcStream,
    dec: CbcStream,
}

impl std::fmt::Debug for FipsSecurity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FipsSecurity").finish_non_exhaustive()
    }
}

impl FipsSecurity {
    /// Session state from the two randoms (5.3.5.2).
    pub fn new(client_random: &[u8; RANDOM_LEN], server_random: &[u8; RANDOM_LEN]) -> Self {
        let (client_first, client_last) = client_random.split_at(RANDOM_LEN / 2);
        let (server_first, server_last) = server_random.split_at(RANDOM_LEN / 2);
        let decrypt = sha1(&[client_last, server_last]);
        let encrypt = sha1(&[client_first, server_first]);
        Self {
            hmac_key: sha1(&[&encrypt, &decrypt]),
            enc: CbcStream::new(&encrypt),
            dec: CbcStream::new(&decrypt),
        }
    }

    /// The first eight bytes of `HMAC-SHA1(key, data + count)`.
    fn mac(&self, data: &[u8], count: u32) -> [u8; 8] {
        let mut out = [0u8; 8];
        // HMAC takes a key of any length.
        if let Ok(mut mac) = <Hmac<Sha1> as KeyInit>::new_from_slice(&self.hmac_key) {
            mac.update(data);
            mac.update(&count.to_le_bytes());
            for (d, s) in out.iter_mut().zip(mac.finalize().into_bytes()) {
                *d = s;
            }
        }
        out
    }

    /// Decrypts a client PDU, drops its `padlen` padding bytes and verifies its MAC.
    pub fn decrypt(
        &mut self,
        mac: &[u8; 8],
        cipher: &[u8],
        padlen: u8,
    ) -> Result<Vec<u8>, FipsError> {
        let pad = usize::from(padlen);
        if !cipher.len().is_multiple_of(BLOCK) || pad >= BLOCK || pad > cipher.len() {
            return Err(FipsError::Length);
        }
        let count = self.dec.total;
        let mut plain = cipher.to_vec();
        self.dec.decrypt(&mut plain);
        plain.truncate(plain.len().saturating_sub(pad));
        if ct_eq(&self.mac(&plain, count), mac) {
            Ok(plain)
        } else {
            Err(FipsError::Mac)
        }
    }

    /// Encrypts a server PDU; returns its MAC, the padding length and the cipher text.
    pub fn encrypt(&mut self, plain: &[u8]) -> ([u8; 8], u8, Vec<u8>) {
        let mac = self.mac(plain, self.enc.total);
        let pad = (BLOCK - plain.len() % BLOCK) % BLOCK;
        let mut out = plain.to_vec();
        out.resize(plain.len().saturating_add(pad), 0);
        self.enc.encrypt(&mut out);
        (mac, u8::try_from(pad).unwrap_or(0), out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        hex::decode(s).unwrap_or_default()
    }

    /// Known answers from the published [MS-RDPBCGR] section 4 (fetched from
    /// learn.microsoft.com, revision of 2022-09-03):
    ///
    /// - 4.8: the sample 512-bit key set (little-endian modulus, public and private exponents)
    ///   and the sample client random. The spec prints the Java program, not its output, so the
    ///   cipher text below was computed from the spec's public key with an independent
    ///   implementation (Python's `pow`) and is re-derived here with the public exponent.
    /// - 4.1.4: the proprietary server certificate of the annotated connection sequence.
    ///
    /// Section 4 carries no vector for the 5.3.5 derivation, the 5.3.6 MAC or the 5.3.7
    /// update: the client random of the 4.1 sequence is only given encrypted to a key whose
    /// private half is not published.
    #[test]
    fn ms_rdpbcgr_section_4_known_answers() {
        // 4.8, all little-endian as on the wire.
        let modulus_le = unhex(
            "37a870fe9ab9a854cb9879447ab9eb3806ea26a147ea19705df352887021b59e
             50b4e1f51ad82d514d1aad797c8946b0cc667402d8285d9dd7cafc600f38f9b3",
        );
        let private_le = unhex(
            "c107e7d4d3388d36f59e8b960d5565082825a32ec768d644852d32f672a89bba
             5e8282f05c0ceb6b126aa74515ce41e003e5e66ddffd58610b07a47bb3f37194",
        );
        let mut client_random = [0u8; RANDOM_LEN];
        client_random[0] = 0xff;
        client_random[1] = 0xee;
        client_random[31] = 0xff;
        let cipher_le = unhex(
            "c0129666be28607bb0b403feda386ab9399d10a276b88b4ce4259a229ee00134
             d4c13738b7ef500955c5b335179ebd9e45933cd85de67ca9c3702e18f2237109",
        );
        let n = BigUint::from_bytes_le(&modulus_le);
        let e = BigUint::from_bytes_le(&[0x01, 0x00, 0x01, 0x00]);
        let recomputed = BigUint::from_bytes_le(&client_random).modpow(&e, &n);
        let mut recomputed_le = recomputed.to_bytes_le();
        recomputed_le.resize(modulus_le.len(), 0);
        assert_eq!(hex::encode(&recomputed_le), hex::encode(&cipher_le));

        let mut modulus_be = modulus_le.clone();
        modulus_be.reverse();
        let mut private_be = private_le;
        private_be.reverse();
        let key = RsaKey::from_persona(&RsaPrivateKeyPersona {
            modulus: modulus_be.clone(),
            private_exponent: private_be,
        });
        let Some(key) = key else {
            panic!("the 4.8 key set must load");
        };
        assert_eq!(key.modulus_len(), 64);
        // encryptedClientRandom: modulus-length cipher text followed by 8 bytes of padding.
        let mut exchange = cipher_le;
        exchange.extend_from_slice(&[0u8; EXCHANGE_PADDING]);
        assert_eq!(decrypt_client_random(&key, &exchange), Ok(client_random));

        // 4.1.4 TS_UD_SC_SEC1::serverCertificate (184 bytes).
        let cert = unhex(
            "01000000010000000100000006005c00525341314800000000020000
             3f00000001000100cb81feba6d61c35505d55f2e87f87194d6f1a5cb
             f15f0c3df8700296c4fb9bc83c2d55aee8ff3275ea6879e5a201fd31
             a0b11f55a61fc1f6d1838863265612bc000000000000000008004800
             e9e1d628468b4ef50adffdee2199acb4e18f5f815782ef9d96526327
             1829dbb34afd9ada42adb56921890e1dc04c1aa8aa713e0f54b99ae4
             99683f6cd676846100000000 00000000",
        );
        assert_eq!(cert.len(), 184);
        let parsed = parse_proprietary_certificate(&cert);
        let Ok(parsed) = parsed else {
            panic!("the 4.1.4 certificate must parse: {parsed:?}");
        };
        assert_eq!(parsed.version, 1);
        assert_eq!(parsed.sig_alg_id, 1);
        assert_eq!(parsed.key_alg_id, 1);
        assert_eq!(parsed.public_exponent, 0x0001_0001);
        assert_eq!(parsed.bit_len, 512);
        let mut expected_be = unhex(
            "cb81feba6d61c35505d55f2e87f87194d6f1a5cbf15f0c3df8700296c4fb9bc8
             3c2d55aee8ff3275ea6879e5a201fd31a0b11f55a61fc1f6d1838863265612bc",
        );
        expected_be.reverse();
        assert_eq!(hex::encode(&parsed.modulus_be), hex::encode(&expected_be));
    }

    /// The key expansion example of [MS-RDPBCGR] 5.3.5.2 (it shows the first five bytes).
    #[test]
    fn ms_rdpbcgr_des_key_expansion_example() {
        let mut t = [0u8; 20];
        for (d, s) in t.iter_mut().zip([0xD1, 0x5E, 0xC4, 0x7E, 0xDA]) {
            *d = s;
        }
        let key = expand_des_key(&t);
        assert_eq!(hex::encode(&key[..5]), "513d107626");
        assert!(key.iter().all(|b| b.count_ones() % 2 == 1));
    }

    #[test]
    fn fips_refuses_what_is_not_whole_blocks() {
        let mut s = FipsSecurity::new(&[1; RANDOM_LEN], &[2; RANDOM_LEN]);
        for (cipher, pad) in [(&[0u8; 7][..], 0), (&[0u8; 8][..], 8), (&[][..], 1)] {
            assert_eq!(s.decrypt(&[0; 8], cipher, pad), Err(FipsError::Length));
        }
        assert_eq!(s.decrypt(&[0; 8], &[0; 16], 3), Err(FipsError::Mac));
        for len in 0..40 {
            let (_, pad, cipher) = s.encrypt(&vec![7; len]);
            assert_eq!(cipher.len(), len + usize::from(pad));
            assert!(pad < 8 && cipher.len() % 8 == 0);
        }
    }
}
