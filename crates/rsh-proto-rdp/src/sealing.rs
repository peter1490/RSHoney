//! Message confidentiality for the CredSSP public-key binding and credentials.
//!
//! CredSSP encrypts `pubKeyAuth` and `authInfo` with the security context that the SPNEGO or
//! NTLM exchange established. The token exchange itself is opaque to this crate (it lives
//! behind [`rsh_base::TokenExchange`]); what this module implements is only the NTLM *session
//! security* of [MS-NLMP] 3.4 (extended session security: SEALKEY, SIGNKEY, RC4 sealing with an
//! HMAC-MD5 checksum), keyed by the exported session key that the exchange returns.

use hmac::{Hmac, KeyInit, Mac};
use md5::{Digest, Md5};
use thiserror::Error;

/// Confidentiality and integrity over one authenticated context (GSS_WrapEx / GSS_UnwrapEx).
pub trait SessionSecurity: Send {
    /// Seals an outgoing message; returns signature followed by ciphertext, as CredSSP sends it.
    fn wrap(&mut self, plaintext: &[u8]) -> Vec<u8>;
    /// Unseals an incoming message (signature followed by ciphertext).
    fn unwrap(&mut self, message: &[u8]) -> Result<Vec<u8>, SealingError>;
}

/// An incoming sealed message was rejected.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum SealingError {
    /// Shorter than the 16-byte signature.
    #[error("sealed message shorter than its signature")]
    TooShort,
    /// Signature version is not 1.
    #[error("unsupported signature version {0}")]
    BadVersion(u32),
    /// Checksum or sequence number mismatch: wrong key, tampering, or a replay.
    #[error("message signature does not verify")]
    BadSignature,
}

/// Which side of the context this end is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Seals with server-to-client keys, unseals with client-to-server keys.
    Server,
    /// The opposite (used by test clients).
    Client,
}

/// Strength of the sealing key, from the negotiated NTLM flags.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SealKeyStrength {
    /// `NTLMSSP_NEGOTIATE_128`.
    Bits128,
    /// `NTLMSSP_NEGOTIATE_56`.
    Bits56,
    /// Neither flag.
    Bits40,
}

/// NTLM session-security options that depend on the negotiated flags.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NtlmSealOptions {
    /// `NTLMSSP_NEGOTIATE_KEY_EXCH`: the checksum is RC4-encrypted.
    pub key_exchange: bool,
    /// Sealing key strength.
    pub strength: SealKeyStrength,
}

impl NtlmSealOptions {
    /// Flags every CredSSP client in common use negotiates: extended session security, 128-bit
    /// keys and key exchange.
    pub const CREDSSP: Self = Self {
        key_exchange: true,
        strength: SealKeyStrength::Bits128,
    };
}

const C2S_SIGN: &[u8] = b"session key to client-to-server signing key magic constant\0";
const S2C_SIGN: &[u8] = b"session key to server-to-client signing key magic constant\0";
const C2S_SEAL: &[u8] = b"session key to client-to-server sealing key magic constant\0";
const S2C_SEAL: &[u8] = b"session key to server-to-client sealing key magic constant\0";

/// RC4 keystream (used only for NTLM sealing, as the protocol requires).
#[derive(Clone)]
pub struct Rc4 {
    s: [u8; 256],
    i: u8,
    j: u8,
}

impl Rc4 {
    /// Key schedule. An empty key yields the identity permutation's keystream.
    pub fn new(key: &[u8]) -> Self {
        let mut s = [0u8; 256];
        for (k, v) in s.iter_mut().enumerate() {
            *v = k as u8;
        }
        if !key.is_empty() {
            let mut j: u8 = 0;
            for i in 0..256usize {
                let si = s.get(i).copied().unwrap_or(0);
                let ki = key.get(i % key.len()).copied().unwrap_or(0);
                j = j.wrapping_add(si).wrapping_add(ki);
                s.swap(i, usize::from(j));
            }
        }
        Self { s, i: 0, j: 0 }
    }

    /// XORs the keystream into `data`.
    pub fn apply(&mut self, data: &mut [u8]) {
        for byte in data {
            self.i = self.i.wrapping_add(1);
            let si = self.s.get(usize::from(self.i)).copied().unwrap_or(0);
            self.j = self.j.wrapping_add(si);
            self.s.swap(usize::from(self.i), usize::from(self.j));
            let a = self.s.get(usize::from(self.i)).copied().unwrap_or(0);
            let b = self.s.get(usize::from(self.j)).copied().unwrap_or(0);
            let k = self
                .s
                .get(usize::from(a.wrapping_add(b)))
                .copied()
                .unwrap_or(0);
            *byte ^= k;
        }
    }
}

fn md5_concat(a: &[u8], b: &[u8]) -> [u8; 16] {
    let mut h = Md5::new();
    h.update(a);
    h.update(b);
    h.finalize().into()
}

fn hmac_md5_8(key: &[u8], seq: u32, data: &[u8]) -> [u8; 8] {
    // HMAC accepts keys of any length, so construction cannot fail.
    let mut mac = match <Hmac<Md5> as KeyInit>::new_from_slice(key) {
        Ok(m) => m,
        Err(_) => return [0; 8],
    };
    mac.update(&seq.to_le_bytes());
    mac.update(data);
    let full = mac.finalize().into_bytes();
    let mut out = [0u8; 8];
    out.copy_from_slice(full.get(..8).unwrap_or(&[0; 8]));
    out
}

/// NTLM session security with extended session security ([MS-NLMP] 3.4.4.2), in
/// connection-oriented mode (one continuous RC4 stream per direction).
pub struct NtlmSessionSecurity {
    out_sign: [u8; 16],
    in_sign: [u8; 16],
    out_seal: Rc4,
    in_seal: Rc4,
    out_seq: u32,
    in_seq: u32,
    key_exchange: bool,
}

impl NtlmSessionSecurity {
    /// Derives signing and sealing keys from the exported session key.
    pub fn new(exported_session_key: &[u8], role: Role, options: NtlmSealOptions) -> Self {
        let seal_base = match options.strength {
            SealKeyStrength::Bits128 => exported_session_key,
            SealKeyStrength::Bits56 => exported_session_key
                .get(..7)
                .unwrap_or(exported_session_key),
            SealKeyStrength::Bits40 => exported_session_key
                .get(..5)
                .unwrap_or(exported_session_key),
        };
        let c2s_sign = md5_concat(exported_session_key, C2S_SIGN);
        let s2c_sign = md5_concat(exported_session_key, S2C_SIGN);
        let c2s_seal = md5_concat(seal_base, C2S_SEAL);
        let s2c_seal = md5_concat(seal_base, S2C_SEAL);
        let (out_sign, in_sign, out_seal, in_seal) = match role {
            Role::Server => (s2c_sign, c2s_sign, s2c_seal, c2s_seal),
            Role::Client => (c2s_sign, s2c_sign, c2s_seal, s2c_seal),
        };
        Self {
            out_sign,
            in_sign,
            out_seal: Rc4::new(&out_seal),
            in_seal: Rc4::new(&in_seal),
            out_seq: 0,
            in_seq: 0,
            key_exchange: options.key_exchange,
        }
    }
}

impl SessionSecurity for NtlmSessionSecurity {
    fn wrap(&mut self, plaintext: &[u8]) -> Vec<u8> {
        let mut sealed = plaintext.to_vec();
        self.out_seal.apply(&mut sealed);
        let mut checksum = hmac_md5_8(&self.out_sign, self.out_seq, plaintext);
        if self.key_exchange {
            self.out_seal.apply(&mut checksum);
        }
        let mut out = Vec::with_capacity(sealed.len().saturating_add(16));
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&checksum);
        out.extend_from_slice(&self.out_seq.to_le_bytes());
        out.extend_from_slice(&sealed);
        self.out_seq = self.out_seq.wrapping_add(1);
        out
    }

    fn unwrap(&mut self, message: &[u8]) -> Result<Vec<u8>, SealingError> {
        let (Some(sig), Some(data)) = (message.get(..16), message.get(16..)) else {
            return Err(SealingError::TooShort);
        };
        let mut plaintext = data.to_vec();
        self.in_seal.apply(&mut plaintext);
        let mut expected = hmac_md5_8(&self.in_sign, self.in_seq, &plaintext);
        if self.key_exchange {
            self.in_seal.apply(&mut expected);
        }
        let version = u32::from_le_bytes([
            sig.first().copied().unwrap_or(0),
            sig.get(1).copied().unwrap_or(0),
            sig.get(2).copied().unwrap_or(0),
            sig.get(3).copied().unwrap_or(0),
        ]);
        let seq_ok = sig.get(12..16) == Some(&self.in_seq.to_le_bytes()[..]);
        self.in_seq = self.in_seq.wrapping_add(1);
        if version != 1 {
            return Err(SealingError::BadVersion(version));
        }
        if sig.get(4..12) != Some(&expected[..]) || !seq_ok {
            return Err(SealingError::BadSignature);
        }
        Ok(plaintext)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rc4_known_answers() {
        for (key, plain, cipher) in [
            (&b"Key"[..], &b"Plaintext"[..], "bbf316e8d940af0ad3"),
            (b"Wiki", b"pedia", "1021bf0420"),
            (b"Secret", b"Attack at dawn", "45a01f645fc35b383552544b9bf5"),
        ] {
            let mut data = plain.to_vec();
            Rc4::new(key).apply(&mut data);
            assert_eq!(hex::encode(&data), cipher);
        }
    }

    /// [MS-NLMP] 4.2.4.4 GSS_WrapEx example (NTLMv2, RandomSessionKey = 0x55 * 16).
    #[test]
    fn nlmp_wrap_example() {
        let key = [0x55u8; 16];
        assert_eq!(
            hex::encode(md5_concat(&key, C2S_SEAL)),
            "59f600973cc4960a25480a7c196e4c58"
        );
        assert_eq!(
            hex::encode(md5_concat(&key, C2S_SIGN)),
            "4788dc861b4782f35d43fd98fe1a2d39"
        );
        let mut client = NtlmSessionSecurity::new(&key, Role::Client, NtlmSealOptions::CREDSSP);
        let plaintext = "Plaintext"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<u8>>();
        let wrapped = client.wrap(&plaintext);
        assert_eq!(
            hex::encode(wrapped.get(..16).unwrap()),
            "010000007fb38ec5c55d497600000000"
        );
        assert_eq!(
            hex::encode(wrapped.get(16..).unwrap()),
            "54e50165bf1936dc996020c1811b0f06fb5f"
        );
        // The server unwraps the same bytes.
        let mut server = NtlmSessionSecurity::new(&key, Role::Server, NtlmSealOptions::CREDSSP);
        assert_eq!(server.unwrap(&wrapped).unwrap(), plaintext);
    }

    #[test]
    fn streams_and_sequence_numbers() {
        let key = [7u8; 16];
        let mut c = NtlmSessionSecurity::new(&key, Role::Client, NtlmSealOptions::CREDSSP);
        let mut s = NtlmSessionSecurity::new(&key, Role::Server, NtlmSealOptions::CREDSSP);
        for i in 0..3u8 {
            let m = c.wrap(&[i; 40]);
            assert_eq!(s.unwrap(&m).unwrap(), [i; 40]);
            let r = s.wrap(&[i; 5]);
            assert_eq!(c.unwrap(&r).unwrap(), [i; 5]);
        }
        // Tampering and wrong keys are detected; short input is rejected.
        let mut m = c.wrap(b"abc");
        if let Some(b) = m.last_mut() {
            *b ^= 1;
        }
        assert_eq!(s.unwrap(&m), Err(SealingError::BadSignature));
        let mut other = NtlmSessionSecurity::new(&[8; 16], Role::Server, NtlmSealOptions::CREDSSP);
        assert!(other.unwrap(&c.wrap(b"x")).is_err());
        assert_eq!(s.unwrap(&[1; 15]), Err(SealingError::TooShort));
    }

    #[test]
    fn weaker_strengths_and_no_key_exchange_round_trip() {
        for strength in [SealKeyStrength::Bits56, SealKeyStrength::Bits40] {
            let o = NtlmSealOptions {
                key_exchange: false,
                strength,
            };
            let mut c = NtlmSessionSecurity::new(&[3; 16], Role::Client, o);
            let mut s = NtlmSessionSecurity::new(&[3; 16], Role::Server, o);
            assert_eq!(s.unwrap(&c.wrap(b"hello")).unwrap(), b"hello");
        }
    }
}
