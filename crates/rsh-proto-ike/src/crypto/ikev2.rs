//! IKEv2 key derivation (RFC 7296 §2.14), the encrypted payload (§3.14, RFC 5282 for AES-GCM,
//! RFC 7383 for fragments) and shared-key authentication (§2.15).

use zeroize::Zeroizing;

use super::CryptoError;
use super::cipher::{self, EncrAlg, Integ};
use super::prf::{HashAlg, prf_plus};

/// The negotiated IKE SA algorithms.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct V2Suite {
    pub prf: HashAlg,
    /// `None` with an AEAD cipher.
    pub integ: Option<Integ>,
    pub encr: EncrAlg,
}

impl V2Suite {
    /// Checksum length appended to an encrypted payload.
    pub fn icv_len(&self) -> usize {
        match (self.encr.is_aead(), self.integ) {
            (true, _) => 16,
            (false, Some(i)) => i.icv_len(),
            (false, None) => 0,
        }
    }
}

/// The seven IKE SA keys.
pub struct V2Keys {
    pub sk_d: Zeroizing<Vec<u8>>,
    pub sk_ai: Zeroizing<Vec<u8>>,
    pub sk_ar: Zeroizing<Vec<u8>>,
    pub sk_ei: Zeroizing<Vec<u8>>,
    pub sk_er: Zeroizing<Vec<u8>>,
    pub sk_pi: Zeroizing<Vec<u8>>,
    pub sk_pr: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for V2Keys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("V2Keys { .. }")
    }
}

/// `SKEYSEED = prf(Ni | Nr, g^ir)` and
/// `{SK_d | SK_ai | SK_ar | SK_ei | SK_er | SK_pi | SK_pr} = prf+(SKEYSEED, Ni | Nr | SPIi | SPIr)`.
pub fn derive(
    suite: &V2Suite,
    ni: &[u8],
    nr: &[u8],
    g_ir: &[u8],
    spi_i: &[u8; 8],
    spi_r: &[u8; 8],
) -> Result<V2Keys, CryptoError> {
    // A fixed-key PRF takes half of its key from the start of each nonce (RFC 7296 §2.14).
    let key = match suite.prf.fixed_key_len() {
        Some(len) => {
            let half = len / 2;
            let a = ni.get(..half.min(ni.len())).unwrap_or(ni);
            let b = nr.get(..half.min(nr.len())).unwrap_or(nr);
            [a, b].concat()
        }
        None => [ni, nr].concat(),
    };
    let skeyseed = Zeroizing::new(suite.prf.hmac(&key, &[g_ir]));
    let prf_len = suite.prf.output_len();
    let a_len = suite.integ.map(Integ::key_len).unwrap_or(0);
    let e_len = suite.encr.key_len();
    let total = prf_len
        .saturating_mul(3)
        .saturating_add(a_len.saturating_mul(2))
        .saturating_add(e_len.saturating_mul(2));
    let seed = [ni, nr, spi_i.as_slice(), spi_r.as_slice()].concat();
    let stream =
        prf_plus(suite.prf, &skeyseed, &seed, total).ok_or(CryptoError::Invalid("prf+ length"))?;
    let mut pos = 0usize;
    let mut next = |n: usize| -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let end = pos.saturating_add(n);
        let out = stream.get(pos..end).ok_or(CryptoError::Invalid("prf+"))?;
        pos = end;
        Ok(Zeroizing::new(out.to_vec()))
    };
    Ok(V2Keys {
        sk_d: next(prf_len)?,
        sk_ai: next(a_len)?,
        sk_ar: next(a_len)?,
        sk_ei: next(e_len)?,
        sk_er: next(e_len)?,
        sk_pi: next(prf_len)?,
        sk_pr: next(prf_len)?,
    })
}

/// Completes an encrypted message. `prefix` holds everything up to the IV (the header and the
/// encrypted payload's generic header, plus fragment fields for RFC 7383), with lengths that
/// already account for `iv`, the ciphertext and the checksum. `plaintext` is the inner payload
/// chain followed by the padding and the pad-length byte, as chosen by the caller.
pub fn seal(
    suite: &V2Suite,
    sk_e: &[u8],
    sk_a: &[u8],
    prefix: &[u8],
    iv: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if iv.len() != suite.encr.iv_len() {
        return Err(CryptoError::Invalid("IV length"));
    }
    let mut body = plaintext.to_vec();
    let mut out = Vec::with_capacity(
        prefix
            .len()
            .saturating_add(iv.len())
            .saturating_add(body.len())
            .saturating_add(suite.icv_len()),
    );
    out.extend_from_slice(prefix);
    out.extend_from_slice(iv);
    if suite.encr.is_aead() {
        let tag = cipher::aead_seal(suite.encr, sk_e, iv, prefix, &mut body)?;
        out.extend_from_slice(&body);
        out.extend_from_slice(&tag);
    } else {
        let integ = suite.integ.ok_or(CryptoError::Unsupported("integrity"))?;
        cipher::encrypt(suite.encr, sk_e, iv, &mut body)?;
        out.extend_from_slice(&body);
        let icv = integ.compute(sk_a, &out);
        out.extend_from_slice(&icv);
    }
    Ok(out)
}

/// Verifies and decrypts an encrypted message. `enc_start` is the offset of the IV in
/// `message` (which ends with the checksum). Returns the plaintext without padding.
pub fn open(
    suite: &V2Suite,
    sk_e: &[u8],
    sk_a: &[u8],
    message: &[u8],
    enc_start: usize,
) -> Result<Vec<u8>, CryptoError> {
    let iv_len = suite.encr.iv_len();
    let icv_len = suite.icv_len();
    let ct_start = enc_start
        .checked_add(iv_len)
        .ok_or(CryptoError::Invalid("len"))?;
    let ct_end = message
        .len()
        .checked_sub(icv_len)
        .ok_or(CryptoError::Invalid("too short"))?;
    if ct_end < ct_start {
        return Err(CryptoError::Invalid("too short"));
    }
    let aad = message
        .get(..enc_start)
        .ok_or(CryptoError::Invalid("len"))?;
    let iv = message
        .get(enc_start..ct_start)
        .ok_or(CryptoError::Invalid("len"))?;
    let icv = message.get(ct_end..).ok_or(CryptoError::Invalid("len"))?;
    let mut body = message
        .get(ct_start..ct_end)
        .ok_or(CryptoError::Invalid("len"))?
        .to_vec();
    if suite.encr.is_aead() {
        cipher::aead_open(suite.encr, sk_e, iv, aad, &mut body, icv)?;
    } else {
        let integ = suite.integ.ok_or(CryptoError::Unsupported("integrity"))?;
        let covered = message.get(..ct_end).ok_or(CryptoError::Invalid("len"))?;
        if !integ.verify(sk_a, covered, icv) {
            return Err(CryptoError::Integrity);
        }
        cipher::decrypt(suite.encr, sk_e, iv, &mut body)?;
    }
    let pad = usize::from(*body.last().ok_or(CryptoError::Invalid("empty"))?);
    let keep = body
        .len()
        .checked_sub(pad.saturating_add(1))
        .ok_or(CryptoError::Invalid("padding"))?;
    body.truncate(keep);
    Ok(body)
}

/// Whether [`open`] failed on what an authentic message holds (no plaintext, a pad length
/// that does not fit) and not on its checksum or its shape.
pub(crate) fn is_content_error(e: &CryptoError) -> bool {
    matches!(e, CryptoError::Invalid("empty" | "padding"))
}

/// `InitiatorSignedOctets = RealMessage1 | NonceRData | prf(SK_pi, IDi')` (and the responder
/// equivalent with message 2, Ni and SK_pr).
pub fn signed_octets(
    prf: HashAlg,
    message: &[u8],
    nonce: &[u8],
    sk_p: &[u8],
    id_body: &[u8],
) -> Vec<u8> {
    let maced = prf.hmac(sk_p, &[id_body]);
    [message, nonce, &maced].concat()
}

/// Shared-key AUTH value: `prf(prf(Shared Secret, "Key Pad for IKEv2"), <SignedOctets>)`.
pub fn psk_auth(prf: HashAlg, psk: &[u8], signed: &[u8]) -> Vec<u8> {
    let k = Zeroizing::new(prf.hmac(psk, &[b"Key Pad for IKEv2"]));
    prf.hmac(&k, &[signed])
}

/// Captured IKEv2 shared-key material in this crate's line format (no standard tool format is
/// known to the authors): `$ikev2-psk$<prf>$<hex signed octets>$<hex AUTH>`, where `<prf>` is
/// `md5`, `sha1`, `sha256`, `sha384`, `sha512`, `aes128-xcbc` or `aes128-cmac`. A candidate key `k` matches when
/// `psk_auth(prf, k, signed) == AUTH`; see [`check_psk_line`].
pub fn psk_line(prf: HashAlg, signed: &[u8], auth: &[u8]) -> String {
    format!(
        "$ikev2-psk${}${}${}",
        prf_name(prf),
        hex::encode(signed),
        hex::encode(auth)
    )
}

/// Checks a candidate key against a [`psk_line`].
pub fn check_psk_line(line: &str, candidate: &[u8]) -> Option<bool> {
    let mut parts = line.strip_prefix("$ikev2-psk$")?.split('$');
    let prf = match parts.next()? {
        "md5" => HashAlg::Md5,
        "sha1" => HashAlg::Sha1,
        "sha256" => HashAlg::Sha256,
        "sha384" => HashAlg::Sha384,
        "sha512" => HashAlg::Sha512,
        "aes128-xcbc" => HashAlg::AesXcbcPrf128,
        "aes128-cmac" => HashAlg::AesCmacPrf128,
        _ => return None,
    };
    let signed = hex::decode(parts.next()?).ok()?;
    let auth = hex::decode(parts.next()?).ok()?;
    Some(psk_auth(prf, candidate, &signed) == auth)
}

fn prf_name(prf: HashAlg) -> &'static str {
    match prf {
        HashAlg::Md5 => "md5",
        HashAlg::Sha1 => "sha1",
        HashAlg::Sha256 => "sha256",
        HashAlg::Sha384 => "sha384",
        HashAlg::Sha512 => "sha512",
        HashAlg::AesXcbcPrf128 => "aes128-xcbc",
        HashAlg::AesCmacPrf128 => "aes128-cmac",
    }
}
