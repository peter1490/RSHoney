//! IKEv1 phase-1 key material and authentication hashes (RFC 2409 §5 and Appendix B).

use zeroize::Zeroizing;

use super::CryptoError;
use super::cipher::EncrAlg;
use super::prf::HashAlg;

/// `SKEYID = prf(pre-shared-key, Ni_b | Nr_b)` (pre-shared key authentication).
pub fn skeyid_psk(prf: HashAlg, psk: &[u8], ni_b: &[u8], nr_b: &[u8]) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(prf.hmac(psk, &[ni_b, nr_b]))
}

/// `SKEYID = prf(Ni_b | Nr_b, g^xy)` (signature authentication).
pub fn skeyid_sig(prf: HashAlg, ni_b: &[u8], nr_b: &[u8], g_xy: &[u8]) -> Zeroizing<Vec<u8>> {
    let key = [ni_b, nr_b].concat();
    Zeroizing::new(prf.hmac(&key, &[g_xy]))
}

/// The phase-1 values both authentication hashes and the key derivation cover.
#[derive(Debug, Clone, Copy)]
pub struct Phase1<'a> {
    /// Initiator's public DH value.
    pub g_xi: &'a [u8],
    /// Responder's public DH value.
    pub g_xr: &'a [u8],
    /// Initiator cookie (SPI).
    pub cky_i: &'a [u8],
    /// Responder cookie (SPI).
    pub cky_r: &'a [u8],
    /// Body of the initiator's SA payload (without its generic header).
    pub sai_b: &'a [u8],
}

/// `HASH_I = prf(SKEYID, g^xi | g^xr | CKY-I | CKY-R | SAi_b | IDii_b)`.
pub fn hash_i(prf: HashAlg, skeyid: &[u8], p: &Phase1<'_>, idii_b: &[u8]) -> Vec<u8> {
    prf.hmac(skeyid, &[p.g_xi, p.g_xr, p.cky_i, p.cky_r, p.sai_b, idii_b])
}

/// `HASH_R = prf(SKEYID, g^xr | g^xi | CKY-R | CKY-I | SAi_b | IDir_b)`.
pub fn hash_r(prf: HashAlg, skeyid: &[u8], p: &Phase1<'_>, idir_b: &[u8]) -> Vec<u8> {
    prf.hmac(skeyid, &[p.g_xr, p.g_xi, p.cky_r, p.cky_i, p.sai_b, idir_b])
}

/// Phase-1 keying material.
pub struct V1Keys {
    pub skeyid_d: Zeroizing<Vec<u8>>,
    pub skeyid_a: Zeroizing<Vec<u8>>,
    pub skeyid_e: Zeroizing<Vec<u8>>,
    /// Encryption key, expanded from `SKEYID_e` per Appendix B when it is too short.
    pub enc_key: Zeroizing<Vec<u8>>,
    /// Initial phase-1 IV: `hash(g^xi | g^xr)` truncated to the block length.
    pub iv: Vec<u8>,
}

impl std::fmt::Debug for V1Keys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("V1Keys { .. }")
    }
}

/// Derives `SKEYID_d`, `SKEYID_a`, `SKEYID_e`, the encryption key and the first IV.
pub fn derive(
    prf: HashAlg,
    skeyid: &[u8],
    g_xy: &[u8],
    p: &Phase1<'_>,
    encr: EncrAlg,
) -> Result<V1Keys, CryptoError> {
    let (cky_i, cky_r) = (p.cky_i, p.cky_r);
    let d = Zeroizing::new(prf.hmac(skeyid, &[g_xy, cky_i, cky_r, &[0]]));
    let a = Zeroizing::new(prf.hmac(skeyid, &[&d, g_xy, cky_i, cky_r, &[1]]));
    let e = Zeroizing::new(prf.hmac(skeyid, &[&a, g_xy, cky_i, cky_r, &[2]]));
    let need = encr.key_len();
    let enc_key = if e.len() >= need {
        Zeroizing::new(e.get(..need).ok_or(CryptoError::Invalid("key"))?.to_vec())
    } else {
        // Ka = K1 | K2 | ..., K1 = prf(SKEYID_e, 0), Kn = prf(SKEYID_e, Kn-1).
        let mut out = Zeroizing::new(Vec::with_capacity(need));
        let mut k = prf.hmac(&e, &[&[0]]);
        while out.len() < need {
            out.extend_from_slice(&k);
            k = prf.hmac(&e, &[&k]);
        }
        out.truncate(need);
        out
    };
    let mut iv = prf.digest(&[p.g_xi, p.g_xr]);
    iv.truncate(encr.block_len());
    if iv.len() != encr.block_len() {
        return Err(CryptoError::Invalid("hash shorter than block"));
    }
    Ok(V1Keys {
        skeyid_d: d,
        skeyid_a: a,
        skeyid_e: e,
        enc_key,
        iv,
    })
}

/// IV of a new informational exchange in phase 1: `hash(last phase-1 CBC block | M-ID)`.
pub fn informational_iv(
    hash: HashAlg,
    last_block: &[u8],
    message_id: u32,
    block_len: usize,
) -> Vec<u8> {
    let mut iv = hash.digest(&[last_block, &message_id.to_be_bytes()]);
    iv.truncate(block_len);
    iv
}

/// `HASH(1) = prf(SKEYID_a, M-ID | N/D)` for an informational exchange (RFC 2409 §5.7).
pub fn informational_hash(
    prf: HashAlg,
    skeyid_a: &[u8],
    message_id: u32,
    payloads: &[u8],
) -> Vec<u8> {
    prf.hmac(skeyid_a, &[&message_id.to_be_bytes(), payloads])
}

/// The aggressive-mode material in the colon-separated field order read by ike-scan's
/// `psk-crack` (nine lower-case hex fields; the tool computes
/// `prf(prf(key, f7 | f8), f1 | f2 | f3 | f4 | f5 | f6)` and compares it with `f9`).
///
/// For the responder hash: `g_xr:g_xi:cky_r:cky_i:sai_b:idir_b:ni_b:nr_b:hash_r`.
/// For the initiator hash the same positions hold
/// `g_xi:g_xr:cky_i:cky_r:sai_b:idii_b:ni_b:nr_b:hash_i`.
pub fn psk_crack_line(fields: [&[u8]; 9]) -> String {
    fields.iter().map(hex::encode).collect::<Vec<_>>().join(":")
}

/// Recomputes the hash a `psk_crack_line` describes, for a candidate key. Used to audit a
/// captured line offline and by the tests.
pub fn check_psk_crack_line(line: &str, prf: HashAlg, candidate: &[u8]) -> Option<bool> {
    let fields: Vec<Vec<u8>> = line
        .split(':')
        .map(hex::decode)
        .collect::<Result<_, _>>()
        .ok()?;
    let [f1, f2, f3, f4, f5, f6, f7, f8, f9] = <[Vec<u8>; 9]>::try_from(fields).ok()?;
    let skeyid = prf.hmac(candidate, &[&f7, &f8]);
    Some(prf.hmac(&skeyid, &[&f1, &f2, &f3, &f4, &f5, &f6]) == f9)
}
